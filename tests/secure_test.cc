#include "../src/secure.h"

#include <gtest/gtest.h>

using namespace chat;

namespace {
json::Value parsed(const std::string& text) { json::Value v; EXPECT_TRUE(json::read(text, v)) << text; return v; }
HttpResult http(long status, const json::Value& body) { HttpResult r; r.status = status; r.body = json::text(body); return r; }

// A made-up homeserver with one room, speaking just the calls encrypted rooms need.
struct Homeserver {
    json::Value devices = json::Value::object(), one_time = json::Value::object();
    std::map<std::string, std::vector<json::Value>> to_device;   // by "user|device": waiting for its next sync
    std::vector<json::Value> timeline;                           // the room's events
    std::vector<std::string> members{"@anna:x", "@bob:x"};
    std::vector<std::string> paths;
    std::map<std::string, std::string> media;                    // what was uploaded, by its address
    std::string fail_at;                                         // a path that gets no answer
    int n = 0;

    Transport transport(const std::string& user, const std::string& device) {
        return [this, user, device](const Server&, const matrix::Request& r, const std::string& token) {
            paths.push_back(r.method + " " + r.path);
            EXPECT_EQ(token, "token of " + user);
            HttpResult none;
            if (!fail_at.empty() && r.path.find(fail_at) != std::string::npos) return none;
            if (r.path.starts_with("/_matrix/media/v3/upload")) {
                EXPECT_EQ(r.type, "application/octet-stream");
                EXPECT_EQ(r.path, "/_matrix/media/v3/upload?filename=file") << "the file's name isn't told to the server";
                const std::string address = "mxc://x/" + std::to_string(media.size() + 1);
                media[address] = r.body;
                return http(200, json::Value::object().set("content_uri", json::Value::of(address)));
            }
            const json::Value b = r.body.empty() ? json::Value::object() : parsed(r.body);
            if (r.path == "/_matrix/client/v3/keys/upload") {
                if (b.has("device_keys")) { json::Value u = devices[user]; u.set(device, b["device_keys"]); devices.set(user, u); }
                json::Value o = one_time[user], mine = one_time[user][device];
                for (const auto& [name, key] : b["one_time_keys"].members) mine.set(name, key);
                if (mine.isObject()) { o.set(device, mine); one_time.set(user, o); }
                return http(200, json::Value::object());
            }
            if (r.path == "/_matrix/client/v3/keys/query") {
                json::Value out = json::Value::object();
                for (const auto& [who, none_] : b["device_keys"].members) if (devices.has(who)) out.set(who, devices[who]);
                return http(200, json::Value::object().set("device_keys", out));
            }
            if (r.path == "/_matrix/client/v3/keys/claim") {
                json::Value out = json::Value::object();
                for (const auto& [who, wanted] : b["one_time_keys"].members) {
                    json::Value theirs = json::Value::object();
                    for (const auto& [dev, kind] : wanted.members) {
                        json::Value all = one_time[who][dev];
                        if (all.members.empty()) continue;
                        theirs.set(dev, json::Value::object().set(all.members[0].first, all.members[0].second));
                        all.members.erase(all.members.begin());
                        json::Value o = one_time[who];
                        o.set(dev, all);
                        one_time.set(who, o);
                    }
                    out.set(who, theirs);
                }
                return http(200, json::Value::object().set("one_time_keys", out));
            }
            if (r.path.starts_with("/_matrix/client/v3/sendToDevice/m.room.encrypted/")) {
                for (const auto& [who, theirs] : b["messages"].members)
                    for (const auto& [dev, content] : theirs.members)
                        to_device[who + "|" + dev].push_back(json::Value::object().set("type", json::Value::of("m.room.encrypted")).set("sender", json::Value::of(user)).set("content", content));
                return http(200, json::Value::object());
            }
            if (r.path == "/_matrix/client/v3/rooms/%21room%3Ax/joined_members") {
                json::Value joined = json::Value::object();
                for (const auto& m : members) joined.set(m, json::Value::object());
                return http(200, json::Value::object().set("joined", joined));
            }
            if (r.path.starts_with("/_matrix/client/v3/rooms/%21room%3Ax/send/m.room.encrypted/")) {
                const std::string id = "$" + std::to_string(++n);
                timeline.push_back(json::Value::object().set("type", json::Value::of("m.room.encrypted")).set("event_id", json::Value::of(id)).set("sender", json::Value::of(user))
                                   .set("origin_server_ts", json::Value::of(int64_t{1000 + n})).set("content", b));
                return http(200, json::Value::object().set("event_id", json::Value::of(id)));
            }
            ADD_FAILURE() << "not expected: " << r.method << " " << r.path;
            return none;
        };
    }
    // What a device's next sync brings: the events for it, the room's from `from` on, and how many of its keys are left.
    std::string sync(const std::string& user, const std::string& device, size_t from) {
        json::Value events = json::Value::array(), room_events = json::Value::array();
        for (const auto& e : to_device[user + "|" + device]) events.add(e);
        to_device[user + "|" + device].clear();
        for (size_t i = from; i < timeline.size(); ++i) room_events.add(timeline[i]);
        json::Value room = json::Value::object().set("timeline", json::Value::object().set("events", room_events))
                           .set("state", json::Value::object().set("events", json::Value::array().add(json::Value::object().set("type", json::Value::of("m.room.encryption")).set("state_key", json::Value::of("")).set("event_id", json::Value::of("$enc")).set("sender", json::Value::of("@anna:x")).set("content", json::Value::object()))));
        return json::text(json::Value::object().set("next_batch", json::Value::of("s" + std::to_string(timeline.size())))
                          .set("to_device", json::Value::object().set("events", events))
                          .set("device_one_time_keys_count", json::Value::object().set("signed_curve25519", json::Value::of(static_cast<int64_t>(one_time[user][device].members.size()))))
                          .set("rooms", json::Value::object().set("join", json::Value::object().set("!room:x", room))));
    }
};
struct Device {
    Homeserver& hs;
    Kept kept;
    Secure secure;
    matrix::Rooms rooms;
    Transport go;
    std::string file;   // the keys as last kept
    int saves = 0;
    bool disk_full = false;
    uint32_t state;
    size_t seen = 0;
    Device(Homeserver& h, const std::string& user, const std::string& device, uint32_t seed) : hs(h), go(h.transport(user, device)), state(seed) {
        kept.session.user_id = user;
        kept.session.device_id = device;
        kept.session.token = "token of " + user;
        rooms.me = user;
        secure.random = [this](uint8_t* p, size_t n) { for (size_t i = 0; i < n; ++i) { state = state * 1664525u + 1013904223u; p[i] = static_cast<uint8_t>(state >> 24); } };
        secure.save = [this](const std::string& f) { if (disk_full) return false; file = f; ++saves; return true; };
        secureRooms(rooms, secure);
    }
    void sync() {
        const std::string body = hs.sync(kept.session.user_id, kept.session.device_id, seen);
        const KeysTaken keys = secureBeforeTake(go, kept, secure, body);
        EXPECT_TRUE(rooms.take(body));
        if (keys.room_keys > 0) (void)rooms.reopen();
        seen = hs.timeline.size();
    }
    bool say(const std::string& text, int64_t now = 5000) {
        const std::string txn = "t" + std::to_string(now) + text;
        rooms.sending("!room:x", txn, text, now);
        return secureSend(go, kept, secure, rooms, "!room:x", txn, text, now);
    }
    std::vector<std::string> shown() {
        std::vector<std::string> out;
        for (const auto& m : rooms.rooms["!room:x"].messages) out.push_back(m.kind == matrix::Message::Encrypted ? "(unreadable)" : m.failed ? "(failed) " + m.text : m.text);
        return out;
    }
};
}  // namespace

TEST(Secure, TwoPeopleTalkInAnEncryptedRoom) {
    Homeserver hs;
    Device anna(hs, "@anna:x", "A", 1), bob(hs, "@bob:x", "B", 2);
    ASSERT_TRUE(secureBegin(anna.go, anna.kept, anna.secure));
    ASSERT_TRUE(secureBegin(bob.go, bob.kept, bob.secure));
    EXPECT_EQ(hs.one_time["@bob:x"]["B"].members.size(), 50u);
    anna.sync();
    bob.sync();
    ASSERT_TRUE(anna.say("hello Bob"));
    ASSERT_TRUE(anna.say("are you there?", 5001));
    // Nothing readable went over the server.
    for (const auto& e : hs.timeline) EXPECT_EQ(json::text(e).find("hello"), std::string::npos);
    bob.sync();
    EXPECT_EQ(bob.shown(), (std::vector<std::string>{"hello Bob", "are you there?"}));
    ASSERT_TRUE(bob.say("I am", 6000));
    anna.sync();
    bob.sync();
    EXPECT_EQ(anna.shown(), (std::vector<std::string>{"hello Bob", "are you there?", "I am"}));
    EXPECT_EQ(bob.shown(), (std::vector<std::string>{"hello Bob", "are you there?", "I am"}));
    // The room's key went once to each; Bob's answer used the session Anna began (none of her one-time keys).
    EXPECT_EQ(std::count_if(hs.paths.begin(), hs.paths.end(), [](const std::string& p) { return p.find("sendToDevice") != std::string::npos; }), 2);
    EXPECT_EQ(hs.one_time["@anna:x"]["A"].members.size(), 50u);
    EXPECT_EQ(hs.one_time["@bob:x"]["B"].members.size(), 50u) << "topped up again after one was claimed";

    // Restarted from what was kept: both read on and write on.
    Device anna2(hs, "@anna:x", "A", 11), bob2(hs, "@bob:x", "B", 12);
    anna2.secure.keys = *kept::unpack(anna.file);
    bob2.secure.keys = *kept::unpack(bob.file);
    EXPECT_TRUE(secureBegin(anna2.go, anna2.kept, anna2.secure));
    ASSERT_TRUE(anna2.say("after a restart", 7000));
    bob2.sync();
    EXPECT_EQ(bob2.shown(), (std::vector<std::string>{"hello Bob", "are you there?", "I am", "after a restart"})) << "the old ones too, from the kept keys";
    EXPECT_EQ(std::count_if(hs.paths.begin(), hs.paths.end(), [](const std::string& p) { return p.find("sendToDevice") != std::string::npos; }), 2) << "no key sent again";
}

TEST(Secure, ASecondDeviceGetsTheKeyAndOneWithoutDoesnt) {
    Homeserver hs;
    Device anna(hs, "@anna:x", "A", 1), bob(hs, "@bob:x", "B", 2), phone(hs, "@bob:x", "PHONE", 3);
    ASSERT_TRUE(secureBegin(anna.go, anna.kept, anna.secure));
    ASSERT_TRUE(secureBegin(bob.go, bob.kept, bob.secure));
    ASSERT_TRUE(anna.say("before the phone"));
    ASSERT_TRUE(secureBegin(phone.go, phone.kept, phone.secure));
    ASSERT_TRUE(anna.say("with the phone", 5001));
    bob.sync();
    phone.sync();
    EXPECT_EQ(bob.shown(), (std::vector<std::string>{"before the phone", "with the phone"}));
    EXPECT_EQ(phone.shown(), (std::vector<std::string>{"(unreadable)", "with the phone"})) << "what was written before it was there isn't for it";
    // Somebody who isn't in the room has no key, whatever they get hold of.
    Device carol(hs, "@carol:x", "C", 4);
    ASSERT_TRUE(secureBegin(carol.go, carol.kept, carol.secure));
    carol.sync();
    EXPECT_EQ(carol.shown(), (std::vector<std::string>{"(unreadable)", "(unreadable)"}));
}

TEST(Secure, NothingGoesOutThatWasntKept) {
    Homeserver hs;
    Device anna(hs, "@anna:x", "A", 1), bob(hs, "@bob:x", "B", 2);
    ASSERT_TRUE(secureBegin(bob.go, bob.kept, bob.secure));
    // The disk is full from the start: no keys go up.
    anna.disk_full = true;
    EXPECT_FALSE(secureBegin(anna.go, anna.kept, anna.secure));
    EXPECT_FALSE(hs.devices.has("@anna:x"));
    anna.disk_full = false;
    ASSERT_TRUE(secureBegin(anna.go, anna.kept, anna.secure));
    anna.sync();
    ASSERT_TRUE(anna.say("one"));
    // Full again: the message isn't sent, and is shown as failed.
    const size_t events = hs.timeline.size();
    anna.disk_full = true;
    EXPECT_FALSE(anna.say("two", 5001));
    EXPECT_EQ(hs.timeline.size(), events);
    EXPECT_EQ(anna.shown(), (std::vector<std::string>{"one", "(failed) two"}));
    anna.disk_full = false;
    // The server doesn't answer at one step or another: failed, and the next try goes through.
    for (const char* at : {"joined_members", "keys/query", "/send/"}) {
        hs.fail_at = at;
        EXPECT_FALSE(anna.say(std::string("no answer at ") + at, 5002)) << at;
        hs.fail_at.clear();
    }
    ASSERT_TRUE(anna.say("three", 5003));
    bob.sync();
    const auto shown = bob.shown();
    ASSERT_EQ(shown.size(), 2u);
    EXPECT_EQ(shown[0], "one");
    EXPECT_EQ(shown[1], "three");
}

TEST(Secure, APictureInAnEncryptedRoom) {
    Homeserver hs;
    Device anna(hs, "@anna:x", "A", 1), bob(hs, "@bob:x", "B", 2);
    ASSERT_TRUE(secureBegin(anna.go, anna.kept, anna.secure));
    ASSERT_TRUE(secureBegin(bob.go, bob.kept, bob.secure));
    anna.sync();
    std::string picture = "\x89PNG\r\n\x1a\n";
    for (int i = 0; i < 3000; ++i) picture += static_cast<char>(i * 7);
    anna.rooms.sendingFile("!room:x", "t-pic", "holiday at the sea.png", static_cast<int64_t>(picture.size()), 5000);
    ASSERT_TRUE(secureSendFile(anna.go, anna.kept, anna.secure, anna.rooms, "!room:x", "t-pic", true, "holiday at the sea.png", "image/png", 640, 480, picture, 5000));
    // The server has neither the picture nor its name.
    ASSERT_EQ(hs.media.size(), 1u);
    const std::string& stored = hs.media.begin()->second;
    EXPECT_EQ(stored.size(), picture.size());
    EXPECT_EQ(stored.find("PNG"), std::string::npos);
    for (const auto& e : hs.timeline) EXPECT_EQ(json::text(e).find("holiday"), std::string::npos);
    for (const auto& p : hs.paths) EXPECT_EQ(p.find("holiday"), std::string::npos) << p;

    bob.sync();
    const auto& messages = bob.rooms.rooms.at("!room:x").messages;
    ASSERT_EQ(messages.size(), 1u);
    const matrix::Message& m = messages[0];
    EXPECT_EQ(m.kind, matrix::Message::Picture);
    EXPECT_EQ(m.text, "holiday at the sea.png");
    EXPECT_EQ(m.address, hs.media.begin()->first);
    EXPECT_EQ(m.w, 640);
    EXPECT_EQ(m.size, static_cast<int64_t>(picture.size()));
    ASSERT_FALSE(m.opens.empty());
    EXPECT_EQ(secureOpened(m, stored), picture);
    // Changed on the server: not shown as if it were the sender's.
    std::string changed = stored;
    changed[100] = static_cast<char>(changed[100] ^ 1);
    EXPECT_FALSE(secureOpened(m, changed));
    // A message of a plain room: what's fetched is used as it is.
    matrix::Message plain;
    EXPECT_EQ(secureOpened(plain, "as it is"), "as it is");
    // The upload gets no answer: failed, nothing in the room.
    hs.fail_at = "media/v3/upload";
    anna.rooms.sendingFile("!room:x", "t-2", "b.png", 3, 5001);
    EXPECT_FALSE(secureSendFile(anna.go, anna.kept, anna.secure, anna.rooms, "!room:x", "t-2", true, "b.png", "image/png", 1, 1, "abc", 5001));
    EXPECT_EQ(hs.timeline.size(), 1u);
}

TEST(Secure, AMessageSentAnewByTheServerIsntShownTwice) {
    Homeserver hs;
    Device anna(hs, "@anna:x", "A", 1), bob(hs, "@bob:x", "B", 2);
    ASSERT_TRUE(secureBegin(anna.go, anna.kept, anna.secure));
    ASSERT_TRUE(secureBegin(bob.go, bob.kept, bob.secure));
    anna.sync();
    ASSERT_TRUE(anna.say("pay Bob 10"));
    bob.sync();
    EXPECT_EQ(bob.shown(), (std::vector<std::string>{"pay Bob 10"}));
    // The server (or whoever is on it) puts the same encrypted message into the room again, as a new event.
    json::Value again = hs.timeline[0];
    again.set("event_id", json::Value::of("$again"));
    hs.timeline.push_back(again);
    bob.sync();
    EXPECT_EQ(bob.shown(), (std::vector<std::string>{"pay Bob 10", "(unreadable)"})) << "not read as if Anna had said it twice";
    // After a restart from the kept keys it's still known; the true event is still read (older messages asked for again).
    Device bob2(hs, "@bob:x", "B", 12);
    ASSERT_TRUE(bob.secure.keep());
    bob2.secure.keys = *kept::unpack(bob.file);
    bob2.sync();
    EXPECT_EQ(bob2.shown(), (std::vector<std::string>{"pay Bob 10", "(unreadable)"}));
    ASSERT_TRUE(anna.say("thanks", 6000));
    bob2.sync();
    EXPECT_EQ(bob2.shown().back(), "thanks");
}
