#include "matrix/e2e.h"
#include "matrix/rooms.h"

#include <gtest/gtest.h>

using namespace chat;
using e2e::RoomEvent;

namespace {
struct Random {
    uint32_t state;
    e2e::Rng rng() { return [this](uint8_t* p, size_t n) { for (size_t i = 0; i < n; ++i) { state = state * 1664525u + 1013904223u; p[i] = static_cast<uint8_t>(state >> 24); } }; }
};
json::Value parsed(const std::string& text) { json::Value v; EXPECT_TRUE(json::read(text, v)) << text; return v; }

// A made-up server: it keeps what devices upload and answers queries and claims from it.
struct Server {
    json::Value devices = json::Value::object();    // [user][device] = device_keys
    json::Value one_time = json::Value::object();   // [user][device] = {name: key}
    void upload(const kept::Keys& k, const matrix::Request& r) {
        EXPECT_EQ(r.method, "POST");
        EXPECT_EQ(r.path, "/_matrix/client/v3/keys/upload");
        const json::Value b = parsed(r.body);
        json::Value u = devices[k.user].isObject() ? devices[k.user] : json::Value::object();
        u.set(k.device, b["device_keys"]);
        devices.set(k.user, u);
        json::Value o = one_time[k.user].isObject() ? one_time[k.user] : json::Value::object();
        json::Value mine = o[k.device].isObject() ? o[k.device] : json::Value::object();
        for (const auto& [name, key] : b["one_time_keys"].members) mine.set(name, key);
        o.set(k.device, mine);
        one_time.set(k.user, o);
    }
    json::Value query(const matrix::Request& r) const {
        json::Value out = json::Value::object();
        for (const auto& [user, none] : parsed(r.body)["device_keys"].members) out.set(user, devices[user]);
        return json::Value::object().set("device_keys", out);
    }
    json::Value claim(const matrix::Request& r) {   // one key each, and it's gone
        json::Value out = json::Value::object();
        for (const auto& [user, wanted] : parsed(r.body)["one_time_keys"].members) {
            json::Value theirs = json::Value::object();
            for (const auto& [device, kind] : wanted.members) {
                json::Value all = one_time[user][device];
                if (all.members.empty()) continue;
                theirs.set(device, json::Value::object().set(all.members[0].first, all.members[0].second));
                all.members.erase(all.members.begin());
                json::Value o = one_time[user];
                o.set(device, all);
                one_time.set(user, o);
            }
            out.set(user, theirs);
        }
        return json::Value::object().set("one_time_keys", out);
    }
    int64_t count(const kept::Keys& k) const { return static_cast<int64_t>(one_time[k.user][k.device].members.size()); }
};
struct World {
    Random r{11};
    Server server;
    kept::Keys anna, bob;
    World() {
        EXPECT_TRUE(e2e::begin(anna, "@anna:x", "A", r.rng()));
        EXPECT_TRUE(e2e::begin(bob, "@bob:x", "B", r.rng()));
        for (kept::Keys* k : {&anna, &bob}) {
            EXPECT_TRUE(e2e::topUp(*k, 0, r.rng()));
            server.upload(*k, *e2e::uploadKeys(*k));
            e2e::uploaded(*k);
        }
    }
    // Anna writes to the room, giving the room's key first to whoever of `devices` lacks it. What goes to devices is in `to_bob`.
    json::Value annaWrites(const std::string& text, int64_t now, const std::vector<keys::Device>& devices, std::vector<json::Value>* to_bob = nullptr) {
        (void)e2e::readyWriter(anna, "!room:x", now, r.rng());
        const auto lacking = e2e::lacking(anna, "!room:x", devices);
        if (!lacking.empty()) {
            const auto strangers = e2e::withoutSession(anna, lacking);
            const json::Value claimed = strangers.empty() ? json::Value::object() : server.claim(e2e::claimKeys(strangers));
            for (const auto& d : lacking) {
                const auto sealed = e2e::sealed(anna, d, "m.room_key", *e2e::roomKey(anna, "!room:x"), r.rng(), e2e::claimedFor(claimed, d));
                EXPECT_TRUE(sealed) << d.id;
                if (!sealed) continue;
                e2e::gave(anna, "!room:x", d);
                if (to_bob) to_bob->push_back(json::Value::object().set("sender", json::Value::of("@anna:x")).set("type", json::Value::of("m.room.encrypted")).set("content", *sealed));
            }
        }
        const auto c = e2e::written(anna, "!room:x", "m.room.message", json::Value::object().set("msgtype", json::Value::of("m.text")).set("body", json::Value::of(text)), now, r.rng());
        EXPECT_TRUE(c);
        return *c;
    }
};
}  // namespace

TEST(E2e, KeysGoUpOnceAndAreToppedUp) {
    World w;
    EXPECT_EQ(w.server.count(w.bob), 50);
    const json::Value mine = w.server.devices["@bob:x"]["B"];
    EXPECT_TRUE(keys::checked(mine, "@bob:x", "B"));
    EXPECT_FALSE(e2e::topUp(w.bob, 50, w.r.rng())) << "enough there";
    EXPECT_FALSE(e2e::topUp(w.bob, 60, w.r.rng()));
    EXPECT_TRUE(e2e::topUp(w.bob, 47, w.r.rng()));
    EXPECT_EQ(parsed(e2e::uploadKeys(w.bob)->body)["one_time_keys"].members.size(), 3u);
    EXPECT_TRUE(e2e::topUp(w.bob, 47, w.r.rng())) << "asked again before the upload went: the same three, no more";
    EXPECT_EQ(parsed(e2e::uploadKeys(w.bob)->body)["one_time_keys"].members.size(), 3u);
    e2e::uploaded(w.bob);
    EXPECT_FALSE(parsed(e2e::uploadKeys(w.bob)->body).has("one_time_keys"));
    // The same account and device again: the keys stay. Another device: new ones.
    const std::string fingerprint = w.bob.account->fingerprint();
    EXPECT_FALSE(e2e::begin(w.bob, "@bob:x", "B", w.r.rng()));
    EXPECT_EQ(w.bob.account->fingerprint(), fingerprint);
    EXPECT_TRUE(e2e::begin(w.bob, "@bob:x", "B2", w.r.rng()));
    EXPECT_NE(w.bob.account->fingerprint(), fingerprint);
}

TEST(E2e, ARoomsMessagesReachADeviceThatWasGivenTheKey) {
    World w;
    const auto q = e2e::took(w.anna, w.server.query(e2e::queryKeys({"@bob:x", "@anna:x"})));
    ASSERT_EQ(q.devices.size(), 1u) << "Bob's; our own isn't among them";
    EXPECT_EQ(q.devices[0].id, "B");
    std::vector<json::Value> to_bob;
    const json::Value first = w.annaWrites("hello room", 1000, q.devices, &to_bob);
    ASSERT_EQ(to_bob.size(), 1u);
    EXPECT_EQ(w.server.count(w.bob), 49) << "one of Bob's one-time keys was claimed";
    EXPECT_EQ(first["algorithm"].str(), "m.megolm.v1.aes-sha2");
    EXPECT_EQ(first["device_id"].str(), "A");
    EXPECT_EQ(json::text(first).find("hello room"), std::string::npos);
    EXPECT_EQ(json::text(to_bob[0]).find("session_key"), std::string::npos);

    // Before the key has come, Bob can't read it — and can once it has.
    EXPECT_EQ(e2e::opened(w.bob, "!room:x", first).what, RoomEvent::NoKey);
    const auto u = e2e::unsealed(w.bob, to_bob[0]);
    ASSERT_TRUE(u);
    EXPECT_EQ(u->type, "m.room_key");
    EXPECT_EQ(u->sender, "@anna:x");
    EXPECT_EQ(u->sender_key, w.anna.account->identity());
    EXPECT_EQ(u->sender_fingerprint, w.anna.account->fingerprint());
    ASSERT_TRUE(e2e::tookRoomKey(w.bob, *u));
    RoomEvent e = e2e::opened(w.bob, "!room:x", first);
    ASSERT_EQ(e.what, RoomEvent::Read);
    EXPECT_EQ(e.type, "m.room.message");
    EXPECT_EQ(e.content["body"].str(), "hello room");
    EXPECT_EQ(e.index, 0u);
    // The key isn't sent a second time; the next message is read with what Bob has.
    const json::Value second = w.annaWrites("and again", 2000, q.devices, &to_bob);
    EXPECT_EQ(to_bob.size(), 1u);
    e = e2e::opened(w.bob, "!room:x", second);
    EXPECT_EQ(e.content["body"].str(), "and again");
    EXPECT_EQ(e.index, 1u);
    EXPECT_EQ(e.session, first["session_id"].str());
    // Anna reads her own (they come back in the room).
    EXPECT_EQ(e2e::opened(w.anna, "!room:x", second).content["body"].str(), "and again");
    // Without the sender's key in the event (newer programs leave it out).
    json::Value bare = json::Value::object();
    for (const auto& [name, v] : second.members) if (name != "sender_key" && name != "device_id") bare.set(name, v);
    EXPECT_EQ(e2e::opened(w.bob, "!room:x", bare).content["body"].str(), "and again");
    // Put into another room by the server: it says which room it's of.
    w.bob.given.insert({kept::Keys::Given{"!other:x", w.anna.account->identity(), e.session}, w.bob.given.begin()->second});
    EXPECT_EQ(e2e::opened(w.bob, "!other:x", second).what, RoomEvent::NotRight);
    // Another cipher, a changed text.
    EXPECT_EQ(e2e::opened(w.bob, "!room:x", json::Value::object().set("algorithm", json::Value::of("m.other"))).what, RoomEvent::NotKnown);
    json::Value changed = second;
    std::string c = second["ciphertext"].str();
    c[20] = c[20] == 'A' ? 'B' : 'A';
    changed.set("ciphertext", json::Value::of(c));
    EXPECT_EQ(e2e::opened(w.bob, "!room:x", changed).what, RoomEvent::NotRight);

    // All of it survives being kept and read back (as before every send).
    auto bob2 = kept::unpack(kept::pack(w.bob));
    auto anna2 = kept::unpack(kept::pack(w.anna));
    ASSERT_TRUE(bob2 && anna2);
    w.anna = *anna2;
    const json::Value third = w.annaWrites("after a restart", 3000, q.devices, &to_bob);
    EXPECT_EQ(to_bob.size(), 1u);
    EXPECT_EQ(e2e::opened(*bob2, "!room:x", third).content["body"].str(), "after a restart");
}

TEST(E2e, TheRoomsKeyIsRenewedAndBobAnswersOverTheSameSession) {
    World w;
    const auto bobs = e2e::took(w.anna, w.server.query(e2e::queryKeys({"@bob:x"}))).devices;
    std::vector<json::Value> to_bob;
    std::string first_session;
    for (int i = 0; i < 100; ++i) first_session = w.annaWrites("m", 1000 + i, bobs, &to_bob)["session_id"].str();
    EXPECT_EQ(to_bob.size(), 1u);
    const json::Value next = w.annaWrites("the 101st", 2000, bobs, &to_bob);
    EXPECT_NE(next["session_id"].str(), first_session) << "after a hundred, a new one";
    ASSERT_EQ(to_bob.size(), 2u);
    EXPECT_EQ(w.server.count(w.bob), 49) << "sealed with the session they have: no second one-time key";
    for (const auto& ev : to_bob) { const auto u = e2e::unsealed(w.bob, ev); ASSERT_TRUE(u); EXPECT_TRUE(e2e::tookRoomKey(w.bob, *u)); }
    EXPECT_EQ(e2e::opened(w.bob, "!room:x", next).content["body"].str(), "the 101st");
    // A week on: another.
    const json::Value later = w.annaWrites("a week on", 2000 + e2e::kWriterMs, bobs, &to_bob);
    EXPECT_NE(later["session_id"].str(), next["session_id"].str());
    EXPECT_EQ(to_bob.size(), 3u);
    // Somebody left: what's written next is with a new one.
    e2e::dropWriter(w.anna, "!room:x");
    EXPECT_NE(w.annaWrites("without them", 2001 + e2e::kWriterMs, bobs, &to_bob)["session_id"].str(), later["session_id"].str());
    EXPECT_EQ(to_bob.size(), 4u);

    // Bob seals something for Anna: over the session Anna began, without claiming a key of hers.
    const auto annas = e2e::took(w.bob, w.server.query(e2e::queryKeys({"@anna:x"}))).devices;
    ASSERT_EQ(annas.size(), 1u);
    const auto back = e2e::sealed(w.bob, annas[0], "m.dummy", json::Value::object(), w.r.rng());
    ASSERT_TRUE(back);
    const auto u = e2e::unsealed(w.anna, json::Value::object().set("sender", json::Value::of("@bob:x")).set("content", *back));
    ASSERT_TRUE(u);
    EXPECT_EQ(u->type, "m.dummy");
    EXPECT_EQ(w.server.count(w.anna), 50);
    EXPECT_EQ(w.anna.talks.at(w.bob.account->identity()).size(), 1u);
    // To somebody we have no session with and no key for: nothing.
    Random other{3};
    kept::Keys carol;
    e2e::begin(carol, "@carol:x", "C", other.rng());
    const keys::Device c{"@carol:x", "C", carol.account->fingerprint(), carol.account->identity()};
    EXPECT_FALSE(e2e::sealed(w.bob, c, "m.dummy", json::Value::object(), w.r.rng()));
}

TEST(E2e, ADishonestServerIsntBelieved) {
    World w;
    Random other{5};
    kept::Keys mallory;
    e2e::begin(mallory, "@mallory:x", "M", other.rng());
    (void)e2e::topUp(mallory, 0, other.rng());

    // Mallory's device listed as Bob's: signed by itself, but under another name and person.
    json::Value answer = w.server.query(e2e::queryKeys({"@bob:x"}));
    json::Value fake = json::Value::object().set("B", *mallory.account->deviceKeys("@mallory:x", "M"));
    EXPECT_TRUE(e2e::took(w.anna, json::Value::object().set("device_keys", json::Value::object().set("@bob:x", fake))).devices.empty());
    // Bob's true device is seen and remembered ...
    ASSERT_EQ(e2e::took(w.anna, answer).devices.size(), 1u);
    // ... so keys made in Bob's name later aren't taken for his device.
    fake = json::Value::object().set("B", *mallory.account->deviceKeys("@bob:x", "B"));
    const auto q = e2e::took(w.anna, json::Value::object().set("device_keys", json::Value::object().set("@bob:x", fake)));
    EXPECT_TRUE(q.devices.empty());
    EXPECT_EQ(q.changed, std::vector<std::string>{"@bob:x|B"});
    EXPECT_EQ(e2e::took(w.anna, answer).devices.size(), 1u) << "the true one still is";
    // A one-time key that Bob's device didn't sign.
    const auto bobs = e2e::took(w.anna, answer).devices;
    const json::Value theirs = parsed(e2e::uploadKeys(mallory)->body)["one_time_keys"];
    json::Value claim = json::Value::object().set("one_time_keys", json::Value::object().set("@bob:x", json::Value::object().set("B", json::Value::object().set(theirs.members[0].first, theirs.members[0].second))));
    EXPECT_FALSE(e2e::claimedFor(claim, bobs[0]));
    EXPECT_TRUE(e2e::claimedFor(w.server.claim(e2e::claimKeys(bobs)), bobs[0]));

    // A sealed event that the server says is from somebody else than sealed it, or hands to another device.
    std::vector<json::Value> to_bob;
    (void)w.annaWrites("x", 1, bobs, &to_bob);
    json::Value from_other = to_bob[0];
    from_other.set("sender", json::Value::of("@mallory:x"));
    EXPECT_FALSE(e2e::unsealed(w.bob, from_other));
    EXPECT_FALSE(e2e::unsealed(mallory, to_bob[0])) << "not for that device";
    EXPECT_TRUE(w.bob.given.empty());
    // Mallory seals a "room key" for Bob honestly as herself: taken as hers — under her key, never as Anna's.
    const keys::Device bob_device = bobs[0];
    (void)e2e::readyWriter(mallory, "!room:x", 5, other.rng());
    const auto hers = e2e::sealed(mallory, bob_device, "m.room_key", *e2e::roomKey(mallory, "!room:x"), other.rng(), e2e::claimedFor(w.server.claim(e2e::claimKeys(bobs)), bob_device));
    ASSERT_TRUE(hers);
    const auto u = e2e::unsealed(w.bob, json::Value::object().set("sender", json::Value::of("@mallory:x")).set("content", *hers));
    ASSERT_TRUE(u);
    ASSERT_TRUE(e2e::tookRoomKey(w.bob, *u));
    EXPECT_EQ(w.bob.given.begin()->first.sender, mallory.account->identity());
    // The same sealed event a second time: not read again.
    EXPECT_FALSE(e2e::unsealed(w.bob, json::Value::object().set("sender", json::Value::of("@mallory:x")).set("content", *hers)));
    // A room key whose name isn't its key's; something that isn't a room key.
    e2e::Unsealed wrong = *u;
    wrong.content.set("session_id", json::Value::of("AAAA"));
    EXPECT_FALSE(e2e::tookRoomKey(w.bob, wrong));
    wrong = *u;
    wrong.type = "m.dummy";
    EXPECT_FALSE(e2e::tookRoomKey(w.bob, wrong));
    // Nonsense events.
    EXPECT_FALSE(e2e::unsealed(w.bob, json::Value::object()));
    EXPECT_FALSE(e2e::unsealed(w.bob, json::Value::of("x")));
}

TEST(E2e, TheRequests) {
    World w;
    const auto q = e2e::queryKeys({"@bob:x"});
    EXPECT_EQ(q.path, "/_matrix/client/v3/keys/query");
    EXPECT_EQ(parsed(q.body)["device_keys"]["@bob:x"].kind, json::Value::Array);
    const auto bobs = e2e::took(w.anna, w.server.query(q)).devices;
    const auto c = e2e::claimKeys(bobs);
    EXPECT_EQ(c.path, "/_matrix/client/v3/keys/claim");
    EXPECT_EQ(parsed(c.body)["one_time_keys"]["@bob:x"]["B"].str(), "signed_curve25519");
    const auto t = e2e::toDevice("m.room.encrypted", "txn 1", json::Value::object().set("@bob:x", json::Value::object().set("B", json::Value::object())));
    EXPECT_EQ(t.method, "PUT");
    EXPECT_EQ(t.path, "/_matrix/client/v3/sendToDevice/m.room.encrypted/txn%201");
    EXPECT_TRUE(parsed(t.body)["messages"]["@bob:x"]["B"].isObject());
    kept::Keys none;
    EXPECT_FALSE(e2e::uploadKeys(none));
}

// The room list with encrypted rooms: what can be read is shown as what it is, what can't yet
// is kept and read once its key has come.
TEST(E2e, TheRoomListReadsEncryptedMessagesAlsoLater) {
    World w;
    const auto bobs = e2e::took(w.anna, w.server.query(e2e::queryKeys({"@bob:x"}))).devices;
    std::vector<json::Value> to_bob;
    const json::Value first = w.annaWrites("the first", 1000, bobs, &to_bob), second = w.annaWrites("the second", 1001, bobs, &to_bob);
    const auto sync = [&](const char* since, std::initializer_list<std::pair<const char*, const json::Value*>> events) {
        json::Value timeline = json::Value::array();
        for (const auto& [id, content] : events)
            timeline.add(json::Value::object().set("type", json::Value::of("m.room.encrypted")).set("event_id", json::Value::of(id)).set("sender", json::Value::of("@anna:x"))
                         .set("origin_server_ts", json::Value::of(int64_t{5000})).set("content", *content));
        json::Value room = json::Value::object().set("timeline", json::Value::object().set("events", timeline));
        return json::text(json::Value::object().set("next_batch", json::Value::of(since))
                          .set("rooms", json::Value::object().set("join", json::Value::object().set("!room:x", room))));
    };
    matrix::Rooms rooms;
    rooms.me = "@bob:x";
    rooms.opener = [&](const std::string& room, const json::Value& event) -> std::optional<std::pair<std::string, json::Value>> {
        e2e::RoomEvent e = e2e::opened(w.bob, room, event["content"]);
        if (e.what != RoomEvent::Read) return std::nullopt;
        return std::pair{e.type, e.content};
    };
    // The message is here before its key.
    ASSERT_TRUE(rooms.take(sync("s1", {{"$1", &first}})));
    ASSERT_EQ(rooms.rooms.at("!room:x").messages.size(), 1u);
    EXPECT_EQ(rooms.rooms.at("!room:x").messages[0].kind, matrix::Message::Encrypted);
    EXPECT_EQ(rooms.reopen(), 0u);
    // The key comes: the one that waited is read where it stands, the next one at once.
    const auto u = e2e::unsealed(w.bob, to_bob.at(0));
    ASSERT_TRUE(u && e2e::tookRoomKey(w.bob, *u));
    EXPECT_EQ(rooms.reopen(), 1u);
    ASSERT_TRUE(rooms.take(sync("s2", {{"$2", &second}})));
    const auto& messages = rooms.rooms.at("!room:x").messages;
    ASSERT_EQ(messages.size(), 2u);
    EXPECT_EQ(messages[0].kind, matrix::Message::Text);
    EXPECT_EQ(messages[0].text, "the first");
    EXPECT_EQ(messages[0].id, "$1");
    EXPECT_EQ(messages[0].from, "@anna:x");
    EXPECT_TRUE(messages[0].sealed.empty());
    EXPECT_EQ(messages[1].text, "the second");
    EXPECT_EQ(rooms.reopen(), 0u);
    // Without anything to read them with, they stay as they were (as before there were keys).
    matrix::Rooms plain;
    plain.me = "@bob:x";
    ASSERT_TRUE(plain.take(sync("s1", {{"$1", &first}})));
    EXPECT_EQ(plain.rooms.at("!room:x").messages[0].kind, matrix::Message::Encrypted);
}

TEST(E2e, WhatASyncHasForTheKeys) {
    World w;
    const auto bobs = e2e::took(w.anna, w.server.query(e2e::queryKeys({"@bob:x"}))).devices;
    std::vector<json::Value> to_bob;
    const json::Value message = w.annaWrites("hello", 1000, bobs, &to_bob);
    json::Value events = json::Value::array();
    events.add(to_bob.at(0));
    events.add(json::Value::object().set("type", json::Value::of("m.room_key")).set("sender", json::Value::of("@anna:x"))    // (a "key" that wasn't sealed)
               .set("content", json::Value::object().set("room_id", json::Value::of("!room:x"))));
    json::Value garbled = to_bob.at(0);
    garbled.set("sender", json::Value::of("@mallory:x"));
    events.add(garbled);
    json::Value sync = json::Value::object();
    sync.set("to_device", json::Value::object().set("events", events))
        .set("device_one_time_keys_count", json::Value::object().set("signed_curve25519", json::Value::of(int64_t{49})))
        .set("device_lists", json::Value::object().set("changed", json::Value::array().add(json::Value::of("@anna:x"))));
    const e2e::Synced got = e2e::tookSync(w.bob, sync, w.r.rng());
    EXPECT_TRUE(got.changed);
    EXPECT_EQ(got.room_keys, 1u);
    EXPECT_EQ(got.unread, 1u) << "the one said to be from somebody else";
    EXPECT_TRUE(got.upload) << "a one-time key was claimed: one more is made";
    EXPECT_EQ(parsed(e2e::uploadKeys(w.bob)->body)["one_time_keys"].members.size(), 1u);
    EXPECT_EQ(got.devices_changed, std::vector<std::string>{"@anna:x"});
    EXPECT_EQ(w.bob.given.size(), 1u);
    EXPECT_EQ(e2e::opened(w.bob, "!room:x", message).content["body"].str(), "hello");

    // A sync with nothing for the keys changes nothing; one that doesn't say how many keys are left makes none.
    e2e::uploaded(w.bob);
    const std::string before = kept::pack(w.bob);
    const e2e::Synced nothing = e2e::tookSync(w.bob, json::Value::object().set("next_batch", json::Value::of("s")), w.r.rng());
    EXPECT_FALSE(nothing.changed);
    EXPECT_FALSE(nothing.upload);
    EXPECT_EQ(kept::pack(w.bob), before);
    // The count's there but names none of ours: the server has none left.
    EXPECT_TRUE(e2e::tookSync(w.bob, json::Value::object().set("device_one_time_keys_count", json::Value::object()), w.r.rng()).upload);
    EXPECT_EQ(parsed(e2e::uploadKeys(w.bob)->body)["one_time_keys"].members.size(), 50u);

    // Somebody's devices changed: what Anna writes next is with a new session, shared anew.
    const std::string old_session = message["session_id"].str();
    const e2e::Synced a = e2e::tookSync(w.anna, json::Value::object().set("device_lists", json::Value::object().set("changed", json::Value::array().add(json::Value::of("@bob:x")))), w.r.rng());
    EXPECT_TRUE(a.changed);
    EXPECT_NE(w.annaWrites("after the change", 2000, bobs, &to_bob)["session_id"].str(), old_session);
    EXPECT_EQ(to_bob.size(), 2u);
}
