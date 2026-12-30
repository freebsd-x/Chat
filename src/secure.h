#pragma once
// An account's steps for encrypted rooms (as account.h's for the rest): the keys go up,
// each sync's keys are taken, and a message for an encrypted room is encrypted for the
// devices there. Each step is given the way to send a request and the way to keep the
// keys; the keys are kept before what was made with them is sent, and if they can't be
// kept nothing is sent.

#include "account.h"

#include <mutex>
#include "matrix/attached.h"
#include "matrix/e2e.h"

namespace chat {

// `m` guards `keys` where threads share them (the engine's sync and its senders): held while the
// keys are read or changed, never while the server is asked or the room list is touched.
struct Secure {
    std::mutex m;
    kept::Keys keys;
    e2e::Rng random;                                   // the system's random bytes
    std::function<bool(const std::string&)> save;      // the keys' file written whole (store.h); false: it couldn't be
    [[nodiscard]] bool keep() {
        std::string file = kept::pack(keys);
        const bool ok = save && save(file);
        kept::wipe(file);
        return ok;
    }
};

// Once signed in, and at each start: this device has keys, and the server has them.
// False: not now (no answer, or the keys couldn't be kept); it's tried again at the next start or sync.
inline bool secureBegin(const Transport& go, const Kept& kept, Secure& s) {
    std::optional<matrix::Request> request;
    {
        std::lock_guard lk(s.m);
        const bool made = e2e::begin(s.keys, kept.session.user_id, kept.session.device_id, s.random);
        if (made) (void)e2e::topUp(s.keys, 0, s.random);
        if (!s.keep()) return false;
        request = e2e::uploadKeys(s.keys);
    }
    if (!request || !go(kept.server, *request, kept.session.token).ok()) return false;
    std::lock_guard lk(s.m);
    e2e::uploaded(s.keys);
    return s.keep();
}

// How the room list reads encrypted messages: set once.
inline void secureRooms(matrix::Rooms& rooms, Secure& s) {
    rooms.opener = [&s](const std::string& room, const json::Value& event) -> std::optional<std::pair<std::string, json::Value>> {
        std::lock_guard lk(s.m);
        e2e::RoomEvent e = e2e::opened(s.keys, room, event["content"], event["event_id"].str());
        if (e.what != e2e::RoomEvent::Read) return std::nullopt;
        return std::pair{std::move(e.type), std::move(e.content)};
    };
}

// A sync's answer, before the room list takes it: the keys that came with it are taken first,
// so that messages in the same answer are read with them.
struct KeysTaken {
    size_t room_keys = 0;   // rooms' keys that came: after the answer is taken, the room list tries its unread messages again (reopen)
    size_t unread = 0;      // sealed events that couldn't be opened
};
inline KeysTaken secureBeforeTake(const Transport& go, const Kept& kept, Secure& s, std::string_view sync_body) {
    KeysTaken out;
    json::Value sync;
    if (!json::read(sync_body, sync)) return out;
    std::optional<matrix::Request> upload;
    {
        std::lock_guard lk(s.m);
        if (!s.keys.account) return out;
        const e2e::Synced got = e2e::tookSync(s.keys, sync, s.random);
        out.room_keys = got.room_keys;
        out.unread = got.unread;
        const bool kept_now = !got.changed || s.keep();
        if (got.upload && kept_now) upload = e2e::uploadKeys(s.keys);   // (keys that aren't kept aren't given out: nobody could be answered with them)
    }
    if (upload && go(kept.server, *upload, kept.session.token).ok()) {
        std::lock_guard lk(s.m);
        e2e::uploaded(s.keys);
        (void)s.keep();
    }
    return out;
}

// An event of ours for an encrypted room (an m.room.message of this content): the room's key goes to the
// devices that lack it, then the event, encrypted. The server's answer to it (it names the event); nothing if
// it failed at any step. The room list is the caller's to mark (sent, failed).
[[nodiscard]] inline std::optional<std::string> secureSendContent(const Transport& go, const Kept& kept, Secure& s, const std::string& room, const std::string& txn, const json::Value& content, int64_t now_ms) {
    // Who is in the room (all of them: the room list knows only those who wrote), and their devices.
    const HttpResult in = go(kept.server, {"GET", "/_matrix/client/v3/rooms/" + matrix::escaped(room) + "/joined_members", "", true, 0}, kept.session.token);
    json::Value members;
    if (!in.ok() || !json::read(in.body, members) || !members["joined"].isObject()) return std::nullopt;
    std::vector<std::string> people;
    for (const auto& [user, how] : members["joined"].members) people.push_back(user);
    const HttpResult listed = go(kept.server, e2e::queryKeys(people), kept.session.token);
    json::Value answer;
    if (!listed.ok() || !json::read(listed.body, answer)) return std::nullopt;

    std::vector<keys::Device> lacking, strangers;
    {
        std::lock_guard lk(s.m);
        if (!s.keys.account) return std::nullopt;
        const std::vector<keys::Device> devices = e2e::took(s.keys, answer).devices;
        (void)e2e::readyWriter(s.keys, room, now_ms, s.random);
        lacking = e2e::lacking(s.keys, room, devices);
        strangers = e2e::withoutSession(s.keys, lacking);
    }
    if (!lacking.empty()) {
        json::Value claimed = json::Value::object();
        if (!strangers.empty()) {
            const HttpResult r = go(kept.server, e2e::claimKeys(strangers), kept.session.token);
            if (!r.ok() || !json::read(r.body, claimed)) return std::nullopt;
        }
        json::Value to = json::Value::object();
        std::vector<keys::Device> given;
        {
            std::lock_guard lk(s.m);
            const auto key = e2e::roomKey(s.keys, room);
            if (!key) return std::nullopt;
            for (const auto& d : lacking) {
                // (A device with no one-time key left can't be begun with now: it gets the key another time, the rest aren't held up.)
                const auto sealed = e2e::sealed(s.keys, d, "m.room_key", *key, s.random, e2e::claimedFor(claimed, d));
                if (!sealed) continue;
                json::Value theirs = to[d.user].isObject() ? to[d.user] : json::Value::object();
                theirs.set(d.id, *sealed);
                to.set(d.user, std::move(theirs));
                given.push_back(d);
            }
            if (!given.empty() && !s.keep()) return std::nullopt;
        }
        if (!given.empty()) {
            if (!go(kept.server, e2e::toDevice("m.room.encrypted", txn + "-keys", std::move(to)), kept.session.token).ok()) return std::nullopt;
            std::lock_guard lk(s.m);
            for (const auto& d : given) e2e::gave(s.keys, room, d);
        }
    }
    std::optional<json::Value> encrypted;
    {
        std::lock_guard lk(s.m);
        encrypted = e2e::written(s.keys, room, "m.room.message", content, now_ms, s.random);
        if (!encrypted || !s.keep()) return std::nullopt;
    }
    HttpResult r = go(kept.server, {"PUT", "/_matrix/client/v3/rooms/" + matrix::escaped(room) + "/send/m.room.encrypted/" + matrix::escaped(txn), json::text(*encrypted), true, 0}, kept.session.token);
    if (!r.ok()) return std::nullopt;
    return std::move(r.body);
}
// A message of ours, already shown by rooms.sending(): sent, and marked as it went. False: it failed (and is marked so).
inline bool secureSend(const Transport& go, const Kept& kept, Secure& s, matrix::Rooms& rooms, const std::string& room, const std::string& txn, const std::string& text, int64_t now_ms) {
    json::Value content = json::Value::object();
    content.set("msgtype", json::Value::of("m.text")).set("body", json::Value::of(text));
    const auto answer = secureSendContent(go, kept, s, room, txn, content, now_ms);
    if (answer) rooms.sent(room, txn, *answer); else rooms.failed(room, txn);
    return answer.has_value();
}
// The content for a picture or file of ours in an encrypted room: encrypted with a key of its own and uploaded
// so, the key in the content. Nothing if it couldn't be uploaded.
[[nodiscard]] inline std::optional<json::Value> secureFileContent(const Transport& go, const Kept& kept, Secure& s, bool picture, const std::string& name, const std::string& type, int w, int h, const std::string& bytes) {
    uint8_t random[40];
    s.random(random, sizeof random);
    auto sealed = attached::seal(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size(), random, sizeof random);
    OPENSSL_cleanse(random, sizeof random);
    if (!sealed) return std::nullopt;
    const HttpResult up = go(kept.server, matrix::ask::upload("file", "application/octet-stream", std::string(sealed->bytes.begin(), sealed->bytes.end())), kept.session.token);
    const std::string address = up.ok() ? matrix::uploaded(up.body) : std::string();
    if (address.empty()) return std::nullopt;
    sealed->file.set("url", json::Value::of(address));
    json::Value info = json::Value::object();
    info.set("size", json::Value::of(static_cast<int64_t>(bytes.size())));
    if (!type.empty()) info.set("mimetype", json::Value::of(type));
    if (picture && w > 0 && h > 0) info.set("w", json::Value::of(int64_t{w})).set("h", json::Value::of(int64_t{h}));
    json::Value content = json::Value::object();
    content.set("msgtype", json::Value::of(picture ? "m.image" : "m.file")).set("body", json::Value::of(name)).set("filename", json::Value::of(name))
           .set("file", std::move(sealed->file)).set("info", std::move(info));
    return content;
}
// A picture or file of ours for an encrypted room, already shown by rooms.sendingFile(): encrypted with a
// key of its own and uploaded so, and the key goes in the message. The server sees neither the file nor,
// in the message, its name, kind or size.
inline bool secureSendFile(const Transport& go, const Kept& kept, Secure& s, matrix::Rooms& rooms, const std::string& room, const std::string& txn, bool picture,
                           const std::string& name, const std::string& type, int w, int h, const std::string& bytes, int64_t now_ms) {
    const auto content = secureFileContent(go, kept, s, picture, name, type, w, h, bytes);
    const auto answer = content ? secureSendContent(go, kept, s, room, txn, *content, now_ms) : std::nullopt;
    if (answer) rooms.sent(room, txn, *answer); else rooms.failed(room, txn);
    return answer.has_value();
}
// What was fetched for a message's picture or file, as it's to be used: opened if the message says how
// (nothing if it then isn't what the sender uploaded), as it is otherwise.
[[nodiscard]] inline std::optional<std::string> secureOpened(const matrix::Message& m, std::string fetched) {
    if (m.opens.empty()) return fetched;
    json::Value file;
    if (!json::read(m.opens, file)) return std::nullopt;
    const auto plain = attached::open(reinterpret_cast<const uint8_t*>(fetched.data()), fetched.size(), file);
    if (!plain) return std::nullopt;
    return std::string(plain->begin(), plain->end());
}

}  // namespace chat
