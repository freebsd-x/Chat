#pragma once
// Encrypted rooms, between the keys (keys.h, olm.h, megolm.h, kept.h) and the server:
// what's asked of the server about keys, what its answers are taken for, and the events
// that are sealed and opened. Nothing here talks to the network or the disk: the caller
// sends the requests, and keeps `Keys` (kept.h) before what was made from it goes out.
//
// A server isn't believed: a device's keys count only when it signed them itself and its
// fingerprint is the one seen first; a sealed event only when it names who it's from and
// for, and those are who the server says and we are.

#include "api.h"
#include "kept.h"

#include <functional>

namespace chat::e2e {

using matrix::Request;
using matrix::escaped;
using kept::Keys;
using Rng = std::function<void(uint8_t*, size_t)>;   // random bytes, from the system

inline constexpr int64_t kOneTimeWanted = 50;         // kept on the server for others to begin with
inline constexpr uint32_t kWriterMessages = 100;      // a room's session is put aside after so many ...
inline constexpr int64_t kWriterMs = 7 * 24 * 3600 * 1000LL;   // ... or so long

// This device's keys, made once (and anew when it's another account or device: old keys aren't its).
// True if they were made now: they then have to be uploaded.
inline bool begin(Keys& k, const std::string& user, const std::string& device, const Rng& random) {
    if (k.account && k.user == user && k.device == device) return false;
    k = Keys{};
    k.user = user;
    k.device = device;
    uint8_t r[keys::Account::kRandom];
    random(r, sizeof r);
    k.account = keys::Account::from(r, sizeof r);
    OPENSSL_cleanse(r, sizeof r);
    return true;
}
// One-time keys made up to what's wanted, given how many the server says it has
// (sync's device_one_time_keys_count.signed_curve25519). True if there's something to upload.
inline bool topUp(Keys& k, int64_t on_server, const Rng& random) {
    if (!k.account) return false;
    const int64_t have = on_server + static_cast<int64_t>(k.account->unpublished());
    if (have < kOneTimeWanted) {
        const size_t more = static_cast<size_t>(kOneTimeWanted - std::max<int64_t>(have, 0));
        std::vector<uint8_t> r(32 * more);
        random(r.data(), r.size());
        (void)k.account->makeOneTime(r.data(), r.size(), more);
        OPENSSL_cleanse(r.data(), r.size());
    }
    return k.account->unpublished() > 0;
}
// Our device's keys and the one-time keys not yet there. After the server took it: uploaded().
[[nodiscard]] inline std::optional<Request> uploadKeys(const Keys& k) {
    if (!k.account) return std::nullopt;
    const auto device = k.account->deviceKeys(k.user, k.device);
    const auto one_time = k.account->oneTimeToPublish(k.user, k.device);
    if (!device || !one_time) return std::nullopt;
    json::Value b = json::Value::object();
    b.set("device_keys", *device);
    if (!one_time->members.empty()) b.set("one_time_keys", *one_time);
    return Request{"POST", "/_matrix/client/v3/keys/upload", json::text(b), true, 0};
}
inline void uploaded(Keys& k) { if (k.account) k.account->published(); }

// The devices of these people.
[[nodiscard]] inline Request queryKeys(const std::vector<std::string>& users) {
    json::Value who = json::Value::object();
    for (const auto& u : users) who.set(u, json::Value::array());
    json::Value b = json::Value::object();
    b.set("device_keys", std::move(who)).set("timeout", json::Value::of(int64_t{10000}));
    return {"POST", "/_matrix/client/v3/keys/query", json::text(b), true, 0};
}
struct Queried {
    std::vector<keys::Device> devices;   // checked; ours isn't among them
    std::vector<std::string> changed;    // "user|device" whose fingerprint isn't the one first seen: left out
};
// The answer: each device that signed its own keys, under the person it was asked of. A fingerprint
// seen for the first time is remembered; one that differs from the remembered isn't taken.
inline Queried took(Keys& k, const json::Value& answer) {
    Queried q;
    for (const auto& [user, devices] : answer["device_keys"].members) {
        for (const auto& [id, listed] : devices.members) {
            if (user == k.user && id == k.device) continue;
            const auto d = keys::checked(listed, user, id);
            if (!d) continue;
            const std::string name = user + "|" + id;
            const auto known = k.known.find(name);
            if (known == k.known.end()) k.known[name] = d->fingerprint;
            else if (known->second != d->fingerprint) { q.changed.push_back(name); continue; }
            q.devices.push_back(*d);
        }
    }
    return q;
}

// A one-time key of each of these devices, to begin with.
[[nodiscard]] inline Request claimKeys(const std::vector<keys::Device>& of) {
    json::Value who = json::Value::object();
    for (const auto& d : of) {
        json::Value theirs = who[d.user].isObject() ? who[d.user] : json::Value::object();
        theirs.set(d.id, json::Value::of("signed_curve25519"));
        who.set(d.user, std::move(theirs));
    }
    json::Value b = json::Value::object();
    b.set("one_time_keys", std::move(who)).set("timeout", json::Value::of(int64_t{10000}));
    return {"POST", "/_matrix/client/v3/keys/claim", json::text(b), true, 0};
}
// The key the answer has for `of`, if that device signed it.
[[nodiscard]] inline std::optional<keys::detail::Key> claimedFor(const json::Value& answer, const keys::Device& of) {
    for (const auto& [name, key] : answer["one_time_keys"][of.user][of.id].members) {
        if (!name.starts_with("signed_curve25519:")) continue;
        if (const auto k = keys::claimed(key, of)) return k;
    }
    return std::nullopt;
}

// Which of these devices we have no session with yet: only for those is a one-time key claimed
// (each claim spends one of theirs).
[[nodiscard]] inline std::vector<keys::Device> withoutSession(const Keys& k, const std::vector<keys::Device>& devices) {
    std::vector<keys::Device> out;
    for (const auto& d : devices)
        if (const auto it = k.talks.find(d.identity); it == k.talks.end() || it->second.empty()) out.push_back(d);
    return out;
}

// Events for single devices: `to[user][device]` is each one's content.
[[nodiscard]] inline Request toDevice(const std::string& type, const std::string& txn, json::Value to) {
    json::Value b = json::Value::object();
    b.set("messages", std::move(to));
    return {"PUT", "/_matrix/client/v3/sendToDevice/" + escaped(type) + "/" + escaped(txn), json::text(b), true, 0};
}

// An event sealed for one device (the content of an m.room.encrypted sent to it). With a session
// we have with it, or a new one from `one_time` (claimed for it). Nothing if there's neither.
// `k` has changed: it's kept before the event is sent.
[[nodiscard]] inline std::optional<json::Value> sealed(Keys& k, const keys::Device& to, const std::string& type, const json::Value& content, const Rng& random,
                                                         const std::optional<keys::detail::Key>& one_time = std::nullopt) {
    if (!k.account) return std::nullopt;
    const auto their_identity = megolm::unbase64(to.identity);
    if (!their_identity || their_identity->size() != 32) return std::nullopt;
    std::optional<olm::Session> s;
    if (const auto it = k.talks.find(to.identity); it != k.talks.end() && !it->second.empty()) s = it->second.front();
    else if (one_time) {
        keys::detail::Key theirs;
        std::memcpy(theirs.data(), their_identity->data(), 32);
        uint8_t r[olm::Session::kRandomToBegin];
        random(r, sizeof r);
        s = olm::Session::outbound(*k.account, theirs, *one_time, r, sizeof r);
        OPENSSL_cleanse(r, sizeof r);
    }
    if (!s) return std::nullopt;
    // What's sealed says who it's from and for, with the keys: a sealed event can't be passed off as another's, or on to another.
    json::Value inside = json::Value::object();
    inside.set("type", json::Value::of(type)).set("content", content).set("sender", json::Value::of(k.user)).set("recipient", json::Value::of(to.user))
          .set("recipient_keys", json::Value::object().set("ed25519", json::Value::of(to.fingerprint)))
          .set("keys", json::Value::object().set("ed25519", json::Value::of(k.account->fingerprint())));
    std::string text = json::text(inside);
    uint8_t r[olm::Session::kRandomToWrite];
    random(r, sizeof r);
    const olm::Written w = s->write(text, r, sizeof r);
    OPENSSL_cleanse(r, sizeof r);
    kept::wipe(text);
    if (w.type < 0) return std::nullopt;
    kept::usedNow(k, to.identity, *s);
    json::Value out = json::Value::object();
    out.set("algorithm", json::Value::of(keys::kOlm)).set("sender_key", json::Value::of(k.account->identity()))
       .set("ciphertext", json::Value::object().set(to.identity, json::Value::object().set("type", json::Value::of(int64_t{w.type})).set("body", json::Value::of(w.body))));
    return out;
}

struct Unsealed {
    std::string type;
    json::Value content;
    std::string sender, sender_key, sender_fingerprint;   // who the server said; their identity key; the fingerprint they name
};
// A sealed event that came for this device (one of sync's to_device.events, of type m.room.encrypted), opened.
// Nothing if it isn't for us, can't be read, or doesn't name the sender the server did and us.
// `k` has changed when it's read (a ratchet moved, a one-time key was spent): it's kept.
[[nodiscard]] inline std::optional<Unsealed> unsealed(Keys& k, const json::Value& event) {
    if (!k.account) return std::nullopt;
    const json::Value& c = event["content"];
    if (c["algorithm"].str() != keys::kOlm) return std::nullopt;
    Unsealed u;
    u.sender = event["sender"].str();
    u.sender_key = c["sender_key"].str();
    const json::Value& mine = c["ciphertext"][k.account->identity()];
    const auto their_identity = megolm::unbase64(u.sender_key);
    if (!mine.isObject() || !their_identity || their_identity->size() != 32 || mine["type"].kind != json::Value::Number) return std::nullopt;
    const int type = static_cast<int>(mine["type"].integer());
    const std::string& body = mine["body"].str();

    std::optional<std::string> text;
    std::optional<olm::Session> with;
    if (const auto it = k.talks.find(u.sender_key); it != k.talks.end()) {
        for (const auto& kept_one : it->second) {
            olm::Session s = kept_one;
            if ((text = s.open(type, body))) { with = s; break; }
        }
    }
    if (!text && type == 0) {
        // It begins a conversation — unless it belongs to one we have (then it was simply not right, or read before).
        const auto pre = olm::preKey(body);
        bool ours = false;
        if (const auto it = k.talks.find(u.sender_key); pre && it != k.talks.end())
            for (const auto& s : it->second) ours |= s.isOf(*pre);
        if (pre && !ours) {
            keys::detail::Key theirs;
            std::memcpy(theirs.data(), their_identity->data(), 32);
            std::string first;
            if (auto s = olm::Session::inbound(*k.account, theirs, body, first)) {
                k.account->used(megolm::base64(pre->one_time.data(), 32));
                text = std::move(first);
                with = std::move(s);
            }
        }
    }
    if (!text || !with) return std::nullopt;
    kept::usedNow(k, u.sender_key, *with);   // (read: the ratchet moved, whatever the text turns out to be)

    json::Value inside;
    const bool parsed = json::read(*text, inside);
    kept::wipe(*text);
    if (!parsed || inside["sender"].str() != u.sender || u.sender.empty() || inside["recipient"].str() != k.user ||
        inside["recipient_keys"]["ed25519"].str() != k.account->fingerprint())
        return std::nullopt;
    u.sender_fingerprint = inside["keys"]["ed25519"].str();
    u.type = inside["type"].str();
    u.content = inside["content"];
    if (u.type.empty() || u.sender_fingerprint.empty()) return std::nullopt;
    return u;
}

// A room's session that came sealed (m.room_key), taken. False if it isn't one. One we have already
// stays unless the new one reads further back.
inline bool tookRoomKey(Keys& k, const Unsealed& u) {
    if (u.type != "m.room_key" || u.content["algorithm"].str() != keys::kMegolm) return false;
    const std::string& room = u.content["room_id"].str();
    const auto s = megolm::shared(u.content["session_key"].str());
    if (!s || room.empty() || s->id() != u.content["session_id"].str()) return false;
    const Keys::Given name{room, u.sender_key, s->id()};
    const auto have = k.given.find(name);
    if (have == k.given.end() || s->index < have->second.index) k.given.insert_or_assign(name, *s);
    return true;
}

struct RoomEvent {
    enum What {
        Read,        // `type` and `content` are the event's own
        NoKey,       // we weren't given its session (yet: it may still come)
        NotRight,    // it can't be read with the session it names, or isn't of this room
        NotKnown,    // another cipher than ours
        Again,       // a message that came before as another event: somebody is sending it anew
    } what = NotKnown;
    std::string type;
    json::Value content;
    std::string session;   // with `index`: one message. The same pair in another event is a replay, for the caller to refuse
    uint32_t index = 0;
    bool first = false;    // read for the first time: `k` remembers it now (kept with the next keeping; losing that loses only the memory)
};
// An encrypted event of a room (the content of an m.room.encrypted in its timeline), read.
// `event_id`: the event's name, to tell a message sent anew from one read again ("": not told apart).
[[nodiscard]] inline RoomEvent opened(Keys& k, const std::string& room, const json::Value& content, const std::string& event_id = "") {
    RoomEvent e;
    if (content["algorithm"].str() != keys::kMegolm) return e;
    e.session = content["session_id"].str();
    // (The sender's key isn't always in the event any more: the room and the session's name say which.)
    megolm::Session* s = nullptr;
    const Keys::Given* which = nullptr;
    for (auto& [name, given] : k.given)
        if (name.room == room && name.id == e.session && (content["sender_key"].str().empty() || content["sender_key"].str() == name.sender)) { s = &given; which = &name; break; }
    if (!s) { e.what = RoomEvent::NoKey; return e; }
    megolm::Opened o = megolm::open(*s, content["ciphertext"].str());
    e.index = o.index;
    json::Value inside;
    if (o.what != megolm::Opened::Read || !json::read(o.text, inside) || inside["room_id"].str() != room || inside["type"].str().empty()) {
        e.what = o.what == megolm::Opened::TooOld ? RoomEvent::NoKey : RoomEvent::NotRight;
        return e;
    }
    if (!event_id.empty()) {
        uint8_t hash[32];
        SHA256(reinterpret_cast<const uint8_t*>(event_id.data()), event_id.size(), hash);
        uint64_t event = 0;
        for (int i = 0; i < 8; ++i) event = event << 8 | hash[i];
        auto& seen = k.read[*which];
        if (const auto it = seen.find(e.index); it != seen.end()) {
            if (it->second != event) { e.what = RoomEvent::Again; return e; }
        } else {
            seen[e.index] = event;
            e.first = true;
            while (seen.size() > kept::kReadKept) seen.erase(seen.begin());
        }
    }
    e.what = RoomEvent::Read;
    e.type = inside["type"].str();
    e.content = inside["content"];
    return e;
}

// The room's writer made ready: a new one if there's none or the old has done its time. True if it's new.
inline bool readyWriter(Keys& k, const std::string& room, int64_t now_ms, const Rng& random) {
    auto it = k.writers.find(room);
    if (it != k.writers.end() && it->second.sender.index() < kWriterMessages && now_ms - it->second.made_ms < kWriterMs && now_ms >= it->second.made_ms) return false;
    if (it != k.writers.end()) k.writers.erase(it);
    uint8_t r[megolm::Sender::kRandom];
    random(r, sizeof r);
    auto sender = megolm::Sender::from(r, sizeof r);
    OPENSSL_cleanse(r, sizeof r);
    if (!sender || !k.account) return false;
    if (const auto mine = megolm::shared(sender->key())) k.given.insert_or_assign(Keys::Given{room, k.account->identity(), mine->id()}, *mine);
    k.writers.insert({room, kept::RoomWriter{*sender, now_ms, {}}});
    return true;
}
// An event of ours for an encrypted room, encrypted (the content to send as m.room.encrypted).
// With the room's writer; a new one when there's none or it has done its time — then nobody has
// it yet: see lacking(). `k` has changed: it's kept before the event is sent.
[[nodiscard]] inline std::optional<json::Value> written(Keys& k, const std::string& room, const std::string& type, const json::Value& content, int64_t now_ms, const Rng& random) {
    if (!k.account) return std::nullopt;
    (void)readyWriter(k, room, now_ms, random);
    const auto it = k.writers.find(room);
    if (it == k.writers.end()) return std::nullopt;
    json::Value inside = json::Value::object();
    inside.set("type", json::Value::of(type)).set("content", content).set("room_id", json::Value::of(room));
    const std::string cipher = it->second.sender.write(json::text(inside));
    if (cipher.empty()) return std::nullopt;
    json::Value out = json::Value::object();
    out.set("algorithm", json::Value::of(keys::kMegolm)).set("sender_key", json::Value::of(k.account->identity())).set("ciphertext", json::Value::of(cipher))
       .set("session_id", json::Value::of(it->second.sender.id())).set("device_id", json::Value::of(k.device));
    return out;
}
// Which of the room's devices haven't been given the room's writer. (Asked before written(): a
// device gets the session from where it is then, so it must have it before the message is made.)
[[nodiscard]] inline std::vector<keys::Device> lacking(const Keys& k, const std::string& room, const std::vector<keys::Device>& devices) {
    const auto it = k.writers.find(room);
    std::vector<keys::Device> out;
    for (const auto& d : devices)
        if (it == k.writers.end() || std::find(it->second.given_to.begin(), it->second.given_to.end(), d.user + "|" + d.id) == it->second.given_to.end()) out.push_back(d);
    return out;
}
// The room's writer as it is now, to seal for a device (the content of an m.room_key); then gave().
[[nodiscard]] inline std::optional<json::Value> roomKey(const Keys& k, const std::string& room) {
    const auto it = k.writers.find(room);
    if (it == k.writers.end()) return std::nullopt;
    const std::string key = it->second.sender.key();
    if (key.empty()) return std::nullopt;
    json::Value c = json::Value::object();
    c.set("algorithm", json::Value::of(keys::kMegolm)).set("room_id", json::Value::of(room)).set("session_id", json::Value::of(it->second.sender.id())).set("session_key", json::Value::of(key));
    return c;
}
inline void gave(Keys& k, const std::string& room, const keys::Device& to) {
    if (const auto it = k.writers.find(room); it != k.writers.end()) it->second.given_to.push_back(to.user + "|" + to.id);
}
// Somebody left the room (or a device of theirs went): what's written from now on isn't for them.
inline void dropWriter(Keys& k, const std::string& room) { k.writers.erase(room); }


// What a sync answer has for the keys, taken: sealed events for this device (rooms' keys among
// them), how many one-time keys the server still has, and whose devices changed.
struct Synced {
    bool changed = false;        // `k` isn't what it was: it's kept before anything else is done
    size_t room_keys = 0;        // rooms' sessions that came: unread messages are tried again (Rooms::reopen)
    bool upload = false;         // there are keys to upload (uploadKeys)
    std::vector<std::string> devices_changed;   // people whose devices are asked for anew before the next message to them
    size_t unread = 0;           // sealed events that couldn't be opened (logged by the caller, never shown)
};
inline Synced tookSync(Keys& k, const json::Value& sync, const Rng& random) {
    Synced out;
    if (!k.account) return out;
    for (const auto& event : sync["to_device"]["events"].items) {
        if (event["type"].str() != "m.room.encrypted") continue;   // (unsealed ones could be from anybody: nothing is taken from them)
        const auto u = unsealed(k, event);
        out.changed = true;   // (even one that wasn't read may have spent a one-time key or begun a session)
        if (!u) { ++out.unread; continue; }
        if (tookRoomKey(k, *u)) ++out.room_keys;
    }
    for (const auto& who : sync["device_lists"]["changed"].items)
        if (!who.str().empty()) out.devices_changed.push_back(who.str());
    // Somebody whose devices changed may have a new one that lacks the rooms' keys, or have lost one:
    // the rooms we write in get new sessions, shared again with whoever is there then.
    if (!out.devices_changed.empty() && !k.writers.empty()) { k.writers.clear(); out.changed = true; }
    const json::Value& count = sync["device_one_time_keys_count"]["signed_curve25519"];
    const size_t before = k.account->unpublished();
    out.upload = topUp(k, count.kind == json::Value::Number ? count.integer() : (sync.has("device_one_time_keys_count") ? 0 : kOneTimeWanted), random);
    out.changed |= k.account->unpublished() != before;
    return out;
}

}  // namespace chat::e2e
