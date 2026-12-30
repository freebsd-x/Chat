#pragma once
// All of this device's keys as one piece, to keep on disk: its own keys, its sessions
// with other devices, the rooms' sessions it was given, and the ones it writes with.
//
// The whole is written before anything made with it leaves the computer (a message, a
// key upload): a ratchet that went out and wasn't kept would be used twice after a
// crash. What's read back is checked whole (a hash over all of it) and field by field;
// a file that isn't right is refused, never half taken.
//
// It isn't encrypted: it lies in Chat's own folder, readable by this user alone, as the
// account's access token does.

#include "olm.h"

#include <map>

namespace chat::kept {

struct RoomWriter {
    megolm::Sender sender;
    int64_t made_ms = 0;                 // when: a session is put aside after a week or 100 messages
    std::vector<std::string> given_to;   // "user|device" that have it
};
struct Keys {
    std::string user, device;
    std::optional<keys::Account> account;
    // Our sessions with other devices, by their identity key; the one used last comes first.
    std::map<std::string, std::vector<olm::Session>> talks;
    // Rooms' sessions given to us: by room, the sender's identity key and the session's name.
    struct Given { std::string room, sender, id; auto operator<=>(const Given&) const = default; };
    std::map<Given, megolm::Session> given;
    // Which message of a given session came as which event (the event's name, hashed): the same
    // message in another event is somebody sending it again. The newest 4096 of each session.
    std::map<Given, std::map<uint32_t, uint64_t>> read;
    // The sessions we write with, by room.
    std::map<std::string, RoomWriter> writers;
    // Devices' fingerprints as first seen, by "user|device": one that changes isn't the same device.
    std::map<std::string, std::string> known;
};

inline constexpr size_t kMost = 32u << 20;
inline constexpr uint32_t kReadKept = 4096;  // messages of one session whose events are remembered
inline constexpr size_t kTalksEach = 4;      // sessions kept with one device
inline constexpr char kMagic[4] = {'F', 'B', 'X', 'K'};
inline constexpr uint8_t kVersion = 1;

inline void wipe(std::string& s) { OPENSSL_cleanse(s.data(), s.size()); s.clear(); }

[[nodiscard]] inline std::string pack(const Keys& k) {
    using namespace megolm::packed;
    megolm::Bytes out(kMagic, kMagic + 4);
    put8(out, kVersion);
    putText(out, k.user);
    putText(out, k.device);
    put8(out, k.account.has_value());
    if (k.account) k.account->pack(out);
    put32(out, static_cast<uint32_t>(k.talks.size()));
    for (const auto& [who, sessions] : k.talks) {
        putText(out, who);
        put32(out, static_cast<uint32_t>(sessions.size()));
        for (const auto& s : sessions) s.pack(out);
    }
    put32(out, static_cast<uint32_t>(k.given.size()));
    for (const auto& [name, s] : k.given) { putText(out, name.room); putText(out, name.sender); putText(out, name.id); s.pack(out); }
    put32(out, static_cast<uint32_t>(k.read.size()));
    for (const auto& [name, seen] : k.read) {
        putText(out, name.room); putText(out, name.sender); putText(out, name.id);
        put32(out, static_cast<uint32_t>(seen.size()));
        for (const auto& [index, event] : seen) { put32(out, index); put64(out, event); }
    }
    put32(out, static_cast<uint32_t>(k.writers.size()));
    for (const auto& [room, w] : k.writers) {
        putText(out, room);
        w.sender.pack(out);
        put64(out, static_cast<uint64_t>(w.made_ms));
        put32(out, static_cast<uint32_t>(w.given_to.size()));
        for (const auto& g : w.given_to) putText(out, g);
    }
    put32(out, static_cast<uint32_t>(k.known.size()));
    for (const auto& [who, fingerprint] : k.known) { putText(out, who); putText(out, fingerprint); }
    uint8_t hash[32];
    SHA256(out.data(), out.size(), hash);
    put(out, hash, 32);
    std::string text(reinterpret_cast<const char*>(out.data()), out.size());
    OPENSSL_cleanse(out.data(), out.size());
    return text;
}

[[nodiscard]] inline std::optional<Keys> unpack(std::string_view text) {
    if (text.size() < 4 + 1 + 32 || text.size() > kMost || std::memcmp(text.data(), kMagic, 4) != 0) return std::nullopt;
    const auto* all = reinterpret_cast<const uint8_t*>(text.data());
    uint8_t hash[32];
    SHA256(all, text.size() - 32, hash);
    if (CRYPTO_memcmp(hash, all + text.size() - 32, 32) != 0) return std::nullopt;
    megolm::packed::In in{all + 4, all + text.size() - 32};
    if (in.u8() != kVersion) return std::nullopt;
    Keys k;
    k.user = in.text();
    k.device = in.text();
    if (in.flag()) { k.account = keys::Account::unpack(in); if (!k.account) return std::nullopt; }
    for (uint32_t n = in.u32(); n > 0 && in.ok; --n) {
        std::string who = in.text();
        const uint32_t count = in.u32();
        if (!in.ok || count > kTalksEach) return std::nullopt;
        auto& sessions = k.talks[who];
        for (uint32_t i = 0; i < count; ++i) {
            auto s = olm::Session::unpack(in);
            if (!s) return std::nullopt;
            sessions.push_back(std::move(*s));
        }
    }
    for (uint32_t n = in.u32(); n > 0 && in.ok; --n) {
        Keys::Given name;
        name.room = in.text();
        name.sender = in.text();
        name.id = in.text();
        auto s = megolm::Session::unpack(in);
        if (!s) return std::nullopt;
        k.given.insert_or_assign(std::move(name), *s);
    }
    for (uint32_t n = in.u32(); n > 0 && in.ok; --n) {
        Keys::Given name;
        name.room = in.text();
        name.sender = in.text();
        name.id = in.text();
        const uint32_t count = in.u32();
        if (!in.ok || count > kReadKept) return std::nullopt;
        auto& seen = k.read[std::move(name)];
        for (uint32_t i = 0; i < count && in.ok; ++i) { const uint32_t index = in.u32(); seen[index] = in.u64(); }
    }
    for (uint32_t n = in.u32(); n > 0 && in.ok; --n) {
        std::string room = in.text();
        auto sender = megolm::Sender::unpack(in);
        if (!sender) return std::nullopt;
        RoomWriter w{*sender, static_cast<int64_t>(in.u64()), {}};
        for (uint32_t g = in.u32(); g > 0 && in.ok; --g) w.given_to.push_back(in.text());
        k.writers.insert_or_assign(std::move(room), std::move(w));
    }
    for (uint32_t n = in.u32(); n > 0 && in.ok; --n) {
        std::string who = in.text();
        k.known[std::move(who)] = in.text();
    }
    if (!in.ok || in.p != in.end) return std::nullopt;
    return k;
}

// A session with a device was used (or is new): it comes first; the oldest beyond four go.
inline void usedNow(Keys& k, const std::string& their_identity, const olm::Session& s) {
    auto& sessions = k.talks[their_identity];
    const std::string id = s.id();
    std::erase_if(sessions, [&](const olm::Session& o) { return o.id() == id; });
    sessions.insert(sessions.begin(), s);
    if (sessions.size() > kTalksEach) sessions.resize(kTalksEach, s);
}

}  // namespace chat::kept
