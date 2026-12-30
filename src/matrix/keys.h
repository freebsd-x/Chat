#pragma once
// This device's keys for encrypted rooms (an Olm "account"), and the checking of other
// devices' keys. A device has a key that signs (Ed25519, its fingerprint), a key that
// others agree secrets with (Curve25519, its identity), and one-time keys: each lets one
// other device begin a conversation with us while we're away. What's published is JSON
// signed in Matrix's canonical form. On libcrypto; written from the Matrix specification.

#include "json.h"
#include "megolm.h"

#include <algorithm>
#include <deque>

namespace chat::keys {

using megolm::base64;
using megolm::unbase64;

// JSON in the one form that's signed: keys in order, no spaces, whole numbers only.
// Nothing if it has what can't be signed (a fraction, a number past 2^53).
inline bool canonical(const json::Value& v, std::string& out, int depth = 0) {
    using json::Value;
    if (depth > 64) return false;
    switch (v.kind) {
        case Value::Null: out += "null"; return true;
        case Value::Bool: out += v.b ? "true" : "false"; return true;
        case Value::Number: {
            constexpr int64_t most = (int64_t{1} << 53) - 1;
            int64_t n = v.whole;
            if (!v.is_whole) {
                if (!(v.number >= -9007199254740991.0 && v.number <= 9007199254740991.0)) return false;
                n = static_cast<int64_t>(v.number);
                if (static_cast<double>(n) != v.number) return false;   // (1e10 is whole; 1.5 isn't)
            }
            if (n < -most || n > most) return false;
            out += std::to_string(n);
            return true;
        }
        case Value::String: {
            out += '"';
            for (const char c : v.text) {
                switch (c) {
                    case '"': out += "\\\""; break;
                    case '\\': out += "\\\\"; break;
                    case '\b': out += "\\b"; break;
                    case '\f': out += "\\f"; break;
                    case '\n': out += "\\n"; break;
                    case '\r': out += "\\r"; break;
                    case '\t': out += "\\t"; break;
                    default:
                        if (static_cast<uint8_t>(c) < 0x20) { char buf[8]; std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(static_cast<uint8_t>(c))); out += buf; }
                        else out += c;
                }
            }
            out += '"';
            return true;
        }
        case Value::Array:
            out += '[';
            for (size_t i = 0; i < v.items.size(); ++i) { if (i) out += ','; if (!canonical(v.items[i], out, depth + 1)) return false; }
            out += ']';
            return true;
        case Value::Object: {
            // In the order of their letters' numbers (for UTF-8 that's the order of the bytes); a name
            // that's there twice counts as its last.
            std::vector<const std::pair<std::string, Value>*> order;
            for (const auto& m : v.members) order.push_back(&m);
            std::stable_sort(order.begin(), order.end(), [](const auto* a, const auto* b) { return a->first < b->first; });
            out += '{';
            bool first = true;
            for (size_t i = 0; i < order.size(); ++i) {
                if (i + 1 < order.size() && order[i + 1]->first == order[i]->first) continue;
                if (!first) out += ',';
                first = false;
                if (!canonical(Value::of(order[i]->first), out, depth + 1)) return false;
                out += ':';
                if (!canonical(order[i]->second, out, depth + 1)) return false;
            }
            out += '}';
            return true;
        }
    }
    return false;
}
// What of an object is signed: all but its signatures and what the server adds.
[[nodiscard]] inline std::optional<std::string> signable(const json::Value& object) {
    if (!object.isObject()) return std::nullopt;
    json::Value bare = json::Value::object();
    for (const auto& [k, v] : object.members) if (k != "signatures" && k != "unsigned") bare.members.emplace_back(k, v);
    std::string out;
    if (!canonical(bare, out)) return std::nullopt;
    return out;
}
// Whether `object` carries `who`'s signature under `key_id` ("ed25519:DEVICE"), made with `key` (base64).
[[nodiscard]] inline bool signedBy(const json::Value& object, std::string_view who, std::string_view key_id, std::string_view key) {
    const auto pub = unbase64(key);
    const auto sig = unbase64(object["signatures"][who][key_id].str());
    const auto text = signable(object);
    if (!pub || pub->size() != 32 || !sig || sig->size() != 64 || !text) return false;
    return megolm::detail::signedBy(pub->data(), reinterpret_cast<const uint8_t*>(text->data()), text->size(), sig->data());
}

namespace detail {
using Key = std::array<uint8_t, 32>;
inline bool curvePublic(const Key& priv, Key& pub) {
    EVP_PKEY* k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv.data(), 32);
    size_t len = 32;
    const bool ok = k && EVP_PKEY_get_raw_public_key(k, pub.data(), &len) == 1 && len == 32;
    EVP_PKEY_free(k);
    return ok;
}
inline bool signPublic(const Key& seed, Key& pub) {
    EVP_PKEY* k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), 32);
    size_t len = 32;
    const bool ok = k && EVP_PKEY_get_raw_public_key(k, pub.data(), &len) == 1 && len == 32;
    EVP_PKEY_free(k);
    return ok;
}
}  // namespace detail

// The secret two keys agree on (X25519): ours private, theirs public. False for a key that
// gives none (one of the few that make every secret the same).
[[nodiscard]] inline bool agreed(const detail::Key& ours, const detail::Key& theirs, detail::Key& secret) {
    EVP_PKEY* a = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, ours.data(), 32);
    EVP_PKEY* b = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, theirs.data(), 32);
    EVP_PKEY_CTX* c = a && b ? EVP_PKEY_CTX_new(a, nullptr) : nullptr;
    size_t len = 32;
    const bool ok = c && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer(c, b) == 1 && EVP_PKEY_derive(c, secret.data(), &len) == 1 && len == 32;
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
    if (!ok) OPENSSL_cleanse(secret.data(), secret.size());
    return ok;
}

inline constexpr const char* kOlm = "m.olm.v1.curve25519-aes-sha2";
inline constexpr const char* kMegolm = "m.megolm.v1.aes-sha2";

// This device's keys.
class Account {
public:
    static constexpr size_t kRandom = 64;        // for a new account
    static constexpr size_t kOneTimeKept = 100;  // the oldest go when there are more (one never claimed in so long won't be)

    [[nodiscard]] static std::optional<Account> from(const uint8_t* random, size_t n) {
        if (n < kRandom) return std::nullopt;
        Account a;
        std::memcpy(a.sign_seed_.data(), random, 32);
        std::memcpy(a.curve_.data(), random + 32, 32);
        if (!detail::signPublic(a.sign_seed_, a.sign_pub_) || !detail::curvePublic(a.curve_, a.curve_pub_)) return std::nullopt;
        return a;
    }
    ~Account() {
        OPENSSL_cleanse(sign_seed_.data(), 32);
        OPENSSL_cleanse(curve_.data(), 32);
        for (auto& k : one_time_) OPENSSL_cleanse(k.priv.data(), 32);
    }
    Account(const Account&) = default;
    Account& operator=(const Account&) = default;

    void pack(megolm::Bytes& out) const {
        using namespace megolm::packed;
        put(out, sign_seed_.data(), 32);
        put(out, curve_.data(), 32);
        put32(out, last_id_);
        put32(out, static_cast<uint32_t>(one_time_.size()));
        for (const auto& k : one_time_) { put(out, k.priv.data(), 32); put32(out, k.id); put8(out, k.published); }
    }
    [[nodiscard]] static std::optional<Account> unpack(megolm::packed::In& in) {
        Account a;
        in.take(a.sign_seed_.data(), 32);
        in.take(a.curve_.data(), 32);
        a.last_id_ = in.u32();
        const uint32_t n = in.u32();
        if (!in.ok || n > kOneTimeKept || !detail::signPublic(a.sign_seed_, a.sign_pub_) || !detail::curvePublic(a.curve_, a.curve_pub_)) return std::nullopt;
        for (uint32_t i = 0; i < n; ++i) {
            OneTime k;
            in.take(k.priv.data(), 32);
            k.id = in.u32();
            k.published = in.flag();
            if (!in.ok || k.id > a.last_id_ || !detail::curvePublic(k.priv, k.pub)) return std::nullopt;
            a.one_time_.push_back(k);
        }
        return a;
    }

    [[nodiscard]] std::string fingerprint() const { return base64(sign_pub_.data(), 32); }   // the key that signs
    [[nodiscard]] std::string identity() const { return base64(curve_pub_.data(), 32); }     // the key others agree with
    [[nodiscard]] const detail::Key& identityPrivate() const { return curve_; }

    [[nodiscard]] std::string sign(std::string_view text) const {
        uint8_t sig[64];
        if (!megolm::detail::sign(sign_seed_.data(), reinterpret_cast<const uint8_t*>(text.data()), text.size(), sig)) return {};
        return base64(sig, sizeof sig);
    }
    // `object` with our signature added, as `who` under `key_id`. False if it can't be signed.
    [[nodiscard]] bool sign(json::Value& object, const std::string& who, const std::string& key_id) const {
        const auto text = signable(object);
        if (!text) return false;
        const std::string sig = sign(*text);
        if (sig.empty()) return false;
        json::Value all = object["signatures"].isObject() ? object["signatures"] : json::Value::object();
        json::Value mine = all[who].isObject() ? all[who] : json::Value::object();
        mine.set(key_id, json::Value::of(sig));
        all.set(who, std::move(mine));
        object.set("signatures", std::move(all));
        return true;
    }

    // What the server is told of this device (the device_keys of /keys/upload), signed.
    [[nodiscard]] std::optional<json::Value> deviceKeys(const std::string& user, const std::string& device) const {
        json::Value keys = json::Value::object();
        keys.set("curve25519:" + device, json::Value::of(identity()));
        keys.set("ed25519:" + device, json::Value::of(fingerprint()));
        json::Value algorithms = json::Value::array();
        algorithms.add(json::Value::of(kOlm)).add(json::Value::of(kMegolm));
        json::Value v = json::Value::object();
        v.set("algorithms", std::move(algorithms)).set("device_id", json::Value::of(device)).set("keys", std::move(keys)).set("user_id", json::Value::of(user));
        if (!sign(v, user, "ed25519:" + device)) return std::nullopt;
        return v;
    }

    // `count` more one-time keys, from 32 random bytes each. False (and none made) if there's too little.
    [[nodiscard]] bool makeOneTime(const uint8_t* random, size_t n, size_t count) {
        if (count > kOneTimeKept || n / 32 < count) return false;
        for (size_t i = 0; i < count; ++i) {
            OneTime k;
            std::memcpy(k.priv.data(), random + 32 * i, 32);
            if (!detail::curvePublic(k.priv, k.pub)) return false;
            k.id = ++last_id_;
            one_time_.push_back(k);
        }
        while (one_time_.size() > kOneTimeKept) { OPENSSL_cleanse(one_time_.front().priv.data(), 32); one_time_.pop_front(); }
        return true;
    }
    // Those the server hasn't been given yet (the one_time_keys of /keys/upload), each signed.
    [[nodiscard]] std::optional<json::Value> oneTimeToPublish(const std::string& user, const std::string& device) const {
        json::Value all = json::Value::object();
        for (const auto& k : one_time_) {
            if (k.published) continue;
            json::Value v = json::Value::object();
            v.set("key", json::Value::of(base64(k.pub.data(), 32)));
            if (!sign(v, user, "ed25519:" + device)) return std::nullopt;
            const uint8_t id[4] = {static_cast<uint8_t>(k.id >> 24), static_cast<uint8_t>(k.id >> 16), static_cast<uint8_t>(k.id >> 8), static_cast<uint8_t>(k.id)};
            all.set("signed_curve25519:" + base64(id, 4), std::move(v));
        }
        return all;
    }
    // The server took them.
    void published() { for (auto& k : one_time_) k.published = true; }
    [[nodiscard]] size_t unpublished() const { return static_cast<size_t>(std::count_if(one_time_.begin(), one_time_.end(), [](const OneTime& k) { return !k.published; })); }

    // The private half of a one-time key somebody began a conversation with; nothing if it isn't ours (or was used).
    [[nodiscard]] std::optional<detail::Key> oneTimePrivate(std::string_view pub_base64) const {
        const auto pub = unbase64(pub_base64);
        if (!pub || pub->size() != 32) return std::nullopt;
        for (const auto& k : one_time_) if (CRYPTO_memcmp(k.pub.data(), pub->data(), 32) == 0) return k.priv;
        return std::nullopt;
    }
    // It was used: never again.
    void used(std::string_view pub_base64) {
        const auto pub = unbase64(pub_base64);
        if (!pub || pub->size() != 32) return;
        for (auto it = one_time_.begin(); it != one_time_.end(); ++it)
            if (std::memcmp(it->pub.data(), pub->data(), 32) == 0) { OPENSSL_cleanse(it->priv.data(), 32); one_time_.erase(it); return; }
    }

private:
    Account() = default;
    struct OneTime { detail::Key priv{}, pub{}; uint32_t id = 0; bool published = false; };
    detail::Key sign_seed_{}, sign_pub_{}, curve_{}, curve_pub_{};
    std::deque<OneTime> one_time_;
    uint32_t last_id_ = 0;
};

// Another device, as the server lists it (one entry of /keys/query's device_keys), checked.
struct Device {
    std::string user, id, fingerprint, identity;   // (the keys in base64)
};
// Nothing unless it's the device asked for, speaks our ciphers, and is signed with its own key.
// (That its key is the one known before, and whether its owner vouches for it, is for the caller.)
[[nodiscard]] inline std::optional<Device> checked(const json::Value& listed, std::string_view user, std::string_view device) {
    if (!listed.isObject() || listed["user_id"].str() != user || listed["device_id"].str() != device || device.empty()) return std::nullopt;
    Device d{std::string(user), std::string(device), {}, {}};
    d.fingerprint = listed["keys"]["ed25519:" + std::string(device)].str();
    d.identity = listed["keys"]["curve25519:" + std::string(device)].str();
    const auto f = unbase64(d.fingerprint), i = unbase64(d.identity);
    if (!f || f->size() != 32 || !i || i->size() != 32) return std::nullopt;
    bool olm = false, megolm = false;
    for (const auto& a : listed["algorithms"].items) { olm |= a.str() == kOlm; megolm |= a.str() == kMegolm; }
    if (!olm || !megolm) return std::nullopt;
    if (!signedBy(listed, user, "ed25519:" + d.id, d.fingerprint)) return std::nullopt;
    return d;
}
// A one-time key of that device as the server hands it out (/keys/claim): its key, if the device signed it.
[[nodiscard]] inline std::optional<detail::Key> claimed(const json::Value& key, const Device& of) {
    const auto pub = unbase64(key["key"].str());
    if (!pub || pub->size() != 32 || !signedBy(key, of.user, "ed25519:" + of.id, of.fingerprint)) return std::nullopt;
    detail::Key k;
    std::memcpy(k.data(), pub->data(), 32);
    return k;
}

}  // namespace chat::keys
