#pragma once
// Megolm: the cipher of an encrypted room's messages, the reading side. A sender hands
// each device of the room a session (a ratchet at some index and their signing key);
// with it every message from that index on can be read, none before. Written from the
// description of the algorithm (matrix-org/olm, docs/megolm.md), on libcrypto.
//
// What comes from the network is checked before it's used: lengths, the sender's
// signature, the message's code; only then is anything decrypted.

#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

namespace chat::megolm {

using Bytes = std::vector<uint8_t>;

// Base64 as Matrix writes keys and messages: without the '=' at the end (with is taken too).
inline std::optional<Bytes> unbase64(std::string_view s) {
    while (!s.empty() && s.back() == '=') s.remove_suffix(1);
    if (s.size() % 4 == 1) return std::nullopt;
    Bytes out;
    out.reserve(s.size() * 3 / 4);
    uint32_t acc = 0;
    int bits = 0;
    for (const char c : s) {
        int v;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
        else if (c >= '0' && c <= '9') v = c - '0' + 52;
        else if (c == '+' || c == '-') v = 62;
        else if (c == '/' || c == '_') v = 63;
        else return std::nullopt;
        acc = (acc << 6 | static_cast<uint32_t>(v)) & 0xFFFFFF;
        bits += 6;
        if (bits >= 8) { bits -= 8; out.push_back(static_cast<uint8_t>(acc >> bits)); }
    }
    return out;
}
inline std::string base64(const uint8_t* p, size_t n) {
    static const char k[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < n; i += 3) {
        const uint32_t v = static_cast<uint32_t>(p[i]) << 16 | (i + 1 < n ? static_cast<uint32_t>(p[i + 1]) << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        out += k[v >> 18];
        out += k[v >> 12 & 63];
        if (i + 1 < n) out += k[v >> 6 & 63];
        if (i + 2 < n) out += k[v & 63];
    }
    return out;
}

namespace detail {
using Part = std::array<uint8_t, 32>;

inline Part hmac(const uint8_t* key, size_t key_n, const uint8_t* data, size_t n) {
    Part out{};
    unsigned len = 0;
    (void)HMAC(EVP_sha256(), key, static_cast<int>(key_n), data, n, out.data(), &len);
    return out;
}
// HKDF-SHA-256 with a salt of zeros (RFC 5869).
inline void hkdf(const uint8_t* ikm, size_t ikm_n, std::string_view info, uint8_t* out, size_t out_n) {
    const Part zeros{};
    const Part prk = hmac(zeros.data(), zeros.size(), ikm, ikm_n);
    Bytes block;
    Part t{};
    size_t done = 0;
    for (uint8_t i = 1; done < out_n; ++i) {
        block.assign(t.begin(), i == 1 ? t.begin() : t.end());
        block.insert(block.end(), info.begin(), info.end());
        block.push_back(i);
        t = hmac(prk.data(), prk.size(), block.data(), block.size());
        const size_t take = std::min(out_n - done, t.size());
        std::memcpy(out + done, t.data(), take);
        done += take;
    }
}
inline bool signedBy(const uint8_t* key32, const uint8_t* data, size_t n, const uint8_t* signature64) {
    EVP_PKEY* k = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, key32, 32);
    if (!k) return false;
    EVP_MD_CTX* c = EVP_MD_CTX_new();
    const bool ok = c && EVP_DigestVerifyInit(c, nullptr, nullptr, nullptr, k) == 1 && EVP_DigestVerify(c, signature64, 64, data, n) == 1;
    EVP_MD_CTX_free(c);
    EVP_PKEY_free(k);
    return ok;
}
inline std::optional<std::string> aesCbcOpened(const uint8_t* key32, const uint8_t* iv16, const uint8_t* data, size_t n) {
    if (n == 0 || n % 16 != 0 || n > (1u << 30)) return std::nullopt;
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
    if (!c) return std::nullopt;
    std::string out(n + 16, '\0');
    int a = 0, b = 0;
    const bool ok = EVP_DecryptInit_ex(c, EVP_aes_256_cbc(), nullptr, key32, iv16) == 1 &&
                    EVP_DecryptUpdate(c, reinterpret_cast<uint8_t*>(out.data()), &a, data, static_cast<int>(n)) == 1 &&
                    EVP_DecryptFinal_ex(c, reinterpret_cast<uint8_t*>(out.data()) + a, &b) == 1;
    EVP_CIPHER_CTX_free(c);
    if (!ok) return std::nullopt;
    out.resize(static_cast<size_t>(a + b));
    return out;
}
// A number as the message's fields have it: seven bits a byte, the low ones first.
inline bool number(const uint8_t*& p, const uint8_t* end, uint64_t& v) {
    v = 0;
    for (int shift = 0; shift < 64 && p < end; shift += 7) {
        const uint8_t b = *p++;
        v |= static_cast<uint64_t>(b & 0x7F) << shift;
        if (!(b & 0x80)) return true;
    }
    return false;
}
}  // namespace detail

// What's kept on disk is written and read with these: fixed fields, lengths before texts,
// and a reader that never goes past its end (once it would have, `ok` is false and stays so).
namespace packed {
inline void put8(Bytes& out, uint8_t v) { out.push_back(v); }
inline void put32(Bytes& out, uint32_t v) { for (int s = 24; s >= 0; s -= 8) out.push_back(static_cast<uint8_t>(v >> s)); }
inline void put64(Bytes& out, uint64_t v) { put32(out, static_cast<uint32_t>(v >> 32)); put32(out, static_cast<uint32_t>(v)); }
inline void put(Bytes& out, const uint8_t* p, size_t n) { out.insert(out.end(), p, p + n); }
inline void putText(Bytes& out, std::string_view t) { put32(out, static_cast<uint32_t>(t.size())); out.insert(out.end(), t.begin(), t.end()); }
struct In {
    const uint8_t* p;
    const uint8_t* end;
    bool ok = true;
    bool has(size_t n) { if (ok && static_cast<size_t>(end - p) < n) ok = false; return ok; }
    uint8_t u8() { return has(1) ? *p++ : 0; }
    bool flag() { const uint8_t v = u8(); if (v > 1) ok = false; return v == 1; }
    uint32_t u32() { if (!has(4)) return 0; const uint32_t v = static_cast<uint32_t>(p[0]) << 24 | static_cast<uint32_t>(p[1]) << 16 | static_cast<uint32_t>(p[2]) << 8 | p[3]; p += 4; return v; }
    uint64_t u64() { const uint64_t hi = u32(); return hi << 32 | u32(); }
    void take(uint8_t* to, size_t n) { if (has(n)) { std::memcpy(to, p, n); p += n; } else std::memset(to, 0, n); }
    std::string text(size_t most = 4096) { const uint32_t n = u32(); if (n > most || !has(n)) { ok = false; return {}; } std::string t(reinterpret_cast<const char*>(p), n); p += n; return t; }
};
}  // namespace packed

// A session as we hold it: where its ratchet is, and whose it is.
struct Session {
    uint32_t index = 0;                  // the first message it can read
    std::array<uint8_t, 128> ratchet{};  // its four parts
    std::array<uint8_t, 32> signs{};     // the sender's signing key (Ed25519)
    bool proven = false;                 // the sender's signature on it, or on a message read with it, was right

    // The session's name in events: the signing key, in base64.
    [[nodiscard]] std::string id() const { return base64(signs.data(), signs.size()); }

    void pack(Bytes& out) const {
        packed::put32(out, index);
        packed::put(out, ratchet.data(), ratchet.size());
        packed::put(out, signs.data(), signs.size());
        packed::put8(out, proven);
    }
    [[nodiscard]] static std::optional<Session> unpack(packed::In& in) {
        Session s;
        s.index = in.u32();
        in.take(s.ratchet.data(), s.ratchet.size());
        in.take(s.signs.data(), s.signs.size());
        s.proven = in.flag();
        if (!in.ok) return std::nullopt;
        return s;
    }

    ~Session() { OPENSSL_cleanse(ratchet.data(), ratchet.size()); }
    Session() = default;
    Session(const Session&) = default;
    Session& operator=(const Session&) = default;
};

// One step on: the ratchet for the next message.
inline void step(Session& s) {
    using detail::Part;
    const uint32_t next = s.index + 1;
    const int from = next % (1u << 24) == 0 ? 0 : next % (1u << 16) == 0 ? 1 : next % (1u << 8) == 0 ? 2 : 3;
    for (int k = 3; k >= from; --k) {   // (the part hashed from goes last: the others are made of what it was)
        const uint8_t which = static_cast<uint8_t>(k);
        const Part p = detail::hmac(s.ratchet.data() + 32 * from, 32, &which, 1);
        std::memcpy(s.ratchet.data() + 32 * k, p.data(), 32);
    }
    s.index = next;
}
// On to message `to`, in at most 1020 hashes however far that is. False: that's behind it (there's no way back).
[[nodiscard]] inline bool advance(Session& s, uint32_t to) {
    using detail::Part;
    if (to < s.index) return false;
    for (int j = 0; j < 4; ++j) {
        const int shift = (3 - j) * 8;
        const uint32_t steps = ((to >> shift) - (s.index >> shift)) & 0xFF;
        // (A part above moved: this one was made anew at ...00 and counts from there, s.index was set so below.)
        if (steps == 0) continue;
        for (uint32_t n = 1; n < steps; ++n) {
            const uint8_t which = static_cast<uint8_t>(j);
            const Part p = detail::hmac(s.ratchet.data() + 32 * j, 32, &which, 1);
            std::memcpy(s.ratchet.data() + 32 * j, p.data(), 32);
        }
        for (int k = 3; k >= j; --k) {
            const uint8_t which = static_cast<uint8_t>(k);
            const Part p = detail::hmac(s.ratchet.data() + 32 * j, 32, &which, 1);
            std::memcpy(s.ratchet.data() + 32 * k, p.data(), 32);
        }
        s.index = shift ? (to >> shift) << shift : to;
    }
    return true;
}

// A session as its sender shares it (in an m.room_key event), in base64: 229 bytes, signed.
// Nothing if it isn't one or the signature is wrong.
[[nodiscard]] inline std::optional<Session> shared(std::string_view base64_key) {
    const auto raw = unbase64(base64_key);
    if (!raw || raw->size() != 229 || (*raw)[0] != 0x02) return std::nullopt;
    const uint8_t* p = raw->data();
    if (!detail::signedBy(p + 133, p, 165, p + 165)) return std::nullopt;
    Session s;
    s.index = static_cast<uint32_t>(p[1]) << 24 | static_cast<uint32_t>(p[2]) << 16 | static_cast<uint32_t>(p[3]) << 8 | p[4];
    std::memcpy(s.ratchet.data(), p + 5, 128);
    std::memcpy(s.signs.data(), p + 133, 32);
    s.proven = true;
    return s;
}
// A session as another device passes it on, or a backup keeps it: 165 bytes, unsigned.
// Whose it is isn't proven until a message signed with its key has been read.
[[nodiscard]] inline std::optional<Session> exported(std::string_view base64_key) {
    const auto raw = unbase64(base64_key);
    if (!raw || raw->size() != 165 || (*raw)[0] != 0x01) return std::nullopt;
    const uint8_t* p = raw->data();
    Session s;
    s.index = static_cast<uint32_t>(p[1]) << 24 | static_cast<uint32_t>(p[2]) << 16 | static_cast<uint32_t>(p[3]) << 8 | p[4];
    std::memcpy(s.ratchet.data(), p + 5, 128);
    std::memcpy(s.signs.data(), p + 133, 32);
    return s;
}
// The session from message `from` on, to pass on or keep. Nothing if that's behind it.
[[nodiscard]] inline std::optional<std::string> exportOf(const Session& s, uint32_t from) {
    Session at = s;
    if (!advance(at, from)) return std::nullopt;
    uint8_t out[165];
    out[0] = 0x01;
    out[1] = static_cast<uint8_t>(at.index >> 24); out[2] = static_cast<uint8_t>(at.index >> 16);
    out[3] = static_cast<uint8_t>(at.index >> 8);  out[4] = static_cast<uint8_t>(at.index);
    std::memcpy(out + 5, at.ratchet.data(), 128);
    std::memcpy(out + 133, at.signs.data(), 32);
    std::string text = base64(out, sizeof out);
    OPENSSL_cleanse(out, sizeof out);
    return text;
}

struct Opened {
    enum What {
        Read,          // `text` is the message, number `index` of its session
        NotOne,        // not a Megolm message we know
        BadSignature,  // not signed by the session's sender
        TooOld,        // from before this session was shared with us
        BadCode,       // not written with this session (or changed on the way)
    } what = NotOne;
    uint32_t index = 0;
    std::string text;
};
// A message of the session (the `ciphertext` of an m.room.encrypted event), read.
// `s` is left where it is: messages come in any order. Once one is read, `s.proven` is true.
// (The same index read twice is a replay: for the caller to notice, it knows the events.)
[[nodiscard]] inline Opened open(Session& s, std::string_view base64_message) {
    Opened o;
    const auto raw = unbase64(base64_message);
    if (!raw || raw->size() < 1 + 8 + 64 || (*raw)[0] != 0x03) return o;
    const uint8_t* p = raw->data();
    const size_t body = raw->size() - 64 - 8;   // (the version and the fields)

    uint64_t index = 0;
    const uint8_t* cipher = nullptr;
    size_t cipher_n = 0;
    bool has_index = false;
    for (const uint8_t* at = p + 1, *end = p + body; at < end;) {
        uint64_t tag, v;
        if (!detail::number(at, end, tag)) return o;
        if ((tag & 7) == 0) {
            if (!detail::number(at, end, v)) return o;
            if (tag == 0x08) { if (v > 0xFFFFFFFFull) return o; index = v; has_index = true; }
        } else if ((tag & 7) == 2) {
            if (!detail::number(at, end, v) || v > static_cast<uint64_t>(end - at)) return o;
            if (tag == 0x12) { cipher = at; cipher_n = static_cast<size_t>(v); }
            at += v;
        } else return o;
    }
    if (!has_index || !cipher) return o;
    o.index = static_cast<uint32_t>(index);

    if (!detail::signedBy(s.signs.data(), p, body + 8, p + body + 8)) { o.what = Opened::BadSignature; return o; }
    Session at = s;
    if (!advance(at, o.index)) { o.what = Opened::TooOld; return o; }
    uint8_t keys[80];
    detail::hkdf(at.ratchet.data(), at.ratchet.size(), "MEGOLM_KEYS", keys, sizeof keys);
    const detail::Part code = detail::hmac(keys + 32, 32, p, body);
    std::optional<std::string> text;
    if (CRYPTO_memcmp(code.data(), p + body, 8) == 0) text = detail::aesCbcOpened(keys, keys + 64, cipher, cipher_n);
    OPENSSL_cleanse(keys, sizeof keys);
    if (!text) { o.what = Opened::BadCode; return o; }
    s.proven = true;
    o.what = Opened::Read;
    o.text = std::move(*text);
    return o;
}


// ── The writing side ───────────────────────────────────────────────────────────────

namespace detail {
inline bool sign(const uint8_t* seed32, const uint8_t* data, size_t n, uint8_t* signature64) {
    EVP_PKEY* k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed32, 32);
    if (!k) return false;
    EVP_MD_CTX* c = EVP_MD_CTX_new();
    size_t len = 64;
    const bool ok = c && EVP_DigestSignInit(c, nullptr, nullptr, nullptr, k) == 1 && EVP_DigestSign(c, signature64, &len, data, n) == 1 && len == 64;
    EVP_MD_CTX_free(c);
    EVP_PKEY_free(k);
    return ok;
}
inline void putNumber(Bytes& out, uint64_t v) {
    while (v >= 0x80) { out.push_back(static_cast<uint8_t>(v | 0x80)); v >>= 7; }
    out.push_back(static_cast<uint8_t>(v));
}
}  // namespace detail

// Our own session for a room: what we write with, and share with the room's devices.
class Sender {
public:
    static constexpr size_t kRandom = 160;

    // From 160 random bytes (the caller's, from the system): the ratchet, and the key that signs.
    [[nodiscard]] static std::optional<Sender> from(const uint8_t* random, size_t n) {
        if (n < kRandom) return std::nullopt;
        Sender s;
        std::memcpy(s.at_.ratchet.data(), random, 128);
        std::memcpy(s.seed_.data(), random + 128, 32);
        EVP_PKEY* k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, s.seed_.data(), 32);
        size_t len = 32;
        const bool ok = k && EVP_PKEY_get_raw_public_key(k, s.at_.signs.data(), &len) == 1 && len == 32;
        EVP_PKEY_free(k);
        if (!ok) return std::nullopt;
        s.at_.proven = true;
        return s;
    }
    ~Sender() { OPENSSL_cleanse(seed_.data(), seed_.size()); }
    Sender(const Sender&) = default;
    Sender& operator=(const Sender&) = default;

    [[nodiscard]] std::string id() const { return at_.id(); }
    void pack(Bytes& out) const { at_.pack(out); packed::put(out, seed_.data(), 32); }
    [[nodiscard]] static std::optional<Sender> unpack(packed::In& in) {
        const auto at = Session::unpack(in);
        Sender s;
        in.take(s.seed_.data(), 32);
        if (!at || !in.ok) return std::nullopt;
        s.at_ = *at;
        // (The key that signs must be the one the session is named by: else what's kept isn't whole.)
        std::array<uint8_t, 32> pub{};
        EVP_PKEY* k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, s.seed_.data(), 32);
        size_t len = 32;
        const bool ok = k && EVP_PKEY_get_raw_public_key(k, pub.data(), &len) == 1 && len == 32 && pub == s.at_.signs;
        EVP_PKEY_free(k);
        if (!ok) return std::nullopt;
        return s;
    }
    [[nodiscard]] uint32_t index() const { return at_.index; }   // the next message's number

    // The session from where it is now, to share (the session_key of an m.room_key event):
    // whoever gets it reads what's written from now on. Empty if it couldn't be signed.
    [[nodiscard]] std::string key() const {
        uint8_t out[229];
        out[0] = 0x02;
        out[1] = static_cast<uint8_t>(at_.index >> 24); out[2] = static_cast<uint8_t>(at_.index >> 16);
        out[3] = static_cast<uint8_t>(at_.index >> 8);  out[4] = static_cast<uint8_t>(at_.index);
        std::memcpy(out + 5, at_.ratchet.data(), 128);
        std::memcpy(out + 133, at_.signs.data(), 32);
        std::string text;
        if (detail::sign(seed_.data(), out, 165, out + 165)) text = base64(out, sizeof out);
        OPENSSL_cleanse(out, sizeof out);
        return text;
    }
    // A message written: the ciphertext of an m.room.encrypted event; the session moves one on.
    // Empty if it couldn't be (nothing moves then), or the session is worn out (2^32 messages).
    [[nodiscard]] std::string write(std::string_view text) {
        if (at_.index == 0xFFFFFFFFu || text.size() > (1u << 28)) return {};
        uint8_t keys[80];
        detail::hkdf(at_.ratchet.data(), at_.ratchet.size(), "MEGOLM_KEYS", keys, sizeof keys);
        Bytes cipher(text.size() + 16);
        int a = 0, b = 0;
        EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
        bool ok = c && EVP_EncryptInit_ex(c, EVP_aes_256_cbc(), nullptr, keys, keys + 64) == 1 &&
                  EVP_EncryptUpdate(c, cipher.data(), &a, reinterpret_cast<const uint8_t*>(text.data()), static_cast<int>(text.size())) == 1 &&
                  EVP_EncryptFinal_ex(c, cipher.data() + a, &b) == 1;
        EVP_CIPHER_CTX_free(c);
        Bytes m;
        if (ok) {
            cipher.resize(static_cast<size_t>(a + b));
            m.push_back(0x03);
            m.push_back(0x08); detail::putNumber(m, at_.index);
            m.push_back(0x12); detail::putNumber(m, cipher.size());
            m.insert(m.end(), cipher.begin(), cipher.end());
            const detail::Part code = detail::hmac(keys + 32, 32, m.data(), m.size());
            m.insert(m.end(), code.begin(), code.begin() + 8);
            const size_t signed_n = m.size();
            m.resize(signed_n + 64);
            ok = detail::sign(seed_.data(), m.data(), signed_n, m.data() + signed_n);
        }
        OPENSSL_cleanse(keys, sizeof keys);
        if (!ok) return {};
        step(at_);
        return base64(m.data(), m.size());
    }

private:
    Sender() = default;
    Session at_;
    std::array<uint8_t, 32> seed_{};
};

}  // namespace chat::megolm
