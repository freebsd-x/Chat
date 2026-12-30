#pragma once
// Pictures and files in encrypted rooms. A file isn't encrypted with the room's session:
// it gets a key of its own, is uploaded encrypted, and the key travels inside the
// (encrypted) message. AES-256 in counter mode, with a SHA-256 of what was uploaded, as
// Matrix has it for attachments ("v2"). On libcrypto.
//
// What comes down is checked against the hash in the message before it's decrypted: the
// server holds the file, and could have changed it.

#include "json.h"
#include "megolm.h"

#include <openssl/sha.h>

namespace chat::attached {

using megolm::Bytes;

inline std::string webBase64(const uint8_t* p, size_t n) {
    std::string s = megolm::base64(p, n);
    for (char& c : s) c = c == '+' ? '-' : c == '/' ? '_' : c;
    return s;
}
namespace detail {
inline bool ctr(const uint8_t* key32, const uint8_t* iv16, const uint8_t* in, size_t n, Bytes& out) {
    out.assign(n, 0);
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
    bool ok = c && EVP_EncryptInit_ex(c, EVP_aes_256_ctr(), nullptr, key32, iv16) == 1;
    // (In pieces: one call takes an int's worth.)
    for (size_t at = 0; ok && at < n;) {
        const size_t piece = std::min<size_t>(n - at, 1u << 30);
        int did = 0;
        ok = EVP_EncryptUpdate(c, out.data() + at, &did, in + at, static_cast<int>(piece)) == 1 && static_cast<size_t>(did) == piece;
        at += piece;
    }
    EVP_CIPHER_CTX_free(c);
    if (!ok) out.clear();
    return ok;
}
}  // namespace detail

struct Sealed {
    Bytes bytes;        // what's uploaded (as application/octet-stream)
    json::Value file;   // the message's "file", but for "url": that's set once the upload has an address
};
// A file made ready to upload, from 40 random bytes. Nothing if it couldn't be.
[[nodiscard]] inline std::optional<Sealed> seal(const uint8_t* data, size_t n, const uint8_t* random, size_t random_n) {
    if (random_n < 40) return std::nullopt;
    uint8_t iv[16] = {};
    std::memcpy(iv, random + 32, 8);
    iv[0] &= 0x7F;   // (the counter's top bit clear, as other programs expect: no overflow into it on any they run on)
    Sealed s;
    if (!detail::ctr(random, iv, data, n, s.bytes)) return std::nullopt;
    uint8_t hash[32];
    SHA256(s.bytes.data(), s.bytes.size(), hash);
    json::Value key = json::Value::object();
    key.set("kty", json::Value::of("oct")).set("alg", json::Value::of("A256CTR")).set("ext", json::Value::of(true))
       .set("key_ops", json::Value::array().add(json::Value::of("encrypt")).add(json::Value::of("decrypt")))
       .set("k", json::Value::of(webBase64(random, 32)));
    s.file = json::Value::object();
    s.file.set("v", json::Value::of("v2")).set("key", std::move(key)).set("iv", json::Value::of(megolm::base64(iv, 16)))
          .set("hashes", json::Value::object().set("sha256", json::Value::of(megolm::base64(hash, 32))));
    return s;
}
// What came down, opened with the message's "file". Nothing if it isn't what the sender uploaded,
// or the message doesn't say how to open it.
[[nodiscard]] inline std::optional<Bytes> open(const uint8_t* data, size_t n, const json::Value& file) {
    if (file["v"].str() != "v2" || file["key"]["alg"].str() != "A256CTR" || file["key"]["kty"].str() != "oct") return std::nullopt;
    auto key = megolm::unbase64(file["key"]["k"].str());
    const auto iv = megolm::unbase64(file["iv"].str());
    const auto wanted = megolm::unbase64(file["hashes"]["sha256"].str());
    if (!key || key->size() != 32 || !iv || iv->size() != 16 || !wanted || wanted->size() != 32) return std::nullopt;
    uint8_t hash[32];
    SHA256(data, n, hash);
    std::optional<Bytes> out;
    if (CRYPTO_memcmp(hash, wanted->data(), 32) == 0) {
        out.emplace();
        if (!detail::ctr(key->data(), iv->data(), data, n, *out)) out.reset();
    }
    OPENSSL_cleanse(key->data(), key->size());
    return out;
}

}  // namespace chat::attached
