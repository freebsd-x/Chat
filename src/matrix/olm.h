#pragma once
// Olm: the cipher between two devices, which carries a room's session keys from one to
// the other. Each message has a key of its own; every reply turns the ratchet, so keys
// learned once say nothing of what came before or comes after a turn. Written from the
// description of the algorithm (matrix-org/olm, docs/olm.md), on libcrypto.
//
// A message that isn't right changes nothing: all is worked out aside and kept only
// once its code has been found right.

#include "keys.h"

#include <openssl/sha.h>

namespace chat::olm {

using keys::detail::Key;
using megolm::Bytes;
using megolm::base64;
using megolm::unbase64;

namespace detail {
using megolm::detail::hmac;

// HKDF-SHA-256 (RFC 5869); no salt is 32 zeros.
inline void hkdf(const uint8_t* salt32, const uint8_t* ikm, size_t ikm_n, std::string_view info, uint8_t* out, size_t out_n) {
    const Key zeros{};
    const Key prk = hmac(salt32 ? salt32 : zeros.data(), 32, ikm, ikm_n);
    Bytes block;
    Key t{};
    size_t done = 0;
    for (uint8_t i = 1; done < out_n; ++i) {
        block.assign(t.begin(), i == 1 ? t.begin() : t.end());
        block.insert(block.end(), info.begin(), info.end());
        block.push_back(i);
        t = hmac(prk.data(), 32, block.data(), block.size());
        const size_t take = std::min(out_n - done, t.size());
        std::memcpy(out + done, t.data(), take);
        done += take;
    }
}
inline bool aesCbc(const uint8_t* key32, const uint8_t* iv16, std::string_view text, Bytes& out) {
    out.assign(text.size() + 16, 0);
    int a = 0, b = 0;
    EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
    const bool ok = c && EVP_EncryptInit_ex(c, EVP_aes_256_cbc(), nullptr, key32, iv16) == 1 &&
                    EVP_EncryptUpdate(c, out.data(), &a, reinterpret_cast<const uint8_t*>(text.data()), static_cast<int>(text.size())) == 1 &&
                    EVP_EncryptFinal_ex(c, out.data() + a, &b) == 1;
    EVP_CIPHER_CTX_free(c);
    out.resize(ok ? static_cast<size_t>(a + b) : 0);
    return ok;
}
inline void putField(Bytes& out, uint8_t tag, const uint8_t* p, size_t n) {
    out.push_back(tag);
    megolm::detail::putNumber(out, n);
    out.insert(out.end(), p, p + n);
}
// A chain's key gives one message's key, and the chain's next.
inline Key messageKey(const Key& chain) { const uint8_t one = 1; return hmac(chain.data(), 32, &one, 1); }
inline Key nextChain(const Key& chain) { const uint8_t two = 2; return hmac(chain.data(), 32, &two, 1); }

// The fields of a message: each tag once at most, texts by where they lie.
struct Field { const uint8_t* p = nullptr; size_t n = 0; uint64_t number = 0; bool there = false; };
inline bool fields(const uint8_t* at, const uint8_t* end, Field* by_tag /* [5]: tags 0x0A 0x12 0x1A 0x22, and 0x10 */) {
    while (at < end) {
        uint64_t tag, v;
        if (!megolm::detail::number(at, end, tag)) return false;
        Field* f = tag == 0x0A ? &by_tag[0] : tag == 0x12 ? &by_tag[1] : tag == 0x1A ? &by_tag[2] : tag == 0x22 ? &by_tag[3] : tag == 0x10 ? &by_tag[4] : nullptr;
        if ((tag & 7) == 0) {
            if (!megolm::detail::number(at, end, v)) return false;
            if (f) { f->number = v; f->there = true; }
        } else if ((tag & 7) == 2) {
            if (!megolm::detail::number(at, end, v) || v > static_cast<uint64_t>(end - at)) return false;
            if (f) { f->p = at; f->n = static_cast<size_t>(v); f->there = true; }
            at += v;
        } else return false;
    }
    return true;
}
}  // namespace detail

// What begins a conversation, as it comes in (a message of type 0), taken apart.
struct PreKey {
    Key one_time{}, base{}, identity{};   // our one-time key they took; their key for this once; who they say they are
    Bytes message;                        // the first message itself
};
[[nodiscard]] inline std::optional<PreKey> preKey(std::string_view body_base64) {
    const auto raw = unbase64(body_base64);
    if (!raw || raw->size() < 2 || (*raw)[0] != 0x03) return std::nullopt;
    detail::Field f[5];
    if (!detail::fields(raw->data() + 1, raw->data() + raw->size(), f)) return std::nullopt;
    if (!f[0].p || f[0].n != 32 || !f[1].p || f[1].n != 32 || !f[2].p || f[2].n != 32 || !f[3].p || f[3].n == 0) return std::nullopt;
    PreKey k;
    std::memcpy(k.one_time.data(), f[0].p, 32);
    std::memcpy(k.base.data(), f[1].p, 32);
    std::memcpy(k.identity.data(), f[2].p, 32);
    k.message.assign(f[3].p, f[3].p + f[3].n);
    return k;
}

struct Written {
    int type = -1;      // 0: with what begins the conversation (until they've answered); 1: a message alone. -1: it couldn't be written
    std::string body;   // base64
};

class Session {
public:
    static constexpr size_t kRandomToBegin = 64;   // for outbound()
    static constexpr size_t kRandomToWrite = 32;   // for write()
    static constexpr uint64_t kMostSkipped = 2000; // a message this far ahead of the last isn't believed
    static constexpr size_t kSkippedKept = 40;
    static constexpr size_t kChainsKept = 5;

    // We begin: with their identity key and a one-time key of theirs the server handed out
    // (both checked, keys.h), and 64 random bytes.
    [[nodiscard]] static std::optional<Session> outbound(const keys::Account& ours, const Key& their_identity, const Key& their_one_time, const uint8_t* random, size_t n) {
        if (n < kRandomToBegin) return std::nullopt;
        Session s;
        Key base_priv{}, ratchet_priv{};
        std::memcpy(base_priv.data(), random, 32);
        std::memcpy(ratchet_priv.data(), random + 32, 32);
        const auto me = unbase64(ours.identity());
        uint8_t secret[96];
        Key part{};
        bool ok = me && me->size() == 32 && keys::detail::curvePublic(base_priv, s.base_) && keys::detail::curvePublic(ratchet_priv, s.send_.pub);
        ok = ok && keys::agreed(ours.identityPrivate(), their_one_time, part); std::memcpy(secret, part.data(), 32);
        ok = ok && keys::agreed(base_priv, their_identity, part);            std::memcpy(secret + 32, part.data(), 32);
        ok = ok && keys::agreed(base_priv, their_one_time, part);            std::memcpy(secret + 64, part.data(), 32);
        if (ok) {
            s.begin(secret);
            std::memcpy(s.alice_.data(), me->data(), 32);
            s.one_time_ = their_one_time;
            s.send_.priv = ratchet_priv;
            s.send_.chain = s.first_chain_;
            s.send_.there = true;
            s.we_began_ = true;
        }
        OPENSSL_cleanse(secret, sizeof secret);
        OPENSSL_cleanse(part.data(), 32);
        OPENSSL_cleanse(base_priv.data(), 32);
        OPENSSL_cleanse(ratchet_priv.data(), 32);
        OPENSSL_cleanse(s.first_chain_.data(), 32);
        if (!ok) return std::nullopt;
        return s;
    }
    // They began: from the first message of theirs (type 0), which is read with it: `text`.
    // Nothing if it wasn't for us, names another sender than the event did (`their_identity`),
    // or isn't right. The caller then marks the one-time key used (keys::Account::used).
    [[nodiscard]] static std::optional<Session> inbound(const keys::Account& ours, const Key& their_identity, std::string_view body_base64, std::string& text) {
        const auto k = preKey(body_base64);
        if (!k || CRYPTO_memcmp(k->identity.data(), their_identity.data(), 32) != 0) return std::nullopt;
        const auto one_time_priv = ours.oneTimePrivate(base64(k->one_time.data(), 32));
        if (!one_time_priv) return std::nullopt;
        Session s;
        uint8_t secret[96];
        Key part{};
        bool ok = keys::agreed(*one_time_priv, k->identity, part);            std::memcpy(secret, part.data(), 32);
        ok = ok && keys::agreed(ours.identityPrivate(), k->base, part);       std::memcpy(secret + 32, part.data(), 32);
        ok = ok && keys::agreed(*one_time_priv, k->base, part);               std::memcpy(secret + 64, part.data(), 32);
        std::optional<std::string> read;
        if (ok) {
            s.begin(secret);
            s.alice_ = k->identity;
            s.base_ = k->base;
            s.one_time_ = k->one_time;
            // Their first chain is the one the shared secret gives; its ratchet key is in the message.
            detail::Field f[5];
            if (k->message.size() > 9 && k->message[0] == 0x03 && detail::fields(k->message.data() + 1, k->message.data() + k->message.size() - 8, f) && f[0].p && f[0].n == 32) {
                Receiving r;
                std::memcpy(r.theirs.data(), f[0].p, 32);
                r.chain = s.first_chain_;
                s.receive_.push_back(r);
                read = s.openMessage(k->message.data(), k->message.size());
            }
        }
        OPENSSL_cleanse(secret, sizeof secret);
        OPENSSL_cleanse(part.data(), 32);
        OPENSSL_cleanse(s.first_chain_.data(), 32);
        if (!read) return std::nullopt;
        text = std::move(*read);
        return s;
    }
    ~Session() {
        OPENSSL_cleanse(root_.data(), 32);
        OPENSSL_cleanse(send_.priv.data(), 32);
        OPENSSL_cleanse(send_.chain.data(), 32);
        for (auto& r : receive_) OPENSSL_cleanse(r.chain.data(), 32);
        for (auto& k : skipped_) OPENSSL_cleanse(k.key.data(), 32);
    }
    Session(const Session&) = default;
    Session& operator=(const Session&) = default;

    void pack(Bytes& out) const {
        using namespace megolm::packed;
        put(out, root_.data(), 32);
        put(out, alice_.data(), 32);
        put(out, base_.data(), 32);
        put(out, one_time_.data(), 32);
        put8(out, we_began_);
        put8(out, heard_);
        put8(out, send_.there);
        if (send_.there) { put(out, send_.priv.data(), 32); put(out, send_.chain.data(), 32); put32(out, send_.index); }
        put32(out, static_cast<uint32_t>(receive_.size()));
        for (const auto& r : receive_) { put(out, r.theirs.data(), 32); put(out, r.chain.data(), 32); put32(out, r.index); }
        put32(out, static_cast<uint32_t>(skipped_.size()));
        for (const auto& k : skipped_) { put(out, k.theirs.data(), 32); put(out, k.key.data(), 32); put32(out, k.index); }
    }
    [[nodiscard]] static std::optional<Session> unpack(megolm::packed::In& in) {
        Session s;
        in.take(s.root_.data(), 32);
        in.take(s.alice_.data(), 32);
        in.take(s.base_.data(), 32);
        in.take(s.one_time_.data(), 32);
        s.we_began_ = in.flag();
        s.heard_ = in.flag();
        s.send_.there = in.flag();
        if (s.send_.there) {
            in.take(s.send_.priv.data(), 32);
            in.take(s.send_.chain.data(), 32);
            s.send_.index = in.u32();
            if (!in.ok || !keys::detail::curvePublic(s.send_.priv, s.send_.pub)) return std::nullopt;
        }
        const uint32_t chains = in.u32();
        if (!in.ok || chains > kChainsKept) return std::nullopt;
        for (uint32_t i = 0; i < chains; ++i) { Receiving r; in.take(r.theirs.data(), 32); in.take(r.chain.data(), 32); r.index = in.u32(); s.receive_.push_back(r); }
        const uint32_t skipped = in.u32();
        if (!in.ok || skipped > kSkippedKept) return std::nullopt;
        for (uint32_t i = 0; i < skipped; ++i) { Skipped k; in.take(k.theirs.data(), 32); in.take(k.key.data(), 32); k.index = in.u32(); s.skipped_.push_back(k); }
        // (One that can neither write nor read isn't a session.)
        if (!in.ok || (!s.send_.there && s.receive_.empty())) return std::nullopt;
        return s;
    }

    // The session's name: the same at both ends.
    [[nodiscard]] std::string id() const {
        uint8_t all[96], hash[32];
        std::memcpy(all, alice_.data(), 32);
        std::memcpy(all + 32, base_.data(), 32);
        std::memcpy(all + 64, one_time_.data(), 32);
        SHA256(all, sizeof all, hash);
        return base64(hash, 32);
    }
    // Whether a type 0 message belongs to this session (else it begins another).
    [[nodiscard]] bool isOf(const PreKey& k) const {
        return CRYPTO_memcmp(k.identity.data(), alice_.data(), 32) == 0 && CRYPTO_memcmp(k.base.data(), base_.data(), 32) == 0 && CRYPTO_memcmp(k.one_time.data(), one_time_.data(), 32) == 0;
    }
    [[nodiscard]] bool heardFromThem() const { return heard_; }

    // A message written. `random`: 32 bytes, used when the ratchet turns (our first after one of theirs).
    [[nodiscard]] Written write(std::string_view text, const uint8_t* random, size_t n) {
        Written w;
        if (n < kRandomToWrite || text.size() > (1u << 28)) return w;
        Sending send = send_;
        Key root = root_;
        if (!send.there) {
            // The ratchet turns: a new key of ours against their latest.
            if (receive_.empty()) return w;
            std::memcpy(send.priv.data(), random, 32);
            if (!keys::detail::curvePublic(send.priv, send.pub) || !turn(root, send.priv, receive_.back().theirs, send.chain)) return w;
            send.index = 0;
            send.there = true;
        }
        if (send.index == 0xFFFFFFFFu) return w;
        Key mk = detail::messageKey(send.chain);
        uint8_t keys80[80];
        detail::hkdf(nullptr, mk.data(), 32, "OLM_KEYS", keys80, sizeof keys80);
        Bytes cipher, m;
        const bool ok = detail::aesCbc(keys80, keys80 + 64, text, cipher);
        if (ok) {
            m.push_back(0x03);
            detail::putField(m, 0x0A, send.pub.data(), 32);
            m.push_back(0x10); megolm::detail::putNumber(m, send.index);
            detail::putField(m, 0x22, cipher.data(), cipher.size());
            const Key code = detail::hmac(keys80 + 32, 32, m.data(), m.size());
            m.insert(m.end(), code.begin(), code.begin() + 8);
        }
        OPENSSL_cleanse(keys80, sizeof keys80);
        OPENSSL_cleanse(mk.data(), 32);
        if (!ok) return w;
        send.chain = detail::nextChain(send.chain);
        ++send.index;
        send_ = send;
        root_ = root;
        if (we_began_ && !heard_) {
            // Until they've answered they may not have our beginning: it goes with every message.
            Bytes pre;
            pre.push_back(0x03);
            detail::putField(pre, 0x0A, one_time_.data(), 32);
            detail::putField(pre, 0x12, base_.data(), 32);
            detail::putField(pre, 0x1A, alice_.data(), 32);
            detail::putField(pre, 0x22, m.data(), m.size());
            w.type = 0;
            w.body = base64(pre.data(), pre.size());
        } else {
            w.type = 1;
            w.body = base64(m.data(), m.size());
        }
        return w;
    }

    // A message of theirs, read. Nothing (and nothing changed) if it isn't of this session, isn't
    // right, or was read before: a message's key is thrown away once it's used.
    [[nodiscard]] std::optional<std::string> open(int type, std::string_view body_base64) {
        if (type == 0) {
            const auto k = preKey(body_base64);
            if (!k || !isOf(*k)) return std::nullopt;
            return openMessage(k->message.data(), k->message.size());
        }
        if (type != 1) return std::nullopt;
        const auto raw = unbase64(body_base64);
        if (!raw) return std::nullopt;
        return openMessage(raw->data(), raw->size());
    }

private:
    Session() = default;
    struct Sending { Key priv{}, pub{}, chain{}; uint32_t index = 0; bool there = false; };
    struct Receiving { Key theirs{}, chain{}; uint32_t index = 0; };
    struct Skipped { Key theirs{}, key{}; uint32_t index = 0; };

    Key root_{}, first_chain_{};
    Key alice_{}, base_{}, one_time_{};   // who began, their key for it, and the one-time key taken
    Sending send_;
    std::vector<Receiving> receive_;      // the newest last
    std::deque<Skipped> skipped_;         // keys of messages not here yet
    bool we_began_ = false, heard_ = false;

    void begin(const uint8_t* secret96) {
        uint8_t out[64];
        detail::hkdf(nullptr, secret96, 96, "OLM_ROOT", out, sizeof out);
        std::memcpy(root_.data(), out, 32);
        std::memcpy(first_chain_.data(), out + 32, 32);
        OPENSSL_cleanse(out, sizeof out);
    }
    // A turn of the ratchet: the root and a new chain, from a key of ours and one of theirs.
    [[nodiscard]] static bool turn(Key& root, const Key& ours, const Key& theirs, Key& chain) {
        Key secret{};
        if (!keys::agreed(ours, theirs, secret)) return false;
        uint8_t out[64];
        detail::hkdf(root.data(), secret.data(), 32, "OLM_RATCHET", out, sizeof out);
        std::memcpy(root.data(), out, 32);
        std::memcpy(chain.data(), out + 32, 32);
        OPENSSL_cleanse(out, sizeof out);
        OPENSSL_cleanse(secret.data(), 32);
        return true;
    }
    // The text, if `key` is the message's: its code first, then the cipher.
    [[nodiscard]] static std::optional<std::string> withKey(const Key& key, const uint8_t* m, size_t body, const detail::Field& cipher) {
        uint8_t keys80[80];
        detail::hkdf(nullptr, key.data(), 32, "OLM_KEYS", keys80, sizeof keys80);
        const Key code = detail::hmac(keys80 + 32, 32, m, body);
        std::optional<std::string> text;
        if (CRYPTO_memcmp(code.data(), m + body, 8) == 0) text = megolm::detail::aesCbcOpened(keys80, keys80 + 64, cipher.p, cipher.n);
        OPENSSL_cleanse(keys80, sizeof keys80);
        return text;
    }
    [[nodiscard]] std::optional<std::string> openMessage(const uint8_t* m, size_t n) {
        if (n < 1 + 8 || m[0] != 0x03) return std::nullopt;
        const size_t body = n - 8;
        detail::Field f[5];
        if (!detail::fields(m + 1, m + body, f)) return std::nullopt;
        const detail::Field& ratchet = f[0], &cipher = f[3], &counter = f[4];
        if (!ratchet.p || ratchet.n != 32 || !cipher.p || !counter.there || counter.number > 0xFFFFFFFFull) return std::nullopt;
        const uint32_t index = static_cast<uint32_t>(counter.number);

        size_t which = receive_.size();
        for (size_t i = 0; i < receive_.size(); ++i) if (CRYPTO_memcmp(receive_[i].theirs.data(), ratchet.p, 32) == 0) which = i;

        if (which < receive_.size() && index < receive_[which].index) {
            // One that was passed over: its key was kept, for this once.
            for (auto it = skipped_.begin(); it != skipped_.end(); ++it) {
                if (it->index != index || CRYPTO_memcmp(it->theirs.data(), ratchet.p, 32) != 0) continue;
                auto text = withKey(it->key, m, body, cipher);
                if (text) { OPENSSL_cleanse(it->key.data(), 32); skipped_.erase(it); heard_ = true; }
                return text;
            }
            return std::nullopt;
        }

        Receiving chain;
        Key root = root_;
        if (which < receive_.size()) chain = receive_[which];
        else {
            // A key of theirs we haven't seen: they turned the ratchet, against our last key.
            if (!send_.there) return std::nullopt;
            std::memcpy(chain.theirs.data(), ratchet.p, 32);
            if (!turn(root, send_.priv, chain.theirs, chain.chain)) return std::nullopt;
        }
        if (index - chain.index > kMostSkipped) return std::nullopt;
        std::vector<Skipped> passed;
        while (chain.index < index) {
            Skipped k;
            k.theirs = chain.theirs;
            k.index = chain.index;
            k.key = detail::messageKey(chain.chain);
            passed.push_back(k);
            chain.chain = detail::nextChain(chain.chain);
            ++chain.index;
        }
        Key mk = detail::messageKey(chain.chain);
        auto text = withKey(mk, m, body, cipher);
        OPENSSL_cleanse(mk.data(), 32);
        if (!text) {
            for (auto& k : passed) OPENSSL_cleanse(k.key.data(), 32);
            return std::nullopt;
        }
        chain.chain = detail::nextChain(chain.chain);
        ++chain.index;
        if (which < receive_.size()) receive_[which] = chain;
        else {
            receive_.push_back(chain);
            if (receive_.size() > kChainsKept) receive_.erase(receive_.begin());
            root_ = root;
            // Our next message turns it again, with a new key of ours.
            OPENSSL_cleanse(send_.priv.data(), 32);
            send_ = Sending{};
        }
        for (const auto& k : passed) skipped_.push_back(k);
        while (skipped_.size() > kSkippedKept) { OPENSSL_cleanse(skipped_.front().key.data(), 32); skipped_.pop_front(); }
        heard_ = true;
        return text;
    }
};

}  // namespace chat::olm
