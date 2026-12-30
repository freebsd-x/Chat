#include "matrix/attached.h"

#include <gtest/gtest.h>

using namespace chat;

static megolm::Bytes pattern(size_t n, uint8_t salt) { megolm::Bytes b(n); for (size_t i = 0; i < n; ++i) b[i] = static_cast<uint8_t>(i * 31 + salt + i / 251); return b; }

TEST(Attached, AFileComesBackAsItWas) {
    for (const size_t n : {size_t{0}, size_t{1}, size_t{15}, size_t{16}, size_t{17}, size_t{100000}}) {
        const megolm::Bytes file = pattern(n, 3), random = pattern(40, 9);
        const auto s = attached::seal(file.data(), file.size(), random.data(), random.size());
        ASSERT_TRUE(s) << n;
        EXPECT_EQ(s->bytes.size(), n);
        if (n >= 16) EXPECT_NE(s->bytes, file);
        // (Through text, as it travels in the message.)
        json::Value info;
        ASSERT_TRUE(json::read(json::text(s->file), info));
        const auto back = attached::open(s->bytes.data(), s->bytes.size(), info);
        ASSERT_TRUE(back) << n;
        EXPECT_EQ(*back, file) << n;
    }
}

// AES-256 in counter mode as the standard has it (NIST SP 800-38A, F.5.5), through our own way in:
// the key and counter block given as a message would give them.
TEST(Attached, TheStandardsExample) {
    const auto hex = [](const char* h) { megolm::Bytes b; for (; h[0] && h[1]; h += 2) b.push_back(static_cast<uint8_t>(std::stoi(std::string(h, 2), nullptr, 16))); return b; };
    const megolm::Bytes key = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"), iv = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    const megolm::Bytes plain = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"), cipher = hex("601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5");
    uint8_t hash[32];
    SHA256(cipher.data(), cipher.size(), hash);
    json::Value file = json::Value::object();
    file.set("v", json::Value::of("v2")).set("iv", json::Value::of(megolm::base64(iv.data(), 16)))
        .set("key", json::Value::object().set("kty", json::Value::of("oct")).set("alg", json::Value::of("A256CTR")).set("k", json::Value::of(attached::webBase64(key.data(), 32))))
        .set("hashes", json::Value::object().set("sha256", json::Value::of(megolm::base64(hash, 32))));
    const auto back = attached::open(cipher.data(), cipher.size(), file);
    ASSERT_TRUE(back);
    EXPECT_EQ(*back, plain);
}

TEST(Attached, WhatTheServerChangedIsntOpened) {
    const megolm::Bytes file = pattern(5000, 1), random = pattern(40, 2);
    const auto s = attached::seal(file.data(), file.size(), random.data(), random.size());
    ASSERT_TRUE(s);
    for (const size_t i : {size_t{0}, size_t{2500}, size_t{4999}}) {
        megolm::Bytes b = s->bytes;
        b[i] ^= 1;
        EXPECT_FALSE(attached::open(b.data(), b.size(), s->file)) << i;
    }
    EXPECT_FALSE(attached::open(s->bytes.data(), s->bytes.size() - 1, s->file));
    // A message that doesn't say how, or says another way.
    for (const char* without : {"v", "key", "iv", "hashes"}) {
        json::Value f = json::Value::object();
        for (const auto& [name, v] : s->file.members) if (name != without) f.set(name, v);
        EXPECT_FALSE(attached::open(s->bytes.data(), s->bytes.size(), f)) << without;
    }
    json::Value other = s->file;
    other.set("v", json::Value::of("v1"));
    EXPECT_FALSE(attached::open(s->bytes.data(), s->bytes.size(), other));
    other = s->file;
    other.set("iv", json::Value::of("AAAA"));
    EXPECT_FALSE(attached::open(s->bytes.data(), s->bytes.size(), other));
    EXPECT_FALSE(attached::seal(file.data(), file.size(), random.data(), 39));
    // Two files, two keys: the same file twice isn't the same upload twice.
    const megolm::Bytes random2 = pattern(40, 77);
    EXPECT_NE(attached::seal(file.data(), file.size(), random2.data(), 40)->bytes, s->bytes);
    // The message's key is in the web's letters, the counter's top bit is clear.
    EXPECT_EQ(s->file["key"]["k"].str().find_first_of("+/="), std::string::npos);
    EXPECT_LT((*megolm::unbase64(s->file["iv"].str()))[0], 0x80);
    EXPECT_EQ(megolm::unbase64(s->file["iv"].str())->at(15), 0);
}
