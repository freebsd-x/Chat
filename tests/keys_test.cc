#include "matrix/keys.h"

#include <gtest/gtest.h>

using namespace chat;
using namespace chat::keys;

static std::string canon(const char* text) {
    json::Value v;
    EXPECT_TRUE(json::read(text, v)) << text;
    std::string out;
    return canonical(v, out) ? out : "(refused)";
}
static detail::Key hex(const char* h) {
    detail::Key k{};
    for (size_t i = 0; i < 32; ++i) k[i] = static_cast<uint8_t>(std::stoi(std::string(h + 2 * i, 2), nullptr, 16));
    return k;
}

// The examples of the Matrix specification's appendix "Canonical JSON".
TEST(Keys, TheSpecificationsCanonicalForms) {
    EXPECT_EQ(canon("{}"), "{}");
    EXPECT_EQ(canon(R"({"one": 1, "two": "Two"})"), R"({"one":1,"two":"Two"})");
    EXPECT_EQ(canon(R"({"b": "2", "a": "1"})"), R"({"a":"1","b":"2"})");
    EXPECT_EQ(canon(R"({"a": "日本語"})"), R"({"a":"日本語"})");
    EXPECT_EQ(canon(R"({"本": 2, "日": 1})"), R"({"日":1,"本":2})");
    EXPECT_EQ(canon(R"({"a": "\u65E5"})"), R"({"a":"日"})");
    EXPECT_EQ(canon(R"({"a": null})"), R"({"a":null})");
    EXPECT_EQ(canon(R"({"a": -0, "b": 1e10})"), R"({"a":0,"b":10000000000})");
    // And what it says can't be: fractions, numbers past 2^53.
    EXPECT_EQ(canon(R"({"a": 1.5})"), "(refused)");
    EXPECT_EQ(canon(R"({"a": 9007199254740992})"), "(refused)");
    EXPECT_EQ(canon(R"({"a": 9007199254740991, "b": -9007199254740991})"), R"({"a":9007199254740991,"b":-9007199254740991})");
    EXPECT_EQ(canon(R"({"a": 1e300})"), "(refused)");
    EXPECT_EQ(canon(R"(["\b\f\n\r\t\u0001\"\\/", {"z": [true, false], "y": {"b": 1, "a": 2}}])"), R"(["\b\f\n\r\t\u0001\"\\/",{"y":{"a":2,"b":1},"z":[true,false]}])");
}

// Its appendix "Cryptographic Test Vectors", JSON signing.
TEST(Keys, TheSpecificationsSignatures) {
    const auto seed = unbase64("YJDBA9Xnr2sVqXD9Vj7XVUnmFZcZrlw8Md7kMW+3XA1");
    ASSERT_TRUE(seed);
    ASSERT_EQ(seed->size(), 32u);
    megolm::Bytes random = *seed;
    random.resize(64, 7);
    const auto a = Account::from(random.data(), random.size());
    ASSERT_TRUE(a);
    json::Value empty = json::Value::object();
    ASSERT_TRUE(a->sign(empty, "domain", "ed25519:1"));
    EXPECT_EQ(empty["signatures"]["domain"]["ed25519:1"].str(), "K8280/U9SSy9IVtjBuVeLr+HpOB4BQFWbg+UZaADMtTdGYI7Geitb76LTrr5QV/7Xg4ahLwYGYZzuHGZKM5ZAQ");
    json::Value two;
    ASSERT_TRUE(json::read(R"({"two": "Two", "one": 1, "unsigned": {"age": 5}})", two));
    ASSERT_TRUE(a->sign(two, "domain", "ed25519:1"));
    EXPECT_EQ(two["signatures"]["domain"]["ed25519:1"].str(), "KqmLSbO39/Bzb0QIYE82zqLwsA+PDzYIpIRA2sRQ4sL53+sN6/fpNSoqE7BP7vBZhG6kYdD13EIMJpvhJI+6Bw") << "(what's unsigned isn't signed)";
    EXPECT_TRUE(signedBy(two, "domain", "ed25519:1", a->fingerprint()));
    // A second signature beside the first leaves the first right.
    ASSERT_TRUE(a->sign(two, "other", "ed25519:2"));
    EXPECT_TRUE(signedBy(two, "domain", "ed25519:1", a->fingerprint()));
    EXPECT_TRUE(signedBy(two, "other", "ed25519:2", a->fingerprint()));
    two.set("one", json::Value::of(int64_t{2}));
    EXPECT_FALSE(signedBy(two, "domain", "ed25519:1", a->fingerprint()));
    EXPECT_FALSE(signedBy(empty, "nobody", "ed25519:1", a->fingerprint()));
    EXPECT_FALSE(signedBy(empty, "domain", "ed25519:1", "short"));
}

// RFC 7748, 6.1.
TEST(Keys, TwoKeysAgreeAsTheRfcHasIt) {
    const auto alice = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const auto bob = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    detail::Key alice_pub, bob_pub, one, other;
    ASSERT_TRUE(detail::curvePublic(alice, alice_pub));
    ASSERT_TRUE(detail::curvePublic(bob, bob_pub));
    EXPECT_EQ(alice_pub, hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    EXPECT_EQ(bob_pub, hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
    ASSERT_TRUE(agreed(alice, bob_pub, one));
    ASSERT_TRUE(agreed(bob, alice_pub, other));
    EXPECT_EQ(one, other);
    EXPECT_EQ(one, hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"));
    const detail::Key nothing{};
    EXPECT_FALSE(agreed(alice, nothing, one)) << "a key that makes every secret zero";
}

static Account account(uint8_t salt) {
    uint8_t random[64];
    for (size_t i = 0; i < sizeof random; ++i) random[i] = static_cast<uint8_t>(i * 5 + salt);
    return *Account::from(random, sizeof random);
}

TEST(Keys, ADevicesKeysAreSignedAndChecked) {
    const Account a = account(1);
    const auto listed = a.deviceKeys("@anna:example.org", "PHONE");
    ASSERT_TRUE(listed);
    EXPECT_EQ((*listed)["keys"]["ed25519:PHONE"].str(), a.fingerprint());
    EXPECT_EQ((*listed)["keys"]["curve25519:PHONE"].str(), a.identity());
    // (As it comes back from a server: through text, with something added.)
    json::Value back;
    ASSERT_TRUE(json::read(json::text(*listed), back));
    back.set("unsigned", json::Value::object().set("device_display_name", json::Value::of("Anna's phone")));
    const auto d = checked(back, "@anna:example.org", "PHONE");
    ASSERT_TRUE(d);
    EXPECT_EQ(d->fingerprint, a.fingerprint());
    EXPECT_EQ(d->identity, a.identity());
    // Listed under another person or device than asked for.
    EXPECT_FALSE(checked(back, "@mallory:example.org", "PHONE"));
    EXPECT_FALSE(checked(back, "@anna:example.org", "LAPTOP"));
    // Its identity key swapped for somebody else's (what a dishonest server would do).
    json::Value swapped = back;
    json::Value keys = swapped["keys"];
    keys.set("curve25519:PHONE", json::Value::of(account(2).identity()));
    swapped.set("keys", keys);
    EXPECT_FALSE(checked(swapped, "@anna:example.org", "PHONE"));
    // Both keys swapped and signed anew by the other: it checks (it's a device signed by itself) —
    // but with another fingerprint, which is what the caller holds it to.
    const auto forged = account(2).deviceKeys("@anna:example.org", "PHONE");
    const auto f = checked(*forged, "@anna:example.org", "PHONE");
    ASSERT_TRUE(f);
    EXPECT_NE(f->fingerprint, d->fingerprint);
    // Without our ciphers, without keys, or not an object.
    json::Value plain = back;
    plain.set("algorithms", json::Value::array());
    EXPECT_FALSE(checked(plain, "@anna:example.org", "PHONE"));
    EXPECT_FALSE(checked(json::Value::of("x"), "@anna:example.org", "PHONE"));
    EXPECT_FALSE(checked(json::Value::object(), "", ""));
}

TEST(Keys, OneTimeKeysArePublishedOnceAndUsedOnce) {
    Account a = account(3);
    uint8_t random[32 * 5];
    for (size_t i = 0; i < sizeof random; ++i) random[i] = static_cast<uint8_t>(i * 11 + 1);
    EXPECT_FALSE(a.makeOneTime(random, 32 * 4, 5)) << "too little randomness";
    EXPECT_EQ(a.unpublished(), 0u);
    ASSERT_TRUE(a.makeOneTime(random, sizeof random, 5));
    const auto first = a.oneTimeToPublish("@anna:example.org", "PHONE");
    ASSERT_TRUE(first);
    ASSERT_EQ(first->members.size(), 5u);
    EXPECT_EQ(first->members[0].first, "signed_curve25519:AAAAAQ");
    const auto anna = checked(*a.deviceKeys("@anna:example.org", "PHONE"), "@anna:example.org", "PHONE");
    ASSERT_TRUE(anna);
    std::vector<std::string> pubs;
    for (const auto& [name, key] : first->members) {
        const auto k = claimed(key, *anna);
        ASSERT_TRUE(k) << name;
        pubs.push_back(key["key"].str());
        // The private half we hold fits the public one that's published.
        const auto priv = a.oneTimePrivate(pubs.back());
        ASSERT_TRUE(priv);
        detail::Key pub;
        ASSERT_TRUE(detail::curvePublic(*priv, pub));
        EXPECT_EQ(pub, *k);
    }
    // One somebody else signed isn't the device's.
    json::Value other = json::Value::object();
    other.set("key", json::Value::of(pubs[0]));
    ASSERT_TRUE(account(4).sign(other, "@anna:example.org", "ed25519:PHONE"));
    EXPECT_FALSE(claimed(other, *anna));
    a.published();
    EXPECT_EQ(a.oneTimeToPublish("@anna:example.org", "PHONE")->members.size(), 0u);
    a.used(pubs[2]);
    EXPECT_FALSE(a.oneTimePrivate(pubs[2])) << "used: gone";
    EXPECT_TRUE(a.oneTimePrivate(pubs[3]));
    EXPECT_FALSE(a.oneTimePrivate("nonsense"));
    // More than are kept: the oldest go; names never come twice.
    std::vector<uint8_t> much(32 * 100);
    for (size_t i = 0; i < much.size(); ++i) much[i] = static_cast<uint8_t>(i * 13 + i / 32);
    ASSERT_TRUE(a.makeOneTime(much.data(), much.size(), 100));
    EXPECT_EQ(a.unpublished(), 100u);
    EXPECT_FALSE(a.oneTimePrivate(pubs[0]));
    EXPECT_EQ(a.oneTimeToPublish("@anna:example.org", "PHONE")->members[0].first, "signed_curve25519:AAAABg");
}
