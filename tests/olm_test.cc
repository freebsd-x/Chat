#include "matrix/olm.h"

#include <gtest/gtest.h>

using namespace chat;
using olm::Session;

namespace {
struct Random {
    uint32_t state;
    std::array<uint8_t, 3200> bytes{};
    const uint8_t* next(size_t n) {
        for (size_t i = 0; i < n; ++i) { state = state * 1664525u + 1013904223u; bytes[i] = static_cast<uint8_t>(state >> 24); }
        return bytes.data();
    }
};
keys::detail::Key keyOf(const std::string& b64) {
    keys::detail::Key k{};
    const auto raw = megolm::unbase64(b64);
    std::memcpy(k.data(), raw->data(), 32);
    return k;
}
struct Pair {
    Random r{42};
    keys::Account anna = *keys::Account::from(r.next(64), 64);
    keys::Account bob = *keys::Account::from(r.next(64), 64);
    std::optional<Session> a, b;
    std::string bob_one_time;

    // Anna begins with one of Bob's one-time keys; `first` is what she writes with it.
    olm::Written begin(const std::string& first) {
        EXPECT_TRUE(bob.makeOneTime(r.next(64), 64, 2));
        const auto published = bob.oneTimeToPublish("@bob:x", "B");
        bob_one_time = published->members[0].second["key"].str();
        bob.published();
        a = Session::outbound(anna, keyOf(bob.identity()), keyOf(bob_one_time), r.next(64), 64);
        EXPECT_TRUE(a);
        return a->write(first, r.next(32), 32);
    }
    bool bobTakes(const olm::Written& w, std::string& text) {
        b = Session::inbound(bob, keyOf(anna.identity()), w.body, text);
        if (b) bob.used(bob_one_time);
        return b.has_value();
    }
    olm::Written say(Session& from, const std::string& text) { return from.write(text, r.next(32), 32); }
};
}  // namespace

TEST(Olm, AConversationBothWays) {
    Pair p;
    const auto first = p.begin("hello Bob");
    EXPECT_EQ(first.type, 0);
    std::string text;
    ASSERT_TRUE(p.bobTakes(first, text));
    EXPECT_EQ(text, "hello Bob");
    EXPECT_EQ(p.a->id(), p.b->id());
    EXPECT_FALSE(p.bob.oneTimePrivate(p.bob_one_time)) << "the one-time key is spent";

    // Until Bob has answered, Anna's messages carry the beginning along; Bob reads them with the session he has.
    const auto second = p.say(*p.a, "are you there?");
    EXPECT_EQ(second.type, 0);
    EXPECT_EQ(p.b->open(second.type, second.body), "are you there?");
    // Bob answers; from then on they're plain messages.
    const auto answer = p.say(*p.b, "I am");
    EXPECT_EQ(answer.type, 1);
    EXPECT_EQ(p.a->open(answer.type, answer.body), "I am");
    const auto third = p.say(*p.a, "good");
    EXPECT_EQ(third.type, 1);
    EXPECT_EQ(p.b->open(third.type, third.body), "good");
    // Many turns, of several messages each, with an empty and a long one.
    const std::string long_one(3000, 'z');
    for (int round = 0; round < 12; ++round) {
        Session& from = round % 2 ? *p.a : *p.b;
        Session& to = round % 2 ? *p.b : *p.a;
        for (int i = 0; i < 1 + round % 3; ++i) {
            const std::string t = i == 1 ? "" : i == 2 ? long_one : "round " + std::to_string(round);
            const auto w = p.say(from, t);
            ASSERT_EQ(w.type, 1);
            const auto got = to.open(w.type, w.body);
            ASSERT_TRUE(got) << round << "/" << i;
            EXPECT_EQ(*got, t);
        }
    }
}

TEST(Olm, MessagesOutOfOrderAndNeverTwice) {
    Pair p;
    std::string text;
    ASSERT_TRUE(p.bobTakes(p.begin("one"), text));
    const auto back = p.say(*p.b, "back");
    ASSERT_TRUE(p.a->open(back.type, back.body));
    std::vector<olm::Written> sent;
    for (int i = 0; i < 6; ++i) sent.push_back(p.say(*p.a, "m" + std::to_string(i)));
    for (const int i : {3, 0, 5, 1}) EXPECT_EQ(p.b->open(1, sent[static_cast<size_t>(i)].body), "m" + std::to_string(i)) << i;
    // Read once: its key is gone.
    EXPECT_FALSE(p.b->open(1, sent[3].body));
    EXPECT_FALSE(p.b->open(1, sent[0].body));
    EXPECT_FALSE(p.b->open(1, sent[5].body));
    // Bob turns the ratchet; what Anna sent before the turn still comes in after it.
    const auto turn = p.say(*p.b, "turn");
    ASSERT_TRUE(p.a->open(1, turn.body));
    const auto after = p.say(*p.a, "after");
    EXPECT_EQ(p.b->open(1, after.body), "after");
    EXPECT_EQ(p.b->open(1, sent[4].body), "m4");
    EXPECT_EQ(p.b->open(1, sent[2].body), "m2");
    EXPECT_FALSE(p.b->open(1, sent[2].body));
    // The first message again (somebody sending it anew): not read twice, and it begins nothing.
    EXPECT_FALSE(p.b->open(1, turn.body)) << "our own message isn't one of theirs";
}

TEST(Olm, AMessageTooFarAheadIsntBelieved) {
    Pair p;
    std::string text;
    ASSERT_TRUE(p.bobTakes(p.begin("one"), text));
    const auto back = p.say(*p.b, "back");
    ASSERT_TRUE(p.a->open(back.type, back.body));
    olm::Written far;
    for (int i = 0; i < 2002; ++i) far = p.say(*p.a, "x");
    EXPECT_FALSE(p.b->open(1, far.body)) << "2001 passed over";
    const auto next = p.say(*p.a, "near");   // (2002 passed over: still too far)
    EXPECT_FALSE(p.b->open(1, next.body));
    // Nothing was changed by the refusals: Bob can still write and Anna read.
    const auto still = p.say(*p.b, "still here");
    EXPECT_EQ(p.a->open(1, still.body), "still here");
}

TEST(Olm, WhatIsChangedOrNotForUsIsRefusedAndChangesNothing) {
    Pair p;
    const auto first = p.begin("secret");
    const auto raw = megolm::unbase64(first.body);
    ASSERT_TRUE(raw);
    std::string text;
    // Every byte changed, every shortening: no session, no crash, and the one-time key is still there.
    for (size_t i = 0; i < raw->size(); ++i) {
        megolm::Bytes b = *raw;
        b[i] ^= 0x20;
        EXPECT_FALSE(Session::inbound(p.bob, keyOf(p.anna.identity()), megolm::base64(b.data(), b.size()), text)) << i;
    }
    for (size_t n = 0; n < raw->size(); ++n) EXPECT_FALSE(Session::inbound(p.bob, keyOf(p.anna.identity()), megolm::base64(raw->data(), n), text)) << n;
    EXPECT_TRUE(p.bob.oneTimePrivate(p.bob_one_time));
    // Said to be from somebody else than it names.
    EXPECT_FALSE(Session::inbound(p.bob, keyOf(p.bob.identity()), first.body, text));
    // For another device: it has no such one-time key.
    Random other{7};
    const auto carol = *keys::Account::from(other.next(64), 64);
    EXPECT_FALSE(Session::inbound(carol, keyOf(p.anna.identity()), first.body, text));
    EXPECT_TRUE(text.empty());
    // Untouched, it's read.
    ASSERT_TRUE(p.bobTakes(first, text));
    EXPECT_EQ(text, "secret");

    // Later messages: every byte changed is refused, and the true one is read afterwards all the same.
    const auto answer = p.say(*p.b, "answer");
    const auto raw2 = megolm::unbase64(answer.body);
    for (size_t i = 0; i < raw2->size(); ++i) {
        megolm::Bytes b = *raw2;
        b[i] ^= 0x01;
        EXPECT_FALSE(p.a->open(1, megolm::base64(b.data(), b.size()))) << i;
    }
    EXPECT_FALSE(p.a->open(1, ""));
    EXPECT_FALSE(p.a->open(1, "AwoA"));
    EXPECT_FALSE(p.a->open(2, answer.body));
    EXPECT_FALSE(p.a->open(0, answer.body));
    EXPECT_EQ(p.a->open(1, answer.body), "answer");
    // A message of another conversation between the same two.
    Pair q;
    q.r.state = 99;
    std::string t2;
    const auto other_first = q.begin("other");
    EXPECT_FALSE(p.b->open(0, other_first.body));
}

TEST(Olm, CarriesARoomsSessionKey) {
    Pair p;
    auto room = megolm::Sender::from(p.r.next(160), 160);
    ASSERT_TRUE(room);
    std::string got;
    ASSERT_TRUE(p.bobTakes(p.begin(room->key()), got));
    auto reads = megolm::shared(got);
    ASSERT_TRUE(reads);
    EXPECT_EQ(megolm::open(*reads, room->write("to the room")).text, "to the room");
}

TEST(Olm, NeedsItsRandomness) {
    Pair p;
    EXPECT_FALSE(Session::outbound(p.anna, keyOf(p.bob.identity()), keyOf(p.bob.identity()), p.r.next(63), 63));
    const keys::detail::Key nothing{};
    EXPECT_FALSE(Session::outbound(p.anna, nothing, nothing, p.r.next(64), 64)) << "keys that agree on nothing";
    const auto first = p.begin("x");
    EXPECT_EQ(p.a->write("y", p.r.next(31), 31).type, -1);
}
