#include "matrix/megolm.h"

#include <gtest/gtest.h>

using namespace chat::megolm;

// Known answers from the reference library's own tests (matrix-org/olm, tests/test_group_session.cpp):
// a shared session and a message written with it.
static const char* const kSession =
    "AgAAAAAwMTIzNDU2Nzg5QUJERUYwMTIzNDU2Nzg5QUJDREVGMDEyMzQ1Njc4OUFCREVGM"
    "DEyMzQ1Njc4OUFCQ0RFRjAxMjM0NTY3ODlBQkRFRjAxMjM0NTY3ODlBQkNERUYwMTIzND"
    "U2Nzg5QUJERUYwMTIzNDU2Nzg5QUJDREVGMDEyMw0bdg1BDq4Px/slBow06q8n/B9WBfw"
    "WYyNOB8DlUmXGGwrFmaSb9bR/eY8xgERrxmP07hFmD9uqA2p8PMHdnV5ysmgufE6oLZ5+"
    "8/mWQOW3VVTnDIlnwd8oHUYRuk8TCQ";
static const char* const kMessage =
    "AwgAEhAcbh6UpbByoyZxufQ+h2B+8XHMjhR69G8F4+qjMaFlnIXusJZX3r8LnRORG9T3D"
    "XFdbVuvIWrLyRfm4i8QRbe8VPwGRFG57B1CtmxanuP8bHtnnYqlwPsD";
static const char* const kSession2 =
    "AgAAAAAwMTIzNDU2Nzg5QUJERUYwMTIzNDU2Nzg5QUJDREVGMDEyMzQ1Njc4OUFCREVGM"
    "DEyMzQ1Njc4OUFCQ0RFRjAxMjM0NTY3ODlBQkRFRjAxMjM0NTY3ODlBQkNERUYwMTIzND"
    "U2Nzg5QUJERUYwMTIzNDU2Nzg5QUJDREVGMDEyMztqJ7zOtqQtYqOo0CpvDXNlMhV3HeJ"
    "DpjrASKGLWdop4lx1cSN3Xv1TgfLPW8rhGiW+hHiMxd36nRuxscNv9k4oJA/KP+o0mi1w"
    "v44StrEJ1wwx9WZHBUIWkQbaBSuBDw";
static const char* const kMessage2 =
    "AwgAEhAcbh6UpbByoyZxufQ+h2B+8XHMjhR69G8nP4pNZGl/3QMgrzCZPmP+F2aPLyKPz"
    "xRPBMUkeXRJ6Iqm5NeOdx2eERgTW7P20CM+lL3Xpk+ZUOOPvsSQNaAL";

TEST(Megolm, ReadsTheReferenceLibrarysMessage) {
    auto s = shared(kSession);
    ASSERT_TRUE(s);
    EXPECT_TRUE(s->proven);
    EXPECT_EQ(s->index, 0u);
    const Opened o = open(*s, kMessage);
    EXPECT_EQ(o.what, Opened::Read);
    EXPECT_EQ(o.text, "Message");
    EXPECT_EQ(o.index, 0u);
    EXPECT_EQ(s->index, 0u) << "the session stays where it was";
}

TEST(Megolm, ASessionPassedOnReadsItTooAndIsProvenByIt) {
    auto s = shared(kSession);
    ASSERT_TRUE(s);
    const auto passed = exportOf(*s, 0);
    ASSERT_TRUE(passed);
    auto t = exported(*passed);
    ASSERT_TRUE(t);
    EXPECT_FALSE(t->proven);
    EXPECT_EQ(t->id(), s->id());
    const Opened o = open(*t, kMessage);
    EXPECT_EQ(o.what, Opened::Read);
    EXPECT_EQ(o.text, "Message");
    EXPECT_TRUE(t->proven);
    // Passed on from message 1: message 0 can't be read with it.
    auto later = exported(*exportOf(*s, 1));
    ASSERT_TRUE(later);
    EXPECT_EQ(open(*later, kMessage).what, Opened::TooOld);
    EXPECT_FALSE(later->proven);
    EXPECT_FALSE(exportOf(*later, 0)) << "no way back";
}

TEST(Megolm, AChangedSignatureIsRefused) {
    auto s = shared(kSession2);
    ASSERT_TRUE(s);
    std::string m = kMessage2;
    EXPECT_EQ(open(*s, m).text, "Message");
    m.back() = 'E';   // (as the reference library's test does)
    const Opened o = open(*s, m);
    EXPECT_EQ(o.what, Opened::BadSignature);
    EXPECT_TRUE(o.text.empty());
    // Another session's message: signed by somebody else.
    EXPECT_EQ(open(*s, kMessage).what, Opened::BadSignature);
}

TEST(Megolm, AChangedSessionIsRefused) {
    std::string k = kSession;
    k[40] = k[40] == 'A' ? 'B' : 'A';
    EXPECT_FALSE(shared(k)) << "its signature no longer fits";
    EXPECT_FALSE(shared(""));
    EXPECT_FALSE(shared("AgAAAAAw"));
    EXPECT_FALSE(shared(std::string(kSession) + "AAAA"));
    EXPECT_FALSE(shared("!!!!"));
    EXPECT_FALSE(exported(kSession)) << "a shared one isn't an exported one";
    auto s = shared(kSession);
    ASSERT_TRUE(s);
    EXPECT_FALSE(shared(*exportOf(*s, 0)));
}

TEST(Megolm, WhatIsntAMessageIsToldApart) {
    auto s = shared(kSession);
    ASSERT_TRUE(s);
    EXPECT_EQ(open(*s, "").what, Opened::NotOne);
    EXPECT_EQ(open(*s, "Aw").what, Opened::NotOne);
    EXPECT_EQ(open(*s, "not base64 at all").what, Opened::NotOne);
    const auto raw = unbase64(kMessage);
    ASSERT_TRUE(raw);
    // Every shortening, and every single byte changed: never read, never a crash.
    for (size_t n = 0; n < raw->size(); ++n)
        EXPECT_NE(open(*s, base64(raw->data(), n)).what, Opened::Read) << n;
    for (size_t i = 0; i < raw->size(); ++i) {
        Bytes b = *raw;
        b[i] ^= 0x40;
        const Opened o = open(*s, base64(b.data(), b.size()));
        EXPECT_NE(o.what, Opened::Read) << i;
        EXPECT_TRUE(o.text.empty()) << i;
    }
    // A text's length that reaches past the message.
    Bytes b = *raw;
    b[4] = 0x7F;
    EXPECT_EQ(open(*s, base64(b.data(), b.size())).what, Opened::NotOne);
}

TEST(Megolm, FarAheadIsTheSameAsStepByStep) {
    auto a = shared(kSession);
    ASSERT_TRUE(a);
    Session b = *a;
    uint32_t at = 0;
    for (const uint32_t to : {1u, 2u, 255u, 256u, 257u, 511u, 512u, 65535u, 65536u, 65537u, 70000u, 131072u, 131073u}) {
        while (at < to) { step(b); ++at; }
        Session jump = *a;                       // from the start
        ASSERT_TRUE(advance(jump, to));
        EXPECT_EQ(jump.index, to);
        EXPECT_EQ(jump.ratchet, b.ratchet) << to;
        Session near = *a;                       // and in two goes
        ASSERT_TRUE(advance(near, to / 2));
        ASSERT_TRUE(advance(near, to));
        EXPECT_EQ(near.ratchet, b.ratchet) << to << " by way of " << to / 2;
    }
    // Across the highest part's turn, from just before it (16 million steps one by one would take too long).
    Session c = *a;
    ASSERT_TRUE(advance(c, (1u << 24) - 3));
    Session d = c;
    for (int i = 0; i < 6; ++i) step(d);
    ASSERT_TRUE(advance(c, (1u << 24) + 3));
    EXPECT_EQ(c.ratchet, d.ratchet);
    EXPECT_FALSE(advance(c, 5));
}

TEST(Megolm, Base64BothWays) {
    for (size_t n = 0; n < 40; ++n) {
        Bytes b(n);
        for (size_t i = 0; i < n; ++i) b[i] = static_cast<uint8_t>(i * 37 + n);
        const auto back = unbase64(base64(b.data(), b.size()));
        ASSERT_TRUE(back);
        EXPECT_EQ(*back, b) << n;
    }
    EXPECT_EQ(*unbase64("TWE="), (Bytes{'M', 'a'}));
    EXPECT_EQ(*unbase64("_-8"), *unbase64("/+8")) << "the web's letters too";
    EXPECT_FALSE(unbase64("A"));
    EXPECT_FALSE(unbase64("A B"));
}

// The reference library's test makes its session from these bytes, and its key and first
// message are the ones above: ours must come out the same to the letter.
TEST(Megolm, WritesWhatTheReferenceLibraryWrites) {
    std::string random;
    for (int i = 0; i < 6; ++i) random += "0123456789ABDEF0123456789ABCDEF";
    auto w = Sender::from(reinterpret_cast<const uint8_t*>(random.data()), random.size());
    ASSERT_TRUE(w);
    std::string session, message;
    for (const char* p = kSession; *p; ++p) session += *p;
    EXPECT_EQ(w->key(), session);
    EXPECT_EQ(w->index(), 0u);
    EXPECT_EQ(w->write("Message"), kMessage);
    EXPECT_EQ(w->index(), 1u);
    EXPECT_FALSE(Sender::from(reinterpret_cast<const uint8_t*>(random.data()), 159));
}

TEST(Megolm, WhatsWrittenIsReadByThoseWhoHaveTheSessionFromThenOn) {
    uint8_t random[160];
    for (size_t i = 0; i < sizeof random; ++i) random[i] = static_cast<uint8_t>(i * 7 + 3);
    auto w = Sender::from(random, sizeof random);
    ASSERT_TRUE(w);
    auto early = shared(w->key());
    ASSERT_TRUE(early);
    std::vector<std::string> sent;
    const std::string long_one(5000, 'x');
    for (int i = 0; i < 300; ++i) sent.push_back(w->write(i == 7 ? "" : i == 9 ? long_one : "message " + std::to_string(i)));
    auto late = shared(w->key());   // somebody who joined after 300
    ASSERT_TRUE(late);
    EXPECT_EQ(late->index, 300u);
    EXPECT_EQ(late->id(), early->id());
    sent.push_back(w->write("for all"));
    // Out of order, as events come.
    for (const int i : {299, 0, 256, 255, 7, 9, 300, 1}) {
        const Opened o = open(*early, sent[static_cast<size_t>(i)]);
        ASSERT_EQ(o.what, Opened::Read) << i;
        EXPECT_EQ(o.index, static_cast<uint32_t>(i));
        EXPECT_EQ(o.text, i == 7 ? "" : i == 9 ? long_one : i == 300 ? "for all" : "message " + std::to_string(i));
    }
    EXPECT_EQ(open(*late, sent[300]).text, "for all");
    EXPECT_EQ(open(*late, sent[299]).what, Opened::TooOld);
    // The same text twice isn't the same message twice.
    EXPECT_NE(w->write("again"), w->write("again"));
}
