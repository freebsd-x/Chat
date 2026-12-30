#include "matrix/kept.h"

#include <gtest/gtest.h>

using namespace chat;

namespace {
struct Random {
    uint32_t state;
    std::array<uint8_t, 3200> bytes{};
    const uint8_t* next(size_t n) { for (size_t i = 0; i < n; ++i) { state = state * 1664525u + 1013904223u; bytes[i] = static_cast<uint8_t>(state >> 24); } return bytes.data(); }
};
keys::detail::Key keyOf(const std::string& b64) { keys::detail::Key k{}; const auto raw = megolm::unbase64(b64); std::memcpy(k.data(), raw->data(), 32); return k; }

// Two devices in the middle of things: Anna began, Bob answered, some of Anna's messages are still under way.
struct World {
    Random r{5};
    kept::Keys anna, bob;
    std::vector<olm::Written> under_way;
    std::string room_message;
    World() {
        anna.user = "@anna:x"; anna.device = "A"; anna.account = keys::Account::from(r.next(64), 64);
        bob.user = "@bob:x"; bob.device = "B"; bob.account = keys::Account::from(r.next(64), 64);
        EXPECT_TRUE(bob.account->makeOneTime(r.next(96), 96, 3));
        const std::string one_time = bob.account->oneTimeToPublish("@bob:x", "B")->members[1].second["key"].str();
        bob.account->published();
        auto a = olm::Session::outbound(*anna.account, keyOf(bob.account->identity()), keyOf(one_time), r.next(64), 64);
        auto writer = megolm::Sender::from(r.next(160), 160);
        std::string text;
        auto b = olm::Session::inbound(*bob.account, keyOf(anna.account->identity()), a->write(writer->key(), r.next(32), 32).body, text);
        bob.account->used(one_time);
        const megolm::Session given = *megolm::shared(text);
        bob.given[{"!room:x", anna.account->identity(), given.id()}] = given;
        EXPECT_TRUE(a->open(1, b->write("got it", r.next(32), 32).body));
        for (int i = 0; i < 4; ++i) under_way.push_back(a->write("under way " + std::to_string(i), r.next(32), 32));
        EXPECT_TRUE(b->open(1, under_way[2].body));   // (two passed over: their keys are kept)
        room_message = writer->write("to the room");
        kept::usedNow(anna, bob.account->identity(), *a);
        kept::usedNow(bob, anna.account->identity(), *b);
        anna.writers.insert({"!room:x", kept::RoomWriter{*writer, 1234567890123, {"@bob:x|B"}}});
        anna.known["@bob:x|B"] = bob.account->fingerprint();
    }
};
}  // namespace

TEST(Kept, EverythingGoesOnAfterBeingReadBack) {
    World w;
    std::string a_file = kept::pack(w.anna), b_file = kept::pack(w.bob);
    auto anna = kept::unpack(a_file), bob = kept::unpack(b_file);
    ASSERT_TRUE(anna);
    ASSERT_TRUE(bob);
    EXPECT_EQ(kept::pack(*anna), a_file) << "read back and written again, it's the same to the byte";
    EXPECT_EQ(kept::pack(*bob), b_file);
    EXPECT_EQ(anna->user, "@anna:x");
    EXPECT_EQ(bob->device, "B");
    EXPECT_EQ(anna->account->fingerprint(), w.anna.account->fingerprint());
    EXPECT_EQ(anna->account->identity(), w.anna.account->identity());
    EXPECT_EQ(anna->known["@bob:x|B"], bob->account->fingerprint());
    EXPECT_EQ(anna->writers.at("!room:x").made_ms, 1234567890123);
    EXPECT_EQ(anna->writers.at("!room:x").given_to, std::vector<std::string>{"@bob:x|B"});

    // The conversation between the devices: messages under way, passed-over ones once, and on.
    olm::Session& a = anna->talks.at(bob->account->identity()).at(0);
    olm::Session& b = bob->talks.at(anna->account->identity()).at(0);
    EXPECT_EQ(b.open(1, w.under_way[0].body), "under way 0");
    EXPECT_EQ(b.open(1, w.under_way[3].body), "under way 3");
    EXPECT_FALSE(b.open(1, w.under_way[2].body)) << "read before it was kept: still read only once";
    EXPECT_EQ(b.open(1, w.under_way[1].body), "under way 1");
    Random r{77};
    const auto back = b.write("after a restart", r.next(32), 32);
    EXPECT_EQ(back.type, 1);
    EXPECT_EQ(a.open(1, back.body), "after a restart");
    EXPECT_EQ(b.open(1, a.write("and on", r.next(32), 32).body), "and on");

    // The room: Bob's kept session reads what was written, and what Anna's kept writer writes next.
    megolm::Session& given = bob->given.begin()->second;
    EXPECT_EQ(bob->given.begin()->first.room, "!room:x");
    EXPECT_EQ(megolm::open(given, w.room_message).text, "to the room");
    megolm::Sender& writer = anna->writers.at("!room:x").sender;
    EXPECT_EQ(writer.index(), 1u);
    const auto next = megolm::open(given, writer.write("the next"));
    EXPECT_EQ(next.text, "the next");
    EXPECT_EQ(next.index, 1u);

    // Bob's one-time keys: the used one is gone, the others are there and aren't published again.
    EXPECT_EQ(bob->account->unpublished(), 0u);
    EXPECT_TRUE(bob->account->makeOneTime(r.next(32), 32, 1));
    EXPECT_EQ(bob->account->oneTimeToPublish("@bob:x", "B")->members.at(0).first, "signed_curve25519:AAAABA") << "names go on from where they were";
}

TEST(Kept, AFileThatIsntRightIsRefusedWhole) {
    World w;
    const std::string file = kept::pack(w.bob);
    ASSERT_TRUE(kept::unpack(file));
    EXPECT_FALSE(kept::unpack(""));
    EXPECT_FALSE(kept::unpack("FBXK"));
    for (size_t n = 0; n < file.size(); n += 1 + n / 64) EXPECT_FALSE(kept::unpack(std::string_view(file).substr(0, n))) << n;
    for (size_t i = 0; i < file.size(); ++i) {
        std::string f = file;
        f[i] = static_cast<char>(f[i] ^ 0x10);
        EXPECT_FALSE(kept::unpack(f)) << i;
    }
    EXPECT_FALSE(kept::unpack(file + "x"));
}

// A file whose hash is right but whose inside isn't (written by a faulty program, or by somebody):
// every field is still checked.
static std::string rehashed(std::string f) {
    uint8_t hash[32];
    SHA256(reinterpret_cast<const uint8_t*>(f.data()), f.size() - 32, hash);
    std::memcpy(f.data() + f.size() - 32, hash, 32);
    return f;
}
TEST(Kept, FieldsAreCheckedBehindARightHash) {
    World w;
    const std::string file = kept::pack(w.anna);
    ASSERT_TRUE(kept::unpack(rehashed(file)));
    int refused = 0, taken = 0;
    for (size_t i = 4; i < file.size() - 32; ++i) {
        for (const uint8_t to : {uint8_t{0xFF}, uint8_t{0x00}, uint8_t{0x7F}}) {
            std::string f = file;
            if (static_cast<uint8_t>(f[i]) == to) continue;
            f[i] = static_cast<char>(to);
            const auto k = kept::unpack(rehashed(f));   // (never a crash, never a read past the end: the memory checker watches)
            if (k) { ++taken; EXPECT_EQ(kept::pack(*k).size(), file.size()) << i; } else ++refused;
        }
    }
    EXPECT_GT(refused, 100) << "counts, lengths and flags that can't be";
    EXPECT_GT(taken, 100) << "(key bytes can be anything)";
    // Shortened and hashed anew.
    for (size_t n = 37; n < file.size(); n += 7) EXPECT_FALSE(kept::unpack(rehashed(file.substr(0, n)))) << n;
    // Another version.
    std::string v = file;
    v[4] = 2;
    EXPECT_FALSE(kept::unpack(rehashed(v)));
    // A writer whose signing key isn't its session's.
    megolm::Bytes b;
    Random r{9};
    megolm::Sender::from(r.next(160), 160)->pack(b);
    megolm::packed::In whole{b.data(), b.data() + b.size()};
    EXPECT_TRUE(megolm::Sender::unpack(whole));
    b[b.size() - 1] ^= 1;
    megolm::packed::In changed{b.data(), b.data() + b.size()};
    EXPECT_FALSE(megolm::Sender::unpack(changed));
}

TEST(Kept, FourSessionsWithADeviceTheLastUsedFirst) {
    World w;
    const std::string bob_id = w.bob.account->identity();
    std::vector<std::string> ids{w.anna.talks.at(bob_id).at(0).id()};
    for (int i = 0; i < 5; ++i) {
        ASSERT_TRUE(w.bob.account->makeOneTime(w.r.next(32), 32, 1));
        const auto all = w.bob.account->oneTimeToPublish("@bob:x", "B");
        w.bob.account->published();
        auto s = olm::Session::outbound(*w.anna.account, keyOf(bob_id), keyOf(all->members.at(0).second["key"].str()), w.r.next(64), 64);
        ASSERT_TRUE(s);
        ids.push_back(s->id());
        kept::usedNow(w.anna, bob_id, *s);
    }
    auto& sessions = w.anna.talks.at(bob_id);
    ASSERT_EQ(sessions.size(), 4u);
    EXPECT_EQ(sessions[0].id(), ids[5]);
    EXPECT_EQ(sessions[3].id(), ids[2]);
    kept::usedNow(w.anna, bob_id, olm::Session(sessions[2]));
    EXPECT_EQ(sessions[0].id(), ids[3]);
    EXPECT_EQ(sessions.size(), 4u);
    EXPECT_TRUE(kept::unpack(kept::pack(w.anna)));
}

TEST(Kept, AnEmptyOneToo) {
    kept::Keys none;
    const auto back = kept::unpack(kept::pack(none));
    ASSERT_TRUE(back);
    EXPECT_FALSE(back->account);
    std::string f = kept::pack(none);
    kept::wipe(f);
    EXPECT_TRUE(f.empty());
}
