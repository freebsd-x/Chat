// The Matrix protocol layer: JSON, the requests, and the rooms kept from sync answers.
#include "../src/matrix/rooms.h"

#include <gtest/gtest.h>

using namespace chat;
using namespace chat::matrix;

TEST(Json, ReadsWhatMatrixSends) {
    json::Value j;
    ASSERT_TRUE(json::read(R"( {"a": [1, -2.5, 1e3, true, false, null], "s": "x\n\"\u00e9\ud83d\ude00\/", "big": 1735530000123, "o": {"k": {}}} )", j));
    EXPECT_EQ(j["a"].at(0).integer(), 1);
    EXPECT_DOUBLE_EQ(j["a"].at(1).number, -2.5);
    EXPECT_EQ(j["a"].at(2).integer(), 1000);
    EXPECT_TRUE(j["a"].at(3).truth());
    EXPECT_FALSE(j["a"].at(4).truth());
    EXPECT_EQ(j["a"].at(5).kind, json::Value::Null);
    EXPECT_EQ(j["s"].str(), "x\n\"\xC3\xA9\xF0\x9F\x98\x80/");
    EXPECT_EQ(j["big"].integer(), 1735530000123);
    EXPECT_TRUE(j["o"]["k"].isObject());
    // What isn't there reads as nothing, however far the path goes.
    EXPECT_EQ(j["o"]["nope"]["deeper"].at(3)["x"].str(), "");
    EXPECT_EQ(j["s"]["not an object"].integer(), 0);
    EXPECT_FALSE(j.has("nope"));
}

TEST(Json, RefusesWhatIsBroken) {
    json::Value j;
    for (const char* bad : {"", "{", "[1,]", "{\"a\":1,}", "{'a':1}", "[1 2]", "01", "1.", "\"\\ud83d\"", "\"\\ude00\"", "\"\\x\"", "\"a\nb\"", "nul", "{\"a\":1} x",
                            "\"\xC3\"", "\"\xC0\xAF\"", "\"\xED\xA0\x80\"", "\"\xF4\x90\x80\x80\"", "1e999", "[\"unterminated"})
        EXPECT_FALSE(json::read(bad, j)) << bad;
    EXPECT_FALSE(json::read(std::string(100, '[') + std::string(100, ']'), j)) << "too deep";
    EXPECT_TRUE(json::read(std::string(60, '[') + std::string(60, ']'), j));
    EXPECT_TRUE(json::read("\"\xED\x95\x9C\xEA\xB8\x80\"", j));
    EXPECT_EQ(j.str(), "한글");
}

TEST(Json, WritesWhatItReads) {
    json::Value v = json::Value::object();
    v.set("body", json::Value::of(std::string("\"안녕\"\n\ttab \x01 \\"))).set("n", json::Value::of(int64_t{-42})).set("list", json::Value::array().add(json::Value::of(true)).add(json::Value{}));
    const std::string text = json::text(v);
    EXPECT_EQ(text, "{\"body\":\"\\\"안녕\\\"\\n\\ttab \\u0001 \\\\\",\"n\":-42,\"list\":[true,null]}");
    json::Value back;
    ASSERT_TRUE(json::read(text, back));
    EXPECT_EQ(back["body"].str(), v["body"].str());
    v.set("n", json::Value::of(int64_t{7}));
    EXPECT_EQ(v["n"].integer(), 7);
    EXPECT_EQ(v.members.size(), 3u);
}

TEST(Requests, AreAsTheSpecificationHasThem) {
    EXPECT_EQ(escaped("!room:example.org/한"), "%21room%3Aexample.org%2F%ED%95%9C");
    EXPECT_EQ(serverOf("@anna:example.org"), "example.org");
    EXPECT_EQ(serverOf("@anna:example.org:8448"), "example.org:8448");
    EXPECT_EQ(serverOf("anna"), "");
    EXPECT_EQ(serverOf("@:x"), "");
    EXPECT_EQ(userId(" anna ", "example.org"), "@anna:example.org");
    EXPECT_EQ(userId("@anna", "example.org"), "@anna:example.org");
    EXPECT_EQ(userId("@anna:other.org", "example.org"), "@anna:other.org");
    EXPECT_EQ(userId("anna", ""), "");

    const Request login = ask::login("@anna:example.org", "p\"w", "FreeBSD-X");
    EXPECT_EQ(login.method, "POST");
    EXPECT_EQ(login.path, "/_matrix/client/v3/login");
    EXPECT_FALSE(login.with_token);
    json::Value b;
    ASSERT_TRUE(json::read(login.body, b));
    EXPECT_EQ(b["type"].str(), "m.login.password");
    EXPECT_EQ(b["identifier"]["type"].str(), "m.id.user");
    EXPECT_EQ(b["identifier"]["user"].str(), "@anna:example.org");
    EXPECT_EQ(b["password"].str(), "p\"w");

    const Request first = ask::sync("", 30000);
    EXPECT_EQ(first.path.rfind("/_matrix/client/v3/sync?filter=%7B", 0), 0u);
    EXPECT_NE(first.path.find("&timeout=0"), std::string::npos) << "the first one isn't held";
    EXPECT_EQ(first.path.find("since="), std::string::npos);
    const Request next = ask::sync("s72_4 5", 30000);
    EXPECT_NE(next.path.find("&timeout=30000&since=s72_4%205"), std::string::npos);
    EXPECT_EQ(next.wait_ms, 30000);

    const Request send = ask::sendText("!r:example.org", "m1.7", "hello");
    EXPECT_EQ(send.method, "PUT");
    EXPECT_EQ(send.path, "/_matrix/client/v3/rooms/%21r%3Aexample.org/send/m.room.message/m1.7");
    EXPECT_EQ(send.body, R"({"msgtype":"m.text","body":"hello"})");
    EXPECT_EQ(ask::earlier("!r:e.org", "t1-2").path, "/_matrix/client/v3/rooms/%21r%3Ae.org/messages?dir=b&limit=30&from=t1-2");
    EXPECT_EQ(ask::read("!r:e.org", "$e").body, R"({"m.fully_read":"$e","m.read":"$e"})");
    EXPECT_EQ(picturePath("mxc://example.org/AbC123", 96, 96), "/_matrix/client/v1/media/thumbnail/example.org/AbC123?width=96&height=96&method=scale");
    for (const char* bad : {"https://example.org/x", "mxc://example.org", "mxc:///x", "mxc://a/b/c", "mxc://a/"}) EXPECT_EQ(picturePath(bad, 9, 9), "") << bad;
}

TEST(Answers, SignInAndFailures) {
    EXPECT_EQ(baseFrom(R"({"m.homeserver": {"base_url": "https://matrix.example.org/"}})"), "https://matrix.example.org");
    for (const char* bad : {R"({"m.homeserver": {"base_url": "http://matrix.example.org"}})", R"({"m.homeserver": {"base_url": "https://a b.org"}})", R"({"m.homeserver": {"base_url": "https://x@evil.org"}})",
                            R"({"m.homeserver": {}})", "not json", R"({"m.homeserver": {"base_url": "https://"}})"})
        EXPECT_EQ(baseFrom(bad), "") << bad;
    EXPECT_TRUE(takesPasswords(R"({"flows": [{"type": "m.login.sso"}, {"type": "m.login.password"}]})"));
    EXPECT_FALSE(takesPasswords(R"({"flows": [{"type": "m.login.sso"}]})"));

    const auto s = session(R"({"user_id": "@anna:example.org", "access_token": "syt_abc", "device_id": "DEV1", "well_known": {"m.homeserver": {"base_url": "https://m.example.org"}}})");
    ASSERT_TRUE(s);
    EXPECT_EQ(s->user_id, "@anna:example.org");
    EXPECT_EQ(s->token, "syt_abc");
    EXPECT_EQ(s->device_id, "DEV1");
    EXPECT_EQ(s->base, "https://m.example.org");
    EXPECT_FALSE(session(R"({"user_id": "@anna:example.org"})"));
    EXPECT_FALSE(session("<html>"));

    const Failure f = failure(R"({"errcode": "M_LIMIT_EXCEEDED", "error": "Too many requests", "retry_after_ms": 2000})");
    EXPECT_EQ(f.code, "M_LIMIT_EXCEEDED");
    EXPECT_EQ(f.retry_ms, 2000);
    EXPECT_FALSE(f.signed_out);
    EXPECT_TRUE(failure(R"({"errcode": "M_UNKNOWN_TOKEN", "error": "x", "soft_logout": true})").signed_out);
    EXPECT_EQ(failure("<html>502 Bad Gateway</html>").code, "");
}

namespace {
const char* kFirst = R"({
  "next_batch": "s1",
  "account_data": {"events": [{"type": "m.direct", "content": {"@bora:example.org": ["!dm:example.org"]}}]},
  "rooms": {
    "join": {
      "!team:example.org": {
        "summary": {"m.heroes": ["@bora:example.org", "@chul:example.org"], "m.joined_member_count": 3, "m.invited_member_count": 0},
        "state": {"events": [
          {"type": "m.room.name", "state_key": "", "content": {"name": "팀"}, "event_id": "$n", "sender": "@anna:example.org", "origin_server_ts": 1},
          {"type": "m.room.member", "state_key": "@bora:example.org", "content": {"membership": "join", "displayname": "보라"}, "event_id": "$mb", "sender": "@bora:example.org", "origin_server_ts": 2},
          {"type": "m.room.member", "state_key": "@anna:example.org", "content": {"membership": "join", "displayname": "Anna"}, "event_id": "$ma", "sender": "@anna:example.org", "origin_server_ts": 2}
        ]},
        "timeline": {"limited": true, "prev_batch": "p0", "events": [
          {"type": "m.room.message", "event_id": "$1", "sender": "@bora:example.org", "origin_server_ts": 1000, "content": {"msgtype": "m.text", "body": "안녕하세요"}},
          {"type": "m.room.message", "event_id": "$2", "sender": "@anna:example.org", "origin_server_ts": 2000, "content": {"msgtype": "m.text", "body": "helo"}},
          {"type": "m.room.message", "event_id": "$3", "sender": "@anna:example.org", "origin_server_ts": 2500, "content": {"msgtype": "m.text", "body": "* hello", "m.new_content": {"msgtype": "m.text", "body": "hello"}, "m.relates_to": {"rel_type": "m.replace", "event_id": "$2"}}},
          {"type": "m.room.message", "event_id": "$4", "sender": "@bora:example.org", "origin_server_ts": 3000, "content": {"msgtype": "m.image", "body": "cat.jpg", "url": "mxc://example.org/cat"}},
          {"type": "m.reaction", "event_id": "$5", "sender": "@bora:example.org", "origin_server_ts": 3100, "content": {}},
          {"type": "m.room.member", "state_key": "@chul:example.org", "event_id": "$6", "sender": "@chul:example.org", "origin_server_ts": 3200, "content": {"membership": "join"}}
        ]},
        "unread_notifications": {"notification_count": 2, "highlight_count": 1}
      },
      "!dm:example.org": {
        "summary": {"m.heroes": ["@bora:example.org"], "m.joined_member_count": 2},
        "state": {"events": [{"type": "m.room.encryption", "state_key": "", "content": {"algorithm": "m.megolm.v1.aes-sha2"}, "event_id": "$e", "sender": "@bora:example.org", "origin_server_ts": 1},
                             {"type": "m.room.member", "state_key": "@bora:example.org", "content": {"membership": "join", "displayname": "보라"}, "event_id": "$mb2", "sender": "@bora:example.org", "origin_server_ts": 2}]},
        "timeline": {"events": [{"type": "m.room.encrypted", "event_id": "$d1", "sender": "@bora:example.org", "origin_server_ts": 5000, "content": {"algorithm": "m.megolm.v1.aes-sha2", "ciphertext": "AwgA"}}]}
      }
    },
    "invite": {"!party:example.org": {"invite_state": {"events": [{"type": "m.room.name", "state_key": "", "content": {"name": "Party"}, "sender": "@chul:example.org"}]}}}
  }
})";
}  // namespace

TEST(Rooms, AreKeptFromTheFirstSync) {
    Rooms r;
    r.me = "@anna:example.org";
    ASSERT_TRUE(r.take(kFirst));
    EXPECT_EQ(r.since, "s1");
    ASSERT_EQ(r.rooms.size(), 3u);
    const Room& team = r.rooms["!team:example.org"];
    EXPECT_EQ(team.title(r.me), "팀");
    EXPECT_EQ(team.joined, 3);
    EXPECT_EQ(team.unread, 2);
    EXPECT_EQ(team.mentions, 1);
    EXPECT_EQ(team.earlier, "p0");
    EXPECT_FALSE(team.encrypted);
    EXPECT_FALSE(team.direct);
    ASSERT_EQ(team.messages.size(), 4u) << "three messages (one edited in place) and one who joined; the reaction isn't shown";
    EXPECT_EQ(team.messages[0].text, "안녕하세요");
    EXPECT_EQ(team.person(team.messages[0].from), "보라");
    EXPECT_EQ(team.messages[1].text, "hello");
    EXPECT_TRUE(team.messages[1].edited);
    EXPECT_EQ(team.messages[2].kind, Message::Picture);
    EXPECT_EQ(team.messages[2].address, "mxc://example.org/cat");
    EXPECT_EQ(team.messages[3].kind, Message::Change);
    EXPECT_EQ(team.messages[3].what, Message::Joined);
    EXPECT_EQ(team.person(team.messages[3].about), "chul") << "no name given: the ID's first part";

    const Room& dm = r.rooms["!dm:example.org"];
    EXPECT_TRUE(dm.direct);
    EXPECT_TRUE(dm.encrypted);
    EXPECT_EQ(dm.title(r.me), "보라") << "named after the other person";
    ASSERT_EQ(dm.messages.size(), 1u);
    EXPECT_EQ(dm.messages[0].kind, Message::Encrypted);

    const auto list = r.listed();
    ASSERT_EQ(list.size(), 3u);
    EXPECT_TRUE(list[0]->is_invite);
    EXPECT_EQ(list[0]->title(r.me), "Party");
    EXPECT_EQ(list[1]->id, "!dm:example.org") << "the newest message first";
}

TEST(Rooms, GoOnFromLaterSyncs) {
    Rooms r;
    r.me = "@anna:example.org";
    ASSERT_TRUE(r.take(kFirst));
    // Ours is shown at once; the server's answer gives its ID; the sync that brings it back doesn't double it.
    r.sending("!team:example.org", "t1", "on my way", 4000);
    Room& team = r.rooms["!team:example.org"];
    ASSERT_EQ(team.messages.size(), 5u);
    EXPECT_TRUE(team.messages[4].id.empty());
    ASSERT_TRUE(r.take(R"({"next_batch": "s2", "rooms": {"join": {"!team:example.org": {"timeline": {"events": [
        {"type": "m.room.message", "event_id": "$7", "sender": "@bora:example.org", "origin_server_ts": 4100, "content": {"msgtype": "m.text", "body": "ok"}},
        {"type": "m.room.message", "event_id": "$8", "sender": "@anna:example.org", "origin_server_ts": 4050, "content": {"msgtype": "m.text", "body": "on my way"}, "unsigned": {"transaction_id": "t1"}},
        {"type": "m.room.redaction", "event_id": "$9", "sender": "@bora:example.org", "origin_server_ts": 4200, "redacts": "$1", "content": {}},
        {"type": "m.room.name", "state_key": "", "event_id": "$10", "sender": "@anna:example.org", "origin_server_ts": 4300, "content": {"name": "Team"}},
        {"type": "m.room.member", "state_key": "@chul:example.org", "event_id": "$11", "sender": "@chul:example.org", "origin_server_ts": 4400, "content": {"membership": "leave"}}
      ]}, "unread_notifications": {"notification_count": 0, "highlight_count": 0}}}}})"));
    EXPECT_EQ(r.since, "s2");
    ASSERT_EQ(team.messages.size(), 8u);
    EXPECT_EQ(team.messages[4].text, "ok") << "what came goes before ours that's still on its way";
    EXPECT_EQ(team.messages[5].id, "$8");
    EXPECT_EQ(team.messages[5].text, "on my way");
    r.sent("!team:example.org", "t1", R"({"event_id": "$8"})");
    EXPECT_EQ(team.messages.size(), 8u);
    EXPECT_TRUE(team.messages[0].removed);
    EXPECT_EQ(team.messages[0].text, "");
    EXPECT_EQ(team.title(r.me), "Team");
    EXPECT_EQ(team.messages[6].what, Message::Renamed);
    EXPECT_EQ(team.messages[7].what, Message::Left);
    EXPECT_EQ(team.names.count("@chul:example.org"), 0u);
    EXPECT_EQ(team.unread, 0);
    // The same answer again changes nothing (an answer may be given twice after a lost connection).
    ASSERT_TRUE(r.take(R"({"next_batch": "s2", "rooms": {"join": {"!team:example.org": {"timeline": {"events": [
        {"type": "m.room.message", "event_id": "$7", "sender": "@bora:example.org", "origin_server_ts": 4100, "content": {"msgtype": "m.text", "body": "ok"}}]}}}}})"));
    EXPECT_EQ(team.messages.size(), 8u);

    // The answer to our request comes before the sync does: the message gets its ID and isn't doubled after.
    r.sending("!team:example.org", "t2", "second", 5000);
    r.sent("!team:example.org", "t2", R"({"event_id": "$12"})");
    ASSERT_TRUE(r.take(R"({"next_batch": "s3", "rooms": {"join": {"!team:example.org": {"timeline": {"events": [
        {"type": "m.room.message", "event_id": "$12", "sender": "@anna:example.org", "origin_server_ts": 5001, "content": {"msgtype": "m.text", "body": "second"}, "unsigned": {"transaction_id": "t2"}}]}}}}})"));
    EXPECT_EQ(team.messages.size(), 9u);
    r.sending("!team:example.org", "t3", "lost", 6000);
    r.failed("!team:example.org", "t3");
    EXPECT_TRUE(team.messages.back().failed);

    // A gap: what was held goes. Leaving a room: it goes.
    ASSERT_TRUE(r.take(R"({"next_batch": "s4", "rooms": {"join": {"!team:example.org": {"timeline": {"limited": true, "prev_batch": "p9", "events": [
        {"type": "m.room.message", "event_id": "$20", "sender": "@bora:example.org", "origin_server_ts": 9000, "content": {"msgtype": "m.text", "body": "later"}}]}}},
        "leave": {"!dm:example.org": {}}}})"));
    ASSERT_EQ(team.messages.size(), 1u);
    EXPECT_EQ(team.earlier, "p9");
    EXPECT_EQ(r.rooms.count("!dm:example.org"), 0u);

    // Older messages, asked for: they go before, in order, and the place to ask from moves back.
    ASSERT_TRUE(r.takeEarlier("!team:example.org", R"({"start": "p9", "end": "p8", "chunk": [
        {"type": "m.room.message", "event_id": "$19", "sender": "@bora:example.org", "origin_server_ts": 8900, "content": {"msgtype": "m.text", "body": "b"}},
        {"type": "m.room.name", "state_key": "", "event_id": "$18b", "sender": "@anna:example.org", "origin_server_ts": 8850, "content": {"name": "Old name"}},
        {"type": "m.room.message", "event_id": "$18", "sender": "@bora:example.org", "origin_server_ts": 8800, "content": {"msgtype": "m.text", "body": "a"}}]})"));
    ASSERT_EQ(team.messages.size(), 4u);
    EXPECT_EQ(team.messages[0].text, "a");
    EXPECT_EQ(team.messages[1].what, Message::Renamed);
    EXPECT_EQ(team.messages[2].text, "b");
    EXPECT_EQ(team.messages[3].text, "later");
    EXPECT_EQ(team.earlier, "p8");
    EXPECT_EQ(team.title(r.me), "Team") << "an old name doesn't become the room's";

    EXPECT_FALSE(r.take("{}"));
    EXPECT_FALSE(r.take("<html>"));
    EXPECT_EQ(r.since, "s4");
}
