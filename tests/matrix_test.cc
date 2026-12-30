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

TEST(Files, AddressesAndWhatsSaidOfThem) {
    EXPECT_EQ(chat::matrix::filePath("mxc://example.org/abc"), "/_matrix/client/v1/media/download/example.org/abc");
    EXPECT_EQ(chat::matrix::filePath("mxc://example.org/a b", true), "/_matrix/media/v3/download/example.org/a%20b");
    for (const char* bad : {"", "https://example.org/abc", "mxc://example.org", "mxc:///abc", "mxc://example.org/", "mxc://example.org/a/b", "mxc://a/../b", "mxc://../abc", "mxc://example.org/.."})
        EXPECT_EQ(chat::matrix::filePath(bad), "") << bad;
    EXPECT_EQ(chat::matrix::picturePath("mxc://example.org/..", 10, 10), "");
    EXPECT_EQ(chat::matrix::oldPicturePath(chat::matrix::picturePath("mxc://example.org/abc", 320, 240)), "/_matrix/media/v3/thumbnail/example.org/abc?width=320&height=240&method=scale");
    EXPECT_EQ(chat::matrix::oldPicturePath("/elsewhere"), "");
    EXPECT_EQ(chat::matrix::typeOf("Holiday.JPG"), "image/jpeg");
    EXPECT_EQ(chat::matrix::typeOf("notes"), "application/octet-stream");
    EXPECT_EQ(chat::matrix::typeOf("a.tar.gz"), "application/octet-stream");
    EXPECT_TRUE(chat::matrix::isPicture(chat::matrix::typeOf("x.webp")));
    EXPECT_FALSE(chat::matrix::isPicture(chat::matrix::typeOf("x.svg"))) << "a drawing with scripts in it isn't shown as a picture";
    EXPECT_EQ(chat::matrix::uploaded(R"({"content_uri": "mxc://example.org/new"})"), "mxc://example.org/new");
    EXPECT_EQ(chat::matrix::uploaded(R"({"content_uri": "https://example.org/new"})"), "");
    EXPECT_EQ(chat::matrix::uploaded("nothing"), "");

    const Request up = ask::upload("my file.png", "image/png", std::string("\x89PNG\0\1", 6));
    EXPECT_EQ(up.method, "POST");
    EXPECT_EQ(up.path, "/_matrix/media/v3/upload?filename=my%20file.png");
    EXPECT_EQ(up.type, "image/png");
    EXPECT_EQ(up.body.size(), 6u);
    EXPECT_TRUE(up.large);
    const Request send = ask::sendFile("!r:example.org", "t9", true, "my file.png", "mxc://example.org/new", "image/png", 6, 640, 480);
    EXPECT_EQ(send.path, "/_matrix/client/v3/rooms/%21r%3Aexample.org/send/m.room.message/t9");
    json::Value b;
    ASSERT_TRUE(json::read(send.body, b));
    EXPECT_EQ(b["msgtype"].str(), "m.image");
    EXPECT_EQ(b["body"].str(), "my file.png");
    EXPECT_EQ(b["url"].str(), "mxc://example.org/new");
    EXPECT_EQ(b["info"]["w"].integer(), 640);
    EXPECT_EQ(b["info"]["size"].integer(), 6);
    ASSERT_TRUE(json::read(ask::sendFile("!r:example.org", "t9", false, "a.pdf", "mxc://example.org/new", "application/pdf", 9, 0, 0).body, b));
    EXPECT_EQ(b["msgtype"].str(), "m.file");
    EXPECT_FALSE(b["info"].has("w"));
}

TEST(Files, AreReadFromARoomsMessages) {
    Rooms rooms;
    rooms.me = "@anna:example.org";
    ASSERT_TRUE(rooms.take(R"({"next_batch": "s1", "rooms": {"join": {"!r:example.org": {"timeline": {"events": [
        {"type": "m.room.message", "event_id": "$p", "sender": "@bob:example.org", "origin_server_ts": 1,
         "content": {"msgtype": "m.image", "body": "look at this", "filename": "cat.jpg", "url": "mxc://example.org/cat", "info": {"w": 800, "h": 600, "size": 12345}}},
        {"type": "m.room.message", "event_id": "$f", "sender": "@bob:example.org", "origin_server_ts": 2,
         "content": {"msgtype": "m.file", "body": "plan.pdf", "url": "mxc://example.org/plan", "info": {"size": -5, "w": 99999999}}},
        {"type": "m.room.message", "event_id": "$e", "sender": "@bob:example.org", "origin_server_ts": 3,
         "content": {"msgtype": "m.image", "body": "secret.jpg", "file": {"url": "mxc://example.org/enc"}}}
    ]}}}}})"));
    const auto& ms = rooms.rooms["!r:example.org"].messages;
    ASSERT_EQ(ms.size(), 3u);
    EXPECT_EQ(ms[0].kind, Message::Picture);
    EXPECT_EQ(ms[0].text, "cat.jpg");
    EXPECT_EQ(ms[0].address, "mxc://example.org/cat");
    EXPECT_EQ(ms[0].w, 800);
    EXPECT_EQ(ms[0].h, 600);
    EXPECT_EQ(ms[0].size, 12345);
    EXPECT_EQ(ms[1].kind, Message::File);
    EXPECT_EQ(ms[1].size, 0) << "a size that makes no sense isn't believed";
    EXPECT_EQ(ms[1].w, 0);
    EXPECT_NE(ms[2].kind, Message::Other) << "a file with a key of its own has its address with the key";
    EXPECT_FALSE(ms[2].address.empty());
    EXPECT_FALSE(ms[2].opens.empty());
    EXPECT_TRUE(ms[0].opens.empty());

    rooms.sendingFile("!r:example.org", "t1", "mine.png", 77, 4);
    EXPECT_EQ(rooms.rooms["!r:example.org"].messages.back().text, "mine.png");
    EXPECT_EQ(rooms.rooms["!r:example.org"].messages.back().kind, Message::File);
    rooms.failed("!r:example.org", "t1");
    EXPECT_TRUE(rooms.rooms["!r:example.org"].messages.back().failed);
}

TEST(Rooms, SayWhatCameJustNow) {
    Rooms rooms;
    rooms.me = "@anna:example.org";
    const auto msg = [](const char* id, const char* from, const char* body) {
        return std::string(R"({"type": "m.room.message", "event_id": ")") + id + R"(", "sender": ")" + from + R"(", "origin_server_ts": 5, "content": {"msgtype": "m.text", "body": ")" + body + R"("}})";
    };
    const auto sync = [](const char* batch, const std::string& events, const char* counts = "") {
        return std::string(R"({"next_batch": ")") + batch + R"(", "rooms": {"join": {"!r:example.org": {"timeline": {"events": [)" + events + "]}" + counts + "}}}}";
    };
    // What was there already when the app started isn't news.
    ASSERT_TRUE(rooms.take(sync("s1", msg("$a", "@bob:example.org", "old"), R"(, "unread_notifications": {"notification_count": 1})")));
    EXPECT_TRUE(rooms.fresh.empty());
    // Others' messages are; ours, and what's been seen before, aren't.
    ASSERT_TRUE(rooms.take(sync("s2", msg("$a", "@bob:example.org", "old") + "," + msg("$b", "@bob:example.org", "new") + "," + msg("$c", "@anna:example.org", "mine"),
                                R"(, "unread_notifications": {"notification_count": 2})")));
    ASSERT_EQ(rooms.fresh.size(), 1u);
    EXPECT_EQ(rooms.fresh[0].first, "!r:example.org");
    EXPECT_EQ(rooms.fresh[0].second.text, "new");
    // A server that doesn't count says nothing against it.
    ASSERT_TRUE(rooms.take(sync("s3", msg("$d", "@bob:example.org", "more"))));
    EXPECT_EQ(rooms.fresh.size(), 1u);
    // A room the server counts nothing unread in (muted, or read on a phone) stays quiet; so does somebody joining.
    ASSERT_TRUE(rooms.take(sync("s4", msg("$e", "@bob:example.org", "quiet"), R"(, "unread_notifications": {"notification_count": 0})")));
    EXPECT_TRUE(rooms.fresh.empty());
    ASSERT_TRUE(rooms.take(sync("s5", R"({"type": "m.room.member", "event_id": "$j", "sender": "@carl:example.org", "state_key": "@carl:example.org", "origin_server_ts": 6, "content": {"membership": "join"}})")));
    EXPECT_TRUE(rooms.fresh.empty());
}

TEST(Rooms, SayWhoInvitedUsJustNow) {
    Rooms rooms;
    rooms.me = "@anna:example.org";
    const auto invite = [](const char* batch, const char* room) {
        return std::string(R"({"next_batch": ")") + batch + R"(", "rooms": {"invite": {")" + room + R"(": {"invite_state": {"events": [
            {"type": "m.room.name", "state_key": "", "sender": "@bob:example.org", "content": {"name": "Tea"}},
            {"type": "m.room.member", "state_key": "@bob:example.org", "sender": "@bob:example.org", "content": {"membership": "join", "displayname": "Bob"}},
            {"type": "m.room.member", "state_key": "@anna:example.org", "sender": "@bob:example.org", "content": {"membership": "invite"}}]}}}}})";
    };
    // One that was waiting when the app started is in the list, and not news.
    ASSERT_TRUE(rooms.take(invite("s1", "!old:example.org")));
    EXPECT_TRUE(rooms.invited.empty());
    EXPECT_EQ(rooms.rooms["!old:example.org"].invited_by, "@bob:example.org");
    ASSERT_TRUE(rooms.take(invite("s2", "!new:example.org")));
    ASSERT_EQ(rooms.invited.size(), 1u);
    EXPECT_EQ(rooms.invited[0], "!new:example.org");
    EXPECT_EQ(rooms.rooms["!new:example.org"].person(rooms.rooms["!new:example.org"].invited_by), "Bob");
    // Said once: the same invitation in a later sync isn't news again.
    ASSERT_TRUE(rooms.take(invite("s3", "!new:example.org")));
    EXPECT_TRUE(rooms.invited.empty());
}

TEST(Talks, WhatsTypedToBeginOne) {
    using chat::matrix::Wanted;
    const auto w = [](const char* typed) { return chat::matrix::wanted(typed, "example.org"); };
    EXPECT_EQ(w(" @bob:matrix.org ").kind, Wanted::Person);
    EXPECT_EQ(w(" @bob:matrix.org ").id, "@bob:matrix.org");
    EXPECT_EQ(w("bob").id, "@bob:example.org");
    EXPECT_EQ(w("@bob").id, "@bob:example.org");
    EXPECT_EQ(w("#tea:matrix.org").kind, Wanted::Room);
    EXPECT_EQ(w("!abc:matrix.org").id, "!abc:matrix.org");
    EXPECT_EQ(w("https://matrix.to/#/@bob:matrix.org").id, "@bob:matrix.org");
    EXPECT_EQ(w("https://matrix.to/#/%23tea%3Amatrix.org?via=matrix.org").id, "#tea:matrix.org");
    EXPECT_EQ(w("https://matrix.to/#/!abc:matrix.org/$event?via=x").id, "!abc:matrix.org");
    EXPECT_EQ(w("#tea:matrix.org").kind, Wanted::Room);
    for (const char* bad : {"", "   ", "#tea", "!abc", "@:x", "@", "two words", "https://example.org/x", "bob:example.org", "#:x", "@bob:", "a\tb", "https://matrix.to/#/"})
        EXPECT_EQ(w(bad).kind, Wanted::Nothing) << bad;
    EXPECT_EQ(chat::matrix::wanted("bob", "").kind, Wanted::Nothing) << "no server to put a bare name on";
    EXPECT_EQ(chat::matrix::wanted(std::string(300, 'a'), "example.org").kind, Wanted::Nothing);

    EXPECT_EQ(chat::matrix::roomIn(R"({"room_id": "!new:example.org"})"), "!new:example.org");
    EXPECT_EQ(chat::matrix::roomIn(R"({"room_id": "new"})"), "");
    EXPECT_EQ(chat::matrix::roomIn("<html>"), "");
    const Request set = ask::setDirect("@anna:example.org", R"({"@bob:example.org":["!new:example.org"]})");
    EXPECT_EQ(set.method, "PUT");
    EXPECT_EQ(set.path, "/_matrix/client/v3/user/%40anna%3Aexample.org/account_data/m.direct");
}

TEST(Talks, TheRoomsForOnePersonAreKeptWhole) {
    Rooms rooms;
    rooms.me = "@anna:example.org";
    ASSERT_TRUE(rooms.take(R"({"next_batch": "s1",
        "account_data": {"events": [{"type": "m.direct", "content": {"@bob:example.org": ["!gone:example.org", "!bob:example.org"], "@carl:example.org": ["!carl:example.org"]}}]},
        "rooms": {"join": {"!bob:example.org": {"timeline": {"events": []}}, "!new:example.org": {"timeline": {"events": []}}}}})"));
    EXPECT_TRUE(rooms.rooms["!bob:example.org"].direct);
    EXPECT_FALSE(rooms.rooms["!new:example.org"].direct);
    EXPECT_EQ(rooms.directWith("@bob:example.org"), "!bob:example.org");
    EXPECT_EQ(rooms.directWith("@carl:example.org"), "") << "a room we aren't in isn't one to open";
    EXPECT_EQ(rooms.directWith("@dora:example.org"), "");
    // A new one: what the server is given has the others in it still.
    json::Value all;
    ASSERT_TRUE(json::read(rooms.nowDirect("@dora:example.org", "!new:example.org"), all));
    EXPECT_EQ(all["@dora:example.org"].items.size(), 1u);
    EXPECT_EQ(all["@dora:example.org"].items[0].str(), "!new:example.org");
    EXPECT_EQ(all["@bob:example.org"].items.size(), 2u);
    EXPECT_EQ(all["@carl:example.org"].items[0].str(), "!carl:example.org");
    EXPECT_TRUE(rooms.rooms["!new:example.org"].direct);
    EXPECT_EQ(rooms.directWith("@dora:example.org"), "!new:example.org");
    ASSERT_TRUE(json::read(rooms.nowDirect("@dora:example.org", "!new:example.org"), all));
    EXPECT_EQ(all["@dora:example.org"].items.size(), 1u) << "noted once";
}

// ── The account's steps, with a made-up server in place of the network ────────────────────
#include "../src/account.h"

namespace {
struct Asked { std::string host; int port; std::string method, path, body, token; };
struct FakeServer {
    std::vector<Asked> asked;
    std::function<chat::HttpResult(const Asked&)> answer;
    chat::Transport transport() {
        return [this](const chat::Server& s, const Request& r, const std::string& token) {
            asked.push_back({s.host, s.port, r.method, r.path, r.body, r.with_token ? token : ""});
            return answer(asked.back());
        };
    }
};
chat::HttpResult http(long status, std::string body) { chat::HttpResult r; r.status = status; r.body = std::move(body); return r; }
}  // namespace

TEST(Account, ATypedServerIsAnAddressOrNothing) {
    const auto s = chat::serverFrom(" https://matrix.example.org/ ");
    ASSERT_TRUE(s);
    EXPECT_EQ(s->host, "matrix.example.org");
    EXPECT_EQ(s->port, 443);
    EXPECT_EQ(s->text(), "https://matrix.example.org");
    EXPECT_EQ(chat::serverFrom("example.org:8448")->text(), "https://example.org:8448");
    EXPECT_EQ(chat::serverFrom("http://localhost:8008")->text(), "http://localhost:8008");
    EXPECT_EQ(chat::serverFrom("Matrix.Example.ORG")->host, "matrix.example.org");
    for (const char* bad : {"", "http://example.org", "https://", "example.org:0", "example.org:99999", "example.org:80a", "user@example.org", "example.org/path", "a b.org", "example.org?x", "https://x\\y",
                            "example.org:80", "http://localhost", "[::1]:8008", "한글.kr", ".example.org", "example..org", "-x.org"})
        EXPECT_FALSE(chat::serverFrom(bad)) << bad;
}

TEST(Account, SignsInWhereTheNameSaysItsServerIs) {
    FakeServer f;
    f.answer = [](const Asked& a) {
        if (a.host == "example.org" && a.path == "/.well-known/matrix/client") return http(200, R"({"m.homeserver": {"base_url": "https://matrix.example.org"}})");
        if (a.host != "matrix.example.org") return http(404, "");
        if (a.method == "GET" && a.path == "/_matrix/client/v3/login") return http(200, R"({"flows": [{"type": "m.login.password"}]})");
        if (a.method == "POST" && a.path == "/_matrix/client/v3/login") return http(200, R"({"user_id": "@anna:example.org", "access_token": "tok", "device_id": "D"})");
        return http(404, "");
    };
    const chat::SignedIn in = chat::signIn(f.transport(), "", "@anna:example.org", "secret", "FreeBSD-X");
    ASSERT_EQ(in.why, chat::SignedIn::Ok);
    EXPECT_EQ(in.kept.server.host, "matrix.example.org");
    EXPECT_EQ(in.kept.session.token, "tok");
    ASSERT_EQ(f.asked.size(), 3u);
    EXPECT_EQ(f.asked[2].token, "") << "no token goes with signing in";
    json::Value b;
    ASSERT_TRUE(json::read(f.asked[2].body, b));
    EXPECT_EQ(b["identifier"]["user"].str(), "@anna:example.org");
    // Kept, and read back as it was; a changed file can't name a server typing couldn't.
    const auto back = chat::Kept::from(in.kept.text());
    ASSERT_TRUE(back);
    EXPECT_EQ(back->server.text(), "https://matrix.example.org");
    EXPECT_EQ(back->session.user_id, "@anna:example.org");
    EXPECT_FALSE(chat::Kept::from(R"({"host": "example.org", "port": 80, "https": false, "user_id": "@a:b", "token": "t"})"));
    EXPECT_FALSE(chat::Kept::from(R"({"host": "evil.org/x", "port": 443, "https": true, "user_id": "@a:b", "token": "t"})"));
    EXPECT_FALSE(chat::Kept::from("{}"));
}

TEST(Account, SaysWhySigningInFailed) {
    const auto with = [](std::function<chat::HttpResult(const Asked&)> answer, const char* server = "example.org", const char* user = "anna") {
        FakeServer f;
        f.answer = std::move(answer);
        return chat::signIn(f.transport(), server, user, "pw", "FreeBSD-X");
    };
    const auto flows = [](const Asked& a) { return a.method == "GET" && a.path == "/_matrix/client/v3/login"; };
    EXPECT_EQ(with([](const Asked&) { return http(200, "x"); }, "not a server").why, chat::SignedIn::BadServer);
    EXPECT_EQ(with([](const Asked&) { chat::HttpResult r; r.error = "no route"; return r; }).why, chat::SignedIn::NoAnswer);
    EXPECT_EQ(with([](const Asked&) { chat::HttpResult r; r.refused = true; return r; }).why, chat::SignedIn::Refused);
    EXPECT_EQ(with([](const Asked&) { return http(200, "<html>a web site</html>"); }).why, chat::SignedIn::NotMatrix);
    EXPECT_EQ(with([&](const Asked& a) { return flows(a) ? http(200, R"({"flows": [{"type": "m.login.sso"}]})") : http(404, ""); }).why, chat::SignedIn::NoPasswords);
    EXPECT_EQ(with([&](const Asked& a) { return flows(a) ? http(200, R"({"flows": [{"type": "m.login.password"}]})") : a.method == "POST" ? http(403, R"({"errcode": "M_FORBIDDEN", "error": "Invalid username or password"})") : http(404, ""); }).why,
              chat::SignedIn::WrongPassword);
    const chat::SignedIn slow = with([&](const Asked& a) { return flows(a) ? http(200, R"({"flows": [{"type": "m.login.password"}]})") : a.method == "POST" ? http(429, R"({"errcode": "M_LIMIT_EXCEEDED", "retry_after_ms": 5000})") : http(404, ""); });
    EXPECT_EQ(slow.why, chat::SignedIn::TooMany);
    EXPECT_EQ(slow.wait_ms, 5000);
    // A .well-known that names something that isn't a server is passed over, and the name itself is asked.
    FakeServer f;
    f.answer = [&](const Asked& a) {
        if (a.path == "/.well-known/matrix/client") return http(200, R"({"m.homeserver": {"base_url": "http://192.168.0.1"}})");
        return flows(a) ? http(200, R"({"flows": [{"type": "m.login.password"}]})") : http(200, R"({"user_id": "@anna:example.org:8448", "access_token": "t", "device_id": "D"})");
    };
    const chat::SignedIn in = chat::signIn(f.transport(), "example.org:8448", "anna", "pw", "x");
    ASSERT_EQ(in.why, chat::SignedIn::Ok);
    EXPECT_EQ(in.kept.server.text(), "https://example.org:8448");
    for (const Asked& a : f.asked) EXPECT_EQ(a.host, "example.org");
}

TEST(Account, SyncsTurnByTurnAndSends) {
    FakeServer f;
    chat::Kept kept;
    kept.server = *chat::serverFrom("matrix.example.org");
    kept.session = {"@anna:example.org", "tok", "D", {}};
    Rooms rooms;
    rooms.me = kept.session.user_id;
    int turn = 0;
    f.answer = [&](const Asked& a) {
        if (a.method == "PUT") return a.path.find("/send/m.room.message/t1") != std::string::npos ? http(200, R"({"event_id": "$sent"})") : http(500, "");
        switch (turn++) {
            case 0: return http(200, R"({"next_batch": "s1", "rooms": {"join": {"!r:example.org": {"timeline": {"events": []}}}}})");
            case 1: { chat::HttpResult r; r.error = "the cable is out"; return r; }
            case 2: return http(502, "<html>Bad Gateway</html>");
            case 3: return http(429, R"({"errcode": "M_LIMIT_EXCEEDED", "retry_after_ms": 1500})");
            case 4: return http(200, R"({"next_batch": "s2"})");
            default: return http(401, R"({"errcode": "M_UNKNOWN_TOKEN", "error": "Invalid access token"})");
        }
    };
    const chat::Transport go = f.transport();
    EXPECT_EQ(chat::syncOnce(go, kept, rooms, 0).what, chat::Turn::Took);
    EXPECT_EQ(f.asked.back().token, "tok");
    EXPECT_NE(f.asked.back().path.find("timeout=0"), std::string::npos);
    chat::Turn t = chat::syncOnce(go, kept, rooms, 0);
    EXPECT_EQ(t.what, chat::Turn::Retry);
    EXPECT_EQ(t.wait_ms, 1000);
    EXPECT_NE(f.asked.back().path.find("since=s1"), std::string::npos);
    t = chat::syncOnce(go, kept, rooms, 1);
    EXPECT_EQ(t.wait_ms, 2000);
    t = chat::syncOnce(go, kept, rooms, 2);
    EXPECT_EQ(t.wait_ms, 1500) << "the server's own wait";
    EXPECT_EQ(chat::syncOnce(go, kept, rooms, 3).what, chat::Turn::Took);
    EXPECT_EQ(rooms.since, "s2");
    EXPECT_EQ(chat::syncOnce(go, kept, rooms, 0).what, chat::Turn::SignedOut);
    EXPECT_EQ(chat::patience(0), 0);
    EXPECT_EQ(chat::patience(5), 16000);
    EXPECT_EQ(chat::patience(50), 60000);

    rooms.sending("!r:example.org", "t1", "hello", 1);
    EXPECT_TRUE(chat::sendOne(go, kept, rooms, "!r:example.org", "t1", "hello"));
    EXPECT_EQ(rooms.rooms["!r:example.org"].messages.back().id, "$sent");
    rooms.sending("!r:example.org", "t2", "lost", 2);
    EXPECT_FALSE(chat::sendOne(go, kept, rooms, "!r:example.org", "t2", "lost"));
    EXPECT_TRUE(rooms.rooms["!r:example.org"].messages.back().failed);
}
