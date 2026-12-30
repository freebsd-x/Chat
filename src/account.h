#pragma once
// An account's dealings with its homeserver, a step at a time: finding the server, signing
// in, one turn of the sync, sending. Each step is given the way to send a request (the
// Transport: http.h's send, or a test's own), so nothing here knows about sockets or threads.

#include "http.h"
#include "matrix/rooms.h"

#include <functional>

namespace chat {

using Transport = std::function<HttpResult(const Server&, const matrix::Request&, const std::string& token)>;

// What's kept of an account between runs.
struct Kept {
    Server server;
    matrix::Session session;
    [[nodiscard]] std::string text() const {
        json::Value v = json::Value::object();
        v.set("host", json::Value::of(server.host)).set("port", json::Value::of(int64_t{server.port})).set("https", json::Value::of(server.https))
         .set("user_id", json::Value::of(session.user_id)).set("token", json::Value::of(session.token)).set("device_id", json::Value::of(session.device_id));
        return json::text(v);
    }
    static std::optional<Kept> from(std::string_view text) {
        json::Value v;
        if (!json::read(text, v)) return std::nullopt;
        Kept k;
        k.server.host = v["host"].str();
        k.server.port = static_cast<int>(v["port"].integer());
        k.server.https = v["https"].truth();
        k.session = {v["user_id"].str(), v["token"].str(), v["device_id"].str(), {}};
        // (Read back through the same door as what's typed: a file that was changed can't name what typing couldn't.)
        const auto again = serverFrom(k.server.text());
        if (!again || again->host != k.server.host || again->port != k.server.port || k.session.user_id.empty() || k.session.token.empty()) return std::nullopt;
        return k;
    }
};

struct SignedIn {
    enum Why { Ok, BadServer, BadName, NoAnswer, NotMatrix, NoPasswords, WrongPassword, TooMany, Refused, Other } why = Other;
    Kept kept;
    std::string detail;         // NoAnswer: the transport's words; Other: the server's code, for a log
    int64_t wait_ms = 0;        // TooMany: before trying again
};

// `typed_server` may be empty if `typed_user` is a whole ID (@anna:example.org): then the ID's server is asked.
inline SignedIn signIn(const Transport& go, std::string_view typed_server, std::string_view typed_user, const std::string& password, const std::string& device_name) {
    SignedIn out;
    std::string name = typed_server.empty() ? matrix::serverOf(matrix::userId(typed_user, "")) : std::string(typed_server);
    const auto named = serverFrom(name);
    if (!named) { out.why = SignedIn::BadServer; return out; }
    Server server = *named;
    // The name people give is often not where the homeserver is: the name's own site says where (if it says anything).
    {
        const HttpResult wk = go(server, matrix::ask::wellKnown(), "");
        if (wk.refused) { out.why = SignedIn::Refused; out.detail = wk.error; return out; }
        if (wk.ok()) if (const std::string base = matrix::baseFrom(wk.body); !base.empty()) if (const auto there = serverFrom(base)) server = *there;
    }
    const HttpResult flows = go(server, matrix::ask::loginFlows(), "");
    if (flows.refused) { out.why = SignedIn::Refused; out.detail = flows.error; return out; }
    if (flows.status == 0) { out.why = SignedIn::NoAnswer; out.detail = flows.error; return out; }
    json::Value j;
    if (!flows.ok() || !json::read(flows.body, j) || !j.has("flows")) { out.why = SignedIn::NotMatrix; return out; }
    if (!matrix::takesPasswords(flows.body)) { out.why = SignedIn::NoPasswords; return out; }
    // (The ID's server part is the name that was typed, not where its homeserver turned out to be.)
    const std::string id = matrix::userId(typed_user, named->port == 443 ? named->host : named->host + ":" + std::to_string(named->port));
    if (id.empty()) { out.why = SignedIn::BadName; return out; }
    const HttpResult login = go(server, matrix::ask::login(id, password, device_name), "");
    if (login.status == 0) { out.why = login.refused ? SignedIn::Refused : SignedIn::NoAnswer; out.detail = login.error; return out; }
    if (!login.ok()) {
        const matrix::Failure f = matrix::failure(login.body);
        out.detail = f.code;
        out.wait_ms = f.retry_ms;
        out.why = f.code == "M_FORBIDDEN" || f.code == "M_USER_DEACTIVATED" || f.code == "M_INVALID_USERNAME" ? SignedIn::WrongPassword : f.code == "M_LIMIT_EXCEEDED" ? SignedIn::TooMany : SignedIn::Other;
        return out;
    }
    const auto session = matrix::session(login.body);
    if (!session) { out.why = SignedIn::NotMatrix; return out; }
    out.kept.server = server;
    if (!session->base.empty()) if (const auto there = serverFrom(session->base)) out.kept.server = *there;
    out.kept.session = *session;
    out.kept.session.base.clear();
    out.why = SignedIn::Ok;
    return out;
}

struct Turn {
    enum What { Took, SignedOut, Retry, Refused } what = Retry;
    int64_t wait_ms = 0;        // Retry: before the next turn
    std::string detail;
};
// How long to wait after `failures` turns in a row that didn't work: 1 s, 2, 4 ... a minute at most.
inline int64_t patience(int failures) { return failures <= 0 ? 0 : 1000ll << std::min(failures - 1, 6) > 60000 ? 60000 : 1000ll << std::min(failures - 1, 6); }

// What a sync request's answer means, taken into `rooms` if it's one.
inline Turn afterSync(const HttpResult& r, matrix::Rooms& rooms, int failures_before) {
    Turn t;
    if (r.refused) { t.what = Turn::Refused; t.detail = r.error; return t; }
    if (r.ok() && rooms.take(r.body)) { t.what = Turn::Took; return t; }
    t.wait_ms = patience(failures_before + 1);
    if (r.status == 0) { t.detail = r.error; return t; }
    const matrix::Failure f = matrix::failure(r.body);
    t.detail = f.code;
    if (f.signed_out || f.code == "M_MISSING_TOKEN") { t.what = Turn::SignedOut; t.wait_ms = 0; }
    else if (f.code == "M_LIMIT_EXCEEDED" && f.retry_ms > 0) t.wait_ms = std::min<int64_t>(f.retry_ms, 60000);
    return t;
}
// One turn of the sync: what's new since the last is asked for (the server may hold the answer `hold_ms`) and taken into `rooms`.
inline Turn syncOnce(const Transport& go, const Kept& kept, matrix::Rooms& rooms, int failures_before, int hold_ms = 30000) {
    return afterSync(go(kept.server, matrix::ask::sync(rooms.since, hold_ms), kept.session.token), rooms, failures_before);
}

// A message of ours, already shown by rooms.sending(): sent, and marked as it went. False: it failed (and is marked so).
inline bool sendOne(const Transport& go, const Kept& kept, matrix::Rooms& rooms, const std::string& room, const std::string& txn, const std::string& text) {
    HttpResult r = go(kept.server, matrix::ask::sendText(room, txn, text), kept.session.token);
    // (Told to slow down: once more after the wait it names, under the same name, so it can't be doubled. The caller sleeps.)
    if (r.ok()) { rooms.sent(room, txn, r.body); return true; }
    rooms.failed(room, txn);
    return false;
}

}  // namespace chat
