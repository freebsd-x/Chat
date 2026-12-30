#pragma once
// The Matrix client-server API (v3), the part a chat app needs: what to ask a homeserver,
// and what its answers say. Nothing here touches the network: a Request is handed to
// whoever does (the desktop's Fetch service), and the answer's text is given back to be read.
// Written from the Matrix specification (spec.matrix.org, Client-Server API). MIT.

#include "json.h"

#include <map>
#include <optional>

namespace chat::matrix {

struct Request {
    std::string method = "GET";
    std::string path;           // from the homeserver's base address, query included
    std::string body;           // JSON, or nothing
    bool with_token = true;     // sent with "Authorization: Bearer <access token>"
    int wait_ms = 0;            // how long the server may hold it before answering (sync)
    std::string type = "application/json";      // what the body is
    bool large = false;         // a file going up or coming down: given time while it's moving
};

// A part of a path or a query's value, with everything but letters, digits and -._~ escaped.
inline std::string escaped(std::string_view s) {
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    for (const char ch : s) {
        const auto c = static_cast<uint8_t>(ch);
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~') out += ch;
        else { out += '%'; out += hex[c >> 4]; out += hex[c & 15]; }
    }
    return out;
}

// "@anna:example.org" -> "example.org" (and "example.org:8448" keeps its port). Nothing if it isn't an ID of that kind.
inline std::string serverOf(std::string_view id) {
    const size_t colon = id.find(':');
    if (id.size() < 4 || (id[0] != '@' && id[0] != '!' && id[0] != '#') || colon == std::string_view::npos || colon < 2 || colon + 1 >= id.size()) return {};
    return std::string(id.substr(colon + 1));
}

// What's typed at sign-in, to a user ID: "anna" with the server typed beside it, or "@anna:example.org" whole.
inline std::string userId(std::string_view typed, std::string_view server) {
    while (!typed.empty() && typed.front() == ' ') typed.remove_prefix(1);
    while (!typed.empty() && typed.back() == ' ') typed.remove_suffix(1);
    if (typed.empty()) return {};
    if (typed.front() == '@' && typed.find(':') != std::string_view::npos) return std::string(typed);
    if (typed.front() == '@') typed.remove_prefix(1);
    if (server.empty() || typed.empty()) return {};
    return "@" + std::string(typed) + ":" + std::string(server);
}

namespace ask {
// Where a server name's homeserver really is (https://<server name>/.well-known/matrix/client): asked of the name itself.
inline Request wellKnown() { return {"GET", "/.well-known/matrix/client", "", false, 0}; }
inline Request versions() { return {"GET", "/_matrix/client/versions", "", false, 0}; }
inline Request loginFlows() { return {"GET", "/_matrix/client/v3/login", "", false, 0}; }
inline Request login(const std::string& user_id, const std::string& password, const std::string& device_name) {
    json::Value id = json::Value::object();
    id.set("type", json::Value::of("m.id.user")).set("user", json::Value::of(user_id));
    json::Value b = json::Value::object();
    b.set("type", json::Value::of("m.login.password")).set("identifier", std::move(id)).set("password", json::Value::of(password))
     .set("initial_device_display_name", json::Value::of(device_name));
    return {"POST", "/_matrix/client/v3/login", json::text(b), false, 0};
}
inline Request logout() { return {"POST", "/_matrix/client/v3/logout", "{}", true, 0}; }
inline Request whoAmI() { return {"GET", "/_matrix/client/v3/account/whoami", "", true, 0}; }
// What's new since `since` ("" the first time: everything, the last 30 messages of each room).
// The server holds the answer up to `wait_ms` if there's nothing.
inline Request sync(const std::string& since, int wait_ms) {
    // Members are sent only as they're needed to show who wrote what (lazy loading).
    static const char* filter = R"({"room":{"timeline":{"limit":30},"state":{"lazy_load_members":true}},"presence":{"types":[]}})";
    std::string path = "/_matrix/client/v3/sync?filter=" + escaped(filter) + "&timeout=" + std::to_string(since.empty() ? 0 : wait_ms);
    if (!since.empty()) path += "&since=" + escaped(since);
    return {"GET", path, "", true, since.empty() ? 0 : wait_ms};
}
// Messages before `from` (a room's prev_batch), the newest first.
inline Request earlier(const std::string& room, const std::string& from, int limit = 30) {
    return {"GET", "/_matrix/client/v3/rooms/" + escaped(room) + "/messages?dir=b&limit=" + std::to_string(limit) + "&from=" + escaped(from), "", true, 0};
}
// `txn`: a name of our own for this message, new for each (sent again with the same one, it's the same message).
inline Request sendText(const std::string& room, const std::string& txn, const std::string& text) {
    json::Value b = json::Value::object();
    b.set("msgtype", json::Value::of("m.text")).set("body", json::Value::of(text));
    return {"PUT", "/_matrix/client/v3/rooms/" + escaped(room) + "/send/m.room.message/" + escaped(txn), json::text(b), true, 0};
}
inline Request read(const std::string& room, const std::string& event) {
    json::Value b = json::Value::object();
    b.set("m.fully_read", json::Value::of(event)).set("m.read", json::Value::of(event));
    return {"POST", "/_matrix/client/v3/rooms/" + escaped(room) + "/read_markers", json::text(b), true, 0};
}
inline Request typing(const std::string& room, const std::string& me, bool on) {
    json::Value b = json::Value::object();
    b.set("typing", json::Value::of(on));
    if (on) b.set("timeout", json::Value::of(int64_t{20000}));
    return {"PUT", "/_matrix/client/v3/rooms/" + escaped(room) + "/typing/" + escaped(me), json::text(b), true, 0};
}
inline Request join(const std::string& room_or_alias) { return {"POST", "/_matrix/client/v3/join/" + escaped(room_or_alias), "{}", true, 0}; }
inline Request leave(const std::string& room) { return {"POST", "/_matrix/client/v3/rooms/" + escaped(room) + "/leave", "{}", true, 0}; }
// A room with one other person in it, for talking with them alone.
inline Request direct(const std::string& other) {
    json::Value b = json::Value::object();
    b.set("preset", json::Value::of("trusted_private_chat")).set("is_direct", json::Value::of(true)).set("invite", json::Value::array().add(json::Value::of(other)));
    return {"POST", "/_matrix/client/v3/createRoom", json::text(b), true, 0};
}
// What the server keeps of the rooms for talking with one person (`content`: Rooms::nowDirect's).
inline Request setDirect(const std::string& me, std::string content) {
    return {"PUT", "/_matrix/client/v3/user/" + escaped(me) + "/account_data/m.direct", std::move(content), true, 0};
}
// A file put on the server (its answer names the mxc:// address it has there).
inline Request upload(const std::string& name, const std::string& type, std::string bytes) {
    Request r{"POST", "/_matrix/media/v3/upload?filename=" + escaped(name), std::move(bytes), true, 0};
    r.type = type.empty() ? "application/octet-stream" : type;
    r.large = true;
    return r;
}
// A message that is a picture (w and h its size, if known) or another file, already on the server at `mxc`.
inline Request sendFile(const std::string& room, const std::string& txn, bool picture, const std::string& name, const std::string& mxc, const std::string& type, int64_t size, int w, int h) {
    json::Value info = json::Value::object();
    info.set("size", json::Value::of(size));
    if (!type.empty()) info.set("mimetype", json::Value::of(type));
    if (picture && w > 0 && h > 0) info.set("w", json::Value::of(int64_t{w})).set("h", json::Value::of(int64_t{h}));
    json::Value b = json::Value::object();
    b.set("msgtype", json::Value::of(picture ? "m.image" : "m.file")).set("body", json::Value::of(name)).set("filename", json::Value::of(name)).set("url", json::Value::of(mxc)).set("info", std::move(info));
    return {"PUT", "/_matrix/client/v3/rooms/" + escaped(room) + "/send/m.room.message/" + escaped(txn), json::text(b), true, 0};
}
}  // namespace ask

// "mxc://example.org/abc" -> the path its picture is fetched from (with the token), made no
// larger than w by h; nothing if it isn't such an address.
inline std::string picturePath(std::string_view mxc, int w, int h) {
    if (mxc.substr(0, 6) != "mxc://") return {};
    const std::string_view rest = mxc.substr(6);
    const size_t slash = rest.find('/');
    if (slash == std::string_view::npos || slash == 0 || slash + 1 >= rest.size() || rest.find('/', slash + 1) != std::string_view::npos) return {};
    if (rest.substr(0, slash).find_first_not_of('.') == std::string_view::npos || rest.substr(slash + 1).find_first_not_of('.') == std::string_view::npos) return {};      // ("." and ".." are places, not names)
    return "/_matrix/client/v1/media/thumbnail/" + escaped(rest.substr(0, slash)) + "/" + escaped(rest.substr(slash + 1)) + "?width=" + std::to_string(w) + "&height=" + std::to_string(h) + "&method=scale";
}

// "mxc://example.org/abc" -> the path the whole file is fetched from (with the token). `old`:
// where servers from before 2024 have it (asked without a token's need, if the first isn't known there).
inline std::string filePath(std::string_view mxc, bool old = false) {
    if (mxc.substr(0, 6) != "mxc://") return {};
    const std::string_view rest = mxc.substr(6);
    const size_t slash = rest.find('/');
    if (slash == std::string_view::npos || slash == 0 || slash + 1 >= rest.size() || rest.find('/', slash + 1) != std::string_view::npos) return {};
    if (rest.substr(0, slash).find_first_not_of('.') == std::string_view::npos || rest.substr(slash + 1).find_first_not_of('.') == std::string_view::npos) return {};      // ("." and ".." are places, not names)
    return std::string(old ? "/_matrix/media/v3/download/" : "/_matrix/client/v1/media/download/") + escaped(rest.substr(0, slash)) + "/" + escaped(rest.substr(slash + 1));
}
// The same for a picture made small, from the path picturePath gives.
inline std::string oldPicturePath(std::string path) {
    const std::string now = "/_matrix/client/v1/media/thumbnail/";
    return path.compare(0, now.size(), now) == 0 ? "/_matrix/media/v3/thumbnail/" + path.substr(now.size()) : std::string();
}
// What a file is, by its name's ending: what's said of it when it's sent. Pictures we can show are told apart from the rest.
inline std::string typeOf(std::string_view name) {
    const size_t dot = name.rfind('.');
    std::string end;
    if (dot != std::string_view::npos) for (const char c : name.substr(dot + 1)) end += c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    static const std::pair<const char*, const char*> known[] = {
        {"jpg", "image/jpeg"}, {"jpeg", "image/jpeg"}, {"png", "image/png"}, {"gif", "image/gif"}, {"webp", "image/webp"}, {"bmp", "image/bmp"},
        {"pdf", "application/pdf"}, {"txt", "text/plain"}, {"zip", "application/zip"}, {"mp3", "audio/mpeg"}, {"flac", "audio/flac"}, {"ogg", "audio/ogg"},
        {"wav", "audio/wav"}, {"mp4", "video/mp4"}, {"mkv", "video/x-matroska"}, {"webm", "video/webm"}};
    for (const auto& [e, t] : known) if (end == e) return t;
    return "application/octet-stream";
}
inline bool isPicture(std::string_view type) { return type == "image/jpeg" || type == "image/png" || type == "image/gif" || type == "image/webp" || type == "image/bmp"; }
// The address an upload's answer gives; nothing if it isn't one.
inline std::string uploaded(std::string_view body) {
    json::Value j;
    if (!json::read(body, j)) return {};
    const std::string& at = j["content_uri"].str();
    return filePath(at).empty() ? std::string() : at;
}

// What somebody typed to begin talking: a person ("@anna:example.org", "anna" on our own server), a room by its
// address or ID ("#tea:example.org", "!abc:example.org"), or a matrix.to link to either. Nothing if it's none of those.
struct Wanted {
    enum Kind { Nothing, Person, Room } kind = Nothing;
    std::string id;
};
inline Wanted wanted(std::string_view typed, std::string_view my_server) {
    while (!typed.empty() && (typed.front() == ' ' || typed.front() == '\t')) typed.remove_prefix(1);
    while (!typed.empty() && (typed.back() == ' ' || typed.back() == '\t' || typed.back() == '\n' || typed.back() == '\r')) typed.remove_suffix(1);
    std::string t(typed);
    for (const char* link : {"https://matrix.to/#/", "http://matrix.to/#/", "matrix.to/#/"})
        if (t.compare(0, std::strlen(link), link) == 0) {
            t.erase(0, std::strlen(link));
            if (const size_t more = t.find_first_of("/?"); more != std::string::npos) t.resize(more);      // (an event in the room, or the servers to go by)
            // (A link has its signs written as %23, %40, %21, %3A.)
            std::string plain;
            for (size_t i = 0; i < t.size(); ++i) {
                const auto hex = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
                if (t[i] == '%' && i + 2 < t.size() + 0 && hex(t[i + 1]) >= 0 && hex(t[i + 2]) >= 0) { plain += static_cast<char>(hex(t[i + 1]) * 16 + hex(t[i + 2])); i += 2; }
                else plain += t[i];
            }
            t = plain;
            break;
        }
    if (t.empty() || t.size() > 255) return {};
    for (const char c : t) if (static_cast<unsigned char>(c) <= 0x20 || c == 0x7f) return {};
    const size_t colon = t.find(':');
    const bool whole = colon != std::string::npos && colon > 1 && colon + 1 < t.size();
    if (t[0] == '#' || t[0] == '!') return whole ? Wanted{Wanted::Room, t} : Wanted{};
    if (t[0] == '@') return whole ? Wanted{Wanted::Person, t} : t.size() > 1 && colon == std::string::npos && !my_server.empty() ? Wanted{Wanted::Person, t + ":" + std::string(my_server)} : Wanted{};
    if (colon != std::string::npos || t.find('/') != std::string::npos || my_server.empty()) return {};
    return {Wanted::Person, "@" + t + ":" + std::string(my_server)};
}
// The room an answer to joining or making one names; nothing if it names none.
inline std::string roomIn(std::string_view body) {
    json::Value j;
    if (!json::read(body, j)) return {};
    const std::string& id = j["room_id"].str();
    return id.size() > 1 && id[0] == '!' ? id : std::string();
}

// ── What the answers say ────────────────────────────────────────────────────────────────

struct Failure {
    std::string code;           // "M_FORBIDDEN", "M_UNKNOWN_TOKEN", "M_LIMIT_EXCEEDED", ...; "" if the answer wasn't Matrix's
    std::string words;          // the server's own, for a log: not shown as they are
    int64_t retry_ms = 0;       // M_LIMIT_EXCEEDED: how long to wait
    bool signed_out = false;    // M_UNKNOWN_TOKEN: the session is over (soft: the same device may sign in again)
};
inline Failure failure(std::string_view body) {
    Failure f;
    json::Value j;
    if (!json::read(body, j) || !j.isObject()) return f;
    f.code = j["errcode"].str();
    f.words = j["error"].str();
    f.retry_ms = j["retry_after_ms"].integer();
    f.signed_out = f.code == "M_UNKNOWN_TOKEN";
    return f;
}

// The base address a .well-known answer names ("https://matrix.example.org", no / at its end), or nothing.
inline std::string baseFrom(std::string_view well_known) {
    json::Value j;
    if (!json::read(well_known, j)) return {};
    std::string base = j["m.homeserver"]["base_url"].str();
    while (!base.empty() && base.back() == '/') base.pop_back();
    if (base.rfind("https://", 0) != 0 || base.size() < 12 || base.find_first_of(" \t\r\n\"<>\\?#@", 8) != std::string::npos) return {};
    return base;
}
inline bool takesPasswords(std::string_view flows) {
    json::Value j;
    if (!json::read(flows, j)) return false;
    for (const json::Value& f : j["flows"].items) if (f["type"].str() == "m.login.password") return true;
    return false;
}

struct Session {
    std::string user_id, token, device_id;
    std::string base;           // if the answer names another address to go on with; else ""
};
inline std::optional<Session> session(std::string_view body) {
    json::Value j;
    if (!json::read(body, j)) return std::nullopt;
    Session s{j["user_id"].str(), j["access_token"].str(), j["device_id"].str(), {}};
    if (s.user_id.empty() || s.token.empty()) return std::nullopt;
    json::Value wk = json::Value::object();
    wk.set("m.homeserver", j["well_known"]["m.homeserver"]);
    s.base = baseFrom(json::text(wk));
    return s;
}

}  // namespace chat::matrix
