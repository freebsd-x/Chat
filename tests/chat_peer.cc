// The other person in the desktop test of encrypted rooms: Chat's own steps for encrypted rooms
// (secure.h), with no network of its own. It reads commands on its input, a line each, and for
// every request to the server prints "ASK {json}" and reads the answer as one line of JSON
// ({"status": 200, "body": base64}); it ends a command with "DONE {json}". The test's made-up
// homeserver answers. Not installed.
//
//   chat_peer @bob:fake.test BOBDEV
//     begin                       this device's keys go to the server
//     sync                        one sync; DONE lists what the rooms show
//     say <room> <text…>          an encrypted message
//     file <room> <name> <hex>    an encrypted picture (its bytes as hex)
//     open <room>                 the newest picture or file of the room, fetched and opened; DONE has its bytes as hex

#include "secure.h"

#include <cstdlib>
#include <iostream>
#include <sstream>

using namespace chat;

static std::string hex(const std::string& s) { static const char* d = "0123456789abcdef"; std::string o; for (unsigned char c : s) { o += d[c >> 4]; o += d[c & 15]; } return o; }
static std::string unhex(const std::string& h) { std::string o; for (size_t i = 0; i + 1 < h.size(); i += 2) o += static_cast<char>(std::stoi(h.substr(i, 2), nullptr, 16)); return o; }
static std::string b64(const std::string& s) { return megolm::base64(reinterpret_cast<const uint8_t*>(s.data()), s.size()); }

int main(int argc, char** argv) {
    if (argc < 3) return 2;
    Kept kept;
    kept.session.user_id = argv[1];
    kept.session.device_id = argv[2];
    kept.session.token = std::string("tok-") + argv[2];
    const Transport go = [](const Server&, const matrix::Request& r, const std::string& token) {
        json::Value ask = json::Value::object();
        ask.set("method", json::Value::of(r.method)).set("path", json::Value::of(r.path)).set("body", json::Value::of(b64(r.body))).set("type", json::Value::of(r.type)).set("token", json::Value::of(token));
        std::cout << "ASK " << json::text(ask) << std::endl;
        HttpResult out;
        std::string line;
        json::Value got;
        if (!std::getline(std::cin, line) || !json::read(line, got)) return out;
        out.status = static_cast<long>(got["status"].integer());
        if (const auto body = megolm::unbase64(got["body"].str())) out.body.assign(body->begin(), body->end());
        return out;
    };
    Secure secure;
    secure.random = [](uint8_t* to, size_t n) { ::arc4random_buf(to, n); };
    secure.save = [](const std::string&) { return true; };     // (kept for as long as this runs)
    matrix::Rooms rooms;
    rooms.me = kept.session.user_id;
    secureRooms(rooms, secure);
    int sent = 0;

    std::string line;
    while (std::getline(std::cin, line)) {
        std::istringstream in(line);
        std::string what, room;
        in >> what;
        json::Value done = json::Value::object();
        bool ok = true;
        const auto now = [] { return static_cast<int64_t>(::time(nullptr)) * 1000; };
        if (what == "begin") ok = secureBegin(go, kept, secure);
        else if (what == "sync") {
            const HttpResult r = go(kept.server, matrix::ask::sync(rooms.since, 0), kept.session.token);
            ok = r.ok();
            if (ok) {
                const KeysTaken keys = secureBeforeTake(go, kept, secure, r.body);
                ok = rooms.take(r.body);
                if (keys.room_keys > 0) (void)rooms.reopen();
            }
            json::Value shown = json::Value::object();
            for (const auto& [id, r2] : rooms.rooms) {
                json::Value list = json::Value::array();
                for (const auto& m : r2.messages) list.add(json::Value::of(m.kind == matrix::Message::Encrypted ? "(unreadable)" : m.kind == matrix::Message::Picture ? "(picture) " + m.text : m.text));
                shown.set(id, std::move(list));
            }
            done.set("shown", std::move(shown));
        } else if (what == "say") {
            in >> room;
            std::string text;
            std::getline(in, text);
            if (!text.empty()) text.erase(0, 1);
            const std::string txn = "peer" + std::to_string(++sent);
            rooms.sending(room, txn, text, now());
            ok = secureSend(go, kept, secure, rooms, room, txn, text, now());
        } else if (what == "file") {
            std::string name, bytes;
            in >> room >> name >> bytes;
            bytes = unhex(bytes);
            const std::string txn = "peer" + std::to_string(++sent);
            rooms.sendingFile(room, txn, name, static_cast<int64_t>(bytes.size()), now());
            ok = secureSendFile(go, kept, secure, rooms, room, txn, true, name, "image/png", 64, 48, bytes, now());
        } else if (what == "open") {
            in >> room;
            ok = false;
            if (const auto it = rooms.rooms.find(room); it != rooms.rooms.end())
                for (auto m = it->second.messages.rbegin(); m != it->second.messages.rend(); ++m) {
                    if (m->address.empty()) continue;
                    const HttpResult r = go(kept.server, {"GET", matrix::filePath(m->address), "", true, 0}, kept.session.token);
                    const auto opened = r.ok() ? secureOpened(*m, r.body) : std::nullopt;
                    done.set("name", json::Value::of(m->text)).set("sealed", json::Value::of(!m->opens.empty())).set("as_stored", json::Value::of(hex(r.body)));
                    if (opened) { done.set("bytes", json::Value::of(hex(*opened))); ok = true; }
                    break;
                }
        } else continue;
        done.set("ok", json::Value::of(ok));
        std::cout << "DONE " << json::text(done) << std::endl;
    }
    return 0;
}
