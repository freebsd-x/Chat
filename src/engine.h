#pragma once
// A signed-in account at work: one thread that syncs, turn after turn, and others that send
// what's written. What they know is kept behind a lock and handed out as a copy each time it
// changes, so the screens never read what a thread is writing. Nothing here draws.

#include "account.h"
#include "secure.h"

#include "shared/aside.h"

#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>

namespace chat {

struct Shown {
    enum State { Connecting, Live, Waiting, SignedOut, Refused } state = Connecting;
    std::shared_ptr<const matrix::Rooms> rooms;
    std::string detail;         // Waiting, Refused: why, in words for the person
    std::vector<std::pair<std::string, matrix::Message>> fresh;     // others' messages that came just now: told of once
    std::vector<std::string> invited;                               // rooms we were invited to just now
    bool keys_refused = false;  // connected, but the server doesn't take this device's keys: encrypted rooms can't be read or written
};

class Engine {
public:
    using Tell = std::function<void(Shown)>;     // called from the engine's threads

    ~Engine() { stop(); }

    // Set while nothing more should be sent or waited for: the app's Transport gives up when it is.
    [[nodiscard]] std::shared_ptr<std::atomic<bool>> stopping() const { return s_ ? s_->stop : nullptr; }

    // `transport` is made with the flag it's given, which is set when this account stops.
    // For encrypted rooms: `keys` as they were kept (empty the first time), `random` the system's random bytes,
    // and `save` to keep them (whole or not at all). Without `save` encrypted rooms stay unread, as before.
    void start(const Kept& kept, const std::function<Transport(std::shared_ptr<std::atomic<bool>>)>& transport, Tell tell,
               kept::Keys keys = {}, e2e::Rng random = {}, std::function<bool(const std::string&)> save = {}) {
        stop();
        s_ = std::make_shared<S>();
        s_->kept = kept;
        s_->rooms.me = kept.session.user_id;
        s_->go = transport(s_->stop);
        s_->tell = std::move(tell);
        if (save && random && !kept.session.device_id.empty()) {
            s_->secure.keys = std::move(keys);
            s_->secure.random = std::move(random);
            s_->secure.save = std::move(save);
            s_->encrypts = true;
            // (The room list reads through the keys. It's copied for the screens, and so is this; it holds the
            // state alive by a weak hold only: a copy that outlives the account reads nothing.)
            s_->rooms.opener = [w = std::weak_ptr<S>(s_)](const std::string& room, const json::Value& event) -> std::optional<std::pair<std::string, json::Value>> {
                const auto s = w.lock();
                if (!s) return std::nullopt;
                std::lock_guard lk(s->secure.m);
                e2e::RoomEvent e = e2e::opened(s->secure.keys, room, event["content"], event["event_id"].str());
                if (e.what != e2e::RoomEvent::Read) return std::nullopt;
                return std::pair{std::move(e.type), std::move(e.content)};
            };
        }
        fbx::aside([s = s_] { sync(s); });
    }
    void stop() {
        if (!s_) return;
        { std::lock_guard lk(s_->m); s_->stop->store(true); }
        s_->wake.notify_all();
        s_.reset();
    }

    void send(const std::string& room, const std::string& text) {
        if (!s_ || text.empty()) return;
        std::string txn;
        {
            std::lock_guard lk(s_->m);
            const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
            txn = "fbx" + std::to_string(now) + "." + std::to_string(++s_->sent);
            s_->rooms.sending(room, txn, text, now);
        }
        told(s_);
        if (encrypted(room)) {
            fbx::aside([s = s_, room, txn, text] {
                json::Value content = json::Value::object();
                content.set("msgtype", json::Value::of("m.text")).set("body", json::Value::of(text));
                const auto answer = s->encrypts ? secureSendContent(s->go, s->kept, s->secure, room, txn, content, nowMs()) : std::nullopt;
                {
                    std::lock_guard lk(s->m);
                    if (answer) s->rooms.sent(room, txn, *answer); else s->rooms.failed(room, txn);
                }
                told(s);
            });
            return;
        }
        fbx::aside([s = s_, room, txn, text] {
            HttpResult r = s->go(s->kept.server, matrix::ask::sendText(room, txn, text), s->kept.session.token);
            // (Told to slow down: once more after the wait it names, under the same name, so it can't be doubled.)
            if (r.status == 429) {
                const int64_t wait = std::clamp<int64_t>(matrix::failure(r.body).retry_ms, 500, 30000);
                std::unique_lock lk(s->m);
                if (!s->wake.wait_for(lk, std::chrono::milliseconds(wait), [&] { return s->stop->load(); })) { lk.unlock(); r = s->go(s->kept.server, matrix::ask::sendText(room, txn, text), s->kept.session.token); }
            }
            {
                std::lock_guard lk(s->m);
                if (r.ok()) s->rooms.sent(room, txn, r.body); else s->rooms.failed(room, txn);
            }
            told(s);
        });
    }

    // Older messages of a room, if there are any to ask for.
    void earlier(const std::string& room) {
        if (!s_) return;
        std::string from;
        {
            std::lock_guard lk(s_->m);
            const auto it = s_->rooms.rooms.find(room);
            if (it == s_->rooms.rooms.end() || it->second.earlier.empty() || s_->asking.count(room)) return;
            from = it->second.earlier;
            s_->asking[room] = true;
        }
        fbx::aside([s = s_, room, from] {
            const HttpResult r = s->go(s->kept.server, matrix::ask::earlier(room, from), s->kept.session.token);
            {
                std::lock_guard lk(s->m);
                s->asking.erase(room);
                if (!r.ok() || !s->rooms.takeEarlier(room, r.body)) return;
            }
            told(s);
        });
    }

    // The room has been looked at up to `event`: the server is told, and the count goes.
    void read(const std::string& room, const std::string& event) {
        if (!s_ || event.empty()) return;
        {
            std::lock_guard lk(s_->m);
            const auto it = s_->rooms.rooms.find(room);
            if (it == s_->rooms.rooms.end() || (it->second.unread == 0 && it->second.mentions == 0)) return;
            it->second.unread = it->second.mentions = 0;
        }
        told(s_);
        fbx::aside([s = s_, room, event] { (void)s->go(s->kept.server, matrix::ask::read(room, event), s->kept.session.token); });
    }

    // A file of ours: shown by its name at once, put on the server, then sent as a message of the room.
    void sendFile(const std::string& room, const std::string& name, const std::string& type, std::string bytes, int w, int h) {
        if (!s_ || bytes.empty()) return;
        std::string txn;
        {
            std::lock_guard lk(s_->m);
            const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
            txn = "fbx" + std::to_string(now) + "." + std::to_string(++s_->sent);
            s_->rooms.sendingFile(room, txn, name, static_cast<int64_t>(bytes.size()), now);
        }
        told(s_);
        if (encrypted(room)) {
            fbx::aside([s = s_, room, txn, name, type, w, h, bytes = std::move(bytes)] {
                std::optional<std::string> answer;
                if (s->encrypts)
                    if (const auto content = secureFileContent(s->go, s->kept, s->secure, matrix::isPicture(type), name, type, w, h, bytes))
                        answer = secureSendContent(s->go, s->kept, s->secure, room, txn, *content, nowMs());
                {
                    std::lock_guard lk(s->m);
                    if (answer) s->rooms.sent(room, txn, *answer); else s->rooms.failed(room, txn);
                }
                told(s);
            });
            return;
        }
        fbx::aside([s = s_, room, txn, name, type, w, h, bytes = std::move(bytes)]() mutable {
            const auto size = static_cast<int64_t>(bytes.size());
            HttpResult r = s->go(s->kept.server, matrix::ask::upload(name, type, std::move(bytes)), s->kept.session.token);
            const std::string at = r.ok() ? matrix::uploaded(r.body) : std::string();
            if (!at.empty()) r = s->go(s->kept.server, matrix::ask::sendFile(room, txn, matrix::isPicture(type), name, at, type, size, w, h), s->kept.session.token);
            {
                std::lock_guard lk(s->m);
                if (!at.empty() && r.ok()) s->rooms.sent(room, txn, r.body); else s->rooms.failed(room, txn);
            }
            told(s);
        });
    }

    // What's at `path` on the server (a file, a picture made small), or at `old_path` if the server is one from
    // before files were asked for with the token. A few at a time: a room full of pictures doesn't open a connection each.
    void fetch(const std::string& path, const std::string& old_path, std::function<void(bool ok, std::string bytes)> done) {
        if (!s_ || path.empty()) { done(false, {}); return; }
        fbx::aside([s = s_, path, old_path, done = std::move(done)] {
            {
                std::unique_lock lk(s->m);
                s->wake.wait(lk, [&] { return s->fetching < 4 || s->stop->load(); });
                if (s->stop->load()) return;
                ++s->fetching;
            }
            matrix::Request get{"GET", path, "", true, 0};
            get.large = true;
            HttpResult r = s->go(s->kept.server, get, s->kept.session.token);
            if (!r.ok() && (r.status == 404 || r.status == 400) && !old_path.empty() && matrix::failure(r.body).code == "M_UNRECOGNIZED") {
                get.path = old_path;
                r = s->go(s->kept.server, get, s->kept.session.token);
            }
            {
                std::lock_guard lk(s->m);
                --s->fetching;
            }
            s->wake.notify_all();
            if (!s->stop->load()) done(r.ok(), std::move(r.body));
        });
    }

    // Talking with a person alone (in the room there already is for it, or a new one they're invited to) or going
    // into a room by its address. `done` hears the room, or with none why not: the server's code, or the transport's words.
    void begin(const matrix::Wanted& wanted, std::function<void(std::string room, std::string code, std::string words)> done) {
        if (!s_ || wanted.kind == matrix::Wanted::Nothing) { done({}, {}, {}); return; }
        fbx::aside([s = s_, wanted, done = std::move(done)] {
            const bool person = wanted.kind == matrix::Wanted::Person;
            if (person) {
                std::string have;
                { std::lock_guard lk(s->m); have = s->rooms.directWith(wanted.id); }
                if (!have.empty()) { done(have, {}, {}); return; }
            }
            const HttpResult r = s->go(s->kept.server, person ? matrix::ask::direct(wanted.id) : matrix::ask::join(wanted.id), s->kept.session.token);
            if (s->stop->load()) return;
            const std::string room = r.ok() ? matrix::roomIn(r.body) : std::string();
            if (room.empty()) { done({}, r.status == 0 ? std::string() : matrix::failure(r.body).code, r.error); return; }
            if (person) {
                // (Told to the server too, so the person's other devices know what the room is for.)
                std::string all;
                { std::lock_guard lk(s->m); all = s->rooms.nowDirect(wanted.id, room); }
                (void)s->go(s->kept.server, matrix::ask::setDirect(s->kept.session.user_id, std::move(all)), s->kept.session.token);
            }
            done(room, {}, {});
        });
    }

    // A request whose answer nobody waits for (joining, leaving): the next sync shows what came of it.
    void ask(const matrix::Request& request) {
        if (!s_) return;
        fbx::aside([s = s_, request] { (void)s->go(s->kept.server, request, s->kept.session.token); });
    }

private:
    struct S {
        std::mutex m;
        std::condition_variable wake;
        std::shared_ptr<std::atomic<bool>> stop = std::make_shared<std::atomic<bool>>(false);
        Kept kept;
        matrix::Rooms rooms;
        Transport go;
        Tell tell;
        Shown::State state = Shown::Connecting;
        std::string detail;
        std::map<std::string, bool> asking;
        int sent = 0;
        int fetching = 0;
        Secure secure;              // the keys for encrypted rooms (its own lock; never taken while `m` is wanted by its holder)
        bool encrypts = false;      // they're in use
        int keys_failed = 0;        // turns in which the keys couldn't be put on the server (guarded by m)
    };
    std::shared_ptr<S> s_;

    static int64_t nowMs() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }
    // Whether what's written in that room must be encrypted. (A room that is stays so: a message is never
    // sent in the clear there, also when our keys can't be used; it fails instead.)
    [[nodiscard]] bool encrypted(const std::string& room) const {
        std::lock_guard lk(s_->m);
        const auto it = s_->rooms.rooms.find(room);
        return it != s_->rooms.rooms.end() && it->second.encrypted;
    }

    static void told(const std::shared_ptr<S>& s) {
        Shown shown;
        {
            std::lock_guard lk(s->m);
            if (s->stop->load()) return;
            shown.state = s->state;
            shown.detail = s->detail;
            shown.keys_refused = s->keys_failed >= 3 && s->state == Shown::Live;
            shown.fresh = std::move(s->rooms.fresh);
            s->rooms.fresh.clear();
            shown.invited = std::move(s->rooms.invited);
            s->rooms.invited.clear();
            shown.rooms = std::make_shared<const matrix::Rooms>(s->rooms);
        }
        s->tell(std::move(shown));
    }

    static void sync(const std::shared_ptr<S>& s) {
        int failures = 0;
        bool keys_up = !s->encrypts;
        while (!s->stop->load()) {
            // This device's keys, made and on the server: tried each turn until it's so.
            if (!keys_up) {
                keys_up = secureBegin(s->go, s->kept, s->secure);
                std::lock_guard lk(s->m);
                s->keys_failed = keys_up ? 0 : s->keys_failed + 1;
            }
            if (s->stop->load()) return;
            std::string since;
            { std::lock_guard lk(s->m); since = s->rooms.since; }
            const HttpResult r = s->go(s->kept.server, matrix::ask::sync(since, 30000), s->kept.session.token);
            if (s->stop->load()) return;
            Turn t;
            // (Keys that came with the answer are taken before its messages.)
            const KeysTaken keys = s->encrypts && r.ok() ? secureBeforeTake(s->go, s->kept, s->secure, r.body) : KeysTaken{};
            {
                std::lock_guard lk(s->m);
                t = afterSync(r, s->rooms, failures);
                if (keys.room_keys > 0) (void)s->rooms.reopen();
                s->detail = t.what == Turn::Took ? "" : r.error;
                s->state = t.what == Turn::Took ? Shown::Live : t.what == Turn::SignedOut ? Shown::SignedOut : t.what == Turn::Refused ? Shown::Refused : Shown::Waiting;
            }
            told(s);
            if (t.what == Turn::SignedOut || t.what == Turn::Refused) return;
            failures = t.what == Turn::Took ? 0 : failures + 1;
            if (t.wait_ms > 0) {
                std::unique_lock lk(s->m);
                s->wake.wait_for(lk, std::chrono::milliseconds(t.wait_ms), [&] { return s->stop->load(); });
            }
        }
    }
};

}  // namespace chat
