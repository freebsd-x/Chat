#pragma once
// A signed-in account at work: one thread that syncs, turn after turn, and others that send
// what's written. What they know is kept behind a lock and handed out as a copy each time it
// changes, so the screens never read what a thread is writing. Nothing here draws.

#include "account.h"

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
};

class Engine {
public:
    using Tell = std::function<void(Shown)>;     // called from the engine's threads

    ~Engine() { stop(); }

    // Set while nothing more should be sent or waited for: the app's Transport gives up when it is.
    [[nodiscard]] std::shared_ptr<std::atomic<bool>> stopping() const { return s_ ? s_->stop : nullptr; }

    // `transport` is made with the flag it's given, which is set when this account stops.
    void start(const Kept& kept, const std::function<Transport(std::shared_ptr<std::atomic<bool>>)>& transport, Tell tell) {
        stop();
        s_ = std::make_shared<S>();
        s_->kept = kept;
        s_->rooms.me = kept.session.user_id;
        s_->go = transport(s_->stop);
        s_->tell = std::move(tell);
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
    };
    std::shared_ptr<S> s_;

    static void told(const std::shared_ptr<S>& s) {
        Shown shown;
        {
            std::lock_guard lk(s->m);
            if (s->stop->load()) return;
            shown.state = s->state;
            shown.detail = s->detail;
            shown.rooms = std::make_shared<const matrix::Rooms>(s->rooms);
        }
        s->tell(std::move(shown));
    }

    static void sync(const std::shared_ptr<S>& s) {
        int failures = 0;
        while (!s->stop->load()) {
            std::string since;
            { std::lock_guard lk(s->m); since = s->rooms.since; }
            const HttpResult r = s->go(s->kept.server, matrix::ask::sync(since, 30000), s->kept.session.token);
            if (s->stop->load()) return;
            Turn t;
            {
                std::lock_guard lk(s->m);
                t = afterSync(r, s->rooms, failures);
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
