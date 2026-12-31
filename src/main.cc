// Chat: a Matrix client. Sign-in; then the rooms on the left and the open room's messages on
// the right, with a line to write in. The account's work (engine.h) is on threads of its own.

#include "engine.h"
#include "store.h"

#include <xkit/application.h>
#include <xkit/clock_text.h>
#include <xkit/file_dialog.h>
#include <xkit/media_file.h>
#include <xkit/theme.h>
#include <xkit/toast.h>
#include <xkit/translator.h>
#include <xkit/widget.h>
#include <xkit/xbus_client.h>

#include "shared/personal_data.h"
#include "shared/protocol.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cerrno>
#include <iostream>
#include <cstdlib>
#include <cstring>
#include <ctime>

using namespace fbx::xkit;
using namespace fbx::shared;
namespace per = fbx::shared::personal;

namespace {

using Widgets = std::vector<std::shared_ptr<Widget>>;

// Colours are the theme's roles (docs/DESIGN.md); sizes its text roles and spaces.
std::shared_ptr<TextWidget> label(const std::string& text, TextRole role, ThemeRole colour) {
    auto t = std::make_shared<TextWidget>(text, textSize(role));
    t->setTextRole(role);
    t->setColor(colour);
    return t;
}
std::shared_ptr<TextWidget> words(const std::string& text, ThemeRole colour = ThemeRole::Text) {
    auto t = label(text, TextRole::Body, colour);
    t->setWrap(true);
    return t;
}
std::shared_ptr<ButtonWidget> button(const std::string& text, ThemeRole fill, std::function<void()> done) {
    auto t = label(text, TextRole::Body, fill == ThemeRole::AccentFill ? ThemeRole::OnAccent : fill == ThemeRole::DangerFill ? ThemeRole::OnDanger : ThemeRole::Text);
    auto b = std::make_shared<ButtonWidget>(t, std::move(done));
    b->setBackgroundColor(fill);
    b->setBorderRadius(radius::control);
    b->setPadding(space::s);
    return b;
}
std::shared_ptr<FlexRow> row(Widgets w, float gap = space::s) {
    auto r = std::make_shared<FlexRow>(std::move(w));
    r->setGap(gap);
    r->setCrossAxisAlignment(CrossAxisAlignment::Center);
    return r;
}
std::shared_ptr<FlexColumn> column(Widgets w, float gap = 0.0f) {
    auto c = std::make_shared<FlexColumn>(std::move(w));
    c->setGap(gap);
    c->setCrossAxisAlignment(CrossAxisAlignment::Stretch);
    return c;
}
template <typename W>
std::shared_ptr<W> wide(std::shared_ptr<W> w) {
    w->setFlexGrow(1.0f);
    return w;
}
std::shared_ptr<TextInputWidget> field(const char* name, const char* hint, bool secret) {
    auto in = std::make_shared<TextInputWidget>();
    in->setPlaceholder(tr(hint));
    in->setFontSize(textSize(TextRole::Body));
    in->setFixedSize(0.0f, space::xxl);
    in->setPadding(space::s);
    in->setBorderRadius(radius::control);
    in->setPasswordMode(secret);
    in->setAccessibilityLabel(tr(name));
    return in;
}
std::string clock(int64_t when_ms) {
    const std::time_t t = static_cast<std::time_t>(when_ms / 1000);
    std::tm tm{};
    ::localtime_r(&t, &tm);
    return clockText(tm.tm_hour * 60 + tm.tm_min, XApplication::hour12());
}

constexpr size_t kMostFile = 25u << 20;            // what's sent; what servers commonly accept is more
constexpr float kPictureW = 320.0f, kPictureH = 240.0f;    // a picture among the messages, at most

// "1.2 MB"
std::string sizeText(int64_t bytes) {
    char b[32];
    if (bytes < 1024) std::snprintf(b, sizeof b, "%lld B", static_cast<long long>(bytes));
    else if (bytes < 1024 * 1024) std::snprintf(b, sizeof b, "%.0f KB", static_cast<double>(bytes) / 1024.0);
    else std::snprintf(b, sizeof b, "%.1f MB", static_cast<double>(bytes) / (1024.0 * 1024.0));
    return b;
}
// A name somebody else gave a file, as one to offer for saving: no folders in it, nothing hidden, not endless.
std::string safeName(std::string name) {
    for (char& c : name) if (c == '/' || c == '\\' || static_cast<unsigned char>(c) < 0x20) c = '_';
    while (!name.empty() && name.front() == '.') name.erase(0, 1);
    if (name.size() > 120) name.erase(0, name.size() - 120);
    return name.empty() ? "file" : name;
}
bool readAll(int fd, std::string& out, size_t most) {
    char buf[65536];
    while (true) {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return false;
        if (n == 0) return true;
        if (out.size() + static_cast<size_t>(n) > most) return false;
        out.append(buf, static_cast<size_t>(n));
    }
}
bool writeAll(int fd, const std::string& data) {
    for (size_t done = 0; done < data.size();) {
        const ssize_t n = ::write(fd, data.data() + done, data.size() - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}
// A picture's bytes, as pixels no larger than `most` a side. (The decoder reads a file: the bytes are put in one that's only in memory.)
bool pixelsOf(const std::string& bytes, const std::string& name, uint32_t most, std::vector<uint8_t>& rgba, uint32_t& w, uint32_t& h) {
    const int fd = ::shm_open(SHM_ANON, O_RDWR, 0600);
    if (fd < 0) return false;
    std::string error;
    const bool ok = ::ftruncate(fd, static_cast<off_t>(bytes.size())) == 0 && ::pwrite(fd, bytes.data(), bytes.size(), 0) == static_cast<ssize_t>(bytes.size()) &&
                    decodeImageFd(fd, name, rgba, w, h, error, most) && w > 0 && h > 0;
    ::close(fd);
    if (!ok) std::cerr << "[Chat] a picture couldn't be read (" << bytes.size() << " bytes): " << error << "\n";
    return ok;
}

class App {
public:
    std::shared_ptr<Widget> build() {
        root_ = column({});
        root_->setBackgroundColor(ThemeRole::Background);
        std::string kept;
        if (chat::storeRead("account", kept)) if (const auto k = chat::Kept::from(kept)) kept_ = *k;
        if (kept_) showMain(); else showSignIn("");
        XApplication::setOnFrame([this] { frame(); });
        return root_;
    }
    // `open`: what the app was started to show ("chat:<room>": a notification of its own was clicked while it wasn't running).
    void start(const std::string& open) {
        XApplication::setTitle(tr("Chat"));
        XApplication::setOnOpen([this](const std::string& what) { openFrom(what); });
        openFrom(open);
        if (kept_) begin();
    }

private:
    std::shared_ptr<FlexColumn> root_;
    std::optional<chat::Kept> kept_;
    chat::Engine engine_;
    std::shared_ptr<std::atomic<bool>> giving_up_ = std::make_shared<std::atomic<bool>>(false);     // a sign-in under way
    uint64_t asked_ = 0;                                 // goes up with each talk begun or given up: a late answer to an earlier one is dropped
    uint64_t view_ = 0;                                  // goes up when the account changes: late answers are dropped
    // Signing in.
    std::shared_ptr<TextInputWidget> server_, user_, password_;
    std::shared_ptr<TextWidget> wrong_;
    std::shared_ptr<ButtonWidget> sign_in_;
    // The rooms and the open one.
    chat::Shown shown_;
    std::string open_;                                   // the open room's ID
    std::shared_ptr<FlexColumn> rooms_col_, messages_col_, right_;
    std::shared_ptr<ScrollViewWidget> messages_;
    std::shared_ptr<TextWidget> status_;
    std::shared_ptr<TextInputWidget> write_;
    std::shared_ptr<Widget> last_row_;
    // The open room's pictures, by their address: fetched and made into pixels once.
    struct Picture { bool ready = false, failed = false; std::shared_ptr<const std::vector<uint8_t>> rgba; uint32_t w = 0, h = 0; };
    std::map<std::string, Picture> pictures_;
    // What was being written in each room and not sent: there again when the room is come back to, and at
    // the next start (kept in Chat's folder as the app ends, as the account is; gone with signing out).
    std::map<std::string, std::string> drafts_;
    std::string written_room_;                          // the room write_ is for
    // A picture seen large, in the room's place: which message's (its address; "": none), and the picture once it's here.
    chat::matrix::Message large_of_;
    Picture large_;
    uint64_t large_asked_ = 0;
    bool starting_ = false;                             // the form for beginning a talk is in the room's place
    std::shared_ptr<TextInputWidget> whom_;
    std::shared_ptr<TextWidget> whom_wrong_;
    std::shared_ptr<ButtonWidget> whom_go_;
    std::string to_open_;                               // a room asked for before the rooms are known
    int to_bottom_ = 0;                                  // frames until the last message is brought into view
    std::string drawn_room_;

    void set(std::shared_ptr<Widget> screen) {
        root_->clearChildren();
        root_->addChild(std::move(screen));
        XApplication::requestFrame();
    }

    // ── Signing in ──────────────────────────────────────────────────────────────────────
    void showSignIn(const std::string& why) {
        server_ = field("Server", "Server, for example matrix.org", false);
        user_ = field("Username", "Username", false);
        password_ = field("Password", "Password", true);
        server_->setAutofocus(true);
        const auto go = [this](const std::string&) { signIn(); };
        server_->setOnSubmit(go);
        user_->setOnSubmit(go);
        password_->setOnSubmit(go);
        wrong_ = words(why, ThemeRole::Danger);
        sign_in_ = button(tr("Sign in"), ThemeRole::AccentFill, [this] { signIn(); });
        auto form = column({label(tr("Sign in to Matrix"), TextRole::Title, ThemeRole::Text),
                            words(tr("Use an account on any Matrix server. The first time, the desktop asks whether Chat may reach that server."), ThemeRole::TextSecondary),
                            named("Server", server_), named("Username", user_), named("Password", password_), wrong_, row({sign_in_})}, space::m);
        form->setFixedSize(360.0f * textScale(), 0.0f);
        auto across = std::make_shared<FlexRow>(Widgets{form});
        across->setMainAxisAlignment(MainAxisAlignment::Center);
        auto page = wide(column({across}));
        page->setPadding(space::xxl);
        set(page);
    }
    // (A field's hint goes when it's typed in: its name stays above it.)
    static std::shared_ptr<Widget> named(const char* name, const std::shared_ptr<TextInputWidget>& in) {
        return column({label(tr(name), TextRole::Caption, ThemeRole::TextSecondary), in}, space::xs);
    }
    void signIn() {
        const std::string server = server_->text(), user = user_->text(), password = password_->text();
        if (user.empty() || password.empty()) { wrong_->setText(tr("Type your username and password.")); XApplication::requestFrame(); return; }
        wrong_->setText(tr("Signing in…"));
        sign_in_->setEnabled(false);
        XApplication::requestFrame();
        giving_up_ = std::make_shared<std::atomic<bool>>(false);
        const uint64_t view = ++view_;
        fbx::aside([this, view, server, user, password, stop = giving_up_] {
            const chat::Transport go = [stop](const chat::Server& s, const chat::matrix::Request& r, const std::string& token) { return chat::send(s, r, token, *stop); };
            const chat::SignedIn in = chat::signIn(go, server, user, password, "FreeBSD-X Chat");
            XApplication::post([this, view, in] {
                if (view != view_) return;
                if (in.why != chat::SignedIn::Ok) {
                    wrong_->setText(whySignInFailed(in));
                    sign_in_->setEnabled(true);
                    XApplication::requestFrame();
                    return;
                }
                kept_ = in.kept;
                if (!chat::storeWrite("account", in.kept.text())) Toast::show("Couldn't keep the account on this computer: you'll be asked to sign in again next time", 6000);
                showMain();
                begin();
            });
        });
    }
    static std::string whySignInFailed(const chat::SignedIn& in) {
        using S = chat::SignedIn;
        switch (in.why) {
            case S::BadServer: return tr("That isn't a server's address. Type a name such as matrix.org.");
            case S::BadName: return tr("Type your username, or your whole ID such as @anna:matrix.org.");
            case S::NoAnswer: return in.detail.empty() ? tr("The server isn't answering.") : in.detail;
            case S::NotMatrix: return tr("That server isn't a Matrix server.");
            case S::NoPasswords: return tr("That server doesn't take passwords: it signs people in another way, which Chat can't do yet.");
            case S::WrongPassword: return tr("The username or password isn't right.");
            case S::TooMany: return tr("Too many tries. Wait a little and try again.");
            case S::Refused: return in.detail.empty() ? tr("The desktop didn't allow Chat to reach that server.") : in.detail;
            default: return tr("Signing in didn't work.");
        }
    }

    // ── The rooms ───────────────────────────────────────────────────────────────────────
    void showMain() {
        auto me = label(kept_->session.user_id, TextRole::Body, ThemeRole::Text);
        auto out = button(tr("Sign out"), ThemeRole::SurfaceRaised, [this] { signOut(""); });
        status_ = label(tr("Connecting…"), TextRole::Caption, ThemeRole::TextSecondary);
        rooms_col_ = column({}, space::xs);
        rooms_col_->setArrowKeys(true);
        auto begin = button(tr("Start a chat…"), ThemeRole::SurfaceRaised, [this] { starting_ = true; closeLarge(); open_.clear(); drawRooms(); drawRight(); XApplication::requestFrame(); });
        auto left = column({row({wide(me), out}), begin, status_, wide(std::make_shared<ScrollViewWidget>(rooms_col_))}, space::s);
        left->setFixedSize(280.0f * textScale(), 0.0f);
        left->setPadding(space::m);
        left->setBackgroundColor(ThemeRole::Surface);
        right_ = wide(column({}));
        right_->setPadding(space::m);
        auto across = std::make_shared<FlexRow>(Widgets{left, right_});
        across->setCrossAxisAlignment(CrossAxisAlignment::Stretch);
        shown_ = {};
        starting_ = false;
        open_.clear();
        drawn_room_.clear();
        set(wide(across));
        drawRight();
    }
    void begin() {
        readDrafts();
        const uint64_t view = ++view_;
        engine_.start(*kept_,
                      [](std::shared_ptr<std::atomic<bool>> stop) -> chat::Transport {
                          return [stop](const chat::Server& s, const chat::matrix::Request& r, const std::string& token) { return chat::send(s, r, token, *stop); };
                      },
                      [this, view](chat::Shown shown) { XApplication::post([this, view, shown = std::move(shown)] { if (view == view_) took(shown); }); },
                      keptKeys(), [](uint8_t* to, size_t n) { ::arc4random_buf(to, n); },
                      [](const std::string& keys) { return chat::storeWrite("keys", keys); });
    }
    // This device's keys for encrypted rooms, as they were kept. A file that's there but can't be read is
    // set aside and new keys are made; if the server doesn't take those, the person is told (keys_refused).
    chat::kept::Keys keptKeys() {
        std::string file;
        if (!chat::storeRead("keys", file) || file.empty()) return {};
        if (auto keys = chat::kept::unpack(file)) return std::move(*keys);
        std::cerr << "[Chat] the kept keys can't be read: new ones are made\n";
        (void)chat::storeWrite("keys.unread", file);
        return {};
    }
    void signOut(const std::string& why) {
        ++view_;
        XApplication::setBadge(0);
        // (The server is told on a connection of its own: the account's are being given up.)
        if (why.empty() && kept_)
            fbx::aside([kept = *kept_] {
                const std::atomic<bool> never{false};
                (void)chat::send(kept.server, chat::matrix::ask::logout(), kept.session.token, never);
            });
        engine_.stop();
        (void)chat::storeRemove("account");
        // (The device is signed out: its keys open nothing that comes after, and the next sign-in is another device.)
        (void)chat::storeRemove("keys");
        (void)chat::storeRemove("drafts");
        drafts_.clear();
        written_room_.clear();
        write_.reset();
        closeLarge();
        kept_.reset();
        showSignIn(why);
    }

    void took(const chat::Shown& shown) {
        shown_ = shown;
        if (shown.state == chat::Shown::SignedOut) { signOut(tr("The server signed this computer out. Sign in again.")); return; }
        status_->setText(shown.keys_refused ? tr("Encrypted rooms can't be read on this computer now. Sign out and sign in again to set them up.")
                         : shown.state == chat::Shown::Live ? "" : shown.state == chat::Shown::Connecting ? tr("Connecting…")
                         : shown.state == chat::Shown::Refused ? (shown.detail.empty() ? tr("The desktop didn't allow Chat to reach that server.") : shown.detail)
                         : shown.detail.empty() ? tr("Not connected. Trying again…") : trf("Not connected: {0} Trying again…", {shown.detail}));
        if (!to_open_.empty() && shown.rooms && shown.rooms->rooms.count(to_open_)) { open_ = to_open_; to_open_.clear(); starting_ = false; }
        notify(shown);
        drawRooms();
        drawRight();
        XApplication::requestFrame();
    }
    void openFrom(const std::string& what) {
        if (what.compare(0, 5, "chat:") != 0 || what.size() == 5) return;
        to_open_ = what.substr(5);
        starting_ = false;
        if (shown_.rooms && shown_.rooms->rooms.count(to_open_) && rooms_col_) { open_ = to_open_; to_open_.clear(); drawRooms(); drawRight(); XApplication::requestFrame(); }
    }
    // Others' messages that came just now, but those of the room that's open while the person is at this window. Many at once are told of as one.
    void notify(const chat::Shown& shown) {
        if (!shown.rooms) return;
        // An invitation: by whom, and to what.
        for (const std::string& id : shown.invited) {
            const auto it = shown.rooms->rooms.find(id);
            if (it == shown.rooms->rooms.end()) continue;
            const chat::matrix::Room& r = it->second;
            const std::string who = r.invited_by.empty() ? std::string() : r.person(r.invited_by), where = titleOf(r);
            post(who.empty() ? tr("Invitation") : who, who.empty() || who == where ? tr("Invited you to chat") : trf("Invited you to {0}", {where}), id);
        }
        std::vector<const std::pair<std::string, chat::matrix::Message>*> tell;
        for (const auto& f : shown.fresh) if (!(XApplication::inFront() && f.first == open_) && shown.rooms->rooms.count(f.first)) tell.push_back(&f);
        if (tell.empty()) return;
        const bool many = tell.size() > 3;
        for (size_t i = 0; i < (many ? 1 : tell.size()); ++i) {
            const chat::matrix::Room& r = shown.rooms->rooms.at(tell[i]->first);
            const std::string who = r.person(tell[i]->second.from), where = titleOf(r);
            post(many ? trf("{0} new chat messages", {std::to_string(tell.size())}) : who == where ? who : trf("{0} in {1}", {who, where}),
                 many ? trf("From {0} and others", {who}) : line(r, tell[i]->second), tell[i]->first);
        }
    }
    // A notification of ours; clicking it opens `room`.
    static void post(const std::string& title, const std::string& message, const std::string& room) {
        auto* bus = XApplication::getBus();
        if (!bus) return;
        NotificationPayload p{};
        per::put(p.app_name_, tr("Chat"));
        per::put(p.title_, title);
        per::put(p.message_, message);
        const std::string opens = "chat:" + room;
        bus->Call("com.freebsdx.Notification", static_cast<uint32_t>(NotificationOpcode::Post), {reinterpret_cast<const uint8_t*>(&p), sizeof(p)},
                  [bus, opens](const XBusMessage& m) {
            NotificationOpens o{};
            std::memcpy(&o.id_, m.payload_, sizeof(o.id_));
            if (opens.size() >= sizeof(o.what_)) return;       // (a room's name too long to be passed on: clicking brings Chat to the front, no more)
            per::put(o.what_, opens);
            if (o.id_) bus->Call("com.freebsdx.Notification", static_cast<uint32_t>(NotificationOpcode::SetOpens), {reinterpret_cast<const uint8_t*>(&o), sizeof(o)}, nullptr);
        });
    }
    [[nodiscard]] const chat::matrix::Room* room() const {
        if (!shown_.rooms) return nullptr;
        const auto it = shown_.rooms->rooms.find(open_);
        return it == shown_.rooms->rooms.end() ? nullptr : &it->second;
    }
    std::string titleOf(const chat::matrix::Room& r) const {
        const std::string t = r.title(kept_->session.user_id);
        return t.empty() ? tr("Empty room") : t;
    }
    // A message in a line, for under a room's name.
    std::string line(const chat::matrix::Room& r, const chat::matrix::Message& m) const {
        using M = chat::matrix::Message;
        if (m.removed) return tr("Message removed");
        switch (m.kind) {
            case M::Encrypted: return tr("Encrypted message");
            case M::Picture: return trf("Picture: {0}", {m.text});
            case M::File: return trf("File: {0}", {m.text});
            case M::Change:
                return m.what == M::Joined ? trf("{0} joined", {r.person(m.about)}) : m.what == M::Left ? trf("{0} left", {r.person(m.about)})
                     : m.what == M::Invited ? trf("{0} was invited", {r.person(m.about)}) : trf("The room is now called {0}", {m.about});
            default: return m.text;
        }
    }
    void drawRooms() {
        rooms_col_->clearChildren();
        // On Chat's icon in the taskbar: the messages not read yet, and the invitations.
        int64_t waiting = 0;
        if (shown_.rooms)
            for (const auto& [id, r] : shown_.rooms->rooms) waiting += r.is_invite ? 1 : std::clamp<int64_t>(r.unread, 0, 999);
        XApplication::setBadge(static_cast<uint32_t>(std::min<int64_t>(waiting, 999)));
        if (!shown_.rooms || shown_.rooms->rooms.empty()) {
            if (shown_.state == chat::Shown::Live) rooms_col_->addChild(words(tr("No rooms yet. Rooms you join or are invited to show here."), ThemeRole::TextSecondary));
            return;
        }
        for (const chat::matrix::Room* r : shown_.rooms->listed()) {
            const bool here = r->id == open_;
            auto name = wide(label(titleOf(*r), TextRole::Body, ThemeRole::Text));
            name->setFontWeight(r->unread > 0 || r->is_invite ? 700 : 400);
            Widgets top{name};
            if (r->unread > 0) top.push_back(label(std::to_string(r->unread), TextRole::Caption, ThemeRole::AccentText));
            std::string under = r->is_invite ? tr("Invitation") : r->messages.empty() ? "" : line(*r, r->messages.back());
            if (const size_t nl = under.find('\n'); nl != std::string::npos) under.resize(nl);
            auto b = std::make_shared<ButtonWidget>(column({row(std::move(top)), label(under, TextRole::Caption, ThemeRole::TextSecondary)}, space::xs),
                                                    [this, id = r->id] { open_ = id; closeLarge(); starting_ = false; to_open_.clear(); drawRooms(); drawRight(); XApplication::requestFrame(); });
            b->setKey(r->id);
            b->setChosen(here);
            if (here) b->setBackgroundColor(ThemeRole::AccentSubtle); else b->setBackgroundColor(kTransparent);
            b->setBorderRadius(radius::control);
            b->setPadding(space::s);
            b->setAccessibilityLabel(r->unread > 0 ? trf("{0}, {1} unread", {titleOf(*r), std::to_string(r->unread)}) : titleOf(*r));
            rooms_col_->addChild(b);
        }
    }

    // ── The open room ───────────────────────────────────────────────────────────────────
    // Beginning a talk: who with, or which room, is typed where the room would be.
    // A picture seen large: fetched whole (among the messages it's a small one), as large as the room's place lets it be.
    // What's in the line to write in is noted for its room (nothing: the room has none any more).
    void keepDraft() {
        if (!write_ || written_room_.empty()) return;
        const std::string text = write_->text();
        if (text.find_first_not_of(" \t\r\n") == std::string::npos) drafts_.erase(written_room_);
        else if (text.size() <= kMostDraft) drafts_[written_room_] = text;
    }
    static constexpr size_t kMostDraft = 64 * 1024, kMostDrafts = 200;
    void readDrafts() {
        drafts_.clear();
        std::string file;
        chat::json::Value j;
        if (!chat::storeRead("drafts", file) || !chat::json::read(file, j) || !j.isObject()) return;
        for (const auto& [room, text] : j.members)
            if (drafts_.size() < kMostDrafts && !text.str().empty() && text.str().size() <= kMostDraft) drafts_[room] = text.str();
    }
public:
    // The app is ending: what's half written is kept for the next start.
    void ending() {
        if (!kept_) return;
        keepDraft();
        if (drafts_.empty()) { (void)chat::storeRemove("drafts"); return; }
        chat::json::Value j = chat::json::Value::object();
        for (const auto& [room, text] : drafts_) j.set(room, chat::json::Value::of(text));
        (void)chat::storeWrite("drafts", chat::json::text(j));
    }
private:
    void seeLarge(const chat::matrix::Message& of) {
        large_of_ = of;
        large_ = {};
        const uint64_t asked = ++large_asked_;
        engine_.fetch(chat::matrix::filePath(of.address), chat::matrix::filePath(of.address, true), [this, view = view_, asked, of](bool ok, std::string bytes) {
            Picture got;
            if (ok) {
                auto opened = chat::secureOpened(of, std::move(bytes));
                ok = opened.has_value();
                if (ok) bytes = std::move(*opened); else bytes.clear();
            }
            auto rgba = std::make_shared<std::vector<uint8_t>>();
            got.ready = ok && pixelsOf(bytes, of.text, 2048, *rgba, got.w, got.h);
            got.failed = !got.ready;
            got.rgba = std::move(rgba);
            XApplication::post([this, view, asked, got = std::move(got)] {
                if (view != view_ || asked != large_asked_ || large_of_.address.empty()) return;
                large_ = got;
                drawRight();
                XApplication::requestFrame();
            });
        });
        drawRight();
        XApplication::requestFrame();
    }
    void closeLarge() { large_of_ = {}; large_ = {}; ++large_asked_; }
    void drawLarge() {
        drawn_room_.clear();
        messages_.reset();
        right_->clearChildren();
        auto back = button(tr("Back"), ThemeRole::SurfaceRaised, [this] { closeLarge(); to_bottom_ = 2; drawRight(); XApplication::requestFrame(); });
        Widgets top{back, words(large_of_.text)};
        top.push_back(button(tr("Save…"), ThemeRole::SurfaceRaised, [this, of = large_of_, name = safeName(large_of_.text)] { save(of, name); }));
        right_->addChild(row(std::move(top)));
        if (large_.ready) {
            // (Within the room's place as it is now; never larger than the picture is.)
            int win_w = 0, win_h = 0;
            XApplication::windowSize(win_w, win_h);
            // (The window less the list of rooms beside it and the line above the picture.)
            const float room_w = std::max(200.0f, static_cast<float>(win_w) - 320.0f * textScale()), room_h = std::max(150.0f, static_cast<float>(win_h) - 140.0f * textScale());
            const float fit = std::min({1.0f, room_w / static_cast<float>(large_.w), room_h / static_cast<float>(large_.h)});
            auto image = std::make_shared<ImageWidget>(*large_.rgba, large_.w, large_.h);
            image->setFixedSize(std::max(1.0f, static_cast<float>(large_.w) * fit), std::max(1.0f, static_cast<float>(large_.h) * fit));
            image->setAccessibilityLabel(trf("Picture: {0}", {large_of_.text}));
            right_->addChild(row({image}));
        } else {
            right_->addChild(words(large_.failed ? tr("The picture couldn't be shown.") : tr("One moment…"), ThemeRole::TextSecondary));
        }
    }
    void drawStart() {
        if (drawn_room_ == "\x01start") return;       // (as it was: what's being typed stays)
        drawn_room_ = "\x01start";
        messages_.reset();
        whom_ = field("Person or room", "@anna:matrix.org or #room:matrix.org", false);
        whom_->setAutofocus(true);
        whom_->setOnSubmit([this](const std::string&) { startTalk(); });
        whom_wrong_ = words("", ThemeRole::Danger);
        whom_go_ = button(tr("Start"), ThemeRole::AccentFill, [this] { startTalk(); });
        auto cancel = button(tr("Cancel"), ThemeRole::SurfaceRaised, [this] { starting_ = false; ++asked_; drawRight(); XApplication::requestFrame(); });
        auto form = column({label(tr("Start a chat"), TextRole::Title, ThemeRole::Text),
                            words(tr("Type a person's ID to talk with them alone, or a room's address to go into it."), ThemeRole::TextSecondary),
                            whom_, whom_wrong_, row({whom_go_, cancel})}, space::m);
        form->setFixedSize(420.0f * textScale(), 0.0f);
        right_->clearChildren();
        right_->addChild(row({form}));
    }
    void startTalk() {
        if (!whom_ || !kept_) return;
        const auto say = [this](const std::string& what, bool again) { whom_wrong_->setText(what); whom_go_->setEnabled(again); XApplication::requestFrame(); };
        const chat::matrix::Wanted w = chat::matrix::wanted(whom_->text(), chat::matrix::serverOf(kept_->session.user_id));
        if (w.kind == chat::matrix::Wanted::Nothing) return say(tr("Type a person's ID such as @anna:matrix.org, or a room's address such as #room:matrix.org."), true);
        if (w.id == kept_->session.user_id) return say(tr("That's you."), true);
        say(tr("One moment…"), false);
        engine_.begin(w, [this, view = view_, asked = ++asked_, person = w.kind == chat::matrix::Wanted::Person](std::string room, std::string code, std::string words) {
            XApplication::post([this, view, asked, person, room, code, words] {
                if (view != view_ || asked != asked_ || !starting_) return;
                if (room.empty()) {
                    whom_wrong_->setText(code == "M_NOT_FOUND" || code == "M_UNKNOWN" ? (person ? tr("Nobody was found by that ID.") : tr("No room was found at that address."))
                                         : code == "M_FORBIDDEN" ? (person ? tr("That person can't be invited.") : tr("You can't go into that room: it may need an invitation."))
                                         : code == "M_LIMIT_EXCEEDED" ? tr("Too many tries. Wait a little and try again.")
                                         : !words.empty() ? words : tr("That didn't work."));
                    whom_go_->setEnabled(true);
                    XApplication::requestFrame();
                    return;
                }
                // (The room shows with the next sync: it's opened when it does.)
                openFrom("chat:" + room);
                if (!to_open_.empty()) { starting_ = true; whom_wrong_->setText(tr("One moment…")); XApplication::requestFrame(); }
            });
        });
    }
    void drawRight() {
        if (starting_) { drawStart(); return; }
        if (!large_of_.address.empty()) { drawLarge(); return; }
        const chat::matrix::Room* r = room();
        if (!r) {
            drawn_room_.clear();
            messages_.reset();
            right_->clearChildren();
            right_->addChild(words(tr("Choose a room to read and write in it."), ThemeRole::TextSecondary));
            return;
        }
        if (r->is_invite) {
            drawn_room_.clear();
            messages_.reset();
            right_->clearChildren();
            right_->addChild(column({label(titleOf(*r), TextRole::Title, ThemeRole::Text), words(tr("You're invited to this room.")),
                                     row({button(tr("Join room"), ThemeRole::AccentFill, [this, id = r->id] { engine_.ask(chat::matrix::ask::join(id)); }),
                                          button(tr("Decline"), ThemeRole::SurfaceRaised, [this, id = r->id] { engine_.ask(chat::matrix::ask::leave(id)); open_.clear(); drawRight(); XApplication::requestFrame(); })})},
                                    space::m));
            return;
        }
        const bool other_room = drawn_room_ != r->id;
        const bool at_end = other_room || !messages_ || messages_->below() < 48.0f;
        if (other_room) {
            // The room's frame: its name, the messages, the line to write in.
            messages_col_ = column({}, space::m);
            messages_ = wide(std::make_shared<ScrollViewWidget>(messages_col_));
            keepDraft();
            write_ = field("Chat message", "Write a message", false);
            written_room_ = r->id;
            if (const auto draft = drafts_.find(r->id); draft != drafts_.end()) write_->setText(draft->second);
            write_->setFlexGrow(1.0f);
            write_->setAutofocus(true);
            write_->setOnSubmit([this](const std::string&) { sendWritten(); });
            auto head = column({label(titleOf(*r), TextRole::Subtitle, ThemeRole::Text)}, space::xs);
            if (r->encrypted) head->addChild(words(tr("Encrypted: only the people in this room can read it."), ThemeRole::TextSecondary));
            right_->clearChildren();
            right_->setGap(space::m);
            right_->addChild(head);
            right_->addChild(messages_);
            right_->addChild(row({button(tr("Attach…"), ThemeRole::SurfaceRaised, [this] { attach(); }), write_, button(tr("Send"), ThemeRole::AccentFill, [this] { sendWritten(); })}));
            pictures_.clear();
            drawn_room_ = r->id;
        }
        messages_col_->clearChildren();
        last_row_.reset();
        if (!r->earlier.empty()) messages_col_->addChild(row({button(tr("Earlier messages"), ThemeRole::SurfaceRaised, [this, id = r->id] { engine_.earlier(id); })}));
        using M = chat::matrix::Message;
        for (const M& m : r->messages) {
            std::shared_ptr<Widget> w;
            if (m.kind == M::Change) w = label(line(*r, m), TextRole::Caption, ThemeRole::TextSecondary);
            else {
                const bool quiet = m.removed || m.kind == M::Encrypted || m.kind == M::Other;
                std::string text = m.removed ? tr("Message removed") : m.kind == M::Encrypted ? tr("Encrypted message: it can't be read on this computer.") : m.kind == M::Other ? tr("A kind of message Chat can't show yet.")
                                 : m.kind == M::Emote ? "* " + r->person(m.from) + " " + m.text : line(*r, m);
                if (m.edited && !m.removed) text += " " + tr("(edited)");
                auto who = label(r->person(m.from), TextRole::Caption, m.from == kept_->session.user_id ? ThemeRole::AccentText : ThemeRole::TextSecondary);
                who->setFontWeight(700);
                Widgets top{who, label(clock(m.when_ms), TextRole::Caption, ThemeRole::TextSecondary)};
                if (m.failed) top.push_back(label(tr("Not sent"), TextRole::Caption, ThemeRole::Danger));
                else if (m.id.empty()) top.push_back(label(tr("Sending…"), TextRole::Caption, ThemeRole::TextSecondary));
                if ((m.kind == M::Picture || m.kind == M::File) && !m.removed) w = column({row(std::move(top)), fileOf(m)}, space::xs);
                else w = column({row(std::move(top)), words(text, quiet ? ThemeRole::TextSecondary : ThemeRole::Text)}, space::xs);
            }
            w->setKey(m.id.empty() ? "txn:" + m.txn : m.id);
            messages_col_->addChild(w);
            last_row_ = w;
        }
        if (r->messages.empty()) messages_col_->addChild(words(tr("No messages yet."), ThemeRole::TextSecondary));
        if (at_end) to_bottom_ = 2;
        // Looked at: the server is told, and the count by the room's name goes.
        if (r->unread > 0 || r->mentions > 0)
            for (auto m = r->messages.rbegin(); m != r->messages.rend(); ++m) if (!m->id.empty()) { engine_.read(r->id, m->id); break; }
    }
    // A picture or file among the messages: the picture itself once it's here, its name and size, and a way to keep it.
    std::shared_ptr<Widget> fileOf(const chat::matrix::Message& m) {
        using M = chat::matrix::Message;
        Widgets parts;
        if (m.kind == M::Picture && !m.address.empty()) {
            Picture& p = pictures_[m.address];
            if (p.ready) {
                const float fit = std::min({1.0f, kPictureW / static_cast<float>(p.w), kPictureH / static_cast<float>(p.h)});
                auto image = std::make_shared<ImageWidget>(*p.rgba, p.w, p.h);
                image->setFixedSize(std::max(1.0f, static_cast<float>(p.w) * fit), std::max(1.0f, static_cast<float>(p.h) * fit));
                image->setAccessibilityLabel(trf("Picture: {0}", {m.text}));
                parts.push_back(row({image}));
            } else if (!p.failed && !p.rgba) {
                p.rgba = std::make_shared<const std::vector<uint8_t>>();       // (asked for: not asked for again)
                // (An encrypted picture is fetched whole: the server can't make a small one of what it can't see.)
                const bool sealed = !m.opens.empty();
                const std::string path = sealed ? chat::matrix::filePath(m.address) : chat::matrix::picturePath(m.address, 640, 480);
                const std::string old_path = sealed ? chat::matrix::filePath(m.address, true) : chat::matrix::oldPicturePath(path);
                engine_.fetch(path, old_path, [this, view = view_, at = m.address, name = m.text, of = m](bool ok, std::string bytes) {
                    Picture got;
                    if (!ok) std::cerr << "[Chat] a picture couldn't be fetched\n";
                    if (ok) {
                        auto opened = chat::secureOpened(of, std::move(bytes));
                        ok = opened.has_value();
                        if (ok) bytes = std::move(*opened); else { bytes.clear(); std::cerr << "[Chat] a picture isn't what its sender uploaded: not shown\n"; }
                    }
                    auto rgba = std::make_shared<std::vector<uint8_t>>();
                    got.ready = ok && pixelsOf(bytes, name, 640, *rgba, got.w, got.h);
                    got.failed = !got.ready;
                    got.rgba = std::move(rgba);
                    XApplication::post([this, view, at, got = std::move(got)] {
                        if (view != view_ || !pictures_.count(at)) return;
                        pictures_[at] = got;
                        drawRight();
                        XApplication::requestFrame();
                    });
                });
            }
        }
        std::string about = m.kind == M::Picture ? trf("Picture: {0}", {m.text}) : trf("File: {0}", {m.text});
        if (m.size > 0) about += "  ·  " + sizeText(m.size);
        Widgets line{words(about)};
        if (!m.address.empty()) line.push_back(button(tr("Save…"), ThemeRole::SurfaceRaised, [this, of = m, name = safeName(m.text)] { save(of, name); }));
        if (m.kind == M::Picture && !m.address.empty()) line.push_back(button(tr("View"), ThemeRole::SurfaceRaised, [this, of = m] { seeLarge(of); }));
        parts.push_back(row(std::move(line)));
        return column(std::move(parts), space::xs);
    }
    // The person says where; then the whole file is fetched and written there.
    void save(const chat::matrix::Message& of, const std::string& name) {
        const std::string address = of.address;
        auto* bus = XApplication::getBus();
        if (!bus) return;
        XFileDialog::pickToSave(*bus, tr("Save File"), name, [this, address, name, of](XFileDialog::Picked p) {
            if (p.cancelled) return;
            if (!p.fd) { Toast::show(p.error.empty() ? tr("The file couldn't be written") : p.error); return; }
            auto to = std::make_shared<fbx::xserver::UniqueFd>(std::move(p.fd));
            engine_.fetch(chat::matrix::filePath(address), chat::matrix::filePath(address, true), [to, name, of](bool ok, std::string bytes) {
                // (An encrypted room's file is opened first; one that isn't what its sender uploaded isn't written.)
                bool right = true;
                if (ok) {
                    auto opened = chat::secureOpened(of, std::move(bytes));
                    right = opened.has_value();
                    if (right) bytes = std::move(*opened);
                }
                const bool written = ok && right && writeAll(to->get(), bytes);
                XApplication::post([ok, right, written, name] {
                    Toast::show(written ? trf("Saved {0}", {name}) : !ok ? tr("The file couldn't be fetched from the server") : !right ? tr("The file isn't what its sender uploaded: not saved") : tr("The file couldn't be written"), 6000);
                });
            });
        });
    }
    // A file the person picks goes to the open room. (The sandbox opens no paths: it's picked, and read at once.)
    void attach() {
        auto* bus = XApplication::getBus();
        if (!bus || open_.empty()) return;
        // (Several at once if the person marks several: each goes as a message of its own, in the order picked.)
        XFileDialog::pickSeveral(*bus, tr("Attach Files"), "", "", [this, room = open_, view = view_](std::vector<XFileDialog::Picked> picked) {
            for (auto& p : picked) attachOne(std::move(p), room, view);
        });
    }
    void attachOne(XFileDialog::Picked p, const std::string& room, uint64_t view) {
        {
            if (p.cancelled) return;
            auto bytes = std::make_shared<std::string>();
            if (!p.fd || !readAll(p.fd.get(), *bytes, kMostFile)) { Toast::show(p.error.empty() ? tr("That file couldn't be attached: it may be over 25 MB") : p.error, 6000); return; }
            if (bytes->empty()) { Toast::show(tr("That file is empty.")); return; }
            const std::string name = safeName(p.path.substr(p.path.find_last_of('/') + 1));
            const std::string type = chat::matrix::typeOf(name);
            // (A picture's size goes with it, so others can make room for it before it arrives.)
            fbx::aside([this, room, view, bytes, name, type] {
                std::vector<uint8_t> rgba;
                uint32_t w = 0, h = 0, whole_w = 0, whole_h = 0;
                if (chat::matrix::isPicture(type) && pixelsOf(*bytes, name, 16384, rgba, w, h)) { whole_w = w; whole_h = h; }
                XApplication::post([this, room, view, bytes, name, type, whole_w, whole_h] {
                    if (view != view_) return;
                    to_bottom_ = 2;
                    engine_.sendFile(room, name, type, std::move(*bytes), static_cast<int>(whole_w), static_cast<int>(whole_h));
                });
            });
        }
    }
    void sendWritten() {
        if (!write_ || open_.empty()) return;
        const std::string text = write_->text();
        if (text.find_first_not_of(" \t\r\n") == std::string::npos) return;
        write_->setText("");
        to_bottom_ = 2;
        engine_.send(open_, text);
        write_->focus();
    }
    // (A row can be brought into view only once it has been laid out: a frame or two after it's added.)
    void frame() {
        if (to_bottom_ <= 0) return;
        if (--to_bottom_ == 0 && last_row_) (void)XApplication::reveal(last_row_);
        else XApplication::requestFrame();
    }
};

}  // namespace

int main(int argc, char** argv) {
    std::string open;
    for (int i = 1; i + 1 < argc; ++i) if (std::string_view(argv[i]) == "--open") open = argv[i + 1];
    chat::prepareHttp();
    ::tzset();
    chat::openStore();
    fbx::theAside().ready();
    const char* sock = std::getenv("XBUS_SOCKET");
    static App app;
    XApplication::setOnEnding([] { app.ending(); });
    return XApplication::Run(app.build(), sock && *sock ? sock : "/tmp/freebsdx.sock", /*sandboxed=*/false, /*is_shell=*/false, [open](XBusClient&) { app.start(open); });
}
