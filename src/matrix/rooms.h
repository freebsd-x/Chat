#pragma once
// The rooms a signed-in user is in, kept from one sync answer to the next: each room's name,
// who is in it, and its messages in order. Each answer to /sync is taken in with take(). MIT.
//
// Not yet: encrypted rooms' messages (they're kept as "can't be read here"), reactions,
// threads (their messages are shown in the room, in order), pictures' and files' contents.

#include "api.h"

#include <algorithm>
#include <functional>
#include <optional>

namespace chat::matrix {

struct Message {
    std::string id;             // the event's; "" while ours is on its way
    std::string txn;            // ours: the name it was sent under
    bool local = false;         // ours as it was written here, until the server's copy of it comes (which has, for a picture, where it is)
    std::string from;           // a user ID
    int64_t when_ms = 0;        // as the sender's server says
    enum Kind { Text, Emote, Notice, Picture, File, Encrypted, Change, Other } kind = Text;
    std::string text;           // what's shown: the words; a file's name; for a Change, what happened (set by the app)
    std::string address;        // a picture's or file's mxc:// address
    int64_t size = 0;           // a file's, in bytes, as its sender says (0: not said)
    int w = 0, h = 0;           // a picture's, as its sender says (0: not said)
    bool edited = false, removed = false, failed = false;
    // A Change: who joined, left, or what the room is now called.
    enum What { None, Joined, Left, Invited, Renamed } what = None;
    std::string about;          // whom it happened to, or the new name
    std::string opens;          // a picture's or file's from an encrypted room: how what's fetched is opened (JSON, attached.h); "" if it's fetched as it is
    std::string sealed;         // an Encrypted one's content as it came (JSON), to be tried again when its key has come
};

struct Room {
    std::string id;
    std::string name, alias, topic;                     // as the room says ("" if it doesn't)
    std::map<std::string, std::string> names;           // a user ID's name in this room ("" if they gave none)
    std::vector<std::string> heroes;                    // whom to call it after if it has no name
    int64_t joined = 0, invited = 0;                    // how many people, as the server counts them
    bool encrypted = false, direct = false, is_invite = false;
    std::string invited_by;                             // an invitation's: who asked us in (a user ID; "" if it isn't said)
    int64_t unread = 0, mentions = 0;
    std::string earlier;                                // where older messages are asked from; "" none known
    std::vector<Message> messages;

    // A person as this room calls them: their name here, else the part of the ID before the server.
    [[nodiscard]] std::string person(const std::string& user) const {
        if (const auto it = names.find(user); it != names.end() && !it->second.empty()) return it->second;
        const size_t colon = user.find(':');
        return user.size() > 1 && user[0] == '@' ? user.substr(1, colon == std::string::npos ? std::string::npos : colon - 1) : user;
    }
    // What to call the room: its name, its alias, or the other people in it (the app adds "and N more" and "Empty room").
    [[nodiscard]] std::string title(const std::string& me) const {
        if (!name.empty()) return name;
        if (!alias.empty()) return alias;
        std::string out;
        int n = 0;
        const auto add = [&](const std::string& u) { if (u == me || n >= 3) return; if (n++) out += ", "; out += person(u); };
        for (const std::string& h : heroes) add(h);
        if (!n) for (const auto& [u, _] : names) add(u);
        return out;
    }
    [[nodiscard]] int64_t last_ms() const { return messages.empty() ? 0 : messages.back().when_ms; }
};

class Rooms {
public:
    std::string me;             // our user ID
    std::string since;          // where the next sync goes on from
    std::map<std::string, Room> rooms;

    // A /sync answer. False if it isn't one (nothing is changed then).
    bool take(std::string_view body) {
        json::Value j;
        if (!json::read(body, j) || j["next_batch"].str().empty()) return false;
        fresh.clear();
        invited.clear();
        const bool first = since.empty();
        // Which rooms are for talking with one person (account data m.direct: user -> rooms).
        for (const json::Value& e : j["account_data"]["events"].items)
            if (e["type"].str() == "m.direct") {
                direct_.clear();
                for (const auto& [user, list] : e["content"].members) for (const json::Value& r : list.items) direct_[user].push_back(r.str());
                for (auto& [id, room] : rooms) room.direct = isDirect(id);
            }
        for (const auto& [id, r] : j["rooms"]["join"].members) {
            Room& room = rooms[id];
            room.id = id;
            room.is_invite = false;
            room.direct = isDirect(id);
            if (r["summary"].has("m.joined_member_count")) room.joined = r["summary"]["m.joined_member_count"].integer();
            if (r["summary"].has("m.invited_member_count")) room.invited = r["summary"]["m.invited_member_count"].integer();
            if (r["summary"].has("m.heroes")) { room.heroes.clear(); for (const json::Value& h : r["summary"]["m.heroes"].items) room.heroes.push_back(h.str()); }
            for (const json::Value& e : r["state"]["events"].items) state(room, e, nullptr);
            const json::Value& tl = r["timeline"];
            // (A gap: what we held doesn't join on to what's new, so it goes, and older ones are asked for again.)
            if (tl["limited"].truth()) { room.messages.clear(); room.earlier.clear(); }
            if (room.earlier.empty() && room.messages.empty()) room.earlier = tl["prev_batch"].str();
            std::vector<std::string> came;
            for (const json::Value& e : tl["events"].items) {
                if (!first && !e["event_id"].str().empty() && !find(room, e["event_id"].str())) came.push_back(e["event_id"].str());
                event(room, e, true);
            }
            if (r["unread_notifications"].has("notification_count")) room.unread = r["unread_notifications"]["notification_count"].integer();
            if (r["unread_notifications"].has("highlight_count")) room.mentions = r["unread_notifications"]["highlight_count"].integer();
            // What's worth telling the person of: others' messages that came just now, unless the server
            // counts none of this room's as unread (the room is muted, or was read somewhere else).
            if (!(r["unread_notifications"].has("notification_count") && room.unread == 0))
                for (const std::string& id : came)
                    if (const Message* m = find(room, id); m && m->from != me && m->kind != Message::Change && !m->removed) fresh.emplace_back(room.id, *m);
        }
        for (const auto& [id, r] : j["rooms"]["invite"].members) {
            // (One that came just now is worth telling the person of; one that was waiting at the start is in the list.)
            if (!first && !rooms.count(id)) invited.push_back(id);
            Room& room = rooms[id];
            room.id = id;
            room.is_invite = true;
            for (const json::Value& e : r["invite_state"]["events"].items) state(room, e, nullptr);
        }
        for (const auto& [id, r] : j["rooms"]["leave"].members) rooms.erase(id);
        since = j["next_batch"].str();
        return true;
    }

    // An answer to ask::earlier: older messages, put before those held. False if it isn't one.
    bool takeEarlier(const std::string& room_id, std::string_view body) {
        json::Value j;
        const auto it = rooms.find(room_id);
        if (it == rooms.end() || !json::read(body, j) || !j.has("chunk")) return false;
        Room& room = it->second;
        std::vector<Message> newer = std::move(room.messages);
        room.messages.clear();
        for (auto e = j["chunk"].items.rbegin(); e != j["chunk"].items.rend(); ++e) event(room, *e, false);     // (they come newest first)
        for (Message& m : newer) if (m.id.empty() || !find(room, m.id)) room.messages.push_back(std::move(m));
        room.earlier = j["end"].str();
        return true;
    }

    // Ours, shown at once while it's on its way; the answer to its request gives its ID (sent()), or it failed().
    // The room for talking with `user` alone that we're in (or invited to), if there's one: the last made.
    [[nodiscard]] std::string directWith(const std::string& user) const {
        const auto d = direct_.find(user);
        if (d != direct_.end()) for (auto id = d->second.rbegin(); id != d->second.rend(); ++id) if (rooms.count(*id)) return *id;
        return {};
    }
    // `room` is now one for talking with `user` alone: noted here, and returned as what the server keeps of all such
    // rooms (the m.direct account data's whole content: the server holds what it's given, so the others go with it).
    [[nodiscard]] std::string nowDirect(const std::string& user, const std::string& room) {
        auto& list = direct_[user];
        if (std::find(list.begin(), list.end(), room) == list.end()) list.push_back(room);
        if (const auto it = rooms.find(room); it != rooms.end()) it->second.direct = true;
        json::Value all = json::Value::object();
        for (const auto& [who, ids] : direct_) {
            json::Value a = json::Value::array();
            for (const std::string& id : ids) a.add(json::Value::of(id));
            all.set(who, std::move(a));
        }
        return json::text(all);
    }

    // After a take: the messages it brought that the person hasn't seen (room ID, message). None from the first, which brings what was already there.
    std::vector<std::pair<std::string, Message>> fresh;

    // For encrypted rooms: reads an m.room.encrypted event of a room, giving the type and content it
    // really has (e2e.h does that); nothing while its key isn't here. Unset, such messages stay unread.
    std::function<std::optional<std::pair<std::string, json::Value>>(const std::string& room, const json::Value& event)> opener;
    // Keys have come: the messages that couldn't be read are tried again. How many now can be.
    size_t reopen() {
        size_t read = 0;
        if (!opener) return 0;
        for (auto& [id, room] : rooms) {
            for (auto& m : room.messages) {
                if (m.kind != Message::Encrypted || m.sealed.empty()) continue;
                json::Value e = json::Value::object(), content;
                if (!json::read(m.sealed, content)) continue;
                e.set("type", json::Value::of("m.room.encrypted")).set("event_id", json::Value::of(m.id)).set("sender", json::Value::of(m.from))
                 .set("origin_server_ts", json::Value::of(m.when_ms)).set("content", std::move(content));
                Room scratch;   // (the same way in as any event; what comes of it takes the unread one's place)
                scratch.id = room.id;
                event(scratch, e, false);
                if (scratch.messages.size() != 1 || scratch.messages[0].kind == Message::Encrypted) continue;
                m = std::move(scratch.messages[0]);
                ++read;
            }
        }
        return read;
    }
    // ... and the rooms we were invited to just now.
    std::vector<std::string> invited;

    void sending(const std::string& room_id, const std::string& txn, const std::string& text, int64_t now_ms) {
        const auto it = rooms.find(room_id);
        if (it == rooms.end()) return;
        Message m;
        m.txn = txn; m.local = true; m.from = me; m.when_ms = now_ms; m.text = text;
        it->second.messages.push_back(std::move(m));
    }
    // The same for a file of ours: shown by its name while it goes up.
    void sendingFile(const std::string& room_id, const std::string& txn, const std::string& name, int64_t size, int64_t now_ms) {
        const auto it = rooms.find(room_id);
        if (it == rooms.end()) return;
        Message m;
        m.txn = txn; m.local = true; m.from = me; m.when_ms = now_ms; m.text = name; m.kind = Message::File; m.size = size;
        it->second.messages.push_back(std::move(m));
    }
    void sent(const std::string& room_id, const std::string& txn, std::string_view body) {
        json::Value j;
        const auto it = rooms.find(room_id);
        if (it == rooms.end() || !json::read(body, j) || j["event_id"].str().empty()) return;
        // (The sync may have brought it already, under its ID: then ours goes.)
        auto& ms = it->second.messages;
        const std::string& id = j["event_id"].str();
        const bool here = std::any_of(ms.begin(), ms.end(), [&](const Message& m) { return m.id == id; });
        for (auto m = ms.begin(); m != ms.end(); ++m) if (m->id.empty() && m->txn == txn) { if (here) ms.erase(m); else m->id = id; return; }
    }
    void failed(const std::string& room_id, const std::string& txn) {
        const auto it = rooms.find(room_id);
        if (it != rooms.end()) for (Message& m : it->second.messages) if (m.id.empty() && m.txn == txn) m.failed = true;
    }

    // The rooms as a list shows them: invitations first, then by their last message, the newest first.
    [[nodiscard]] std::vector<const Room*> listed() const {
        std::vector<const Room*> out;
        for (const auto& [_, r] : rooms) out.push_back(&r);
        std::stable_sort(out.begin(), out.end(), [](const Room* a, const Room* b) { return a->is_invite != b->is_invite ? a->is_invite : a->last_ms() > b->last_ms(); });
        return out;
    }

private:
    std::map<std::string, std::vector<std::string>> direct_;       // a person -> the rooms for talking with them alone
    [[nodiscard]] bool isDirect(const std::string& id) const {
        return std::any_of(direct_.begin(), direct_.end(), [&](const auto& d) { return std::find(d.second.begin(), d.second.end(), id) != d.second.end(); });
    }
    static Message* find(Room& room, const std::string& id) {
        for (Message& m : room.messages) if (m.id == id) return &m;
        return nullptr;
    }

    // An event that says how the room is. `change`: filled in if it's one to show among the messages.
    void state(Room& room, const json::Value& e, Message* change) {
        const std::string& type = e["type"].str();
        const json::Value& c = e["content"];
        if (type == "m.room.name") { room.name = c["name"].str(); if (change) { change->what = Message::Renamed; change->about = room.name; } }
        else if (type == "m.room.canonical_alias") room.alias = c["alias"].str();
        else if (type == "m.room.topic") room.topic = c["topic"].str();
        else if (type == "m.room.encryption") room.encrypted = true;
        else if (type == "m.room.member") {
            const std::string& who = e["state_key"].str();
            const std::string& how = c["membership"].str();
            if (who.empty()) return;
            const bool was_in = room.names.count(who) != 0;
            if (how == "join" || how == "invite") room.names[who] = c["displayname"].str();
            else room.names.erase(who);
            if (how == "invite" && who == me && !me.empty()) room.invited_by = e["sender"].str();
            if (change) {
                change->about = who;
                if (how == "join" && !was_in) change->what = Message::Joined;
                else if (how == "invite") change->what = Message::Invited;
                else if (how == "leave" || how == "ban") change->what = Message::Left;
            }
        }
    }

    void event(Room& room, const json::Value& sent, bool at_end) {
        // An encrypted one is read first, and then is what it says inside (from whom and when stay the server's word).
        json::Value read;
        if (opener && sent["type"].str() == "m.room.encrypted" && !sent.has("state_key")) {
            if (auto inside = opener(room.id, sent); inside && inside->first != "m.room.encrypted") {
                read = sent;
                read.set("type", json::Value::of(inside->first)).set("content", std::move(inside->second));
                read.members.erase(std::remove_if(read.members.begin(), read.members.end(), [](const auto& m) { return m.first == "state_key"; }), read.members.end());
            }
        }
        const json::Value& e = read.isObject() ? read : sent;
        const std::string& type = e["type"].str();
        const std::string& id = e["event_id"].str();
        if (id.empty()) return;
        // (Known already; but ours as it was written here gives way to the server's copy, also when the answer to sending it came first.)
        for (const Message& known : room.messages) if (known.id == id && !known.local) return;
        Message m;
        m.id = id;
        m.from = e["sender"].str();
        m.when_ms = e["origin_server_ts"].integer();
        const json::Value& c = e["content"];
        if (e.has("state_key")) {
            m.kind = Message::Change;
            // (Older ones tell how the room was, not how it is: only their line is kept.)
            Room scratch;
            state(at_end ? room : scratch, e, &m);
            if (m.what == Message::None) return;
        } else if (type == "m.room.redaction") {
            const std::string& what = e["redacts"].str().empty() ? c["redacts"].str() : e["redacts"].str();
            if (Message* gone = find(room, what)) { gone->removed = true; gone->text.clear(); gone->address.clear(); }
            return;
        } else if (type == "m.room.encrypted") {
            m.kind = Message::Encrypted;
            if (std::string kept = json::text(c); kept.size() <= 128 * 1024) m.sealed = std::move(kept);
        } else if (type == "m.room.message") {
            const std::string& rel = c["m.relates_to"]["rel_type"].str();
            if (rel == "m.replace") {
                // An edit: the message it names gets the new words, if it's by the same person.
                Message* old = find(room, c["m.relates_to"]["event_id"].str());
                if (old && old->from == m.from && !old->removed) { old->text = c["m.new_content"]["body"].str(); old->edited = true; }
                return;
            }
            const std::string& kind = c["msgtype"].str();
            m.text = c["body"].str();
            if (kind == "m.emote") m.kind = Message::Emote;
            else if (kind == "m.notice") m.kind = Message::Notice;
            else if (kind == "m.image" || kind == "m.file" || kind == "m.audio" || kind == "m.video") {
                m.kind = kind == "m.image" ? Message::Picture : Message::File;
                m.address = c["url"].str();
                // (From an encrypted room the file is encrypted too, with a key of its own that's in the message.)
                if (m.address.empty() && c["file"].isObject()) {
                    m.address = c["file"]["url"].str();
                    m.opens = json::text(c["file"]);
                    if (m.opens.size() > 4096) { m.opens.clear(); m.address.clear(); }
                }
                // (A name, if it's given apart from the words that go with the file.)
                if (!c["filename"].str().empty()) m.text = c["filename"].str();
                // (What the sender says of it is only a hint: kept within what makes sense.)
                const auto within = [](int64_t v, int64_t most) { return v < 0 || v > most ? int64_t{0} : v; };
                m.size = within(c["info"]["size"].integer(), int64_t{1} << 40);
                m.w = static_cast<int>(within(c["info"]["w"].integer(), 65535));
                m.h = static_cast<int>(within(c["info"]["h"].integer(), 65535));
                if (m.address.empty()) m.kind = Message::Other;
            }
            else if (kind != "m.text") m.kind = Message::Other;
            if (kind.empty()) { m.removed = true; m.text.clear(); }      // (one that was removed comes with nothing in it)
        } else {
            return;     // (reactions, receipts' kin and what we don't know: not shown)
        }
        // Ours, come back: it takes the place of the one shown while it was on its way.
        const std::string& txn = e["unsigned"]["transaction_id"].str();
        for (auto& mine : room.messages) if (mine.local && (mine.id == m.id || (mine.id.empty() && !txn.empty() && mine.txn == txn))) {
            // (What we wrote is known here whether or not its copy can be opened: it isn't traded for one that can't be read.)
            if (m.kind == Message::Encrypted) { mine.id = m.id; return; }
            m.txn = mine.txn; mine = std::move(m); return;
        }
        if (at_end) {
            // (Before any of ours still on their way, which stay last.)
            auto at = room.messages.end();
            while (at != room.messages.begin() && std::prev(at)->id.empty()) --at;
            room.messages.insert(at, std::move(m));
        } else room.messages.push_back(std::move(m));
    }
};

}  // namespace chat::matrix
