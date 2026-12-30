#pragma once
// The rooms a signed-in user is in, kept from one sync answer to the next: each room's name,
// who is in it, and its messages in order. Each answer to /sync is taken in with take(). MIT.
//
// Not yet: encrypted rooms' messages (they're kept as "can't be read here"), reactions,
// threads (their messages are shown in the room, in order), pictures' and files' contents.

#include "api.h"

#include <algorithm>

namespace chat::matrix {

struct Message {
    std::string id;             // the event's; "" while ours is on its way
    std::string txn;            // ours: the name it was sent under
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
};

struct Room {
    std::string id;
    std::string name, alias, topic;                     // as the room says ("" if it doesn't)
    std::map<std::string, std::string> names;           // a user ID's name in this room ("" if they gave none)
    std::vector<std::string> heroes;                    // whom to call it after if it has no name
    int64_t joined = 0, invited = 0;                    // how many people, as the server counts them
    bool encrypted = false, direct = false, is_invite = false;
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
        const bool first = since.empty();
        // Which rooms are for talking with one person (account data m.direct: user -> rooms).
        for (const json::Value& e : j["account_data"]["events"].items)
            if (e["type"].str() == "m.direct") {
                direct_.clear();
                for (const auto& [user, list] : e["content"].members) for (const json::Value& r : list.items) direct_.push_back(r.str());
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
    // After a take: the messages it brought that the person hasn't seen (room ID, message). None from the first, which brings what was already there.
    std::vector<std::pair<std::string, Message>> fresh;

    void sending(const std::string& room_id, const std::string& txn, const std::string& text, int64_t now_ms) {
        const auto it = rooms.find(room_id);
        if (it == rooms.end()) return;
        Message m;
        m.txn = txn; m.from = me; m.when_ms = now_ms; m.text = text;
        it->second.messages.push_back(std::move(m));
    }
    // The same for a file of ours: shown by its name while it goes up.
    void sendingFile(const std::string& room_id, const std::string& txn, const std::string& name, int64_t size, int64_t now_ms) {
        const auto it = rooms.find(room_id);
        if (it == rooms.end()) return;
        Message m;
        m.txn = txn; m.from = me; m.when_ms = now_ms; m.text = name; m.kind = Message::File; m.size = size;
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
    std::vector<std::string> direct_;
    [[nodiscard]] bool isDirect(const std::string& id) const { return std::find(direct_.begin(), direct_.end(), id) != direct_.end(); }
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
            if (change) {
                change->about = who;
                if (how == "join" && !was_in) change->what = Message::Joined;
                else if (how == "invite") change->what = Message::Invited;
                else if (how == "leave" || how == "ban") change->what = Message::Left;
            }
        }
    }

    void event(Room& room, const json::Value& e, bool at_end) {
        const std::string& type = e["type"].str();
        const std::string& id = e["event_id"].str();
        if (id.empty() || find(room, id)) return;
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
                // (A name, if it's given apart from the words that go with the file.)
                if (!c["filename"].str().empty()) m.text = c["filename"].str();
                // (What the sender says of it is only a hint: kept within what makes sense.)
                const auto within = [](int64_t v, int64_t most) { return v < 0 || v > most ? int64_t{0} : v; };
                m.size = within(c["info"]["size"].integer(), int64_t{1} << 40);
                m.w = static_cast<int>(within(c["info"]["w"].integer(), 65535));
                m.h = static_cast<int>(within(c["info"]["h"].integer(), 65535));
                // (An encrypted room's file has its address elsewhere, and can't be read here yet.)
                if (m.address.empty()) m.kind = Message::Other;
            }
            else if (kind != "m.text") m.kind = Message::Other;
            if (kind.empty()) { m.removed = true; m.text.clear(); }      // (one that was removed comes with nothing in it)
        } else {
            return;     // (reactions, receipts' kin and what we don't know: not shown)
        }
        // Ours, come back: it takes the place of the one shown while it was on its way.
        const std::string& txn = e["unsigned"]["transaction_id"].str();
        if (!txn.empty()) for (auto& mine : room.messages) if (mine.id.empty() && mine.txn == txn) { m.txn = txn; mine = std::move(m); return; }
        if (at_end) {
            // (Before any of ours still on their way, which stay last.)
            auto at = room.messages.end();
            while (at != room.messages.begin() && std::prev(at)->id.empty()) --at;
            room.messages.insert(at, std::move(m));
        } else room.messages.push_back(std::move(m));
    }
};

}  // namespace chat::matrix
