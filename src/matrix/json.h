#pragma once
// JSON as Matrix speaks it: read into a tree, and written out. A value that isn't there
// reads as nothing (an empty string, 0, no members), so a path through an answer can be
// followed without asking at each step. MIT.
//
// What a server sends isn't trusted: at most 64 levels deep and 32 MB, text must be UTF-8
// (a broken escape is refused), and a number too big for 64 bits is kept as a double.

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace chat::json {

struct Value {
    enum Kind { Null, Bool, Number, String, Array, Object } kind = Null;
    bool b = false;
    double number = 0;
    int64_t whole = 0;          // the number, if it is a whole one that fits
    bool is_whole = false;
    std::string text;
    std::vector<Value> items;                               // an array's
    std::vector<std::pair<std::string, Value>> members;     // an object's, in the order they came

    static const Value& none() { static const Value v; return v; }
    [[nodiscard]] const Value& operator[](std::string_view key) const {
        if (kind == Object) for (const auto& [k, v] : members) if (k == key) return v;
        return none();
    }
    [[nodiscard]] const Value& at(size_t i) const { return kind == Array && i < items.size() ? items[i] : none(); }
    [[nodiscard]] const std::string& str() const { static const std::string empty; return kind == String ? text : empty; }
    [[nodiscard]] int64_t integer() const { return kind == Number ? (is_whole ? whole : static_cast<int64_t>(number)) : 0; }
    [[nodiscard]] bool truth() const { return kind == Bool && b; }
    [[nodiscard]] bool has(std::string_view key) const { return &(*this)[key] != &none(); }
    [[nodiscard]] bool isObject() const { return kind == Object; }

    static Value of(std::string s) { Value v; v.kind = String; v.text = std::move(s); return v; }
    static Value of(const char* s) { return of(std::string(s)); }
    static Value of(int64_t n) { Value v; v.kind = Number; v.whole = n; v.number = static_cast<double>(n); v.is_whole = true; return v; }
    static Value of(bool t) { Value v; v.kind = Bool; v.b = t; return v; }
    static Value object() { Value v; v.kind = Object; return v; }
    static Value array() { Value v; v.kind = Array; return v; }
    Value& set(std::string key, Value v) {
        kind = Object;
        for (auto& [k, old] : members) if (k == key) { old = std::move(v); return *this; }
        members.emplace_back(std::move(key), std::move(v));
        return *this;
    }
    Value& add(Value v) { kind = Array; items.push_back(std::move(v)); return *this; }
};

class Reader {
public:
    explicit Reader(std::string_view s) : s_(s) {}
    bool all(Value& out) { return s_.size() <= (32u << 20) && value(out, 0) && (space(), at_ == s_.size()); }

private:
    std::string_view s_;
    size_t at_ = 0;

    void space() { while (at_ < s_.size() && (s_[at_] == ' ' || s_[at_] == '\n' || s_[at_] == '\r' || s_[at_] == '\t')) ++at_; }
    bool word(std::string_view w) { if (s_.substr(at_, w.size()) != w) return false; at_ += w.size(); return true; }
    static void utf8(std::string& out, uint32_t c) {
        if (c < 0x80) out += static_cast<char>(c);
        else if (c < 0x800) { out += static_cast<char>(0xC0 | c >> 6); out += static_cast<char>(0x80 | (c & 0x3F)); }
        else if (c < 0x10000) { out += static_cast<char>(0xE0 | c >> 12); out += static_cast<char>(0x80 | ((c >> 6) & 0x3F)); out += static_cast<char>(0x80 | (c & 0x3F)); }
        else { out += static_cast<char>(0xF0 | c >> 18); out += static_cast<char>(0x80 | ((c >> 12) & 0x3F)); out += static_cast<char>(0x80 | ((c >> 6) & 0x3F)); out += static_cast<char>(0x80 | (c & 0x3F)); }
    }
    bool hex4(uint32_t& out) {
        if (at_ + 4 > s_.size()) return false;
        out = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = s_[at_++];
            out = out * 16 + static_cast<uint32_t>(c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : 99);
            if (out > 0xFFFFF) return false;
        }
        return true;
    }
    // Whether these bytes are UTF-8 as it should be (no overlong forms, no halves of pairs, nothing past U+10FFFF).
    static bool wellFormed(std::string_view t) {
        for (size_t i = 0; i < t.size();) {
            const auto c = static_cast<uint8_t>(t[i]);
            const int more = c < 0x80 ? 0 : (c & 0xE0) == 0xC0 ? 1 : (c & 0xF0) == 0xE0 ? 2 : (c & 0xF8) == 0xF0 ? 3 : -1;
            if (more < 0 || i + static_cast<size_t>(more) >= t.size() + (more ? 0 : 1)) return false;
            uint32_t v = more == 0 ? c : more == 1 ? c & 0x1Fu : more == 2 ? c & 0x0Fu : c & 0x07u;
            for (int k = 1; k <= more; ++k) { const auto n = static_cast<uint8_t>(t[i + static_cast<size_t>(k)]); if ((n & 0xC0) != 0x80) return false; v = v << 6 | (n & 0x3Fu); }
            if ((more == 1 && v < 0x80) || (more == 2 && v < 0x800) || (more == 3 && v < 0x10000) || v > 0x10FFFF || (v >= 0xD800 && v < 0xE000)) return false;
            i += static_cast<size_t>(more) + 1;
        }
        return true;
    }
    bool string(std::string& out) {
        if (at_ >= s_.size() || s_[at_] != '"') return false;
        ++at_;
        out.clear();
        bool plain = true;
        while (at_ < s_.size()) {
            const char c = s_[at_++];
            if (c == '"') return plain || wellFormed(out);
            if (static_cast<uint8_t>(c) < 0x20) return false;
            if (static_cast<uint8_t>(c) >= 0x80) plain = false;
            if (c != '\\') { out += c; continue; }
            if (at_ >= s_.size()) return false;
            const char e = s_[at_++];
            switch (e) {
                case '"': out += '"'; break;
                case '\\': out += '\\'; break;
                case '/': out += '/'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'n': out += '\n'; break;
                case 'r': out += '\r'; break;
                case 't': out += '\t'; break;
                case 'u': {
                    uint32_t u = 0;
                    if (!hex4(u)) return false;
                    if (u >= 0xDC00 && u < 0xE000) return false;       // (the second half of a pair, by itself)
                    if (u >= 0xD800 && u < 0xDC00) {
                        uint32_t low = 0;
                        if (!word("\\u") || !hex4(low) || low < 0xDC00 || low >= 0xE000) return false;
                        u = 0x10000 + ((u - 0xD800) << 10) + (low - 0xDC00);
                    }
                    utf8(out, u);
                    break;
                }
                default: return false;
            }
        }
        return false;
    }
    bool number(Value& out) {
        const size_t from = at_;
        if (at_ < s_.size() && s_[at_] == '-') ++at_;
        const size_t digits = at_;
        while (at_ < s_.size() && s_[at_] >= '0' && s_[at_] <= '9') ++at_;
        if (at_ == digits || (s_[digits] == '0' && at_ - digits > 1)) return false;
        bool whole = true;
        if (at_ < s_.size() && s_[at_] == '.') { whole = false; ++at_; const size_t f = at_; while (at_ < s_.size() && s_[at_] >= '0' && s_[at_] <= '9') ++at_; if (at_ == f) return false; }
        if (at_ < s_.size() && (s_[at_] == 'e' || s_[at_] == 'E')) {
            whole = false; ++at_;
            if (at_ < s_.size() && (s_[at_] == '+' || s_[at_] == '-')) ++at_;
            const size_t f = at_; while (at_ < s_.size() && s_[at_] >= '0' && s_[at_] <= '9') ++at_; if (at_ == f) return false;
        }
        const std::string text(s_.substr(from, at_ - from));
        out.kind = Value::Number;
        out.number = std::strtod(text.c_str(), nullptr);
        if (whole && at_ - digits <= 18) { out.whole = std::strtoll(text.c_str(), nullptr, 10); out.is_whole = true; }
        return std::isfinite(out.number);
    }
    bool value(Value& out, int depth) {
        if (depth > 64) return false;
        space();
        if (at_ >= s_.size()) return false;
        const char c = s_[at_];
        if (c == '{') {
            ++at_;
            out.kind = Value::Object;
            space();
            if (at_ < s_.size() && s_[at_] == '}') { ++at_; return true; }
            for (;;) {
                space();
                std::string key;
                if (!string(key)) return false;
                space();
                if (at_ >= s_.size() || s_[at_++] != ':') return false;
                Value v;
                if (!value(v, depth + 1)) return false;
                out.members.emplace_back(std::move(key), std::move(v));
                space();
                if (at_ >= s_.size()) return false;
                if (s_[at_] == ',') { ++at_; continue; }
                if (s_[at_] == '}') { ++at_; return true; }
                return false;
            }
        }
        if (c == '[') {
            ++at_;
            out.kind = Value::Array;
            space();
            if (at_ < s_.size() && s_[at_] == ']') { ++at_; return true; }
            for (;;) {
                Value v;
                if (!value(v, depth + 1)) return false;
                out.items.push_back(std::move(v));
                space();
                if (at_ >= s_.size()) return false;
                if (s_[at_] == ',') { ++at_; continue; }
                if (s_[at_] == ']') { ++at_; return true; }
                return false;
            }
        }
        if (c == '"') { out.kind = Value::String; return string(out.text); }
        if (word("true")) { out.kind = Value::Bool; out.b = true; return true; }
        if (word("false")) { out.kind = Value::Bool; return true; }
        if (word("null")) { out.kind = Value::Null; return true; }
        return number(out);
    }
};

inline bool read(std::string_view text, Value& out) { out = Value{}; return Reader(text).all(out); }

inline void write(const Value& v, std::string& out) {
    switch (v.kind) {
        case Value::Null: out += "null"; break;
        case Value::Bool: out += v.b ? "true" : "false"; break;
        case Value::Number: {
            char buf[40];
            if (v.is_whole) std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(v.whole));
            else std::snprintf(buf, sizeof(buf), "%.17g", v.number);
            out += buf;
            break;
        }
        case Value::String: {
            out += '"';
            for (const char c : v.text) {
                switch (c) {
                    case '"': out += "\\\""; break;
                    case '\\': out += "\\\\"; break;
                    case '\n': out += "\\n"; break;
                    case '\r': out += "\\r"; break;
                    case '\t': out += "\\t"; break;
                    default:
                        if (static_cast<uint8_t>(c) < 0x20) { char buf[8]; std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(static_cast<uint8_t>(c))); out += buf; }
                        else out += c;
                }
            }
            out += '"';
            break;
        }
        case Value::Array: {
            out += '[';
            for (size_t i = 0; i < v.items.size(); ++i) { if (i) out += ','; write(v.items[i], out); }
            out += ']';
            break;
        }
        case Value::Object: {
            out += '{';
            for (size_t i = 0; i < v.members.size(); ++i) { if (i) out += ','; write(Value::of(v.members[i].first), out); out += ':'; write(v.members[i].second, out); }
            out += '}';
            break;
        }
    }
}
inline std::string text(const Value& v) { std::string s; write(v, s); return s; }

}  // namespace chat::json
