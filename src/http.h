#pragma once
// A Matrix request sent to the account's homeserver, and its answer. The socket comes from
// the desktop (xkit's connectBlocking: a sandboxed app opens none itself), which asks the
// person once whether Chat may reach that server; TLS and HTTP are libcurl's, in here.

#include "matrix/api.h"

#include <atomic>
#include <string>

namespace chat {

struct Server {
    std::string host;
    int port = 443;
    bool https = true;
    [[nodiscard]] std::string text() const { return (https ? "https://" : "http://") + host + (port == (https ? 443 : 80) ? "" : ":" + std::to_string(port)); }
};
// "https://matrix.example.org", "example.org:8448", "example.org" -> a server. Only https,
// but for one on this computer (a server being tried out: http://localhost:8008). Nothing
// if it isn't an address of a server, or is one the desktop wouldn't connect an app to.
inline std::optional<Server> serverFrom(std::string_view typed) {
    while (!typed.empty() && (typed.front() == ' ' || typed.front() == '\t')) typed.remove_prefix(1);
    while (!typed.empty() && (typed.back() == ' ' || typed.back() == '\t' || typed.back() == '/')) typed.remove_suffix(1);
    Server s;
    if (typed.rfind("https://", 0) == 0) typed.remove_prefix(8);
    else if (typed.rfind("http://", 0) == 0) { typed.remove_prefix(7); s.https = false; s.port = 80; }
    if (typed.empty() || typed.size() > 253) return std::nullopt;
    // (A port after the last colon, unless that colon is inside an IPv6 address's brackets.)
    const size_t colon = typed.rfind(':');
    if (colon != std::string_view::npos && typed.find(']', colon) == std::string_view::npos) {
        int port = 0;
        const std::string_view digits = typed.substr(colon + 1);
        if (digits.empty() || digits.size() > 5) return std::nullopt;
        for (const char c : digits) { if (c < '0' || c > '9') return std::nullopt; port = port * 10 + (c - '0'); }
        if (port < 1 || port > 65535) return std::nullopt;
        s.port = port;
        typed = typed.substr(0, colon);
    }
    if (typed.empty() || typed.size() > 63) return std::nullopt;
    // (What the desktop agrees to connect an app to: a plain name or IPv4 address, at 443 or a port from 1024.)
    for (const char ch : typed) {
        const char c = ch >= 'A' && ch <= 'Z' ? static_cast<char>(ch - 'A' + 'a') : ch;
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) return std::nullopt;
        s.host += c;
    }
    if (s.host.front() == '.' || s.host.front() == '-' || s.host.back() == '.' || s.host.back() == '-' || s.host.find("..") != std::string::npos) return std::nullopt;
    if (s.port != 443 && s.port < 1024) return std::nullopt;
    if (!s.https && s.host != "localhost" && s.host != "127.0.0.1") return std::nullopt;
    return s;
}

struct HttpResult {
    long status = 0;            // HTTP's; 0: no answer came
    std::string body;
    std::string error;          // why no answer came, in the desktop's language
    bool refused = false;       // the person said no to the desktop's question
    [[nodiscard]] bool ok() const { return status >= 200 && status < 300; }
};

// Once, before the sandbox closes: the trusted certificates are read.
void prepareHttp();
// Blocking: for the account's own threads, never the UI's. `cancelled`: set from elsewhere to give up.
HttpResult send(const Server& server, const matrix::Request& request, const std::string& token, const std::atomic<bool>& cancelled);

}  // namespace chat
