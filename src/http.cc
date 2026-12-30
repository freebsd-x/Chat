#include "http.h"

#include <xkit/fetch.h>
#include <xkit/translator.h>

#include <curl/curl.h>
#include "shared/idn.h"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>

namespace chat {

namespace {

std::string g_ca_certs;
constexpr size_t kMaxAnswer = 32u << 20;

struct Brokered {
    const Server* server = nullptr;
    std::string error;
    bool refused = false;
};

curl_socket_t openBrokered(void* data, curlsocktype, curl_sockaddr*) {
    auto* b = static_cast<Brokered*>(data);
    // (The first time, the desktop asks whether this server may be reached: time to answer.)
    fbx::xkit::ConnectResult r = fbx::xkit::connectBlocking(b->server->host, static_cast<uint16_t>(b->server->port), std::chrono::minutes(2));
    if (!r.ok()) {
        b->refused = r.status == fbx::shared::FetchStatus::Denied;
        b->error = b->refused ? fbx::xkit::trf("The desktop didn't allow Chat to reach {0}. To change that, allow Chat's network access in Settings, Privacy.", {b->server->host})
                              : fbx::xkit::trf("Couldn't connect to {0}.", {b->server->host});
        return CURL_SOCKET_BAD;
    }
    return r.socket.release();   // (curl closes it)
}

int alreadyConnected(void*, curl_socket_t, curlsocktype) { return CURL_SOCKOPT_ALREADY_CONNECTED; }

size_t collect(char* ptr, size_t sz, size_t n, std::string* body) {
    if (body->size() + sz * n > kMaxAnswer) return 0;      // (more than any answer of ours is: given up)
    body->append(ptr, sz * n);
    return sz * n;
}

std::string curlText(CURLcode rc) {
    using fbx::xkit::tr;
    switch (rc) {
    case CURLE_COULDNT_CONNECT: return tr("The server isn't answering.");
    case CURLE_OPERATION_TIMEDOUT: return tr("The server took too long to answer.");
    case CURLE_GOT_NOTHING:
    case CURLE_RECV_ERROR:
    case CURLE_SEND_ERROR: return tr("The connection broke before the answer came.");
    case CURLE_PEER_FAILED_VERIFICATION: return tr("The server's certificate couldn't be trusted.");
    case CURLE_SSL_CONNECT_ERROR: return tr("A secure connection couldn't be made.");
    default: return fbx::xkit::trf("The connection failed ({0}).", {curl_easy_strerror(rc)});
    }
}

}  // namespace

void prepareHttp() {
    curl_global_init(CURL_GLOBAL_DEFAULT);
    std::vector<std::string> places;
    for (const char* var : {"CURL_CA_BUNDLE", "SSL_CERT_FILE"})
        if (const char* p = std::getenv(var)) places.emplace_back(p);
    places.emplace_back("/etc/ssl/cert.pem");
    places.emplace_back("/usr/local/share/certs/ca-root-nss.crt");
    for (const auto& place : places) {
        std::ifstream f(place, std::ios::binary);
        if (!f) continue;
        g_ca_certs.assign(std::istreambuf_iterator<char>(f), {});
        if (!g_ca_certs.empty()) return;
    }
    std::cerr << "[Chat] no trusted certificates found: https will fail\n";
}

HttpResult send(const Server& server, const matrix::Request& request, const std::string& token, const std::atomic<bool>& cancelled) {
    HttpResult res;
    CURL* curl = curl_easy_init();
    if (!curl) { res.error = fbx::xkit::tr("Couldn't start a connection."); return res; }

    Brokered b;
    b.server = &server;
    // (curl believes it connects here; the socket is the desktop's.)
    const std::string resolve_entry = server.host + ":" + std::to_string(server.port) + ":127.0.0.1";
    curl_slist* resolve = curl_slist_append(nullptr, resolve_entry.c_str());
    curl_slist* hdrs = curl_slist_append(nullptr, request.large && request.method == "GET" ? "accept: */*" : "accept: application/json");
    if (!request.body.empty()) hdrs = curl_slist_append(hdrs, ("content-type: " + request.type).c_str());
    if (request.large) hdrs = curl_slist_append(hdrs, "expect:");      // (the file goes at once, not after a pause to be asked for)
    if (request.with_token && !token.empty()) hdrs = curl_slist_append(hdrs, ("authorization: Bearer " + token).c_str());
    const std::string url = server.text() + request.path;

    curl_easy_setopt(curl, CURLOPT_URL, fbx::shared::idn::urlToAscii(url).c_str());
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, server.https ? "https" : "http");
    curl_easy_setopt(curl, CURLOPT_RESOLVE, resolve);
    curl_easy_setopt(curl, CURLOPT_OPENSOCKETFUNCTION, openBrokered);
    curl_easy_setopt(curl, CURLOPT_OPENSOCKETDATA, &b);
    curl_easy_setopt(curl, CURLOPT_SOCKOPTFUNCTION, alreadyConnected);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);   // (a redirect would need another socket, to somewhere nobody agreed to)
    curl_blob certs{g_ca_certs.data(), g_ca_certs.size(), CURL_BLOB_NOCOPY};
    curl_easy_setopt(curl, CURLOPT_CAINFO_BLOB, &certs);
    curl_easy_setopt(curl, CURLOPT_CAPATH, nullptr);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    if (request.method != "GET") {
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, request.body.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(request.body.size()));
        if (request.method != "POST") curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, request.method.c_str());
    }
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, collect);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &res.body);
    // (A sync is held by the server for as long as it was told it may be; the rest answer at once.)
    // A file is given as long as it takes while it's moving: it's given up when nothing has moved for a minute.
    if (request.large) {
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 30L);
        curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1L);
        curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, 60L);
    } else {
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, static_cast<long>(request.wait_ms / 1000 + 30));
    }
    curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION,
        +[](void* p, curl_off_t, curl_off_t, curl_off_t, curl_off_t) -> int { return static_cast<const std::atomic<bool>*>(p)->load() ? 1 : 0; });
    curl_easy_setopt(curl, CURLOPT_XFERINFODATA, const_cast<std::atomic<bool>*>(&cancelled));

    const CURLcode rc = curl_easy_perform(curl);
    if (rc == CURLE_OK) curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &res.status);
    else { res.error = b.error.empty() ? curlText(rc) : b.error; res.refused = b.refused; res.body.clear(); }

    curl_slist_free_all(hdrs);
    curl_slist_free_all(resolve);
    curl_easy_cleanup(curl);
    return res;
}

}  // namespace chat
