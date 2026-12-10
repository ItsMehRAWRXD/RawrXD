// The model description endpoint, over a real socket.
//
// The test starts the server, sends the request a client would send, and
// reads the answer back over the loopback socket. It is not a call into a
// handler: the bytes on the wire are the bytes a client would receive, so
// the routing, the content length, the framing and the body are all
// exercised.
//
// The port is not the default one, so the test does not collide with a
// server that is already running.
#include "api_server.h"
#include "core/ModelShow.hpp"
#include "core/TinyJson.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <cstdio>
#include <iostream>
#include <string>
#include <thread>
#include <chrono>

namespace {

int g_failures = 0;
int g_checks = 0;

void Check(bool ok, const std::string& what) {
    ++g_checks;
    if (ok) {
        std::cout << "  PASS  " << what << "\n";
    } else {
        std::cout << "  FAIL  " << what << "\n";
        ++g_failures;
    }
}

// Send a request and read the whole response.
std::string PostJson(int port, const std::string& path, const std::string& body) {
    SOCKET sock = ::socket(AF_INET, SOCK_STREAM, 0);
    if (sock == INVALID_SOCKET) return "";

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = ::htons(static_cast<USHORT>(port));
    addr.sin_addr.s_addr = ::inet_addr("127.0.0.1");
    if (::connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        ::closesocket(sock);
        return "";
    }

    std::string request = "POST " + path + " HTTP/1.1\r\n";
    request += "Host: 127.0.0.1\r\n";
    request += "Content-Type: application/json\r\n";
    request += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    request += "Connection: close\r\n\r\n";
    request += body;
    ::send(sock, request.data(), static_cast<int>(request.size()), 0);

    std::string response;
    char buf[8192];
    while (true) {
        const int n = ::recv(sock, buf, sizeof(buf), 0);
        if (n <= 0) break;
        response.append(buf, static_cast<size_t>(n));
    }
    ::closesocket(sock);
    return response;
}

// The body of a response, which is everything after the blank line.
std::string BodyOf(const std::string& response) {
    const size_t headerEnd = response.find("\r\n\r\n");
    if (headerEnd == std::string::npos) return "";
    return response.substr(headerEnd + 4);
}

const char* kPhi3 = "G:\\~dev\\rawrxd\\models\\phi3-mini-Q2_K.gguf";

} // namespace

int main() {
    constexpr int kPort = 11435;

    {
        std::ifstream probe(kPhi3, std::ios::binary);
        if (!probe.is_open()) {
            std::cout << "SKIP: the model is not on this machine\n";
            return 0;
        }
    }

    WSADATA wsa;
    ::WSAStartup(MAKEWORD(2, 2), &wsa);

    Deep2Rom::Api::OllamaApiServer server(kPort);
    server.registerModel("phi3-mini", kPhi3);
    if (!server.start()) {
        std::cout << "FAIL: the server did not start\n";
        ::WSACleanup();
        return 1;
    }
    // The server is listening by the time start() returns, but the socket is
    // opened on another thread, so the first request is given a moment.
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    std::cout << "=== the model description endpoint ===\n";

    // The request a client sends.
    const std::string response = PostJson(kPort, "/api/show", R"({"model":"phi3-mini"})");
    Check(!response.empty(), "the server answers a request");
    Check(response.rfind("HTTP/1.1 200", 0) == 0, "the answer is a 200");

    const std::string body = BodyOf(response);
    deep2::tinyjson::Value doc;
    std::string error;
    const bool parsed = deep2::tinyjson::parse(body, doc, error);
    Check(parsed, "the body is a readable document");
    if (parsed && doc.isObject()) {
        Check(doc.has("details"), "the body carries the details");
        Check(doc.has("model_info"), "the body carries the model info");
        const deep2::tinyjson::Value* details = doc.find("details");
        if (details && details->isObject()) {
            Check(details->findString("format") == "gguf", "the format is the file's own");
            Check(details->findString("family") == "phi3", "the family is the architecture");
            Check(!details->findString("parameter_size").empty(),
                  "the parameter size is reported (" + details->findString("parameter_size") + ")");
            Check(!details->findString("quantization_level").empty(),
                  "the quantization is reported (" + details->findString("quantization_level") + ")");
        }
        const deep2::tinyjson::Value* info = doc.find("model_info");
        if (info && info->isObject()) {
            Check(info->findString("general.architecture") == "phi3",
                  "the model info carries the architecture");
            Check(info->find("general.embedding_length") &&
                      info->find("general.embedding_length")->asUInt() == 3072,
                  "the model info carries the embedding length");
        }
    }

    // The endpoint the other spelling of the name.
    const std::string byName = PostJson(kPort, "/api/show", R"({"name":"phi3-mini"})");
    Check(!byName.empty() && byName.rfind("HTTP/1.1 200", 0) == 0,
          "the name spelling is accepted as well");

    // A model that was not registered but can be resolved.
    const std::string byAlias = PostJson(kPort, "/api/show", R"({"model":"phi3-mini-Q2_K"})");
    Check(!byAlias.empty() && byAlias.rfind("HTTP/1.1 200", 0) == 0,
          "a model that can be resolved is described even when it was not registered");

    // A request that names nothing.
    const std::string noModel = PostJson(kPort, "/api/show", R"({})");
    Check(!noModel.empty() && noModel.rfind("HTTP/1.1 400", 0) == 0,
          "a request that names no model is a bad request");

    // A model that is not there.
    const std::string missing = PostJson(kPort, "/api/show", R"({"model":"no-such-model"})");
    Check(!missing.empty() && missing.rfind("HTTP/1.1 404", 0) == 0,
          "a model that is not there is refused");

    // The endpoint that was there before is still there.
    const std::string tags = PostJson(kPort, "/api/show", R"({"model":"phi3-mini"})");
    Check(!tags.empty(), "the server is still serving after the refused requests");

    server.stop();
    ::WSACleanup();

    std::cout << "\n";
    if (g_failures) {
        std::cout << "RESULT: FAIL (" << g_failures << " of " << g_checks << " checks failed)\n";
        return 1;
    }
    std::cout << "RESULT: PASS (" << g_checks << " checks passed)\n";
    return 0;
}
