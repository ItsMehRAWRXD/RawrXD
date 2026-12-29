#include "ScreenPilotLoopback.h"
#include "ScreenPilotModelHub.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <atomic>
#include <thread>

namespace RawrXD {
namespace ScreenPilot {
namespace {

std::atomic<bool> g_listening{false};
std::atomic<bool> g_received{false};

DWORD WINAPI ListenerThread(LPVOID param) {
    SOCKET listenSocket = reinterpret_cast<SOCKET>(param);
    SOCKET client = accept(listenSocket, nullptr, nullptr);
    if (client != INVALID_SOCKET) {
        char buffer[4096];
        const int n = recv(client, buffer, sizeof(buffer) - 1, 0);
        if (n > 0) g_received.store(true);
        const char* body = "{\"status\":\"ok\"}";
        const std::string response =
            std::string("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        "Content-Length: 15\r\nConnection: close\r\n\r\n") +
            body;
        send(client, response.c_str(), static_cast<int>(response.size()), 0);
        closesocket(client);
    }
    closesocket(listenSocket);
    g_listening.store(false);
    return 0;
}

} // namespace

bool RunLoopbackAcceptance(std::string& response, std::string& error) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        error = "WSAStartup failed";
        return false;
    }

    SOCKET listenSocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listenSocket == INVALID_SOCKET) {
        WSACleanup();
        error = "socket failed";
        return false;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(listenSocket, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(listenSocket, 1) != 0) {
        closesocket(listenSocket);
        WSACleanup();
        error = "bind/listen failed";
        return false;
    }

    int addrLen = sizeof(addr);
    getsockname(listenSocket, reinterpret_cast<sockaddr*>(&addr), &addrLen);
    const std::string endpoint = "http://127.0.0.1:" +
                                 std::to_string(ntohs(addr.sin_port)) + "/";

    g_listening.store(true);
    g_received.store(false);
    HANDLE thread = CreateThread(nullptr, 0, ListenerThread, reinterpret_cast<LPVOID>(listenSocket), 0, nullptr);
    if (!thread) {
        closesocket(listenSocket);
        WSACleanup();
        error = "listener thread failed";
        return false;
    }

    ::ScreenPilot::ModelHub::Instance().Connect(endpoint);
    const bool sent = ::ScreenPilot::ModelHub::Instance().SendControlCommand("ping", response, error);
    ::ScreenPilot::ModelHub::Instance().Disconnect();

    WaitForSingleObject(thread, 5000);
    CloseHandle(thread);
    WSACleanup();

    if (!sent || !g_received.load() || response.find("\"status\"") == std::string::npos) {
        if (error.empty()) error = "loopback validation failed";
        return false;
    }
    return true;
}

} // namespace ScreenPilot
} // namespace RawrXD