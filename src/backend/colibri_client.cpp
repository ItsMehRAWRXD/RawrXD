#include "colibri_client.h"

#include <windows.h>
#include <winhttp.h>
#include <atomic>
#include <chrono>
#include <thread>

namespace RawrXD {
namespace Backend {
namespace {

std::atomic<bool> g_running{false};

std::wstring Widen(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, out.data(), n);
    return out;
}

std::string JsonEscape(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '\\' || c == '\"') out += '\\';
        if (c == '\n') { out += "\\n"; continue; }
        out += c;
    }
    return out;
}

} // namespace

bool ColibriClient::StartServer(std::string& error) {
    if (m_started) return true;
    const char* coli = std::getenv("RAWRXD_COLIBRI_CMD");
    const std::string model = std::getenv("RAWRXD_COLIBRI_MODEL")
                                  ? std::getenv("RAWRXD_COLIBRI_MODEL")
                                  : "G:\\ColibriModels\\qwen36-35b";
    const std::string cmd = std::string(coli && *coli ? coli : "F:\\rawrxd\\3rdparty\\colibri\\c\\coli.cmd") +
                            " serve --model " + model;
    std::vector<char> buffer(cmd.begin(), cmd.end());
    buffer.push_back('\0');
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessA(nullptr, buffer.data(), nullptr, nullptr, FALSE,
                        CREATE_NEW_CONSOLE, nullptr, nullptr, &si, &pi)) {
        error = "CreateProcess(colibri serve) failed";
        return false;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    m_started = true;
    return true;
}

bool ColibriClient::Generate(const std::string& prompt, int maxTokens,
                             std::string& response, double& tokensPerSecond,
                             std::string& error) {
    if (!StartServer(error)) return false;

    HINTERNET session = WinHttpOpen(L"RawrXD/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) { error = "WinHttpOpen failed"; return false; }
    WinHttpSetTimeouts(session, 10000, 10000, 300000, 300000);
    HINTERNET connect = WinHttpConnect(session, L"127.0.0.1", 8000, 0);
    if (!connect) { error = "WinHttpConnect failed"; WinHttpCloseHandle(session); return false; }
    HINTERNET request = WinHttpOpenRequest(connect, L"POST", L"/v1/chat/completions",
                                           nullptr, WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!request) { error = "WinHttpOpenRequest failed"; WinHttpCloseHandle(connect); WinHttpCloseHandle(session); return false; }

const std::string modelId = std::getenv("RAWRXD_COLIBRI_MODEL_ID")
                                    ? std::getenv("RAWRXD_COLIBRI_MODEL_ID")
                                    : "qwen3.6-colibri";
    const std::string body =
        "{\"model\":\"" + JsonEscape(modelId) +
        "\",\"messages\":[{\"role\":\"user\",\"content\":\"" +
        JsonEscape(prompt) + "\"}],\"stream\":false,\"max_tokens\":" +
        std::to_string(maxTokens) + "}";
    const wchar_t* headers = L"Content-Type: application/json\r\n";
    const auto start = std::chrono::steady_clock::now();
    if (!WinHttpSendRequest(request, headers, static_cast<DWORD>(wcslen(headers)),
                            const_cast<char*>(body.data()), static_cast<DWORD>(body.size()),
                            static_cast<DWORD>(body.size()), 0) ||
        !WinHttpReceiveResponse(request, nullptr)) {
        error = "request failed";
    } else {
        char buffer[4096];
        DWORD bytes = 0;
        do {
            bytes = 4096;
            if (!WinHttpReadData(request, buffer, bytes, &bytes) || bytes == 0) break;
            response.append(buffer, bytes);
        } while (bytes == 4096);
        const auto end = std::chrono::steady_clock::now();
        const double seconds = std::chrono::duration<double>(end - start).count();
        const auto pos = response.find("\"completion_tokens\":");
        if (pos != std::string::npos) {
            const int tokens = std::atoi(response.c_str() + pos + 20);
            tokensPerSecond = seconds > 0.0 ? tokens / seconds : 0.0;
        }
    }

    if (response.find("\"error\"") != std::string::npos) {
        error = "model error response";
    }
    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    return error.empty();
}

void ColibriClient::Stop() {
    if (!m_started) return;
    const char* coli = std::getenv("RAWRXD_COLIBRI_CMD");
    const std::string cmd = std::string(coli && *coli ? coli : "F:\\rawrxd\\3rdparty\\colibri\\c\\coli.cmd") + " stop";
    std::vector<char> buffer(cmd.begin(), cmd.end());
    buffer.push_back('\0');
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (CreateProcessA(nullptr, buffer.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 10000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    m_started = false;
}

} // namespace Backend
} // namespace RawrXD