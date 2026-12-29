// ScreenPilotModelHub.cpp — Screen Pilot / Remote Control (Batch 6 C05)
#include "ScreenPilotModelHub.h"
#include <windows.h>
#include <winhttp.h>
#include <string>
#include <cctype>

namespace ScreenPilot {

ModelHub& ModelHub::Instance() {
    static ModelHub inst;
    return inst;
}

bool ModelHub::Connect(const std::string& endpoint) {
    m_endpoint = endpoint;
    m_connected = true;
    return true;
}

void ModelHub::Disconnect() {
    m_connected = false;
}

bool ModelHub::IsConnected() const {
    return m_connected;
}

bool ModelHub::SendControlCommand(const std::string& command, std::string& response,
                                  std::string& error) {
    response.clear();
    error.clear();
    if (!m_connected || m_endpoint.empty() || command.empty()) {
        error = "not connected";
        return false;
    }

    std::string body = "{\"command\":\"";
    for (char c : command) {
        if (c == '\\' || c == '\"') body += '\\';
        body += c;
    }
    body += "\"}";

    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {};
    wchar_t path[1024] = {};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 255;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 1023;
    if (!WinHttpCrackUrl(std::wstring(m_endpoint.begin(), m_endpoint.end()).c_str(),
                         static_cast<DWORD>(m_endpoint.size()), 0, &uc)) {
        error = "invalid endpoint";
        return false;
    }

    HINTERNET session = WinHttpOpen(L"RawrXD/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) { error = "WinHttpOpen failed"; return false; }
    WinHttpSetTimeouts(session, 10000, 10000, 10000, 10000);
    HINTERNET connect = WinHttpConnect(session, host, uc.nPort, 0);
    if (!connect) { error = "WinHttpConnect failed"; WinHttpCloseHandle(session); return false; }
    HINTERNET request = WinHttpOpenRequest(connect, L"POST", path, nullptr,
                                           WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!request) {
        error = "WinHttpOpenRequest failed";
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return false;
    }

    const wchar_t* headers = L"Content-Type: application/json\r\n";
    if (!WinHttpSendRequest(request, headers, static_cast<DWORD>(wcslen(headers)),
                            const_cast<char*>(body.data()), static_cast<DWORD>(body.size()),
                            static_cast<DWORD>(body.size()), 0) ||
        !WinHttpReceiveResponse(request, nullptr)) {
        error = "request failed";
        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return false;
    }

    char buffer[4096];
    DWORD bytes = 0;
    do {
        bytes = 4096;
        if (!WinHttpReadData(request, buffer, bytes, &bytes) || bytes == 0) break;
        response.append(buffer, bytes);
    } while (bytes == 4096);

    DWORD status = 0;
    DWORD statusLen = sizeof(status);
    if (WinHttpQueryHeaders(request,
                            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusLen,
                            WINHTTP_NO_HEADER_INDEX) && status != 200) {
        error = "HTTP status " + std::to_string(status);
    } else if (response.find("\"status\"") == std::string::npos) {
        error = "response missing status field";
    }

    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    return true;
}

} // namespace ScreenPilot

namespace ScreenPilot {
namespace {

std::string Base64Encode(const unsigned char* data, size_t len) {
    static const char* tbl =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= len) {
        unsigned n = (static_cast<unsigned>(data[i]) << 16) |
                     (static_cast<unsigned>(data[i + 1]) << 8) |
                     static_cast<unsigned>(data[i + 2]);
        out += tbl[(n >> 18) & 63];
        out += tbl[(n >> 12) & 63];
        out += tbl[(n >> 6) & 63];
        out += tbl[n & 63];
        i += 3;
    }
    if (i < len) {
        unsigned n = static_cast<unsigned>(data[i]) << 16;
        const bool two = (i + 1 < len);
        if (two) n |= static_cast<unsigned>(data[i + 1]) << 8;
        out += tbl[(n >> 18) & 63];
        out += tbl[(n >> 12) & 63];
        out += two ? tbl[(n >> 6) & 63] : '=';
        out += '=';
    }
    return out;
}

// Shared WinHTTP request. urlPath overrides the endpoint path when non-empty.
bool DoRequest(const std::string& endpoint, const wchar_t* method,
               const wchar_t* urlPath, const std::string& body,
               const wchar_t* contentType, std::string& response,
               std::string& error) {
    response.clear();
    error.clear();
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {};
    wchar_t path[1024] = {};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 255;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 1023;
    const std::wstring wendpoint(endpoint.begin(), endpoint.end());
    if (!WinHttpCrackUrl(wendpoint.c_str(),
                         static_cast<DWORD>(wendpoint.size()), 0, &uc)) {
        error = "invalid endpoint";
        return false;
    }
    HINTERNET session = WinHttpOpen(L"RawrXD/1.0",
                                    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                    WINHTTP_NO_PROXY_NAME,
                                    WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) { error = "WinHttpOpen failed"; return false; }
    WinHttpSetTimeouts(session, 10000, 10000, 10000, 30000);
    HINTERNET connect = WinHttpConnect(session, host, uc.nPort, 0);
    if (!connect) {
        error = "WinHttpConnect failed";
        WinHttpCloseHandle(session);
        return false;
    }
    const wchar_t* reqPath = (urlPath && *urlPath) ? urlPath : path;
    HINTERNET request = WinHttpOpenRequest(
        connect, method, reqPath, nullptr, WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!request) {
        error = "WinHttpOpenRequest failed";
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return false;
    }
    BOOL sent = FALSE;
    if (body.empty()) {
        sent = WinHttpSendRequest(request, nullptr, 0, WINHTTP_NO_REQUEST_DATA,
                                  0, 0, 0);
    } else {
        sent = WinHttpSendRequest(request, contentType, (DWORD)wcslen(contentType),
                                  const_cast<char*>(body.data()),
                                  static_cast<DWORD>(body.size()),
                                  static_cast<DWORD>(body.size()), 0);
    }
    if (!sent || !WinHttpReceiveResponse(request, nullptr)) {
        error = "request failed";
        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return false;
    }
    char buffer[4096];
    DWORD bytes = 0;
    do {
        bytes = 4096;
        if (!WinHttpReadData(request, buffer, bytes, &bytes) || bytes == 0) break;
        response.append(buffer, bytes);
    } while (bytes == 4096);
    DWORD status = 0;
    DWORD statusLen = sizeof(status);
    bool ok = true;
    if (WinHttpQueryHeaders(request,
                            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusLen,
                            WINHTTP_NO_HEADER_INDEX) &&
        status != 200) {
        error = "HTTP status " + std::to_string(status);
        ok = false;
    }
    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    return ok;
}

}  // namespace

bool ModelHub::ListModels(std::string& modelsJson, std::string& error) {
    if (!m_connected || m_endpoint.empty()) { error = "not connected"; return false; }
    return DoRequest(m_endpoint, L"GET", L"/v1/models", std::string(), nullptr,
                     modelsJson, error);
}

bool ModelHub::HasVisionModel(std::string& modelId, std::string& error) {
    std::string models;
    if (!ListModels(models, error)) return false;
    static const char* hints[] = {
        "vision", "-vl", "llava", "image", "qwen-vl", "gpt-4o",
        "gpt-4-vision", "claude-3", "gemini", "mmproj", "multimodal"};
    size_t pos = 0;
    while ((pos = models.find("\"id\"", pos)) != std::string::npos) {
        const size_t c = models.find(':', pos);
        if (c == std::string::npos) break;
        const size_t q1 = models.find('"', c);
        if (q1 == std::string::npos) break;
        const size_t q2 = models.find('"', q1 + 1);
        if (q2 == std::string::npos) break;
        std::string id = models.substr(q1 + 1, q2 - q1 - 1);
        std::string lower = id;
        for (char& ch : lower) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        for (const char* h : hints) {
            if (lower.find(h) != std::string::npos) { modelId = id; return true; }
        }
        pos = q2 + 1;
    }
    error = "no vision-capable model available";
    return false;
}

bool ModelHub::SendVision(const std::string& pngBase64,
                          const std::string& prompt, std::string& answer,
                          std::string& error) {
    answer.clear();
    error.clear();
    if (!m_connected || m_endpoint.empty()) { error = "not connected"; return false; }
    std::string model = m_model;
    if (model.empty() && !HasVisionModel(model, error)) return false;

    std::string escPrompt;
    for (char c : prompt) {
        if (c == '\\' || c == '"') escPrompt += '\\';
        escPrompt += c;
    }
    std::string body =
        "{\"model\":\"" + model + "\",\"messages\":[{\"role\":\"user\",\"content\":["
        "{\"type\":\"text\",\"text\":\"" + escPrompt + "\"},"
        "{\"type\":\"image_url\",\"image_url\":{\"url\":\"data:image/png;base64," +
        pngBase64 + "\"}}]}]}";
    std::string resp;
    if (!DoRequest(m_endpoint, L"POST", L"/v1/chat/completions", body,
                   L"Content-Type: application/json", resp, error))
        return false;

    const size_t c = resp.find("\"content\"");
    if (c == std::string::npos) { error = "no content in response"; return false; }
    const size_t q1 = resp.find('"', c);
    if (q1 == std::string::npos) { error = "malformed content"; return false; }
    std::string out;
    size_t i = q1 + 1;
    while (i < resp.size()) {
        const char ch = resp[i];
        if (ch == '\\' && i + 1 < resp.size()) { out += resp[i + 1]; i += 2; continue; }
        if (ch == '"') break;
        out += ch;
        ++i;
    }
    if (out.empty()) { error = "empty model answer"; return false; }
    answer = out;
    return true;
}

}  // namespace ScreenPilot
