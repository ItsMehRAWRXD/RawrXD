// Dependency-free HTTP client. See http_client.hpp.
//
// WinHTTP is used directly so the agent tooling has no third-party HTTP
// dependency. Only the blocking request/response shape the agent needs is
// implemented.

#include "http_client.hpp"

#include <windows.h>
#include <winhttp.h>

#include <string>
#include <vector>

namespace rawrxd::agentcore {
namespace {

struct ParsedUrl {
    bool valid = false;
    bool https = false;
    std::wstring host;
    std::wstring path;
    int port = 80;
    std::string error;
};

std::wstring widen(const std::string& s)
{
    if (s.empty()) {
        return std::wstring();
    }
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), needed);
    return out;
}

std::string narrow(const std::wstring& s)
{
    if (s.empty()) {
        return std::string();
    }
    int needed = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

ParsedUrl parseUrl(const std::string& url)
{
    ParsedUrl parsed;
    const size_t schemeEnd = url.find("://");
    if (schemeEnd == std::string::npos) {
        parsed.error = "url has no scheme: " + url;
        return parsed;
    }

    const std::string scheme = url.substr(0, schemeEnd);
    if (scheme == "https") {
        parsed.https = true;
        parsed.port = 443;
    } else if (scheme == "http") {
        parsed.https = false;
        parsed.port = 80;
    } else {
        parsed.error = "unsupported url scheme: " + scheme;
        return parsed;
    }

    const size_t hostStart = schemeEnd + 3;
    size_t pathStart = url.find('/', hostStart);
    std::string authority = (pathStart == std::string::npos) ? url.substr(hostStart) : url.substr(hostStart, pathStart - hostStart);
    std::string path = (pathStart == std::string::npos) ? "/" : url.substr(pathStart);

    // Strip any userinfo and split off an explicit port.
    const size_t at = authority.rfind('@');
    if (at != std::string::npos) {
        authority = authority.substr(at + 1);
    }
    const size_t colon = authority.find(':');
    if (colon != std::string::npos) {
        const int port = std::atoi(authority.c_str() + colon + 1);
        if (port > 0) {
            parsed.port = port;
        }
        authority = authority.substr(0, colon);
    }

    if (authority.empty()) {
        parsed.error = "url has no host: " + url;
        return parsed;
    }

    parsed.host = widen(authority);
    parsed.path = widen(path);
    parsed.valid = true;
    return parsed;
}

HttpResponse perform(const std::string& url,
                     const std::string& method,
                     const std::string& body,
                     const std::string& contentType,
                     unsigned timeoutMs)
{
    HttpResponse response;

    const ParsedUrl parsed = parseUrl(url);
    if (!parsed.valid) {
        response.error = parsed.error;
        return response;
    }

    HINTERNET session = WinHttpOpen(L"RawrXD-AgentCore/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) {
        response.error = "WinHttpOpen failed (Win32 error " + std::to_string(GetLastError()) + ")";
        return response;
    }

    const DWORD resolveTimeout = (timeoutMs == 0) ? 30000 : timeoutMs;
    WinHttpSetTimeouts(session, static_cast<int>(resolveTimeout), static_cast<int>(resolveTimeout),
                        static_cast<int>(resolveTimeout), static_cast<int>(resolveTimeout));

    HINTERNET connect = WinHttpConnect(session, parsed.host.c_str(), static_cast<INTERNET_PORT>(parsed.port), 0);
    if (!connect) {
        response.error = "WinHttpConnect failed for host " + narrow(parsed.host);
        WinHttpCloseHandle(session);
        return response;
    }

    const DWORD flags = parsed.https ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET request = WinHttpOpenRequest(connect, widen(method).c_str(), parsed.path.c_str(), nullptr, WINHTTP_NO_REFERER,
                                            WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!request) {
        response.error = "WinHttpOpenRequest failed";
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return response;
    }

    // A header block has to end with a blank line, so the content type is
    // followed by two CRLFs and not one.
    const std::wstring wideHeaders = contentType.empty() ? std::wstring() : widen(contentType + "\r\n\r\n");

    BOOL ok = WinHttpSendRequest(request, wideHeaders.empty() ? nullptr : wideHeaders.c_str(),
                                  (wideHeaders.empty() ? 0 : static_cast<DWORD>(-1)),
                                  const_cast<char*>(body.data()), static_cast<DWORD>(body.size()),
                                  static_cast<DWORD>(body.size()), 0);
    if (!ok) {
        response.error = "WinHttpSendRequest failed (Win32 error " + std::to_string(GetLastError()) + ")";
        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return response;
    }

    if (!WinHttpReceiveResponse(request, nullptr)) {
        response.error = "WinHttpReceiveResponse failed (Win32 error " + std::to_string(GetLastError()) + ")";
        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return response;
    }

    DWORD statusCode = 0;
    DWORD statusSize = sizeof(statusCode);
    if (WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                            &statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX)) {
        response.statusCode = static_cast<int>(statusCode);
    }

    std::string payload;
    char buffer[8192];
    DWORD read = 0;
    while (WinHttpReadData(request, buffer, static_cast<DWORD>(sizeof(buffer)), &read) && read > 0) {
        payload.append(buffer, read);
    }

    response.body = payload;
    response.ok = (response.statusCode >= 200 && response.statusCode < 300);
    if (!response.ok && response.error.empty()) {
        response.error = "HTTP status " + std::to_string(response.statusCode);
    }

    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    return response;
}

} // namespace

HttpResponse HttpClient::postJson(const std::string& url, const std::string& jsonBody, unsigned timeoutMs)
{
    return perform(url, "POST", jsonBody, "Content-Type: application/json", timeoutMs);
}

HttpResponse HttpClient::get(const std::string& url, unsigned timeoutMs)
{
    return perform(url, "GET", std::string(), std::string(), timeoutMs);
}

} // namespace rawrxd::agentcore
