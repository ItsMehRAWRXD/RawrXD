#pragma once
// Dependency-free HTTP client.
//
// This is the no-Qt port of the QNetworkAccessManager usage in
// src/agent/model_invoker.cpp (ModelInvoker::sendOllamaRequest and the cloud
// backends). The Qt version could not be reused by the build and certification
// tooling, which must run without Qt.
//
// Only the pieces the agent actually needs are here: a blocking POST of a JSON
// document and a blocking GET. Both return the whole response body so the
// caller can parse it; a non-2xx status is reported rather than thrown, so the
// caller can decide whether a failing model server is fatal.

#include <string>

namespace rawrxd::agentcore {

struct HttpResponse {
    bool ok = false;          // true only for a 2xx response that was fully read
    int statusCode = 0;       // HTTP status code; 0 when the request never completed
    std::string body;
    std::string error;        // non-empty when the request failed
};

class HttpClient {
public:
    // POSTs `jsonBody` as application/json. `url` may be http:// or https://.
    static HttpResponse postJson(const std::string& url, const std::string& jsonBody, unsigned timeoutMs);

    // GETs `url`.
    static HttpResponse get(const std::string& url, unsigned timeoutMs);
};

} // namespace rawrxd::agentcore
