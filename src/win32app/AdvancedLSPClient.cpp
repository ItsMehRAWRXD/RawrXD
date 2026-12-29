#include "AdvancedLSPClient.h"
#include <mutex>

namespace RawrXD::LSP {

using json = nlohmann::json;

// Lazy initialization to avoid static initialization order fiasco
AdvancedLSPClient& AdvancedLSPClient::GetInstance() {
    static AdvancedLSPClient* instance = nullptr;
    static std::once_flag initFlag;
    std::call_once(initFlag, []() {
        instance = new AdvancedLSPClient();
    });
    return *instance;
}

void AdvancedLSPClient::SetTransport(RequestFn fn) {
    m_transport = std::move(fn);
}

// Single owner of the transport is the IDE (injected via SetTransport). When no
// transport is wired, SendRequest returns a null json — never a fabricated
// result. Timeout/disconnect are surfaced as null by the injected transport.
nlohmann::json AdvancedLSPClient::SendRequest(const std::string& method,
                                              nlohmann::json params,
                                              int timeoutMs) {
    if (!m_transport)
        return nlohmann::json();
    return m_transport(method, std::move(params), timeoutMs);
}

std::future<std::vector<WorkspaceSymbol>> AdvancedLSPClient::QueryWorkspaceSymbols(const std::string& query) {
    return std::async(std::launch::async, [this, query]() {
        std::vector<WorkspaceSymbol> symbols;

        const json resp = SendRequest("workspace/symbol", { {"query", query} }, 5000);
        if (resp.is_null() || !resp.contains("result") || !resp["result"].is_array())
            return symbols; // empty on timeout / disconnect / protocol error

        for (const auto& item : resp["result"]) {
            if (!item.is_object())
                continue;
            WorkspaceSymbol s;
            s.name = item.value("name", std::string());
            s.kind = item.value("kind", 0);

            // LSP 3.17 WorkspaceSymbol carries "location"; older SymbolInformation
            // also uses "location". A bare "range" is tolerated for servers that
            // omit the container.
            if (item.contains("location") && item["location"].is_object()) {
                const auto& loc = item["location"];
                s.location_uri = loc.value("uri", std::string());
                if (loc.contains("range") && loc["range"].contains("start")) {
                    s.line = loc["range"]["start"].value("line", 0);
                    s.character = loc["range"]["start"].value("character", 0);
                }
            } else if (item.contains("range") && item["range"].contains("start")) {
                s.line = item["range"]["start"].value("line", 0);
                s.character = item["range"]["start"].value("character", 0);
            }
            symbols.push_back(std::move(s));
        }
        return symbols;
    });
}

std::future<WorkspaceEdit> AdvancedLSPClient::PrepareGlobalRename(const std::string& uri,
                                                                  int line, int character,
                                                                  const std::string& newName) {
    return std::async(std::launch::async, [this, uri, line, character, newName]() {
        WorkspaceEdit edit;

        const json position = { {"line", line}, {"character", character} };
        const json resp = SendRequest("textDocument/rename",
            { {"textDocument", { {"uri", uri} }},
              {"position", position},
              {"newName", newName} }, 5000);

        if (resp.is_null() || !resp.contains("result") || !resp["result"].is_object())
            return edit; // null result = rename not allowed / no edits

        const auto& changes = resp["result"].value("changes", json::object());
        for (auto it = changes.begin(); it != changes.end(); ++it) {
            if (it.value().is_array())
                edit.changes[it.key()] = it.value();
        }
        return edit;
    });
}

}