#pragma once
#include <string>
#include <vector>
#include <future>
#include <functional>
#include <nlohmann/json.hpp>

namespace RawrXD::LSP {

struct WorkspaceSymbol {
    std::string name;
    int kind;
    std::string location_uri;
    int line;
    int character;
};

struct WorkspaceEdit {
    std::map<std::string, std::vector<nlohmann::json>> changes;
};

class AdvancedLSPClient {
public:
    static AdvancedLSPClient& GetInstance();

    // Transport injection: the IDE wires its existing JSON-RPC transport here so
    // there is a single owner of pipe framing, response reading and request-id
    // allocation. The transport returns the parsed response object, or a null
    // json on timeout/disconnect (it never throws across the boundary).
    using RequestFn = std::function<nlohmann::json(
        const std::string& method, nlohmann::json params, int timeoutMs)>;
    void SetTransport(RequestFn fn);

    // LSP 3.17+ Workspace Operations
    std::future<std::vector<WorkspaceSymbol>> QueryWorkspaceSymbols(const std::string& query);
    std::future<WorkspaceEdit> PrepareGlobalRename(const std::string& uri, int line, int character, const std::string& newName);

private:
    AdvancedLSPClient() = default;

    // Allow std::make_unique to access private constructor
    struct MakeUniqueEnabler;

    RequestFn m_transport;
    nlohmann::json SendRequest(const std::string& method, nlohmann::json params, int timeoutMs);
};

}
