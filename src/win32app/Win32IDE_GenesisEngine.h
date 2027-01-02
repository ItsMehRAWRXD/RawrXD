#pragma once

// Authoritative Genesis engine selection for RawrXD IDE consumers.
// Provider selection, chat assistance, Genesis operations, and ghost-text
// completion all resolve through rawrxd::genesis::resolveEngine and share one
// persistent workspace mind root. Missing or incompatible engines fail closed
// with an explicit diagnostic; obsolete binaries are never executed.

#include <filesystem>
#include <string>

namespace rawrxd {
namespace genesis {

struct EngineIdentity {
    bool found = false;
    bool compatible = false;   // True ONLY when SHA-256 + runtime RAG and XFORM probes pass.
    bool rag = false;          // RAG runtime verification passed (not just static marker).
    bool xform = false;        // XFORM runtime verification passed.
    bool ollama = false;       // Ollama command marker present.
    unsigned long long bytes = 0;
    std::wstring path;
    std::string sha256;        // Full 64-hex SHA-256 of executable bytes.
    std::string diagnostic;
};

// Resolves from RAWRXD_GENESIS_EXE (explicit override, fails closed if invalid/incompatible),
// then beside-IDE and same-tree CMake outputs. The first present candidate is authoritative:
// an incompatible engine is rejected and is never executed. Runtime RAG and XFORM probes
// are cached by full executable SHA-256.
EngineIdentity resolveEngine();

// Non-cached re-evaluation (use after building a new genesis.exe during a live IDE session).
EngineIdentity resolveEngineFresh();

// Shared workspace state directory (<profile>/genesis/<fnv1a64(lower(root))>) and persistent mind root.
std::filesystem::path workspaceStateRoot(std::wstring workspaceRoot);
std::filesystem::path workspaceMindRoot(const std::wstring& workspaceRoot);

// Shared allowlist of native Mind command heads routed to --mind by chat and Genesis menus.
bool isMindHead(const std::wstring& s);

}  // namespace genesis
}  // namespace rawrxd
