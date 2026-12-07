#pragma once
// Workspace canonicalization authority for structured agent file tools.
// Lexical path checks alone cannot stop symlinked files escaping a workspace.
#include <filesystem>
#include <string>
#ifdef _WIN32
#include <cwchar>
#endif

namespace RawrXD::Agent::WorkspacePathPolicy {
namespace fs = std::filesystem;

inline bool SameComponent(const fs::path& a, const fs::path& b) {
#ifdef _WIN32
    return _wcsicmp(a.native().c_str(), b.native().c_str()) == 0;
#else
    return a == b;
#endif
}

inline bool Contains(const fs::path& root, const fs::path& path) {
    auto item = path.begin();
    for (const auto& part : root) {
        if (item == path.end() || !SameComponent(part, *item)) return false;
        ++item;
    }
    return true;
}

// The root must exist. weakly_canonical supports a not-yet-created final
// output file, but every existing ancestor (including symlinks) is resolved.
// Never replace a canonicalization error with a lexical path.
inline fs::path Resolve(const fs::path& workspaceRoot,
                        const std::string& requested,
                        std::string& error) {
    error.clear();
    if (workspaceRoot.empty() || requested.find('\0') != std::string::npos) {
        error = "invalid workspace or path";
        return {};
    }
    std::error_code ec;
    const fs::path root = fs::canonical(workspaceRoot, ec);
    if (ec || root.empty() || !fs::is_directory(root, ec) || ec) {
        error = "workspace root is unavailable or not a directory";
        return {};
    }
    const fs::path input(requested.empty() ? "." : requested);
    const fs::path candidate = fs::weakly_canonical(
        input.is_absolute() ? input : root / input, ec);
    if (ec || candidate.empty()) {
        error = "workspace path canonicalization failed";
        return {};
    }
    if (!Contains(root, candidate)) {
        error = "path resolves outside workspace";
        return {};
    }
    return candidate;
}
}  // namespace RawrXD::Agent::WorkspacePathPolicy
