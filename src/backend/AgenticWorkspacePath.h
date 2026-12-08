#pragma once
// Workspace containment for agent-owned file operations. This validates
// resolved existing path components, including directory symlinks, rather
// than trusting a lexical prefix. Not an OS-level race-free file sandbox.
#include <filesystem>
#include <system_error>

namespace RawrXD { namespace Backend { namespace AgenticWorkspacePath {

inline bool WithinWorkspace(const std::filesystem::path& candidate,
                            const std::filesystem::path& workspace) noexcept {
    namespace fs = std::filesystem;
    if (candidate.empty() || workspace.empty()) return false;
    try {
        std::error_code ec;
        const auto rootAbsolute = fs::absolute(workspace, ec);
        if (ec) return false;
        const auto root = fs::weakly_canonical(rootAbsolute, ec);
        if (ec || root.empty() || !fs::is_directory(root, ec) || ec) return false;
        const auto candidateAbsolute = fs::absolute(candidate, ec);
        if (ec) return false;
        const auto target = fs::weakly_canonical(candidateAbsolute, ec);
        if (ec || target.empty()) return false;
        // Equal root is valid for file listing. A path such as .gitignore is
        // equally valid; only a complete '..' component can traverse out.
        const auto relative = target.lexically_relative(root);
        if (relative.empty() || relative.is_absolute()) return false;
        for (const auto& component : relative) {
            if (component == "..") return false;
        }
        return true;
    } catch (...) {
        return false;
    }
}

}}} // namespace RawrXD::Backend::AgenticWorkspacePath
