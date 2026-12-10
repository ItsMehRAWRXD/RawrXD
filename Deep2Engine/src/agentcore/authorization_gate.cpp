// Authorisation gate for the agent's tool execution. See authorization_gate.hpp.

#include "authorization_gate.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>

namespace rawrxd::agentcore {
namespace {

namespace fs = std::filesystem;

std::string lower(std::string s)
{
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string extensionOf(const std::string& path)
{
    return lower(fs::path(path).extension().string());
}

std::string fileNameOf(const std::string& path)
{
    return lower(fs::path(path).filename().string());
}

} // namespace

AuthorizationDecision AuthorizationGate::checkFileWrite(const std::string& projectRelativePath)
{
    if (projectRelativePath.empty()) {
        return {false, "the path is empty"};
    }
    if (projectRelativePath.front() == '/' || projectRelativePath.front() == '\\') {
        return {false, "absolute paths are not writable: " + projectRelativePath};
    }
    if (projectRelativePath.size() > 1 && projectRelativePath[1] == ':') {
        return {false, "drive letter paths are not writable: " + projectRelativePath};
    }

    std::string normalized = projectRelativePath;
    for (char& c : normalized) {
        if (c == '\\') {
            c = '/';
        }
    }
    size_t start = 0;
    while (start <= normalized.size()) {
        const size_t slash = normalized.find('/', start);
        const std::string part = normalized.substr(start, slash == std::string::npos ? std::string::npos : slash - start);
        if (part == "..") {
            return {false, "the path escapes the project: " + projectRelativePath};
        }
        if (slash == std::string::npos) {
            break;
        }
        start = slash + 1;
    }

    const std::string ext = extensionOf(projectRelativePath);
    if (ext.empty()) {
        return {false, "the path has no extension: " + projectRelativePath};
    }

    // Source the compiler reads.
    static const char* kSourceExtensions[] = {".cpp", ".c", ".cc", ".cxx", ".h", ".hpp", ".hxx", ".inl", ".rc", ".txt",
                                               ".md", ".json"};
    for (const char* allowed : kSourceExtensions) {
        if (ext == allowed) {
            return {true, "source file type " + ext + " is writable"};
        }
    }

    // Anything the machine would execute is refused. The agent may not
    // introduce a program that runs.
    static const char* kExecutableExtensions[] = {".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".com", ".scr",
                                                  ".msi", ".dll", ".lnk"};
    for (const char* forbidden : kExecutableExtensions) {
        if (ext == forbidden) {
            return {false, "executable and script files are not writable by the agent: " + projectRelativePath};
        }
    }

    return {false, "the file type is not on the writable list: " + ext};
}

AuthorizationDecision AuthorizationGate::checkCommand(const std::string& command)
{
    if (command.empty()) {
        return {false, "the command is empty"};
    }

    const std::string name = fileNameOf(command);
    static const char* kAllowed[] = {"cmake.exe", "cmake", "cl.exe", "cl", "link.exe", "link", "cmd.exe",
                                     "cmd",     "msbuild.exe", "msbuild", "ninja.exe", "ninja"};
    for (const char* allowed : kAllowed) {
        if (name == allowed) {
            return {true, "command " + name + " is on the allowlist"};
        }
    }

    return {false, "command is not on the allowlist: " + command};
}

} // namespace rawrxd::agentcore
