#pragma once
#include <string>
#include <vector>
#include <cstddef>

namespace RawrXD { namespace Debug {

// MS CRT/CommandLineToArgvW-compatible encoding for one argument.
// The legacy raw argument string is retained separately for compatibility.
inline std::string QuoteWindowsArgument(const std::string& value) {
    if (value.find_first_of(" \t\n\v\"") == std::string::npos && !value.empty()) return value;
    std::string out = "\"";
    std::size_t slashes = 0;
    for (char ch : value) {
        if (ch == '\\') { ++slashes; continue; }
        if (ch == '"') {
            out.append(slashes * 2 + 1, '\\');
            out.push_back('"');
        } else {
            out.append(slashes, '\\');
            out.push_back(ch);
        }
        slashes = 0;
    }
    out.append(slashes * 2, '\\');
    out.push_back('"');
    return out;
}

inline std::string BuildWindowsCommandLine(const std::string& program,
                                          const std::vector<std::string>& args,
                                          const std::string& legacyArguments = {}) {
    std::string cmd = QuoteWindowsArgument(program);
    for (const auto& arg : args) {
        cmd.push_back(' ');
        cmd += QuoteWindowsArgument(arg);
    }
    if (!legacyArguments.empty()) {
        cmd.push_back(' ');
        cmd += legacyArguments; // legacy pre-tokenized string, not an argv vector
    }
    return cmd;
}

}} // namespace RawrXD::Debug
