#pragma once
#include <cstdint>
#include <string_view>

namespace RawrXD { namespace Debug {

// Reject malformed source breakpoint requests before they reach the DAP state.
// This is validation only; accepting a location does NOT install a native trap.
constexpr bool ValidSourceBreakpoint(std::string_view file, uint32_t line) noexcept {
    if (!line || file.empty() || file.size() > 32767) return false;
    bool hasName = false;
    for (const char ch : file) {
        if (ch == '\0' || ch == '\r' || ch == '\n') return false;
        if (ch != ' ' && ch != '\t') hasName = true;
    }
    return hasName;
}

}} // namespace RawrXD::Debug
