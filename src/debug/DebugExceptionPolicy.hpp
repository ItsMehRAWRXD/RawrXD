#pragma once
#include <cstdint>

namespace RawrXD { namespace Debug {

// Windows NT exception codes. Keep this classifier independent of Win32 APIs
// so exception propagation can be tested on every CI platform.
enum class DebugExceptionDisposition : uint8_t { HandleTrap, PropagateFault };

constexpr DebugExceptionDisposition ClassifyDebugException(uint32_t code) noexcept {
    constexpr uint32_t kBreakpoint = 0x80000003u;
    constexpr uint32_t kSingleStep = 0x80000004u;
    return code == kBreakpoint || code == kSingleStep
        ? DebugExceptionDisposition::HandleTrap
        : DebugExceptionDisposition::PropagateFault;
}

}} // namespace RawrXD::Debug
