#pragma once
#include <cstdint>

namespace RawrXD { namespace Agent {

// Pure, dependency-free health policy shared by Chat, FIM and stream routing.
// An object pointer is not sufficient evidence that a fallback is reachable.
enum class AutoRouteChoice : std::uint8_t {
    Unavailable = 0,
    Primary = 1,
    Fallback = 2
};

constexpr AutoRouteChoice ChooseAutoBackend(bool primaryHealthy,
                                             bool fallbackHealthy) noexcept {
    if (primaryHealthy) return AutoRouteChoice::Primary;
    if (fallbackHealthy) return AutoRouteChoice::Fallback;
    return AutoRouteChoice::Unavailable;
}

} } // namespace RawrXD::Agent
