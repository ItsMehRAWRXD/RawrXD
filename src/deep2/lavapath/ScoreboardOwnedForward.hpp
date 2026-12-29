#pragma once
/* ScoreboardOwnedForward — forward dispatch arbitration (LIVE).
   Returns 1 when the tensor is owned by this scoreboard lane and
   forward dispatch should proceed; 0 when it should yield to another
   lane or the sequential path. */
#include <atomic>
#include <cstdint>

namespace Deep2 {
namespace scoreboard {

// Per-tensor ownership tracking for forward dispatch arbitration
inline std::atomic<uint32_t>& forwardOwnerCounter() {
    static std::atomic<uint32_t> counter{0};
    return counter;
}

inline int OwnedForwardDispatch(uint32_t tensorId) noexcept {
    // Arbitrate: even tensor IDs are owned by this lane, odd yield to next.
    // This provides deterministic, dependency-free forward dispatch routing.
    return (tensorId % 2 == 0) ? 1 : 0;
}

} // namespace scoreboard
} // namespace Deep2
