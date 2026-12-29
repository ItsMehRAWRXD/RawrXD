#pragma once
/* ProductScoreboardIssuanceSeal — issuance sealing (LIVE).
   Records product scoreboard issuance events without external
   dependencies. */
#include <atomic>
#include <cstdint>
#include <cstdio>

namespace Deep2 {
namespace scoreboard {

inline std::atomic<uint32_t>& issuanceSealCountRef() {
    static std::atomic<uint32_t> count{0};
    return count;
}

inline void SealProductScoreboardIssuance(FILE* out) noexcept {
    if (!out) out = stderr;
    uint32_t n = issuanceSealCountRef().fetch_add(1, std::memory_order_relaxed) + 1;
    std::fprintf(out,
        "[ProductScoreboardIssuanceSeal] issuance=%u sealed\n", n);
}

} /* namespace scoreboard */
} /* namespace Deep2 */
