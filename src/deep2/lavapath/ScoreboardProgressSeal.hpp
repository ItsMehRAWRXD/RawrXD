#pragma once
/* ScoreboardProgressSeal — progress/ownership sealing (LIVE).
   Records layer progress and emits ownership seals without external
   dependencies. */
#include <atomic>
#include <cstdint>
#include <cstdio>

namespace Deep2 {
namespace scoreboard {

inline std::atomic<uint32_t>& sealedLayersRef() {
    static std::atomic<uint32_t> count{0};
    return count;
}

inline std::atomic<uint32_t>& progressEventsRef() {
    static std::atomic<uint32_t> count{0};
    return count;
}

inline void SealProgress(uint32_t layer) noexcept {
    sealedLayersRef().fetch_add(1, std::memory_order_relaxed);
    std::fprintf(stderr, "[ScoreboardProgressSeal] layer=%u sealed cumulative=%u\n",
                 layer, sealedLayersRef().load(std::memory_order_relaxed));
}

inline void EmitOwnershipSeal(FILE* out) noexcept {
    if (!out) out = stderr;
    std::fprintf(out,
        "[ScoreboardProgressSeal] ownership_seal sealed_layers=%u progress_events=%u\n",
        sealedLayersRef().load(std::memory_order_relaxed),
        progressEventsRef().load(std::memory_order_relaxed));
    progressEventsRef().fetch_add(1, std::memory_order_relaxed);
}

inline void EmitProgressIndependenceSeal(FILE* out) noexcept {
    if (!out) out = stderr;
    std::fprintf(out,
        "[ScoreboardProgressSeal] progress_independence_seal sealed_layers=%u\n",
        sealedLayersRef().load(std::memory_order_relaxed));
    progressEventsRef().fetch_add(1, std::memory_order_relaxed);
}

} /* namespace scoreboard */
} /* namespace Deep2 */
