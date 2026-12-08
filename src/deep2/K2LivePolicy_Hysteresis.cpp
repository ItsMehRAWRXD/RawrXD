// K2LivePolicy_Hysteresis.cpp — sticky Decide wrapper
#include "K2LivePolicy.hpp"
#include <atomic>
#include <cstdlib>
#include <cstring>

namespace Deep2 {
namespace {
// Process-wide sticky state (anonymous namespace, not exported). Each field is
// atomic, as in the October rewrite, so concurrent accesses are race-free.
std::atomic<K2LivePolicyMode> g_sticky{K2LivePolicyMode::Off};
std::atomic<const char*> g_stickyArm{"OFF"};
std::atomic<bool> g_stickyOk{false};
} // namespace

void K2LivePolicy_ClearSticky() { g_stickyOk.store(false); }
void K2LivePolicy_SetSticky(K2LivePolicyMode m) {
    g_sticky.store(m); g_stickyOk.store(true);
    if (m == K2LivePolicyMode::Off) g_stickyArm.store("OFF");
    else if (m == K2LivePolicyMode::Min) g_stickyArm.store("MIN");
    else if (m == K2LivePolicyMode::LayerCycloneElastic)
        g_stickyArm.store("CYCLONE_ELASTIC");
    else g_stickyArm.store("TRAMPOLINE_OUTPUT_CACHE");
}
void K2LivePolicy_SetStickyArm(K2LivePolicyMode m, const char* arm) {
    g_sticky.store(m); g_stickyOk.store(true);
    g_stickyArm.store(arm ? arm : "OFF");
}

uint32_t K2LivePolicy_HysteresisHold() {
    if (const char* e = std::getenv("DEEP2_LIVE_HYSTERESIS_HOLD")) {
        long v = std::atol(e); if (v >= 0) return (uint32_t)v;
    }
    return 4;
}

K2LivePolicyDecision K2LivePolicy_Decide(uint32_t layerDepth, uint32_t tokens) {
    K2LivePolicyDecision d = K2LivePolicy_DecideRaw(layerDepth, tokens);
    const uint32_t hold = K2LivePolicy_HysteresisHold();
    if (!g_stickyOk.load() || hold == 0) {
        g_sticky.store(d.mode); g_stickyArm.store(d.arm); g_stickyOk.store(true);
        return d;
    }
    const uint64_t enterUp = d.crossoverSteps + hold;
    const uint64_t exitDown = (d.crossoverSteps > hold) ? (d.crossoverSteps - hold) : 0;
    if (g_sticky.load() == K2LivePolicyMode::Off && d.mode != K2LivePolicyMode::Off) {
        if (d.reuseSteps < enterUp) {
            d.mode = K2LivePolicyMode::Off; d.arm = "OFF";
            d.reason = "hysteresis_hold_off";
            return d;
        }
    } else if (g_sticky.load() != K2LivePolicyMode::Off && d.mode == K2LivePolicyMode::Off) {
        if (d.reuseSteps > exitDown) {
            d.mode = g_sticky.load();
            d.arm = g_stickyArm.load();
            d.reason = "hysteresis_hold_on";
            return d;
        }
    } else if (g_sticky.load() == K2LivePolicyMode::TrampolineOutput &&
               d.mode == K2LivePolicyMode::LayerCycloneElastic) {
        d.mode = K2LivePolicyMode::TrampolineOutput;
        d.arm = g_stickyArm.load();
        d.reason = "hysteresis_hold_trampoline";
        return d;
    }
    g_sticky.store(d.mode);
    g_stickyArm.store(d.arm);
    return d;
}

} // namespace Deep2
