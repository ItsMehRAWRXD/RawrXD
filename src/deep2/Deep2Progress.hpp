#pragma once
// Process-wide progress signals for callers that supervise Deep2 generation
// from another thread. Kept outside Deep2Engine so its layout is unchanged.
#include <atomic>
#include <cstdint>

namespace Deep2 {
namespace progress {

struct State {
    std::atomic<uint64_t> steps{0};         // completed prompt tokens, layers and output tokens
    std::atomic<uint64_t> budget{0};        // output budget after context clamping
    std::atomic<bool> endedByModel{false};  // the model emitted its end token
};

inline State& state() {
    static State s;
    return s;
}
inline void step() { state().steps.fetch_add(1, std::memory_order_relaxed); }
inline uint64_t steps() { return state().steps.load(std::memory_order_relaxed); }
inline void begin(uint64_t budget) {
    state().budget.store(budget, std::memory_order_relaxed);
    state().endedByModel.store(false, std::memory_order_relaxed);
}

}  // namespace progress
}  // namespace Deep2
