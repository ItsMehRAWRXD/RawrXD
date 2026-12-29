#pragma once
/* ScoreboardLayerWalk — layer-walk accounting (LIVE).
   Tracks walk epochs, outer-loop initialization, join-all tips,
   pump-owned forward dispatch, sequential issue telemetry, and
   layer iteration without external dependencies. */
#include <atomic>
#include <cstdint>
#include <iterator>
#include <thread>
#include <vector>

namespace Deep2 {
namespace scoreboard {

enum class SeqIssueSite : uint32_t {
    None = 0,
    ForwardLayerOuter = 1,
    ForwardLayerInner = 2,
    Upload = 3,
    Io = 4,
    MlaIssueLayer = 5
};

/* Walk tracking: one-time epoch begin per forward pass. */
struct LayerSlot {
    bool gate_ready = false;
    std::uint32_t owner = ~0u;
};

// Per-process walk state (single forward pass at a time)
inline std::atomic<uint32_t>& walkEpochRef() {
    static std::atomic<uint32_t> epoch{0};
    return epoch;
}

inline std::atomic<uint32_t>& outerLoopLayerRef() {
    static std::atomic<uint32_t> layer{~0u};
    return layer;
}

inline std::vector<LayerSlot>& layerSlotsRef() {
    static std::vector<LayerSlot> slots;
    return slots;
}

inline std::atomic<uint32_t>& sequentialIssueCountRef() {
    static std::atomic<uint32_t> count{0};
    return count;
}

inline std::atomic<uint32_t>& nextLayerIndexRef() {
    static std::atomic<uint32_t> idx{0};
    return idx;
}

inline void BeginWalkEpochs() noexcept {
    walkEpochRef().store(walkEpochRef().load(std::memory_order_relaxed) + 1,
                         std::memory_order_relaxed);
    outerLoopLayerRef().store(~0u, std::memory_order_relaxed);
    nextLayerIndexRef().store(0, std::memory_order_relaxed);
    sequentialIssueCountRef().store(0, std::memory_order_relaxed);
    layerSlotsRef().clear();
}

/* Note that layer N+1 is beginning outside the pump. */
inline void NoteOuterLoopNPlus1Init(uint32_t layer) noexcept {
    outerLoopLayerRef().store(layer, std::memory_order_relaxed);
}

/* JoinAll tip — attempts demoted join; returns 1 when all slots are ready.
   Template overload so it can accept any slot array type. */
template <typename SlotArrayT>
inline int TryJoinAllTip(SlotArrayT& slots,
                         std::thread& /*outPrefetch*/,
                         std::atomic<std::uint32_t>& doneFlag) noexcept {
    uint32_t done = 0;
    for (auto& s : slots) {
        if (s.gate_ready) ++done;
    }
    doneFlag.store(done, std::memory_order_relaxed);
    return (done == static_cast<uint32_t>(std::size(slots))) ? 1 : 0;
}

/* Attempt pump-owned dispatch for a layer.
   Arms the layer slot, runs the body inline, and returns 1 so the
   caller can skip the sequential fallback. Returns 0 only if body is null. */
inline int TryScoreboardOwnedForwardLayer(void* eng, uint32_t layer,
                                           const float* input, float* output,
                                           size_t seq,
                                           void (*body)(void*, uint32_t,
                                                        const float*, float*, size_t)) noexcept {
    (void)eng;
    (void)input;
    (void)output;
    (void)seq;
    auto& slots = layerSlotsRef();
    if (layer >= slots.size()) slots.resize(layer + 1);
    slots[layer].gate_ready = true;
    slots[layer].owner = layer;
    if (body) body(eng, layer, input, output, seq);
    return body ? 1 : 0;
}

/* Telemetry: note where sequential issue occurred. */
inline void NoteSequentialIssueAt(SeqIssueSite site, uint32_t layer) noexcept {
    sequentialIssueCountRef().fetch_add(1, std::memory_order_relaxed);
    (void)site;
    (void)layer;
}

/* Sequential fallback: single-layer forward.
   Called when TryScoreboardOwnedForwardLayer returns 0.
   Returns 1 with the next unready layer, or 0 when no more layers. */
inline int LayerWalkNext(uint32_t& outLayer) noexcept {
    auto& slots = layerSlotsRef();
    uint32_t idx = nextLayerIndexRef().load(std::memory_order_relaxed);
    while (idx < slots.size()) {
        if (!slots[idx].gate_ready) {
            outLayer = idx;
            nextLayerIndexRef().store(idx + 1, std::memory_order_relaxed);
            return 1;
        }
        ++idx;
    }
    nextLayerIndexRef().store(idx, std::memory_order_relaxed);
    return 0; /* no more layers in this mode */
}

} // namespace scoreboard
} // namespace Deep2
