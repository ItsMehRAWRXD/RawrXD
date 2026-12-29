#pragma once

#include "BeaconismResidency.h"
#include <cstdint>
#include <functional>
#include <unordered_map>

namespace Deep2 { namespace Beaconism {

// Completion state returned by a native fence adapter.  The adapter deliberately
// treats every state other than Signaled as ownership-preserving.
enum class FenceState : uint8_t { Unsignaled, Signaled, Timeout, DeviceLost };

// Vulkan core result values are kept numeric here so this ownership boundary
// remains usable by builds that keep Vulkan headers behind the backend layer.
// VK_NOT_READY means unsignaled; VK_TIMEOUT is preserved distinctly for
// bounded-wait telemetry; VK_ERROR_DEVICE_LOST never authorizes retirement.
inline FenceState FenceStateFromVkResult(int32_t result) {
    constexpr int32_t kSuccess = 0;
    constexpr int32_t kNotReady = 1;
    constexpr int32_t kTimeout = 2;
    constexpr int32_t kDeviceLost = -4;
    if (result == kSuccess) return FenceState::Signaled;
    if (result == kTimeout) return FenceState::Timeout;
    if (result == kDeviceLost) return FenceState::DeviceLost;
    return FenceState::Unsignaled; // VK_NOT_READY and all non-success states
}

struct FenceRetirementKey {
    BlockId block;
    uint64_t generation = 0;
    uint64_t fence = 0;
    bool operator==(const FenceRetirementKey& o) const {
        return block == o.block && generation == o.generation && fence == o.fence;
    }
};

struct FenceRetirementKeyHash {
    size_t operator()(const FenceRetirementKey& k) const {
        const size_t h = BlockIdHash{}(k.block);
        return h ^ static_cast<size_t>(k.generation * 0x9E3779B97F4A7C15ull) ^
               static_cast<size_t>(k.fence * 0xC2B2AE3D27D4EB4Full);
    }
};

// CPU-testable ownership boundary used by Vulkan integrations.  The production
// fence poller supplies the state; this class never converts a timeout or device
// loss into successful retirement and never waits unboundedly.
class FenceRetirementQueue {
public:
    using Poller = std::function<FenceState(uint64_t fence, uint64_t timeoutNs)>;
    using Release = std::function<bool(const BlockId&, uint64_t generation)>;

    explicit FenceRetirementQueue(Poller poller, Release release)
        : poller_(std::move(poller)), release_(std::move(release)) {}

    bool submit(const BlockId& block, uint64_t generation, uint64_t fence) {
        if (!generation || !fence || pending_.count({block, generation, fence})) return false;
        pending_.emplace(FenceRetirementKey{block, generation, fence}, false);
        return true;
    }

    bool poll(uint64_t timeoutNs) {
        bool progress = false;
        for (auto it = pending_.begin(); it != pending_.end();) {
            const auto key = it->first;
            const FenceState state = poller_(key.fence, timeoutNs);
            if (state != FenceState::Signaled) { ++it; continue; }
            if (!release_(key.block, key.generation)) { ++it; continue; }
            it = pending_.erase(it);
            progress = true;
        }
        return progress;
    }

    bool cancelGeneration(const BlockId& block, uint64_t generation) {
        for (const auto& item : pending_)
            if (item.first.block == block && item.first.generation == generation) return false;
        return true;
    }

    size_t pending() const { return pending_.size(); }

private:
    Poller poller_;
    Release release_;
    std::unordered_map<FenceRetirementKey, bool, FenceRetirementKeyHash> pending_;
};

}} // namespace Deep2::Beaconism
