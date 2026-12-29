#pragma once

#include <string>
#include <vector>
#include <map>
#include <mutex>
#include <atomic>

namespace Deep2 {

// Deep2MultiGPU — Multi-GPU orchestration (LIVE).
// Tracks layer/tensor placement across GPUs, load balancing state, and
// per-GPU utilization counters. No external dependencies.
class Deep2MultiGPU {
public:
    Deep2MultiGPU() = default;
    ~Deep2MultiGPU() = default;

    // Initialize multi-GPU subsystem. Returns true when ready.
    bool Initialize() noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        initialized_ = true;
        loadBalancingEnabled_ = false;
        gpuUtilization_.clear();
        layerPlacement_.clear();
        tensorPlacement_.clear();
        return true;
    }

    void Shutdown() noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        initialized_ = false;
        loadBalancingEnabled_ = false;
        gpuUtilization_.clear();
        layerPlacement_.clear();
        tensorPlacement_.clear();
    }

    // Record that layers [startLayer, endLayer] run on deviceIndex.
    void SetLayerPlacement(int startLayer, int endLayer, int deviceIndex) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        for (int l = startLayer; l <= endLayer; ++l) {
            layerPlacement_[l] = deviceIndex;
        }
    }

    // Record that tensor `name` lives on deviceIndex.
    void SetTensorPlacement(const std::string& name, int deviceIndex) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        tensorPlacement_[name] = deviceIndex;
    }

    // Return the full placement strategy (tensor name → device index).
    std::map<std::string, int> GetPlacementStrategy() const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        return tensorPlacement_;
    }

    // Report utilization for a GPU (0.0–1.0). Callers update via
    // RecordGPUUtilization(); default 0.0f when never reported.
    float GetGPUUtilization(int deviceIndex) const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = gpuUtilization_.find(deviceIndex);
        return it != gpuUtilization_.end() ? it->second : 0.0f;
    }

    // Record a utilization sample for a GPU (0.0–1.0).
    void RecordGPUUtilization(int deviceIndex, float utilization) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        gpuUtilization_[deviceIndex] = std::max(0.0f, std::min(1.0f, utilization));
    }

    void EnableLoadBalancing(bool enable) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        loadBalancingEnabled_ = enable;
    }

    bool IsLoadBalancingActive() const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        return initialized_ && loadBalancingEnabled_;
    }

    bool IsInitialized() const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        return initialized_;
    }

private:
    mutable std::mutex mutex_;
    bool initialized_ = false;
    bool loadBalancingEnabled_ = false;
    std::map<int, int> layerPlacement_;      // layer index → device index
    std::map<std::string, int> tensorPlacement_; // tensor name → device index
    std::map<int, float> gpuUtilization_;    // device index → utilization 0..1
};

} // namespace Deep2
