//=============================================================================
// Deep2DeviceExec.hpp — end-to-end device + dual-GPU execution seam
//=============================================================================
// One contract (IDeviceBackend) that the CPU reference backend fully implements
// today and that the Vulkan / NVIDIA backends implement for hardware execution.
// DualGpuScheduler owns N backends, places work per device with a memory budget,
// and is fail-closed when a device lacks a required capability. Consumers never
// change between 1 and N devices.
//
// Standard C++20 only. Header-only. No third-party dependencies.
//=============================================================================
#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <vector>
#include <memory>
#include <limits>

namespace RawrXD {
namespace Deep2 {

struct DeviceCaps {
    bool f32 = true;
    bool f16 = false;
    bool bf16 = false;
    bool q4k = false;
    bool q6k = false;
    bool mxfp4 = false;
    uint64_t maxRangeBytes = 0;   // 0 = unbounded
    bool concurrent = true;
};

struct DeviceBuffer {
    void* handle = nullptr;
    uint64_t bytes = 0;
    int device = -1;
    bool valid() const noexcept { return handle != nullptr && bytes != 0; }
};

class IDeviceBackend {
public:
    virtual ~IDeviceBackend() = default;
    virtual const DeviceCaps& caps() const noexcept = 0;
    virtual const char* name() const noexcept = 0;
    virtual int deviceId() const noexcept = 0;
    // Host -> device. Fail-closed on size/cap violations.
    virtual bool upload(const void* src, uint64_t bytes, DeviceBuffer& out) noexcept = 0;
    // Device -> host.
    virtual bool download(const DeviceBuffer& in, void* dst, uint64_t bytes) noexcept = 0;
    // Device-resident argmax over `n` f32 logits.
    virtual bool argmax(const DeviceBuffer& logits, uint64_t n, uint32_t& outIndex) noexcept = 0;
    virtual bool sync() noexcept = 0;
    virtual void release(DeviceBuffer& b) noexcept = 0;
};

// ---------------------------------------------------------------------------
// ReferenceCpuBackend — a COMPLETE implementation of IDeviceBackend (no stub).
// Used for CPU/reference execution and as the parity baseline for hardware.
// ---------------------------------------------------------------------------
class ReferenceCpuBackend final : public IDeviceBackend {
public:
    explicit ReferenceCpuBackend(int id, DeviceCaps caps = {}) : id_(id), caps_(caps) {
        caps_.f32 = true;
        if (caps_.maxRangeBytes == 0)
            caps_.maxRangeBytes = std::numeric_limits<uint64_t>::max();
    }
    const DeviceCaps& caps() const noexcept override { return caps_; }
    const char* name() const noexcept override { return "reference-cpu"; }
    int deviceId() const noexcept override { return id_; }

    bool upload(const void* src, uint64_t bytes, DeviceBuffer& out) noexcept override {
        if (!src || bytes == 0) return false;
        if (bytes > caps_.maxRangeBytes) return false;
        void* p = std::malloc(bytes);
        if (!p) return false;
        std::memcpy(p, src, bytes);
        out = DeviceBuffer{p, bytes, id_};
        return true;
    }
    bool download(const DeviceBuffer& in, void* dst, uint64_t bytes) noexcept override {
        if (!in.valid() || !dst || bytes > in.bytes) return false;
        std::memcpy(dst, in.handle, bytes);
        return true;
    }
    bool argmax(const DeviceBuffer& logits, uint64_t n, uint32_t& outIndex) noexcept override {
        if (!logits.valid() || n == 0 || n > logits.bytes / sizeof(float)) return false;
        const float* f = static_cast<const float*>(logits.handle);
        uint32_t best = 0;
        for (uint64_t i = 1; i < n; ++i) if (f[i] > f[best]) best = static_cast<uint32_t>(i);
        outIndex = best;
        return true;
    }
    bool sync() noexcept override { return true; }
    void release(DeviceBuffer& b) noexcept override {
        if (b.handle) std::free(b.handle);
        b = DeviceBuffer{};
    }

private:
    int id_;
    DeviceCaps caps_;
};

// ---------------------------------------------------------------------------
// DualGpuScheduler — owns N backends, places ranges per device with a budget,
// and exposes a single submit path. Fail-closed on missing capability or budget.
// ---------------------------------------------------------------------------
class DualGpuScheduler {
public:
    void addDevice(std::unique_ptr<IDeviceBackend> backend) {
        devices_.push_back(std::move(backend));
    }
    size_t deviceCount() const noexcept { return devices_.size(); }
    bool empty() const noexcept { return devices_.empty(); }

    // Pick a device that can hold `bytes` and has the required capability.
    int place(uint64_t bytes, bool needF16 = false) const noexcept {
        for (size_t i = 0; i < devices_.size(); ++i) {
            const auto& c = devices_[i]->caps();
            if (needF16 && !c.f16) continue;
            if (c.maxRangeBytes != 0 && bytes > c.maxRangeBytes) continue;
            return devices_[i]->deviceId();
        }
        return -1;  // fail-closed
    }

    // Upload `bytes` from host into the chosen device; fail-closed.
    bool submit(int deviceId, const void* host, uint64_t bytes, DeviceBuffer& out) noexcept {
        IDeviceBackend* b = find(deviceId);
        if (!b) return false;
        return b->upload(host, bytes, out);
    }

    // Global argmax across per-device logit shards (device-resident argmax each).
    bool globalArgmax(const std::vector<DeviceBuffer>& shards,
                      const std::vector<uint64_t>& shardN,
                      uint32_t& outIndex) noexcept {
        if (shards.size() != shardN.size() || shards.empty()) return false;
        uint32_t best = 0; float bestVal = -std::numeric_limits<float>::infinity();
        uint64_t base = 0;
        for (size_t s = 0; s < shards.size(); ++s) {
            IDeviceBackend* b = find(shards[s].device);
            if (!b) return false;
            uint32_t local = 0;
            if (!b->argmax(shards[s], shardN[s], local)) return false;
            const float* f = static_cast<const float*>(shards[s].handle);
            if (f[local] > bestVal) { bestVal = f[local]; best = base + local; }
            base += shardN[s];
        }
        outIndex = best;
        return true;
    }

    bool syncAll() noexcept {
        for (auto& d : devices_) if (!d->sync()) return false;
        return true;
    }
    void releaseAll(std::vector<DeviceBuffer>& bufs) noexcept {
        for (auto& b : bufs) { IDeviceBackend* d = find(b.device); if (d) d->release(b); }
        bufs.clear();
    }

private:
    IDeviceBackend* find(int id) noexcept {
        for (auto& d : devices_) if (d->deviceId() == id) return d.get();
        return nullptr;
    }
    std::vector<std::unique_ptr<IDeviceBackend>> devices_;
};

} // namespace Deep2
} // namespace RawrXD