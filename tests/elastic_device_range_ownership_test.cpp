#include "deep2/ElasticResidencyManager.hpp"

#include <cstdint>
#include <iostream>
#include <unordered_set>
#include <vector>

namespace {
bool check(bool condition, const char* message) {
    if (!condition) std::cerr << "FAIL: " << message << '\n';
    return condition;
}

class FakeDeviceBackend final : public Deep2::vwa::IPhysicalBackend {
public:
    bool Read(uint32_t, uint64_t, uint64_t, void*) override { return false; }
    bool HasNativeDeviceAcquisition() const override { return true; }

    bool ReadDeviceSpans(uint32_t, uint64_t off, uint64_t n,
                         std::vector<DeviceSpan>& spans) override {
        if (!spans.empty() || n == 0) return false;
        DeviceSpan a;
        a.lease = nextLease_++;
        a.logicalOffset = off;
        a.decodedBytes = static_cast<uint32_t>(n / 2);
        DeviceSpan b;
        b.lease = nextLease_++;
        b.logicalOffset = off + a.decodedBytes;
        b.decodedBytes = static_cast<uint32_t>(n - a.decodedBytes);
        outstanding_.insert(a.lease);
        outstanding_.insert(b.lease);
        spans.push_back(a);
        spans.push_back(b);
        return true;
    }

    bool ReleaseDeviceLease(int lease) override {
        auto it = outstanding_.find(lease);
        if (it == outstanding_.end()) return false;
        outstanding_.erase(it);
        ++released_;
        return true;
    }

    size_t outstanding() const { return outstanding_.size(); }
    size_t released() const { return released_; }

private:
    int nextLease_ = 100;
    size_t released_ = 0;
    std::unordered_set<int> outstanding_;
};
}

int main() {
    bool ok = true;
    Deep2::ElasticResidencyManager manager;
    Deep2::ElasticResidencyConfig config;
    config.maxWarmCompressedBytes = 1 << 20;
    config.maxWarmStagedBytes = 1 << 20;
    config.maxHotBytes = 1 << 20;
    config.useGhostCache = false;

    ok &= check(manager.Initialize(config), "initialize elastic manager");
    FakeDeviceBackend backend;
    manager.SetPhysicalBackend(&backend);
    ok &= check(manager.RegisterTensor("device.range", 0, ~0u, 0, 4096,
                                       Deep2::TensorFormat::Q4_0, nullptr, 0),
                "register device-backed tensor");
    ok &= check(!manager.TickDrivenWarmupAccepted(),
                "warmup latch begins closed");

    Deep2::ElasticResidencyManager::RangeRequest request{};
    request.tensorName = "device.range";
    request.byteOffset = 0;
    request.byteLength = 256;
    request.alignment = 64;
    request.storageDomain = Deep2::ElasticResidencyManager::StorageDomain::Device;
    request.deviceId = 0;

    Deep2::ElasticResidencyManager::RangeHandle handle{};
    const auto status = manager.AcquireRange(request, handle);
    ok &= check(status == Deep2::ElasticResidencyManager::AcquireStatus::Ready,
                "native range acquisition succeeds");
    ok &= check(handle.ready && handle.cpuPtr == nullptr,
                "device range has no host pointer");
    ok &= check(handle.deviceSpans.size() == 2,
                "device range exposes owned spans");
    ok &= check(backend.outstanding() == 2,
                "backend owns two live device leases");

    // Must fail closed while the range handle is still live.
    manager.Shutdown();
    ok &= check(backend.outstanding() == 2,
                "refused shutdown does not free live device spans");
    ok &= check(manager.RegisterTensor("still.open", 0, ~0u, 4096, 256,
                                       Deep2::TensorFormat::Q4_0, nullptr, 0),
                "refused shutdown keeps manager initialized");

    ok &= check(manager.ReleaseRange(handle.leaseId),
                "release range retires backend device leases");
    ok &= check(backend.outstanding() == 0 && backend.released() == 2,
                "all native device leases retired exactly once");

    manager.Shutdown();
    Deep2::ElasticResidencyManager::RangeHandle after{};
    ok &= check(manager.AcquireRange(request, after) ==
                    Deep2::ElasticResidencyManager::AcquireStatus::NotFound,
                "clean shutdown clears registered tensor state");

    if (ok) std::cout << "ELASTIC_DEVICE_RANGE_OWNERSHIP_GATE=PASS\n";
    return ok ? 0 : 1;
}
