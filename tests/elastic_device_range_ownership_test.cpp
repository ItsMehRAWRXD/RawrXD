#include "deep2/ElasticResidencyManager.hpp"

#include <cstdint>
#include <chrono>
#include <atomic>
#include <functional>
#include <thread>
#include <iostream>
#include <limits>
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
        if (failAfterFirst_) {
            failAfterFirst_ = false;
            // Simulate a backend failure after transferring ownership of the
            // first span. The manager must retire that partial acquisition.
            outstanding_.erase(b.lease);
            return false;
        }
        if (duplicateNext_) {
            duplicateNext_ = false;
            // The backend acquired one lease but incorrectly advertises it
            // twice. Admission must reject without retiring it twice.
            outstanding_.erase(b.lease);
            b.lease = a.lease;
        }
        if (gapNext_) {
            gapNext_ = false;
            // Simulate a provider returning two valid native leases that do
            // not cover a byte in the middle of the requested logical range.
            ++b.logicalOffset;
        }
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

    void FailAfterFirstSpan() { failAfterFirst_ = true; }
    void DuplicateNextSpan() { duplicateNext_ = true; }
    void GapNextSpan() { gapNext_ = true; }
    size_t outstanding() const { return outstanding_.size(); }
    size_t released() const { return released_; }

private:
    int nextLease_ = 100;
    bool failAfterFirst_ = false;
    bool duplicateNext_ = false;
    bool gapNext_ = false;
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
    ok &= check(manager.RegisterTensor("device.range", 0, ~0u, 0, 4096,
                                       Deep2::TensorFormat::Q4_0, nullptr, 0),
                "identical registration is idempotent");
    ok &= check(!manager.RegisterTensor("device.range", 0, ~0u, 1, 4096,
                                        Deep2::TensorFormat::Q4_0, nullptr, 0),
                "conflicting registered offset rejected");
    ok &= check(!manager.RegisterTensor("device.range", 0, ~0u, 0, 4096,
                                        Deep2::TensorFormat::Q6_K, nullptr, 0),
                "conflicting registered quantization format rejected");
    ok &= check(!manager.RegisterTensor("", 0, ~0u, 0, 4096,
                                        Deep2::TensorFormat::Q4_0, nullptr, 0),
                "empty tensor identity rejected");
    ok &= check(!manager.RegisterTensor("overflow.range", 0, ~0u,
                                        std::numeric_limits<size_t>::max(), 2,
                                        Deep2::TensorFormat::Q4_0, nullptr, 0),
                "overflowing file-backed tensor registration rejected");
    ok &= check(!manager.TickDrivenWarmupAccepted(),
                "warmup latch begins closed");
    ok &= check(!manager.IsTensorReadyForCompute("device.range"),
                "registered cold tensor is not falsely compute-ready");
    ok &= check(manager.GetPlannedGpu("device.range") == -2,
                "new tensor starts without an invented GPU placement");
    ok &= check(!manager.SetPlannedPlacement("device.range", 8, false) &&
                !manager.SetPlannedPlacement("device.range", -3, false),
                "GPU slot outside valid physical bounds is rejected");
    ok &= check(manager.SetPlannedPlacement("device.range", 1, true) &&
                manager.GetPlannedGpu("device.range") == 1,
                "valid placement is stored and read consistently");
    ok &= check(manager.SetPlannedPlacement("device.range", 0, false),
                "placement can be revised before tensor is borrowed");
    // ReleaseFromCpu previously acquired tensorsMutex_ and then called
    // FindTensor, which reacquired the same non-recursive mutex. Exercise
    // both unknown and registered names so neither path may deadlock.
    manager.ReleaseFromCpu("unregistered");
    manager.ReleaseFromCpu("device.range");
    manager.EvictAllHot(); // no Hot tensors: must remain non-blocking

    Deep2::ElasticResidencyManager::RangeRequest request{};
    request.tensorName = "device.range";
    request.byteOffset = 0;
    request.byteLength = 256;
    request.alignment = 64;
    request.storageDomain = Deep2::ElasticResidencyManager::StorageDomain::Device;
    request.deviceId = 0;

    Deep2::ElasticResidencyManager::RangeHandle rejected{};
    auto invalid = request;
    invalid.alignment = 3;
    ok &= check(manager.AcquireRange(invalid, rejected) ==
                    Deep2::ElasticResidencyManager::AcquireStatus::Failed,
                "non-power-of-two range alignment rejected");
    invalid = request;
    invalid.byteLength = std::numeric_limits<uint64_t>::max();
    ok &= check(manager.AcquireRange(invalid, rejected) ==
                    Deep2::ElasticResidencyManager::AcquireStatus::Failed,
                "overflow-size range rejected");
    backend.FailAfterFirstSpan();
    ok &= check(manager.AcquireRange(request, rejected) ==
                    Deep2::ElasticResidencyManager::AcquireStatus::Failed,
                "partial device-span acquisition reports failure");
    ok &= check(backend.outstanding() == 0,
                "partial device-span acquisition retires all ownership");

    backend.DuplicateNextSpan();
    ok &= check(manager.AcquireRange(request, rejected) ==
                    Deep2::ElasticResidencyManager::AcquireStatus::Failed,
                "duplicate native device lease is rejected");
    ok &= check(backend.outstanding() == 0,
                "duplicate device span retires the lease exactly once");

    backend.GapNextSpan();
    ok &= check(manager.AcquireRange(request, rejected) ==
                    Deep2::ElasticResidencyManager::AcquireStatus::Failed,
                "native spans with a missing logical byte are rejected");
    ok &= check(backend.outstanding() == 0,
                "gap coverage failure retires both native device leases");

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
    FakeDeviceBackend alternateBackend;
    manager.SetPhysicalBackend(&alternateBackend);
    ok &= check(backend.outstanding() == 2 &&
                alternateBackend.outstanding() == 0,
                "backend replacement refused with live native leases");

    // Must fail closed while the range handle is still live.
    manager.Shutdown();
    ok &= check(backend.outstanding() == 2,
                "refused shutdown does not free live device spans");
    ok &= check(manager.RegisterTensor("still.open", 0, ~0u, 4096, 256,
                                       Deep2::TensorFormat::Q4_0, nullptr, 0),
                "refused shutdown keeps manager initialized");
    Deep2::ElasticResidencyManager::RangeHandle afterRefusal{};
    ok &= check(manager.AcquireRange(request, afterRefusal) ==
                    Deep2::ElasticResidencyManager::AcquireStatus::Ready,
                "refused shutdown retains an operating acquisition scheduler");
    ok &= check(manager.ReleaseRange(afterRefusal.leaseId),
                "new range acquired after refused shutdown is releasable");

    ok &= check(manager.ReleaseRange(handle.leaseId),
                "release range retires backend device leases");
    ok &= check(backend.outstanding() == 0 && backend.released() == 8,
                "all native device leases retired exactly once");

    // Two callers racing to release a single native range must not each
    // retire the same device spans. Exactly one ownership transfer wins.
    Deep2::ElasticResidencyManager::RangeHandle raced{};
    ok &= check(manager.AcquireRange(request, raced) ==
                    Deep2::ElasticResidencyManager::AcquireStatus::Ready,
                "acquire range for concurrent retirement");
    std::atomic<unsigned> ready{0};
    std::atomic<bool> go{false};
    bool releasedA = false;
    bool releasedB = false;
    const auto releaseAtOnce = [&](bool& result) {
        ready.fetch_add(1, std::memory_order_release);
        while (!go.load(std::memory_order_acquire))
            std::this_thread::yield();
        result = manager.ReleaseRange(raced.leaseId);
    };
    std::thread a(releaseAtOnce, std::ref(releasedA));
    std::thread b(releaseAtOnce, std::ref(releasedB));
    while (ready.load(std::memory_order_acquire) != 2)
        std::this_thread::yield();
    go.store(true, std::memory_order_release);
    a.join();
    b.join();
    ok &= check(releasedA != releasedB,
                "concurrent double release has exactly one winner");
    ok &= check(backend.outstanding() == 0 && backend.released() == 10,
                "concurrent retirement releases each native lease once");

    // Once no acquisition/range ownership remains, a new backend may become
    // authoritative and its leases must be tracked to that instance.
    manager.SetPhysicalBackend(&alternateBackend);
    Deep2::ElasticResidencyManager::RangeHandle switched{};
    ok &= check(manager.AcquireRange(request, switched) ==
                    Deep2::ElasticResidencyManager::AcquireStatus::Ready,
                "backend replacement admitted after all leases retired");
    ok &= check(alternateBackend.outstanding() == 2,
                "new backend now owns the acquired native spans");
    ok &= check(manager.ReleaseRange(switched.leaseId) &&
                alternateBackend.outstanding() == 0 &&
                alternateBackend.released() == 2,
                "new backend exactly retires its own spans");

    manager.Shutdown();
    Deep2::ElasticResidencyManager::RangeHandle after{};
    ok &= check(manager.AcquireRange(request, after) ==
                    Deep2::ElasticResidencyManager::AcquireStatus::Failed,
                "clean shutdown rejects new range acquisition");

    // Compressed data is allocated in page-sized blocks. After an eviction,
    // the exact reserved allocation must be refunded, not the logical 33
    // bytes. A second admission with the full 4096-byte cap proves this.
    Deep2::ElasticResidencyConfig narrow = config;
    narrow.maxWarmCompressedBytes = 4096;
    narrow.pageAlignment = 4096;
    narrow.suppressHostVramMoves = true;
    std::vector<uint8_t> small(33, 0x5a);
    Deep2::ElasticResidencyManager budgetManager;
    ok &= check(budgetManager.Initialize(narrow),
                "initialize exact-alignment accounting manager");
    ok &= check(budgetManager.RegisterTensor(
                    "budget.short", 0, ~0u, 0, small.size(),
                    Deep2::TensorFormat::Q4_0, small.data(), 0),
                "register non-page-aligned compressed source");
    const void* first = budgetManager.AcquireForCpu(
        "budget.short", Deep2::TensorFormat::Q4_0);
    ok &= check(first != nullptr, "first compressed admission");
    if (first) ok &= check(*static_cast<const uint8_t*>(first) == 0x5a,
                            "first read has original tensor contents");
    budgetManager.EvictLeastRecentlyUsed(4096);
    ok &= check(budgetManager.GetTensorState("budget.short") ==
                    Deep2::ResidencyState::Cold,
                "evicted compressed allocation becomes cold");
    const void* second = budgetManager.AcquireForCpu(
        "budget.short", Deep2::TensorFormat::Q4_0);
    ok &= check(second != nullptr,
                "second page-sized admission after exact budget refund");
    if (second) ok &= check(*static_cast<const uint8_t*>(second) == 0x5a,
                             "remapped tensor preserves its contents");
    budgetManager.Shutdown();

    // Invalid allocator alignment cannot publish WarmCompressed state.
    narrow.pageAlignment = 3;
    Deep2::ElasticResidencyManager invalidManager;
    ok &= check(invalidManager.Initialize(narrow),
                "initialize invalid-alignment manager for failure path");
    ok &= check(invalidManager.RegisterTensor(
                    "budget.invalid", 0, ~0u, 0, small.size(),
                    Deep2::TensorFormat::Q4_0, small.data(), 0),
                "register invalid-alignment test tensor");
    ok &= check(invalidManager.AcquireForCpu(
                    "budget.invalid", Deep2::TensorFormat::Q4_0) == nullptr,
                "invalid alignment fails without returning mapped bytes");
    ok &= check(invalidManager.GetTensorState("budget.invalid") ==
                    Deep2::ResidencyState::Failed,
                "invalid alignment never advertises warm tensor state");
    const auto terminalWaitStart = std::chrono::steady_clock::now();
    ok &= check(!invalidManager.WaitHotReady("budget.invalid", 3000),
                "terminal Failed residency never reports Hot");
    const auto terminalWaitMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - terminalWaitStart).count();
    ok &= check(terminalWaitMs < 1000,
                "failed Hot waiter returns promptly instead of waiting full timeout");
    invalidManager.Shutdown();

    // Staging admission must never advertise WarmStaged without valid data.
    // Start with a zero staged budget, then raise it and prove that exact
    // cleanup permits reacquisition of the page-aligned staging buffer.
    Deep2::ElasticResidencyConfig stageConfig = narrow;
    stageConfig.pageAlignment = 4096;
    stageConfig.maxWarmStagedBytes = 0;
    stageConfig.useQuantizedGpuPath = false;
    Deep2::ElasticResidencyManager stageManager;
    ok &= check(stageManager.Initialize(stageConfig),
                "initialize staged allocation rollback test");
    ok &= check(stageManager.RegisterTensor(
                    "stage.short", 0, ~0u, 0, small.size(),
                    Deep2::TensorFormat::Q4_0, small.data(), 0),
                "register compressed source for staged allocation");
    ok &= check(stageManager.AcquireForCpu(
                    "stage.short", Deep2::TensorFormat::Q4_0) != nullptr,
                "compressed source resident before staging");
    ok &= check(stageManager.AcquireForCpu(
                    "stage.short", Deep2::TensorFormat::FP32) == nullptr,
                "zero staging budget refuses allocation");
    ok &= check(stageManager.GetTensorState("stage.short") ==
                    Deep2::ResidencyState::WarmCompressed,
                "failed stage preserves original compressed representation");
    auto raised = stageConfig;
    raised.maxWarmStagedBytes = 4096;
    stageManager.ApplyDynamicCaps(raised);
    const void* staged = stageManager.AcquireForCpu(
        "stage.short", Deep2::TensorFormat::FP32);
    ok &= check(staged != nullptr,
                "stage succeeds after raising cap to one allocation page");
    ok &= check(stageManager.GetTensorState("stage.short") ==
                    Deep2::ResidencyState::WarmStaged,
                "only completed staging advertises WarmStaged");
    if (staged)
        ok &= check(*static_cast<const uint8_t*>(staged) == 0x5a,
                    "staged opaque bytes come from original tensor");
    stageManager.ReleaseFromCpu("stage.short");
    ok &= check(stageManager.GetTensorState("stage.short") ==
                    Deep2::ResidencyState::WarmCompressed,
                "staged cleanup returns to compressed representation");
    ok &= check(stageManager.AcquireForCpu(
                    "stage.short", Deep2::TensorFormat::FP16) != nullptr,
                "released staging budget admits a second full page");
    stageManager.Shutdown();

    // Quantized-native mode must not fabricate a staged FP32 pointer.
    raised.useQuantizedGpuPath = true;
    Deep2::ElasticResidencyManager quantManager;
    ok &= check(quantManager.Initialize(raised),
                "initialize native-quantized staging bypass");
    ok &= check(quantManager.RegisterTensor(
                    "quant.short", 0, ~0u, 0, small.size(),
                    Deep2::TensorFormat::Q4_0, small.data(), 0),
                "register native-quantized source");
    ok &= check(quantManager.AcquireForCpu(
                    "quant.short", Deep2::TensorFormat::Q4_0) != nullptr,
                "native compressed representation is available");
    ok &= check(quantManager.AcquireForCpu(
                    "quant.short", Deep2::TensorFormat::FP32) == nullptr,
                "quantized mode never returns a fabricated staged buffer");
    ok &= check(quantManager.GetTensorState("quant.short") ==
                    Deep2::ResidencyState::WarmCompressed,
                "quantized mode retains true compressed residency");
    quantManager.Shutdown();

    // Legacy "Hot" is a host-backed staging allocation, not native VRAM.
    // The 33-byte source occupies one aligned 4096-byte allocation and must
    // pass a 4096-byte cap without double-reserving GPU admission.
    auto hotConfig = raised;
    hotConfig.suppressHostVramMoves = false;
    hotConfig.maxHotBytes = 4096;
    Deep2::ElasticResidencyManager hotManager;
    ok &= check(hotManager.Initialize(hotConfig),
                "initialize exact Hot staging budget manager");
    ok &= check(hotManager.RegisterTensor(
                    "hot.short", 0, ~0u, 0, small.size(),
                    Deep2::TensorFormat::Q4_0, small.data(), 0),
                "register host-backed Hot staging fixture");
    ok &= check(hotManager.AcquireForCpu(
                    "hot.short", Deep2::TensorFormat::Q4_0) != nullptr,
                "load compressed source before Hot promotion");
    Deep2::ElasticResidencyManager::ResidencyHandle hotHandle{};
    ok &= check(hotManager.AcquireTensor("hot.short", 0, 1, hotHandle) ==
                    Deep2::ElasticResidencyManager::AcquireStatus::Ready,
                "urgent Hot promotion returns a ready lease");
    ok &= check(hotHandle.ready &&
                    hotHandle.state == Deep2::ResidencyState::Hot &&
                    hotHandle.gpuPtr != nullptr,
                "one-page aligned Hot staging is admitted");
    if (hotHandle.gpuPtr)
        ok &= check(*static_cast<const uint8_t*>(hotHandle.gpuPtr) == 0x5a,
                    "Hot host staging preserves original tensor bytes");
    Deep2::ElasticResidencyManager::ResidencyHandle secondHot{};
    ok &= check(hotManager.AcquireTensor("hot.short", 0, 1, secondHot) ==
                    Deep2::ElasticResidencyManager::AcquireStatus::Ready,
                "second Hot lease can pin the same ready mapping");
    ok &= check(secondHot.gpuPtr != nullptr &&
                    secondHot.gpuPtr == hotHandle.gpuPtr,
                "two Hot leases reference one stable resident allocation");
    ok &= check(hotManager.IsLeasePinned("hot.short") &&
                hotManager.ValidateLease("hot.short", hotHandle.generation),
                "Hot generation with two outstanding pins validates");
    ok &= check(hotManager.IsTensorReadyForCompute("hot.short"),
                "real host-backed Hot mapping passes allocation-aware readiness");
    ok &= check(!hotManager.SetPlannedPlacement("hot.short", 1, false),
                "active GPU compute pin prevents placement mutation");
    hotManager.UnbindFromGpuCompute("hot.short");
    hotManager.EvictAllHot();
    ok &= check(hotManager.GetTensorState("hot.short") ==
                    Deep2::ResidencyState::Hot &&
                hotHandle.gpuPtr != nullptr &&
                *static_cast<const uint8_t*>(hotHandle.gpuPtr) == 0x5a,
                "active lease prevents both explicit unbind and bulk eviction");

    bool releaseFirst = false;
    bool releaseSecond = false;
    std::thread releaseThreadA([&]() {
        releaseFirst = hotManager.ReleaseTensorLease(
            "hot.short", hotHandle.generation);
    });
    std::thread releaseThreadB([&]() {
        releaseSecond = hotManager.ReleaseTensorLease(
            "hot.short", secondHot.generation);
    });
    releaseThreadA.join();
    releaseThreadB.join();
    ok &= check(releaseFirst && releaseSecond &&
                !hotManager.IsLeasePinned("hot.short"),
                "concurrent Hot lease releases retire exactly two pins");
    ok &= check(!hotManager.ValidateLease("hot.short", hotHandle.generation),
                "retired generation cannot be validated without an active pin");
    ok &= check(!hotManager.ReleaseTensorLease(
                    "hot.short", hotHandle.generation),
                "double release never decrements the Hot pin below zero");

    ok &= check(hotManager.SetPlannedPlacement("hot.short", 0, true),
                "apply policy pin for Hot resident tensor");
    hotManager.EvictAllHot();
    hotManager.UnbindFromGpuCompute("hot.short");
    ok &= check(hotManager.GetTensorState("hot.short") ==
                    Deep2::ResidencyState::Hot,
                "policy-pinned Hot mapping survives both eviction entrypoints");
    ok &= check(hotManager.SetPlannedPlacement("hot.short", 0, false),
                "remove policy pin before explicit unbind");
    hotManager.UnbindFromGpuCompute("hot.short");
    ok &= check(hotManager.GetTensorState("hot.short") ==
                    Deep2::ResidencyState::WarmCompressed,
                "unleased and unpinned Hot tensor can safely unbind");
    ok &= check(!hotManager.WaitHotReady("hot.short", 0),
                "non-Hot resident tensor cannot pass Hot readiness");
    hotManager.Shutdown();
    ok &= check(!hotManager.IsTensorReadyForCompute("hot.short") &&
                hotManager.GetPlannedGpu("hot.short") == -2,
                "shutdown invalidates readiness and placement queries");

    // An urgent GPU request must not silently return a CPU-only Ready lease.
    // The budget here is smaller than one host-backed Hot allocation page.
    hotConfig.maxHotBytes = 32;
    Deep2::ElasticResidencyManager deniedHotManager;
    ok &= check(deniedHotManager.Initialize(hotConfig),
                "initialize capped Hot allocation refusal manager");
    ok &= check(deniedHotManager.RegisterTensor(
                    "hot.denied", 0, ~0u, 0, small.size(),
                    Deep2::TensorFormat::Q4_0, small.data(), 0),
                "register Hot allocation refusal tensor");
    ok &= check(deniedHotManager.AcquireForCpu(
                    "hot.denied", Deep2::TensorFormat::Q4_0) != nullptr,
                "CPU compressed source survives tight Hot budget");
    Deep2::ElasticResidencyManager::ResidencyHandle deniedHandle{};
    ok &= check(deniedHotManager.AcquireTensor("hot.denied", 0, 1, deniedHandle) ==
                    Deep2::ElasticResidencyManager::AcquireStatus::Failed,
                "Hot-only request fails closed if aligned Hot budget is too small");
    ok &= check(!deniedHandle.ready,
                "failed Hot acquisition never hands out a CPU-only Ready lease");
    ok &= check(deniedHotManager.GetTensorState("hot.denied") ==
                    Deep2::ResidencyState::WarmCompressed,
                "failed Hot promotion retains valid compressed source");
    deniedHotManager.Shutdown();

    // In passive mode there is no scheduler. This provides a deterministic
    // witness for stale work: pending speculative transfers must not survive
    // shutdown, and a late producer must not enqueue on the closed manager.
    Deep2::ElasticResidencyConfig passiveConfig = config;
    passiveConfig.suppressHostVramMoves = true;
    Deep2::ElasticResidencyManager passiveManager;
    ok &= check(passiveManager.Initialize(passiveConfig),
                "initialize passive queue-drain fixture");
    passiveManager.EnqueueUnifiedAsyncMove("stale.old", 0);
    passiveManager.EnqueueUnifiedAsyncMove("stale.other", 1);
    ok &= check(passiveManager.PendingTransferCount() == 2,
                "passive manager records two pending requests");
    passiveManager.Shutdown();
    ok &= check(passiveManager.PendingTransferCount() == 0,
                "shutdown drains every unprocessed transfer request");
    passiveManager.EnqueueUnifiedAsyncMove("late.after.shutdown", 0);
    ok &= check(passiveManager.PendingTransferCount() == 0,
                "closed manager rejects late speculative enqueues");
    ok &= check(passiveManager.Initialize(passiveConfig),
                "passive manager can reinitialize after queue drain");
    ok &= check(passiveManager.PendingTransferCount() == 0,
                "reinitialized manager starts without stale queue entries");
    passiveManager.Shutdown();

    if (ok) std::cout << "ELASTIC_DEVICE_RANGE_OWNERSHIP_GATE=PASS\n";
    return ok ? 0 : 1;
}
