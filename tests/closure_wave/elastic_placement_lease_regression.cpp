// Behavioral coverage for the production ElasticResidencyManager.
// Link against deep2_engine_lib in a configured native build.
#include "deep2/ElasticResidencyManager.hpp"
#include <array>
#include <cstdio>
using Deep2::ElasticResidencyManager;
using Deep2::ElasticResidencyConfig;
using Deep2::TensorFormat;
int main() {
    bool passed = true;
    const auto check = [&](bool success, const char* label) {
        if (!success) { std::fprintf(stderr, "FAIL: %s\n", label); passed = false; }
    };
    ElasticResidencyConfig cfg{};
    // Passive Vulkan mode intentionally refuses AcquireTensor; exercise the active CPU manager.
    cfg.suppressHostVramMoves = false;
    cfg.useGhostCache = false;
    std::array<unsigned char, 64> data{};
    data.fill(0x5a);
    ElasticResidencyManager manager;
    check(manager.Initialize(cfg), "initialize");
    check(manager.RegisterTensor("placement-guard", 0, ~0u, 0, data.size(),
                                 TensorFormat::Q4_0, data.data(), 0),
          "register source");
    check(!manager.SetPlannedPlacement("placement-guard", -3, false),
          "negative slot rejected");
    check(!manager.SetPlannedPlacement("placement-guard", 8, false),
          "overflow slot rejected");
    check(!manager.IsTensorReadyForCompute("placement-guard"),
          "cold tensor cannot claim compute backing");
    check(!manager.WaitHotReady("placement-guard", 0),
          "zero-timeout cold GPU wait is not a success");
    check(manager.SetPlannedPlacement("placement-guard", 1, false),
          "valid dual GPU placement");
    check(manager.GetPlannedGpu("placement-guard") == 1, "read placement");
    check(manager.AcquireForCpu("placement-guard", TensorFormat::Q4_0) != nullptr,
          "make CPU backing");
    check(manager.IsTensorReadyForCompute("placement-guard"),
          "warm tensor has real CPU backing");
    check(!manager.WaitHotReady("placement-guard", 0),
          "warm CPU tensor must not falsely claim Hot GPU residency");
    ElasticResidencyManager::ResidencyHandle lease{};
    auto status = manager.AcquireTensor("placement-guard", 20, 0, lease);
    check(status == ElasticResidencyManager::AcquireStatus::Ready && lease.ready,
          "acquire live lease");
    if (lease.ready) {
        check(!manager.SetPlannedPlacement("placement-guard", 0, true),
              "reject placement mutation while borrowed");
        // This must not re-enter tensorsMutex_ or evict the borrowed mapping.
        manager.EvictAllHot();
        check(manager.GetPlannedGpu("placement-guard") == 1,
              "bulk eviction leaves borrowed placement unchanged");
        check(manager.ValidateLease("placement-guard", lease.generation),
              "bulk eviction does not revoke live generation pin");
        manager.UnbindFromGpuCompute("placement-guard");
        check(manager.ValidateLease("placement-guard", lease.generation),
              "GPU unbind does not revoke an outstanding lease");
        check(manager.GetPlannedGpu("placement-guard") == 1,
              "rejected mutation preserves plan");
        check(manager.ValidateLease("placement-guard", lease.generation),
              "live lease validates against backing");
        check(!manager.ReleaseTensorLease("placement-guard", lease.generation ^ 1u),
              "stale generation cannot release live lease");
        check(manager.ValidateLease("placement-guard", lease.generation),
              "stale release preserves live lease");
        check(manager.ReleaseTensorLease("placement-guard", lease.generation),
              "release owned lease");
        check(!manager.ValidateLease("placement-guard", lease.generation),
              "released final lease no longer validates");
        check(!manager.ReleaseTensorLease("placement-guard", lease.generation),
              "reject duplicate retirement");
    }
    check(manager.SetPlannedPlacement("placement-guard", -1, false),
          "allow placement after lease release");
    manager.Shutdown();
    check(!manager.IsTensorReadyForCompute("placement-guard"),
          "shutdown invalidates compute-readiness");
    check(!manager.WaitHotReady("placement-guard", 0),
          "shutdown rejects Hot-ready wait");
    check(!manager.SetPlannedPlacement("placement-guard", 0, false),
          "reject placement after shutdown");
    check(manager.GetPlannedGpu("placement-guard") == -2,
          "no stale placement after shutdown");
    if (passed) std::puts("BEACONISM_PLACEMENT_LEASE=PASS");
    return passed ? 0 : 1;
}
