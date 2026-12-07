// Beaconism placement, pin and readiness acceptance on the real Elastic
// residency manager; no GPU hardware or model download required.
#include "deep2/ElasticResidencyManager.hpp"
#include <array>
#include <cstdio>
using Deep2::ElasticResidencyManager;
using Deep2::ElasticResidencyConfig;
using Deep2::TensorFormat;
int main() {
    bool ok = true;
    auto check = [&](bool value, const char* message) {
        if (!value) { std::fprintf(stderr, "FAIL: %s\n", message); ok = false; }
    };
    ElasticResidencyConfig cfg{};
    cfg.suppressHostVramMoves = true;
    cfg.useGhostCache = false;
    std::array<unsigned char, 33> source{};
    source.fill(0x5a);
    ElasticResidencyManager m;
    check(m.Initialize(cfg), "manager initialized");
    check(m.RegisterTensor("placement.source", 0, ~0u, 0, source.size(),
                           TensorFormat::Q4_0, source.data(), 0),
          "source tensor registered");
    check(!m.IsTensorReadyForCompute("placement.source"),
          "cold tensor is not compute-ready");
    check(!m.WaitHotReady("placement.source", 0),
          "cold tensor cannot be reported Hot with zero wait");
    check(m.GetPlannedGpu("placement.source") == -2,
          "placement initially unset");
    check(!m.SetPlannedPlacement("placement.source", -3, false) &&
          !m.SetPlannedPlacement("placement.source", 8, false),
          "invalid GPU indices rejected");
    check(m.SetPlannedPlacement("placement.source", 1, true) &&
          m.GetPlannedGpu("placement.source") == 1,
          "valid GPU pin stored and read under the same lock");
    check(m.SetPlannedPlacement("placement.source", 0, false),
          "policy may change before a live compute lease");
    check(m.AcquireForCpu("placement.source", TensorFormat::Q4_0) != nullptr,
          "compressed representation admitted to RAM");
    check(m.IsTensorReadyForCompute("placement.source"),
          "ready state matches actual compressed buffer");
    check(!m.WaitHotReady("placement.source", 0),
          "warm CPU backing is not falsely advertised as Hot GPU residency");
    ElasticResidencyManager::ResidencyHandle h{};
    const auto status = m.AcquireTensor("placement.source", 20, 0, h);
    check(status == ElasticResidencyManager::AcquireStatus::Ready && h.ready,
          "real warm tensor produces a generation-pinned handle");
    if (h.ready) {
        check(m.ValidateLease("placement.source", h.generation),
              "issued lease has current generation, backing and a pin");
        check(!m.SetPlannedPlacement("placement.source", 1, false),
              "live generation lease rejects placement mutation");
        m.EvictAllHot(); // explicit bulk path must not deadlock or revoke pin
        check(m.ValidateLease("placement.source", h.generation),
              "bulk eviction cannot revoke an outstanding generation lease");
        check(m.ReleaseTensorLease("placement.source", h.generation),
              "live lease retired");
        check(!m.ValidateLease("placement.source", h.generation),
              "no lease validates after the last pin is released");
        check(!m.ReleaseTensorLease("placement.source", h.generation),
              "double release cannot revive a pin");
    }
    check(m.SetPlannedPlacement("placement.source", -1, false),
          "unborrowed mapping accepts host placement");
    m.Shutdown();
    check(!m.IsTensorReadyForCompute("placement.source") &&
          m.GetPlannedGpu("placement.source") == -2 &&
          !m.WaitHotReady("placement.source", 0),
          "teardown invalidates readiness, Hot wait and placement queries");
    if (ok) std::puts("BEACONISM_PLACEMENT_GATE=PASS");
    return ok ? 0 : 1;
}
