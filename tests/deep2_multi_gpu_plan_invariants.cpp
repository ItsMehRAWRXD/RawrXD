#include "deep2/Deep2MultiGpuLayerPlan.hpp"
#include <cstdint>
#include <cstdio>
#include <limits>
int main() {
    using namespace Deep2;
    auto check = [](bool v, const char* message) {
        if (!v) std::fprintf(stderr, "FAIL: %s\n", message);
        return v;
    };
    DeviceManagerSnapshot snap{};
    snap.deviceCount = 4;
    snap.plan.openCount = 8;
    for (unsigned i = 0; i < 8; ++i) snap.plan.openIndexes[i] = int(i % 4);
    for (unsigned i = 0; i < 4; ++i) {
        snap.devices[i].healthy = true;
        snap.devices[i].score = (i + 1) * 100;
        snap.devices[i].dedicatedVram = UINT64_C(8) << 30;
    }
    bool ok = true;
    MultiGpuLayerPlan plan{};
    ok &= check(Deep2MultiGpu_BuildContiguousPlan(snap, 2, 4096, plan),
                "two layers can be owned by two distinct GPUs");
    ok &= check(plan.gpuSlotCount == 2 &&
                plan.rangeLo[0] == 0 && plan.rangeHi[0] == 0 &&
                plan.rangeLo[1] == 1 && plan.rangeHi[1] == 1,
                "no phantom overlapping GPU layer ranges");
    ok &= check(Deep2MultiGpu_SlotForLayer(plan, 0) == 0 &&
                Deep2MultiGpu_SlotForLayer(plan, 1) == 1 &&
                Deep2MultiGpu_SlotForLayer(plan, 2) == -1,
                "invalid model layer does not select GPU0");
    ok &= check(!Deep2MultiGpu_SlotIsCpu(plan, 8),
                "out-of-range GPU slot cannot read past slot metadata");
    MultiGpuLayerPlan big{};
    ok &= check(Deep2MultiGpu_BuildContiguousPlan(snap, 25, 1 << 20, big),
                "large contiguous plan builds");
    unsigned next = 0;
    for (unsigned i = 0; i < big.gpuSlotCount; ++i) {
        ok &= check(big.rangeLo[i] == next, "contiguous layer ownership");
        next = big.rangeHi[i] + 1;
    }
    ok &= check(next == 25, "all layers covered once");
    MultiGpuLayerPlan rejected{};
    ok &= check(!Deep2MultiGpu_BuildContiguousPlan(
                    snap, 25, (std::numeric_limits<uint64_t>::max)(), rejected),
                "overflowing VRAM byte estimate denied");
    for (unsigned i = 0; i < 4; ++i) snap.devices[i].dedicatedVram = 4096;
    ok &= check(!Deep2MultiGpu_BuildContiguousPlan(snap, 25, 4096, rejected),
                "over-budget slot rejected rather than falsely marked active");
    if (ok) std::puts("DEEP2_MULTI_GPU_PLAN_INVARIANTS=PASS");
    return ok ? 0 : 1;
}
