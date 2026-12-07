// Deep2 multi-GPU placement acceptance: no phantom or overlapping layers.
#include "deep2/Deep2MultiGpuLayerPlan.hpp"
#include <cstdint>
#include <cstdio>
#include <limits>

static bool require(bool okay, const char* what) {
    if (!okay) std::fprintf(stderr, "FAIL: %s\n", what);
    return okay;
}
int main() {
    using namespace Deep2;
    bool ok = true;
    DeviceManagerSnapshot snap{};
    snap.deviceCount = 4;
    snap.plan.openCount = 4;
    for (unsigned i = 0; i < 4; ++i) {
        snap.plan.openIndexes[i] = static_cast<int>(i);
        snap.devices[i].score = (i + 1) * 100;
        snap.devices[i].dedicatedVram = UINT64_C(8) << 30;
        snap.devices[i].healthy = true;
        std::snprintf(snap.devices[i].stableId, sizeof(snap.devices[i].stableId),
                      "GPU-%u", i);
        std::snprintf(snap.devices[i].name, sizeof(snap.devices[i].name),
                      "Regression GPU %u", i);
    }
    MultiGpuLayerPlan plan{};
    ok &= require(Deep2MultiGpu_BuildContiguousPlan(snap, 2, 4096, plan),
                  "two layers may be scheduled with four available GPUs");
    ok &= require(plan.gpuSlotCount == 2 && plan.plannedCount == 2,
                  "never allocate more GPU slots than layers");
    ok &= require(plan.rangeLo[0] == 0 && plan.rangeHi[0] == 0 &&
                  plan.rangeLo[1] == 1 && plan.rangeHi[1] == 1,
                  "every layer has one distinct contiguous owner");
    ok &= require(Deep2MultiGpu_SlotForLayer(plan, 0) == 0 &&
                  Deep2MultiGpu_SlotForLayer(plan, 1) == 1,
                  "lookup matches the planned owner");
    ok &= require(Deep2MultiGpu_SlotForLayer(plan, 2) == -1,
                  "invalid layer never silently falls back to GPU0");

    MultiGpuLayerPlan longPlan{};
    ok &= require(Deep2MultiGpu_BuildContiguousPlan(snap, 25, 1 << 20, longPlan),
                  "full-size multi-GPU plan");
    unsigned expected = 0;
    for (unsigned slot = 0; slot < longPlan.plannedCount; ++slot) {
        ok &= require(longPlan.rangeLo[slot] == expected,
                      "slot begins immediately after preceding range");
        ok &= require(longPlan.rangeHi[slot] >= longPlan.rangeLo[slot],
                      "all GPU slots own at least one layer");
        expected = longPlan.rangeHi[slot] + 1;
    }
    ok &= require(expected == longPlan.numLayers,
                  "contiguous slots exactly cover model layers");
    for (unsigned layer = 0; layer < longPlan.numLayers; ++layer) {
        const int slot = Deep2MultiGpu_SlotForLayer(longPlan, layer);
        ok &= require(slot >= 0 && slot < static_cast<int>(longPlan.plannedCount) &&
                      longPlan.rangeLo[slot] <= layer &&
                      longPlan.rangeHi[slot] >= layer,
                      "valid layer has one matching owner");
    }
    MultiGpuLayerPlan rejected{};
    ok &= require(!Deep2MultiGpu_BuildContiguousPlan(
                      snap, 25, (std::numeric_limits<uint64_t>::max)(), rejected),
                  "VRAM estimate multiplication overflow fails closed");
    ok &= require(!rejected.active,
                  "rejected plan never advertises active execution");
    for (unsigned i = 0; i < 4; ++i)
        snap.devices[i].dedicatedVram = 4096;
    ok &= require(!Deep2MultiGpu_BuildContiguousPlan(snap, 25, 4096, rejected),
                  "insufficient per-device VRAM fails closed");
    MultiGpuLayerPlan empty{};
    ok &= require(Deep2MultiGpu_SlotForLayer(empty, 0) == -1,
                  "inactive plan has no implied device owner");
    ok &= require(!Deep2MultiGpu_SlotIsCpu(empty, 8),
                  "invalid CPU slot index cannot read beyond slot array");

    DeviceManagerSnapshot duplicates = snap;
    duplicates.deviceCount = 2;
    duplicates.plan.openCount = 8;
    for (unsigned i = 0; i < 8; ++i)
        duplicates.plan.openIndexes[i] = static_cast<int>(i % 2);
    duplicates.devices[0].dedicatedVram = UINT64_C(8) << 30;
    duplicates.devices[1].dedicatedVram = UINT64_C(8) << 30;
    MultiGpuLayerPlan deduplicated{};
    ok &= require(Deep2MultiGpu_BuildContiguousPlan(
                      duplicates, 3, 4096, deduplicated),
                  "duplicated adapter IDs are accepted without duplicate ownership");
    ok &= require(deduplicated.gpuSlotCount == 2 &&
                  deduplicated.openIndexes[0] != deduplicated.openIndexes[1],
                  "each planned GPU slot references a unique physical adapter");
    if (ok) std::puts("DEEP2_MULTI_GPU_PLAN_INVARIANTS=PASS");
    return ok ? 0 : 1;
}
