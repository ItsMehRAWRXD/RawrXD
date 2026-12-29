#include "deep2/Deep2MultiGpuLayerPlan.hpp"
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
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
    // A layer with corrupt ownership must not increment execution evidence.
    MultiGpuLayerPlan corrupt = plan;
    corrupt.layerDevice[0] = 7;
    Deep2MultiGpu_MarkLayerExecuted(corrupt, 0);
    ok &= check(corrupt.layersExecuted == 0,
                "unowned layer never enters execution witness");

    // A CPU forwardLayer hit is not proof of a submitted/completed Vulkan
    // operation. Inspect the exact receipt string rather than inferring from
    // plan.layersExecuted > 0.
    MultiGpuLayerPlan cpu = big;
    ok &= check(Deep2MultiGpu_AttachPlannedCpu(cpu, 1),
                "attach a planned CPU slot for hybrid witness regression");
    const unsigned cpuSlot = cpu.plannedCount - 1;
    Deep2MultiGpu_MarkLayerExecuted(cpu, cpu.rangeLo[cpuSlot]);
    FILE* receipt = std::tmpfile();
    ok &= check(receipt != nullptr, "create local witness capture file");
    if (receipt) {
        Deep2MultiGpu_EmitPlanWitnesses(receipt, cpu);
        std::rewind(receipt);
        char bytes[16384]{};
        const size_t n = std::fread(bytes, 1, sizeof(bytes)-1, receipt);
        const std::string witness(bytes, n);
        ok &= check(witness.find("DEEP2_REAL_GPU_LAYER_EXEC=0") != std::string::npos,
                    "CPU-only completed layer cannot claim GPU execution");
        ok &= check(witness.find("DEEP2_REAL_GPU_LAYER_COVERAGE=0") != std::string::npos,
                    "hybrid CPU work cannot claim full GPU coverage");
        ok &= check(witness.find("DEEP2_CPU_LAYER_EXEC=1") != std::string::npos,
                    "CPU completion reported separately");
        std::fclose(receipt);
    }
    // Cost-weighted placement is only a valid two-GPU refinement. It may
    // never turn a sound multi-GPU plan into a corrupt or overbudget one.
    MultiGpuLayerPlan fourGpu{};
    ok &= check(Deep2MultiGpu_BuildContiguousPlan(snap, 5, 0, fourGpu),
                "four-device baseline planner is valid without byte estimate");
    ok &= check(fourGpu.gpuSlotCount == 4 &&
                !Deep2MultiGpu_ApplyCostWeightedCut(fourGpu),
                "two-GPU optimizer refuses a four-GPU placement");
    DeviceManagerSnapshot pair = snap;
    pair.plan.openCount = 2;
    pair.plan.openIndexes[0] = 0;
    pair.plan.openIndexes[1] = 1;
    pair.devices[0].score = 100;
    pair.devices[1].score = 100;
    pair.devices[0].dedicatedVram = UINT64_C(8) << 30;
    pair.devices[1].dedicatedVram = UINT64_C(8) << 30;
    MultiGpuLayerPlan safeCut{};
    ok &= check(Deep2MultiGpu_BuildContiguousPlan(
                    pair, 5, UINT64_C(256) << 20, safeCut),
                "two-GPU cost-cut baseline admitted");
    ok &= check(Deep2MultiGpu_ApplyCostWeightedCut(safeCut),
                "two-GPU cost cut with sufficient VRAM is accepted");
    ok &= check(safeCut.rangeLo[0] == 0 &&
                safeCut.rangeHi[0] + 1 == safeCut.rangeLo[1] &&
                safeCut.rangeHi[1] == 4,
                "accepted pipeline cut covers every layer exactly once");

    MultiGpuLayerPlan deniedCut{};
    ok &= check(Deep2MultiGpu_BuildContiguousPlan(
                    pair, 5, UINT64_C(256) << 20, deniedCut),
                "prepare low-capacity cost-cut baseline");
    deniedCut.score[0] = 10000;
    deniedCut.score[1] = 1;
    deniedCut.vramBytes[0] = UINT64_C(1) << 30;
    const uint32_t originalHi = deniedCut.rangeHi[0];
    ok &= check(!Deep2MultiGpu_ApplyCostWeightedCut(deniedCut),
                "cost cut refuses layer redistribution that breaches GPU0 VRAM");
    ok &= check(deniedCut.rangeHi[0] == originalHi &&
                deniedCut.active, "rejected cost-cut leaves original plan unchanged");

    // CPU tail must never steal from an interior GPU, where its range would
    // alias a later device's still-owned layers.
    MultiGpuLayerPlan tiny = plan;
    ok &= check(!Deep2MultiGpu_AttachPlannedCpu(tiny,1) &&
                tiny.plannedCount==2 && !tiny.hybrid,
                "two one-layer GPUs cannot donate a trailing CPU range");
    MultiGpuLayerPlan tail=big;
    ok &= check(Deep2MultiGpu_AttachPlannedCpu(tail,1000),
                "CPU fallback clamps oversized request to last GPU's surplus");
    if (tail.hybrid) {
        const unsigned cpuSlot=tail.plannedCount-1;
        const unsigned donor=tail.gpuSlotCount-1;
        ok &= check(tail.rangeHi[donor]+1==tail.rangeLo[cpuSlot] &&
                    tail.rangeHi[cpuSlot]==tail.numLayers-1,
                    "CPU interval is trailing and does not alias interior GPU");
        for (unsigned layer=0;layer<tail.numLayers;++layer) {
            const int owner=Deep2MultiGpu_SlotForLayer(tail,layer);
            ok &= check(owner>=0 && owner<int(tail.plannedCount) &&
                        layer>=tail.rangeLo[owner]&&layer<=tail.rangeHi[owner],
                        "every GPU/CPU layer is owned exactly once");
        }
    }
    if (ok) std::puts("DEEP2_MULTI_GPU_PLAN_INVARIANTS=PASS");
    return ok ? 0 : 1;
}
