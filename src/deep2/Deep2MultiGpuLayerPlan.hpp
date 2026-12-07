// Deep2MultiGpuLayerPlan.hpp — contiguous layer placement + real exec tracking
#pragma once
#include "Deep2DeviceManager.hpp"
#include <cstdint>
#include <cstdio>

namespace Deep2 {

struct MultiGpuLayerPlan {
    unsigned openedCount = 0;     // VkDevices opened
    unsigned plannedCount = 0;    // slots with layer ranges (GPU + optional CPU)
    unsigned gpuSlotCount = 0;    // first gpuSlotCount slots are accelerators
    unsigned executingCount = 0;  // slots with real layer work observed
    unsigned layersExecuted = 0;  // forwardLayer completions on plan
    unsigned numLayers = 0;
    // Preserve the admission estimate so a later cost-cut cannot silently
    // move layers onto an adapter that lacks the required VRAM.
    uint64_t bytesPerLayerEstimate = 0;
    int layerDevice[256]{};       // layer -> slot
    uint8_t layerExecuted[256]{}; // 1 once forwardLayer finished for layer
    uint32_t slotLayerExecs[8]{}; // forwardLayer hits per slot
    uint64_t slotComputeOps[8]{}; // filled by cert from GEMV counters
    // --- Separate execution instrumentation (do NOT conflate with layer hits) ---
    // layersCompleted : layers whose forwardLayer returned success
    // dispatchesSubmitted/Completed : Vulkan dispatches issued / fence-completed
    // weightBytesActual : actual weight bytes resident on the slot
    // executionNs : device execution interval (calibrated timestamps)
    uint32_t slotLayersCompleted[8]{};
    uint32_t slotDispatchesSubmitted[8]{};
    uint32_t slotDispatchesCompleted[8]{};
    uint64_t slotWeightBytesActual[8]{};
    uint64_t slotExecutionNs[8]{};
    uint64_t gpuOverlapNs = 0;            // verified simultaneous-compute interval
    uint64_t crossDeviceTransferBytes = 0;
    uint64_t crossDeviceTransferNs = 0;
    int openIndexes[8]{};
    char stableId[8][64]{};
    char name[8][128]{};
    unsigned score[8]{};
    uint64_t vramBytes[8]{};
    uint32_t rangeLo[8]{};
    uint32_t rangeHi[8]{};
    uint8_t isCpuSlot[8]{};
    bool active = false;
    bool hybrid = false; // CPU participates as planned compute
};

bool Deep2MultiGpu_BuildContiguousPlan(
    const DeviceManagerSnapshot& snap,
    unsigned numLayers,
    uint64_t bytesPerLayerEstimate,
    MultiGpuLayerPlan& out) noexcept;

// Inverse-score cut including SOLO. Writes DEEP2_COST_* witnesses.
bool Deep2MultiGpu_ApplyCostWeightedCut(MultiGpuLayerPlan& plan) noexcept;

// Steal trailing layers onto a planned CPU slot (hybrid). cpuLayers=0 → ~10%.
bool Deep2MultiGpu_AttachPlannedCpu(
    MultiGpuLayerPlan& plan,
    unsigned cpuLayers) noexcept;

int Deep2MultiGpu_SlotForLayer(const MultiGpuLayerPlan& plan, unsigned layer) noexcept;
bool Deep2MultiGpu_SlotIsCpu(const MultiGpuLayerPlan& plan, int slot) noexcept;

void Deep2MultiGpu_MarkLayerExecuted(MultiGpuLayerPlan& plan, unsigned layer) noexcept;
void Deep2MultiGpu_EmitPlanWitnesses(FILE* f, const MultiGpuLayerPlan& plan) noexcept;

// Emit the per-LUID execution receipt.  Hardware acceptance fields are NOT_RUN
// until measured; this prints the plan's recorded counters verbatim.
inline void Deep2MultiGpu_EmitExecutionReceipt(FILE* f, const MultiGpuLayerPlan& plan) noexcept {
    if (!f) return;
    for (unsigned s = 0; s < plan.gpuSlotCount && s < 8; ++s) {
        std::fprintf(f,
            "GPU%u_LAYERS_COMPLETED=%u\n"
            "GPU%u_DISPATCHES_SUBMITTED=%u\n"
            "GPU%u_DISPATCHES_COMPLETED=%u\n"
            "GPU%u_WEIGHT_BYTES_ACTUAL=%llu\n"
            "GPU%u_EXECUTION_NS=%llu\n",
            s, plan.slotLayersCompleted[s],
            s, plan.slotDispatchesSubmitted[s],
            s, plan.slotDispatchesCompleted[s],
            s, (unsigned long long)plan.slotWeightBytesActual[s],
            s, (unsigned long long)plan.slotExecutionNs[s]);
    }
    std::fprintf(f,
        "GPU_OVERLAP_NS=%llu\n"
        "CROSS_DEVICE_TRANSFER_BYTES=%llu\n"
        "CROSS_DEVICE_TRANSFER_NS=%llu\n"
        "NUMERICAL_PARITY=NOT_RUN\n"
        "DECODE_TPS=NOT_RUN\n",
        (unsigned long long)plan.gpuOverlapNs,
        (unsigned long long)plan.crossDeviceTransferBytes,
        (unsigned long long)plan.crossDeviceTransferNs);
}

} // namespace Deep2
