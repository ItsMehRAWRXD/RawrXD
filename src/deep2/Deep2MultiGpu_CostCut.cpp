// Deep2MultiGpu_CostCut.cpp — pipeline cost + keep both discrete GPUs armed.
#include "Deep2MultiGpuLayerPlan.hpp"
#include <cstdlib>
#include <cstring>
#include <limits>
#include <cmath>

namespace Deep2 {

static void ApplySplitRanges(MultiGpuLayerPlan& plan, unsigned cut) noexcept {
    const unsigned nL = plan.numLayers;
    if (cut < 1) cut = 1;
    if (cut >= nL) cut = nL - 1;
    plan.rangeLo[0] = 0;
    plan.rangeHi[0] = cut - 1;
    plan.rangeLo[1] = cut;
    plan.rangeHi[1] = nL - 1;
    for (unsigned L = 0; L < nL; ++L)
        plan.layerDevice[L] = (L < cut) ? 0 : 1;
    /* Preserve gpuSlotCount / openedCount / names — both devices stay armed. */
    plan.plannedCount = plan.gpuSlotCount;
    plan.openedCount = plan.gpuSlotCount;
    plan.hybrid = false;
    plan.isCpuSlot[0] = 0;
    if (plan.gpuSlotCount > 1) plan.isCpuSlot[1] = 0;
}

bool Deep2MultiGpu_ApplyCostWeightedCut(MultiGpuLayerPlan& plan) noexcept {
    if (const char* skip = std::getenv("RAWRXD_GPU_COST_PLACE"))
        if (skip[0] == '0') return false;
    if (!plan.active || plan.numLayers == 0 || plan.numLayers > 256 ||
        plan.gpuSlotCount < 1 || plan.gpuSlotCount > 8 ||
        plan.plannedCount != plan.gpuSlotCount || plan.hybrid) return false;

    const unsigned nL = plan.numLayers;
    const unsigned nG = plan.gpuSlotCount;
    // This algorithm is a *two-adapter* pipeline cut, not a general
    // N-way planner. Running it on 3+ devices leaves stale overlapping
    // ranges while still advertising all of them as participating.
    if (nG > 2 || (nG == 2 && nL < 2)) return false;
    if (nG == 2 && (plan.rangeLo[0] != 0 ||
        plan.rangeHi[0] + 1 != plan.rangeLo[1] ||
        plan.rangeHi[1] + 1 != nL)) return false;
    for (unsigned slot = 0; slot < nG; ++slot) {
        if (plan.isCpuSlot[slot] || plan.rangeLo[slot] > plan.rangeHi[slot] ||
            plan.rangeHi[slot] >= nL) return false;
    }
    double boundary = 2.0;
    if (const char* b = std::getenv("RAWRXD_BOUNDARY_LAYERS")) {
        char* end = nullptr;
        const double parsed = std::strtod(b, &end);
        if (end == b || !end || *end != '\0' ||
            !std::isfinite(parsed) || parsed < 0.0) return false;
        boundary = parsed;
    }

    /* Single slot: nothing to braid. */
    if (nG < 2) {
        printf("DEEP2_COST_T_BEST=%.6f\nDEEP2_COST_CUT=%u\nDEEP2_COST_KEEP=0\n",
               (double)nL / (double)(plan.score[0] ? plan.score[0] : 1), nL);
        printf("DEEP2_COST_WINNER=SOLO\nDEEP2_COST_MODEL=PIPELINE_V2\n");
        return true;
    }

    const double s0 = (double)(plan.score[0] ? plan.score[0] : 1);
    const double s1 = (double)(plan.score[1] ? plan.score[1] : 1);
    const double pen = boundary / (s0 < s1 ? s0 : s1);

    /* Pipeline wall: max(T0,T1)+boundary — both GPUs useful when overlap exists. */
    unsigned bestCut = (unsigned)((double)nL * (s0 / (s0 + s1)) + 0.5);
    if (bestCut < 1) bestCut = 1;
    if (bestCut >= nL) bestCut = nL - 1;
    double bestT = (bestCut / s0 > (nL - bestCut) / s1 ? bestCut / s0
                                                       : (nL - bestCut) / s1) +
                   pen;

    for (unsigned cut = 1; cut < nL; ++cut) {
        const double t0 = (double)cut / s0;
        const double t1 = (double)(nL - cut) / s1;
        const double t = (t0 > t1 ? t0 : t1) + pen;
        if (t < bestT) {
            bestT = t;
            bestCut = cut;
        }
    }

    if (const char* force = std::getenv("RAWRXD_LAYER_CUT")) {
        char* end = nullptr;
        const unsigned long requested = std::strtoul(force, &end, 10);
        // A malformed override is not evidence of a valid layer placement.
        if (end == force || !end || *end != '\0' ||
            requested < 1 || requested >= nL) return false;
        bestCut = static_cast<unsigned>(requested);
    }

    // A re-cut is not authorized to invalidate the original placement's
    // VRAM admission. Compute both candidate byte counts before modifying
    // any ranges or layerDevice entries. No estimate means no cost-cut proof.
    const uint64_t estimate = plan.bytesPerLayerEstimate;
    if (!estimate) return false;
    const uint64_t leftLayers = bestCut;
    const uint64_t rightLayers = nL - bestCut;
    if (leftLayers > std::numeric_limits<uint64_t>::max() / estimate ||
        rightLayers > std::numeric_limits<uint64_t>::max() / estimate)
        return false;
    const uint64_t leftBudget = (plan.vramBytes[0] / 4) * 3;
    const uint64_t rightBudget = (plan.vramBytes[1] / 4) * 3;
    if (leftLayers * estimate > leftBudget ||
        rightLayers * estimate > rightBudget)
        return false; // preserve the previously valid plan, don't publish OOM
    ApplySplitRanges(plan, bestCut);
    printf("DEEP2_COST_T_BEST=%.6f\nDEEP2_COST_CUT=%u\nDEEP2_COST_KEEP=0\n",
           bestT, bestCut);
    printf("DEEP2_COST_WINNER=SPLIT\nDEEP2_COST_MODEL=PIPELINE_V2\n");
    printf("DEEP2_COST_DUAL_DEVICES_KEPT=%u\n", plan.gpuSlotCount);
    printf("DEEP2_COST_SLOT0_LAYERS=%u-%u\n", plan.rangeLo[0], plan.rangeHi[0]);
    printf("DEEP2_COST_SLOT1_LAYERS=%u-%u\n", plan.rangeLo[1], plan.rangeHi[1]);
    printf("DEEP2_COST_VRAM_GATE=1\n");
    return true;
}

} // namespace Deep2
