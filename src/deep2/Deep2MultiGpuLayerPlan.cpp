// Deep2MultiGpuLayerPlan.cpp — contiguous partition + planned CPU + exec marks
#include "Deep2MultiGpuLayerPlan.hpp"
#include <cstring>
#include <algorithm>
#include <limits>

namespace Deep2 {

bool Deep2MultiGpu_BuildContiguousPlan(
    const DeviceManagerSnapshot& snap,
    unsigned numLayers,
    uint64_t bytesPerLayerEstimate,
    MultiGpuLayerPlan& out) noexcept
{
    out = MultiGpuLayerPlan{};
    out.numLayers = numLayers;
    out.bytesPerLayerEstimate = bytesPerLayerEstimate;
    if (numLayers == 0 || numLayers > 256) return false;
    if (snap.plan.openCount < 1) return false;

    unsigned n = 0;
    double scoreSum = 0.0;
    for (unsigned i = 0; i < snap.plan.openCount && i < 8 &&
                         n < 8 && n < numLayers; ++i) {
        const int idx = snap.plan.openIndexes[i];
        if (idx < 0 || idx >= 8 || idx >= static_cast<int>(snap.deviceCount))
            continue;
        bool duplicate = false;
        for (unsigned p = 0; p < n; ++p)
            if (out.openIndexes[p] == idx) { duplicate = true; break; }
        if (duplicate) continue;
        const DeviceIdentity& d = snap.devices[idx];
        if (!d.healthy || d.problemCode != 0 || d.score < 10) continue;
        out.openIndexes[n] = idx;
        std::snprintf(out.stableId[n], sizeof(out.stableId[n]), "%s", d.stableId);
        std::snprintf(out.name[n], sizeof(out.name[n]), "%s", d.name);
        out.score[n] = d.score;
        out.vramBytes[n] = d.dedicatedVram;
        out.isCpuSlot[n] = 0;
        scoreSum += (double)d.score;
        ++n;
    }
    if (n < 1 || scoreSum <= 0.0) return false;
    out.plannedCount = n;
    out.gpuSlotCount = n;
    out.openedCount = n;

    // Every participating device gets at least one distinct layer. The
    // scorer's rounded quota can never consume the next slot's minimum.
    unsigned cursor = 0;
    for (unsigned slot = 0; slot < n; ++slot) {
        const unsigned remaining = numLayers - cursor;
        const unsigned remainingSlots = n - slot;
        const unsigned maximum = remaining - (remainingSlots - 1);
        const double ideal = double(numLayers) * double(out.score[slot]) / scoreSum;
        const unsigned rounded = ideal >= double(numLayers)
            ? numLayers : static_cast<unsigned>(ideal + 0.5);
        const unsigned share = slot + 1 == n ? remaining :
            (std::max)(1u, (std::min)(maximum, rounded));
        out.rangeLo[slot] = cursor;
        out.rangeHi[slot] = cursor + share - 1;
        cursor += share;
    }
    if (cursor != numLayers) return false;

    // Estimate admission is not GPU residency proof. Reject geometries that
    // exceed a slot's advertised budget or overflow a byte product; do not
    // move a range without recomputing every later slot.
    for (unsigned slot = 0; slot < n && bytesPerLayerEstimate; ++slot) {
        const uint64_t layers =
            uint64_t(out.rangeHi[slot]) - out.rangeLo[slot] + 1;
        if (layers > std::numeric_limits<uint64_t>::max() / bytesPerLayerEstimate)
            return false;
        const uint64_t need = layers * bytesPerLayerEstimate;
        const uint64_t budget = (out.vramBytes[slot] / 4) * 3;
        if (need > budget) return false;
    }

    for (unsigned L = 0; L < numLayers; ++L) {
        int slot = 0;
        for (unsigned s = 0; s < n; ++s) {
            if (L >= out.rangeLo[s] && L <= out.rangeHi[s]) { slot = (int)s; break; }
        }
        out.layerDevice[L] = slot;
    }
    out.active = true;
    return true;
}

bool Deep2MultiGpu_AttachPlannedCpu(
    MultiGpuLayerPlan& plan,
    unsigned cpuLayers) noexcept
{
    if (!plan.active || plan.numLayers == 0 || plan.plannedCount == 0 || plan.plannedCount >= 8)
        return false;
    unsigned steal = cpuLayers;
    if (steal == 0) steal = (plan.numLayers >= 10) ? (plan.numLayers / 10) : 1u;
    if (steal >= plan.numLayers) steal = plan.numLayers / 2;
    if (steal == 0) return false;

    // The CPU slot is appended after the last GPU: it must receive a
    // trailing interval. Taking an interior GPU's suffix would overlap the
    // next GPU's assigned interval, despite looking contiguous locally.
    if (plan.gpuSlotCount == 0 || plan.gpuSlotCount > 7) return false;
    const int donor = static_cast<int>(plan.gpuSlotCount - 1);
    if (plan.rangeHi[donor] < plan.rangeLo[donor] ||
        plan.rangeHi[donor] != plan.numLayers - 1) return false;
    const unsigned available = plan.rangeHi[donor] - plan.rangeLo[donor] + 1;
    if (available < 2) return false;
    // Never empty the donating GPU; reduce an overlarge CPU request safely.
    if (steal >= available) steal = available - 1;

    const uint32_t newHi = plan.rangeHi[donor];
    const uint32_t newLo = newHi + 1 - steal;
    if (newLo <= plan.rangeLo[donor]) return false;
    plan.rangeHi[donor] = newLo - 1;

    const unsigned cpu = plan.plannedCount;
    plan.isCpuSlot[cpu] = 1;
    plan.openIndexes[cpu] = -1;
    std::snprintf(plan.stableId[cpu], sizeof(plan.stableId[cpu]), "CPU:0000:HOST");
    std::snprintf(plan.name[cpu], sizeof(plan.name[cpu]), "CPU_NATIVE");
    plan.score[cpu] = 50;
    plan.vramBytes[cpu] = 0;
    plan.rangeLo[cpu] = newLo;
    plan.rangeHi[cpu] = newHi;
    ++plan.plannedCount;
    plan.hybrid = true;

    for (unsigned L = 0; L < plan.numLayers; ++L) {
        if (L >= newLo && L <= newHi) plan.layerDevice[L] = (int)cpu;
    }
    return true;
}

int Deep2MultiGpu_SlotForLayer(const MultiGpuLayerPlan& plan, unsigned layer) noexcept {
    // An invalid lookup is not implicitly a request for GPU0.
    if (!plan.active || !plan.numLayers || plan.numLayers > 256 ||
        layer >= plan.numLayers) return -1;
    const int slot = plan.layerDevice[layer];
    if (slot < 0 || slot >= 8 ||
        slot >= static_cast<int>(plan.plannedCount)) return -1;
    if (layer < plan.rangeLo[slot] || layer > plan.rangeHi[slot]) return -1;
    return slot;
}

bool Deep2MultiGpu_SlotIsCpu(const MultiGpuLayerPlan& plan, int slot) noexcept {
    if (slot < 0 || slot >= 8 ||
        slot >= static_cast<int>(plan.plannedCount)) return false;
    return plan.isCpuSlot[slot] != 0;
}

void Deep2MultiGpu_MarkLayerExecuted(MultiGpuLayerPlan& plan, unsigned layer) noexcept {
    if (!plan.active || layer >= plan.numLayers || layer >= 256) return;
    const int slot = Deep2MultiGpu_SlotForLayer(plan, layer);
    // No execution evidence may be emitted for an unassigned/corrupt slot.
    if (slot < 0 || slot >= 8) return;
    if (plan.layerExecuted[layer]) return;
    plan.layerExecuted[layer] = 1;
    ++plan.layersExecuted;
    ++plan.slotLayerExecs[slot];
    unsigned execSlots = 0;
    for (unsigned s = 0; s < plan.plannedCount && s < 8; ++s)
        if (plan.slotLayerExecs[s] > 0) ++execSlots;
    plan.executingCount = execSlots;
}

void Deep2MultiGpu_EmitPlanWitnesses(FILE* f, const MultiGpuLayerPlan& plan) noexcept {
    auto emit = [&](FILE* o) {
        if (!o) return;
        fprintf(o, "DEEP2_MULTI_GPU_PLAN=%s\n", plan.active ? "ACTIVE" : "INACTIVE");
        fprintf(o, "DEEP2_HYBRID_PLAN=%s\n", plan.hybrid ? "ACTIVE" : "INACTIVE");
        fprintf(o, "DEEP2_DEVICE_OPENED_COUNT=%u\n", plan.openedCount);
        fprintf(o, "DEEP2_DEVICE_PLANNED_COUNT=%u\n", plan.plannedCount);
        fprintf(o, "DEEP2_DEVICE_EXECUTING_COUNT=%u\n", plan.executingCount);
        fprintf(o, "DEEP2_LAYERS_EXECUTED=%u\n", plan.layersExecuted);
        unsigned completedGpu = 0;
        unsigned completedCpu = 0;
        for (unsigned slot = 0; slot < plan.plannedCount && slot < 8; ++slot) {
            if (plan.isCpuSlot[slot]) {
                completedCpu += plan.slotLayerExecs[slot];
            } else if (plan.slotDispatchesCompleted[slot] > 0 &&
                       plan.slotLayersCompleted[slot] > 0 &&
                       plan.slotWeightBytesActual[slot] > 0) {
                completedGpu += plan.slotLayersCompleted[slot];
            }
        }
        // A CPU forwardLayer call, a queued GPU dispatch or an empty GPU
        // weight allocation cannot be reported as witnessed GPU execution.
        fprintf(o, "DEEP2_REAL_GPU_LAYER_EXEC=%u\n",
                completedGpu > 0 ? 1u : 0u);
        fprintf(o, "DEEP2_CPU_LAYER_EXEC=%u\n", completedCpu);
        bool fullGpuCoverage = plan.active && plan.numLayers > 0 &&
            plan.numLayers <= 256 && plan.layersExecuted == plan.numLayers;
        for (unsigned layer = 0; fullGpuCoverage && layer < plan.numLayers; ++layer) {
            const int slot = Deep2MultiGpu_SlotForLayer(plan, layer);
            if (!plan.layerExecuted[layer] || slot < 0 || plan.isCpuSlot[slot] ||
                plan.slotDispatchesCompleted[slot] == 0 ||
                plan.slotWeightBytesActual[slot] == 0 ||
                plan.slotLayersCompleted[slot] < plan.slotLayerExecs[slot]) {
                fullGpuCoverage = false;
            }
        }
        fprintf(o, "DEEP2_REAL_GPU_LAYER_COVERAGE=%u\n",
                fullGpuCoverage ? 1u : 0u);
        fprintf(o, "DEEP2_PLAN_LAYER_COVERAGE=%u\n",
                (plan.active && plan.numLayers > 0 &&
                 plan.layersExecuted == plan.numLayers) ? 1u : 0u);
        fprintf(o, "DEEP2_PLAN_DEVICE_COUNT=%u\n", plan.plannedCount);
        fprintf(o, "DEEP2_PLAN_NUM_LAYERS=%u\n", plan.numLayers);
        for (unsigned s = 0; s < plan.plannedCount && s < 8; ++s) {
            fprintf(o, "DEEP2_PLAN_SLOT_%u_STABLE_ID=%s\n", s, plan.stableId[s]);
            fprintf(o, "DEEP2_PLAN_SLOT_%u_NAME=%s\n", s, plan.name[s]);
            fprintf(o, "DEEP2_PLAN_SLOT_%u_KIND=%s\n", s, plan.isCpuSlot[s] ? "CPU" : "GPU");
            fprintf(o, "DEEP2_PLAN_SLOT_%u_LAYER_RANGE=%u-%u\n",
                    s, plan.rangeLo[s], plan.rangeHi[s]);
            fprintf(o, "DEEP2_PLAN_SLOT_%u_LAYER_EXECS=%u\n", s, plan.slotLayerExecs[s]);
            fprintf(o, "DEEP2_PLAN_SLOT_%u_SCORE=%u\n", s, plan.score[s]);
        }
        for (unsigned L = 0; L < plan.numLayers && L < 256; ++L) {
            const int slot = plan.layerDevice[L];
            fprintf(o, "DEEP2_LAYER_%u_DEVICE=%s\n", L,
                    (slot >= 0 && slot < (int)plan.plannedCount) ? plan.stableId[slot] : "NONE");
            fprintf(o, "DEEP2_LAYER_%u_EXECUTED=%u\n", L, plan.layerExecuted[L] ? 1u : 0u);
        }
    };
    emit(stdout);
    if (f && f != stdout) emit(f);
}

} // namespace Deep2
