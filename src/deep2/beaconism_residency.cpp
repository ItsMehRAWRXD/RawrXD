// ============================================================================
// beaconism_residency.cpp — C ABI wrapper over Deep2::Beaconism::ResidencyScheduler
// Implements the extern "C" entry points declared in beaconism_residency_abi.h
// so pure-MASM code (genesis_beaconism_bridge.asm) can drive admission /
// eviction / retention without linking C++ directly.
// Build: cl /nologo /c /W3 /WX /EHsc /std:c++17 /I src beaconism_residency.cpp
// ============================================================================

#include "beaconism_residency_abi.h"
#include "BeaconismResidency.h"

#include <cstdint>
#include <cstddef>
#include <vector>
#include <algorithm>

namespace {

using Deep2::Beaconism::ResidencyScheduler;
using Deep2::Beaconism::BlockId;

inline ResidencyScheduler* as_scheduler(BeaconismScheduler* sched) {
    return reinterpret_cast<ResidencyScheduler*>(sched);
}

inline BlockId make_block_id(uint64_t packageId, uint64_t recordIndex) {
    BlockId id;
    id.packageId = packageId;
    id.recordIndex = recordIndex;
    return id;
}

} // namespace

// ----------------------------------------------------------------------------
// Lifecycle
// ----------------------------------------------------------------------------

BeaconismScheduler* beaconism_scheduler_create(void) {
    return reinterpret_cast<BeaconismScheduler*>(new (std::nothrow) ResidencyScheduler());
}

void beaconism_scheduler_destroy(BeaconismScheduler* sched) {
    if (sched) delete as_scheduler(sched);
}

// ----------------------------------------------------------------------------
// Budgets
// ----------------------------------------------------------------------------

int beaconism_configure_host_budget(BeaconismScheduler* sched, size_t bytes) {
    if (!sched) return 0;
    return as_scheduler(sched)->configureHostBudget(bytes) ? 1 : 0;
}

int beaconism_configure_device_budget(BeaconismScheduler* sched, int device, size_t bytes) {
    if (!sched) return 0;
    return as_scheduler(sched)->configureDeviceBudget(device, bytes) ? 1 : 0;
}

int beaconism_add_device(BeaconismScheduler* sched, const char* name, size_t vramBytes, size_t ramBytes) {
    if (!sched || !name) return -1;
    as_scheduler(sched)->addDevice(name, vramBytes, ramBytes);
    return 0;
}

// ----------------------------------------------------------------------------
// Admission / leases
// ----------------------------------------------------------------------------

int beaconism_admit(BeaconismScheduler* sched,
                    uint64_t packageId,
                    uint64_t recordIndex,
                    size_t bytes,
                    int preferredDevice,
                    uint64_t* generationOut) {
    if (!sched) return -2;
    return as_scheduler(sched)->admit(make_block_id(packageId, recordIndex),
                                      bytes, preferredDevice, generationOut);
}

int beaconism_admit_exact_device(BeaconismScheduler* sched,
                                 uint64_t packageId,
                                 uint64_t recordIndex,
                                 size_t bytes,
                                 int device,
                                 uint64_t* generationOut) {
    if (!sched) return -2;
    return as_scheduler(sched)->admitExactDevice(make_block_id(packageId, recordIndex),
                                                 bytes, device, generationOut);
}

int beaconism_retain(BeaconismScheduler* sched, uint64_t packageId, uint64_t recordIndex) {
    if (!sched) return 0;
    return as_scheduler(sched)->retain(make_block_id(packageId, recordIndex)) ? 1 : 0;
}

void beaconism_release(BeaconismScheduler* sched, uint64_t packageId, uint64_t recordIndex) {
    if (!sched) return;
    as_scheduler(sched)->release(make_block_id(packageId, recordIndex));
}

// ----------------------------------------------------------------------------
// Pending / completion
// ----------------------------------------------------------------------------

int beaconism_set_pending(BeaconismScheduler* sched,
                          uint64_t packageId,
                          uint64_t recordIndex,
                          int pending) {
    if (!sched) return 0;
    return as_scheduler(sched)->setPending(make_block_id(packageId, recordIndex),
                                           pending != 0) ? 1 : 0;
}

void beaconism_complete(BeaconismScheduler* sched,
                        uint64_t packageId,
                        uint64_t recordIndex) {
    if (!sched) return;
    as_scheduler(sched)->complete(make_block_id(packageId, recordIndex));
}

// ----------------------------------------------------------------------------
// Generation-qualified retirement
// ----------------------------------------------------------------------------

int beaconism_retire_generation(BeaconismScheduler* sched,
                                uint64_t packageId,
                                uint64_t recordIndex,
                                uint64_t generation,
                                uint64_t elapsedEpochs,
                                int physicalRetired) {
    if (!sched || !physicalRetired || generation == 0) return 0;
    return as_scheduler(sched)->retireDecayedGeneration(
               make_block_id(packageId, recordIndex),
               generation, elapsedEpochs, physicalRetired != 0) ? 1 : 0;
}

// ----------------------------------------------------------------------------
// Access tracking / demand
// ----------------------------------------------------------------------------

uint64_t beaconism_record_access(BeaconismScheduler* sched,
                                 uint64_t packageId,
                                 uint64_t recordIndex) {
    if (!sched) return 0;
    return as_scheduler(sched)->recordAccess(make_block_id(packageId, recordIndex));
}

uint64_t beaconism_heartbeat_strength(BeaconismScheduler* sched,
                                      uint64_t packageId,
                                      uint64_t recordIndex,
                                      uint64_t elapsedEpochs) {
    if (!sched) return 0;
    return as_scheduler(sched)->heartbeatStrength(make_block_id(packageId, recordIndex),
                                                  elapsedEpochs);
}

int beaconism_evaluate_demand(BeaconismScheduler* sched,
                              uint64_t packageId,
                              uint64_t recordIndex,
                              int signal) {
    if (!sched) return 0;
    ResidencyScheduler::DemandSignal sig = static_cast<ResidencyScheduler::DemandSignal>(signal & 0xFF);
    ResidencyScheduler::DemandAction action = as_scheduler(sched)->evaluateDemand(make_block_id(packageId, recordIndex), sig);
    return static_cast<int>(action);
}

// ----------------------------------------------------------------------------
// Eviction candidates
// ----------------------------------------------------------------------------

size_t beaconism_retirement_candidates(BeaconismScheduler* sched,
                                       uint64_t packageId,
                                       uint64_t first,
                                       uint64_t count,
                                       uint64_t elapsedEpochs,
                                       size_t limit,
                                       BeaconismRetiredFragment* out) {
    if (!sched || !out || limit == 0) return 0;
    auto candidates = as_scheduler(sched)->retirementCandidates(packageId, first, count,
                                                                elapsedEpochs, limit);
    size_t written = 0;
    for (const auto& frag : candidates) {
        if (written >= limit) break;
        out[written].packageId = frag.id.packageId;
        out[written].recordIndex = frag.id.recordIndex;
        out[written].generation = frag.generation;
        ++written;
    }
    return written;
}

// ----------------------------------------------------------------------------
// Accounting
// ----------------------------------------------------------------------------

int beaconism_accounting_snapshot(BeaconismScheduler* sched,
                                  BeaconismAccountingSnapshot* out) {
    if (!sched || !out) return 0;
    auto snap = as_scheduler(sched)->accountingSnapshot();
    out->blocks = snap.blocks;
    out->hostBytes = snap.hostBytes;
    out->retainedConsumers = snap.retainedConsumers;
    out->pendingBlocks = snap.pendingBlocks;
    out->quarantinedDevices = snap.quarantinedDevices;
    out->reconciled = snap.reconciled ? 1 : 0;
    for (size_t i = 0; i < 16; ++i) {
        out->deviceBytes[i] = (i < snap.deviceBytes.size()) ? snap.deviceBytes[i] : 0;
    }
    return 1;
}

size_t beaconism_resident_bytes(BeaconismScheduler* sched) {
    if (!sched) return 0;
    return as_scheduler(sched)->residentBytes();
}

uint64_t beaconism_evictions(BeaconismScheduler* sched) {
    if (!sched) return 0;
    return as_scheduler(sched)->evictions();
}

// ----------------------------------------------------------------------------
// Device quarantine / eviction step
// ----------------------------------------------------------------------------

void beaconism_quarantine_device(BeaconismScheduler* sched, int device) {
    if (!sched) return;
    as_scheduler(sched)->quarantine(device);
}

int beaconism_evict_step(BeaconismScheduler* sched, uint32_t budget) {
    if (!sched || budget == 0) return 0;
    auto rs = as_scheduler(sched);
    // Inspect up to `budget` idle retirement candidates and retire them.
    auto candidates = rs->retirementCandidates(0, 0, UINT64_MAX, 0, budget);
    int evicted = 0;
    for (const auto& frag : candidates) {
        if (rs->retireGeneration(frag.id, frag.generation)) ++evicted;
    }
    return evicted;
}

// ----------------------------------------------------------------------------
// Per-device / host bytes
// ----------------------------------------------------------------------------

size_t beaconism_host_resident_bytes(BeaconismScheduler* sched) {
    if (!sched) return 0;
    return as_scheduler(sched)->hostResidentBytes();
}

int beaconism_device_resident_bytes(BeaconismScheduler* sched, int device, size_t* bytes) {
    if (!sched || !bytes) return 0;
    return as_scheduler(sched)->deviceResidentBytes(device, *bytes) ? 1 : 0;
}

// ----------------------------------------------------------------------------
// Memoryless tracking
// ----------------------------------------------------------------------------

void beaconism_set_memoryless_tracking(BeaconismScheduler* sched, int enabled) {
    if (!sched) return;
    as_scheduler(sched)->setMemorylessAccessTracking(enabled != 0);
}
