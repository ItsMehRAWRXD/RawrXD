#pragma once
#ifndef RAWRXD_BEACONISM_RESIDENCY_ABI_H
#define RAWRXD_BEACONISM_RESIDENCY_ABI_H

#include <cstdint>
#include <cstddef>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
   Beaconism Residency — C ABI Wrapper for ResidencyScheduler
   Exposed so pure-MASM code can drive admission / eviction / retention
   without linking C++ directly.
   ============================================================================ */

/* Opaque handle to a ResidencyScheduler instance. */
typedef struct BeaconismScheduler BeaconismScheduler;

/* Create a scheduler. Returns NULL on allocation failure. */
BeaconismScheduler* beaconism_scheduler_create(void);

/* Destroy a scheduler and all resident entries. Safe to call with NULL. */
void beaconism_scheduler_destroy(BeaconismScheduler* sched);

/* Configure host RAM budget (bytes). Returns false if budget < currently used. */
int beaconism_configure_host_budget(BeaconismScheduler* sched, size_t bytes);

/* Configure device VRAM budget (bytes). Returns false on invalid device or budget < used. */
int beaconism_configure_device_budget(BeaconismScheduler* sched, int device, size_t bytes);

/* Add a managed device. Returns 0 on success, -1 on failure. */
int beaconism_add_device(BeaconismScheduler* sched, const char* name, size_t vramBytes, size_t ramBytes);

/* Admit/reserve `bytes` for block (packageId, recordIndex).
   Returns device index (>=0) or -1 for host RAM, or -2 on admission failure.
   If generationOut is non-null, writes the assigned generation. */
int beaconism_admit(BeaconismScheduler* sched,
                    uint64_t packageId,
                    uint64_t recordIndex,
                    size_t bytes,
                    int preferredDevice,
                    uint64_t* generationOut);

/* Admit on exact device (no fallback). */
int beaconism_admit_exact_device(BeaconismScheduler* sched,
                                 uint64_t packageId,
                                 uint64_t recordIndex,
                                 size_t bytes,
                                 int device,
                                 uint64_t* generationOut);

/* Retain (increment refcount) an existing resident block. Returns 1 on success. */
int beaconism_retain(BeaconismScheduler* sched, uint64_t packageId, uint64_t recordIndex);

/* Release (decrement refcount) a resident block; may evict under budget pressure. */
void beaconism_release(BeaconismScheduler* sched, uint64_t packageId, uint64_t recordIndex);

/* Mark a block's GPU transfer/dispatch as pending (p=1) or complete (p=0).
   Pending blocks are never reclaimed. Returns 1 on success. */
int beaconism_set_pending(BeaconismScheduler* sched, uint64_t packageId, uint64_t recordIndex, int pending);

/* Mark GPU completion for a block: clears pending, enforces budgets. */
void beaconism_complete(BeaconismScheduler* sched, uint64_t packageId, uint64_t recordIndex);

/* Retire a block with generation-qualified proof.
   physicalRetired must be true; generation must match the entry's generation.
   Returns 1 on successful retirement, 0 otherwise. */
int beaconism_retire_generation(BeaconismScheduler* sched,
                                uint64_t packageId,
                                uint64_t recordIndex,
                                uint64_t generation,
                                uint64_t elapsedEpochs,
                                int physicalRetired);

/* Record an access to block (packageId, recordIndex) for predictive prefetch.
   Returns predicted next recordIndex (0 = no prediction, bounded to stride <= 16). */
uint64_t beaconism_record_access(BeaconismScheduler* sched,
                                 uint64_t packageId,
                                 uint64_t recordIndex);

/* Query heartbeat strength: 0 = cold, max = hot/pinned.
   Returns strength after subtracting elapsedEpochs from hits. */
uint64_t beaconism_heartbeat_strength(BeaconismScheduler* sched,
                                       uint64_t packageId,
                                       uint64_t recordIndex,
                                       uint64_t elapsedEpochs);

/* Evaluate a demand signal for a block.
   Returns: 0=Dormant, 1=Retain, 2=Resolve, 3=Backpressure, 4=Quarantined */
int beaconism_evaluate_demand(BeaconismScheduler* sched,
                              uint64_t packageId,
                              uint64_t recordIndex,
                              int signal); /* 0=Inverse, 1=Predictive, 2=Mandatory */

/* Get eviction candidates (LRU-ordered, refcount==0, !pending, epochs>=hits).
   Writes up to `limit` {packageId, recordIndex, generation} entries to out.
   Returns number of candidates written. */
typedef struct {
    uint64_t packageId;
    uint64_t recordIndex;
    uint64_t generation;
} BeaconismRetiredFragment;

size_t beaconism_retirement_candidates(BeaconismScheduler* sched,
                                        uint64_t packageId,
                                        uint64_t first,
                                        uint64_t count,
                                        uint64_t elapsedEpochs,
                                        size_t limit,
                                        BeaconismRetiredFragment* out);

/* Aggregate accounting snapshot. */
typedef struct {
    size_t blocks;
    size_t hostBytes;
    size_t deviceBytes[16];     /* max 16 devices */
    uint64_t retainedConsumers;
    size_t pendingBlocks;
    size_t quarantinedDevices;
    int reconciled;
} BeaconismAccountingSnapshot;

int beaconism_accounting_snapshot(BeaconismScheduler* sched,
                                   BeaconismAccountingSnapshot* out);

/* Total resident bytes across all devices. */
size_t beaconism_resident_bytes(BeaconismScheduler* sched);

/* Total eviction count. */
uint64_t beaconism_evictions(BeaconismScheduler* sched);

/* Quarantine a device. */
void beaconism_quarantine_device(BeaconismScheduler* sched, int device);

/* Perform a Beaconism-driven eviction step: inspect up to `budget` buckets,
   retire zero-heat / zero-refcount entries. Returns number evicted.
   This is the MASM-facing entry point wired to GenesisIdx_EvictBeaconStep. */
int beaconism_evict_step(BeaconismScheduler* sched, uint32_t budget);

/* Get host resident bytes. */
size_t beaconism_host_resident_bytes(BeaconismScheduler* sched);

/* Get device resident bytes. */
int beaconism_device_resident_bytes(BeaconismScheduler* sched, int device, size_t* bytes);

/* Enable/disable memoryless access tracking (clears speculative history). */
void beaconism_set_memoryless_tracking(BeaconismScheduler* sched, int enabled);

#ifdef __cplusplus
} // extern "C"
#endif

#endif /* RAWRXD_BEACONISM_RESIDENCY_ABI_H */
