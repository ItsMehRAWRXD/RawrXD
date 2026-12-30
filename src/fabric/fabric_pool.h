#pragma once
// C ABI for the MASM worker pool (fabric_pool.asm).
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Pool statuses. A job's own nonzero result is returned unchanged.
enum {
    FABRIC_POOL_OK = 0,
    FABRIC_POOL_CANCELLED = 0x7F000001,
    FABRIC_POOL_BUSY = 0x7F000002,
    FABRIC_POOL_INVALID = 0x7F000003,
    FABRIC_POOL_OOM = 0x7F000004,
    FABRIC_POOL_THREADS = 0x7F000005
};

// Processes [begin, end). worker is 0 on the calling thread and 1..n on
// pool threads. A nonzero result fails the run.
typedef int (*FabricPoolFn)(void* ctx, uint64_t begin, uint64_t end, uint32_t worker);

typedef struct FabricPool FabricPool;

typedef struct FabricPoolStats {
    uint32_t threads, workers;
    uint64_t runs, parallel_runs, chunks, worker_chunks, failures, cancellations, last_chunk;
} FabricPoolStats;

// threads includes the calling thread. 0 uses the active processor count.
FabricPool* FabricPoolCreate(uint32_t threads, int* error);
// Refuses with FABRIC_POOL_BUSY while a run is active.
int FabricPoolDestroy(FabricPool* pool);
// Returns after every started chunk has finished. On failure or cancellation
// no further chunks start. Concurrent or reentrant runs get FABRIC_POOL_BUSY.
int FabricPoolRun(FabricPool* pool, uint64_t count, FabricPoolFn fn, void* ctx);
// Safe from any thread. Stays in effect until FabricPoolClearCancel.
void FabricPoolCancel(FabricPool* pool);
void FabricPoolClearCancel(FabricPool* pool);
int FabricPoolCancelled(const FabricPool* pool);
void FabricPoolGetStats(const FabricPool* pool, FabricPoolStats* stats);

#ifdef __cplusplus
}
static_assert(sizeof(FabricPoolStats) == 64);
#endif
