#pragma once
#include <stdint.h>
#include <wchar.h>

// C ABI for the NU combiner MASM modules. Layouts match nu_combiner_contract.inc.
#ifdef __cplusplus
extern "C" {
#endif

enum {
    NU_STATUS_OK = 0,
    NU_STATUS_INVALID = 1,
    NU_STATUS_OOM = 2,
    NU_STATUS_IO = 3,
    NU_STATUS_UNMAPPED = 4,
    NU_STATUS_NOT_IMPLEMENTED = 5,
    NU_STATUS_BUSY = 6,
    NU_STATUS_CORRUPT = 9,
    NU_STATUS_AMBIGUOUS = 10,
    NU_STATUS_TABLE_FULL = 11
};

enum { NU_BACKEND_UNAVAILABLE = 0, NU_BACKEND_CPU_FABRIC = 1, NU_BACKEND_GPU_VULKAN = 2 };
enum { NU_ROUTE_FLAG_DEFAULT = 0, NU_ROUTE_FLAG_STRICT_GPU = 1 };

typedef struct NuResolveResult {
    uint32_t tensor_index, shard_slot, ggml_type, ndims;
    uint64_t file_offset, nbytes, logical_start;
    uint64_t dims[4];
    char name[56];
} NuResolveResult;

typedef struct NuRouteDecision {
    uint32_t backend, reason, max_chunk, shard_slot;
    uint64_t logical_start, length, est_chunks;
    uint32_t status, flags;
    uint64_t reserved[2];
} NuRouteDecision;

typedef struct NuDispatchReq {
    uint64_t req_id, logical_start, length;
    void* dst_buf;
    const NuRouteDecision* route;
    uint64_t flags;
    uint64_t reserved[2];
} NuDispatchReq;

typedef struct NuDispatchCompletion {
    uint64_t req_id;
    uint32_t status, backend;
    uint64_t bytes_read, chunks_done;
    uint8_t digest[32];
} NuDispatchCompletion;

typedef struct NuAggregateCtx {
    uint64_t total_reqs, ok_reqs, fail_reqs;
    uint32_t first_error, finalized;
    uint64_t total_bytes, hash;
    uint64_t reserved[2];
} NuAggregateCtx;

typedef struct NuAggregateReceipt {
    uint32_t version, status, total_reqs, ok_reqs, fail_reqs, reserved;
    uint64_t total_bytes;
    uint8_t digest[32];
} NuAggregateReceipt;

int NuCombinerInit(uint64_t view_budget_bytes, uint32_t max_tensors);
int NuCombinerShutdown(void);
int NuCombinerRegisterShardW(const wchar_t* path, uint32_t* slot_out, uint64_t* base_out);
uint32_t NuCombinerTensorCount(void);
int NuCombinerResolveTensorAt(uint32_t index, NuResolveResult* out);
int NuCombinerResolveTensorByName(const char* name, NuResolveResult* out);
int NuCombinerResolveTensorInShard(uint32_t slot, const char* name, NuResolveResult* out);
int NuCombinerResolveLogical(uint64_t logical, uint64_t length, uint32_t* slot_out, uint64_t* offset_out);
int NuCombinerRoute(uint64_t logical_start, uint64_t length, uint32_t preferred_backend, uint32_t flags,
                    NuRouteDecision* out);
int NuCombinerDispatch(const NuDispatchReq* req, NuDispatchCompletion* completion);
int NuCombinerAggregateBegin(NuAggregateCtx* ctx);
int NuCombinerAggregateAdd(NuAggregateCtx* ctx, const NuDispatchCompletion* completion, const void* payload);
int NuCombinerAggregateDispatch(NuAggregateCtx* ctx, const NuDispatchReq* req, NuDispatchCompletion* completion);
int NuCombinerAggregateFinish(NuAggregateCtx* ctx, NuAggregateReceipt* receipt);

#ifdef __cplusplus
}
static_assert(sizeof(NuResolveResult) == 128);
static_assert(sizeof(NuRouteDecision) == 64);
static_assert(sizeof(NuDispatchReq) == 64);
static_assert(sizeof(NuDispatchCompletion) == 64);
static_assert(sizeof(NuAggregateCtx) == 64);
static_assert(sizeof(NuAggregateReceipt) == 64);
#endif
