#pragma once
// C ABI for the MASM DeepSeek/Kimi runtime (fabric_runtime.asm).
#include <stdint.h>

#include "fabric_model.h"

#ifdef __cplusplus
extern "C" {
#endif

enum {
    FABRIC_RT_OK = 0,
    FABRIC_RT_ARCH = 1,
    FABRIC_RT_CONFIG = 2,
    FABRIC_RT_MISSING = 3,
    FABRIC_RT_SHAPE = 4,
    FABRIC_RT_WINDOW = 5,
    FABRIC_RT_BUDGET = 6,
    FABRIC_RT_OOM = 7,
    FABRIC_RT_CONTEXT = 8,
    FABRIC_RT_TOKEN = 9,
    FABRIC_RT_LEASE = 10,
    FABRIC_RT_ROUTE = 11,
    FABRIC_RT_NONFINITE = 12,
    FABRIC_RT_CANCELLED = 13,
    FABRIC_RT_THREADS = 14,
    FABRIC_RT_WORKER = 15
};

enum { FABRIC_TRACE_FFN_INP = 0, FABRIC_TRACE_L_OUT = 1, FABRIC_TRACE_TOPK = 2, FABRIC_TRACE_WEIGHTS = 3,
       FABRIC_TRACE_RESULT_NORM = 4 };

typedef int (*FabricLayerFn)(void* ctx, uint32_t layer, uint32_t layers);
typedef void (*FabricTraceFn)(void* ctx, uint32_t kind, uint32_t layer, const void* data, uint64_t bytes);

typedef struct FabricRuntimeState {
    uint32_t pos, error, error_layer, active_leases;
    uint64_t weight_bytes, leases, releases, peak_pinned_bytes;
    double lease_seconds, fault_seconds;
    uint64_t peak_activation_bytes, kv_bytes, layers_run, forwards;
    const FabricTensor* error_tensor;
    uint64_t parallel_runs, worker_chunks;
} FabricRuntimeState;

typedef struct FabricRuntimeOptions {
    uint32_t threads, max_context;
    uint64_t window_bytes;
    uint32_t layer_limit;
    int32_t group_routing;
} FabricRuntimeOptions;

enum {
    FABRIC_L_ATTN_NORM, FABRIC_L_QA, FABRIC_L_QA_NORM, FABRIC_L_QB, FABRIC_L_KVA, FABRIC_L_KVA_NORM,
    FABRIC_L_KB, FABRIC_L_VB, FABRIC_L_KVB, FABRIC_L_WO, FABRIC_L_FFN_NORM, FABRIC_L_GATE, FABRIC_L_UP,
    FABRIC_L_DOWN, FABRIC_L_ROUTER, FABRIC_L_BIAS, FABRIC_L_GATE_EXPS, FABRIC_L_UP_EXPS, FABRIC_L_DOWN_EXPS,
    FABRIC_L_GATE_SH, FABRIC_L_UP_SH, FABRIC_L_DOWN_SH, FABRIC_L_COUNT
};

typedef struct FabricLayer {
    const FabricTensor* t[FABRIC_L_COUNT];
} FabricLayer;

typedef struct FabricRuntime {
    uint32_t n_layer, n_embd, n_head, n_ff, n_ff_exp, n_expert, n_used, n_dense;
    uint32_t n_shared, q_lora, kv_lora, rot, k_len, v_dim, vocab, nope;
    uint32_t n_group, n_group_used, route_norm, n_head_kv;
    float eps, route_scale, kq_scale, rope_mul;
    uint32_t max_context, layer_limit, threads, yarn;
    float rope_base, rope_factor, rope_orig, rope_log_mul;
    float rope_lo, rope_hi, mscale, reserved;
    uint64_t window_bytes, chunk_bytes;
    const float* rope_freq;
    const FabricLayer* layers;
    const FabricTensor* embd;
    const FabricTensor* out_norm;
    const FabricTensor* output;
    FabricStr architecture;
} FabricRuntime;

// Reads the deepseek2 configuration, builds the YaRN table and binds tensors.
// The model must outlive the runtime. On failure nothing stays allocated.
FabricRuntime* FabricRuntimeLoad(const FabricModel* model, uint32_t vocab, const FabricRuntimeOptions* opt,
                                 uint32_t* error);
void FabricRuntimeFree(FabricRuntime* rt);
// Evaluates count tokens after the current position. Writes vocab logits
// unless layer_limit stops early. Returns a FABRIC_RT_* code.
int FabricRuntimeForward(FabricRuntime* rt, const int32_t* tokens, uint64_t count, float* logits);
void FabricRuntimeReset(FabricRuntime* rt);
// Safe from any thread. Stops the active forward pass, or the next one.
// The request is consumed when a pass ends.
void FabricRuntimeCancel(FabricRuntime* rt);
int FabricRuntimeSetThreads(FabricRuntime* rt, uint32_t threads);
// on_layer returning 0 cancels the forward pass. trace may be null.
void FabricRuntimeSetHooks(FabricRuntime* rt, void* ctx, FabricLayerFn on_layer, FabricTraceFn trace);
const FabricRuntimeState* FabricRuntimeGetState(const FabricRuntime* rt);

#ifdef __cplusplus
}
static_assert(sizeof(FabricRuntimeOptions) == 24);
static_assert(sizeof(FabricLayer) == 176);
static_assert(sizeof(FabricRuntime) == 216);
static_assert(sizeof(FabricRuntimeState) == 120);
#endif
