#ifndef HX_EXPERT_ABI_H
#define HX_EXPERT_ABI_H

/*
 * hx_expert_abi.h — HexMag Unified Expert Execution ABI
 *
 * Shared native execution fabric linking HexMag's numerical MoE to
 * REAP (backend ownership / inference scheduling), Deep2 (neural
 * computation), Genesis (cognitive reasoning), RAMF (persistent
 * knowledge), and the native compiler (constructive capabilities).
 *
 * All structures are tightly packed/8-byte aligned with static size
 * assertions so the layout is identical across MASM, MSVC, and C.
 *
 * Zero CRT, no third-party runtime dependencies. Caller-owned buffers
 * and execution workspace; HexMag never allocates.
 */

#include <stdint.h>

#if defined(_MSC_VER)
#   define HX_EXTERN_C extern "C"
#   define HX_ALIGN8 __declspec(align(8))
#else
#   define HX_EXTERN_C extern "C"
#   define HX_ALIGN8 __attribute__((aligned(8)))
#endif

/*------------------------------------------------------------------------------
 * Expert kind — distinguishes how an expert is executed.
 *----------------------------------------------------------------------------*/
typedef enum HXExpertKind : uint32_t {
    HX_EXPERT_KIND_NUMERICAL = 0,   /* Deep2 / REAP neural tensor expert      */
    HX_EXPERT_KIND_COGNITIVE = 1,   /* Genesis learned skill / reasoning      */
    HX_EXPERT_KIND_CONSTRUCTIVE = 2,/* Compiler / synthesis procedure         */
    HX_EXPERT_KIND_HYBRID = 3,      /* composed numerical + cognitive         */
} HXExpertKind;

/*------------------------------------------------------------------------------
 * HXPick — a single routing selection (top-K result).
 * static_assert(sizeof(HXPick) == 8)
 *----------------------------------------------------------------------------*/
typedef struct HXPick {
    uint32_t id;      /* expert index selected                */
    float    weight;  /* normalized routing weight (softmax)  */
} HXPick;

/*------------------------------------------------------------------------------
 * HXJob — a complete sparse forward request.
 * static_assert(sizeof(HXJob) == 64)
 *----------------------------------------------------------------------------*/
typedef struct HXJob {
    const float* scores;              /* routing scores per expert            */
    const float* const* experts;      /* array of expert weight pointers      */
    const float* input;               /* input activation vector              */
    float* output;                    /* output activation vector             */
    float* scratch;                   /* caller workspace (>= output_dim)     */
    HXPick* picks;                    /* routing picks (>= top_k)             */
    uint32_t expert_count;            /* total experts                        */
    uint32_t top_k;                   /* experts to select                    */
    uint32_t input_dim;               /* input vector dimension               */
    uint32_t output_dim;              /* output vector dimension              */
} HXJob;

/*------------------------------------------------------------------------------
 * HX_EXPERT — universal expert descriptor registered with HexMag fabric.
 *
 * A native neural expert, a Genesis learned skill, or a compiler procedure
 * all register through the same descriptor. Procedure pointers are the
 * invocation surface; the fabric supplies scheduling, residency, and
 * accounting.
 *----------------------------------------------------------------------------*/
typedef struct HX_ALIGN8 HX_EXPERT {
    uint64_t ExpertId;            /* stable expert identity               */
    uint64_t Generation;          /* expert generation pin (concurrency)  */
    uint64_t CapabilityMask;      /* capability bits for routing          */
    uint32_t ExpertKind;          /* HXExpertKind                         */
    uint32_t Flags;               /* reserved / policy flags              */
    void*    Context;             /* expert-owned context blob            */

    /* Invocation surface                                                 */
    int  (*ScoreProc)(const float* input, uint32_t input_dim,
                      float* scores, uint32_t expert_count, void* ctx);
    int  (*ExecuteProc)(const HXJob* job, void* ctx);
    int  (*VerifyProc)(const float* output, const float* reference,
                       uint32_t dim, void* ctx);
    int  (*SerializeProc)(void* ctx, void* sink, uint64_t* bytes);
    int  (*RestoreProc)(void* ctx, const void* source, uint64_t bytes);
    void (*ReleaseProc)(void* ctx);

    uint64_t ProvenanceId;        /* trace conclusion to evidence source  */
    uint64_t ExecutionBudget;     /* cycles / microseconds permitted      */
} HX_EXPERT;

/*------------------------------------------------------------------------------
 * HexMag fabric entry points (implemented in hexmag_moe.asm).
 *----------------------------------------------------------------------------*/
HX_EXTERN_C int hx_route(const float* scores, uint32_t expert_count,
                         uint32_t top_k, HXPick* picks);

HX_EXTERN_C float hx_exp(float x);

HX_EXTERN_C void hx_dense(float* output, const float* input,
                          const float* weights, uint32_t input_dim,
                          uint32_t output_dim);

HX_EXTERN_C void hx_mix(float* output, const float* expert_output,
                        uint32_t dimension, float weight);

HX_EXTERN_C int hx_forward(const HXJob* job);

HX_EXTERN_C void hx_project(float* out_scores, const float* input,
                            const float* router_weights,
                            uint32_t input_dim, uint32_t expert_count);

HX_EXTERN_C void hx_swiglu(float* output, const float* x, uint32_t dim);

/*------------------------------------------------------------------------------
 * HexMag_Execute — unified orchestration contract (proposed procedure,
 * implemented by composing the primitives above).
 *
 *   HexMag_Execute(request)
 *   {
 *       ValidateRequest();
 *       AcquireExpertGeneration();
 *       ProjectRouterScores();
 *       SelectTopKExperts();
 *       NormalizeRoutingWeights();
 *       ResolveExpertResidency();
 *       DispatchSelectedExperts();
 *       AwaitExpertCompletion();
 *       AggregateExpertOutputs();
 *       ValidateResult();
 *       ReleaseExpertGeneration();
 *       PublishResult();
 *   }
 *----------------------------------------------------------------------------*/

#ifdef __cplusplus
static_assert(sizeof(HXPick) == 8,  "HXPick must be 8 bytes");
static_assert(sizeof(HXJob) == 64,  "HXJob must be 64 bytes");
static_assert(sizeof(HX_EXPERT) == 104, "HX_EXPERT must be 104 bytes");
#endif

#endif /* HX_EXPERT_ABI_H */
