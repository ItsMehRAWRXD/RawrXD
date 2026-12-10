#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DECODA_PRECISION_API_VERSION 1u

enum {
    DECODA_REQ_OUTLIERS_AVAILABLE = 1u << 0,
    DECODA_REQ_EXACT_AVAILABLE    = 1u << 1,
    DECODA_REQ_REQUIRE_CERTIFIED  = 1u << 2,
    /* Compatibility/advisory bit only. The stateless C selector never treats
       this caller assertion as commit authority; exact commits require the
       stateful PrecisionSession API. */
    DECODA_REQ_EXACT_EXECUTED     = 1u << 3
};

enum {
    DECODA_PLAN_USE_OUTLIERS = 1u << 0,
    DECODA_PLAN_USE_EXACT    = 1u << 1,
    DECODA_PLAN_COMMIT       = 1u << 2
};

typedef struct DecodaPrecisionRequest {
    uint32_t api_version;
    uint32_t flags;
    double requested_quality;      /* synthetic 0..1 default policy input */
    double observed_margin;        /* current L1-L2 */
    double certified_epsilon;      /* valid only if supplied by a real certifier */
    uint32_t current_planes;
    uint32_t available_planes;
} DecodaPrecisionRequest;

typedef struct DecodaPrecisionPlan {
    uint32_t api_version;
    uint32_t flags;
    uint32_t residual_planes;
    uint32_t reserved;
} DecodaPrecisionPlan;

/*
 * Real precision-on-demand selector.
 * It does NOT claim model quality. It chooses the next physical fidelity state.
 * Return 1 on valid request, 0 on invalid input. On every failure, `plan` is
 * zeroed first so stale COMMIT bits cannot survive a rejected request.
 * DECODA_PLAN_COMMIT is granted only from certified bound evidence here; exact
 * execution commits require the stateful C++ PrecisionSession contract.
 */
uint64_t Decoda_SelectPrecision(const DecodaPrecisionRequest* request,
                                DecodaPrecisionPlan* plan);

#ifdef __cplusplus
}
#endif
