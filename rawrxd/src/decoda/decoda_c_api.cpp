#include "decoda/decoda_c_api.h"

#include <algorithm>
#include <cmath>

extern "C" uint64_t Decoda_SelectPrecision(const DecodaPrecisionRequest* r,
                                             DecodaPrecisionPlan* p) {
    if (!p) return 0;
    *p = {}; // fail closed: invalid requests can never expose a stale prior COMMIT
    if (!r || r->api_version != DECODA_PRECISION_API_VERSION)
        return 0;
    if (!std::isfinite(r->requested_quality) ||
        !std::isfinite(r->observed_margin) ||
        !std::isfinite(r->certified_epsilon) ||
        r->observed_margin < 0.0 ||
        r->certified_epsilon < 0.0)
        return 0;

    p->api_version = DECODA_PRECISION_API_VERSION;

    const double q = std::max(0.0, std::min(1.0, r->requested_quality));
    uint32_t desired = 0;

    if (q >= 0.15 && (r->flags & DECODA_REQ_OUTLIERS_AVAILABLE))
        p->flags |= DECODA_PLAN_USE_OUTLIERS;

    if (q >= 0.30 && r->available_planes) {
        const double x = (q - 0.30) / 0.70;
        desired = static_cast<uint32_t>(
            std::ceil(std::max(0.0, std::min(1.0, x)) * r->available_planes));
        desired = std::min(desired, r->available_planes);
    }

    // Never move backwards relative to current execution.
    desired = std::max(desired, std::min(r->current_planes, r->available_planes));
    p->residual_planes = desired;

    const bool certified_now =
        (r->observed_margin > 2.0 * r->certified_epsilon);

    // The stateless C selector cannot prove that an exact-authority forward
    // actually occurred. DECODA_REQ_EXACT_EXECUTED is therefore advisory only
    // and MUST NOT grant commit authority. Exact commits are structurally
    // enforced by PrecisionSession::observeExactLogits().
    if ((r->flags & DECODA_REQ_EXACT_EXECUTED) &&
        (r->flags & DECODA_REQ_EXACT_AVAILABLE)) {
        p->flags |= DECODA_PLAN_USE_EXACT;
        p->residual_planes = r->available_planes;
    }

    if ((r->flags & DECODA_REQ_REQUIRE_CERTIFIED) && !certified_now) {
        p->flags |= DECODA_PLAN_USE_OUTLIERS;
        if (p->residual_planes < r->available_planes) {
            ++p->residual_planes; // caller re-runs and supplies a new real epsilon
            return 1;
        }
        if (r->flags & DECODA_REQ_EXACT_AVAILABLE) {
            p->flags |= DECODA_PLAN_USE_EXACT;
            return 1;
        }
        return 1; // no false commit
    }

    if ((r->flags & DECODA_REQ_REQUIRE_CERTIFIED) && certified_now)
        p->flags |= DECODA_PLAN_COMMIT;

    if (q >= 1.0 && (r->flags & DECODA_REQ_EXACT_AVAILABLE)) {
        p->flags |= DECODA_PLAN_USE_EXACT;
        // Selecting exact is never a C-ABI commit. The stateless request cannot
        // authenticate execution history; use PrecisionSession for exact commit.
        p->flags &= ~DECODA_PLAN_COMMIT;
    }

    return 1;
}
