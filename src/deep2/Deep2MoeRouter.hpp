#pragma once

#include "Deep2Quantization.hpp"
#include "Deep2MoeRoutePlan.hpp"
#include <cstdint>
#include <stdexcept>
#include <vector>

// Legacy prototype. The original implementation picked experts 4 and 12
// regardless of token contents, and Deep2MatrixWrapper consumed packed
// activation bytes from expert weights rather than tokenActivations. That path
// cannot establish model-specific MoE numerical correctness.
class Deep2MoeRouter {
public:
    struct ExpertConfig {
        uint32_t totalExperts = 64;
        uint32_t topK = 2;
        uint32_t hiddenDimension = 8192;
    };

    // Real gate logits must come from the model's router projection. This
    // selection helper validates scores and provides stable top-K/weights;
    // it is NOT a substitute for expert execution or Vulkan parity.
    static std::vector<Deep2::Moe::SelectedExpert> SelectExperts(
        const float* modelRouterLogits, const ExpertConfig& cfg) {
        return Deep2::Moe::SelectExpertsFromScores(
            modelRouterLogits, cfg.totalExperts, cfg.topK);
    }

    // Backward-compatible signature retained to allow explicit detection of
    // unsupported callers. No router weights or model-derived gating scores
    // are passed through this ABI. A fabricated "successful" expert result
    // would be a false inference certification, so block it completely.
    [[noreturn]] static void RouteTokenMoE(
        const float* tokenActivations,
        const Deep2Quantization::QuantizedBlock512* expertWeights,
        float* outActivations,
        const ExpertConfig& cfg)
    {
        (void)tokenActivations;
        (void)expertWeights;
        (void)outActivations;
        (void)cfg;
        throw std::logic_error(
            "DEEP2_MOE_UNSUPPORTED: legacy routing has no model gate projection "
            "or token-conditioned expert GEMV; use a validated native MoE backend");
    }
};
