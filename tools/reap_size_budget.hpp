// reap_size_budget.hpp — REAP A2: output-size accounting + explicit eligibility
// rejection. Pure functions, CPU-only, no GGUF/GPU deps.
//
// Enforces an actual materialized-artifact size budget and REFUSES unsupported
// transforms (dense models with no experts, non-positive geometry) instead of
// emitting an unusable artifact. The 16 GB target is a required ceiling, never a
// demonstrated-achievable claim.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace reap_budget {

struct ModelGeometry {
    std::string arch;
    bool has_experts = false;     // MoE only
    uint64_t expert_count = 0;
    uint64_t expert_tensor_bytes = 0;  // bytes of all expert weight tensors
    uint64_t shared_tensor_bytes = 0;  // non-expert weights (attention, embed, norms)
    uint64_t metadata_bytes = 0;       // header + tensor directory + alignment pad
};

struct BudgetResult {
    bool eligible = false;
    std::string reject_reason;       // explicit, non-empty when !eligible
    uint64_t estimated_output_bytes = 0;
    double reduction_ratio = 0.0;    // original / estimated (0 if not computable)
    bool within_budget = false;
};

// Estimate materialized output size after retaining `retained_experts` of
// `expert_count` experts (adaptive selection). Fails closed on bad geometry.
inline BudgetResult account(const ModelGeometry& g, uint64_t retained_experts,
                            uint64_t budget_bytes) {
    BudgetResult r;
    if (!g.has_experts || g.expert_count == 0) {
        r.reject_reason = "dense/no-expert architecture: expert pruning not applicable";
        return r;
    }
    if (retained_experts > g.expert_count) {
        r.reject_reason = "retained_experts exceeds expert_count";
        return r;
    }
    if (g.expert_tensor_bytes == 0) {
        r.reject_reason = "invalid geometry: zero expert tensor bytes";
        return r;
    }
    const uint64_t per_expert = g.expert_tensor_bytes / g.expert_count;
    const uint64_t kept = per_expert * retained_experts;
    r.estimated_output_bytes = kept + g.shared_tensor_bytes + g.metadata_bytes;
    const uint64_t original = g.expert_tensor_bytes + g.shared_tensor_bytes + g.metadata_bytes;
    r.reduction_ratio = r.estimated_output_bytes ? (double)original / (double)r.estimated_output_bytes : 0.0;
    r.within_budget = r.estimated_output_bytes <= budget_bytes;
    r.eligible = true;
    if (!r.within_budget) r.reject_reason = "estimated output exceeds size budget";
    return r;
}

} // namespace reap_budget