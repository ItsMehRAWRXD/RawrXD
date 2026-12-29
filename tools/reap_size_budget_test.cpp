// reap_size_budget_test.cpp — deterministic self-test for A2 size accounting.
#include "reap_size_budget.hpp"
#include <cstdio>
using namespace reap_budget;
static int g_fail = 0;
static void ck(bool ok, const char* n, double g, double e) {
    std::printf("%-40s %s got=%.9g exp=%.9g\n", n, ok ? "PASS" : "FAIL", g, e); if (!ok) ++g_fail;
}
int main() {
    const uint64_t GB16 = 16ull << 30;
    // Dense model rejected.
    { ModelGeometry d; d.arch = "llama"; d.has_experts = false;
      auto r = account(d, 0, GB16);
      ck(!r.eligible && r.reject_reason.find("dense") != std::string::npos, "dense_rejected", r.eligible?1.0:0.0, 0.0); }
    // MoE within budget: 1T orig, keep 1/8 experts -> ~ fits.
    { ModelGeometry m; m.arch="kimi"; m.has_experts=true; m.expert_count=8;
      m.expert_tensor_bytes=8ull<<30; m.shared_tensor_bytes=4ull<<30; m.metadata_bytes=1u<<20;
      auto r = account(m, 1, GB16);  // keep 1/8 of 8GB=1GB + 4GB shared = ~5GB
      ck(r.eligible && r.within_budget && r.estimated_output_bytes < GB16, "moe_within", r.within_budget?1.0:0.0, 1.0);
      ck(r.reduction_ratio > 1.0, "reduction_ratio", r.reduction_ratio, r.reduction_ratio); }
    // Retained exceeds count rejected.
    { ModelGeometry m; m.has_experts=true; m.expert_count=4; m.expert_tensor_bytes=4ull<<30;
      auto r = account(m, 5, GB16);
      ck(!r.eligible && r.reject_reason.find("exceeds") != std::string::npos, "retain_exceeds_rejected", r.eligible?1.0:0.0, 0.0); }
    // Over budget rejected.
    { ModelGeometry m; m.has_experts=true; m.expert_count=4; m.expert_tensor_bytes=40ull<<30;
      m.shared_tensor_bytes=8ull<<30;
      auto r = account(m, 4, GB16);  // keep all -> 48GB > 16GB
      ck(r.eligible && !r.within_budget, "over_budget_rejected", r.within_budget?1.0:0.0, 0.0); }
    std::printf("SIZE_BUDGET_SELFTEST %s (fail=%d)\n", g_fail?"FAIL":"PASS", g_fail);
    return g_fail?1:0;
}