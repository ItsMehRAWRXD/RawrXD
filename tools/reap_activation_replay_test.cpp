// reap_activation_replay_test.cpp — deterministic self-test for A1 infra.
#include "reap_activation_replay.hpp"
#include <cstdio>
#include <cmath>
using namespace reap_replay;
static int g_fail = 0;
static void ck(bool ok, const char* n, double g, double e) {
    std::printf("%-38s %s got=%.9g exp=%.9g\n", n, ok ? "PASS" : "FAIL", g, e); if (!ok) ++g_fail;
}
int main() {
    ActivationRecord r;
    r.tensor_id = "blk.39.ffn_gate.weight"; r.layer = 39; r.position = 0; r.quant = "Q6_K x Q8_K";
    r.activations = {0.1f, 0.2f, 0.3f, 0.4f};
    r.fp32_ref   = {0.1f, 0.2f, 0.3f, 0.4f};
    r.oracle     = {0.1f, 0.2f, 0.3f, 0.4f};
    r.production = {0.1f, 0.2f, 0.3f, 0.4f};  // matches oracle

    // Round-trip.
    const std::string p = "reap_replay_test.bin";
    bool saved = save_record(p, r);
    ActivationRecord r2; bool loaded = load_record(p, r2);
    ck(saved && loaded && r2.tensor_id == r.tensor_id && r2.production == r.production,
       "roundtrip", (saved && loaded) ? 1.0 : 0.0, 1.0);
    std::remove(p.c_str());

    // Three-way: production==oracle -> prod_vs_oracle 0; oracle==fp32 -> 0.
    ThreeWay t = compare_three_way(r);
    ck(t.geometry_ok && t.prod_vs_oracle_maxabs == 0.0 && t.oracle_vs_fp32_maxabs == 0.0,
       "threeway_equal", t.prod_vs_oracle_maxabs, 0.0);

    // Strict accept when matching; diagnostic gate does not affect a match.
    GatePolicy strict;  // diagnostic=false
    ck(accept_strict(t, 1e-3, strict), "accept_match", 1.0, 1.0);

    // Divergence: production differs from oracle by 0.1 -> strict FAIL, diagnostic PASS.
    r.production = {0.2f, 0.2f, 0.3f, 0.4f};
    ThreeWay t2 = compare_three_way(r);
    ck(std::fabs(t2.prod_vs_oracle_maxabs - 0.1) < 1e-6, "threeway_diverge", t2.prod_vs_oracle_maxabs, 0.1);
    GatePolicy diag; diag.diagnostic_val_051_11 = true;
    ck(!accept_strict(t2, 1e-3, strict), "strict_rejects_diverge", accept_strict(t2,1e-3,strict)?1.0:0.0, 0.0);
    ck(accept_strict(t2, 1e-3, diag), "diagnostic_relaxes_only", 1.0, 1.0);

    // Geometry mismatch rejected.
    r.oracle = {0.1f, 0.2f};  // wrong size
    ThreeWay t3 = compare_three_way(r);
    ck(!t3.geometry_ok && !accept_strict(t3, 1e-3, diag), "geometry_rejected", t3.geometry_ok?1.0:0.0, 0.0);

    std::printf("REPLAY_SELFTEST %s (fail=%d)\n", g_fail ? "FAIL" : "PASS", g_fail);
    return g_fail ? 1 : 0;
}