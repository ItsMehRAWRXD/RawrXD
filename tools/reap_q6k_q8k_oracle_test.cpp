// reap_q6k_q8k_oracle_test.cpp — deterministic self-test for the independent
// Q6_K x Q8_K oracle (REAP Sprint A). CPU-only, no GPU, no production kernel.
#include "reap_q6k_q8k_oracle.hpp"
#include <cstdio>
#include <cmath>
#include <cstring>

using namespace reap_oracle;

static int g_fail = 0;
static void check(bool ok, const char* name, double got, double exp) {
    std::printf("%-40s %s got=%.9g exp=%.9g\n", name, ok ? "PASS" : "FAIL", got, exp);
    if (!ok) ++g_fail;
}

int main() {
    // fp16 1.0 = 0x3C00.
    auto setD1 = [](uint8_t d[2]) { d[0] = 0x00; d[1] = 0x3C; };

    // Case 1: all-zero Q6_K, scale=1, d=1  -> q=0 -> out = -32.
    {
        BlockQ6K a{}; setD1(a.d);
        for (int i = 0; i < 16; ++i) a.scales[i] = 1;
        float out[QK_K]; dequant_q6k(a, out);
        bool ok = true; for (int i = 0; i < QK_K; ++i) if (std::fabs(out[i] - (-32.0f)) > 1e-4f) ok = false;
        check(ok, "q6k_zero_block_q0", ok ? -32.0 : out[0], -32.0);
    }
    // Case 2: q=32 (lo=0, hi=2 for all) -> out = 0. qh=0xAA sets every 2-bit field=2.
    {
        BlockQ6K a{}; setD1(a.d);
        for (int i = 0; i < 16; ++i) a.scales[i] = 1;
        for (int i = 0; i < QK_K / 4; ++i) a.qh[i] = 0xAA;
        float out[QK_K]; dequant_q6k(a, out);
        bool ok = true; for (int i = 0; i < QK_K; ++i) if (std::fabs(out[i]) > 1e-4f) ok = false;
        check(ok, "q6k_q32_zero", ok ? 0.0 : out[0], 0.0);
    }
    // Case 3: Q8_K dequant = d*qs.
    {
        BlockQ8K x{}; setD1(x.d);
        for (int i = 0; i < QK_K; ++i) x.qs[i] = (int8_t)(i - 128);
        float out[QK_K]; dequant_q8k(x, out);
        bool ok = true; for (int i = 0; i < QK_K; ++i) if (std::fabs(out[i] - (float)(i - 128)) > 1e-4f) ok = false;
        check(ok, "q8k_dequant", ok ? (double)out[10] : out[10], -118.0);
    }
    // Case 4a: cosine == 1 for a constant-magnitude block (qa=-32) vs x=-1.
    {
        BlockQ6K a{}; setD1(a.d);
        for (int i = 0; i < 16; ++i) a.scales[i] = 1;  // qa = -32 constant
        float qa[QK_K]; dequant_q6k(a, qa);
        BlockQ8K x{}; setD1(x.d);
        for (int i = 0; i < QK_K; ++i) x.qs[i] = -1;  // exactly proportional
        DotResult r = dot_q6k_q8k(a, x);  // no fp32_ref
        check(std::fabs(r.cosine - 1.0) < 1e-6, "cosine_self", r.cosine, 1.0);
        double manual = 0.0; for (int i = 0; i < QK_K; ++i) manual += (double)qa[i] * (double)x.qs[i];
        check(std::fabs(r.q6k_q8k - manual) < 1e-6, "dot_matches_manual", r.q6k_q8k, manual);
    }
    // Case 4b: vs_fp32 == 0 when the fp32_ref equals the Q8_K dequant exactly.
    {
        BlockQ6K a{}; setD1(a.d);
        for (int i = 0; i < 16; ++i) a.scales[i] = 1;  // qa = -32 constant
        BlockQ8K x{}; setD1(x.d);
        float qa[QK_K]; dequant_q6k(a, qa);
        for (int i = 0; i < QK_K; ++i) x.qs[i] = (int8_t)std::lround(qa[i]);  // -32
        DotResult r = dot_q6k_q8k(a, x, qa);
        check(r.max_abs == 0.0 && r.rms == 0.0, "vs_fp32_zero_when_ref_eq", r.max_abs, 0.0);
    }
    std::printf("ORACLE_SELFTEST %s (fail=%d)\n", g_fail ? "FAIL" : "PASS", g_fail);
    return g_fail ? 1 : 0;
}