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
    // B04: min/max quantized values (q=0 -> -32, q=63 -> +31).
    {
        BlockQ6K a{}; setD1(a.d);
        for (int i = 0; i < 16; ++i) a.scales[i] = 1;
        float out[QK_K]; dequant_q6k(a, out);  // all q=0
        bool okMin = true; for (int i = 0; i < QK_K; ++i) if (std::fabs(out[i] + 32.0f) > 1e-4f) okMin = false;
        check(okMin, "q6k_min_q0", out[0], -32.0);
        for (int i = 0; i < QK_K / 2; ++i) a.ql[i] = 0xFF;  // lo=15
        for (int i = 0; i < QK_K / 4; ++i) a.qh[i] = 0xFF;  // hi=3
        dequant_q6k(a, out);                                // q=63
        bool okMax = true; for (int i = 0; i < QK_K; ++i) if (std::fabs(out[i] - 31.0f) > 1e-4f) okMax = false;
        check(okMax, "q6k_max_q63", out[0], 31.0);
    }
    // B04: multi-block, nonuniform scales; zero weights/activations.
    {
        const int NB = 3;
        std::vector<BlockQ6K> av(NB); std::vector<BlockQ8K> xv(NB);
        for (int b = 0; b < NB; ++b) {
            setD1(av[b].d); setD1(xv[b].d);
            for (int i = 0; i < 16; ++i) av[b].scales[i] = (int8_t)((b + 1) * (i + 1));
            for (int i = 0; i < QK_K / 2; ++i) av[b].ql[i] = (uint8_t)(i * (b + 3) + b);
            for (int i = 0; i < QK_K / 4; ++i) av[b].qh[i] = (uint8_t)(i * (b + 5) + 1);
            for (int i = 0; i < QK_K; ++i) xv[b].qs[i] = (int8_t)((i * (b + 7)) % 256 - 128);
        }
        double manual = 0.0;
        for (int b = 0; b < NB; ++b) manual += dot_q6k_q8k(av[b], xv[b]).q6k_q8k;
        std::vector<uint8_t> ab(NB * sizeof(BlockQ6K)), xb(NB * sizeof(BlockQ8K));
        std::memcpy(ab.data(), av.data(), ab.size()); std::memcpy(xb.data(), xv.data(), xb.size());
        double got = 0.0; std::string err;
        bool ok = dot_q6k_q8k_blocks(ab.data(), ab.size(), xb.data(), xb.size(), NB, got, err);
        check(ok && std::fabs(got - manual) < 1e-6, "multiblock_nonuniform", got, manual);
        // Zero weights and zero activations -> dot 0.
        BlockQ6K z{}; BlockQ8K zx{}; setD1(z.d); setD1(zx.d);
        for (int i = 0; i < 16; ++i) z.scales[i] = 1;  // q=0, scale=1 -> -32
        float qz[QK_K]; dequant_q6k(z, qz);
        bool allZero = true; for (int i = 0; i < QK_K; ++i) if (std::fabs(qz[i] + 32.0f) > 1e-4f) allZero = false;
        check(allZero, "zero_weights_q0", qz[0], -32.0);
        DotResult rz = dot_q6k_q8k(z, zx);  // x all zero
        check(rz.q6k_q8k == 0.0, "zero_activations_dot0", rz.q6k_q8k, 0.0);
        // Truncated / invalid geometry rejection.
        double d2 = 0.0; std::string e2;
        bool rej = dot_q6k_q8k_blocks(ab.data(), ab.size() - 1, xb.data(), xb.size(), NB, d2, e2);
        check(!rej, "truncated_rejected", rej ? 1.0 : 0.0, 0.0);
    }
    // B04: randomized deterministic vectors (LCG), oracle vs manual.
    {
        const int NB = 5; uint32_t s = 0x12345678u;
        auto rnd = [&]() { s = s * 1664525u + 1013904223u; return s; };
        std::vector<BlockQ6K> av(NB); std::vector<BlockQ8K> xv(NB);
        for (int b = 0; b < NB; ++b) {
            setD1(av[b].d); setD1(xv[b].d);
            for (int i = 0; i < 16; ++i) av[b].scales[i] = (int8_t)(rnd() % 64 - 32);
            for (int i = 0; i < QK_K / 2; ++i) av[b].ql[i] = (uint8_t)rnd();
            for (int i = 0; i < QK_K / 4; ++i) av[b].qh[i] = (uint8_t)rnd();
            for (int i = 0; i < QK_K; ++i) xv[b].qs[i] = (int8_t)rnd();
        }
        double manual = 0.0; for (int b = 0; b < NB; ++b) manual += dot_q6k_q8k(av[b], xv[b]).q6k_q8k;
        std::vector<uint8_t> ab(NB * sizeof(BlockQ6K)), xb(NB * sizeof(BlockQ8K));
        std::memcpy(ab.data(), av.data(), ab.size()); std::memcpy(xb.data(), xv.data(), xb.size());
        double got = 0.0; std::string err;
        bool ok = dot_q6k_q8k_blocks(ab.data(), ab.size(), xb.data(), xb.size(), NB, got, err);
        check(ok && std::fabs(got - manual) < 1e-6, "randomized_deterministic", got, manual);
    }

    std::printf("ORACLE_SELFTEST %s (fail=%d)\n", g_fail ? "FAIL" : "PASS", g_fail);
    return g_fail ? 1 : 0;
}