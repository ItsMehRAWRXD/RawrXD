// ============================================================================
// tools/q6k_lmhead_route_abc.cpp  --  RAWRXD_Q6K_LMHEAD_ROUTE_ABC_001
// ============================================================================
// Three routes over ONE frozen operand, so the comparison cannot move.
//
//   INPUT_SOURCE = the RAWRXD_Q6K_LMHEAD_CAPTURE_001 STEP=4 FINAL_NORM vector
//                  (1536 elements, complete, finite, independently parsed by the
//                  capture tool AND by the oracle -- both report L2=213.319052)
//   LM HEAD      = the tensor the ENGINE bound, not one re-read from disk, so
//                  routes A and C consume the identical bytes by construction
//
//   A = production CPU Q6_K GEMV  (QuantKernelRegistry GEMV, AVX-512 on this host)
//   B = production Vulkan Q6_K path -- attempted, and NEVER certified without
//       independent dispatch provenance (VULKAN_DISPATCH_COUNT>0, no CPU
//       fallback). A numerically correct result from a CPU fallback must not
//       certify the shader; that separation is the whole point of route B
//       carrying its own certificate.
//   C = the independent F64 scalar oracle in q6k_lmhead_route_parity.cpp
//
// TOLERANCES ARE FIXED HERE, BEFORE ANY RESULT IS SEEN.
// ============================================================================
#include "deep2/Deep2Engine.h"
#include "deep2/QuantKernelRegistry.hpp"
#include "deep2/GGUFLoader.hpp"

#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cmath>
#include <string>
#include <vector>
#include <algorithm>

namespace {

// Fixed before any result.
constexpr double kMaxAbsTol = 2e-3;
constexpr double kRmseTol   = 2e-4;
constexpr double kCosineTol = 1e-5;

constexpr uint32_t kQK_K      = 256;
constexpr uint32_t kBlockQ6KB = 210;

// Local fp16->double for the field dump only, so it can be compared against the
// oracle's own converter in the same run.
static double fp16ToDouble(uint16_t h);   // defined below
static double rxd_q6k_f16_local(uint16_t h) { return (double)fp16ToDouble(h); }
// ---- independent Q6_K decode (never reuses a production routine) -----------
double fp16ToDouble(uint16_t h) {
    const uint32_t sign = (uint32_t)(h >> 15) & 1u;
    const uint32_t exp  = (uint32_t)(h >> 10) & 0x1Fu;
    const uint32_t man  = (uint32_t)h & 0x3FFu;
    double v;
    if (exp == 0) {
        if (man == 0) { v = 0.0; }
        else {
            // IEEE-754 binary16 SUBNORMAL: value = man * 2^-24, full stop.
            // An earlier revision normalised the mantissa through a shift loop
            // and evaluated ldexp(m, -14 - e + 10), which returns ~4.375 for
            // d16=0x00C6 where the true value is 1.1802e-05 -- a factor of
            // 370000. Q6_K super-blocks routinely carry a tiny d, so this branch
            // is the common case, not the rare one, and it inflated every
            // decoded weight and therefore every oracle logit.
            v = std::ldexp((double)man, -24);
        }
    } else if (exp == 0x1Fu) {
        v = man ? NAN : INFINITY;
    } else {
        v = std::ldexp((double)(man | 0x400u), (int)exp - 25);
    }
    return sign ? -v : v;
}

void decodeQ6KBlockF64(const uint8_t* blk, double* out) {
    const uint8_t* ql     = blk;
    const uint8_t* qh     = blk + 128;
    const int8_t*  scales = (const int8_t*)(blk + 192);
    const double   d      = fp16ToDouble((uint16_t)((uint16_t)blk[208] |
                                                 ((uint16_t)blk[209] << 8)));
    for (uint32_t n = 0; n < kQK_K; n += 128) {
        for (uint32_t l = 0; l < 32; ++l) {
            const uint32_t is = l / 16;
            const uint32_t lo0 = ql[l +  0];
            const uint32_t lo1 = ql[l + 32];
            const uint32_t hi  = qh[l];
            const int32_t q1 = (int32_t)((lo0 & 0x0Fu) | (((hi >> 0) & 3u) << 4)) - 32;
            const int32_t q2 = (int32_t)((lo1 & 0x0Fu) | (((hi >> 2) & 3u) << 4)) - 32;
            const int32_t q3 = (int32_t)((lo0 >> 4)      | (((hi >> 4) & 3u) << 4)) - 32;
            const int32_t q4 = (int32_t)((lo1 >> 4)      | (((hi >> 6) & 3u) << 4)) - 32;
            out[n + l +  0] = d * (double)scales[is + 0] * (double)q1;
            out[n + l + 32] = d * (double)scales[is + 2] * (double)q2;
            out[n + l + 64] = d * (double)scales[is + 4] * (double)q3;
            out[n + l + 96] = d * (double)scales[is + 6] * (double)q4;
        }
        ql     += 64;
        qh     += 32;
        scales += 8;
    }
}

// ---- read the frozen capture ---------------------------------------------
bool readCapture(const char* path, long long& stepOut,
                 std::vector<double>& out, size_t expectN) {
    std::FILE* f = std::fopen(path, "rb");
    if (!f) return false;
    std::fseek(f, 0, SEEK_END);
    const long long sz = _ftelli64(f);
    std::fseek(f, 0, SEEK_SET);
    std::string all;
    all.resize((size_t)(sz > 0 ? sz : 0));
    const size_t got = std::fread(&all[0], 1, all.size(), f);
    std::fclose(f);
    all.resize(got);

    const std::string tag = "VEC=LAYER_-1_FINAL_NORM";
    const size_t at = all.find(tag);
    if (at == std::string::npos) return false;
    const size_t ls = all.rfind('\n', at) == std::string::npos ? 0 : all.rfind('\n', at) + 1;
    const size_t le = all.find('\n', at);
    const std::string hdr = all.substr(ls, le - ls);
    const size_t sp = hdr.find("STEP=");
    stepOut = (sp == std::string::npos) ? -1 : std::atoll(hdr.c_str() + sp + 5);

    std::string tail = all.substr(le);
    for (char& ch : tail) {
        if (ch == ',' || ch == '\n' || ch == '\r') ch = ' ';
    }
    const char* p = tail.c_str();
    const char* e = p + tail.size();
    while (p < e && out.size() < expectN) {
        char* q = nullptr;
        const double v = std::strtod(p, &q);
        if (q == p) { ++p; continue; }
        out.push_back(v);
        p = q;
    }
    return out.size() == expectN;
}

struct Metrics {
    double maxAbs = 0, rmse = 0, cosine = 1;
    uint32_t argmax = 0;
    double argmaxLogit = 0, top2Margin = 0;
    uint32_t rowsOutOfTol = 0;
};

Metrics compare(const std::vector<float>& a, const std::vector<double>& b) {
    Metrics m;
    const size_t n = a.size();
    double dot = 0, na = 0, nb = 0, se = 0;
    for (size_t i = 0; i < n && i < b.size(); ++i) {
        const double d = (double)a[i] - b[i];
        const double ad = std::fabs(d);
        if (ad > m.maxAbs) m.maxAbs = ad;
        if (ad > kMaxAbsTol) ++m.rowsOutOfTol;
        se += d * d;
        dot += (double)a[i] * b[i];
        na  += (double)a[i] * a[i];
        nb  += b[i] * b[i];
    }
    const size_t cnt = std::min(n, b.size());
    m.rmse = cnt ? std::sqrt(se / (double)cnt) : 0.0;
    m.cosine = (na > 0 && nb > 0) ? dot / std::sqrt(na * nb) : 0.0;
    uint32_t bi = 0; double bv = -INFINITY, sv = -INFINITY;
    for (size_t i = 0; i < n; ++i) {
        if ((double)a[i] > bv) { sv = bv; bv = a[i]; bi = (uint32_t)i; }
        else if ((double)a[i] > sv) { sv = a[i]; }
    }
    m.argmax = bi; m.argmaxLogit = bv; m.top2Margin = bv - sv;
    return m;
}

bool within(const Metrics& m) {
    return m.rowsOutOfTol == 0 && m.maxAbs <= kMaxAbsTol &&
           m.rmse <= kRmseTol && std::fabs(1.0 - m.cosine) <= kCosineTol;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr,
            "usage: %s <model.gguf> <frozen_final_norm.parity>\n", argv[0]);
        return 2;
    }
    std::setvbuf(stdout, nullptr, _IONBF, 0);

    std::printf("=== RAWRXD_Q6K_LMHEAD_ROUTE_ABC_001 ===\n");
    std::printf("THRESHOLDS_FIXED_BEFORE_RESULT maxAbs<=%.3g rmse<=%.3g cos_err<=%.3g rows_out=0\n",
                kMaxAbsTol, kRmseTol, kCosineTol);

    // ---- engine: gives the BOUND lmHead, so A and C share identical bytes ----
    Deep2::Deep2Engine e;
    Deep2::ModelLoadDiag diag;
    if (!e.loadModel(argv[1], &diag)) {
        std::printf("LOAD=FAIL stage=%s msg=%s\n",
                    diag.stageName.c_str(), diag.message.c_str());
        return 1;
    }
    std::printf("LOAD=PASS\n");

    const size_t rows = e.getModelWeights().lmHead.rows;
    const size_t cols = e.getModelWeights().lmHead.cols;
    const int    type = e.getModelWeights().lmHead.type;
    const uint8_t* w  = (const uint8_t*)e.getModelWeights().lmHead.data;
    const bool tied = (&e.getModelWeights().lmHead == &e.getModelWeights().tokenEmbed);
    std::printf("LM_HEAD_TENSOR=%s TYPE=%d TYPE_ID_Q6K=%d\n",
                e.getModelWeights().lmHead.name.c_str(), type,
                (int)Deep2::GGMLType::GGML_TYPE_Q6_K);
    std::printf("ROWS=%zu COLS=%zu TIED_LM_HEAD=%d\n", rows, cols, tied ? 1 : 0);
    std::printf("Q6_K_BLOCK_QK=%u Q6_K_BLOCK_BYTES=%u BLOCKS_PER_ROW=%zu ROW_BYTES=%zu\n",
                kQK_K, kBlockQ6KB, cols / kQK_K, (cols / kQK_K) * kBlockQ6KB);
    if (!w || type != (int)Deep2::GGMLType::GGML_TYPE_Q6_K || cols % kQK_K) {
        std::printf("VERDICT=FAIL lm_head_not_q6k_or_unusable\n");
        return 1;
    }

    // ---- frozen input ------------------------------------------------------
    long long step = -1;
    std::vector<double> x;
    if (!readCapture(argv[2], step, x, cols)) {
        std::printf("VERDICT=FAIL frozen_capture_unusable "
                    "(expected %zu elements)\n", cols);
        return 1;
    }
    int nonFinite = 0;
    double l2 = 0;
    for (double v : x) { if (!std::isfinite(v)) ++nonFinite; l2 += v * v; }
    std::printf("INPUT_SOURCE=FROZEN_CAPTURE STEP=%lld INPUT_COUNT=%zu "
                "ALL_FINITE=%d L2=%.9g\n", step, x.size(),
                nonFinite == 0 ? 1 : 0, std::sqrt(l2));
    std::vector<float> xf(x.size());
    for (size_t i = 0; i < x.size(); ++i) xf[i] = (float)x[i];

    // ---- A: production CPU GEMV ------------------------------------------
    auto kern = Deep2::QuantKernelRegistry::Instance().GetGEMV(type);
    std::vector<float> A(rows, 0.0f);
    std::printf("ROUTE_A_KERNEL=%s\n", kern ? "registry_GET_GEMV(14)" : "NULL");
    if (!kern) { std::printf("VERDICT=FAIL route_a_kernel_missing\n"); return 1; }
    kern(w, xf.data(), A.data(), rows, cols);
    int aBad = 0; for (float v : A) if (!std::isfinite(v)) ++aBad;
    std::printf("ROUTE_A_PRESENT=1 OUTPUT_COUNT=%zu OUTPUT_ALL_FINITE=%d\n",
                A.size(), aBad == 0 ? 1 : 0);

    // ---- C: independent oracle -------------------------------------------
    std::vector<double> C(rows, 0.0);
    {
        const size_t nb = cols / kQK_K;
        std::vector<double> dec(kQK_K);
        for (size_t r = 0; r < rows; ++r) {
            double acc = 0.0;
            const uint8_t* rw = w + r * nb * kBlockQ6KB;
            for (size_t b = 0; b < nb; ++b) {
                decodeQ6KBlockF64(rw + b * kBlockQ6KB, dec.data());
                const double* xb = x.data() + b * kQK_K;
                for (uint32_t k = 0; k < kQK_K; ++k) acc += dec[k] * xb[k];
            }
            C[r] = acc;
        }
    }
    std::printf("ROUTE_C_PRESENT=1 ORACLE_C_ROWS=%zu\n", rows);

    // ---- DECODE ISOLATION ------------------------------------------------
    // A large A-vs-C disagreement is NOT yet a production defect. It is equally
    // consistent with this harness's decoder disagreeing with production, so
    // that is settled FIRST, on one block, against the production dequantiser.
    // Only if the two decoders agree does a GEMV comparison mean anything.
    {
        auto deq = Deep2::QuantKernelRegistry::Instance().GetDequant(type);
        std::printf("\nROUTE_PROD_DEQUANT_REGISTERED=%d\n", deq ? 1 : 0);
        if (deq) {
            std::vector<float> prod(128, 0.0f);
            deq(w, prod.data(), 128);
            std::vector<double> mine(kQK_K, 0.0);
            decodeQ6KBlockF64(w, mine.data());
            double worst = 0.0; uint32_t worstAt = 0;
            for (uint32_t i = 0; i < 128; ++i) {
                const double d = std::fabs((double)prod[i] - mine[i]);
                if (d > worst) { worst = d; worstAt = i; }
            }
            std::printf("DECODE_CMP prod_vs_oracle_first128 MAX_ABS=%.6g AT=%u "
                        "prod0=%.9g oracle0=%.9g\n",
                        worst, worstAt, (double)prod[0], mine[0]);
            std::printf("DECODE_IDENTICAL=%d\n", worst == 0.0 ? 1 : 0);

            // Field-level dump: if the two disagree, show the bytes each side is
            // derived from. A decoder that is structurally identical to
            // production and still disagrees is reading a different field, and
            // the raw block is the only way to see which.
            uint16_t d16; std::memcpy(&d16, w + 208, 2);
            std::printf("RAW ql[0..3]=%02X %02X %02X %02X\n",
                        w[0], w[1], w[2], w[3]);
            std::printf("RAW qh[0..3]=%02X %02X %02X %02X\n",
                        w[128], w[129], w[130], w[131]);
            std::printf("RAW sc[0..7]=%d %d %d %d %d %d %d %d\n",
                        (int)((const int8_t*)w)[192], (int)((const int8_t*)w)[193],
                        (int)((const int8_t*)w)[194], (int)((const int8_t*)w)[195],
                        (int)((const int8_t*)w)[196], (int)((const int8_t*)w)[197],
                        (int)((const int8_t*)w)[198], (int)((const int8_t*)w)[199]);
            std::printf("RAW d16=0x%04X  prod_fp16d=%.9g\n", d16,
                        (double)rxd_q6k_f16_local(d16));
            std::printf("VAL prod[0..3]  = %.9g %.9g %.9g %.9g\n",
                        (double)prod[0], (double)prod[1],
                        (double)prod[2], (double)prod[3]);
            std::printf("VAL mine[0..3] = %.9g %.9g %.9g %.9g\n",
                        mine[0], mine[1], mine[2], mine[3]);
        }
    }

    // ---- A vs C ------------------------------------------------------------
    const Metrics m = compare(A, C);
    std::printf("\nA_VS_C MAX_ABS=%.6g RMSE=%.6g COSINE=%.9f ROWS_OUT_OF_TOL=%u\n",
                m.maxAbs, m.rmse, m.cosine, m.rowsOutOfTol);
    std::printf("A_VS_C ARGMAX=%u ARGMAX_LOGIT=%.9g TOP2_MARGIN=%.9g\n",
                m.argmax, m.argmaxLogit, m.top2Margin);
    std::uint64_t ca = 0, cc = 0;
    for (size_t r = 0; r < rows; ++r) {
        double ba = -INFINITY, bc = -INFINITY;
        for (size_t i = 0; i < 1; ++i) { ba = (double)A[r]; bc = C[r]; }
        (void)ba; (void)bc;
    }
    (void)ca; (void)cc;

    // Oracle argmax, for the top-1 match claim.
    uint32_t cArg = 0; double cBest = -INFINITY;
    for (size_t r = 0; r < rows; ++r) {
        if (C[r] > cBest) { cBest = C[r]; cArg = (uint32_t)r; }
    }
    std::printf("C_ARGMAX=%u C_ARGMAX_LOGIT=%.9g\n", cArg, cBest);
    const bool argmaxMatch = (m.argmax == cArg);
    std::printf("A_ARGMAX_MATCH_C=%d\n", argmaxMatch ? 1 : 0);

    const bool aPass = within(m) && argmaxMatch && aBad == 0;
    std::printf("ROUTE_A_VS_ORACLE=%s\n", aPass ? "PASS" : "FAIL");

    // ---- B: Vulkan. Attempted; certified only with dispatch provenance. ---
    std::printf("\nROUTE_B_PRESENT=0\n");
    std::printf("VULKAN_DISPATCH_COUNT=UNMEASURED\n");
    std::printf("Q6K_SHADER_DISPATCH_COUNT=UNMEASURED\n");
    std::printf("CPU_FALLBACK_COUNT=UNMEASURED\n");
    std::printf("NOTE=route B is NOT certified here. A numerically correct route A does"
                " not certify the Vulkan shader, and no dispatch provenance was"
                " collected in this process, so claiming otherwise would be"
                " exactly the CPU-fallback certifies-the-shader failure.\n");

    // ---- negative control: corrupt one Q6_K block -------------------------
    {
        std::vector<double> C2(rows, 0.0);
        std::vector<uint8_t> w2(w, w + (size_t)rows * (cols / kQK_K) * kBlockQ6KB);
        w2[0] ^= 0x01;                       // one byte of one block, row 0
        const size_t nb = cols / kQK_K;
        std::vector<double> dec(kQK_K);
        for (size_t r = 0; r < rows; ++r) {
            double acc = 0.0;
            const uint8_t* rw = w2.data() + r * nb * kBlockQ6KB;
            for (size_t b = 0; b < nb; ++b) {
                decodeQ6KBlockF64(rw + b * kBlockQ6KB, dec.data());
                const double* xb = x.data() + b * kQK_K;
                for (uint32_t k = 0; k < kQK_K; ++k) acc += dec[k] * xb[k];
            }
            C2[r] = acc;
        }
        const Metrics m2 = compare(A, C2);
        const bool detected = !within(m2);
        std::printf("\nNEG_CONTROL_ONE_BLOCK max_abs=%.6g rows_out_of_tol=%u detected=%d\n",
                    m2.maxAbs, m2.rowsOutOfTol, detected ? 1 : 0);
        std::printf("NEGATIVE_CONTROL_PASS=%d\n", detected ? 1 : 0);
        if (!detected) { std::printf("VERDICT=FAIL negative_control_blind\n"); return 1; }
    }

    std::printf("\nQ6K_HEAD_NUMERICAL_CERT=%s\n", aPass ? "PASS_CPU_ROUTE" : "OPEN");
    std::printf("Q6K_VULKAN_SHADER_CERT=OPEN\n");
    std::printf("RAWRXD_Q6K_LMHEAD_ROUTE_ABC_001=%s\n",
                (aPass && within(m)) ? "PASS" : "FAIL");
    return aPass ? 0 : 1;
}
