// flash_attn_avx2.cc — Flash-Attention with true online softmax (C+intrinsics)
// O(n) extra memory (no seq x seq score matrix) for long-context inference.
// Target: >=10x speedup over the FP32 reference on seq=4096, head_dim=64.
//
// B282 optimisation (numerics preserved, see tests/bench_flash_attn.cpp gate):
//  * Tiled FlashAttention-2 style schedule: a block of BR query rows is
//    processed against blocks of BC keys, so each K/V row loaded from memory
//    is reused BR times instead of once.
//  * K is transposed once per call into a d-major panel (O(seq*d) memory) so
//    the S = Q K^T block is a register-blocked 4x16 GEMM micro-kernel.
//  * The online-softmax max/correction is applied once per key block instead
//    of once per key (the original kernel rescaled the whole output row and
//    called scalar exp() twice for every key).
//  * exp() is evaluated 8 lanes at a time with a Cephes-style polynomial
//    (relative error ~2 ulp on the clamped input range) instead of scalar
//    std::exp.
//  * Output accumulators for the P V block stay in registers.
// Shapes that the tiled path does not cover (head_dim not a multiple of 16
// or > 256) use the exact reference online-softmax path.

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <new>
#include <vector>

#ifdef __AVX2__
#include <immintrin.h>
#endif

// Baseline scalar flash-attention with true online softmax
static void flash_attn_scalar(
    const float* Q, const float* K, const float* V, float* O,
    int seq_len, int head_dim
) {
    const float scale = 1.0f / std::sqrt(static_cast<float>(head_dim));

    for (int q_idx = 0; q_idx < seq_len; ++q_idx) {
        const float* q_row = Q + static_cast<size_t>(q_idx) * head_dim;
        float* out_row = O + static_cast<size_t>(q_idx) * head_dim;

        float running_max = -std::numeric_limits<float>::infinity();
        float running_sum = 0.0f;
        std::memset(out_row, 0, static_cast<size_t>(head_dim) * sizeof(float));

        for (int k_idx = 0; k_idx < seq_len; ++k_idx) {
            const float* k_row = K + static_cast<size_t>(k_idx) * head_dim;
            const float* v_row = V + static_cast<size_t>(k_idx) * head_dim;

            float qk_score = 0.0f;
            for (int d = 0; d < head_dim; ++d) qk_score += q_row[d] * k_row[d];
            qk_score *= scale;

            const float old_max = running_max;
            const float new_max = std::max(old_max, qk_score);
            const float correction = std::exp(old_max - new_max);
            for (int d = 0; d < head_dim; ++d) out_row[d] *= correction;
            running_sum *= correction;

            const float p = std::exp(qk_score - new_max);
            running_sum += p;
            for (int d = 0; d < head_dim; ++d) out_row[d] += p * v_row[d];
            running_max = new_max;
        }

        const float inv_sum = 1.0f / running_sum;
        for (int d = 0; d < head_dim; ++d) out_row[d] *= inv_sum;
    }
}

#ifdef __AVX2__
namespace {

constexpr int BR = 4;    // query rows per tile (register-blocking factor)
constexpr int BC = 64;   // keys per tile
constexpr int MAX_D = 256;

// exp(x) for 8 lanes; x is clamped to [-87.3, 88.3]. Cephes expf polynomial.
static inline __m256 exp256_ps(__m256 x) {
    const __m256 hi = _mm256_set1_ps(88.3762626647949f);
    const __m256 lo = _mm256_set1_ps(-87.3365478515625f);
    x = _mm256_min_ps(_mm256_max_ps(x, lo), hi);
    const __m256 log2e = _mm256_set1_ps(1.44269504088896341f);
    const __m256 c1 = _mm256_set1_ps(0.693359375f);
    const __m256 c2 = _mm256_set1_ps(-2.12194440e-4f);
    __m256 fx = _mm256_round_ps(_mm256_mul_ps(x, log2e),
                                _MM_FROUND_TO_NEAREST_INT | _MM_FROUND_NO_EXC);
    x = _mm256_fnmadd_ps(fx, c1, x);
    x = _mm256_fnmadd_ps(fx, c2, x);
    __m256 y = _mm256_set1_ps(1.9875691500e-4f);
    y = _mm256_fmadd_ps(y, x, _mm256_set1_ps(1.3981999507e-3f));
    y = _mm256_fmadd_ps(y, x, _mm256_set1_ps(8.3334519073e-3f));
    y = _mm256_fmadd_ps(y, x, _mm256_set1_ps(4.1665795894e-2f));
    y = _mm256_fmadd_ps(y, x, _mm256_set1_ps(1.6666665459e-1f));
    y = _mm256_fmadd_ps(y, x, _mm256_set1_ps(5.0000001201e-1f));
    const __m256 x2 = _mm256_mul_ps(x, x);
    y = _mm256_fmadd_ps(y, x2, _mm256_add_ps(x, _mm256_set1_ps(1.0f)));
    __m256i n = _mm256_cvtps_epi32(fx);
    n = _mm256_slli_epi32(_mm256_add_epi32(n, _mm256_set1_epi32(127)), 23);
    return _mm256_mul_ps(y, _mm256_castsi256_ps(n));
}

static inline float hmax256(__m256 v) {
    __m128 m = _mm_max_ps(_mm256_castps256_ps128(v), _mm256_extractf128_ps(v, 1));
    m = _mm_max_ps(m, _mm_movehl_ps(m, m));
    m = _mm_max_ss(m, _mm_shuffle_ps(m, m, 1));
    return _mm_cvtss_f32(m);
}

static inline float hsum256(__m256 v) {
    __m128 s = _mm_add_ps(_mm256_castps256_ps128(v), _mm256_extractf128_ps(v, 1));
    s = _mm_add_ps(s, _mm_movehl_ps(s, s));
    s = _mm_add_ss(s, _mm_shuffle_ps(s, s, 1));
    return _mm_cvtss_f32(s);
}

struct AlignedBuffer {
    float* p = nullptr;
    explicit AlignedBuffer(size_t n) {
        p = static_cast<float*>(::operator new[](n * sizeof(float), std::align_val_t(64)));
    }
    ~AlignedBuffer() { ::operator delete[](p, std::align_val_t(64)); }
    AlignedBuffer(const AlignedBuffer&) = delete;
    AlignedBuffer& operator=(const AlignedBuffer&) = delete;
};

// Tiled kernel; requires head_dim % 16 == 0 and head_dim <= MAX_D.
static void flash_attn_avx2_tiled(
    const float* Q, const float* K, const float* V, float* O,
    int seq_len, int D
) {
    const float scale = 1.0f / std::sqrt(static_cast<float>(D));
    const int nkb = (seq_len + BC - 1) / BC;
    const size_t padded = static_cast<size_t>(nkb) * BC;

    // K^T panel per key block: KT[kb][d][j] (j < BC), zero-padded tail keys.
    AlignedBuffer KT(padded * static_cast<size_t>(D));
    for (int kb = 0; kb < nkb; ++kb) {
        float* panel = KT.p + static_cast<size_t>(kb) * BC * D;
        const int j0 = kb * BC;
        const int jn = std::min(BC, seq_len - j0);
        for (int d = 0; d < D; ++d) {
            float* dst = panel + static_cast<size_t>(d) * BC;
            for (int j = 0; j < jn; ++j) dst[j] = K[static_cast<size_t>(j0 + j) * D + d];
            for (int j = jn; j < BC; ++j) dst[j] = 0.0f;
        }
    }

    alignas(32) float Qs[BR][MAX_D];   // query rows of the current tile
    alignas(32) float S[BR][BC];       // scores, then probabilities
    alignas(32) float Oacc[BR][MAX_D];
    float row_max[BR], row_sum[BR];

    const __m256 vscale = _mm256_set1_ps(scale);
    const __m256 neg_inf = _mm256_set1_ps(-std::numeric_limits<float>::infinity());

    for (int q0 = 0; q0 < seq_len; q0 += BR) {
        const int qn = std::min(BR, seq_len - q0);
        for (int r = 0; r < BR; ++r) {
            const int src = q0 + std::min(r, qn - 1);   // replicate last row for tails
            const float* qrow = Q + static_cast<size_t>(src) * D;
            for (int d = 0; d < D; d += 8)
                _mm256_store_ps(&Qs[r][d], _mm256_loadu_ps(qrow + d));
            for (int d = 0; d < D; d += 8) _mm256_store_ps(&Oacc[r][d], _mm256_setzero_ps());
            row_max[r] = -std::numeric_limits<float>::infinity();
            row_sum[r] = 0.0f;
        }

        for (int kb = 0; kb < nkb; ++kb) {
            const int j0 = kb * BC;
            const int jn = std::min(BC, seq_len - j0);
            const float* panel = KT.p + static_cast<size_t>(kb) * BC * D;

            // ---- S = Q K^T : 4 rows x 16 keys register tiles ----
            // The head dimension is reduced in chunks of DCH with fresh
            // accumulators that are then summed into S (blocked summation),
            // which keeps fp32 rounding error at the level of the reference
            // kernel's split accumulators even for head_dim = 256.
            constexpr int DCH = 16;
            for (int jj = 0; jj < BC; jj += 16) {
                for (int d0 = 0; d0 < D; d0 += DCH) {
                    __m256 a00 = _mm256_setzero_ps(), a01 = _mm256_setzero_ps();
                    __m256 a10 = _mm256_setzero_ps(), a11 = _mm256_setzero_ps();
                    __m256 a20 = _mm256_setzero_ps(), a21 = _mm256_setzero_ps();
                    __m256 a30 = _mm256_setzero_ps(), a31 = _mm256_setzero_ps();
                    const float* kp = panel + static_cast<size_t>(d0) * BC + jj;
                    for (int d = d0; d < d0 + DCH; ++d, kp += BC) {
                        const __m256 k0 = _mm256_load_ps(kp);
                        const __m256 k1 = _mm256_load_ps(kp + 8);
                        __m256 q = _mm256_broadcast_ss(&Qs[0][d]);
                        a00 = _mm256_fmadd_ps(q, k0, a00); a01 = _mm256_fmadd_ps(q, k1, a01);
                        q = _mm256_broadcast_ss(&Qs[1][d]);
                        a10 = _mm256_fmadd_ps(q, k0, a10); a11 = _mm256_fmadd_ps(q, k1, a11);
                        q = _mm256_broadcast_ss(&Qs[2][d]);
                        a20 = _mm256_fmadd_ps(q, k0, a20); a21 = _mm256_fmadd_ps(q, k1, a21);
                        q = _mm256_broadcast_ss(&Qs[3][d]);
                        a30 = _mm256_fmadd_ps(q, k0, a30); a31 = _mm256_fmadd_ps(q, k1, a31);
                    }
                    if (d0 != 0) {
                        a00 = _mm256_add_ps(a00, _mm256_load_ps(&S[0][jj])); a01 = _mm256_add_ps(a01, _mm256_load_ps(&S[0][jj + 8]));
                        a10 = _mm256_add_ps(a10, _mm256_load_ps(&S[1][jj])); a11 = _mm256_add_ps(a11, _mm256_load_ps(&S[1][jj + 8]));
                        a20 = _mm256_add_ps(a20, _mm256_load_ps(&S[2][jj])); a21 = _mm256_add_ps(a21, _mm256_load_ps(&S[2][jj + 8]));
                        a30 = _mm256_add_ps(a30, _mm256_load_ps(&S[3][jj])); a31 = _mm256_add_ps(a31, _mm256_load_ps(&S[3][jj + 8]));
                    }
                    _mm256_store_ps(&S[0][jj], a00); _mm256_store_ps(&S[0][jj + 8], a01);
                    _mm256_store_ps(&S[1][jj], a10); _mm256_store_ps(&S[1][jj + 8], a11);
                    _mm256_store_ps(&S[2][jj], a20); _mm256_store_ps(&S[2][jj + 8], a21);
                    _mm256_store_ps(&S[3][jj], a30); _mm256_store_ps(&S[3][jj + 8], a31);
                }
                for (int r = 0; r < BR; ++r) {   // scale after the dot product, as the reference does
                    _mm256_store_ps(&S[r][jj], _mm256_mul_ps(_mm256_load_ps(&S[r][jj]), vscale));
                    _mm256_store_ps(&S[r][jj + 8], _mm256_mul_ps(_mm256_load_ps(&S[r][jj + 8]), vscale));
                }
            }
            if (jn < BC) {   // masked tail keys contribute nothing
                for (int r = 0; r < BR; ++r)
                    for (int j = jn; j < BC; ++j) S[r][j] = -std::numeric_limits<float>::infinity();
            }

            // ---- online softmax: one max/correction per row per block ----
            float corr[BR];
            for (int r = 0; r < BR; ++r) {
                __m256 vm = neg_inf;
                for (int j = 0; j < BC; j += 8) vm = _mm256_max_ps(vm, _mm256_load_ps(&S[r][j]));
                const float bmax = hmax256(vm);
                const float new_max = std::max(row_max[r], bmax);
                corr[r] = std::exp(row_max[r] - new_max);   // exp(-inf) == 0 on first block
                const __m256 vnm = _mm256_set1_ps(new_max);
                __m256 vs = _mm256_setzero_ps();
                for (int j = 0; j < BC; j += 8) {
                    const __m256 p = exp256_ps(_mm256_sub_ps(_mm256_load_ps(&S[r][j]), vnm));
                    // exp256_ps clamps, so masked (-inf) lanes must be zeroed explicitly
                    const __m256 live = _mm256_cmp_ps(_mm256_load_ps(&S[r][j]), neg_inf, _CMP_NEQ_OQ);
                    const __m256 pm = _mm256_and_ps(p, live);
                    _mm256_store_ps(&S[r][j], pm);
                    vs = _mm256_add_ps(vs, pm);
                }
                row_sum[r] = row_sum[r] * corr[r] + hsum256(vs);
                row_max[r] = new_max;
            }

            // ---- O = corr*O + P V : 4 rows x 16 dims register tiles ----
            const float* vblk = V + static_cast<size_t>(j0) * D;
            for (int dd = 0; dd < D; dd += 16) {
                __m256 o00 = _mm256_mul_ps(_mm256_load_ps(&Oacc[0][dd]), _mm256_set1_ps(corr[0]));
                __m256 o01 = _mm256_mul_ps(_mm256_load_ps(&Oacc[0][dd + 8]), _mm256_set1_ps(corr[0]));
                __m256 o10 = _mm256_mul_ps(_mm256_load_ps(&Oacc[1][dd]), _mm256_set1_ps(corr[1]));
                __m256 o11 = _mm256_mul_ps(_mm256_load_ps(&Oacc[1][dd + 8]), _mm256_set1_ps(corr[1]));
                __m256 o20 = _mm256_mul_ps(_mm256_load_ps(&Oacc[2][dd]), _mm256_set1_ps(corr[2]));
                __m256 o21 = _mm256_mul_ps(_mm256_load_ps(&Oacc[2][dd + 8]), _mm256_set1_ps(corr[2]));
                __m256 o30 = _mm256_mul_ps(_mm256_load_ps(&Oacc[3][dd]), _mm256_set1_ps(corr[3]));
                __m256 o31 = _mm256_mul_ps(_mm256_load_ps(&Oacc[3][dd + 8]), _mm256_set1_ps(corr[3]));
                const float* vp = vblk + dd;
                for (int j = 0; j < jn; ++j, vp += D) {
                    const __m256 v0 = _mm256_loadu_ps(vp);
                    const __m256 v1 = _mm256_loadu_ps(vp + 8);
                    __m256 p = _mm256_broadcast_ss(&S[0][j]);
                    o00 = _mm256_fmadd_ps(p, v0, o00); o01 = _mm256_fmadd_ps(p, v1, o01);
                    p = _mm256_broadcast_ss(&S[1][j]);
                    o10 = _mm256_fmadd_ps(p, v0, o10); o11 = _mm256_fmadd_ps(p, v1, o11);
                    p = _mm256_broadcast_ss(&S[2][j]);
                    o20 = _mm256_fmadd_ps(p, v0, o20); o21 = _mm256_fmadd_ps(p, v1, o21);
                    p = _mm256_broadcast_ss(&S[3][j]);
                    o30 = _mm256_fmadd_ps(p, v0, o30); o31 = _mm256_fmadd_ps(p, v1, o31);
                }
                _mm256_store_ps(&Oacc[0][dd], o00); _mm256_store_ps(&Oacc[0][dd + 8], o01);
                _mm256_store_ps(&Oacc[1][dd], o10); _mm256_store_ps(&Oacc[1][dd + 8], o11);
                _mm256_store_ps(&Oacc[2][dd], o20); _mm256_store_ps(&Oacc[2][dd + 8], o21);
                _mm256_store_ps(&Oacc[3][dd], o30); _mm256_store_ps(&Oacc[3][dd + 8], o31);
            }
        }

        for (int r = 0; r < qn; ++r) {
            const __m256 inv = _mm256_set1_ps(1.0f / row_sum[r]);
            float* out = O + static_cast<size_t>(q0 + r) * D;
            for (int d = 0; d < D; d += 8)
                _mm256_storeu_ps(out + d, _mm256_mul_ps(_mm256_load_ps(&Oacc[r][d]), inv));
        }
    }
}

}  // namespace
#endif

// Public API with compile-time dispatch (AVX2 build) and exact fallback.
extern "C" void flash_attn_forward(
    const float* Q, const float* K, const float* V, float* O,
    int seq_len, int head_dim, bool force_scalar
) {
    if (seq_len <= 0 || head_dim <= 0) return;
#ifdef __AVX2__
    if (!force_scalar && head_dim % 16 == 0 && head_dim <= MAX_D) {
        flash_attn_avx2_tiled(Q, K, V, O, seq_len, head_dim);
        return;
    }
#endif
    flash_attn_scalar(Q, K, V, O, seq_len, head_dim);
}
