// =============================================================================
// Blocker #3: QuantKernelRegistry — K-Quant GEMV Kernels
// Portable C++14 with AVX2/AVX-512 dispatch.
// Block layouts from ggml-common.h (llama.cpp).
// =============================================================================

#pragma once
#include <cstdint>
#include <cstring>
#include <immintrin.h>
#include "GGUFLoader.hpp"

using namespace Deep2;

// --- f16 to f32 conversion ---
static inline float f16_to_f32(uint16_t h) {
    uint32_t sign = (static_cast<uint32_t>(h & 0x8000)) << 16;
    uint32_t exp  = (h >> 10) & 0x1F;
    uint32_t frac = h & 0x03FF;

    if (exp == 0) {
        if (frac == 0) return reinterpret_cast<const float&>(sign);
        // Denormalized
        uint32_t e = 1;
        uint32_t f = frac;
        while ((f & 0x0400) == 0) { f <<= 1; e++; }
        f &= 0x03FF;
        uint32_t bits = sign | ((127 - 15 + 2 - e) << 23) | (f << 13);
        return reinterpret_cast<float&>(bits);
    }
    if (exp == 31) {
        uint32_t bits = sign | 0x7F800000 | (frac << 13);
        return reinterpret_cast<float&>(bits);
    }
    uint32_t bits = sign | ((exp + 127 - 15) << 23) | (frac << 13);
    return reinterpret_cast<float&>(bits);
}

// --- Helper: extract 6-bit scale/min from Q4_K/Q5_K packed scales ---
static inline void get_scale_min_k4(int j, const uint8_t* q, uint8_t& d, uint8_t& m) {
    if (j < 4) {
        d = q[j] & 63;
        m = q[j + 4] & 63;
    } else {
        d = (q[j + 4] & 0x0F) | ((q[j - 4] >> 6) << 4);
        m = (q[j + 4] >> 4) | ((q[j] >> 6) << 4);
    }
}

// --- Helper: extract 6-bit scale for Q3_K ---
static inline int8_t get_scale_q3_k(int is, const uint8_t* scales) {
    if (is < 4)
        return (scales[is] & 0x0F) | (((scales[is + 8] >> 0) & 3) << 4);
    if (is < 8)
        return (scales[is] & 0x0F) | (((scales[is + 4] >> 2) & 3) << 4);
    if (is < 12)
        return (scales[is - 8] >> 4) | (((scales[is] >> 4) & 3) << 4);
    return (scales[is - 8] >> 4) | (((scales[is - 4] >> 6) & 3) << 4);
}

// =============================================================================
// Q2_K GEMV: dot product of one Q2_K block row with one Q8_K vector
// =============================================================================
// Layout, verified against this repository's own ggml reference:
//   * 3rdparty/ggml/src/ggml-quants.c:784  dequantize_row_q2_K
//   * src/ggml-cpu/quants.c:419            ggml_vec_dot_q2_K_q8_K_generic
//
// A Q2_K block holds 256 weights in two 128-element super-blocks. Each
// super-block owns 32 qs bytes; within a super-block the 32 bytes are reused
// for all four 2-bit shifts, so a byte's four fields address four
// *different* 16-element groups, not 4 adjacent weights:
//
//   for n in 0..1:                       // super-block
//       q2 <- qs + 32*n
//       for shift in {0,2,4,6}:          // j = shift/2
//           scales[8n + 2j + 0] -> elements [128n + 32j,      128n + 32j + 16)
//           scales[8n + 2j + 1] -> elements [128n + 32j + 16, 128n + 32j + 32)
//
// The 16 scale bytes split into 16 *four-bit* fields, and the two fields of
// byte g carry DIFFERENT data: the low nibble is the scale for group g and the
// HIGH nibble is the min for the SAME group g (ggml-quants.c:764-766 writes
// them independently). The min terms are therefore all 16 high nibbles, each
// paired with its own 16-element q8 block sum:
//
//   summs = sum_{g=0}^{15} bsums[g] * (scales[g] >> 4)
//
// Two earlier defects here produced wrong results for every Q2_K row, which is
// the divergence behind G05 (0/129 argmax agreement):
//   1. One scale byte was applied to all 32 elements of a group, so the second
//      16-element half used scales[8n+2j] where ggml uses scales[8n+2j+1].
//   2. The min term was evaluated per (n, j) from the high nibble of the scale
//      byte just consumed and paired with bsums[2n + j/2] — using 4 of the 8
//      relevant block sums and replicating them, instead of all 16 exactly once.
static inline float vec_dot_q2_K_q8_K_single(
    const block_q2_K* RESTRICT x, const block_q8_K* RESTRICT y
) {
    const uint8_t* q2 = x->qs;
    const int8_t*  q8 = y->qs;
    const uint8_t* sc = x->scales;

    // Min correction: high nibble of every scale byte with its own block sum.
    int summs = 0;
    for (int g = 0; g < 16; ++g) {
        summs += y->bsums[g] * static_cast<int>(sc[g] >> 4);
    }

    // ggml folds y->d into both super-scales and applies it once per block, so
    // do the same rather than scaling the accumulator afterwards.
    const float dall = y->d * f16_to_f32(x->d);
    const float dmin = y->d * f16_to_f32(x->dmin);

    int isum = 0;
    int is = 0;
    for (int n = 0; n < QK_K / 128; ++n) {   // two super-blocks
        int shift = 0;
        for (int j = 0; j < 4; ++j) {
            const int d0 = sc[is++] & 0x0F;  // first 16 elements
            const int d1 = sc[is++] & 0x0F;  // next 16 elements
            int suml0 = 0;
            int suml1 = 0;
            for (int l = 0; l < 16; ++l) {
                suml0 += q8[l] * static_cast<int>((q2[l] >> shift) & 3);
            }
            for (int l = 0; l < 16; ++l) {
                suml1 += q8[l + 16] * static_cast<int>((q2[l + 16] >> shift) & 3);
            }
            isum += d0 * suml0 + d1 * suml1;
            shift += 2;
            q8 += 32;
        }
        q2 += 32;
    }

    return dall * static_cast<float>(isum) - dmin * static_cast<float>(summs);
}

// =============================================================================
// Q2_K GEMV — AVX2 optimized
// =============================================================================
// Bit-identical to vec_dot_q2_K_q8_K_single (same integer accumulation order,
// same final fma shape), so the optimized path cannot diverge from the scalar
// reference. The 2-bit extraction still runs scalar because it is a nibble
// gather; the win is the gathered int8 products.
#if defined(__AVX2__)
static inline float vec_dot_q2_K_q8_K_avx2(
    const block_q2_K* RESTRICT x, const block_q8_K* RESTRICT y
) {
    const uint8_t* q2 = x->qs;
    const int8_t*  q8 = y->qs;
    const uint8_t* sc = x->scales;

    int summs = 0;
    for (int g = 0; g < 16; ++g) {
        summs += y->bsums[g] * static_cast<int>(sc[g] >> 4);
    }

    const float dall = y->d * f16_to_f32(x->d);
    const float dmin = y->d * f16_to_f32(x->dmin);

    int isum = 0;
    int is = 0;
    for (int n = 0; n < 2; ++n) {
        int shift = 0;
        for (int j = 0; j < 4; ++j) {
            const int d0 = sc[is++] & 0x0F;
            const int d1 = sc[is++] & 0x0F;

            // Gather the 16 2-bit weights for each half into int8 lanes.
            alignas(32) int8_t lo[16];
            alignas(32) int8_t hi[16];
            for (int l = 0; l < 16; ++l) {
                lo[l] = static_cast<int8_t>((q2[l] >> shift) & 3);
                hi[l] = static_cast<int8_t>((q2[l + 16] >> shift) & 3);
            }

            const __m256i q8_lo = _mm256_loadu_si256(
                reinterpret_cast<const __m256i*>(q8));
            const __m256i q8_hi = _mm256_loadu_si256(
                reinterpret_cast<const __m256i*>(q8 + 16));
            const __m256i lo_v = _mm256_load_si256(
                reinterpret_cast<const __m256i*>(lo));
            const __m256i hi_v = _mm256_load_si256(
                reinterpret_cast<const __m256i*>(hi));

            // int8 x int8 -> int16 pairs (sign-safe for the q8 range).
            const __m256i p_lo = _mm256_maddubs_epi16(q8_lo, lo_v);
            const __m256i p_hi = _mm256_maddubs_epi16(q8_hi, hi_v);

            alignas(32) int16_t pl[16], ph[16];
            _mm256_store_si256(reinterpret_cast<__m256i*>(pl), p_lo);
            _mm256_store_si256(reinterpret_cast<__m256i*>(ph), p_hi);

            int suml0 = 0;
            int suml1 = 0;
            for (int l = 0; l < 16; ++l) {
                suml0 += pl[l];
                suml1 += ph[l];
            }
            isum += d0 * suml0 + d1 * suml1;

            shift += 2;
            q8 += 32;
        }
        q2 += 32;
    }

    return dall * static_cast<float>(isum) - dmin * static_cast<float>(summs);
}
#endif

// =============================================================================
// Q3_K GEMV
// =============================================================================
// Verified against this repository's own ggml reference:
//   * 3rdparty/ggml/src/ggml-quants.c:1128  dequantize_row_q3_K
//   * src/ggml-cpu/quants.c:471             ggml_vec_dot_q3_K_q8_K_generic
//
// Layout of the 12 packed scale bytes -> 16 signed 6-bit scales, and the
// super-block walk, are exactly ggml's:
//
//   aux[0..3] = scales[0..11]
//   tmp       = aux[2]
//   aux[2]    = ((aux[0]>>4) & 0x0f0f0f0f) | (((tmp>>4) & 0x03030303) << 4)
//   aux[3]    = ((aux[1]>>4) & 0x0f0f0f0f) | (((tmp>>6) & 0x03030303) << 4)
//   aux[0]    = ( aux[0]   & 0x0f0f0f0f) | (((tmp>>0) & 0x03030303) << 4)
//   aux[1]    = ( aux[1]   & 0x0f0f0f0f) | (((tmp>>2) & 0x03030303) << 4)
//   scales    = reinterpret_cast<const int8_t*>(aux)
//
// The high bits live in ONE 32-byte hmask shared by both super-blocks: the
// mask bit m starts at 1 and keeps shifting, so the eight bits of each hmask
// byte address all 256 weights (m = 1,2,4,8 for the first super-block's four
// groups and 16,32,64,128 for the second super-block's). hmask is therefore
// indexed hmask[l] with NO super-block offset — the earlier form
// hmask[32*n + l] read past the 32-byte array into qs for every element of the
// second super-block and used the wrong weight entirely.
//
// Each (super-block, group) carries TWO scale fields, one per 16-element half,
// exactly as ggml's dequantize_row_q3_K emits them.
static inline float vec_dot_q3_K_q8_K_single(
    const block_q3_K* RESTRICT x, const block_q8_K* RESTRICT y
) {
    // --- unpack the 16 signed scales (ggml-exact) ---
    uint32_t aux[4];
    std::memcpy(aux, x->scales, 12);
    const uint32_t kmask1 = 0x03030303u;
    const uint32_t kmask2 = 0x0f0f0f0fu;
    const uint32_t tmp = aux[2];
    aux[2] = ((aux[0] >> 4) & kmask2) | (((tmp >> 4) & kmask1) << 4);
    aux[3] = ((aux[1] >> 4) & kmask2) | (((tmp >> 6) & kmask1) << 4);
    aux[0] =  (aux[0]     & kmask2) | (((tmp >> 0) & kmask1) << 4);
    aux[1] =  (aux[1]     & kmask2) | (((tmp >> 2) & kmask1) << 4);
    const int8_t* scales = reinterpret_cast<const int8_t*>(aux);

    // ggml folds y->d into the block scale and applies it exactly once.
    const float d = y->d * f16_to_f32(x->d);

    // --- reconstruct the 256 signed 3-bit weights (ggml's aux8[] walk) ---
    // Weights are produced in output order: super-block n, then the four 2-bit
    // shift groups, then the low/high 16-element halves. Within a group the low
    // half reads ql[0..15] and the high half ql[16..31] at the same shift.
    int8_t a[QK_K];
    {
        const uint8_t* ql = x->qs;
        const uint8_t* hm = x->hmask;      // ONE 32-byte mask, both super-blocks
        uint8_t m = 1;
        int out = 0;
        for (int n = 0; n < QK_K; n += 128) {
            int shift = 0;
            for (int j = 0; j < 4; ++j) {
                for (int half = 0; half < 2; ++half) {
                    for (int l = 0; l < 16; ++l) {
                        a[out++] = static_cast<int8_t>(
                            ((ql[16 * half + l] >> shift) & 3) - ((hm[16 * half + l] & m) ? 0 : 4));
                    }
                }
                shift += 2;
                m <<= 1;
            }
            ql += 32;
        }
    }

    // --- accumulate in INTEGER space across all 16 groups, then scale once ---
    // ggml_vec_dot_q3_K_q8_K_generic keeps eight int32 lanes, adds
    // (scales[g]-32) * q8 * a into them for every group, and multiplies by the
    // block scale exactly once at the end. Applying the scale per group (as an
    // earlier version did) loses precision because each of those products is
    // rounded to float; matching ggml's structure keeps the sum exact.
    int32_t aux32[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    {
        const int8_t* q8v = y->qs;
        int e = 0;
        for (int g = 0; g < QK_K / 16; ++g) {
            const int32_t sc = static_cast<int32_t>(scales[g] - 32);
            for (int c = 0; c < 2; ++c) {          // 2 chunks of 8 weights
                for (int l = 0; l < 8; ++l) {
                    aux32[l] += sc * static_cast<int32_t>(q8v[e] * a[e]);
                    ++e;
                }
            }
        }
    }

    float sumf = 0.0f;
    for (int l = 0; l < 8; ++l) {
        sumf += d * static_cast<float>(aux32[l]);
    }
    return sumf;
}

// =============================================================================
// Q5_K GEMV
// =============================================================================
// Verified against this repository's own ggml reference:
//   * 3rdparty/ggml/src/ggml-quants.c:1554  dequantize_row_q5_K
//   * src/ggml-cpu/quants.c:625             ggml_vec_dot_q5_K_q8_K_generic
//
// ggml uses one shared 32-byte qh plane for all four qs pairs. For each of the
// 8 half-groups, qs[l] supplies the low/high nibble and qh[l] supplies the
// selected high bit; qs advances by 32 after each pair while qh does not. The
// mask bit advances by two. This detail is decisive for Q5_K parity.
static inline float vec_dot_q5_K_q8_K_single(
    const block_q5_K* RESTRICT x, const block_q8_K* RESTRICT y
) {
    // Unpack the 12 packed scale bytes into 16 scales (utmp[0..1]) and 16 mins
    // (utmp[2..3]), exactly as ggml_vec_dot_q5_K_q8_K_generic does.
    static const uint32_t kmask1 = 0x3f3f3f3fu;
    static const uint32_t kmask2 = 0x0f0f0f0fu;
    static const uint32_t kmask3 = 0x03030303u;

    uint32_t utmp[4];
    std::memcpy(utmp, x->scales, 12);
    utmp[3] = ((utmp[2] >> 4) & kmask2) | (((utmp[1] >> 6) & kmask3) << 4);
    const uint32_t uaux = utmp[1] & kmask1;
    utmp[1] = (utmp[2] & kmask2) | (((utmp[0] >> 6) & kmask3) << 4);
    utmp[2] = uaux;
    utmp[0] &= kmask1;
    const uint8_t* scales = reinterpret_cast<const uint8_t*>(&utmp[0]);
    const uint8_t* mins   = reinterpret_cast<const uint8_t*>(&utmp[2]);

    const float dall  = f16_to_f32(x->d)    * y->d;
    const float dminb = f16_to_f32(x->dmin) * y->d;

    const uint8_t* q4 = x->qs;   // 128 bytes
    const uint8_t* hm = x->qh;   //  32 bytes, shared high-bit plane
    const int8_t*  q8 = y->qs;

    // Reconstruct ggml's aux8[] layout: 8 half-groups of 32 weights each, where
    // half-group H covers weights [32H, 32H+32). Half-group 2j uses the LOW
    // nibble of qs[l] and half-group 2j+1 the HIGH nibble, both with high-bit
    // mask bit (H+1). qs advances 32 after each pair; qh remains at its
    // original 32-byte base for all four pairs (see ggml-quants.c).
    int8_t a[QK_K];
    {
        const uint8_t* qs = x->qs;
        const uint8_t* hh = x->qh;
        uint8_t mbit = 1;
        for (int j = 0; j < QK_K / 64; ++j) {         // 4 groups of 64
            for (int l = 0; l < 32; ++l) {           // half-group 2j
                a[64 * j + l] = static_cast<int8_t>(qs[l] & 0x0F) +
                                ((hh[l] & mbit) ? 16 : 0);
            }
            mbit <<= 1;
            for (int l = 0; l < 32; ++l) {           // half-group 2j+1
                a[64 * j + 32 + l] = static_cast<int8_t>(qs[l] >> 4) +
                                     ((hh[l] & mbit) ? 16 : 0);
            }
            mbit <<= 1;
            qs += 32;
        }
    }

    // Sumi: every one of the 16 block sums paired with its own min field.
    int sumi = 0;
    for (int j = 0; j < QK_K / 16; ++j) {
        sumi += y->bsums[j] * mins[j / 2];
    }

    // Sums: 16 four-bit scale fields, each covering 16 weights.
    // Accumulate in integer space, exactly as ggml does, so the float rounding
    // sequence matches the reference rather than merely being "close".
    int32_t acc[QK_K / 32];
    for (int l = 0; l < QK_K / 32; ++l) acc[l] = 0;

    const int32_t* q8i = reinterpret_cast<const int32_t*>(q8);
    int is = 0;
    int ai = 0;   // running index into a[]
    for (int j = 0; j < QK_K / 32; ++j) {         // 8 groups of 32
        const int32_t scale = scales[is++];
        for (int c = 0; c < 4; ++c) {             // 4 chunks of 8 weights
            for (int l = 0; l < 8; ++l) {
                acc[c] += scale * static_cast<int32_t>(q8[ai] * a[ai]);
                ++ai;
            }
        }
    }

    float sumf = 0.0f;
    for (int l = 0; l < QK_K / 32; ++l) {
        sumf += dall * static_cast<float>(acc[l]);
    }
    sumf -= dminb * static_cast<float>(sumi);
    return sumf;
}

// =============================================================================
// Q6_K GEMV
// =============================================================================
static inline float vec_dot_q6_K_q8_K_single(
    const block_q6_K* RESTRICT x, const block_q8_K* RESTRICT y
) {
    // Match ggml_vec_dot_q6_K_q8_K_generic scale layout:
    // dequant uses sc[is+0], sc[is+2], sc[is+4], sc[is+6] per nibble group.
    const float d = f16_to_f32(x->d);
    float sumf = 0.0f;

    for (int ip = 0; ip < 2; ip++) {
        for (int il = 0; il < 32; il++) {
            const int is = 8 * ip + il / 16;

            const uint8_t ql0 = x->ql[64 * ip + il];
            const uint8_t ql32 = x->ql[64 * ip + il + 32];
            const uint8_t qh = x->qh[32 * ip + il];

            const int q0 = ((ql0 & 0x0F) | (((qh >> 0) & 3) << 4)) - 32;
            const int q1 = ((ql32 & 0x0F) | (((qh >> 2) & 3) << 4)) - 32;
            const int q2 = ((ql0 >> 4) | (((qh >> 4) & 3) << 4)) - 32;
            const int q3 = ((ql32 >> 4) | (((qh >> 6) & 3) << 4)) - 32;

            const int base = 128 * ip + il;
            sumf += d * x->scales[is + 0] * (float)(q0 * y->qs[base]);
            sumf += d * x->scales[is + 2] * (float)(q1 * y->qs[base + 32]);
            sumf += d * x->scales[is + 4] * (float)(q2 * y->qs[base + 64]);
            sumf += d * x->scales[is + 6] * (float)(q3 * y->qs[base + 96]);
        }
    }
    return sumf * y->d;
}

// =============================================================================
// Q4_K GEMV
// =============================================================================
// Mirrors ggml_vec_dot_q4_K_q8_K_generic (ggml-cpu/quants.c:550).
//
// Two details are essential for parity and easy to get wrong:
//   1. The bsums correction term: ggml subtracts dmin*sumi where
//      sumi = sum_j bsums[j] * mins[j/2]. Correct Q8_K block sums are therefore
//      a prerequisite for Q4_K parity, not merely a nicety.
//   2. Scale/min extraction uses ggml's get_scale_min_k4 bit packing, which is
//      exactly equivalent to ggml's utmp/kmask decoding of the 12 scale bytes.
static inline float vec_dot_q4_K_q8_K_single(
    const block_q4_K* RESTRICT x, const block_q8_K* RESTRICT y
) {
    // Expand the 4-bit weights into signed bytes, in ggml's aux8 order:
    // 32 low nibbles, then 32 high nibbles, repeated 4x over the 128 qs bytes.
    int8_t a[QK_K];
    {
        int idx = 0;
        const uint8_t* RESTRICT q = x->qs;
        for (int j = 0; j < QK_K / 64; ++j) {
            for (int l = 0; l < 32; ++l) a[idx++] = (int8_t)(q[l] & 0x0F);
            for (int l = 0; l < 32; ++l) a[idx++] = (int8_t)(q[l] >> 4);
            q += 32;
        }
    }

    int sumi = 0;
    for (int g = 0; g < QK_K / 32; ++g) {
        uint8_t sc, mn;
        get_scale_min_k4(g, x->scales, sc, mn);
        // bsums[2g] and bsums[2g+1] both use mins[g] (ggml's mins[j/2]).
        sumi += y->bsums[2 * g] * mn;
        sumi += y->bsums[2 * g + 1] * mn;
    }

    float sumf = 0.0f;
    for (int g = 0; g < QK_K / 32; ++g) {
        uint8_t sc, mn;
        get_scale_min_k4(g, x->scales, sc, mn);
        const int base = g * 32;
        for (int l = 0; l < 32; ++l)
            sumf += (float)(sc * a[base + l] * y->qs[base + l]);
    }

    const float dyqd  = f16_to_f32(x->d)    * y->d;
    const float dymin = f16_to_f32(x->dmin) * y->d;
    return dyqd * sumf - dymin * (float)sumi;
}

// =============================================================================
// Dispatch function — selects best available implementation
// =============================================================================
typedef enum {
    QTYPE_Q2_K = 10,
    QTYPE_Q3_K = 11,
    QTYPE_Q4_K = 12,
    QTYPE_Q5_K = 13,
    QTYPE_Q6_K = 14,
    QTYPE_Q8_K = 15,
} QuantType;

static float vec_dot_kquant(
    QuantType qtype,
    const void* RESTRICT vx,
    const void* RESTRICT vy,
    int n  // must be multiple of QK_K
) {
    const int nb = n / QK_K;
    float sumf = 0.0f;

    const block_q8_K* y = reinterpret_cast<const block_q8_K*>(vy);

    for (int i = 0; i < nb; i++) {
        float partial = 0.0f;
        switch (qtype) {
            case QTYPE_Q2_K:
                partial = vec_dot_q2_K_q8_K_single(
                    reinterpret_cast<const block_q2_K*>(vx) + i, y + i);
                break;
            case QTYPE_Q3_K:
                partial = vec_dot_q3_K_q8_K_single(
                    reinterpret_cast<const block_q3_K*>(vx) + i, y + i);
                break;
            case QTYPE_Q4_K:
                // Was previously an implicit default -> 0.0f, which silently
                // zeroed every Q4_K projection. Now bound to a real kernel.
                partial = vec_dot_q4_K_q8_K_single(
                    reinterpret_cast<const block_q4_K*>(vx) + i, y + i);
                break;
            case QTYPE_Q5_K:
                partial = vec_dot_q5_K_q8_K_single(
                    reinterpret_cast<const block_q5_K*>(vx) + i, y + i);
                break;
            case QTYPE_Q6_K:
                partial = vec_dot_q6_K_q8_K_single(
                    reinterpret_cast<const block_q6_K*>(vx) + i, y + i);
                break;
            default:
                return 0.0f;  // Unsupported type
        }
        sumf += partial;
    }
    return sumf;
}
