#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cmath>
#include <algorithm>

namespace RawrXD::Deep2 {

static constexpr int QK_K = 256;

struct block_q4_K {
    uint16_t d;
    uint16_t dmin;
    uint8_t  scales[12];
    uint8_t  qs[128];
};

struct block_q6_K {
    uint8_t  ql[128];
    uint8_t  qh[64];
    int8_t   scales[16];
    uint16_t d;
};

static_assert(sizeof(block_q4_K) == 144, "Q4_K layout mismatch");
static_assert(sizeof(block_q6_K) == 210, "Q6_K layout mismatch");

inline float fp16_to_fp32(uint16_t h)
{
    const uint32_t sign = (uint32_t)(h & 0x8000u) << 16;
    const uint32_t exp  = (h >> 10) & 0x1Fu;
    const uint32_t mant = h & 0x3FFu;

    uint32_t out;

    if (exp == 0) {
        if (mant == 0) {
            out = sign;
        } else {
            uint32_t m = mant;
            int e = -1;

            while ((m & 0x400u) == 0) {
                m <<= 1;
                --e;
            }

            m &= 0x3FFu;
            out = sign |
                  (uint32_t)(127 - 15 + e + 1) << 23 |
                  (m << 13);
        }
    }
    else if (exp == 31) {
        out = sign | 0x7F800000u | (mant << 13);
    }
    else {
        out = sign |
              ((exp + (127 - 15)) << 23) |
              (mant << 13);
    }

    float f;
    std::memcpy(&f, &out, sizeof(f));
    return f;
}

/*
 * Exact scalar Q4_K reference decoder.
 *
 * Layout:
 *   d
 *   dmin
 *   scales[12]
 *   qs[128]
 *
 * 256 weights, grouped into 8 groups of 32.
 */
inline void dequant_q4_k(
    const block_q4_K& b,
    float* dst)
{
    const float d    = fp16_to_fp32(b.d);
    const float dmin = fp16_to_fp32(b.dmin);

    int sc[8];
    int mn[8];

    for (int j = 0; j < 4; ++j) {
        sc[j] =
            b.scales[j] & 63;

        mn[j] =
            b.scales[j + 4] & 63;

        sc[j + 4] =
            (b.scales[j + 8] & 0x0Fu) |
            ((b.scales[j] >> 6) << 4);

        mn[j + 4] =
            (b.scales[j + 8] >> 4) |
            ((b.scales[j + 4] >> 6) << 4);
    }

    // ggml dequantize_row_q4_K: paired groups share one 32-byte qs window
    const uint8_t* q = b.qs;
    float* y = dst;
    for (int is = 0; is < 8; is += 2) {
        const float d1 = d * (float)sc[is];
        const float m1 = dmin * (float)mn[is];
        const float d2 = d * (float)sc[is + 1];
        const float m2 = dmin * (float)mn[is + 1];
        for (int l = 0; l < 32; ++l) *y++ = d1 * (float)(q[l] & 0x0F) - m1;
        for (int l = 0; l < 32; ++l) *y++ = d2 * (float)(q[l] >> 4) - m2;
        q += 32;
    }
}

/*
 * Exact scalar Q6_K reference decoder.
 */
inline void dequant_q6_k(
    const block_q6_K& b,
    float* dst)
{
    const float d = fp16_to_fp32(b.d);

    int idx = 0;

    for (int n = 0; n < QK_K; n += 128) {
        for (int l = 0; l < 32; ++l) {
            const uint8_t q1 =
                (b.ql[l] >> 0) & 0x0F;

            const uint8_t q2 =
                (b.ql[l + 32] >> 0) & 0x0F;

            const uint8_t qh1 =
                (b.qh[l] >> 0) & 0x03;

            const uint8_t qh2 =
                (b.qh[l] >> 2) & 0x03;

            const int qv1 =
                (int)(q1 | (qh1 << 4)) - 32;

            const int qv2 =
                (int)(q2 | (qh2 << 4)) - 32;

            const int sc0 =
                b.scales[l / 16];

            const int sc1 =
                b.scales[8 + l / 16];

            dst[idx++] =
                d * (float)sc0 * (float)qv1;

            dst[idx++] =
                d * (float)sc1 * (float)qv2;
        }

        /*
         * The upper two-bit planes.
         */
        for (int l = 0; l < 32; ++l) {
            const uint8_t q1 =
                (b.ql[64 + l] >> 0) & 0x0F;

            const uint8_t q2 =
                (b.ql[96 + l] >> 0) & 0x0F;

            const uint8_t qh1 =
                (b.qh[l] >> 4) & 0x03;

            const uint8_t qh2 =
                (b.qh[l] >> 6) & 0x03;

            const int qv1 =
                (int)(q1 | (qh1 << 4)) - 32;

            const int qv2 =
                (int)(q2 | (qh2 << 4)) - 32;

            const int sc0 =
                b.scales[4 + l / 16];

            const int sc1 =
                b.scales[12 + l / 16];

            dst[idx++] =
                d * (float)sc0 * (float)qv1;

            dst[idx++] =
                d * (float)sc1 * (float)qv2;
        }
    }
}

/*
 * Reference dot products.
 */
inline float dot_q4_k(
    const block_q4_K* blocks,
    const float* x,
    size_t n)
{
    float sum = 0.0f;

    size_t pos = 0;

    while (pos < n) {
        float tmp[QK_K];

        dequant_q4_k(blocks[pos / QK_K], tmp);

        const size_t count =
            std::min<size_t>(QK_K, n - pos);

        for (size_t i = 0; i < count; ++i)
            sum += tmp[i] * x[pos + i];

        pos += count;
    }

    return sum;
}

inline float dot_q6_k(
    const block_q6_K* blocks,
    const float* x,
    size_t n)
{
    float sum = 0.0f;

    size_t pos = 0;

    while (pos < n) {
        float tmp[QK_K];

        dequant_q6_k(blocks[pos / QK_K], tmp);

        const size_t count =
            std::min<size_t>(QK_K, n - pos);

        for (size_t i = 0; i < count; ++i)
            sum += tmp[i] * x[pos + i];

        pos += count;
    }

    return sum;
}

/*
 * ============================================================================
 * Gate 2 — CPU reference NVFP4 decoder (NVIDIA 4-bit floating point, E2M1)
 *
 * Standard GGML block_nvfp4 layout (36 bytes per 64-element block):
 *   qs[32]   : packed E2M1 values, 2 elements per byte (4 bits each)
 *   scales[4]: E4M3 scale, one per 16 elements
 *
 * NVFP4 E2M1 value (per element):
 *   nibble bits: S E E M
 *   sign  = bit 3
 *   exp   = bits 2-1 (biased by 1, i.e. exp_field - 1)
 *   mant  = bit 0
 *   value = (-1)^sign * 2^(exp-1) * (1 + mant * 0.5)
 *
 * Special cases:
 *   exp_field == 0: subnormal, value = 2^(-2) * mant/2  [= 0 or 0.25]
 *   exp_field == 3: reserved / NaN-like, treated as 0
 *
 * Block scale (E4M3 per 16 elements):
 *   E4M3: 1 sign, 4 exponent (bias 7), 3 mantissa
 *   value = (-1)^sign * 2^(exp-7) * (1 + mant/8)
 *   exp==0: subnormal
 *   exp==15: inf/NaN -> 0
 *
 * Final dequantised value = e2m1_value * scale_for_group_of_16
 * ============================================================================
 */

static constexpr int QK_NVFP4 = 64;

struct block_nvfp4_ref {
    uint8_t qs[QK_NVFP4 / 2];   // 32 bytes packed E2M1
    uint8_t scales[QK_NVFP4 / 16]; // 4 bytes E4M3 scales (per 16 elements)
};

static_assert(sizeof(block_nvfp4_ref) == QK_NVFP4 / 2 + QK_NVFP4 / 16,
              "nvfp4 reference block layout mismatch");

inline float e4m3_to_fp32(uint8_t x)
{
    // E4M3: 1 sign bit, 4 exponent bits (bias 7), 3 mantissa bits
    int sign = (x & 0x80) ? -1 : 1;
    int exp = (x >> 3) & 0x0F;
    int mant = x & 0x07;

    if (exp == 0) {
        // Subnormal: 2^(-6) * mantissa/8
        return sign * (float)mant * 0.015625f;
    } else if (exp == 15) {
        // Inf/NaN -> 0
        return 0.0f;
    } else {
        // Normal: 2^(exp - 7) * (1 + mantissa/8)
        return sign * (1.0f + mant * 0.125f) * ldexpf(1.0f, exp - 7);
    }
}

inline float e2m1_to_fp32(uint8_t nibble)
{
    // NVFP4 E2M1: S E E M
    uint8_t sign = (nibble >> 3) & 0x1;
    uint8_t exp = (nibble >> 1) & 0x3;
    uint8_t mant = nibble & 0x1;

    // exp field biased by 1: exp_field 0 -> actual -1, exp_field 3 -> actual 2
    float exponent;
    float mantissa = 1.0f + static_cast<float>(mant) * 0.5f;

    if (exp == 0) {
        // Subnormal: 2^(-2) * mant/2  -> 0 or 0.25
        exponent = 0.25f;
        mantissa = static_cast<float>(mant) * 0.5f; // 0 or 0.5
    } else if (exp == 3) {
        // Reserved -> 0
        return 0.0f;
    } else {
        // Normal: 2^(exp - 1)
        exponent = ldexpf(1.0f, exp - 1);
    }

    float val = exponent * mantissa;
    if (sign) val = -val;
    return val;
}

/*
 * Exact scalar NVFP4 reference decoder.
 * Dequantises one 64-element block into dst[64].
 */
inline void dequant_nvfp4(
    const block_nvfp4_ref& b,
    float* dst)
{
    for (int j = 0; j < QK_NVFP4; ++j) {
        // Extract E2M1 nibble (2 elements per byte)
        uint8_t packed = b.qs[j / 2];
        uint8_t nibble = (j % 2 == 0) ? (packed & 0x0F) : (packed >> 4);

        float e2m1 = e2m1_to_fp32(nibble);

        // E4M3 scale for this 16-element group
        int scale_idx = j / 16;
        float scale = e4m3_to_fp32(b.scales[scale_idx]);

        dst[j] = e2m1 * scale;
    }
}

/*
 * Reference dot product for NVFP4 weights.
 */
inline float dot_nvfp4(
    const block_nvfp4_ref* blocks,
    const float* x,
    size_t n)
{
    float sum = 0.0f;
    size_t pos = 0;

    while (pos < n) {
        float tmp[QK_NVFP4];
        dequant_nvfp4(blocks[pos / QK_NVFP4], tmp);

        const size_t count = std::min<size_t>(QK_NVFP4, n - pos);

        for (size_t i = 0; i < count; ++i)
            sum += tmp[i] * x[pos + i];

        pos += count;
    }

    return sum;
}

/*
 * Compare two float buffers and report max absolute difference.
 * Returns true if all values are within tolerance.
 */
inline bool compare_floats(
    const float* a,
    const float* b,
    size_t n,
    float tolerance,
    float& max_diff_out)
{
    float max_diff = 0.0f;
    for (size_t i = 0; i < n; ++i) {
        float diff = fabsf(a[i] - b[i]);
        if (diff > max_diff) max_diff = diff;
    }
    max_diff_out = max_diff;
    return max_diff <= tolerance;
}

}
