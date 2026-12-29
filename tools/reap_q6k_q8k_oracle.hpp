// reap_q6k_q8k_oracle.hpp — Independent CPU Q6_K x Q8_K reference oracle (REAP Sprint A).
//
// PURPOSE: an independent, scalar, CPU-only reference for the Q6_K x Q8_K dot
// product used to validate the production GPU kernel WITHOUT reusing that
// kernel's arithmetic (no circular validation). It follows the canonical GGML
// block layout (public format), dequantizes both operands to float, and
// accumulates in float64. The FP32-quantization-error measurement is kept
// separate (see DotResult::vs_fp32) — this oracle is the Q6_KxQ8_K contract,
// not an FP32 reference.
//
// Header-only, no external deps. Build with any C++17 compiler.

#pragma once
#include <cstdint>
#include <cstring>
#include <cmath>
#include <vector>
#include <string>

namespace reap_oracle {

static constexpr int QK_K = 256;

// Canonical GGML block layouts (format only; arithmetic implemented below).
// Packed (no alignment padding) so they map 1:1 to on-disk GGUF bytes.
struct BlockQ6K {
    uint8_t ql[QK_K / 2];       // 128: 4-bit low bits
    uint8_t qh[QK_K / 4];       // 64:  2-bit high bits
    int8_t  scales[QK_K / 16];  // 16:  per-sub-block int8 scale
    uint8_t d[2];               // fp16 block scale
};  // 210 bytes
struct BlockQ8K {
    int8_t   qs[QK_K];          // 256
    uint16_t bsums[QK_K / 16];  // 16 (unused for dot)
    uint8_t  d[2];              // fp16 block scale
};  // 290 bytes

static_assert(sizeof(BlockQ6K) == 210, "Q6_K layout");
static_assert(sizeof(BlockQ8K) == 290, "Q8_K layout");

inline float fp16_to_fp32(uint16_t h) {
    uint32_t sign = (h & 0x8000u) << 16;
    uint32_t exp = (h >> 10) & 0x1Fu;
    uint32_t mant = h & 0x3FFu;
    uint32_t f;
    if (exp == 0) {
        if (mant == 0) { f = sign; }
        else { int e = -1; do { ++e; mant <<= 1; } while ((mant & 0x400u) == 0);
               mant &= 0x3FFu; f = sign | ((127 - 15 - e) << 23) | (mant << 13); }
    } else if (exp == 31) { f = sign | 0x7F800000u | (mant << 13); }
    else { f = sign | ((exp - 15 + 127) << 23) | (mant << 13); }
    float out; std::memcpy(&out, &f, sizeof(out)); return out;
}
inline uint16_t block_scale_bits(const uint8_t d[2]) {
    return (uint16_t)d[0] | ((uint16_t)d[1] << 8);
}

// Dequantize one Q6_K block into 256 floats (independent scalar path).
inline void dequant_q6k(const BlockQ6K& b, float out[QK_K]) {
    const float d = fp16_to_fp32(block_scale_bits(b.d));
    for (int i = 0; i < 16; ++i) {
        const float s = d * (float)b.scales[i];
        for (int j = 0; j < 16; ++j) {
            const int idx = i * 16 + j;
            const uint8_t ql = b.ql[idx / 2];
            const int lo = (idx & 1) ? (ql >> 4) : (ql & 0x0F);
            const uint8_t qh = b.qh[idx / 4];
            const int hi = (qh >> (2 * (idx % 4))) & 0x03;
            const int q = lo | (hi << 4);          // 6-bit unsigned
            out[idx] = s * (float)(q - 32);        // signed, zero-point 32
        }
    }
}

inline void dequant_q8k(const BlockQ8K& b, float out[QK_K]) {
    const float d = fp16_to_fp32(block_scale_bits(b.d));
    for (int i = 0; i < QK_K; ++i) out[i] = d * (float)b.qs[i];
}

struct DotResult {
    double q6k_q8k = 0.0;   // independent oracle dot
    double vs_fp32 = 0.0;   // separate FP32-quantization-error measurement
    double max_abs = 0.0;
    double rms = 0.0;
    double cosine = 0.0;
};

// Independent Q6_K x Q8_K dot over one block each. `fp32_ref` (optional) is a
// full-precision activation row used ONLY for the separate error measurement.
inline DotResult dot_q6k_q8k(const BlockQ6K& a, const BlockQ8K& x,
                             const float* fp32_ref = nullptr) {
    float qa[QK_K], qx[QK_K];
    dequant_q6k(a, qa);
    dequant_q8k(x, qx);
    double dot = 0.0, aa = 0.0, xx = 0.0;
    DotResult r;
    for (int i = 0; i < QK_K; ++i) {
        dot += (double)qa[i] * (double)qx[i];
        aa += (double)qa[i] * (double)qa[i];
        xx += (double)qx[i] * (double)qx[i];
        if (fp32_ref) {
            const double d = (double)qx[i] - (double)fp32_ref[i];
            r.vs_fp32 += d * d;
            if (std::fabs(d) > r.max_abs) r.max_abs = std::fabs(d);
        }
    }
    r.q6k_q8k = dot;
    r.cosine = (aa > 0 && xx > 0) ? dot / std::sqrt(aa * xx) : 0.0;
    if (fp32_ref) r.rms = std::sqrt(r.vs_fp32 / QK_K);
    return r;
}

// Dot over nBlocks from raw packed buffers, with explicit geometry validation.
// Returns false (and sets err) on negative counts or truncated/insufficient
// input — never reads past the provided buffers.
inline bool dot_q6k_q8k_blocks(const uint8_t* a, size_t aBytes,
                               const uint8_t* x, size_t xBytes, int nBlocks,
                               double& out, std::string& err) {
    if (nBlocks < 0) { err = "negative block count"; return false; }
    const size_t needA = (size_t)nBlocks * sizeof(BlockQ6K);
    const size_t needX = (size_t)nBlocks * sizeof(BlockQ8K);
    if (aBytes < needA) { err = "q6k buffer truncated"; return false; }
    if (xBytes < needX) { err = "q8k buffer truncated"; return false; }
    out = 0.0;
    for (int b = 0; b < nBlocks; ++b) {
        BlockQ6K ba; std::memcpy(&ba, a + (size_t)b * sizeof(BlockQ6K), sizeof(ba));
        BlockQ8K bx; std::memcpy(&bx, x + (size_t)b * sizeof(BlockQ8K), sizeof(bx));
        out += dot_q6k_q8k(ba, bx).q6k_q8k;
    }
    return true;
}

} // namespace reap_oracle