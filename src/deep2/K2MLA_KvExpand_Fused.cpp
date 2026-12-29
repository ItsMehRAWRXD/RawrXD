// K2MLA_KvExpand_Fused.cpp — host expansion of the compressed KV latent.
//
// GGUF layouts:
//   attn_k_b  [qkNopeHeadDim, kvLoraRank, numHeads]  (stored transposed)
//   attn_v_b  [kvLoraRank, vHeadDim, numHeads]
//   attn_kv_b [kvLoraRank, numHeads * (qkNopeHeadDim + vHeadDim)]
#include "K2MLA_KvExpand_Fused.hpp"
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <vector>
#include <immintrin.h>

namespace Deep2 {
namespace {

inline float fp16ToFloat(uint16_t h) {
    const uint32_t sign = (h >> 15) & 0x1;
    const uint32_t exp = (h >> 10) & 0x1F;
    uint32_t mant = h & 0x3FF;
    uint32_t f;
    if (exp == 0) {
        if (mant == 0) { f = sign << 31; }
        else {
            int e = -1;
            do { e++; mant <<= 1; } while (!(mant & 0x400));
            mant &= 0x3FF;
            f = (sign << 31) | ((127 - 15 - e) << 23) | (mant << 13);
        }
    } else if (exp == 31) {
        f = (sign << 31) | (0xFF << 23) | (mant << 13);
    } else {
        f = (sign << 31) | ((exp + 127 - 15) << 23) | (mant << 13);
    }
    float result;
    memcpy(&result, &f, sizeof(float));
    return result;
}

#pragma pack(push, 1)
struct Q4_K_Block {
    uint16_t d;
    uint16_t dmin;
    uint8_t scales[12];
    uint8_t qs[128];
};
struct Q8_0_Block {
    uint16_t d;
    int8_t qs[32];
};
#pragma pack(pop)
static_assert(sizeof(Q4_K_Block) == 144, "Q4_K_Block must be 144 bytes");
static_assert(sizeof(Q8_0_Block) == 34, "Q8_0_Block must be 34 bytes");

inline void unpackQ4KScaleMin(const uint8_t* scales, int j, uint8_t& sc, uint8_t& m) {
    if (j < 4) {
        sc = scales[j] & 63;
        m = scales[j + 4] & 63;
    } else {
        sc = (scales[j + 4] & 0x0F) | ((scales[j - 4] >> 6) << 4);
        m = (scales[j + 4] >> 4) | ((scales[j] >> 6) << 4);
    }
}

inline float hsum256(__m256 v) {
    __m128 s = _mm_add_ps(_mm256_castps256_ps128(v), _mm256_extractf128_ps(v, 1));
    s = _mm_add_ps(s, _mm_movehl_ps(s, s));
    s = _mm_add_ss(s, _mm_shuffle_ps(s, s, 1));
    return _mm_cvtss_f32(s);
}

inline __m256 loadI8x8(const int8_t* p) {
    return _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(_mm_loadl_epi64(reinterpret_cast<const __m128i*>(p))));
}

// Decodes one 32-value Q4_K sub-block into four AVX2 vectors.
inline void q4kSubBlock(const Q4_K_Block* b, int j, float d, float dmin, __m256 out[4]) {
    uint8_t sc, m;
    unpackQ4KScaleMin(b->scales, j, sc, m);
    const __m256 scale = _mm256_set1_ps(d * sc);
    const __m256 bias = _mm256_set1_ps(-(dmin * m));
    const uint8_t* q = b->qs + (j >> 1) * 32;
    const __m128i mask = _mm_set1_epi8(0x0F);
    __m128i lo = _mm_loadu_si128(reinterpret_cast<const __m128i*>(q));
    __m128i hi = _mm_loadu_si128(reinterpret_cast<const __m128i*>(q + 16));
    if (j & 1) {
        lo = _mm_srli_epi16(lo, 4);
        hi = _mm_srli_epi16(hi, 4);
    }
    lo = _mm_and_si128(lo, mask);
    hi = _mm_and_si128(hi, mask);
    out[0] = _mm256_fmadd_ps(_mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(lo)), scale, bias);
    out[1] = _mm256_fmadd_ps(_mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(_mm_srli_si128(lo, 8))), scale, bias);
    out[2] = _mm256_fmadd_ps(_mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(hi)), scale, bias);
    out[3] = _mm256_fmadd_ps(_mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(_mm_srli_si128(hi, 8))), scale, bias);
}

size_t rowBytes(KvExpandQuantType t, size_t n) {
    switch (t) {
        case KvExpandQuantType::F32: return n * sizeof(float);
        case KvExpandQuantType::Q8_0: return (n % 32) ? 0 : (n / 32) * sizeof(Q8_0_Block);
        case KvExpandQuantType::Q4_K: return (n % 256) ? 0 : (n / 256) * sizeof(Q4_K_Block);
        default: return 0;
    }
}

float dotRow(KvExpandQuantType t, const uint8_t* row, const float* x, size_t n) {
    __m256 a0 = _mm256_setzero_ps(), a1 = _mm256_setzero_ps();
    __m256 a2 = _mm256_setzero_ps(), a3 = _mm256_setzero_ps();
    float tail = 0.0f;
    if (t == KvExpandQuantType::Q8_0) {
        const Q8_0_Block* b = reinterpret_cast<const Q8_0_Block*>(row);
        for (size_t i = 0; i < n / 32; ++i, ++b, x += 32) {
            const __m256 d = _mm256_set1_ps(fp16ToFloat(b->d));
            __m256 s0 = _mm256_mul_ps(loadI8x8(b->qs), _mm256_loadu_ps(x));
            __m256 s1 = _mm256_mul_ps(loadI8x8(b->qs + 8), _mm256_loadu_ps(x + 8));
            s0 = _mm256_fmadd_ps(loadI8x8(b->qs + 16), _mm256_loadu_ps(x + 16), s0);
            s1 = _mm256_fmadd_ps(loadI8x8(b->qs + 24), _mm256_loadu_ps(x + 24), s1);
            a0 = _mm256_fmadd_ps(s0, d, a0);
            a1 = _mm256_fmadd_ps(s1, d, a1);
        }
    } else if (t == KvExpandQuantType::Q4_K) {
        const Q4_K_Block* b = reinterpret_cast<const Q4_K_Block*>(row);
        for (size_t i = 0; i < n / 256; ++i, ++b) {
            const float d = fp16ToFloat(b->d), dmin = fp16ToFloat(b->dmin);
            for (int j = 0; j < 8; ++j, x += 32) {
                __m256 w[4];
                q4kSubBlock(b, j, d, dmin, w);
                a0 = _mm256_fmadd_ps(w[0], _mm256_loadu_ps(x), a0);
                a1 = _mm256_fmadd_ps(w[1], _mm256_loadu_ps(x + 8), a1);
                a2 = _mm256_fmadd_ps(w[2], _mm256_loadu_ps(x + 16), a2);
                a3 = _mm256_fmadd_ps(w[3], _mm256_loadu_ps(x + 24), a3);
            }
        }
    } else {
        const float* w = reinterpret_cast<const float*>(row);
        size_t i = 0;
        for (; i + 8 <= n; i += 8) a0 = _mm256_fmadd_ps(_mm256_loadu_ps(w + i), _mm256_loadu_ps(x + i), a0);
        for (; i < n; ++i) tail += w[i] * x[i];
    }
    return hsum256(_mm256_add_ps(_mm256_add_ps(a0, a1), _mm256_add_ps(a2, a3))) + tail;
}

// out[0..n) += s * decode(row)
void axpyRow(KvExpandQuantType t, const uint8_t* row, float s, float* out, size_t n) {
    const __m256 sv = _mm256_set1_ps(s);
    if (t == KvExpandQuantType::Q8_0) {
        const Q8_0_Block* b = reinterpret_cast<const Q8_0_Block*>(row);
        for (size_t i = 0; i < n / 32; ++i, ++b, out += 32) {
            const __m256 d = _mm256_mul_ps(sv, _mm256_set1_ps(fp16ToFloat(b->d)));
            for (int k = 0; k < 32; k += 8)
                _mm256_storeu_ps(out + k, _mm256_fmadd_ps(loadI8x8(b->qs + k), d, _mm256_loadu_ps(out + k)));
        }
    } else if (t == KvExpandQuantType::Q4_K) {
        const Q4_K_Block* b = reinterpret_cast<const Q4_K_Block*>(row);
        for (size_t i = 0; i < n / 256; ++i, ++b) {
            const float d = fp16ToFloat(b->d), dmin = fp16ToFloat(b->dmin);
            for (int j = 0; j < 8; ++j, out += 32) {
                __m256 w[4];
                q4kSubBlock(b, j, d, dmin, w);
                for (int k = 0; k < 4; ++k)
                    _mm256_storeu_ps(out + k * 8, _mm256_fmadd_ps(w[k], sv, _mm256_loadu_ps(out + k * 8)));
            }
        }
    } else {
        const float* w = reinterpret_cast<const float*>(row);
        size_t i = 0;
        for (; i + 8 <= n; i += 8)
            _mm256_storeu_ps(out + i, _mm256_fmadd_ps(_mm256_loadu_ps(w + i), sv, _mm256_loadu_ps(out + i)));
        for (; i < n; ++i) out[i] += s * w[i];
    }
}

template <typename F>
void parallelHeads(size_t heads, F&& fn) {
    unsigned nt = std::thread::hardware_concurrency();
    nt = (std::max)(1u, (std::min)(nt, 16u));
    if (heads < 16 || nt == 1) { fn(size_t(0), heads); return; }
    std::vector<std::thread> pool;
    pool.reserve(nt - 1);
    for (unsigned t = 1; t < nt; ++t) {
        const size_t h0 = heads * t / nt, h1 = heads * (t + 1) / nt;
        pool.emplace_back([&fn, h0, h1]() { fn(h0, h1); });
    }
    fn(size_t(0), heads / nt);
    for (auto& th : pool) th.join();
}

bool disabledByEnv() {
    const char* f = std::getenv("DEEP2_MLA_FUSED_KV");
    return f && f[0] == '0';
}

}  // namespace

bool MLA_KvExpand_Fused(
    const void* kWeights, const void* vWeights, const float* compressedKV,
    float* kOut, float* vOut, size_t numHeads, size_t qkNopeHeadDim,
    size_t vHeadDim, size_t kvLoraRank,
    KvExpandQuantType kQuantType, KvExpandQuantType vQuantType) {
    if (!kWeights || !vWeights || !compressedKV || !kOut || !vOut) return false;
    if (!numHeads || !kvLoraRank || !qkNopeHeadDim || !vHeadDim || disabledByEnv()) return false;
    const size_t kRow = rowBytes(kQuantType, qkNopeHeadDim);
    const size_t vRow = rowBytes(vQuantType, kvLoraRank);
    if (!kRow || !vRow) return false;
    const uint8_t* kb = static_cast<const uint8_t*>(kWeights);
    const uint8_t* vb = static_cast<const uint8_t*>(vWeights);
    parallelHeads(numHeads, [&](size_t h0, size_t h1) {
        for (size_t h = h0; h < h1; ++h) {
            float* ko = kOut + h * qkNopeHeadDim;
            std::fill(ko, ko + qkNopeHeadDim, 0.0f);
            const uint8_t* kh = kb + h * kvLoraRank * kRow;
            for (size_t c = 0; c < kvLoraRank; ++c)
                axpyRow(kQuantType, kh + c * kRow, compressedKV[c], ko, qkNopeHeadDim);
            const uint8_t* vh = vb + h * vHeadDim * vRow;
            float* vo = vOut + h * vHeadDim;
            for (size_t r = 0; r < vHeadDim; ++r)
                vo[r] = dotRow(vQuantType, vh + r * vRow, compressedKV, kvLoraRank);
        }
    });
    return true;
}

bool MLA_KvExpand_Fused_SingleWeight(
    const void* fusedWeights, const float* compressedKV, float* kOut, float* vOut,
    size_t numHeads, size_t qkNopeHeadDim, size_t vHeadDim, size_t kvLoraRank,
    KvExpandQuantType quantType) {
    if (!fusedWeights || !compressedKV || !kOut || !vOut) return false;
    if (!numHeads || !kvLoraRank || disabledByEnv()) return false;
    const size_t rb = rowBytes(quantType, kvLoraRank);
    if (!rb) return false;
    const size_t per = qkNopeHeadDim + vHeadDim;
    const uint8_t* base = static_cast<const uint8_t*>(fusedWeights);
    parallelHeads(numHeads, [&](size_t h0, size_t h1) {
        for (size_t h = h0; h < h1; ++h) {
            const uint8_t* hb = base + h * per * rb;
            for (size_t r = 0; r < qkNopeHeadDim; ++r)
                kOut[h * qkNopeHeadDim + r] = dotRow(quantType, hb + r * rb, compressedKV, kvLoraRank);
            for (size_t r = 0; r < vHeadDim; ++r)
                vOut[h * vHeadDim + r] = dotRow(quantType, hb + (qkNopeHeadDim + r) * rb, compressedKV, kvLoraRank);
        }
    });
    return true;
}

bool MLA_KvExpand_Fused_Available() { return true; }

}  // namespace Deep2
