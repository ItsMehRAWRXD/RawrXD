#include "QuantKernels.hpp"

#include <cstring>
#include <immintrin.h>

namespace fabric_infer {
namespace {

inline uint16_t u16(const uint8_t* p) { uint16_t v; std::memcpy(&v, p, 2); return v; }
inline float h2f(uint16_t h) { return _mm_cvtss_f32(_mm_cvtph_ps(_mm_cvtsi32_si128(h))); }
inline float bf2f(uint16_t h) { uint32_t v = uint32_t(h) << 16; float f; std::memcpy(&f, &v, 4); return f; }

inline float hsum(__m256 v) {
    __m128 s = _mm_add_ps(_mm256_castps256_ps128(v), _mm256_extractf128_ps(v, 1));
    s = _mm_add_ps(s, _mm_movehl_ps(s, s));
    s = _mm_add_ss(s, _mm_shuffle_ps(s, s, 1));
    return _mm_cvtss_f32(s);
}

inline void scaleMin(int j, const uint8_t* q, uint8_t& sc, uint8_t& m) {
    if (j < 4) {
        sc = q[j] & 63;
        m = q[j + 4] & 63;
    } else {
        sc = uint8_t((q[j + 4] & 0xF) | ((q[j - 4] >> 6) << 4));
        m = uint8_t((q[j + 4] >> 4) | ((q[j] >> 6) << 4));
    }
}

inline __m256 u8f(__m128i v) { return _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(v)); }
inline __m256 i8f(__m128i v) { return _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(v)); }
inline __m128i ld(const uint8_t* p) { return _mm_loadu_si128(reinterpret_cast<const __m128i*>(p)); }

// Emits 32 consecutive decoded weights as four vectors.
template <typename Emit>
inline void emit32(uint32_t type, const uint8_t* src, size_t n, Emit&& emit) {
    const __m128i m4 = _mm_set1_epi8(0x0F);
    size_t o = 0;
    switch (DType(type)) {
        case DType::Q8_0:
            for (; o < n; o += 32, src += 34) {
                const __m256 d = _mm256_set1_ps(h2f(u16(src)));
                __m128i a = ld(src + 2), b = ld(src + 18);
                emit(o, _mm256_mul_ps(i8f(a), d), _mm256_mul_ps(i8f(_mm_srli_si128(a, 8)), d),
                     _mm256_mul_ps(i8f(b), d), _mm256_mul_ps(i8f(_mm_srli_si128(b, 8)), d));
            }
            break;
        case DType::Q4_K:
            for (; o < n; o += 256, src += 144) {
                const float d = h2f(u16(src)), dm = h2f(u16(src + 2));
                for (int j = 0; j < 8; ++j) {
                    uint8_t sc, m;
                    scaleMin(j, src + 4, sc, m);
                    const __m256 s = _mm256_set1_ps(d * sc), b = _mm256_set1_ps(-dm * m);
                    const uint8_t* q = src + 16 + (j >> 1) * 32;
                    __m128i lo = ld(q), hi = ld(q + 16);
                    if (j & 1) { lo = _mm_srli_epi16(lo, 4); hi = _mm_srli_epi16(hi, 4); }
                    lo = _mm_and_si128(lo, m4);
                    hi = _mm_and_si128(hi, m4);
                    emit(o + j * 32, _mm256_fmadd_ps(u8f(lo), s, b), _mm256_fmadd_ps(u8f(_mm_srli_si128(lo, 8)), s, b),
                         _mm256_fmadd_ps(u8f(hi), s, b), _mm256_fmadd_ps(u8f(_mm_srli_si128(hi, 8)), s, b));
                }
            }
            break;
        case DType::Q5_K:
            for (; o < n; o += 256, src += 176) {
                const float d = h2f(u16(src)), dm = h2f(u16(src + 2));
                const __m128i h0 = ld(src + 16), h1 = ld(src + 32);
                for (int j = 0; j < 8; ++j) {
                    uint8_t sc, m;
                    scaleMin(j, src + 4, sc, m);
                    const __m256 s = _mm256_set1_ps(d * sc), b = _mm256_set1_ps(-dm * m);
                    const uint8_t* q = src + 48 + (j >> 1) * 32;
                    __m128i lo = ld(q), hi = ld(q + 16);
                    if (j & 1) { lo = _mm_srli_epi16(lo, 4); hi = _mm_srli_epi16(hi, 4); }
                    const __m128i bit = _mm_set1_epi8(char(1 << j));
                    const __m128i sixteen = _mm_set1_epi8(16);
                    __m128i b0 = _mm_and_si128(_mm_cmpeq_epi8(_mm_and_si128(h0, bit), bit), sixteen);
                    __m128i b1 = _mm_and_si128(_mm_cmpeq_epi8(_mm_and_si128(h1, bit), bit), sixteen);
                    lo = _mm_or_si128(_mm_and_si128(lo, m4), b0);
                    hi = _mm_or_si128(_mm_and_si128(hi, m4), b1);
                    emit(o + j * 32, _mm256_fmadd_ps(u8f(lo), s, b), _mm256_fmadd_ps(u8f(_mm_srli_si128(lo, 8)), s, b),
                         _mm256_fmadd_ps(u8f(hi), s, b), _mm256_fmadd_ps(u8f(_mm_srli_si128(hi, 8)), s, b));
                }
            }
            break;
        case DType::Q6_K:
            for (; o < n; o += 256, src += 210) {
                const float d = h2f(u16(src + 208));
                const int8_t* sc = reinterpret_cast<const int8_t*>(src + 192);
                const __m128i m2 = _mm_set1_epi8(3), c32 = _mm_set1_epi8(32);
                for (int half = 0; half < 2; ++half) {
                    const uint8_t* ql = src + half * 64;
                    const uint8_t* qh = src + 128 + half * 32;
                    for (int k = 0; k < 4; ++k) {
                        const uint8_t* l = ql + (k & 1) * 32;
                        __m128i lo = ld(l), hi = ld(l + 16);
                        if (k >= 2) { lo = _mm_srli_epi16(lo, 4); hi = _mm_srli_epi16(hi, 4); }
                        const __m128i sh = _mm_cvtsi32_si128(2 * k);
                        __m128i b0 = _mm_slli_epi16(_mm_and_si128(_mm_srl_epi16(ld(qh), sh), m2), 4);
                        __m128i b1 = _mm_slli_epi16(_mm_and_si128(_mm_srl_epi16(ld(qh + 16), sh), m2), 4);
                        lo = _mm_sub_epi8(_mm_or_si128(_mm_and_si128(lo, m4), b0), c32);
                        hi = _mm_sub_epi8(_mm_or_si128(_mm_and_si128(hi, m4), b1), c32);
                        const int si = half * 8 + k * 2;
                        const __m256 s0 = _mm256_set1_ps(d * sc[si]), s1 = _mm256_set1_ps(d * sc[si + 1]);
                        emit(o + half * 128 + k * 32, _mm256_mul_ps(i8f(lo), s0),
                             _mm256_mul_ps(i8f(_mm_srli_si128(lo, 8)), s0), _mm256_mul_ps(i8f(hi), s1),
                             _mm256_mul_ps(i8f(_mm_srli_si128(hi, 8)), s1));
                    }
                }
            }
            break;
        default:
            break;
    }
}

inline bool quantized(uint32_t t) {
    return t == uint32_t(DType::Q8_0) || t == uint32_t(DType::Q4_K) || t == uint32_t(DType::Q5_K) ||
           t == uint32_t(DType::Q6_K);
}

}  // namespace

bool blockInfo(uint32_t type, BlockInfo& out) {
    switch (DType(type)) {
        case DType::F32: out = {1, 4}; return true;
        case DType::F16: out = {1, 2}; return true;
        case DType::BF16: out = {1, 2}; return true;
        case DType::Q8_0: out = {32, 34}; return true;
        case DType::Q4_K: out = {256, 144}; return true;
        case DType::Q5_K: out = {256, 176}; return true;
        case DType::Q6_K: out = {256, 210}; return true;
    }
    return false;
}

const char* dtypeName(uint32_t type) {
    switch (DType(type)) {
        case DType::F32: return "F32";
        case DType::F16: return "F16";
        case DType::BF16: return "BF16";
        case DType::Q8_0: return "Q8_0";
        case DType::Q4_K: return "Q4_K";
        case DType::Q5_K: return "Q5_K";
        case DType::Q6_K: return "Q6_K";
    }
    return "UNSUPPORTED";
}

size_t rowBytes(uint32_t type, size_t n) {
    BlockInfo b{};
    if (!blockInfo(type, b) || n % b.elems) return 0;
    return n / b.elems * b.bytes;
}

void dequantize(uint32_t type, const uint8_t* src, float* dst, size_t n) {
    if (quantized(type)) {
        emit32(type, src, n, [dst](size_t o, __m256 a, __m256 b, __m256 c, __m256 d) {
            _mm256_storeu_ps(dst + o, a);
            _mm256_storeu_ps(dst + o + 8, b);
            _mm256_storeu_ps(dst + o + 16, c);
            _mm256_storeu_ps(dst + o + 24, d);
        });
    } else if (type == uint32_t(DType::F32)) {
        std::memcpy(dst, src, n * 4);
    } else if (type == uint32_t(DType::F16)) {
        for (size_t i = 0; i < n; ++i) dst[i] = h2f(u16(src + 2 * i));
    } else if (type == uint32_t(DType::BF16)) {
        for (size_t i = 0; i < n; ++i) dst[i] = bf2f(u16(src + 2 * i));
    }
}

float dotRow(uint32_t type, const uint8_t* row, const float* x, size_t n) {
    __m256 a0 = _mm256_setzero_ps(), a1 = a0, a2 = a0, a3 = a0;
    float tail = 0.0f;
    if (quantized(type)) {
        emit32(type, row, n, [&](size_t o, __m256 a, __m256 b, __m256 c, __m256 d) {
            a0 = _mm256_fmadd_ps(a, _mm256_loadu_ps(x + o), a0);
            a1 = _mm256_fmadd_ps(b, _mm256_loadu_ps(x + o + 8), a1);
            a2 = _mm256_fmadd_ps(c, _mm256_loadu_ps(x + o + 16), a2);
            a3 = _mm256_fmadd_ps(d, _mm256_loadu_ps(x + o + 24), a3);
        });
    } else if (type == uint32_t(DType::F32)) {
        const float* w = reinterpret_cast<const float*>(row);
        size_t i = 0;
        for (; i + 32 <= n; i += 32) {
            a0 = _mm256_fmadd_ps(_mm256_loadu_ps(w + i), _mm256_loadu_ps(x + i), a0);
            a1 = _mm256_fmadd_ps(_mm256_loadu_ps(w + i + 8), _mm256_loadu_ps(x + i + 8), a1);
            a2 = _mm256_fmadd_ps(_mm256_loadu_ps(w + i + 16), _mm256_loadu_ps(x + i + 16), a2);
            a3 = _mm256_fmadd_ps(_mm256_loadu_ps(w + i + 24), _mm256_loadu_ps(x + i + 24), a3);
        }
        for (; i < n; ++i) tail += w[i] * x[i];
    } else {
        for (size_t i = 0; i < n; ++i) {
            const uint16_t v = u16(row + 2 * i);
            tail += (type == uint32_t(DType::F16) ? h2f(v) : bf2f(v)) * x[i];
        }
    }
    return hsum(_mm256_add_ps(_mm256_add_ps(a0, a1), _mm256_add_ps(a2, a3))) + tail;
}

void axpyRow(uint32_t type, const uint8_t* row, float s, float* out, size_t n) {
    const __m256 sv = _mm256_set1_ps(s);
    if (quantized(type)) {
        emit32(type, row, n, [&](size_t o, __m256 a, __m256 b, __m256 c, __m256 d) {
            float* p = out + o;
            _mm256_storeu_ps(p, _mm256_fmadd_ps(a, sv, _mm256_loadu_ps(p)));
            _mm256_storeu_ps(p + 8, _mm256_fmadd_ps(b, sv, _mm256_loadu_ps(p + 8)));
            _mm256_storeu_ps(p + 16, _mm256_fmadd_ps(c, sv, _mm256_loadu_ps(p + 16)));
            _mm256_storeu_ps(p + 24, _mm256_fmadd_ps(d, sv, _mm256_loadu_ps(p + 24)));
        });
        return;
    }
    for (size_t i = 0; i < n; ++i) {
        float w;
        if (type == uint32_t(DType::F32)) std::memcpy(&w, row + 4 * i, 4);
        else w = type == uint32_t(DType::F16) ? h2f(u16(row + 2 * i)) : bf2f(u16(row + 2 * i));
        out[i] += s * w;
    }
}

}  // namespace fabric_infer
