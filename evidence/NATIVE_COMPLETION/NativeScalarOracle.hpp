#pragma once
// PC71-PC77: Independent scalar numerical oracle (test-only).
// Fresh implementation; does NOT call or reuse production Deep2 kernels.
#include <bit>
#include <cmath>
#include <cstdint>
#include <span>
#include <array>

namespace rawrxd::oracle {

inline float fromHalf(uint16_t h) noexcept {
    // Independent IEEE-754 binary16 -> binary32 (round-to-nearest-even not
    // needed: half values are exactly representable in float).
    const uint32_t s = uint32_t(h & 0x8000u) << 16;
    uint32_t e = (h >> 10) & 0x1Fu;
    uint32_t m = h & 0x3FFu;
    uint32_t bits;
    if (e == 0) {
        if (m == 0) bits = s;
        else {
            int shift = 0;
            while (!(m & 0x400u)) { m <<= 1; ++shift; }
            m &= 0x3FFu;
            bits = s | (uint32_t(127 - 15 - shift + 1) << 23) | (m << 13);
        }
    } else if (e == 31) bits = s | 0x7F800000u | (m << 13);
    else bits = s | ((e + 112u) << 23) | (m << 13);
    return std::bit_cast<float>(bits);
}
inline float fromBf16(uint16_t h) noexcept {
    return std::bit_cast<float>(uint32_t(h) << 16);
}
inline uint16_t halfAt(const uint8_t* b, size_t i) noexcept {
    return uint16_t(b[i]) | (uint16_t(b[i+1]) << 8);
}
inline int sbyte(uint8_t x) noexcept { return x < 128 ? int(x) : int(x) - 256; }

// Q4_K block: 144 bytes. Independent decode.
inline bool q4k(const uint8_t* b, std::span<float> y) noexcept {
    if (y.size() != 256) return false;
    const float d = fromHalf(halfAt(b,0)), dm = fromHalf(halfAt(b,2));
    for (size_t i = 0; i < 256; ++i) {
        unsigned group = i / 32, lane = i % 32, s, mn;
        if (group < 4) { s = b[4+group] & 63; mn = b[8+group] & 63; }
        else { s = (b[8+group] & 15) | ((b[group] >> 6) << 4);
               mn = (b[8+group] >> 4) | ((b[4+group] >> 6) << 4); }
        unsigned q = (b[16 + (group/2)*32 + lane] >> (4*(group%2))) & 15;
        y[i] = d * float(s) * float(q) - dm * float(mn);
    }
    return true;
}
// Q2_K block: 84 bytes.
inline bool q2k(const uint8_t* b, std::span<float> y) noexcept {
    if (y.size() != 256) return false;
    const float d = fromHalf(halfAt(b,80)), dm = fromHalf(halfAt(b,82));
    for (size_t i = 0; i < 256; ++i) {
        size_t half = i/128, within = i%128, plane = within/32, lane = within%32;
        unsigned q = (b[16 + half*32 + lane] >> (2*plane)) & 3;
        unsigned sc = b[i/16];
        y[i] = d * float(sc & 15) * float(q) - dm * float(sc >> 4);
    }
    return true;
}
// Q6_K block: 210 bytes.
inline bool q6k(const uint8_t* b, std::span<float> y) noexcept {
    if (y.size() != 256) return false;
    const float d = fromHalf(halfAt(b,208));
    for (size_t i = 0; i < 256; ++i) {
        size_t half = i/128, within = i%128, group = within/32, lane = within%32;
        unsigned lo = (b[half*64 + (group%2)*32 + lane] >> (group>=2?4:0)) & 15;
        unsigned hi = (b[128 + half*32 + lane] >> (2*group)) & 3;
        int q = int(lo | (hi<<4)) - 32;
        int sc = sbyte(b[192 + i/16]);
        y[i] = d * float(sc * q);
    }
    return true;
}

// Independent FP64-accumulation GEMV over already-decoded FP32 weights.
inline bool gemv(std::span<const float> w, std::span<const float> x,
                 std::span<float> out) noexcept {
    if (x.empty() || w.size() != x.size() * out.size()) return false;
    for (size_t r = 0; r < out.size(); ++r) {
        long double acc = 0.0L;
        const float* row = w.data() + r * x.size();
        for (size_t c = 0; c < x.size(); ++c)
            acc += (long double)row[c] * (long double)x[c];
        out[r] = (float)acc;
    }
    return true;
}

}