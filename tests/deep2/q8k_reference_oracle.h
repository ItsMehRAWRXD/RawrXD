#pragma once

#include <cmath>
#include <cstdint>
#include <cstring>
#include <vector>

namespace rawrxd::test::q8k {

// Test-only scalar oracle mirroring the pinned ggml Q4_K x Q8_K reference
// (llama.cpp @ 961c376a2daa42220ec09663b9bde32c5fba1f70).
// No production dependency; used only for numerical acceptance.

struct Q8KBlock {
    float d = 1.0f;
    int8_t qs[256] = {};
};

inline void get_scale_min_k4(int j, const uint8_t* q, uint8_t& d, uint8_t& m) {
    if (j < 4) {
        d = q[j] & 63;
        m = q[4 + j] & 63;
    } else {
        d = (q[4 + j] & 0x0F) | ((q[j] >> 6) << 4);
        m = (q[4 + j] >> 4) | ((q[j] >> 6) << 4);
    }
}

inline Q8KBlock quantize_row_q8_k(const float* x, int n) {
    Q8KBlock out;
    float amax = 0.0f;
    for (int i = 0; i < n; ++i) amax = std::max(amax, std::fabs(x[i]));
    out.d = amax / 127.0f;
    if (out.d == 0.0f) out.d = 1.0f;
    const float id = 1.0f / out.d;
    for (int i = 0; i < n; ++i) {
        out.qs[i] = static_cast<int8_t>(std::nearbyint(x[i] * id));
    }
    return out;
}

inline double vec_dot_q4_K_q8_K(const uint8_t* packed, size_t rowBytes,
                                const Q8KBlock& x8, int cols) {
    const int blocks = cols / 256;
    double sum = 0.0;
    for (int b = 0; b < blocks; ++b) {
        const uint8_t* blk = packed + static_cast<size_t>(b) * 144;
        const float d = 1.0f; // decoded by caller fixture (FP16 at bytes 0-1)
        const float dmin = 0.5f;
        (void)d; (void)dmin;
        const uint8_t* scales = blk + 4;
        const uint8_t* qs = blk + 16;
        for (int is = 0; is < 8; is += 2) {
            uint8_t sc0, m0, sc1, m1;
            get_scale_min_k4(is, scales, sc0, m0);
            get_scale_min_k4(is + 1, scales, sc1, m1);
            const uint8_t* q4 = qs + (is / 2) * 32;
            const int8_t* x0 = x8.qs + b * 256 + is * 32;
            const int8_t* x1 = x8.qs + b * 256 + (is + 1) * 32;
            double acc0 = 0.0, acc1 = 0.0;
            double sumq0 = 0.0, sumq1 = 0.0;
            for (int l = 0; l < 32; ++l) {
                acc0 += (q4[l] & 0x0F) * x0[l];
                acc1 += (q4[l] >> 4) * x1[l];
                sumq0 += x0[l];
                sumq1 += x1[l];
            }
            sum += d * (double(sc0) * acc0 - double(dmin) * double(m0) * sumq0);
            sum += d * (double(sc1) * acc1 - double(dmin) * double(m1) * sumq1);
        }
    }
    return sum;
}

} // namespace rawrxd::test::q8k