// Compares the MASM quant kernels with the C++ fabric_infer kernels.
#include "QuantKernels.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

extern "C" {
void FabricQuantDequant(uint32_t type, const uint8_t* src, float* dst, uint64_t n);
float FabricQuantDot(uint32_t type, const uint8_t* row, const float* x, uint64_t n);
void FabricQuantAxpy(uint32_t type, const uint8_t* row, float s, float* out, uint64_t n);
void FabricRmsNorm(const float* x, const float* g, float* y, uint64_t n, float eps);
}

using namespace fabric_infer;

static uint32_t g_seed = 12345;
static uint32_t rnd() { g_seed = g_seed * 1664525u + 1013904223u; return g_seed >> 8; }

static void putHalf(uint8_t* p) {
    const uint16_t h = uint16_t(0x2000 + rnd() % 0x1000);
    std::memcpy(p, &h, 2);
}

int main() {
    int failures = 0;
    const uint32_t types[] = {0, 1, 8, 12, 13, 14, 30};
    for (uint32_t t : types) {
        const size_t n = (t == 0 || t == 1 || t == 30) ? 1000 : 1024;
        BlockInfo b{};
        blockInfo(t, b);
        std::vector<uint8_t> src(rowBytes(t, n));
        for (auto& v : src) v = uint8_t(rnd());
        for (size_t o = 0; o < src.size(); o += b.bytes) {
            uint8_t* p = src.data() + o;
            switch (t) {
                case 0: { float f = float(int(rnd() % 2000) - 1000) / 997.0f; std::memcpy(p, &f, 4); break; }
                case 1: case 8: putHalf(p); break;
                case 12: case 13: putHalf(p); putHalf(p + 2); break;
                case 14: putHalf(p + 208); break;
                case 30: { uint16_t h = uint16_t(0x3C00 + rnd() % 0x400); std::memcpy(p, &h, 2); break; }
            }
        }
        std::vector<float> x(n), a(n), c(n);
        for (auto& v : x) v = float(int(rnd() % 2000) - 1000) / 511.0f;

        dequantize(t, src.data(), a.data(), n);
        FabricQuantDequant(t, src.data(), c.data(), n);
        const bool dq = std::memcmp(a.data(), c.data(), n * 4) == 0;

        const float d0 = dotRow(t, src.data(), x.data(), n);
        const float d1 = FabricQuantDot(t, src.data(), x.data(), n);
        const bool dt = std::memcmp(&d0, &d1, 4) == 0;

        a = x; c = x;
        axpyRow(t, src.data(), 0.37f, a.data(), n);
        FabricQuantAxpy(t, src.data(), 0.37f, c.data(), n);
        const bool ax = std::memcmp(a.data(), c.data(), n * 4) == 0;

        std::printf("%s %s dequant=%d dot=%d axpy=%d\n", dq && dt && ax ? "PASS" : "FAIL", dtypeName(t), dq, dt, ax);
        if (!(dq && dt && ax)) ++failures;
    }
    const size_t n = 7168;
    std::vector<float> x(n), g(n), a(n);
    for (size_t i = 0; i < n; ++i) { x[i] = float(int(rnd() % 4000) - 2000) / 333.0f; g[i] = float(rnd() % 1000) / 700.0f; }
    double ss = 0;
    for (size_t i = 0; i < n; ++i) ss += double(x[i]) * x[i];
    const float eps = 1e-6f;
    const float inv = float(1.0 / std::sqrt(ss / double(n) + eps));
    for (size_t i = 0; i < n; ++i) a[i] = x[i] * inv * g[i];
    FabricRmsNorm(x.data(), g.data(), x.data(), n, eps);
    const bool ok = std::memcmp(a.data(), x.data(), n * 4) == 0;
    std::printf("%s RMSNorm\n", ok ? "PASS" : "FAIL");
    if (!ok) ++failures;
    return failures ? 1 : 0;
}
