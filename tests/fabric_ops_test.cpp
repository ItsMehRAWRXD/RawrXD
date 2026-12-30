// Compares the MASM inference operators with C++ references and checks that
// they preserve the nonvolatile registers.
#include "QuantKernels.hpp"
#include "fabric_ops.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>
#include <numeric>
#include <vector>

extern "C" uint32_t FabricAbiProbe(void* fn, uint64_t a, uint64_t b, uint64_t c, uint64_t d);

using namespace fabric_infer;

static uint32_t g_seed = 777;
static uint32_t rnd() { g_seed = g_seed * 1664525u + 1013904223u; return g_seed >> 8; }
static float frand(float r = 2.0f) { return (float(rnd() % 20001) / 10000.0f - 1.0f) * r; }
static int g_failures = 0;

static void check(bool ok, const char* what) {
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) ++g_failures;
}

static double maxErr(const std::vector<float>& a, const std::vector<float>& b) {
    double m = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        const double e = std::fabs(double(a[i]) - b[i]) / (std::max)(1.0, std::fabs(double(a[i])));
        if (!(e <= m)) m = std::isnan(e) ? 1e30 : e;
    }
    return m;
}

static void close(const std::vector<float>& ref, const std::vector<float>& got, double tol, const char* what) {
    const double e = maxErr(ref, got);
    std::printf("%s: %s max_err=%.3g\n", e <= tol ? "PASS" : "FAIL", what, e);
    if (!(e <= tol)) ++g_failures;
}

static std::vector<float> vec(size_t n, float r = 2.0f) {
    std::vector<float> v(n);
    for (auto& x : v) x = frand(r);
    return v;
}

static std::vector<uint8_t> weights(uint32_t type, size_t cols, size_t rows) {
    BlockInfo b{};
    blockInfo(type, b);
    std::vector<uint8_t> w(rowBytes(type, cols) * rows);
    for (auto& v : w) v = uint8_t(rnd());
    for (size_t o = 0; o < w.size(); o += b.bytes) {
        if (type == 0) {
            const float f = frand(0.1f);
            std::memcpy(&w[o], &f, 4);
        } else {
            const uint16_t h = uint16_t(0x1400 + rnd() % 0x400);
            std::memcpy(&w[o + (type == 14 ? 208 : 0)], &h, 2);
        }
    }
    return w;
}

static void attention(uint32_t type, bool split) {
    const uint32_t kv = 512, nope = 256, rot = 64, vd = 128, n = 9;
    const uint32_t lat = kv + rot;
    const size_t kCols = split ? nope : kv, kRows = split ? kv : nope;
    auto kb = weights(type, kCols, kRows), vb = weights(type, kv, vd);
    auto qh = vec(nope + rot), cache = vec(size_t(n) * lat);
    const size_t kRow = rowBytes(type, kCols), vRow = rowBytes(type, kv);
    const float scale = 0.05f;

    std::vector<float> qAbs(kv, 0.0f), acc(kv, 0.0f), scores(n), ref(vd);
    if (split) for (uint32_t c = 0; c < kv; ++c) qAbs[c] = dotRow(type, &kb[c * kRow], qh.data(), nope);
    else for (uint32_t i = 0; i < nope; ++i) axpyRow(type, &kb[i * kRow], qh[i], qAbs.data(), kv);
    float mx = -INFINITY;
    for (uint32_t s = 0; s < n; ++s) {
        const float* c = &cache[s * lat];
        const float d = dotRow(0, reinterpret_cast<const uint8_t*>(c), qAbs.data(), kv) +
                        dotRow(0, reinterpret_cast<const uint8_t*>(c + kv), qh.data() + nope, rot);
        scores[s] = d * scale;
        mx = (std::max)(mx, scores[s]);
    }
    double sum = 0;
    for (auto& s : scores) { s = std::exp(s - mx); sum += s; }
    for (uint32_t s = 0; s < n; ++s) {
        const float a = float(scores[s] / sum);
        for (uint32_t i = 0; i < kv; ++i) acc[i] += a * cache[s * lat + i];
    }
    for (uint32_t i = 0; i < vd; ++i) ref[i] = dotRow(type, &vb[i * vRow], acc.data(), kv);

    std::vector<float> q2(kv, 9.0f), a2(kv, 9.0f), s2(n, 9.0f), out(vd + 1, 123.0f);
    FabricAttnHead h{qh.data(), cache.data(), kb.data(), vb.data(), q2.data(), a2.data(), s2.data(), out.data(),
                     kRow, vRow, n, type, type, kv, nope, rot, vd, split ? 1u : 0u, scale};
    FabricAttentionHead(&h);
    check(out[vd] == 123.0f, "attention stays inside its output");
    out.pop_back();
    close(ref, out, 2e-6, split ? "split-K attention head" : "fused-K attention head");
    check(FabricAbiProbe(reinterpret_cast<void*>(&FabricAttentionHead), uint64_t(&h), 0, 0, 0) == 0,
          "attention preserves nonvolatile registers");
}

static void route(uint32_t nE, uint32_t nU, uint32_t nG, uint32_t nGU, bool norm) {
    std::vector<float> p(nE), bias = vec(nE, 0.1f);
    for (auto& x : p) x = 1.0f / (1.0f + std::exp(-frand(4.0f)));
    std::vector<float> sel(nE);
    for (uint32_t e = 0; e < nE; ++e) sel[e] = p[e] + bias[e];
    if (nG > 1) {
        const uint32_t per = nE / nG;
        std::vector<std::pair<float, uint32_t>> gs;
        for (uint32_t g = 0; g < nG; ++g) {
            std::vector<float> v(sel.begin() + g * per, sel.begin() + (g + 1) * per);
            std::partial_sort(v.begin(), v.begin() + 2, v.end(), std::greater<float>());
            gs.emplace_back(v[0] + v[1], g);
        }
        std::sort(gs.begin(), gs.end(), [](auto& l, auto& r) { return l.first > r.first; });
        for (uint32_t g = nGU; g < nG; ++g) std::fill_n(sel.begin() + gs[g].second * per, per, -INFINITY);
    }
    std::vector<int32_t> idx(nE);
    std::iota(idx.begin(), idx.end(), 0);
    std::partial_sort(idx.begin(), idx.begin() + nU, idx.end(), [&](int32_t l, int32_t r) { return sel[l] > sel[r]; });
    idx.resize(nU);
    std::vector<float> w(nU);
    float sum = 0;
    for (uint32_t k = 0; k < nU; ++k) { w[k] = p[idx[k]]; sum += w[k]; }
    for (auto& x : w) {
        if (norm) x /= (std::max)(sum, 6.103515625e-5f);
        x *= 2.5f;
    }

    std::vector<float> s2(nE), g2(nG), w2(nU);
    std::vector<int32_t> i2(nU);
    FabricRouteArgs r{p.data(), bias.data(), s2.data(), g2.data(), i2.data(), w2.data(), nE, nU, nG, nGU, norm ? 1u : 0u, 2.5f};
    check(FabricRoute(&r) == 1 && i2 == idx, "routing selects the same experts");
    check(std::memcmp(w.data(), w2.data(), nU * 4) == 0, "routing weights are bit-identical");
    check(FabricAbiProbe(reinterpret_cast<void*>(&FabricRoute), uint64_t(&r), 0, 0, 0) == 0,
          "routing preserves nonvolatile registers");
    r.nUsed = nE + 1;
    check(FabricRoute(&r) == 0, "routing rejects more experts than exist");
    r.nUsed = nU;
    r.nGroup = nE - 1;
    check(FabricRoute(&r) == 0, "routing rejects uneven groups");
}

int main() {
    {
        std::vector<float> ref, got;
        for (float x = -80.0f; x <= 80.0f; x += 0.013f) { ref.push_back(std::exp(x)); got.push_back(FabricExp(x)); }
        double worst = 0;
        for (size_t i = 0; i < ref.size(); ++i) worst = (std::max)(worst, std::fabs(double(got[i]) / ref[i] - 1.0));
        std::printf("%s: exp max_rel=%.3g\n", worst <= 2e-7 ? "PASS" : "FAIL", worst);
        if (!(worst <= 2e-7)) ++g_failures;
        check(FabricExp(-INFINITY) == 0.0f && std::isinf(FabricExp(INFINITY)), "exp saturates at infinities");
    }
    {
        const uint32_t pairs = 32;
        std::vector<float> freq(pairs);
        for (uint32_t i = 0; i < pairs; ++i) freq[i] = std::pow(10000.0f, -2.0f * i / 64);
        for (uint32_t pos : {0u, 1u, 511u, 4096u}) {
            auto v = vec(64), ref = v;
            const float mul = 1.2f;
            for (uint32_t i = 0; i < pairs; ++i) {
                const float a = float(pos) * freq[i];
                const float c = std::cos(a) * mul, s = std::sin(a) * mul;
                const float x0 = ref[2 * i], x1 = ref[2 * i + 1];
                ref[2 * i] = x0 * c - x1 * s;
                ref[2 * i + 1] = x0 * s + x1 * c;
            }
            FabricRope(v.data(), freq.data(), pairs, pos, mul);
            close(ref, v, 1e-6, "rope");
        }
    }
    {
        auto g = vec(4099, 12.0f), u = vec(4099), ref = g;
        for (size_t i = 0; i < g.size(); ++i) ref[i] = ref[i] / (1.0f + std::exp(-ref[i])) * u[i];
        auto s = g, sref = g;
        FabricSwiglu(g.data(), u.data(), g.size());
        close(ref, g, 5e-7, "swiglu");
        for (auto& x : sref) x = 1.0f / (1.0f + std::exp(-x));
        FabricSigmoid(s.data(), s.size());
        close(sref, s, 5e-7, "sigmoid");
        check(FabricAbiProbe(reinterpret_cast<void*>(&FabricSwiglu), uint64_t(g.data()), uint64_t(u.data()), 64, 0) == 0 &&
                  FabricAbiProbe(reinterpret_cast<void*>(&FabricSigmoid), uint64_t(g.data()), 64, 0, 0) == 0,
              "activations preserve nonvolatile registers");
    }
    {
        auto y = vec(1003), x = vec(1003), ref = y;
        for (size_t i = 0; i < y.size(); ++i) ref[i] += x[i];
        FabricAdd(y.data(), x.data(), y.size());
        check(std::memcmp(y.data(), ref.data(), y.size() * 4) == 0, "add is bit-identical");
        for (size_t i = 0; i < y.size(); ++i) ref[i] += 0.3f * x[i];
        FabricAxpy(y.data(), x.data(), 0.3f, y.size());
        close(ref, y, 3e-7, "axpy");
        check(FabricAllFinite(y.data(), y.size()) == 1, "finite vector accepted");
        y[500] = std::numeric_limits<float>::quiet_NaN();
        check(FabricAllFinite(y.data(), y.size()) == 0, "NaN detected");
        y[500] = -INFINITY;
        check(FabricAllFinite(y.data(), y.size()) == 0, "infinity detected");
        FabricZero(y.data(), 1002);
        check(y[500] == 0.0f && y[1002] != 0.0f, "zero respects its length");
    }
    attention(0, true);
    attention(8, true);
    attention(8, false);
    attention(14, false);
    route(256, 8, 8, 4, true);
    route(384, 8, 1, 1, true);
    route(16, 4, 1, 1, false);
    return g_failures ? 1 : 0;
}
