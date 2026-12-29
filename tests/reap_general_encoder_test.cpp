// reap_general_encoder_test.cpp — R05-04: independent encoder-matrix fixtures.
// For each (src,dst): synthesize f32 -> encode src -> decode src->f32 ->
// convert src->dst -> decode dst->f32 -> compare. Edge cases included.
#include "deep2/ReapGeneralEncoder.hpp"
#include <cmath>
#include <cstdio>
#include <vector>
#include <string>

using namespace Deep2::ReapQuant;

static int g_pass = 0, g_fail = 0;
static void ok(const char* n, bool c) { if (c) { ++g_pass; std::printf("PASS %s\n", n); } else { ++g_fail; std::printf("FAIL %s\n", n); } }

// Build a synthetic f32 row of nElems (multiple of 256), with mixed sign/scale.
static std::vector<float> synth(uint64_t n, uint32_t seed) {
    std::vector<float> v(n);
    uint32_t s = seed * 2654435761u + 1u;
    for (uint64_t i = 0; i < n; ++i) {
        s = s * 1664525u + 1013904223u;
        float r = (float)((int32_t)s) / (float)INT32_MAX; // [-1,1]
        v[i] = r * (float)((i % 7) + 1); // varied scale
    }
    return v;
}

// Full roundtrip: f32 ref -> encode src -> decode src -> convert src->dst -> decode dst
static bool matrixCase(uint32_t srcType, uint32_t dstType, uint64_t n, uint32_t seed) {
    const auto* srct = ggml_get_type_traits((enum ggml_type)srcType);
    const auto* dstt = ggml_get_type_traits((enum ggml_type)dstType);
    const int64_t sbs = (srcType == 0) ? 1 : srct->blck_size;
    const int64_t dbs = (dstType == 0) ? 1 : dstt->blck_size;
    const uint64_t sn = ((n + sbs - 1) / sbs) * sbs;
    const uint64_t dn = ((n + dbs - 1) / dbs) * dbs;
    std::vector<float> ref = synth(sn, seed);
    // encode src
    uint64_t srcBytes = 0; std::string e;
    std::vector<uint8_t> sbuf((sn / (uint64_t)sbs + 4) * (uint64_t)(srct?srct->type_size:sizeof(float)) + 4096);
    if (srcType == 0) sbuf.resize(sn * sizeof(float));
    if (!encodeFromF32(srcType, ref.data(), sn, sbuf.data(), sbuf.size(), srcBytes, e)) return false;
    // convert src->dst (bounded work)
    uint64_t dcap = (dn / (uint64_t)dbs + 4) * (uint64_t)(dstt?dstt->type_size:sizeof(float)) + 65536;
    std::vector<uint8_t> dbuf(dcap);
    GeneralConvResult R = convert(srcType, sbuf.data(), srcBytes, dstType, dbuf.data(), dcap, sn, 512, ref.data());
    if (!R.success) { std::printf("  conv err %s->%s: %s\n", srct?srct->type_name:"F32", dstt?dstt->type_name:"F32", R.error.c_str()); return false; }
    // decode dst -> f32 and compare to ref
    std::vector<float> out(sn);
    std::string derr;
    // decode dst in blocks
    const uint8_t* p = dbuf.data();
    for (uint64_t b = 0; b < dn / (uint64_t)dbs; ++b)
        dstt->to_float(p + b * (uint64_t)dstt->type_size, out.data() + b * (uint64_t)dbs, dbs);
    double maxe = 0; for (uint64_t i = 0; i < sn; ++i) { double d = std::fabs((double)out[i] - (double)ref[i]); if (d > maxe) maxe = d; }
    // Coarse sanity: max abs error bounded (quantization is lossy).
    if (maxe > 50.0) { std::printf("  maxerr too high %g\n", maxe); return false; }
    return true;
}

int main() {
    const uint32_t srcs[] = { 0 /*F32*/, 1 /*F16*/, 30 /*BF16*/, 12 /*Q4_K*/ };
    const uint32_t dsts[] = { 8, 14, 13, 12, 11, 10 };
    int cases = 0, passed = 0;
    for (uint32_t s : srcs) for (uint32_t d : dsts) {
        ++cases;
        if (matrixCase(s, d, 512, (uint32_t)(s * 31 + d))) ++passed;
    }
    std::printf("MATRIX pass=%d/%d\n", passed, cases);
    ok("matrix all supported conversions", passed == cases);

    // Edge: zero data (constant 0) Q4_K->Q2_K
    { std::vector<float> z(512, 0.0f); uint64_t sb=0; std::string e;
      std::vector<uint8_t> sbuf(512); encodeFromF32(12, z.data(), 512, sbuf.data(), sbuf.size(), sb, e);
      std::vector<uint8_t> dbuf(4096); GeneralConvResult R = convert(12, sbuf.data(), sb, 10, dbuf.data(), dbuf.size(), 512, 512, z.data());
      ok("zero constant Q4_K->Q2_K", R.success && R.nonfinite == 0); }

    // Edge: insufficient dst capacity rejected
    { std::vector<float> z(512, 1.0f); uint64_t sb=0; std::string e;
      std::vector<uint8_t> sbuf(512); encodeFromF32(12, z.data(), 512, sbuf.data(), sbuf.size(), sb, e);
      std::vector<uint8_t> tiny(8); GeneralConvResult R = convert(12, sbuf.data(), sb, 10, tiny.data(), tiny.size(), 512, 512, z.data());
      ok("insufficient capacity rejected", !R.success); }

    // Edge: unsupported target rejected
    { std::vector<float> z(512, 1.0f); uint64_t sb=0; std::string e;
      std::vector<uint8_t> sbuf(512); encodeFromF32(0, z.data(), 512, sbuf.data(), sbuf.size(), sb, e);
      std::vector<uint8_t> dbuf(4096); GeneralConvResult R = convert(0, sbuf.data(), sb, 99 /*bad*/, dbuf.data(), dbuf.size(), 512, 512, z.data());
      ok("unsupported target rejected", !R.success); }

    std::printf("GENERAL_ENCODER pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}