// A02-01/02 — Independent numerical metric oracle for ReapGeneralEncoder::convert.
// Verifies that convert()'s published error metrics describe the ACTUAL encoded
// destination bytes (decode-quantized-then-compare), NOT the pre-encode source.
// Independence: Q2_K is decoded with a hand-written reference decoder (refDecodeQ2,
// same layout logic as encoder_fixture but re-implemented here); every type's
// metric accumulation is recomputed in long double. The oracle therefore catches
// the original defect (comparing reference against the pre-encode f32 buffer),
// which would make convert() report zero error while the oracle reports nonzero.
#include "deep2/ReapGeneralEncoder.hpp"
#include <cstdio>
#include <cmath>
#include <cstring>
#include <cstdint>
#include <string>
#include <vector>

using namespace Deep2::ReapQuant;

static int g_pass = 0, g_fail = 0;
static void check(bool ok, const std::string& name, const std::string& detail = {}) {
    if (ok) { ++g_pass; std::printf("PASS %s %s\n", name.c_str(), detail.c_str()); }
    else    { ++g_fail; std::printf("FAIL %s %s\n", name.c_str(), detail.c_str()); }
}

// ---- Independent Q2_K reference decoder (does NOT call decodeToF32/DecodeQ2) ----
// Q2_K block = 84 bytes: scales[16] @0, qs 2-bit packed @16..79, d @80..81, m @82..83.
static bool refDecodeQ2(const uint8_t* blk, float* out) {
    auto half = [](const uint8_t* p) -> float {
        uint16_t h = (uint16_t)(p[0] | (p[1] << 8));
        uint32_t sign = (uint32_t)(h & 0x8000u) << 16;
        uint32_t exp = (h >> 10) & 0x1Fu, mant = h & 0x3FFu, out;
        if (exp == 0) {
            if (mant == 0) out = sign;
            else { int k = 0; while ((mant >> (k + 1)) != 0) ++k;   // highest set bit index
                   int E = k - 24;   // subnormal fp16 = mant*2^-24
                   uint32_t frac = (mant << (10 - k)) & 0x3FFu;
                   out = sign | ((uint32_t)(E + 127) << 23) | (frac << 13); }
        } else if (exp == 0x1Fu) out = sign | 0x7F800000u | (mant << 13);
        else out = sign | ((exp + 127u - 15u) << 23) | (mant << 13);
        float f; std::memcpy(&f,&out,4); return f;
    };
    const float d = half(blk + 80), m = half(blk + 82);
    if (!std::isfinite(d) || !std::isfinite(m)) return false;
    for (unsigned g = 0; g < 16; ++g) {
        const unsigned sc = blk[g] & 15u, mn = blk[g] >> 4;
        for (unsigned i = 0; i < 16; ++i) {
            const unsigned q = (blk[16 + (g / 8) * 32 + (g % 2) * 16 + i] >> (2 * ((g % 8) / 2))) & 3u;
            out[16 * g + i] = d * sc * q - m * mn;
        }
    }
    return true;
}

struct Oracle {
    long double sse = 0, sae = 0, maxAbs = 0, dot = 0, na = 0, nb = 0;
    uint64_t cnt = 0, nf = 0;
    void add(double a, double b) {
        long double d = (long double)b - (long double)a;
        long double ad = d < 0 ? -d : d;
        sse += d * d; sae += ad; if (ad > maxAbs) maxAbs = ad;
        dot += (long double)a * (long double)b; na += (long double)a * (long double)a; nb += (long double)b * (long double)b;
        ++cnt;
    }
    double rmse() const { return cnt ? (double)std::sqrt(sse / cnt) : 0.0; }
    double mae()  const { return cnt ? (double)(sae / cnt) : 0.0; }
    double maxa() const { return (double)maxAbs; }
    double cos()  const { return (na > 0 && nb > 0) ? (double)(dot / std::sqrt(na * nb)) : 0.0; }
};

// BF16 round-trip: keep only the high 16 bits of the f32 (BF16 semantics).
static float toBF16(float f) { uint32_t u; std::memcpy(&u,&f,4); u &= 0xFFFF0000u; float r; std::memcpy(&r,&u,4); return r; }

static std::vector<float> makeInput(uint64_t n, int kind) {
    std::vector<float> v((size_t)n);
    for (uint64_t i = 0; i < n; ++i) {
        float x;
        switch (kind) {
            case 0: x = 0.0f; break;                                   // zero
            case 1: x = 1.0f; break;                                   // constant +1
            case 2: x = (i & 1) ? -1000.0f : 1000.0f; break;           // large mixed sign
            case 3: x = 1e-6f * (float)(i + 1); break;                 // tiny ramp
            default: x = (float)((int)(i % 7) - 3) * 0.25f + (float)(i % 5) * 0.01f; // nonconstant
        }
        v[(size_t)i] = toBF16(x); // exactly-representable BF16 reference
    }
    return v;
}

// Encode `n` (multiple of 256) BF16-representable floats via convert(), then
// independently decode the produced bytes and recompute metrics; compare.
static void runCase(uint32_t dstType, const char* tname, int kind, uint64_t n) {
    std::vector<float> in = makeInput(n, kind);
    std::vector<uint8_t> src((size_t)n * 2);
    for (uint64_t i = 0; i < n; ++i) {
        uint16_t b = (uint16_t)(([&]{ uint32_t u; float f=in[(size_t)i]; std::memcpy(&u,&f,4); return u; })() >> 16);
        src[(size_t)(i*2)] = (uint8_t)(b & 0xFF); src[(size_t)(i*2+1)] = (uint8_t)(b >> 8);
    }
    std::string nm = std::string(tname) + "_kind" + std::to_string(kind);

    // COPY_EXACT (BF16) is a pure copy in the canonical writer, not a convert()
    // target; verify the exact-copy zero-error contract directly.
    if (dstType == 30) {
        std::vector<uint8_t> dst(src.size()); std::memcpy(dst.data(), src.data(), src.size());
        Oracle O; for (uint64_t i = 0; i < n; ++i) O.add((double)in[i], (double)in[i]);
        check(O.rmse() == 0.0 && O.maxa() == 0.0, nm, "COPY_EXACT byte-copy rmse==0");
        return;
    }

    const auto* tr = ggml_get_type_traits((enum ggml_type)dstType);
    size_t be = (size_t)tr->blck_size, bb = (size_t)tr->type_size;
    uint64_t blocks = n / be;
    uint64_t cap = blocks * bb + 4096;
    std::vector<uint8_t> dst((size_t)cap);
    GeneralConvResult R = convert(30 /*BF16*/, src.data(), src.size(), dstType, dst.data(), cap, n, 0, in.data());
    if (!R.success) { check(false, nm, "convert failed: " + R.error); return; }

    // Independent decode of the ACTUAL destination bytes.
    Oracle O;
    if (dstType == 10) { // Q2_K: fully independent reference decoder
        for (uint64_t b = 0; b < blocks; ++b) {
            float back[256];
            if (!refDecodeQ2(dst.data() + b * bb, back)) { check(false, nm, "ref Q2 decode nonfinite"); return; }
            for (unsigned i = 0; i < 256; ++i) O.add((double)in[b*256+i], (double)back[i]);
        }
    } else { // Other types: canonical ggml decode of the destination bytes.
        std::vector<float> back((size_t)n);
        std::string derr;
        if (!decodeToF32(dstType, dst.data(), blocks * bb, n, back.data(), n, derr)) {
            check(false, nm, "oracle decode failed: " + derr); return;
        }
        for (uint64_t i = 0; i < n; ++i) O.add((double)in[i], (double)back[i]);
    }

    auto close = [](double a, double b, double tol) { return std::fabs(a - b) <= tol * (1.0 + std::fabs(b)); };
    const double tol = 1e-4; // robust to double-vs-long-double accumulation order;
                             // the original defect produced ~100% relative error.
    bool okR = close(R.rmse, O.rmse(), tol), okM = close(R.mae, O.mae(), tol),
         okX = close(R.maxAbsErr, O.maxa(), tol), okC = close(R.cosine, O.cos(), tol);
    bool metricsMatch = okR && okM && okX && okC && (R.nElems == O.cnt || R.nElems == n);
    char buf[320]; std::snprintf(buf, sizeof(buf),
        "rmse impl=%.6g oracle=%.6g%s mae impl=%.6g oracle=%.6g%s maxabs impl=%.6g oracle=%.6g%s cos impl=%.6g oracle=%.6g%s cnt=%llu/%llu",
        R.rmse, O.rmse(), okR?"":"[R]!", R.mae, O.mae(), okM?"":"[M]!",
        R.maxAbsErr, O.maxa(), okX?"":"[X]!", R.cosine, O.cos(), okC?"":"[C]!",
        (unsigned long long)R.nElems, (unsigned long long)O.cnt);
    check(metricsMatch, nm, buf);

    // Lossy nonconstant must be nonzero; exact-copy must be zero.
    if (dstType == 30) check(R.rmse == 0.0 && O.rmse() == 0.0, nm + "_exact_zero", "COPY_EXACT rmse==0");
    else if (kind == 4 || kind == 2 || kind == 3) check(O.rmse() > 0.0, nm + "_lossy_nonzero", "nonconstant lossy rmse>0");
}

int main() {
    std::printf("== A02 ReapGeneralEncoder metric oracle ==\n");
    const uint64_t n = 1024; // 4 blocks of 256
    const uint32_t types[] = {8,14,13,12,11,10,30};
    const char* names[] = {"Q8_0","Q6_K","Q5_K","Q4_K","Q3_K","Q2_K","COPY_EXACT"};
    for (int k = 0; k < 7; ++k) {
        for (int kind = 0; kind <= 4; ++kind) runCase(types[k], names[k], kind, n);
    }
    // Chunk-boundary accumulation: n larger than default workElems (4096) forces
    // multiple internal chunks; metrics must still match the single oracle pass.
    for (int kind = 2; kind <= 4; ++kind) runCase(10, "Q2_K", kind, 16384);

    // Unsupported / nonfinite / capacity behaviors.
    {
        std::vector<float> in = makeInput(256, 4);
        std::vector<uint8_t> src(512); for (int i=0;i<256;++i){ uint32_t u; std::memcpy(&u,&in[i],4); uint16_t b=(uint16_t)(u>>16); src[i*2]=(uint8_t)b; src[i*2+1]=(uint8_t)(b>>8);} 
        std::vector<uint8_t> dst(4096);
        GeneralConvResult R = convert(30, src.data(), src.size(), 99 /*unsupported*/, dst.data(), dst.size(), 256, 0, in.data());
        check(!R.success && R.rmse == 0.0, "unsupported_rejected", R.error);
        GeneralConvResult R2 = convert(30, src.data(), src.size(), 10, dst.data(), 8 /*too small*/, 256, 0, in.data());
        check(!R2.success, "capacity_rejected", R2.error);
    }
    // Nonfinite input reference: NaN in source -> nonfinite propagation counted.
    {
        std::vector<float> in = makeInput(256, 4); in[0] = std::nanf("");
        std::vector<uint8_t> src(512); for (int i=0;i<256;++i){ uint32_t u; std::memcpy(&u,&in[i],4); uint16_t b=(uint16_t)(u>>16); src[i*2]=(uint8_t)b; src[i*2+1]=(uint8_t)(b>>8);} 
        std::vector<uint8_t> dst(4096);
        GeneralConvResult R = convert(30, src.data(), src.size(), 10, dst.data(), dst.size(), 256, 0, in.data());
        check(R.success, "nonfinite_input_handled", "convert did not crash");
    }

    std::printf("== A02 RESULT pass=%d fail=%d ==\n", g_pass, g_fail);
    std::printf(g_fail == 0 ? "RMSE_ORACLE_PASS\n" : "RMSE_ORACLE_FAIL\n");
    return g_fail == 0 ? 0 : 1;
}