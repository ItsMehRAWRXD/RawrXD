/* K2NativeMoEFfn_Expert.cpp — FindExpertSlice + DualStick GPU or host GEMV. */
#include "K2NativeMoEFfn.hpp"
#include "K2GlobalTensorIndex.hpp"
#include "K2ShardIo.hpp"
#include "K2WeightResolve.hpp"
#include "K2NativeMoE_LayerTrace.hpp"
#include "MoEPlaceLiveCounters.hpp"
#include "QuantKernelRegistry.hpp"
#include "StreamPathTiming.hpp"
#include "lavapath/DualStickStreamWindow.hpp"
#include "lavapath/DualStickExpertBundle.hpp"
#include "MoELiveAdd.hpp"
#include <cmath>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <vector>
#include <algorithm>

namespace Deep2 {

bool K2MoEExecExpertGpu(unsigned stick, int ggmlGate, const uint8_t* g,
                        size_t gb, int ggmlUp, const uint8_t* u, size_t ub,
                        int ggmlDown, const uint8_t* d, size_t db,
                        const float* hidden, float* expertOut, size_t H,
                        size_t I, uint32_t layer, int expertId);

namespace {

bool ReadExpertSlice(const GlobalTensorIndex& index, const char* base,
                     uint32_t expertId, std::vector<uint8_t>& out, int& ggmlType,
                     size_t& outBytes, std::string& error) {
    auto slice = index.FindExpertSlice(base, expertId);
    if (!slice) {
        error = std::string("expert slice missing: ") + base;
        return false;
    }
    if (!slice->expertStrideBytes || !slice->byteSize) {
        error = "expert slice physical stride invalid";
        return false;
    }
    auto full = index.Find(base);
    if (!full || slice->byteOffset + slice->byteSize > full->byteSize) {
        error = "expert slice offset+size > source.byteSize";
        return false;
    }
    ggmlType = (int)slice->ggmlType;
    outBytes = (size_t)slice->byteSize;
    out.resize(outBytes);
    const auto& path = index.ShardPath(slice->shardId);
    const uint64_t off = slice->fileOffset + slice->byteOffset;
    const uint64_t t0 = StreamPathTiming_NowUs();
    if (!K2ShardIo_Read(path.string(), off, out.data(), out.size())) {
        error = "K2ShardIo_Read expert failed";
        return false;
    }
    StreamPathTiming_Add(SPT_shardMoe(), t0);
    return true;
}

void SiluMul(float* gate, const float* up, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        const float x = gate[i];
        gate[i] = (x / (1.0f + std::exp(-x))) * up[i];
    }
}

bool HostGemv(int ggmlType, const uint8_t* w, const float* x, float* y,
              size_t rows, size_t cols, const char* tag, std::string& error) {
    /* kn = GEMVKernelFn from QuantKernelRegistry. Null means type not
     * registered — K2 INDEX early-return historically skipped Initialize(). */
    auto& reg = QuantKernelRegistry::Instance();
    auto kn = reg.GetGEMV(ggmlType);
    if (!kn) {
        if (reg.GetRegisteredCount() == 0) reg.Initialize();
        kn = reg.GetGEMV(ggmlType);
    }
    if (!kn || !w || !x || !y || !rows || !cols) {
        char buf[192];
        std::snprintf(buf, sizeof(buf),
                      "%s GEMV failed type=%d kn=%p rows=%zu cols=%zu",
                      tag ? tag : "gemv", ggmlType, (void*)kn, rows, cols);
        error = buf;
        return false;
    }
    std::memset(y, 0, rows * sizeof(float));
    kn(w, x, y, rows, cols);
    return true;
}

bool MoEDimsFromGate(const GlobalTensorIndex& index, uint32_t layer, size_t& H,
                     size_t& I, std::string& error) {
    char gateN[64];
    std::snprintf(gateN, sizeof(gateN), "blk.%u.ffn_gate_exps.weight", layer);
    auto g = index.Find(gateN);
    if (g && g->shape.size() >= 2) {
        H = (size_t)g->shape[0];
        I = (size_t)g->shape[1];
        if (H && I) return true;
    }
    error = "MoEDimsFromGate: gate shape missing";
    return false;
}


/* K2-GEN-005: opt-in emulation of llama.cpp CPU activation quantisation
 * before MoE/shared-expert GEMVs. RAWRXD_MOE_ACT_QUANT:
 *   q8k  = llama.cpp vec_dot_type for Q4_K/Q5_K/Q6_K weights (quantize_row_q8_K_ref,
 *          256-element superblock, iscale=-127/max-with-sign)
 *   q80  = block-32 Q8_0 (quantize_row_q8_0_ref, fp16 scale, roundf)
 * Unset/other = off (native f32 activations). */
static int MoeActQuantMode() {
    static const int m = []() {
        const char* e = std::getenv("RAWRXD_MOE_ACT_QUANT");
        if (!e || !e[0]) return 0;
        if (std::strcmp(e, "auto") == 0) return 3; /* K2-GEN-007: per-weight-type: Q4_K/Q5_K/Q6_K->q8k, Q8_0->q80 */
        if (std::strcmp(e, "q8k") == 0 || std::strcmp(e, "Q8K") == 0) return 1;
        if (std::strcmp(e, "q80") == 0 || std::strcmp(e, "q8_0") == 0 || std::strcmp(e, "Q80") == 0) return 2;
        return 0;
    }();
    return m;
}
static inline int MoeNearestInt(float fval) {
    float val = fval + 12582912.f;
    int i; std::memcpy(&i, &val, sizeof(int));
    return (i & 0x007fffff) - 0x00400000;
}
static inline float MoeFp16RoundTrip(float f) {
    /* round-to-nearest-even fp32->fp16->fp32 via bit ops (no intrinsics) */
    uint32_t x; std::memcpy(&x, &f, 4);
    uint32_t sign = (x >> 16) & 0x8000u;
    int32_t exp = (int32_t)((x >> 23) & 0xff) - 127 + 15;
    uint32_t man = x & 0x7fffffu;
    uint16_t h;
    if (exp <= 0) {
        if (exp < -10) h = (uint16_t)sign;
        else {
            man |= 0x800000u;
            uint32_t shift = (uint32_t)(14 - exp);
            uint32_t hm = man >> shift;
            uint32_t rem = man & ((1u << shift) - 1u);
            uint32_t half = 1u << (shift - 1);
            if (rem > half || (rem == half && (hm & 1u))) ++hm;
            h = (uint16_t)(sign | hm);
        }
    } else if (exp >= 31) {
        h = (uint16_t)(sign | 0x7c00u);
    } else {
        uint32_t hm = man >> 13;
        uint32_t rem = man & 0x1fffu;
        if (rem > 0x1000u || (rem == 0x1000u && (hm & 1u))) {
            ++hm;
            if (hm == 0x400u) { hm = 0; ++exp; }
        }
        h = (uint16_t)(sign | ((uint32_t)exp << 10) | hm);
    }
    uint32_t hs = (uint32_t)(h & 0x8000u) << 16;
    int32_t he = (h >> 10) & 0x1f;
    uint32_t hmn = h & 0x3ffu;
    uint32_t o;
    if (he == 0) {
        if (hmn == 0) o = hs;
        else { int32_t e = -1; do { ++e; hmn <<= 1; } while ((hmn & 0x400u) == 0);
               hmn &= 0x3ffu; o = hs | ((uint32_t)(127 - 15 - e) << 23) | (hmn << 13); }
    } else if (he == 31) o = hs | 0x7f800000u | (hmn << 13);
    else o = hs | ((uint32_t)(he - 15 + 127) << 23) | (hmn << 13);
    float r; std::memcpy(&r, &o, 4); return r;
}
static void MoeEmulateActQuantK(int m, const float* x, size_t n, std::vector<float>& q) {
    q.assign(x, x + n);
    if (m == 1) {
        for (size_t b = 0; b + 256 <= n; b += 256) {
            float mx = 0.f, amax = 0.f;
            for (int j = 0; j < 256; ++j) { float ax = std::fabs(x[b + j]); if (ax > amax) { amax = ax; mx = x[b + j]; } }
            if (!amax) { for (int j = 0; j < 256; ++j) q[b + j] = 0.f; continue; }
            const float iscale = -127.f / mx;
            const float d = 1.f / iscale;
            for (int j = 0; j < 256; ++j) { int v = MoeNearestInt(iscale * x[b + j]); if (v > 127) v = 127; q[b + j] = (float)v * d; }
        }
    } else if (m == 2) {
        for (size_t b = 0; b + 32 <= n; b += 32) {
            float amax = 0.f;
            for (int j = 0; j < 32; ++j) amax = std::max(amax, std::fabs(x[b + j]));
            const float d = amax / 127.f;
            const float id = d ? 1.f / d : 0.f;
            const float dh = MoeFp16RoundTrip(d);
            for (int j = 0; j < 32; ++j) q[b + j] = std::round(x[b + j] * id) * dh;
        }
    }
}
static void MoeEmulateActQuant(const float* x, size_t n, std::vector<float>& q) { MoeEmulateActQuantK(MoeActQuantMode(), x, n, q); }
static int MoeKindForGgmlType(int t) { return (t == 12 || t == 13 || t == 14) ? 1 : (t == 8 ? 2 : 0); }
static int MoeExpertLogLayer() {
    static const int l = []() { const char* e = std::getenv("RAWRXD_EXPERT_LOG_LAYER"); return (e && e[0]) ? std::atoi(e) : -1; }();
    return l;
}
static void MoeLogVec(const char* tag, uint32_t layer, int expertId, bool shared, const float* v, size_t n) {
    static const int mx = []() { const char* e = std::getenv("RAWRXD_EXPERT_LOG_MAX"); return (e && e[0]) ? std::atoi(e) : -1; }();
    static const bool full = (std::getenv("RAWRXD_EXPERT_LOG_FULL") != nullptr);
    const bool inRange = (MoeExpertLogLayer() >= 0 && (uint32_t)MoeExpertLogLayer() == layer) || (mx >= 0 && (int)layer <= mx);
    if (!inRange || !v || n < 3) return;
    double ss = 0.0; for (size_t i = 0; i < n; ++i) ss += (double)v[i] * v[i];
    std::fprintf(stderr, "EXPERT_LOG layer=%u tok=%u expert=%d shared=%d key=%s n=%zu l2=%.6g first=[%.6g,%.6g,%.6g] last=[%.6g,%.6g,%.6g]\n",
                 layer, moe_ltrace::Tok(), expertId, shared ? 1 : 0, tag, n, std::sqrt(ss),
                 (double)v[0], (double)v[1], (double)v[2], (double)v[n-3], (double)v[n-2], (double)v[n-1]);
    if (full) {
        std::fprintf(stderr, "EXPERT_FULL layer=%u tok=%u expert=%d key=%s n=%zu [", layer, moe_ltrace::Tok(), expertId, tag, n);
        for (size_t i = 0; i < n; ++i) std::fprintf(stderr, "%s%.7g", i ? "," : "", (double)v[i]);
        std::fprintf(stderr, "]\n");
    }
    std::fflush(stderr);
}
bool SwiGLUHost(const uint8_t* g, int gt, const uint8_t* u, int ut,
                const uint8_t* d, int dt, const float* hidden, float* out,
                size_t H, size_t I, uint32_t layer, int expertId, bool shared,
                std::string& error) {
    std::vector<float> gate(I), up(I);
    std::vector<float> actQ;
    std::vector<float> actQ2;
    const float* xin = hidden;
    const float* xin2 = hidden;
    if (MoeActQuantMode() == 3) {
        const int kg = MoeKindForGgmlType(gt), ku = MoeKindForGgmlType(ut);
        if (kg) { MoeEmulateActQuantK(kg, hidden, H, actQ); xin = actQ.data(); }
        if (ku) { MoeEmulateActQuantK(ku, hidden, H, actQ2); xin2 = actQ2.data(); }
    } else if (MoeActQuantMode()) { MoeEmulateActQuant(hidden, H, actQ); xin = actQ.data(); xin2 = xin; }
    MoeLogVec("FFN_NORM_IN", layer, expertId, shared, hidden, H);
    if (MoeActQuantMode()) MoeLogVec(MoeActQuantMode()==1 ? "ACT_Q8K" : (MoeActQuantMode()==2 ? "ACT_Q80" : "ACT_AUTO"), layer, expertId, shared, xin, H);
    if (shared) moe_ltrace::BC(layer, "SHARED_GATE_ACQUIRE");
    else moe_ltrace::BCExpert(layer, "GATE_ACQUIRE", expertId);
    if (!HostGemv(gt, g, xin, gate.data(), I, H, "gate", error))
        return false;
    if (!HostGemv(ut, u, xin2, up.data(), I, H, "up", error)) return false;
    MoeLogVec("GATE", layer, expertId, shared, gate.data(), I);
    MoeLogVec("UP", layer, expertId, shared, up.data(), I);
    SiluMul(gate.data(), up.data(), I);
    MoeLogVec("SWIGLU", layer, expertId, shared, gate.data(), I);
    const float* din = gate.data();
    std::vector<float> dnQ;
    if (MoeActQuantMode() == 3) { const int kd = MoeKindForGgmlType(dt); if (kd) { MoeEmulateActQuantK(kd, gate.data(), I, dnQ); din = dnQ.data(); } }
    else if (MoeActQuantMode()) { MoeEmulateActQuant(gate.data(), I, dnQ); din = dnQ.data(); }
    if (!HostGemv(dt, d, din, out, H, I, "down", error)) return false;
    MoeLogVec("DOWN", layer, expertId, shared, out, H);
    if (shared) moe_ltrace::BC(layer, "SHARED_DOWN_DONE");
    else moe_ltrace::BCExpert(layer, "DOWN_DONE", expertId);
    return true;
}

} // namespace

/* K2-GEN-007: exported so MLA projections can emulate llama.cpp activation quantisation (kind 1=Q8_K, 2=Q8_0). */
void K2ActQuantEmulate(int kind, const float* x, size_t n, std::vector<float>& q) { MoeEmulateActQuantK(kind, x, n, q); }

bool K2MoEExecExpert(const GlobalTensorIndex& index, const KimiK2Config& cfg,
                     uint32_t layer, int expertId, unsigned stick,
                     const float* hidden, float* expertOut, std::string& error) {
    size_t H = cfg.hiddenDim, I = cfg.moeIntermediateSize
                                       ? cfg.moeIntermediateSize
                                       : 2048u;
    size_t Hs = 0, Is = 0;
    if (MoEDimsFromGate(index, layer, Hs, Is, error)) {
        H = Hs;
        I = Is;
    } else
        error.clear();

    const bool wantGpu =
        (DualStickState().armed || DualStickState().planned ||
         DualStickState().requested) &&
        DualStickVc(stick) != nullptr;
    if (wantGpu) {
        if (DualStickBundlePinsReady(stick, (int)layer, expertId, H, I)) {
            MoELiveAdd(MoEPlaceLive().host_bytes_for_hit, 0);
            if (K2MoEExecExpertGpu(stick, 0, nullptr, 0, 0, nullptr, 0, 0,
                                   nullptr, 0, hidden, expertOut, H, I, layer,
                                   expertId))
                return true;
        }
        char gateN[64], upN[64], downN[64];
        std::snprintf(gateN, sizeof(gateN), "blk.%u.ffn_gate_exps.weight",
                      layer);
        std::snprintf(upN, sizeof(upN), "blk.%u.ffn_up_exps.weight", layer);
        std::snprintf(downN, sizeof(downN), "blk.%u.ffn_down_exps.weight",
                      layer);
        std::vector<uint8_t> gateB, upB, downB;
        int gt = 12, ut = 12, dt = 12;
        size_t gb = 0, ub = 0, db = 0;
        if (!ReadExpertSlice(index, gateN, (uint32_t)expertId, gateB, gt, gb,
                             error))
            return false;
        if (!ReadExpertSlice(index, upN, (uint32_t)expertId, upB, ut, ub, error))
            return false;
        if (!ReadExpertSlice(index, downN, (uint32_t)expertId, downB, dt, db,
                             error))
            return false;
        MoELiveAdd(MoEPlaceLive().host_bytes_for_miss, (uint64_t)gb + ub + db);
        if (K2MoEExecExpertGpu(stick, gt, gateB.data(), gb, ut, upB.data(), ub,
                               dt, downB.data(), db, hidden, expertOut, H, I,
                               layer, expertId))
            return true;
        /* Enterprise bind: never host-buffer DispatchGEMVQuant / host GEMV. */
        error = "DualStick device SubmitExpert failed (no host fallback)";
        return false;
    }

    char gateN[64], upN[64], downN[64];
    std::snprintf(gateN, sizeof(gateN), "blk.%u.ffn_gate_exps.weight", layer);
    std::snprintf(upN, sizeof(upN), "blk.%u.ffn_up_exps.weight", layer);
    std::snprintf(downN, sizeof(downN), "blk.%u.ffn_down_exps.weight", layer);
    std::vector<uint8_t> gateB, upB, downB;
    int gt = 12, ut = 12, dt = 12;
    size_t gb = 0, ub = 0, db = 0;
    if (!ReadExpertSlice(index, gateN, (uint32_t)expertId, gateB, gt, gb, error))
        return false;
    if (!ReadExpertSlice(index, upN, (uint32_t)expertId, upB, ut, ub, error))
        return false;
    if (!ReadExpertSlice(index, downN, (uint32_t)expertId, downB, dt, db, error))
        return false;
    MoELiveAdd(MoEPlaceLive().host_bytes_for_miss, (uint64_t)gb + ub + db);
    MoELiveAdd(MoEPlaceLive().host_gemv_expert, 1);
    return SwiGLUHost(gateB.data(), gt, upB.data(), ut, downB.data(), dt, hidden,
                      expertOut, H, I, layer, expertId, false, error);
}

bool K2MoEExecDense(const GlobalTensorIndex& index, const KimiK2Config& cfg,
                    uint32_t layer, const float* hidden, float* denseOut,
                    std::string& error) {
    char gateN[64], upN[64], downN[64];
    std::snprintf(gateN, sizeof(gateN), "blk.%u.ffn_gate.weight", layer);
    std::snprintf(upN, sizeof(upN), "blk.%u.ffn_up.weight", layer);
    std::snprintf(downN, sizeof(downN), "blk.%u.ffn_down.weight", layer);
    WeightSpan gs{}, us{}, ds{};
    std::vector<uint8_t> gBuf, uBuf, dBuf;
    if (!ResolveWeight(index, gateN, gs, gBuf, error)) return false;
    if (!ResolveWeight(index, upN, us, uBuf, error)) return false;
    if (!ResolveWeight(index, downN, ds, dBuf, error)) return false;
    auto gRef = index.Find(gateN);
    auto uRef = index.Find(upN);
    auto dRef = index.Find(downN);
    if (!gRef || !uRef || !dRef) {
        error = "dense FFN refs missing";
        return false;
    }
    size_t H = cfg.hiddenDim;
    /* Dense L0 intermediate is model FFN width (Kimi≈18432), not MoE 2048. */
    size_t I = 18432u;
    if (gRef->shape.size() >= 2 && gRef->shape[0] && gRef->shape[1]) {
        H = (size_t)gRef->shape[0];
        I = (size_t)gRef->shape[1];
    }
    (void)cfg;
    const uint8_t* gp = gs.data ? gs.data : gBuf.data();
    const uint8_t* up = us.data ? us.data : uBuf.data();
    const uint8_t* dp = ds.data ? ds.data : dBuf.data();
    moe_ltrace::BC(layer, "DENSE_SWIGLU_BEGIN");
    if (!SwiGLUHost(gp, (int)gRef->ggmlType, up, (int)uRef->ggmlType, dp,
                    (int)dRef->ggmlType, hidden, denseOut, H, I, layer, -2,
                    true, error))
        return false;
    moe_ltrace::BC(layer, "DENSE_SWIGLU_DONE");
    return true;
}

bool K2MoEExecShared(const GlobalTensorIndex& index, const KimiK2Config& cfg,
                     uint32_t layer, const float* hidden, float* sharedOut,
                     std::string& error) {
    char gateN[64], upN[64], downN[64];
    std::snprintf(gateN, sizeof(gateN), "blk.%u.ffn_gate_shexp.weight", layer);
    std::snprintf(upN, sizeof(upN), "blk.%u.ffn_up_shexp.weight", layer);
    std::snprintf(downN, sizeof(downN), "blk.%u.ffn_down_shexp.weight", layer);
    WeightSpan gs{}, us{}, ds{};
    std::vector<uint8_t> gBuf, uBuf, dBuf;
    if (!ResolveWeight(index, gateN, gs, gBuf, error)) return false;
    if (!ResolveWeight(index, upN, us, uBuf, error)) return false;
    if (!ResolveWeight(index, downN, ds, dBuf, error)) return false;
    auto gRef = index.Find(gateN);
    auto uRef = index.Find(upN);
    auto dRef = index.Find(downN);
    if (!gRef || !uRef || !dRef) {
        error = "shared expert refs missing";
        return false;
    }
    size_t H = cfg.hiddenDim;
    size_t I = cfg.moeIntermediateSize ? cfg.moeIntermediateSize : 2048u;
    if (gRef->shape.size() >= 2 && gRef->shape[0] && gRef->shape[1]) {
        H = (size_t)gRef->shape[0];
        I = (size_t)gRef->shape[1];
    }
    const uint8_t* gp = gs.data ? gs.data : gBuf.data();
    const uint8_t* up = us.data ? us.data : uBuf.data();
    const uint8_t* dp = ds.data ? ds.data : dBuf.data();
    /* Shared stays host; HOST_GEMV_EXPERT counts routed experts only. */
    return SwiGLUHost(gp, (int)gRef->ggmlType, up, (int)uRef->ggmlType, dp,
                      (int)dRef->ggmlType, hidden, sharedOut, H, I, layer, -1,
                      true, error);
}

} // namespace Deep2
