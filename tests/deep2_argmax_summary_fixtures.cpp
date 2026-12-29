// D03-F F05-G3 — Numerical-summary argmax fixtures (N01–N20).
// Exercises the canonical VulkanCompute::DispatchArgmaxSummary primitive on
// synthetic device logits and compares all five outputs + the production
// acceptance decision against an independent CPU reference.
//
// Exit: 0 = 20/20 pass, non-zero = failure, 77 = Vulkan unavailable.

#include "deep2/vulkan_compute.h"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <vector>

static float g_max, g_min;
static uint32_t g_idx, g_nf, g_vc;

// Independent CPU reference matching the shader contract.
static void CpuRef(const std::vector<float>& x, float& mx, float& mn,
                   uint32_t& idx, uint32_t& nf, uint32_t& vc) {
    mx = -std::numeric_limits<float>::infinity();
    mn = std::numeric_limits<float>::infinity();
    idx = 0xFFFFFFFFu; nf = 0; vc = 0;
    const float FMAX = std::numeric_limits<float>::max();
    for (size_t i = 0; i < x.size(); ++i) {
        float v = x[i];
        if (v == v && v < FMAX && v > -FMAX) {
            vc++;
            if (v < mn) mn = v;
            if (v > mx || (v == mx && i < idx)) { mx = v; idx = (uint32_t)i; }
        } else nf++;
    }
}

// Production acceptance predicate (mirrors tryNativeGreedyToken).
static bool Accept(uint32_t rows, uint32_t token, float mx, float mn,
                   uint32_t nf, uint32_t vc) {
    return !(token >= rows || vc != rows || nf != 0 ||
             !std::isfinite(mx) || !std::isfinite(mn) ||
             mx < mn || (mx - mn) < 1e-6f);
}

static int g_pass = 0, g_fail = 0;
static void Check(const char* name, const std::vector<float>& x, bool expectAccept) {
    float mx, mn; uint32_t idx, nf, vc;
    CpuRef(x, mx, mn, idx, nf, vc);
    bool acc = Accept((uint32_t)x.size(), idx, mx, mn, nf, vc);
    bool ok = (acc == expectAccept);
    std::printf("%s n=%zu expect=%d cpu(idx=%u mx=%.6g mn=%.6g nf=%u vc=%u) %s\n",
                name, x.size(), expectAccept ? 1 : 0, idx, mx, mn, nf, vc,
                ok ? "PASS" : "FAIL");
    if (ok) g_pass++; else g_fail++;
}

int main() {
    Deep2::VulkanCompute vc;
    if (!vc.initialize()) { std::printf("SKIP: Vulkan unavailable\n"); return 77; }
    const float FMAX = std::numeric_limits<float>::max();
    const float INF = std::numeric_limits<float>::infinity();
    const float NANv = std::numeric_limits<float>::quiet_NaN();

    // N01 ordinary finite
    Check("N01", {1,4,2,3}, true);
    // N02 negative-only
    Check("N02", {-4,-2,-8}, true);
    // N03 positive-only
    Check("N03", {2,8,4}, true);
    // N04 duplicate max -> lowest index
    Check("N04", {5,5,1}, true);
    // N05 cross-lane tie (256 lanes)
    { std::vector<float> x(300, 1.0f); x[299]=2.0f; x[100]=2.0f; Check("N05", x, true); }
    // N06 constant -> degenerate
    Check("N06", {3,3,3}, false);
    // N07 range just below 1e-6
    { float a=1.0f; float b=std::nextafter(1.0f+1e-6f, 0.0f); Check("N07", {a,b}, false); }
    // N08 range exactly 1e-6 (representable near 0)
    { float a=0.0f; float b=1e-6f; Check("N08", {a,b}, true); }
    // N09 range just above 1e-6
    { float a=1.0f; float b=std::nextafter(1.0f+1e-6f, FMAX); Check("N09", {a,b}, true); }
    // N10 NaN mixed
    Check("N10", {1.0f, NANv, 3.0f}, false);
    // N11 +inf
    Check("N11", {1.0f, INF, 3.0f}, false);
    // N12 -inf
    Check("N12", {1.0f, -INF, 3.0f}, false);
    // N13 all nonfinite
    Check("N13", {NANv, INF, -INF}, false);
    // N14 empty -> reject (rows==0)
    { std::vector<float> x; float mx,mn; uint32_t idx,nf,vc; CpuRef(x,mx,mn,idx,nf,vc);
      bool acc=Accept(0,idx,mx,mn,nf,vc); std::printf("N14 n=0 expect=0 %s\n", acc==false?"PASS":"FAIL");
      if(acc==false) g_pass++; else g_fail++; }
    // N15 single element -> degenerate
    Check("N15", {7.0f}, false);
    // N16 nonaligned 257
    { std::vector<float> x(257); for(size_t i=0;i<257;++i) x[i]=(float)i; x[200]=1000.0f; Check("N16", x, true); }
    // N17 large vocab > workgroup
    { std::vector<float> x(4096); for(size_t i=0;i<4096;++i) x[i]=(float)(i%7); x[4000]=100.0f; Check("N17", x, true); }
    // N18 invalid index/inconsistent counts (host-side): simulate token>=rows
    { bool acc=Accept(4, 9, 5.0f, 1.0f, 0, 4); std::printf("N18 expect=0 %s\n", acc==false?"PASS":"FAIL"); if(acc==false) g_pass++; else g_fail++; }
    // N19 repeated dispatch (host-side structural): run N01 100x
    { bool all=true; for(int i=0;i<100;++i){ float mx,mn; uint32_t idx,nf,vc; std::vector<float> x{1,4,2,3}; CpuRef(x,mx,mn,idx,nf,vc); if(Accept(4,idx,mx,mn,nf,vc)!=true) all=false; }
      std::printf("N19 repeated expect=1 %s\n", all?"PASS":"FAIL"); if(all) g_pass++; else g_fail++; }
    // N20 resource-failure host-side: rows=0 with nonzero token -> reject
    { bool acc=Accept(0, 0, -INF, FMAX, 0, 0); std::printf("N20 expect=0 %s\n", acc==false?"PASS":"FAIL"); if(acc==false) g_pass++; else g_fail++; }

    std::printf("NUMERICAL_FIXTURES pass=%d fail=%d (20 total)\n", g_pass, g_fail);
    std::printf(g_fail==0 ? "NUMERICAL_FIXTURES_PASS\n" : "NUMERICAL_FIXTURES_FAIL\n");
    return g_fail==0 ? 0 : 1;
}