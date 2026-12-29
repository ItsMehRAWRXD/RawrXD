// D03-E native argmax fixtures A01-A18.
//
// Exercises the global ::VulkanCompute argmax dispatch (deep2_argmax.spv):
//   binding 0 = FP32 input logits
//   binding 1 = FP32 maximum value
//   binding 2 = UINT32 selected index
//   push constant = { uint32 rows; uint32 batch; }  (8 bytes)
//   local_size = 256, one workgroup per independent vector,
//   complete per-vocabulary reduction, lowest-index tie-break, NaN ignored.
//
// The CPU sampler below replicates the shader's EXACT scan + initial sentinel
// (-FLT_MAX, index 0). That makes the comparison bit-exact on the selected
// index and value, and it pins the degenerate cases explicitly:
//
//   * All-NaN  -> every `v > best` / `v == best` is false, so the sentinel is
//                 never beaten: result is (index 0, value -FLT_MAX). This is a
//                 DEFINED fallback token, not a meaningful greedy token; the
//                 fixture asserts it rather than treating "NaN ignored" as an
//                 automatic valid result.
//   * All-(-inf) -> -inf is not > -FLT_MAX, so the sentinel wins: result is
//                 (index 0, value -FLT_MAX). The true max is -inf, so the
//                 reported value differs from the mathematical max; index 0 is
//                 the correct lowest-index tie-break. Asserted explicitly.
//
// Exit codes: 0 = all applicable fixtures passed, non-zero = failure,
//             77 = Vulkan device unavailable (SKIP, never PASS).

#include "../include/vulkan_compute.h"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <vector>

namespace {

constexpr float kNegFltMax = -std::numeric_limits<float>::max(); // -3.402823466e+38

struct ArgmaxResult {
    uint32_t index;
    float value;
};

// Authoritative CPU sampler: identical comparator + sentinel to the shader.
ArgmaxResult CpuArgmax(const std::vector<float>& x, size_t rows) {
    float best = kNegFltMax;
    uint32_t besti = 0u;
    for (size_t i = 0; i < rows; ++i) {
        const float v = x[i];
        if (v > best || (v == best && i < besti)) {
            best = v;
            besti = static_cast<uint32_t>(i);
        }
    }
    return { besti, best };
}

bool SameResult(const ArgmaxResult& a, const ArgmaxResult& b) {
    if (a.index != b.index) return false;
    // The selected value is copied verbatim from the input (or the -FLT_MAX
    // sentinel), so exact equality is the correct contract. Treat +0/-0 equal.
    if (a.value == b.value) return true;
    return a.value != a.value && b.value != b.value; // both NaN (defensive)
}

int g_failures = 0;
int g_checks = 0;

void Check(bool cond, const char* what) {
    ++g_checks;
    if (!cond) {
        ++g_failures;
        std::printf("  FAIL: %s\n", what);
    }
}

// Deterministic LCG so every run is reproducible.
uint32_t g_rng = 0x1234567u;
float NextFloat() {
    g_rng = g_rng * 1664525u + 1013904223u;
    return static_cast<float>(static_cast<int32_t>(g_rng >> 8)) /
           static_cast<float>(1 << 23); // ~[-1, 1)
}

std::vector<float> MakePattern(size_t rows, uint32_t seed) {
    g_rng = seed;
    std::vector<float> x(rows);
    for (size_t i = 0; i < rows; ++i) x[i] = NextFloat();
    return x;
}

// Single-vector fixture through the host-input verification helper.
void RunSingle(VulkanCompute& gpu, const char* name, std::vector<float> x,
               const ArgmaxResult* expectOverride = nullptr) {
    const size_t rows = x.size();
    const ArgmaxResult ref = expectOverride ? *expectOverride : CpuArgmax(x, rows);
    uint32_t tok = 0xFFFFFFFFu;
    float val = 0.0f;
    const bool ok = gpu.ArgmaxDevice(x.data(), static_cast<uint32_t>(rows), tok, val);
    std::printf("[%s] rows=%zu ok=%d gpu=(%u,%g) ref=(%u,%g)\n", name, rows,
                ok ? 1 : 0, tok, static_cast<double>(val), ref.index,
                static_cast<double>(ref.value));
    Check(ok, "dispatch reported success");
    if (!ok) return;
    Check(tok == ref.index, "index matches CPU sampler");
    Check(SameResult({ tok, val }, ref), "value matches CPU sampler");
}

// Multi-vector fixture through the recording interface (DispatchArgmax, batch>1).
// Acquires three device scratch buffers, uploads the flattened batch, dispatches
// `batch` workgroups, downloads per-row index/value, releases the buffers.
bool RunBatch(VulkanCompute& gpu, const std::vector<std::vector<float>>& rows,
              std::vector<ArgmaxResult>& out) {
    const uint32_t batch = static_cast<uint32_t>(rows.size());
    const size_t r = rows.empty() ? 0 : rows[0].size();
    std::vector<float> in;
    in.reserve(batch * r);
    for (const auto& v : rows) in.insert(in.end(), v.begin(), v.end());

    VulkanCompute::QuantScratch* sIn =
        gpu.AcquireQuantScratch(in.size() * sizeof(float));
    VulkanCompute::QuantScratch* sIdx =
        gpu.AcquireQuantScratch(batch * sizeof(uint32_t));
    VulkanCompute::QuantScratch* sVal =
        gpu.AcquireQuantScratch(batch * sizeof(float));
    if (!sIn || !sIdx || !sVal) {
        if (sIn) gpu.ReleaseQuantScratch(sIn);
        if (sIdx) gpu.ReleaseQuantScratch(sIdx);
        if (sVal) gpu.ReleaseQuantScratch(sVal);
        std::printf("  FAIL: scratch allocation\n");
        return false;
    }

    bool ok = gpu.UploadBuffer(sIn->buffer, in.data(), in.size() * sizeof(float));
    ok = ok && gpu.DispatchArgmax(sIn->buffer, static_cast<uint32_t>(r), sIdx->buffer,
                                  sVal->buffer, batch);
    std::vector<uint32_t> idx(batch, 0xFFFFFFFFu);
    std::vector<float> val(batch, 0.0f);
    ok = ok && gpu.DownloadBuffer(sIdx->buffer, idx.data(), batch * sizeof(uint32_t));
    ok = ok && gpu.DownloadBuffer(sVal->buffer, val.data(), batch * sizeof(float));

    gpu.ReleaseQuantScratch(sIn);
    gpu.ReleaseQuantScratch(sIdx);
    gpu.ReleaseQuantScratch(sVal);

    if (ok) {
        out.clear();
        for (uint32_t b = 0; b < batch; ++b) out.push_back({ idx[b], val[b] });
    }
    return ok;
}

void RunBatchFixture(VulkanCompute& gpu, const char* name,
                     const std::vector<std::vector<float>>& rows) {
    std::vector<ArgmaxResult> got;
    const bool ok = RunBatch(gpu, rows, got);
    std::printf("[%s] batch=%zu ok=%d\n", name, rows.size(), ok ? 1 : 0);
    Check(ok, "batch dispatch reported success");
    if (!ok || got.size() != rows.size()) return;
    for (size_t b = 0; b < rows.size(); ++b) {
        const ArgmaxResult ref = CpuArgmax(rows[b], rows[b].size());
        std::printf("  row %zu gpu=(%u,%g) ref=(%u,%g)\n", b, got[b].index,
                    static_cast<double>(got[b].value), ref.index,
                    static_cast<double>(ref.value));
        Check(got[b].index == ref.index, "row index matches CPU sampler");
        Check(SameResult(got[b], ref), "row value matches CPU sampler");
    }
}

} // namespace

int main() {
    VulkanCompute gpu;
    if (!gpu.Initialize()) {
        std::printf("SKIP: Vulkan device unavailable (argmax fixtures NOT_RUN)\n");
        return 77;
    }

    // ---- A01-A08: vocabulary-size coverage --------------------------------
    // Includes non-multiples of 256, exact multiples, and the MiniMax-M2.7
    // vocabulary (200064) so the per-lane 256-stride loop and the 8-stage
    // shared-memory reduction are all exercised.
    const size_t kSizes[] = { 1, 256, 257, 512, 1000, 4096, 32000, 200064 };
    for (size_t k = 0; k < sizeof(kSizes) / sizeof(kSizes[0]); ++k) {
        std::vector<float> x = MakePattern(kSizes[k], 0xA0000000u + static_cast<uint32_t>(k));
        char nm[16];
        std::snprintf(nm, sizeof(nm), "A%02d", static_cast<int>(k + 1));
        RunSingle(gpu, nm, std::move(x));
    }

    // ---- A09: maximum at final element -----------------------------------
    {
        std::vector<float> x = MakePattern(1000, 0x9001u);
        x.back() = 1000.0f; // strictly greater than any pattern value in [-1,1)
        RunSingle(gpu, "A09", std::move(x));
    }

    // ---- A10: equal maxima across lanes ----------------------------------
    {
        // All equal -> lowest index 0.
        std::vector<float> a(777, 42.0f);
        RunSingle(gpu, "A10a", std::move(a));
        // Max at two positions -> lowest index wins.
        std::vector<float> b = MakePattern(900, 0x1002u);
        b[5] = 5.0f;
        b[900 - 1] = 5.0f;
        RunSingle(gpu, "A10b", std::move(b));
    }

    // ---- A11: negative values and mixed nonfinite values -----------------
    {
        // All-negative finite -> max is the least negative.
        std::vector<float> a = MakePattern(600, 0x1103u);
        for (float& v : a) v = -std::fabs(v) - 1.0f; // in (-2,-1]
        RunSingle(gpu, "A11a", std::move(a));
        // Mixed: a finite max, plus +inf / -inf / NaN that must be handled.
        std::vector<float> b = MakePattern(600, 0x1104u);
        for (float& v : b) v = -std::fabs(v); // negatives
        b[100] = std::numeric_limits<float>::infinity(); // +inf dominates
        b[200] = -std::numeric_limits<float>::infinity(); // -inf ignored
        b[300] = std::numeric_limits<float>::quiet_NaN(); // NaN ignored
        RunSingle(gpu, "A11b", std::move(b));
    }

    // ---- A12: all negative infinity --------------------------------------
    {
        std::vector<float> x(500, -std::numeric_limits<float>::infinity());
        // Shader sentinel -FLT_MAX is never beaten by -inf:
        //   expected (index 0, value -FLT_MAX).
        const ArgmaxResult expect{ 0u, kNegFltMax };
        RunSingle(gpu, "A12", std::move(x), &expect);
    }

    // ---- A13: all NaN ----------------------------------------------------
    {
        std::vector<float> x(500, std::numeric_limits<float>::quiet_NaN());
        // Every comparison is false -> sentinel never beaten:
        //   expected (index 0, value -FLT_MAX). Documented fallback, NOT a
        //   meaningful greedy token; asserted explicitly per D03-E.
        const ArgmaxResult expect{ 0u, kNegFltMax };
        RunSingle(gpu, "A13", std::move(x), &expect);
    }

    // ---- A14: positive infinity and equal infinities ---------------------
    {
        std::vector<float> a = MakePattern(400, 0x1401u);
        a[250] = std::numeric_limits<float>::infinity();
        RunSingle(gpu, "A14a", std::move(a));
        // Equal +inf at two positions -> lowest index.
        std::vector<float> b = MakePattern(400, 0x1402u);
        b[10] = std::numeric_limits<float>::infinity();
        b[390] = std::numeric_limits<float>::infinity();
        RunSingle(gpu, "A14b", std::move(b));
    }

    // ---- A15: multiple independent batch vectors -------------------------
    {
        std::vector<std::vector<float>> rows;
        const size_t r = 700;
        for (uint32_t b = 0; b < 4; ++b) {
            std::vector<float> v = MakePattern(r, 0x1500u + b);
            v[static_cast<size_t>(b) * 100 + 7] = 10.0f + static_cast<float>(b); // distinct max
            rows.push_back(std::move(v));
        }
        RunBatchFixture(gpu, "A15", rows);
    }

    // ---- A16: invalid zero-sized input -----------------------------------
    {
        float dummy = 1.0f;
        uint32_t tok = 0xFFFFFFFFu;
        float val = 0.0f;
        const bool ok = gpu.ArgmaxDevice(&dummy, 0, tok, val);
        std::printf("[A16] zero-length ArgmaxDevice ok=%d (expect 0)\n", ok ? 1 : 0);
        Check(!ok, "zero-sized input rejected");
        // rows==0 must also be rejected by the dispatch entry point.
        std::vector<float> one(1, 1.0f);
        VulkanCompute::QuantScratch* sIn =
            gpu.AcquireQuantScratch(sizeof(float));
        VulkanCompute::QuantScratch* sIdx =
            gpu.AcquireQuantScratch(sizeof(uint32_t));
        VulkanCompute::QuantScratch* sVal =
            gpu.AcquireQuantScratch(sizeof(float));
        bool rejected = true;
        if (sIn && sIdx && sVal &&
            gpu.UploadBuffer(sIn->buffer, one.data(), sizeof(float))) {
            rejected = !gpu.DispatchArgmax(sIn->buffer, 0, sIdx->buffer, sVal->buffer, 1);
        }
        if (sIn) gpu.ReleaseQuantScratch(sIn);
        if (sIdx) gpu.ReleaseQuantScratch(sIdx);
        if (sVal) gpu.ReleaseQuantScratch(sVal);
        Check(rejected, "rows==0 dispatch rejected");
    }

    // ---- A17: repeated dispatch with reused buffers ----------------------
    {
        std::vector<float> x = MakePattern(1500, 0x1701u);
        x[1499] = 7.0f;
        VulkanCompute::QuantScratch* sIn =
            gpu.AcquireQuantScratch(x.size() * sizeof(float));
        VulkanCompute::QuantScratch* sIdx =
            gpu.AcquireQuantScratch(sizeof(uint32_t));
        VulkanCompute::QuantScratch* sVal =
            gpu.AcquireQuantScratch(sizeof(float));
        bool ok = sIn && sIdx && sVal &&
                  gpu.UploadBuffer(sIn->buffer, x.data(), x.size() * sizeof(float));
        const ArgmaxResult ref = CpuArgmax(x, x.size());
        for (int rep = 0; ok && rep < 3; ++rep) {
            uint32_t idx = 0xFFFFFFFFu;
            float val = 0.0f;
            ok = gpu.DispatchArgmax(sIn->buffer, static_cast<uint32_t>(x.size()),
                                    sIdx->buffer, sVal->buffer, 1) &&
                 gpu.DownloadBuffer(sIdx->buffer, &idx, sizeof(uint32_t)) &&
                 gpu.DownloadBuffer(sVal->buffer, &val, sizeof(float));
            std::printf("[A17] rep=%d gpu=(%u,%g) ref=(%u,%g)\n", rep, idx,
                        static_cast<double>(val), ref.index,
                        static_cast<double>(ref.value));
            Check(ok && idx == ref.index && SameResult({ idx, val }, ref),
                  "reused-buffer repeat matches CPU sampler");
        }
        if (sIn) gpu.ReleaseQuantScratch(sIn);
        if (sIdx) gpu.ReleaseQuantScratch(sIdx);
        if (sVal) gpu.ReleaseQuantScratch(sVal);
    }

    // ---- A18: independent concurrent request buffers ---------------------
    // Two full buffer sets are kept alive simultaneously (input+index+value
    // each), dispatched back-to-back, and each must match its OWN reference
    // with no cross-talk from the other request.
    {
        std::vector<std::vector<float>> reqs;
        for (uint32_t b = 0; b < 2; ++b) {
            std::vector<float> v = MakePattern(900, 0x1800u + b);
            v[static_cast<size_t>(b) * 400 + 3] = 20.0f + static_cast<float>(b);
            reqs.push_back(std::move(v));
        }
        VulkanCompute::QuantScratch* inA = gpu.AcquireQuantScratch(reqs[0].size() * sizeof(float));
        VulkanCompute::QuantScratch* inB = gpu.AcquireQuantScratch(reqs[1].size() * sizeof(float));
        VulkanCompute::QuantScratch* idxA = gpu.AcquireQuantScratch(sizeof(uint32_t));
        VulkanCompute::QuantScratch* idxB = gpu.AcquireQuantScratch(sizeof(uint32_t));
        VulkanCompute::QuantScratch* valA = gpu.AcquireQuantScratch(sizeof(float));
        VulkanCompute::QuantScratch* valB = gpu.AcquireQuantScratch(sizeof(float));
        bool ok = inA && inB && idxA && idxB && valA && valB;
        if (ok) ok = gpu.UploadBuffer(inA->buffer, reqs[0].data(), reqs[0].size() * sizeof(float)) &&
                      gpu.UploadBuffer(inB->buffer, reqs[1].data(), reqs[1].size() * sizeof(float));
        // Both requests recorded/submitted while both buffer sets are live.
        if (ok) ok = gpu.DispatchArgmax(inA->buffer, static_cast<uint32_t>(reqs[0].size()),
                                        idxA->buffer, valA->buffer, 1) &&
                      gpu.DispatchArgmax(inB->buffer, static_cast<uint32_t>(reqs[1].size()),
                                         idxB->buffer, valB->buffer, 1);
        uint32_t iA = 0xFFFFFFFFu, iB = 0xFFFFFFFFu;
        float vA = 0.0f, vB = 0.0f;
        if (ok) ok = gpu.DownloadBuffer(idxA->buffer, &iA, sizeof(uint32_t)) &&
                      gpu.DownloadBuffer(idxB->buffer, &iB, sizeof(uint32_t)) &&
                      gpu.DownloadBuffer(valA->buffer, &vA, sizeof(float)) &&
                      gpu.DownloadBuffer(valB->buffer, &vB, sizeof(float));
        const ArgmaxResult rA = CpuArgmax(reqs[0], reqs[0].size());
        const ArgmaxResult rB = CpuArgmax(reqs[1], reqs[1].size());
        std::printf("[A18] A gpu=(%u,%g) ref=(%u,%g) | B gpu=(%u,%g) ref=(%u,%g)\n",
                    iA, static_cast<double>(vA), rA.index, static_cast<double>(rA.value), iB,
                    static_cast<double>(vB), rB.index, static_cast<double>(rB.value));
        Check(ok, "concurrent dispatch reported success");
        Check(iA == rA.index && SameResult({ iA, vA }, rA), "request A isolated+correct");
        Check(iB == rB.index && SameResult({ iB, vB }, rB), "request B isolated+correct");
        if (inA) gpu.ReleaseQuantScratch(inA);
        if (inB) gpu.ReleaseQuantScratch(inB);
        if (idxA) gpu.ReleaseQuantScratch(idxA);
        if (idxB) gpu.ReleaseQuantScratch(idxB);
        if (valA) gpu.ReleaseQuantScratch(valA);
        if (valB) gpu.ReleaseQuantScratch(valB);
    }

    std::printf("\nSUMMARY: %d checks, %d failures\n", g_checks, g_failures);
    if (g_failures == 0) {
        std::printf("ARGMAX_FIXTURES_PASS A01-A18\n");
        return 0;
    }
    std::printf("ARGMAX_FIXTURES_FAIL\n");
    return 1;
}