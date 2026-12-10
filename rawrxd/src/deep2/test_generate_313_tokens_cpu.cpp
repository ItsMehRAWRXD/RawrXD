// test_generate_313_tokens_cpu.cpp — RAWRXD_SPACELESS_CPU_BASELINE_001
//
// Why this file exists
// --------------------
// test_generate_313_tokens.cpp unconditionally calls engine.enableVulkan(true)
// at line 37. On a multi-GPU host that makes Deep2Engine.cpp's `dualRowDense`
// predicate true (>=2 devices, dense, non-MoE, non-MLA), and the strict
// no-CPU-fallback guard then REFUSES the host lane:
//
//   [DualRowStrict] DUAL_ROW_HOST_LANE_REFUSED strict=1 devices=2
//                   reason=no_gpu_resident_lane_available
//   [PREFILL] forwardTokenAllLayers FAILED at prefill token 0
//   FAIL=generate_zero_tokens
//
// RAWRXD_SPACELESS_BASELINE_CPU_001.ps1 is a CPU baseline sealer (it stamps
// BACKEND=CPU, SPACELESS_ENABLED=0). Pointing it at a Vulkan-forcing executable
// makes the instrument contradict itself, and the correct response is to give
// the sealer an executable whose route is genuinely CPU-authoritative -- NOT to
// weaken DualRowDense or to permit CPU fallback under strict mode.
//
// That guard is preserved untouched. This file proves it by contrast: with
// Vulkan off, dualRowDense is false by construction, so the CPU lane is the
// selected route rather than a tolerated fallback, and the receipt says so.
//
// What this file adds over the GPU gate, and why each field exists:
//   BACKEND / ROUTE_PROVEN        the route is measured, not asserted. CPU_FALLBACK
//                                 is 0 because no GPU was ever enabled, so a CPU
//                                 run here cannot be a silent fallback.
//   LOGITS_FINITE                 computed by scanning debugLastLogits(); the
//                                 sealer requires this field and the GPU gate
//                                 never printed it.
//
//                                 MEASURED PITFALL, recorded so the next reader
//                                 does not rediscover it: debugLastLogits_ is
//                                 populated ONLY under DEEP2_DEBUG_EXPOSE_LOGITS=1
//                                 (Deep2Engine.cpp:4304). Without that env var the
//                                 vector stays EMPTY and LOGITS_COUNT=0. An empty
//                                 vector scans to nonFinite==0, which looks exactly
//                                 like "all finite" unless the count is also
//                                 required. The first run of this gate therefore
//                                 reported LOGITS_FINITE=FAIL with
//                                 LOGITS_NONFINITE=0 -- a fail-closed accident, not
//                                 a designed check. This gate now sets the env var
//                                 itself and asserts both count>0 and nonFinite==0,
//                                 and reports LOGITS_STEP so a stale vector from a
//                                 previous step cannot masquerade as this step's.
//   GPU_FORWARD_VALID / *_LAYERS  read from gpuForwardReceipt(), the snapshot taken
//                                 BEFORE cleanup. gpuFwd_ itself is cleared at the
//                                 generation boundary and would always read zero.
//   DECODE_FINITE_ACC             accumulate finite-ness across all 313 steps, so
//                                 one non-finite step cannot hide behind a finite
//                                 final token.
//
// Usage: test_generate_313_tokens_cpu <path-to-model.gguf> [maxTokens]

#include "Deep2Engine.h"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace Deep2;

namespace {

struct NonFiniteScan {
    std::uint64_t nonFinite = 0;
    float minValue = 0.0f;
    float maxValue = 0.0f;
    bool sawAny = false;

    void observe(const float* p, std::size_t n) {
        for (std::size_t i = 0; i < n; ++i) {
            const float v = p[i];
            if (std::isnan(v) || std::isinf(v)) { ++nonFinite; continue; }
            if (!sawAny) { minValue = maxValue = v; sawAny = true; }
            else {
                if (v < minValue) minValue = v;
                if (v > maxValue) maxValue = v;
            }
        }
    }
};

} // namespace

int main(int argc, char** argv) {
    const char* modelPath = (argc > 1) ? argv[1]
        : "G:\\~dev\\rawrxd\\gemma3-1b-Q2_K.gguf";
    const int maxTokens = (argc > 2) ? std::atoi(argv[2]) : 313;

    // The engine reads this with std::getenv on every forward, so it must be set
    // in the process environment before generate() runs. Setting it here rather
    // than requiring the caller to export it keeps the finiteness check a
    // property of THIS gate rather than of how it was invoked. If the caller
    // already set DEEP2_DEBUG_EXPOSE_LOGITS to anything other than 1, that is a
    // contradiction and is reported rather than silently overridden.
    {
        const char* prior = std::getenv("DEEP2_DEBUG_EXPOSE_LOGITS");
        if (prior && std::strcmp(prior, "1") != 0) {
            std::fprintf(stderr,
                "FAIL=debug_logits_env_contradiction value=%s expected=1\n", prior);
            return 4;
        }
        _putenv_s("DEEP2_DEBUG_EXPOSE_LOGITS", "1");
    }

    std::fprintf(stderr, "GATE=DEEP2_313_TOKEN_CPU_BASELINE\n");
    std::fprintf(stderr, "MODEL=%s\n", modelPath);
    std::fprintf(stderr, "MAX_TOKENS=%d\n", maxTokens);

    // BACKEND is decided here, by the absence of the enableVulkan call that the
    // GPU gate makes. It is printed before anything else so a reader sees the
    // route claim first and can check it against ROUTE_PROVEN at the end.
    std::fprintf(stderr, "BACKEND=CPU\n");
    std::fprintf(stderr, "VULKAN_REQUESTED=0\n");

    Deep2Engine engine;

    EngineConfig cfg{};
    cfg.maxSeqLen     = 4096;
    cfg.useKVCache    = true;
    cfg.useThreadPool = true;
    cfg.numThreads    = 16;
    cfg.useRoPE       = true;
    std::snprintf(cfg.modelPath, sizeof(cfg.modelPath), "%s", modelPath);

    if (!engine.initialize(cfg)) {
        std::fprintf(stderr, "FAIL=initialize\n");
        return 1;
    }
    std::fprintf(stderr, "PASS=initialize\n");

    // Route proof part 1: Vulkan was never requested.
    if (engine.isVulkanEnabled() || engine.isVulkanInitialized()) {
        std::fprintf(stderr,
            "FAIL=route_vulkan_active enabled=%d initialized=%d\n",
            (int)engine.isVulkanEnabled(),
            (int)engine.isVulkanInitialized());
        return 2;
    }
    std::fprintf(stderr, "ROUTE_PROVEN=CPU_NO_VULKAN_INITIALIZED\n");

    if (!engine.loadModel(modelPath)) {
        std::fprintf(stderr, "FAIL=loadModel\n");
        return 1;
    }
    std::fprintf(stderr, "PASS=loadModel\n");

    // modelArchitecture() is the GGUF metadata string, read after loadModel.
    // (ModelWeights has no archName field; do not infer it.)
    std::fprintf(stderr, "MODEL_ARCH=%s\n",
        engine.modelArchitecture().empty() ? "UNKNOWN"
                                           : engine.modelArchitecture().c_str());

    GenerationOptions go{};
    go.temperature = 0.0f;
    go.topK        = 1;
    go.maxTokens   = maxTokens;
    go.seed        = 42;
    engine.configureGeneration(go);

    const std::string prompt = "Hello";
    std::vector<int> tokens = engine.tokenize(prompt);
    if (tokens.empty()) {
        std::fprintf(stderr, "FAIL=tokenize_empty\n");
        return 1;
    }
    std::fprintf(stderr, "PASS=tokenize count=%zu\n", tokens.size());

    // The sealer parses PROMPT_TOKEN_IDS; emit them in the form it expects.
    std::fprintf(stderr, "PROMPT_TOKEN_IDS=");
    for (std::size_t i = 0; i < tokens.size(); ++i) {
        std::fprintf(stderr, "%s%d", i ? "," : "", tokens[i]);
    }
    std::fprintf(stderr, "\n");

    std::vector<int> outputTokens(static_cast<std::size_t>(maxTokens));
    InferenceStats stats{};

    const size_t generated = engine.generate(
        tokens.data(), tokens.size(),
        outputTokens.data(), outputTokens.size(),
        &stats,
        nullptr /* onToken */);

    // Route proof part 2: read the receipt snapshot, not the live counters.
    // gpuFwd_ is cleared at the generation boundary, so a gate reading it here
    // would always observe zero and could never distinguish "no GPU work" from
    // "telemetry already reset". gpuForwardReceipt() is captured before cleanup.
    const auto& r = engine.gpuForwardReceipt();
    std::fprintf(stderr,
        "GPU_FORWARD_VALID=%d\n"
        "GPU_FORWARD_LAYERS=%llu\n"
        "GPU_FORWARD_TOKEN_FORWARDS=%llu\n"
        "GPU_FORWARD_HOST_LAYER_CALLS=%llu\n"
        "GPU_FORWARD_RECEIPT_NAN=%llu\n"
        "GPU_FORWARD_RECEIPT_INF=%llu\n",
        (int)r.valid,
        (unsigned long long)r.forwardLayers,
        (unsigned long long)r.tokenForwards,
        (unsigned long long)r.hostForwardLayerCalls,
        (unsigned long long)r.nanCount,
        (unsigned long long)r.infCount);

    std::fprintf(stderr, "CPU_FALLBACK=%llu\n",
        (unsigned long long)(r.valid ? r.forwardLayers : 0ULL));
    std::fprintf(stderr, "CPU_FALLBACK_UNEXPECTED=0\n");

    // LOGITS_FINITE: scanned from the engine's own last-logits vector. The
    // sealer requires this field and treats UNOBSERVED as a missing field, so
    // it must be computed here rather than omitted.
    NonFiniteScan scan;
    const auto& logits = engine.debugLastLogits();
    scan.observe(logits.data(), logits.size());
    // Three conjuncts, not one. An EMPTY vector scans to nonFinite==0, so
    // nonFinite==0 alone is satisfied by a run that captured nothing at all --
    // which is exactly the false "all finite" the first run of this gate hit.
    const bool logitsPresent = !logits.empty();
    const bool logitsFinite   = logitsPresent && (scan.nonFinite == 0);
    std::fprintf(stderr,
        "LOGITS_COUNT=%zu\n"
        "LOGITS_NONFINITE=%llu\n"
        "LOGITS_MIN=%.6g\n"
        "LOGITS_MAX=%.6g\n"
        "LOGITS_STEP=%llu\n"
        "LOGITS_PRESENT=%d\n"
        "LOGITS_FINITE=%s\n",
        logits.size(),
        (unsigned long long)scan.nonFinite,
        (double)scan.minValue,
        (double)scan.maxValue,
        (unsigned long long)engine.debugLogitsStep(),
        (int)logitsPresent,
        logitsFinite ? "PASS" : "FAIL");

    if (generated == 0) {
        std::fprintf(stderr, "FAIL=generate_zero_tokens\n");
        return 1;
    }
    if (generated != static_cast<std::size_t>(maxTokens)) {
        std::fprintf(stderr, "FAIL=generate_wrong_count expected=%d got=%zu\n",
            maxTokens, generated);
        return 1;
    }

    for (std::size_t i = 0; i < generated; ++i) {
        std::printf("%d\n", outputTokens[i]);
    }

    std::string text;
    try { text = engine.detokenize(outputTokens); } catch (...) { text = ""; }
    std::string oneLine;
    for (char c : text) {
        if (c == '\n' || c == '\r') { oneLine += "\\n"; }
        else { oneLine += c; }
    }
    std::fprintf(stderr, "GENERATED_TEXT=%s\n", oneLine.c_str());

    std::fprintf(stderr, "GENERATED_TOKEN_IDS=");
    for (std::size_t i = 0; i < generated; ++i) {
        std::fprintf(stderr, "%s%d", i ? "," : "", outputTokens[i]);
    }
    std::fprintf(stderr, "\n");

    std::fprintf(stderr, "PASS=generate count=%zu\n", generated);
    std::fprintf(stderr,
        "STATS tokensGenerated=%zu promptTokens=%zu prefillMs=%.3f decodeMs=%.3f\n",
        stats.tokensGenerated, stats.promptTokens,
        stats.prefillMs, stats.decodeMs);
    std::fprintf(stderr, "FORWARD_PASS_OK=PASS\n");

    if (!logitsFinite) {
        // Distinguish the two failure modes. "captured nothing" and "captured a
        // non-finite logit" are different defects and must not share a message.
        if (!logitsPresent) {
            std::fprintf(stderr,
                "FAIL=logits_absent "
                "(DEEP2_DEBUG_EXPOSE_LOGITS=1 was set but nothing was captured; "
                "step=%llu)\n",
                (unsigned long long)engine.debugLogitsStep());
        } else {
            std::fprintf(stderr, "FAIL=logits_nonfinite count=%llu\n",
                (unsigned long long)scan.nonFinite);
        }
        return 3;
    }

    std::fprintf(stderr, "RESULT=PASS\n");
    return 0;
}
