// D03-E/F PG06 — Non-interactive production generate() certification driver.
//
// Invokes the ACTUAL Deep2Engine::generate() method (not a direct adapter call)
// with deterministic greedy settings, and reports native greedy execution
// evidence. Reusable across models, quantizations and hardware.
//
// Usage: deep2_production_generate_verify <model.gguf> [maxTokens] [prompt]
// Exit: 0 = pass, non-zero = fail, 77 = Vulkan unavailable.

#include "Deep2Engine.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#ifdef _WIN32
#include <stdlib.h> // _putenv_s
#endif

extern "C" void Deep2_GetNativeGreedyCounters(uint64_t* out);

// D03-F F05-H1-A: capacity-aware request-scoped summary telemetry.
// Returns via out[12] (requires cap >= 12); fills nothing on invalid args.
extern "C" void Deep2_GetRequestSummaryCounters(void* engine, uint64_t* out,
                                                size_t cap);

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "Usage: %s <model.gguf> [maxTokens] [prompt]\n", argv[0]);
        return 1;
    }
    const std::string modelPath = argv[1];
    const size_t maxTokens = (argc > 2) ? static_cast<size_t>(std::atoi(argv[2])) : 8;
    const std::string prompt = (argc > 3) ? argv[3] : "The capital of France is";
    // "cpu" as 4th arg forces a CPU-reference run (Vulkan disabled).
    const bool cpuRef = (argc > 4 && std::strcmp(argv[4], "cpu") == 0);

    // H01 (D03-F05): the CPU reference must disable Vulkan BEFORE initialize().
    // enableVulkan(false) after initialize() is too late: initialize() →
    // loadModel() already opened Vulkan and dispatched native MoE summaries,
    // polluting the summary counters with GPU-attempt evidence. The engine's
    // authoritative pre-init CPU path is RAWR_REAP_CPU_ONLY=1 (checked in
    // enhancement startup before model admission), so set it before init.
    if (cpuRef) {
#ifdef _WIN32
        _putenv_s("RAWR_REAP_CPU_ONLY", "1");
#else
        setenv("RAWR_REAP_CPU_ONLY", "1", 1);
#endif
    }

    Deep2::EngineConfig config;
    config.maxSeqLen = 2048;
    config.useKVCache = true;
    config.useThreadPool = true;
    config.numThreads = 0;
    std::strncpy(config.modelPath, modelPath.c_str(), sizeof(config.modelPath) - 1);

    Deep2::Deep2Engine engine;
    if (!engine.initialize(config)) {
        std::printf("SKIP: engine init failed\n");
        return 77;
    }
    if (cpuRef) engine.enableVulkan(false); // belt-and-suspenders (already CPU-only via env)
    else if (argc > 4) { engine.setVulkanDeviceNeedle(argv[4]); engine.enableVulkan(true); }
    if (!engine.loadModel(modelPath)) {
        std::printf("SKIP: model load failed\n");
        return 77;
    }
    if (!cpuRef && !engine.isVulkanInitialized()) {
        std::printf("SKIP: Vulkan unavailable\n");
        return 77;
    }

    // Deterministic greedy: temperature 0 -> hard argmax (native eligible).
    Deep2::GenerationOptions opts;
    opts.temperature = 0.0f;
    opts.topK = 1;
    opts.maxTokens = static_cast<uint32_t>(maxTokens);
    engine.configureGeneration(opts);

    std::vector<int> promptTokens = engine.tokenize(prompt);
    std::vector<int> out(maxTokens + 1, -1);
    Deep2::InferenceStats stats;
    const size_t n = engine.generate(promptTokens.data(), promptTokens.size(),
                                     out.data(), maxTokens, &stats, nullptr);

    std::printf("PROD_GENERATE model=%s prompt_tokens=%zu generated=%zu "
                "stop=%s greedy=%d\n",
                modelPath.c_str(), promptTokens.size(), n,
                Deep2::Deep2Engine::GenerationStopReasonName(engine.generationStopReason()),
                engine.isDeterministicGreedy() ? 1 : 0);
    std::printf("STATS tokens=%.0f tps=%.3f prefill_ms=%.2f decode_ms=%.2f "
                "prefill_tps=%.3f decode_tps=%.3f\n",
                stats.tokensPerSecond, stats.tokensPerSecond, stats.prefillMs,
                stats.decodeMs, stats.prefillTokensPerSecond,
                stats.decodeTokensPerSecond);
    std::printf("TOKENS:");
    for (size_t i = 0; i < n && i < 16; ++i) std::printf(" %d", out[i]);
    std::printf("\n");

    uint64_t c[9] = {0,0,0,0,0,0,0,0,0};
    Deep2_GetNativeGreedyCounters(c);
    std::printf("NATIVE_COUNTERS attempts=%llu completions=%llu gemv=%llu "
                "argmax=%llu full_logit=%llu\n",
                (unsigned long long)c[0], (unsigned long long)c[1],
                (unsigned long long)c[2], (unsigned long long)c[3],
                (unsigned long long)c[4]);
    std::printf("SUMMARY_COUNTERS attempts=%llu completions=%llu rejections=%llu "
                "publications=%llu logical_bytes=%llu\n",
                (unsigned long long)c[5], (unsigned long long)c[6],
                (unsigned long long)c[7], (unsigned long long)c[8],
                (unsigned long long)(c[8] * 20ull));

    // D03-F F05-H1-A: request-scoped receipt (authoritative for this request).
    {
        uint64_t r[12] = {0};
        Deep2_GetRequestSummaryCounters(&engine, r, 12);
        std::printf("REQ_SUMMARY attempts=%llu completions=%llu dispatch_failures=%llu "
                    "rejections=%llu publications=%llu logical_bytes=%llu "
                    "full_logit=%llu full_logit_bytes=%llu legacy=%llu cpu=%llu "
                    "unexpected_legacy=%llu unexpected_cpu=%llu\n",
                    (unsigned long long)r[0], (unsigned long long)r[1],
                    (unsigned long long)r[2], (unsigned long long)r[3],
                    (unsigned long long)r[4], (unsigned long long)r[5],
                    (unsigned long long)r[6], (unsigned long long)r[7],
                    (unsigned long long)r[8], (unsigned long long)r[9],
                    (unsigned long long)r[10], (unsigned long long)r[11]);
    }

    int rc = 0;
    if (n == 0) { std::printf("  FAIL: no tokens generated\n"); rc = 1; }
    if (!engine.isDeterministicGreedy()) { std::printf("  FAIL: not greedy\n"); rc = 1; }
    for (size_t i = 0; i < n; ++i)
        if (out[i] < 0) { std::printf("  FAIL: invalid token %zu\n", i); rc = 1; break; }

    std::printf(rc == 0 ? "PROD_GENERATE_PASS\n" : "PROD_GENERATE_FAIL\n");
    return rc;
}