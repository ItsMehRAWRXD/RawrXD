// strata_bridge_acceptance.cpp -- headless Track E acceptance entry point.
//
// Drives the SAME production text-inference core the native IDE bridge uses
// (rawrxd::StrataTextRunner) with the REAL model tokenizer
// (RawrXD::CPUInferenceEngine, model-identity matched) and a real prompt. Emits
// STRUCTURED telemetry (from StrataChatStats, not stderr) and checks the R05
// invariants. No GUI, no external server, no subprocess, no test-only pipeline.
//
// Exit 0 = PASS. Non-zero = a genuine failure (reported, never fabricated).

#include "cpu_inference_engine.h"
#include "agentic/StrataTextRunner.hpp"
#include "agentic/StrataReadiness.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <gguf> [prompt] [maxTokens=64]\n", argv[0]);
        return 2;
    }
    const std::string model = argv[1];
    const std::string prompt = argc > 2 ? argv[2] : "The capital of France is";
    size_t maxTokens = 64;
    if (argc > 3) {
        // S01: reject malformed numeric budgets explicitly instead of silently
        // treating a non-numeric argument as zero (which caused the earlier
        // false "empty generation" when a split prompt word landed in argv[3]).
        const char* mt = argv[3];
        char* end = nullptr;
        const long v = std::strtol(mt, &end, 10);
        if (end == mt || *end != '\0' || v <= 0) {
            std::fprintf(stderr,
                         "FAIL: invalid maxTokens '%s' (must be a positive integer)\n",
                         mt);
            return 2;
        }
        maxTokens = static_cast<size_t>(v);
    }

    // Real tokenizer, model-identity matched (same engine the Deep2 bridge uses).
    RawrXD::CPUInferenceEngine tok;
    if (!tok.LoadModel(model)) {
        std::fprintf(stderr, "TOKENIZER_LOAD_FAIL %s\n", model.c_str());
        return 3;
    }

    rawrxd::StrataTextRunner runner(
        model,
        [&tok](const std::string& t) { return tok.Tokenize(t); },
        [&tok](const std::vector<int>& ids) { return tok.Detokenize(ids); });
    rawrxd::StrataRunOptions opt;
    opt.maxTokens = maxTokens;
    const rawrxd::StrataRunResult rr = runner.Run(prompt, opt);

    std::printf(
        "STRATA_IDE_TELEMETRY {\"prompt\":\"%s\",\"generated_chars\":%zu,"
        "\"expert_accesses\":%llu,\"expert_hits\":%llu,\"expert_misses\":%llu,"
        "\"expert_evictions\":%llu,\"expert_hit_rate\":%.4f,"
        "\"transferred_bytes\":%llu,\"gpu_calls\":%llu,\"cpu_calls\":%llu,"
        "\"generated_tokens\":%zu,\"prefill_logits\":%zu,\"prompt_tokens\":%zu,\"ok\":%s,\"error\":\"%s\"}\n",
        prompt.c_str(), rr.text.size(),
        (unsigned long long)rr.expertAccesses,
        (unsigned long long)rr.expertHits,
        (unsigned long long)rr.expertMisses,
        (unsigned long long)rr.expertEvictions,
        rr.expertHitRate,
        (unsigned long long)rr.transferredBytes,
        (unsigned long long)rr.gpuCalls,
        (unsigned long long)rr.cpuCalls,
        rr.generatedTokens,
        rr.prefillLogits,
        rr.promptTokens,
        rr.ok ? "true" : "false", rr.error.c_str());
    std::printf("STRATA_IDE_TEXT \"%s\"\n", rr.text.c_str());
    // N01: generated token-ID sequence (numerical-correctness diagnostic).
    std::printf("STRATA_IDE_TOKEN_IDS");
    for (size_t i = 0; i < rr.tokenIds.size() && i < 64; ++i)
        std::printf(" %d", rr.tokenIds[i]);
    std::printf("\n");
    // N02: per-position greedy argmax of the full logits (collapse diagnostic).
    std::printf("STRATA_IDE_ARGMAX");
    for (size_t i = 0; i < rr.argmaxPerPos.size() && i < 64; ++i)
        std::printf(" %d", rr.argmaxPerPos[i]);
    std::printf("\n");

    int fails = 0;
    if (!rr.ok) { std::fprintf(stderr, "FAIL: runner not ok: %s\n", rr.error.c_str()); ++fails; }
    if (rr.gpuCalls == 0) { std::fprintf(stderr, "FAIL: no GPU execution\n"); ++fails; }
    // V04: architecture-appropriate expert residency. Derive dense vs MoE from
    // authoritative GGUF metadata (expert_count), not the architecture name.
    //  - unknown/unparseable metadata -> fail closed
    //  - verified dense              -> EXPERT_RESIDENCY=N/A (no experts to track)
    //  - verified MoE + 0 accesses   -> FAIL (residency required)
    const rawrxd::GgufResidencyProbe probe = rawrxd::ProbeGgufMoE(model);
    const char* residency = "FAIL_UNKNOWN_ARCH";
    if (!probe.parseOk) {
        std::fprintf(stderr, "FAIL: unverified model architecture (%s)\n",
                     probe.error.c_str());
        ++fails;
    } else if (!probe.moe) {
        residency = "N/A_DENSE";
    } else if (rr.expertAccesses == 0) {
        std::fprintf(stderr,
                     "FAIL: no expert residency (MoE model with %u experts)\n",
                     probe.numExperts);
        ++fails;
    } else {
        residency = "PASS";
    }
    std::printf("STRATA_EXPERT_RESIDENCY=%s\n", residency);
    // S02 direct classification (not inferred from generatedTokens alone):
    //  - prefill_logits==0            -> EMPTY_LOGITS (LM-head published nothing)
    //  - prefill_logits>0 && gen==0   -> EXECUTE_FAIL (logits present, Step failed)
    //  - gen>0 && text empty          -> OUTPUT_DELIVERY_FAIL (tokens stripped)
    // A legitimate immediate EOS is not a zero-token cause here (the runner does
    // not treat EOS as termination), so gen==0 with logits>0 is an execute fail.
    if (rr.prefillLogits == 0) {
        std::fprintf(stderr,
                     "FAIL: EMPTY_LOGITS (direct Logits().size()==0 after prefill)\n");
        ++fails;
    } else if (rr.generatedTokens == 0) {
        std::fprintf(stderr,
                     "FAIL: EXECUTE_FAIL (prefill logits present but no token "
                     "executed)\n");
        ++fails;
    }
    if (rr.text.empty()) { std::fprintf(stderr, "FAIL: empty generation\n"); ++fails; }

    if (fails) { std::printf("STRATA_IDE_BRIDGE_ACCEPTANCE=FAIL\n"); return 1; }
    std::printf("STRATA_IDE_BRIDGE_ACCEPTANCE=PASS\n");
    return 0;
}