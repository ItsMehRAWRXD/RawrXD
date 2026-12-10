// DecodeParityTest.cpp — Compare incremental vs full-prefix at each GENERATED token
//
// This test isolates the first generated token where the incremental KV path
// diverges from full-prefix recomputation.

#include "Deep2Engine.hpp"
#include "core/GgufTokenizer.hpp"
#include "core/ModelShow.hpp"
#include "core/DecodeSession.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <string>
#include <vector>

static int argmax(const std::vector<float>& v) {
    int best = 0;
    for (size_t i = 1; i < v.size(); ++i) if (v[i] > v[best]) best = (int)i;
    return best;
}

static void reportLogits(const char* name,
                         const std::vector<float>& a,
                         const std::vector<float>& b) {
    if (a.size() != b.size()) {
        printf("[PARITY] %s: size mismatch %zu vs %zu\n", name, a.size(), b.size());
        return;
    }
    double maxDiff = 0.0, rmsDiff = 0.0;
    for (size_t i = 0; i < a.size(); ++i) {
        double d = std::fabs((double)a[i] - (double)b[i]);
        maxDiff = (std::max)(maxDiff, d);
        rmsDiff += d * d;
    }
    rmsDiff = std::sqrt(rmsDiff / a.size());
    int argA = argmax(a);
    int argB = argmax(b);
    printf("[PARITY] %s: max_abs_diff=%.6f rms=%.6f argmax=%d vs %d %s\n",
           name, maxDiff, rmsDiff, argA, argB, (argA == argB ? "(SAME)" : "(DIFFER)"));
}

static void reportHidden(const char* name,
                         const std::vector<float>& a,
                         const std::vector<float>& b) {
    if (a.size() != b.size()) {
        printf("[PARITY] %s: size mismatch %zu vs %zu\n", name, a.size(), b.size());
        return;
    }
    double maxDiff = 0.0, rmsDiff = 0.0;
    for (size_t i = 0; i < a.size(); ++i) {
        double d = std::fabs((double)a[i] - (double)b[i]);
        maxDiff = (std::max)(maxDiff, d);
        rmsDiff += d * d;
    }
    rmsDiff = std::sqrt(rmsDiff / a.size());
    printf("[PARITY] %s: max_abs_diff=%.6f rms=%.6f\n", name, maxDiff, rmsDiff);
}

int main(int argc, char** argv) {
    std::string modelPath = "G:/~dev/rawrxd/models/phi3-mini-Q2_K.gguf";
    std::string prompt = "The capital of France is";
    int maxGenTokens = 4;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--model" && i + 1 < argc) modelPath = argv[++i];
        else if (arg == "--prompt" && i + 1 < argc) prompt = argv[++i];
        else if (arg == "--tokens" && i + 1 < argc) maxGenTokens = std::stoi(argv[++i]);
    }

    Deep2Rom::Inference::GgufTokenizer tokenizer;
    if (!tokenizer.loadFromGGUF(modelPath)) {
        fprintf(stderr, "tokenizer load failed\n");
        return 1;
    }

    Deep2Engine engine;
    if (!engine.Initialize(modelPath, "", false)) {
        fprintf(stderr, "engine init failed\n");
        return 1;
    }

    auto tokens = tokenizer.encode(prompt);
    if (tokens.empty()) {
        fprintf(stderr, "empty prompt\n");
        return 1;
    }
    if (tokenizer.bosTokenId() != 0xFFFFFFFFu) {
        tokens.insert(tokens.begin(), tokenizer.bosTokenId());
    }

    printf("[PARITY] prompt tokens: %zu\n", tokens.size());
    for (size_t i = 0; i < tokens.size(); ++i) {
        printf("  [%zu] %u = '%s'\n", i, tokens[i], tokenizer.decode(tokens[i]).c_str());
    }

    // Prefill: full prefix
    std::vector<float> fullLogits, baseline;
    if (!engine.executePhi3ROMForwardPass(tokens, fullLogits, baseline, true)) {
        fprintf(stderr, "prefill failed\n");
        return 1;
    }
    int firstTok = argmax(fullLogits);
    printf("[PARITY] prefill argmax=%d ('%s')\n", firstTok, tokenizer.decode(firstTok).c_str());

    // Now step through generation
    std::vector<uint32_t> generated;
    generated.push_back(firstTok);
    deep2::HostKvRing incRing;
    const auto& geo = engine.rom.geometry();
    incRing.reset(static_cast<uint32_t>(geo.numLayers), 16384, static_cast<uint32_t>(geo.hiddenDim));

    // Run prefill through incremental path to prime the ring
    for (size_t i = 0; i < tokens.size(); ++i) {
        std::vector<float> incLogits, incBase;
        std::vector<uint32_t> one{ tokens[i] };
        if (!engine.executePhi3ROMForwardStep(one, incLogits, incBase, incRing, static_cast<uint32_t>(i), true)) {
            fprintf(stderr, "incremental prefill step %zu failed\n", i);
            return 1;
        }
    }

    // Now generate tokens one at a time, comparing incremental vs full-prefix at each step
    for (int genStep = 0; genStep < maxGenTokens; ++genStep) {
        printf("\n=== GENERATION STEP %d ===\n", genStep + 1);

        // Incremental forward for the last generated token
        std::vector<float> incLogits, incBase;
        uint32_t pos = static_cast<uint32_t>(tokens.size()) + genStep;
        std::vector<uint32_t> one{ generated.back() };
        if (!engine.executePhi3ROMForwardStep(one, incLogits, incBase, incRing, pos, true)) {
            fprintf(stderr, "incremental gen step %d failed\n", genStep);
            return 1;
        }
        int incTok = argmax(incLogits);
        printf("[PARITY] incremental argmax=%d ('%s')\n", incTok, tokenizer.decode(incTok).c_str());

        // Full-prefix recompute: prompt + all generated so far
        std::vector<uint32_t> fullSeq = tokens;
        fullSeq.insert(fullSeq.end(), generated.begin(), generated.end());
        std::vector<float> fullLogits2, base2;
        if (!engine.executePhi3ROMForwardPass(fullSeq, fullLogits2, base2, true)) {
            fprintf(stderr, "full-prefix gen step %d failed\n", genStep);
            return 1;
        }
        int fullTok = argmax(fullLogits2);
        printf("[PARITY] full-prefix argmax=%d ('%s')\n", fullTok, tokenizer.decode(fullTok).c_str());

        // Compare logits
        reportLogits("logits_inc_vs_full", incLogits, fullLogits2);

        // If they diverge, report and stop
        if (incTok != fullTok) {
            printf("[PARITY] *** FIRST TOKEN DIVERGENCE AT STEP %d ***\n", genStep + 1);
            break;
        }

        generated.push_back(incTok);
    }

    printf("\n[PARITY] Generated: ");
    for (size_t i = 0; i < generated.size(); ++i) {
        printf("%s", tokenizer.decode(generated[i]).c_str());
    }
    printf("\n");

    engine.Shutdown();
    return 0;
}