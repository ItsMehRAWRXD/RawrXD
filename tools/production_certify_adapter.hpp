// tools/production_certify_adapter.hpp — QG20-A production certification adapter.
//
// Wraps the REAL Deep2Engine production execution path (the same API used by
// deep2_multitoken_decode_parity) so deep2_gpu_certify can certify against the
// bit-exact production decode (8/8, maxAbs=0) instead of the divergent
// RuntimeGraph::Executor GPU GEMV. No new engine, no duplicate kernels, no
// placeholder methods: every call forwards to the authoritative Deep2Engine.
#pragma once
#include "Deep2Engine.h"
#include <string>
#include <vector>
#include <cstdio>

namespace rawrxd_certify {

class ProductionCertifyAdapter {
public:
    bool initialize() {
        Deep2::EngineConfig cfg;
        cfg.useKVCache = true;
        cfg.useRoPE = true;
        cfg.useThreadPool = false;
        cfg.numThreads = 1;
        cfg.maxSeqLen = 4096;
        if (!engine_.initialize(cfg)) return false;
        return true;
    }
    bool loadModel(const std::string& path) {
        if (!engine_.loadModel(path)) return false;
        engine_.enableCompressedKV(false);  // authoritative FP32 KV
        return true;
    }
    size_t vocabSize() const { return engine_.getModelMetadata().vocabSize; }
    size_t hiddenDim() const { return engine_.getModelWeights().hiddenDim; }
    std::vector<int> tokenize(const std::string& text) { return engine_.tokenize(text); }

    // Teacher-forced prefill + per-position full logits (production path).
    // Returns false on any engine failure (fail closed; no CPU substitution).
    bool captureLogits(const std::vector<uint32_t>& tokens,
                       std::vector<std::vector<float>>& outLogits) {
        if (tokens.empty()) return false;
        const size_t hidden = hiddenDim();
        const size_t vocab = vocabSize();
        if (hidden == 0 || vocab == 0) return false;
        outLogits.clear();
        if (tokens.size() > 4096) return false;
        std::vector<int> tok(tokens.begin(), tokens.end());
        // Keep one inference context and advance it once per teacher-forced
        // token.  Re-prefilling prefixes [0..len) for every position made this
        // diagnostic adapter O(N^2), repeatedly submitting the same layers and
        // obscuring the production residency/fence behavior.  A one-token
        // prefill advances the existing KV state and is mathematically the
        // same teacher-forced sequence as the old prefix loop.
        engine_.resetInferenceState();
        std::vector<float> h(hidden, 0.0f);
        for (size_t pos = 0; pos < tokens.size(); ++pos) {
            if (engine_.prefillSerial(tok.data() + pos, 1, h.data()) != 1)
                return false;
            std::vector<float> logits(vocab, 0.0f);
            engine_.computeLogits(h.data(), logits.data());
            outLogits.push_back(std::move(logits));
        }
        return true;
    }
private:
    Deep2::Deep2Engine engine_;
};

} // namespace rawrxd_certify
