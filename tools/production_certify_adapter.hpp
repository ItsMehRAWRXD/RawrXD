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
#include <cmath>
#include <limits>
#include <utility>
#include <cstdint>

namespace rawrxd_certify {

class ProductionCertifyAdapter {
public:
    struct CaptureTelemetry {
        uint64_t gemvSuccess = 0;
        size_t positions = 0;
    };
    const CaptureTelemetry& captureTelemetry() const { return telemetry_; }
    bool initialize() {
        Deep2::EngineConfig cfg;
        cfg.useKVCache = true;
        cfg.useRoPE = true;
        cfg.useThreadPool = false;
        cfg.numThreads = 1;
        cfg.maxSeqLen = 4096;
        if (!engine_.initialize(cfg)) return false;
        engine_.setVulkanStrictNoCpuFallback(true);
        engine_.enableVulkan(true);
        return engine_.isVulkanEnabled() && engine_.isVulkanInitialized();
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
    // Captures production logits; backend residency must be verified separately.
    bool captureLogits(const std::vector<int>& tokens,
                       std::vector<std::vector<float>>& outLogits) {
        outLogits.clear();
        telemetry_ = {};
        CaptureTelemetry measured;
        if (tokens.empty() || tokens.size() > 4096) return false;
        const size_t hidden = hiddenDim();
        const size_t vocab = vocabSize();
        if (hidden == 0 || vocab == 0) return false;
        if (hidden > std::numeric_limits<size_t>::max() / tokens.size()) return false;
        for (int token : tokens) {
            if (token < 0 || static_cast<size_t>(token) >= vocab) return false;
        }
        std::vector<std::vector<float>> captured;
        captured.reserve(tokens.size());
        for (size_t len = 1; len <= tokens.size(); ++len) {
            engine_.resetInferenceState();
            if (!engine_.isVulkanEnabled() || !engine_.isVulkanInitialized() ||
                !engine_.isVulkanStrictNoCpuFallback() || engine_.vulkanStrictViolation()) return false;
            const auto gemvBefore = engine_.vulkanGemvSuccessCount();
            const auto fallbackBefore = engine_.vulkanGemvFallbackCount();
            const auto unplannedBefore = engine_.vulkanUnplannedFallbacks();
            std::vector<float> h(hidden * len, 0.0f);
            // Production prefill of the prefix [0..len); authoritative bit-exact path.
            if (engine_.prefillSerial(tokens.data(), len, h.data()) != len) return false;
            std::vector<float> logits(vocab, 0.0f);
            engine_.computeLogits(h.data() + (len - 1) * hidden, logits.data());
            if (engine_.vulkanStrictViolation() || !engine_.isVulkanInitialized() ||
                !engine_.isVulkanEnabled() || !engine_.isVulkanStrictNoCpuFallback() ||
                engine_.vulkanGemvSuccessCount() <= gemvBefore ||
                engine_.vulkanGemvFallbackCount() != fallbackBefore ||
                engine_.vulkanUnplannedFallbacks() != unplannedBefore) return false;
            for (float value : logits) {
                if (!std::isfinite(value)) return false;
            }
            const auto delta = engine_.vulkanGemvSuccessCount() - gemvBefore;
            if (delta > std::numeric_limits<uint64_t>::max() - measured.gemvSuccess) return false;
            measured.gemvSuccess += delta;
            ++measured.positions;
            captured.push_back(std::move(logits));
        }
        outLogits.swap(captured);
        telemetry_ = measured;
        return true;
    }
private:
    CaptureTelemetry telemetry_{};
    Deep2::Deep2Engine engine_;
};

} // namespace rawrxd_certify