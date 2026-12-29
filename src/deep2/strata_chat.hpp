// strata_chat.hpp -- RAWRXD_STRATA_CHAT_001
//
// Reusable, request-scoped Strata chat execution extracted from
// tools/deep2_strata_chat.cpp so the IDE and CLI can share one implementation.
//
// Strata is a RuntimeGraphExecutor execution mode (expert residency + optional
// int8 KV), NOT a Deep2Engine feature. Each session owns its token positions,
// cancellation and completion state so a GUI adapter can call it per request.

#pragma once

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include "StrataExpertResidency.hpp"
#include "quant_dot_dispatch.hpp"
#include "runtime_graph_executor.hpp"
#include "universal_gguf.hpp"

namespace rawrxd::deep2 {

struct StrataChatOptions {
    bool gpu = true;
    int device = 0;
    bool expertTracking = true;   // SetStrataExpertTracking
    int cachePolicy = 0;          // 0 = LRU
    int64_t weightCacheBudget = -1;  // bytes; <0 = runtime default
    bool int8KV = false;          // SetStrataInt8KV (STRATA_S06 int8 KV tier)
    bool prefetch = false;        // SetStrataExpertPrefetch (STRATA_S03)
};

struct StrataChatStats {
    bool ok = false;
    size_t promptTokens = 0;
    size_t generatedTokens = 0;
    uint64_t gpuCalls = 0;
    uint64_t cpuCalls = 0;
    size_t nonFiniteLogits = 0;
    uint64_t expertObservations = 0;
    uint64_t expertHits = 0;
    uint64_t expertMisses = 0;
    uint64_t expertEvictions = 0;
    double expertHitRate = 0.0;   // hits / (hits + misses)
    uint64_t expertAccesses = 0;  // logical expert accesses = hits + misses
    uint64_t expertAdmissions = 0;// physical placements = misses
    uint64_t expertTransferredBytes = 0;  // weight bytes moved on admissions
    // R04 reuse-distance (locality a bounded lease could exploit).
    uint64_t expertReuseSamples = 0;
    double expertReuseMeanDistance = 0.0;
    uint64_t expertReuseMaxDistance = 0;
    uint64_t expertReuseWithin1k = 0;
    uint64_t expertReuseWithin16k = 0;
    double bindMs = 0;
    double prefillMs = 0;
    double decodeMs = 0;
    std::string error;
};

class StrataChatSession {
public:
    bool Open(const std::string& gguf, const StrataChatOptions& opts)
    {
        opts_ = opts;
        const auto rep = RawrXD::Deep2::Universal::Ingest(gguf, false);
        if (!rep.ok) { stats_.error = "ingest: " + rep.error; return false; }
        executor_ = std::make_unique<::RawrXD::Deep2::RuntimeGraph::Executor>();
        executor_->SetForceCpu(!opts_.gpu);
        if (opts_.device >= 0) ::RawrXD::Deep2::QuantDot::SetPreferredDevice(opts_.device);
        if (opts_.expertTracking) {
            executor_->SetStrataExpertTracking(true);
            executor_->SetStrataCachePolicy(opts_.cachePolicy);
        }
        if (opts_.int8KV) executor_->SetStrataInt8KV(true);
        if (opts_.prefetch) executor_->SetStrataExpertPrefetch(true);
        if (opts_.weightCacheBudget >= 0)
            ::RawrXD::Deep2::QuantDot::SetWeightCacheBudget(opts_.weightCacheBudget);
        if (!executor_->Bind(rep)) { stats_.error = "bind failed"; return false; }
        return true;
    }

    bool Prefill(const std::vector<uint32_t>& tokens)
    {
        if (!executor_) return false;
        const auto t0 = std::chrono::steady_clock::now();
        if (!PrefillChunked(tokens, 0)) return false;
        stats_.prefillMs = ElapsedMs(t0);
        stats_.promptTokens = tokens.size();
        return true;
    }

    // Append `tokens` starting at absolute position `startPos`, reusing the KV
    // cache already committed for positions < startPos (persistent-session
    // incremental prefill). The caller MUST guarantee `tokens` continues the
    // committed prefix exactly; on any mismatch the caller must reopen and use
    // Prefill() instead so stale KV is never reused.
    bool PrefillFrom(size_t startPos, const std::vector<uint32_t>& tokens)
    {
        if (!executor_) return false;
        const auto t0 = std::chrono::steady_clock::now();
        if (!PrefillChunked(tokens, startPos)) return false;
        stats_.prefillMs = ElapsedMs(t0);
        stats_.promptTokens = startPos + tokens.size();
        stats_.generatedTokens = 0;
        return true;
    }

    // One decode step: sample greedily from the current logits, then advance.
        bool Step(uint32_t& nextToken, std::string* tokenText = nullptr)
    {
        if (!executor_) return false;
        const auto& logits = executor_->Logits();
        if (logits.empty()) return false;
        std::fprintf(stderr, "STRATA_PRESAMPLE size=%zu\n", logits.size()); if (const char* dp = std::getenv("RAWRXD_STRATA_LOGIT_DUMP")) { if (*dp) { std::ofstream df(dp, std::ios::binary | std::ios::trunc); df.write(reinterpret_cast<const char*>(logits.data()), static_cast<std::streamsize>(logits.size() * sizeof(float))); } }        uint64_t best = 0;
        for (size_t i = 1; i < logits.size(); ++i)
            if (logits[i] > logits[best]) best = i;
        nextToken = (uint32_t)best;
        if (tokenText) *tokenText = std::to_string(nextToken);
        if (!executor_->ExecuteToken(nextToken, stats_.promptTokens + stats_.generatedTokens))
            return false;
        ++stats_.generatedTokens;
        return true;
    }

    const StrataChatStats& Stats() const { return stats_; }

    // Diagnostic (read-only): vocabulary logits published after prefill.
    // 0 => the LM-head did not publish logits (P0-06). This is a direct check,
    // distinct from inferring empty logits from generatedTokens==0 (a legitimate
    // immediate EOS is not treated as termination by the runner).
    size_t LogitsSize() const { return executor_ ? executor_->Logits().size() : 0; }
    // N02: read-only full-logit access for the independent parity harness.
    const std::vector<float>& Logits() const { return executor_->Logits(); }
    void Finalise()
    {
        if (!executor_) return;
        const auto& s = executor_->Stats();
        stats_.gpuCalls = s.gpu_calls;
        stats_.cpuCalls = s.cpu_calls;
        stats_.nonFiniteLogits = executor_->NonFiniteLogits();
        const auto l = executor_->StrataExpertSummary();
        stats_.expertObservations = l.observations;
        stats_.expertHits = l.hits;
        stats_.expertMisses = l.misses;
        stats_.expertEvictions = l.evictions;
        stats_.expertHitRate = l.hit_rate;
        stats_.expertAccesses = l.accesses;
        stats_.expertAdmissions = l.admissions;
        stats_.expertTransferredBytes = l.transferred_bytes;
        stats_.expertReuseSamples = l.reuse_samples;
        stats_.expertReuseMeanDistance = l.reuse_mean_distance;
        stats_.expertReuseMaxDistance = l.reuse_max_distance;
        stats_.expertReuseWithin1k = l.reuse_within_1k;
        stats_.expertReuseWithin16k = l.reuse_within_16k;
        stats_.ok = stats_.error.empty();
    }

private:
    // Batched prompt prefill: process tokens in chunks through the executor's
    // production PrefillBatch (batched projections, per-token attention/MoE in
    // causal order, KV committed per position). If a chunk's batched pass is
    // unavailable or fails, fall back to the serial ExecuteToken reference for
    // the remainder so correctness is always preserved (KV writes are
    // idempotent per position, so re-processing is safe).
    bool PrefillChunked(const std::vector<uint32_t>& tokens, size_t startPos)
    {
        constexpr size_t kChunk = 64;
        size_t batches = 0;
        size_t serialTokens = 0;
        for (size_t i = 0; i < tokens.size(); i += kChunk) {
            const size_t n = (kChunk < tokens.size() - i) ? kChunk
                                                          : (tokens.size() - i);
            std::vector<uint32_t> chunk(tokens.begin() + i,
                                        tokens.begin() + i + n);
            if (executor_->PrefillBatch(chunk, startPos + i, nullptr)) {
                ++batches;
                continue;
            }
            // Serial reference fallback for the remainder. Log the authoritative
            // reason so batch-vs-serial selection is provable from the receipt.
            std::fprintf(stderr,
                         "PREFILL_BATCH_FALLBACK at=%zu tokens=%zu reason=%s\n",
                         i, tokens.size(), executor_->LastError().c_str());
            for (size_t j = i; j < tokens.size(); ++j) {
                if (!executor_->ExecuteToken(tokens[j], startPos + j))
                    return false;
                ++serialTokens;
            }
            break;
        }
        if (serialTokens == 0)
            std::fprintf(stderr,
                         "PREFILL_BATCH_OK chunks=%zu tokens=%zu start=%zu\n",
                         batches, tokens.size(), startPos);
        return true;
    }

    static double ElapsedMs(std::chrono::steady_clock::time_point t0)
    {
        return std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - t0).count();
    }

    StrataChatOptions opts_{};
    std::unique_ptr<::RawrXD::Deep2::RuntimeGraph::Executor> executor_;
    StrataChatStats stats_{};
};

}  // namespace rawrxd::deep2
