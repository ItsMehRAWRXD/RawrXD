// deep2_strata_chat.cpp -- RAWRXD_DEEP2_STRATA_S11
//
// Headless, request-scoped Strata chat harness.
//
// Proves that the same RuntimeGraphExecutor used by deep2_strata_bench can serve
// an actual text-generation request: real GGUF ingestion, real text tokenization
// (CanonicalTokenizer), Strata expert-residency tracking, prompt prefill,
// autoregressive decode with streaming output, bounded cancellation and a
// machine-readable receipt.
//
// Request-scoped by design: token positions, generation limit, cancellation and
// completion status are local to one invocation, so a GUI adapter can call the
// same sequence per request.
//
// Usage:
//   deep2_strata_chat.exe --model <gguf> --prompt "text" [--max-new N]
//       [--gpu|--cpu] [--device N] [--strata|--no-strata] [--policy N]
//       [--outdir D] [--tag T] [--cancel-after N]

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

// DC-01E/F/D: request-local telemetry snapshots (no static state; concurrency-safe).
// Each checkpoint captures the canonical device counters (submits, waits) and
// host timing (submit_ms, wait_ms) plus the executor batch-completion counter.
// Captures are process-cumulative; the receipt takes per-request deltas.
struct TelemetrySample {
    uint64_t submits = 0, waits = 0, batch = 0, gdn = 0;
    double submit_ms = 0.0, wait_ms = 0.0;
};
struct SubmissionSnapshots {
    TelemetrySample s0, s1, s2;
    bool c0 = false, c1 = false, c2 = false;
    bool Valid() const noexcept {
        return c0 && c1 && c2
            && s1.submits >= s0.submits && s2.submits >= s1.submits
            && s1.waits   >= s0.waits   && s2.waits   >= s1.waits
            && s1.batch   >= s0.batch   && s2.batch   >= s1.batch
            && s1.gdn     >= s0.gdn     && s2.gdn     >= s1.gdn
            && s1.submit_ms >= s0.submit_ms && s2.submit_ms >= s1.submit_ms
            && s1.wait_ms   >= s0.wait_ms   && s2.wait_ms   >= s1.wait_ms;
    }
};

#include "CanonicalTokenizer.hpp"
#include "StrataExpertResidency.hpp"
#include "quant_dot_dispatch.hpp"
#include "runtime_graph_executor.hpp"
#include "universal_gguf.hpp"
#ifdef _WIN32
#include <windows.h>
#endif

using namespace RawrXD::Deep2;  // Universal / RuntimeGraph / QuantDot

namespace {

double MsSince(std::chrono::steady_clock::time_point t0)
{
    return std::chrono::duration<double, std::milli>(
               std::chrono::steady_clock::now() - t0)
        .count();
}

uint64_t ArgMax(const std::vector<float>& logits)
{
    uint64_t best = 0;
    float bestValue = logits.empty() ? 0.0f : logits[0];
    for (size_t i = 1; i < logits.size(); ++i) {
        if (logits[i] > bestValue) {
            bestValue = logits[i];
            best = i;
        }
    }
    return best;
}

// DC-01D: capture the canonical device telemetry + executor batch completions at
// one checkpoint. All accessors read the same canonical QuantDot device the
// standard path submits on.
TelemetrySample CaptureTelemetry(const RuntimeGraph::Executor& ex)
{
    TelemetrySample t;
    t.submits   = ex.SubmitCount();
    t.waits     = ex.WaitCount();
    t.batch     = ex.BatchSubmitCount();
    t.gdn       = ex.GdnSubmitCount();
    t.submit_ms = ex.SubmitMsTotal();
    t.wait_ms   = ex.WaitMsTotal();
    return t;
}

bool WriteReceipt(const std::string& dir, const std::string& tag,
                  const std::string& model, const std::string& promptText,
                  const std::vector<uint32_t>& prompt,
                  const std::vector<uint32_t>& generated, bool cancelled,
                  double bindMs, double prefillMs, double decodeMs,
                  const RuntimeGraph::Executor& ex,
                  const Strata::ExpertResidencyLedger::Summary& ledger,
                  const SubmissionSnapshots& snaps)
{
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    const std::string path = (std::filesystem::path(dir) /
                              ("strata_chat_" + tag + ".json")).string();
    std::ofstream out(path, std::ios::trunc);
    if (!out)
        return false;

    const auto& b = ex.Stats();
    // DC-01D: per-request deltas from canonical device telemetry snapshots.
    // submits/waits/timing are distinct measurements with INDEPENDENT validity;
    // telemetry_valid is the conjunction (true only when all required telemetry
    // is valid). batch_completions is a separate unit (executor batch count) and
    // is never summed with queue_submits.
    const bool snapsOk = snaps.Valid();
    const bool submitsValid = snapsOk && (snaps.s2.submits > snaps.s0.submits);
    const bool waitsValid   = snapsOk && (snaps.s2.waits   > snaps.s0.waits);
    const bool timingValid  = snapsOk && (snaps.s2.submit_ms > snaps.s0.submit_ms ||
                                          snaps.s2.wait_ms   > snaps.s0.wait_ms);
    const bool telemetryValid = submitsValid && waitsValid && timingValid;
    const uint64_t prefillSubmits = snapsOk ? (snaps.s1.submits - snaps.s0.submits) : 0;
    const uint64_t decodeSubmits  = snapsOk ? (snaps.s2.submits - snaps.s1.submits) : 0;
    const uint64_t totalSubmits   = snapsOk ? (snaps.s2.submits - snaps.s0.submits) : 0;
    const uint64_t totalWaits     = snapsOk ? (snaps.s2.waits   - snaps.s0.waits)   : 0;
    const uint64_t batchCompletions = snapsOk ? (snaps.s2.batch - snaps.s0.batch) : 0;
    const uint64_t gdnSubmits     = snapsOk ? (snaps.s2.gdn   - snaps.s0.gdn)   : 0;
    const double   submitMsDelta  = snapsOk ? (snaps.s2.submit_ms - snaps.s0.submit_ms) : 0.0;
    const double   waitMsDelta    = snapsOk ? (snaps.s2.wait_ms   - snaps.s0.wait_ms)   : 0.0;
    const size_t nonfinite = ex.NonFiniteLogits();
    const double totalS = (bindMs + prefillMs + decodeMs) / 1000.0;
    const double tps = decodeMs > 0 ? (generated.size() * 1000.0 / decodeMs) : 0.0;

    out << "{\n";
    out << "  \"tag\": \"" << tag << "\",\n";
    out << "  \"model\": \"" << model << "\",\n";
    out << "  \"prompt_text\": \"" << promptText << "\",\n";
    out << "  \"prompt_tokens\": " << prompt.size() << ",\n";
    out << "  \"prompt_ids\": [";
    for (size_t i = 0; i < prompt.size(); ++i)
        out << (i ? ", " : "") << prompt[i];
    out << "],\n";
    out << "  \"generate_tokens\": " << generated.size() << ",\n";
    out << "  \"generated_ids\": [";
    for (size_t i = 0; i < generated.size(); ++i)
        out << (i ? ", " : "") << generated[i];
    out << "],\n";
    out << "  \"cancelled\": " << (cancelled ? "true" : "false") << ",\n";
    out << "  \"bind_ms\": " << bindMs << ",\n";
    out << "  \"prefill_ms\": " << prefillMs << ",\n";
    out << "  \"decode_ms\": " << decodeMs << ",\n";
    out << "  \"total_ms\": " << (totalS * 1000.0) << ",\n";
    out << "  \"decode_tps\": " << tps << ",\n";
    out << "  \"gpu_calls\": " << b.gpu_calls << ",\n";
    out << "  \"cpu_calls\": " << b.cpu_calls << ",\n";
    out << "  \"prefill_submits\": " << prefillSubmits << ",\n";
    out << "  \"decode_submits\": " << decodeSubmits << ",\n";
    // DC-01D: authoritative per-request telemetry, each key emitted exactly once.
    // queue_submits = canonical (standard-path) vkQueueSubmit delta; gdn_queue_submits
    // = the SEPARATE Deep2::VulkanCompute (GDN-path) delta, reported on its own so
    // neither backend is silently omitted; batch_completions = executor QuantDot
    // batch count (a different unit, never summed with queue submits); waits and
    // submit_ms/wait_ms are canonical host fence-wait and timing deltas. The three
    // validity flags are independent; telemetry_valid is their conjunction.
    out << "  \"queue_submits\": " << totalSubmits << ",\n";
    out << "  \"gdn_queue_submits\": " << gdnSubmits << ",\n";
    out << "  \"batch_completions\": " << batchCompletions << ",\n";
    out << "  \"waits\": " << totalWaits << ",\n";
    out << "  \"submit_ms\": " << submitMsDelta << ",\n";
    out << "  \"wait_ms\": " << waitMsDelta << ",\n";
    out << "  \"submits_scope\": \"device\",\n";
    out << "  \"submits_valid\": " << (submitsValid ? "true" : "false") << ",\n";
    out << "  \"waits_valid\": " << (waitsValid ? "true" : "false") << ",\n";
    out << "  \"timing_valid\": " << (timingValid ? "true" : "false") << ",\n";
    out << "  \"telemetry_valid\": " << (telemetryValid ? "true" : "false") << ",\n";
    out << "  \"fallback\": \""
        << (b.fallback_reason.empty() ? "<none>" : b.fallback_reason) << "\",\n";
    out << "  \"nonfinite_logits\": " << nonfinite << ",\n";
    out << "  \"expert_ledger\": {"
        << "\"observations\": " << ledger.observations << ", "
        << "\"hits\": " << ledger.hits << ", "
        << "\"misses\": " << ledger.misses << ", "
        << "\"evictions\": " << ledger.evictions << ", "
        << "\"hit_rate\": " << ledger.hit_rate << ", "
        << "\"distinct_experts\": " << ledger.distinct_experts << "},\n";
    out << "  \"cleanup\": \"ok\"\n";
    out << "}\n";
    out.close();
    std::printf("RECEIPT %s\n", path.c_str());
    return true;
}

}  // namespace

int main(int argc, char** argv)
{
    std::string model, promptText = "The capital of France is";
    std::string outdir = "strata_chat_out", tag = "run", logitsOut;
    int maxNew = 32;
    int cancelAfter = -1;
    int policy = 0;  // 0 = lru
    int devicePin = 0;
    bool gpu = true;
    bool strata = true;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--model" && i + 1 < argc) model = argv[++i];
        else if (a == "--prompt" && i + 1 < argc) promptText = argv[++i];
        else if (a == "--max-new" && i + 1 < argc) maxNew = std::atoi(argv[++i]);
        else if (a == "--cancel-after" && i + 1 < argc) cancelAfter = std::atoi(argv[++i]);
        else if (a == "--policy" && i + 1 < argc) policy = std::atoi(argv[++i]);
        else if (a == "--device" && i + 1 < argc) devicePin = std::atoi(argv[++i]);
        else if (a == "--outdir" && i + 1 < argc) outdir = argv[++i];
        else if (a == "--logits-out" && i + 1 < argc) logitsOut = argv[++i];
        else if (a == "--tag" && i + 1 < argc) tag = argv[++i];
        else if (a == "--cpu") gpu = false;
        else if (a == "--gpu") gpu = true;
        else if (a == "--no-strata") strata = false;
        else if (a == "--strata") strata = true;
    }
    if (model.empty() || maxNew < 1) {
        std::printf("usage: deep2_strata_chat.exe --model <gguf> [--prompt TEXT] "
                    "[--max-new N] [--gpu|--cpu] [--device N] [--strata|--no-strata] "
                    "[--policy N] [--cancel-after N] [--logits-out PATH] [--outdir D] [--tag T]\n");
        return 2;
    }

    // ---- request scope: tokenize this request's prompt ---------------------
    auto& tok = Deep2::CanonicalTokenizer::Instance();
    if (!tok.LoadFromGGUF(model)) {
        std::printf("TOKENIZER_FAIL: %s\n", tok.LastError().c_str());
        return 1;
    }
    const std::vector<int> ids = tok.Encode(promptText);
    if (ids.empty()) {
        std::printf("TOKENIZE_EMPTY: no tokens for prompt\n");
        return 1;
    }
    // Prepend the model's own BOS when the GGUF declares one and requests it.
    // llama.cpp adds BOS for this arch (add_bos_token=true, bos_token_id=100000),
    // so omitting it conditions the model without a sequence start and the
    // continuation degenerates. The id comes from metadata, never hardcoded.
    const auto& special = tok.GetSpecialTokens();
    std::vector<uint32_t> prompt;
    // Duplicate-safe and metadata-driven: prepend only when the GGUF explicitly
    // sets tokenizer.ggml.add_bos_token, and never when the encoded prompt
    // already starts with the model's own BOS.
    if (special.addBosToken && special.bosId >= 0 &&
        (ids.empty() || ids.front() != static_cast<uint32_t>(special.bosId)))
        prompt.push_back(static_cast<uint32_t>(special.bosId));
    prompt.insert(prompt.end(), ids.begin(), ids.end());
    std::printf("BOS %s (id=%d)\n",
                prompt.size() > ids.size() ? "prepended" : "absent", special.bosId);
    std::printf("PROMPT_TOKENS %zu\n", prompt.size());
    for (size_t i = 0; i < prompt.size(); ++i)
        std::printf("  in[%zu]=%u '%s'\n", i, prompt[i],
                    tok.Decode((int)prompt[i]).c_str());
    std::fflush(stdout);

    // ---- model + executor (same setup as deep2_strata_bench) --------------
    const auto bindT0 = std::chrono::steady_clock::now();
    const Universal::IngestReport& rep = Universal::Ingest(model, false);
    if (!rep.ok) {
        std::printf("INGEST_FAIL: %s\n", rep.error.c_str());
        return 1;
    }
    std::printf("arch=%s blocks=%llu embd=%llu experts=%llu\n",
                rep.spec.architecture.c_str(),
                (unsigned long long)rep.spec.block_count,
                (unsigned long long)rep.spec.embd,
                (unsigned long long)rep.spec.expert_count);
    // FAIL CLOSED ON UNSUPPORTED ARCHITECTURE.
    // RuntimeGraph::Executor has no SSM op kind, so a state-space model runs a
    // graph that omits its required layers and yields all-zero logits while
    // reporting success (observed: nemotron-bolt.gguf, 131072/131072 zero
    // logits on both GPU and CPU). The authoritative predicate is
    // RawrXDGgufReader::hasSsm(); until the ingest report exposes it, match the
    // known state-space architecture identifiers and refuse before Bind().
    {
        std::string archLower = rep.spec.architecture;
        for (char& c : archLower)
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        static const char* kSsmArchs[] = {"mamba", "mamba2", "nemotron", "ssm"};
        for (const char* a : kSsmArchs) {
            if (archLower.find(a) != std::string::npos) {
                std::fprintf(stderr,
                    "UNSUPPORTED_ARCHITECTURE: arch=%s requires SSM execution "
                    "(BoltExecutor); RuntimeGraph::Executor has no SSM ops\n",
                    rep.spec.architecture.c_str());
                return 4;
            }
        }
    }
    std::fflush(stdout);

    RuntimeGraph::Executor ex;
    ex.SetForceCpu(!gpu);
    if (devicePin >= 0) QuantDot::SetPreferredDevice(devicePin);
    if (strata) {
        ex.SetStrataExpertTracking(true);
        ex.SetStrataCachePolicy(policy);
    }
    if (!ex.Bind(rep)) {
        std::printf("BIND_FAIL: %s\n", ex.Stats().error.c_str());
        return 1;
    }
    const double bindMs = MsSince(bindT0);
    std::printf("bound ops=%zu (%.1f ms)\n", ex.Stats().ops_total, bindMs);
    std::fflush(stdout);

    // ---- logit instrumentation -------------------------------------------
    // Prints the top-k candidates, a full-vector checksum and the non-finite
    // count for the CURRENT Logits() buffer. Comparing these across positions
    // separates "prefill is wrong" from "decode does not advance state", which
    // no single scalar (TPS, hit rate) can distinguish.
    auto dumpLogits = [&](const char* tag, size_t pos) {
        const std::vector<float>& lg = ex.Logits();
        std::vector<int> idx(lg.size());
        for (size_t i = 0; i < lg.size(); ++i) idx[i] = static_cast<int>(i);
        const size_t k = std::min<size_t>(5, idx.size());
        std::partial_sort(idx.begin(), idx.begin() + k, idx.end(),
                          [&](int a, int b) { return lg[a] > lg[b]; });
        double sum = 0.0, sumsq = 0.0;
        uint64_t nonfinite = 0;
        for (float v : lg) {
            sum += v;
            sumsq += static_cast<double>(v) * v;
            if (!std::isfinite(v)) ++nonfinite;
        }
        std::printf("LOGITS %s pos=%zu n=%zu sum=%.6f sumsq=%.6f nonfinite=%llu top=",
                    tag, pos, lg.size(), sum, sumsq,
                    static_cast<unsigned long long>(nonfinite));
        for (size_t i = 0; i < k; ++i)
            std::printf("%s%d:%.6f", i ? "," : "", idx[i], lg[idx[i]]);
        std::printf("\n");
        std::fflush(stdout);
    };

    // ---- prefill ----------------------------------------------------------
    SubmissionSnapshots snaps;
    snaps.s0 = CaptureTelemetry(ex); snaps.c0 = true;   // DC-01D: before prefill
    const auto preT0 = std::chrono::steady_clock::now();
    for (size_t pos = 0; pos < prompt.size(); ++pos) {
        if (!ex.ExecuteToken(prompt[pos], pos)) {
            std::printf("PREFILL_FAIL at pos=%zu err=%s\n", pos, ex.LastError().c_str());
            return 1;
        }
        dumpLogits("prefill", pos);
    }
    const double prefillMs = MsSince(preT0);
    snaps.s1 = CaptureTelemetry(ex); snaps.c1 = true;   // after prefill
    std::printf("prefill_done %.1f ms\n", prefillMs);
    std::fflush(stdout);

    dumpLogits("prefill_last", prompt.size() - 1);

    // ---- decode: stream every token as it is produced ---------------------
    std::vector<uint32_t> generated;
    std::FILE* logitsFile = nullptr;
    if (!logitsOut.empty()) {
#ifdef _WIN32
        if (fopen_s(&logitsFile, logitsOut.c_str(), "wb") != 0) logitsFile = nullptr;
#else
        logitsFile = std::fopen(logitsOut.c_str(), "wb");
#endif
    }
    const auto decT0 = std::chrono::steady_clock::now();
    uint32_t next = prompt.back();
    bool cancelled = false;
    for (int step = 0; step < maxNew; ++step) {
        if (cancelAfter >= 0 && step >= cancelAfter) {
            std::printf("CANCELLED after %d tokens\n", step);
            cancelled = true;
            break;
        }
        // FAIL CLOSED ON INVALID LOGITS. An all-zero distribution is not a
        // generation: ArgMax would pick an arbitrary id and the next step would
        // hit EOS, reporting CHAT_STATUS OK for a run that produced nothing.
        // Observed with nemotron-bolt.gguf (SSM arch): 131072/131072 logits 0.0.
        {
            const std::vector<float>& guardLogits = ex.Logits();
            double guardSqs = 0.0;
            for (float v : guardLogits) guardSqs += static_cast<double>(v) * v;
            if (guardLogits.empty() || guardSqs == 0.0) {
                std::printf("NO_LOGITS: %zu logits, sumsq=%.6f (all zero or empty)\n",
                            guardLogits.size(), guardSqs);
                return 3;
            }
        }        const uint64_t pick = ArgMax(ex.Logits());
        dumpLogits("decode", prompt.size() + static_cast<size_t>(step));
        if (logitsFile) {
            const std::vector<float>& lg = ex.Logits();
            const uint64_t n = (uint64_t)lg.size();
            std::fwrite(&n, sizeof(n), 1, logitsFile);
            if (n) std::fwrite(lg.data(), sizeof(float), (size_t)n, logitsFile);
            std::fflush(logitsFile);
        }
        if (pick == 0 && step > 0) {
            std::printf("EOS at step=%d\n", step);
            break;
        }
        generated.push_back((uint32_t)pick);
        const std::string piece = tok.Decode((int)pick);
        std::printf("[tok %d] id=%llu '%s'\n", step, (unsigned long long)pick,
                    piece.c_str());
        std::fflush(stdout);

        next = (uint32_t)pick;
        const size_t pos = prompt.size() + (size_t)step;
        if (!ex.ExecuteToken(next, pos)) {
            std::printf("DECODE_FAIL at pos=%zu\n", pos);
            break;
        }
    }
    const double decodeMs = MsSince(decT0);
    snaps.s2 = CaptureTelemetry(ex); snaps.c2 = true;   // after decode

    auto ledger = ex.StrataExpertSummary();
    const auto& b = ex.Stats();
    const size_t nonfinite = ex.NonFiniteLogits();
    std::printf("DISPATCH gpu_calls=%llu cpu_calls=%llu fallback=%s nonfinite_logits=%zu\n",
                (unsigned long long)b.gpu_calls, (unsigned long long)b.cpu_calls,
                b.fallback_reason.empty() ? "<none>" : b.fallback_reason.c_str(),
                nonfinite);
    std::printf("S01_EXPERT_LEDGER observations=%llu hits=%llu misses=%llu "
                "evictions=%llu hit_rate=%.4f distinct_experts=%llu\n",
                (unsigned long long)ledger.observations,
                (unsigned long long)ledger.hits,
                (unsigned long long)ledger.misses,
                (unsigned long long)ledger.evictions,
                ledger.hit_rate,
                (unsigned long long)ledger.distinct_experts);
    if (logitsFile) std::fclose(logitsFile);
    std::printf("CHAT_STATUS %s\n", cancelled ? "CANCELLED"
                                               : (generated.empty() ? "EMPTY" : "OK"));
    WriteReceipt(outdir, tag, model, promptText, prompt, generated, cancelled,
                 bindMs, prefillMs, decodeMs, ex, ledger, snaps);
    std::printf("Released; exiting\n");
    return 0;
}