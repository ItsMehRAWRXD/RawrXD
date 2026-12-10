#include "ReapRuntime.hpp"

#include "reap/ReapRuntimePlan.hpp"
#include "reap/ReapPhysicalReduce.hpp"
#include "Deep2Engine.h"
#include "deep2/RawrModelAlias.hpp"
#include "deep2/ReapPhysicalBank.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <system_error>
#include <vector>

namespace RawrXD::Reap {
namespace {

namespace fs = std::filesystem;

std::string quote(const std::string& value) {
    std::ostringstream out;
    out << '"';
    for (const unsigned char c : value) {
        if (c == '\\' || c == '"') out << '\\' << static_cast<char>(c);
        else if (c == '\n') out << "\\n";
        else if (c == '\r') out << "\\r";
        else if (c == '\t') out << "\\t";
        else if (c < 0x20) out << '?';
        else out << static_cast<char>(c);
    }
    out << '"';
    return out.str();
}

bool firstShardFor(const fs::path& input, fs::path& first, std::string& error) {
    std::error_code ec;
    if (fs::is_regular_file(input, ec)) {
        first = input;
        return true;
    }
    if (!fs::is_directory(input, ec)) {
        error = "MODEL_PATH_NOT_FOUND:" + input.string();
        return false;
    }

    std::vector<fs::path> shards;
    for (const auto& entry : fs::directory_iterator(input, ec)) {
        if (ec || !entry.is_regular_file(ec) || entry.path().extension() != ".gguf") continue;
        shards.push_back(entry.path());
        const std::string name = entry.path().filename().string();
        if (name.find("-00001-of-") != std::string::npos) {
            first = entry.path();
            return true;
        }
    }
    if (!shards.empty()) {
        std::sort(shards.begin(), shards.end());
        first = shards.front();
        return true;
    }
    error = "NO_GGUF_SHARD_FOUND:" + input.string();
    return false;
}

bool resolveModel(const std::string& input, std::string& enginePath,
                  std::string& planPath, std::string& error) {
    // Direct GGUF paths are already authoritative.  Do not route them through
    // alias resolution: that path may inspect model payloads before runtime
    // registration and defeats metadata-only ROM startup.
    {
        std::error_code directEc;
        const fs::path direct = fs::path(input);
        if (fs::is_regular_file(direct, directEc) &&
            direct.extension() == ".reapsc") {
            enginePath = direct.string();
            planPath = enginePath;
            return true;
        }
        if (fs::is_regular_file(direct, directEc) && direct.extension() == ".gguf") {
            fs::path first;
            if (!firstShardFor(direct, first, error)) return false;
            enginePath = first.string();
            planPath = enginePath;
            return true;
        }
    }
    // A reference-only REAP-ROM is an immutable descriptor, not a second
    // weight format. Resolve its source GGUF through the same canonical
    // runtime path used for direct model inputs.
    {
        std::ifstream manifest(input, std::ios::binary);
        if (manifest) {
            std::string text((std::istreambuf_iterator<char>(manifest)), {});
            if (text.find("\"format\": \"REAP-ROM\"") != std::string::npos ||
                text.find("\"format\":\"REAP-ROM\"") != std::string::npos) {
                const std::string key = "\"source\"";
                const size_t keyPos = text.find(key);
                const size_t colon = keyPos == std::string::npos ? std::string::npos
                                                                  : text.find(':', keyPos + key.size());
                const size_t begin = colon == std::string::npos ? std::string::npos
                                                                  : text.find('"', colon + 1);
                const size_t end = begin == std::string::npos ? std::string::npos
                                                                 : text.find('"', begin + 1);
                if (begin == std::string::npos || end == std::string::npos) {
                    error = "REAP_ROM_SOURCE_MISSING:" + input;
                    return false;
                }
                const std::string source = text.substr(begin + 1, end - begin - 1);
                fs::path sourcePath(source);
                if (sourcePath.is_relative()) {
                    sourcePath = fs::path(input).parent_path() / sourcePath;
                }
                fs::path first;
                if (!firstShardFor(sourcePath.lexically_normal(), first, error)) return false;
                enginePath = first.string();
                planPath = enginePath;
                return true;
            }
        }
    }
    Deep2::rawr_run::AliasResolve alias{};
    if (!Deep2::rawr_run::ResolveModelAlias(input.c_str(), alias) || !alias.resolved) {
        error = "MODEL_ALIAS_UNRESOLVED:" + input;
        return false;
    }
    enginePath = alias.path;
    fs::path first;
    if (!firstShardFor(fs::path(alias.path), first, error)) return false;
    // Deep2Engine's multi-shard loader expects the canonical first shard, not
    // the directory that contains it. Keep planning and execution on the same
    // resolved file so the receipt identifies the exact loaded source.
    enginePath = first.string();
    planPath = enginePath;
    return true;
}

} // namespace

// ============================================================
// Utf8TokenAccumulator implementation
// ============================================================
Utf8TokenAccumulator::Utf8TokenAccumulator(std::function<void(const std::string&)> callback)
    : outputCallback_(std::move(callback)) {}

void Utf8TokenAccumulator::AppendTokenBytes(const std::string_view tokenBytes) {
    pendingUtf8_.append(tokenBytes.data(), tokenBytes.size());

    size_t validLen = 0;
    for (size_t i = 0; i < pendingUtf8_.size(); ) {
        const uint8_t lead = static_cast<uint8_t>(pendingUtf8_[i]);
        size_t expected = 0;
        if (lead < 0x80) expected = 1;
        else if ((lead & 0xE0) == 0xC0 && lead >= 0xC2) expected = 2; // reject overlong C0/C1
        else if ((lead & 0xF0) == 0xE0) expected = 3;
        else if ((lead & 0xF8) == 0xF0 && lead <= 0xF4) expected = 4; // reject > U+10FFFF
        else {
            // Invalid lead byte — flush valid prefix first, then emit U+FFFD
            if (validLen > 0) {
                outputCallback_(pendingUtf8_.substr(0, validLen));
            }
            outputCallback_("\xEF\xBF\xBD"); // U+FFFD
            pendingUtf8_.erase(0, i + 1);
            validLen = 0;
            i = 0;
            continue;
        }

        if (i + expected > pendingUtf8_.size()) break; // wait for next token

        bool ok = true;
        for (size_t j = 1; j < expected; ++j) {
            if ((static_cast<uint8_t>(pendingUtf8_[i + j]) & 0xC0) != 0x80) {
                ok = false;
                break;
            }
        }
        if (!ok) {
            // Invalid continuation — flush valid prefix first, then emit U+FFFD
            if (validLen > 0) {
                outputCallback_(pendingUtf8_.substr(0, validLen));
            }
            outputCallback_("\xEF\xBF\xBD");
            pendingUtf8_.erase(0, i + 1);
            validLen = 0;
            i = 0;
            continue;
        }

        validLen = i + expected;
        i += expected;
    }

    if (validLen > 0) {
        outputCallback_(pendingUtf8_.substr(0, validLen));
        pendingUtf8_.erase(0, validLen);
    }
}

void Utf8TokenAccumulator::Flush() {
    if (!pendingUtf8_.empty()) {
        // Any bytes left at EOS are truncated multi-byte sequences; emit U+FFFD
        // so response_utf8_valid remains strictly true.
        outputCallback_("\xEF\xBF\xBD");
        pendingUtf8_.clear();
    }
}

static void RuntimeMark(const char* stage) {
    std::fprintf(stderr, "[REAP_RUNTIME_STAGE] %s\n", stage);
    std::fflush(stderr);
}

static RuntimeResult RunRuntimeImpl(const RuntimeRequest& request) {
    RuntimeResult result{};
    RuntimeMark("BEGIN");
    RuntimeTarget target{};
    std::string error;
    if (!ParseRuntimeTarget(request.target, target, error)) {
        result.receipt = "{\"status\":\"INVALID_TARGET\",\"reason\":" + quote(error) +
                         ",\"writer_invoked\":false,\"source_immutable\":true}\n";
        return result;
    }
    RuntimeMark("TARGET_PARSED");

    std::string enginePath;
    std::string planPath;
    if (!resolveModel(request.model, enginePath, planPath, error)) {
        result.receipt = "{\"status\":\"MODEL_RESOLUTION_FAILED\",\"reason\":" + quote(error) +
                         ",\"writer_invoked\":false,\"source_immutable\":true}\n";
        return result;
    }
    RuntimeMark("MODEL_RESOLVED");

    // A direct REAPSELF path is already selected by the canonical model
    // binding.  Do not export it through RAWRXD_REAPSELF_PACKAGE here: that
    // compatibility override must remain explicit, otherwise a direct package
    // open is silently converted into the legacy RomPhysicalBackend path and
    // loses the package-backed cache/residency owner.

    RuntimePlan plan{};
    if (!BuildRuntimePlan(planPath, target, plan, error)) {
        result.receipt = "{\"status\":\"PLAN_FAILED\",\"reason\":" + quote(error) +
                         ",\"writer_invoked\":false,\"source_immutable\":true}\n";
        return result;
    }
    RuntimeMark("PLAN_BUILT");

    // A01/A07: authoritative transformation-mode dispatch via the single
    // TransformMode contract. PHYSICAL materializes a reduced expert bank;
    // VIRTUAL transforms in memory at load (no materialized GGUF); STREAMING
    // keeps the full bank and demand-pages experts through the residency working
    // set. Each selects a distinct path; unknown mode is rejected (no fallback).
    TransformMode mode = TransformMode::Physical;
    {
        std::string raw = request.mode;
        for (char& c : raw) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        if (raw.empty()) raw = "PHYSICAL";
        if (!ParseTransformMode(raw, mode)) {
            result.receipt = "{\"status\":\"INVALID_MODE\",\"reason\":\"INVALID_RUNTIME_MODE:" +
                             raw + "\",\"writer_invoked\":false,\"source_immutable\":true}\n";
            return result;
        }
    }
    plan.transformMode = mode;

    PhysicalReducePlan physical{};
    if (mode == TransformMode::Physical) {
        if (!BuildPhysicalReducePlan(plan, physical, error)) {
            result.receipt = "{\"status\":\"PHYSICAL_PLAN_FAILED\",\"reason\":" +
                             quote(error) +
                             ",\"writer_invoked\":false,\"source_immutable\":true}\n";
            return result;
        }
        ApplyPhysicalReducePlan(physical);
        if (physical.physicalRepresentation) {
            plan.injectionMode = "PHYSICAL_STREAM_EXPERT_REDUCE";
            plan.streamerPath = "ReapPhysicalBank+MoEWeightProxy";
            plan.reason = physical.reason;
        }
    } else if (mode == TransformMode::Virtual) {
        // Virtual: in-memory expert selection + top-k at load; source GGUF is
        // never rewritten (no materialized compressed checkpoint).
        plan.injectionMode = "VIRTUAL_INMEMORY_TRANSFORM";
        plan.streamerPath = "MoEWeightProxy+ResidencyCache";
        plan.reason = "IN_MEMORY_EXPERT_TRANSFORM_NO_GGUF_REWRITE";
    } else {  // Streaming
        // Streaming: full bank resident, experts demand-paged via the working set.
        plan.injectionMode = "STREAMING_DEMAND_PAGE";
        plan.streamerPath = "MoEWeightProxy+VulkanPrefetch";
        plan.reason = "DEMAND_PAGED_EXPERT_RESIDENCY";
    }
    RuntimeMark("MODE_CONFIGURED");

    Deep2::Deep2Engine engine;
    RuntimeInjection injection{};
    injection.parameterCount = target.parameterCount;
    injection.expertCount = target.expertCount;
    injection.workingSetBytes = plan.targetWorkingSetBytes;
    injection.enabled = true;
    injection.mode = static_cast<uint64_t>(plan.transformMode);
    if (!engine.configureReapRuntimeInjection(injection)) {
        const auto& receipt = engine.reapRuntimeReceipt();
        result.receipt = "{\"status\":\"CONFIGURATION_FAILED\",\"reason\":" +
            quote(receipt.reason) + ",\"writer_invoked\":false,\"source_immutable\":true}\n";
        return result;
    }
    RuntimeMark("INJECTION_CONFIGURED");

    const auto started = std::chrono::steady_clock::now();
    const bool loaded = engine.loadModel(enginePath);
    RuntimeMark(loaded ? "MODEL_LOADED" : "MODEL_LOAD_FAILED");
    const auto elapsedLoad = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started).count();
    const auto& configuredReceipt = engine.reapRuntimeReceipt();

    std::string generated;
    Deep2::GenerationResult generation{};
    const bool directTokens = !request.tokenIds.empty();
    bool generationRequested = directTokens || !request.prompt.empty();
    bool generationPass = !generationRequested;
    if (loaded && generationRequested) {
        RuntimeMark("GENERATION_BEGIN");
        Deep2::GenerationOptions options{};
        options.maxTokens = (std::max)(uint32_t{1}, request.maxTokens);
        options.temperature = request.temperature;
        options.topP = request.topP;
        options.topK = request.topK;
        options.repeatPenalty = request.repeatPenalty;
        options.seed = request.seed;

        // Use stateful UTF-8 accumulator for token stream emission
        Utf8TokenAccumulator utf8Accumulator([&](const std::string& chunk) {
            generated += chunk;
        });

        if (directTokens) {
            std::vector<int> output(options.maxTokens);
            const size_t count = engine.generate(
                request.tokenIds.data(), request.tokenIds.size(), output.data(),
                output.size(), nullptr,
                [&](int token) {
                    // Accumulate token bytes through UTF-8 validator
                    std::string tokenStr = engine.detokenize(std::vector<int>{token});
                    utf8Accumulator.AppendTokenBytes(tokenStr);
                    return true;
                });
            generation.promptTokens = request.tokenIds.size();
            generation.generatedTokens = count;
            generation.completed = count > 0;
        } else {
            generation = engine.generateStream(
                request.prompt, options,
                [&](int32_t, const std::string& token) {
                    utf8Accumulator.AppendTokenBytes(token);
                    return true;
                });
        }
        // Flush any remaining partial UTF-8 at end of generation
        utf8Accumulator.Flush();

        // A requested generation is successful only when the runtime actually
        // produces the requested number of tokens.  Treating any positive
        // count as success masked truncated/EOS-terminated runs as PASS.
        const uint32_t requiredTokens = (std::max)(uint32_t{1}, request.maxTokens);
        generationPass = generation.completed &&
                         generation.generatedTokens >= requiredTokens;
        RuntimeMark(generationPass ? "GENERATION_COMPLETE" : "GENERATION_FAILED");
    }

    const bool loadPass = loaded;
    // STAGED after configure is not success. Require ACTIVE_* apply evidence.
    const bool reapApplied =
        configuredReceipt.status == "ACTIVE_DENSE_MODEL" ||
        ((configuredReceipt.status.rfind("ACTIVE_", 0) == 0) &&
         configuredReceipt.workingSetConfigured &&
         configuredReceipt.routeConfigured);
    const bool runtimePass = loadPass && generationPass &&
                             configuredReceipt.sourceImmutable &&
                             reapApplied;
    const bool routeEvidence = configuredReceipt.effectiveExperts == 0 ||
                               (Deep2::ReapPhysicalRouteOk() > 0 &&
                                Deep2::ReapPhysicalAcquireOk() > 0 &&
                                Deep2::ReapPhysicalRouteDenied() == 0 &&
                                Deep2::ReapPhysicalAcquireDenied() == 0 &&
                                Deep2::ReapPhysicalTopKMismatch() == 0);
    uint64_t packageUniqueDecodes = 0;
    uint64_t packageCacheHits = 0;
    uint64_t packageBlockRequests = 0;
    uint64_t packageRepeatedRequests = 0;
    uint64_t packagePrefetched = 0;
    uint64_t packageUniqueBlocks = 0;
    uint64_t packageDecodedBytes = 0;
    uint64_t packageCacheBudget = 0;
    engine.getPackageTelemetry(packageUniqueDecodes, packageCacheHits,
                               packageBlockRequests, packageRepeatedRequests,
                               packagePrefetched);
    engine.getPackageCacheTelemetry(packageUniqueBlocks, packageDecodedBytes,
                                    packageCacheBudget);
    std::ostringstream receipt;
    receipt << "{\"schema\":\"rawrxd.reap.runtime_receipt.v1\""
            << ",\"status\":" << quote(runtimePass ? "PASS" : (loadPass ? "PARTIAL" : "LOAD_FAILED"))
            << ",\"model\":" << quote(enginePath)
            << ",\"plan\":" << RuntimePlanJson(plan).substr(0, RuntimePlanJson(plan).size() - 1)
            << ",\"runtime\":{\"active\":" << (configuredReceipt.active ? "true" : "false")
            << ",\"route_configured\":" << (configuredReceipt.routeConfigured ? "true" : "false")
            << ",\"streamer_configured\":" << (configuredReceipt.streamerConfigured ? "true" : "false")
            << ",\"working_set_configured\":" << (configuredReceipt.workingSetConfigured ? "true" : "false")
            << ",\"effective_experts\":" << configuredReceipt.effectiveExperts
            << ",\"status\":" << quote(configuredReceipt.status)
            << ",\"reason\":" << quote(configuredReceipt.reason) << "}"
            << ",\"generation_requested\":" << (generationRequested ? "true" : "false")
            << ",\"generation_completed\":" << (generation.completed ? "true" : "false")
            << ",\"generated_tokens\":" << generation.generatedTokens
            << ",\"prompt_tokens\":" << generation.promptTokens
            << ",\"load_ms\":" << elapsedLoad
            << ",\"output\":" << quote(generated)
            << ",\"physical\":" << PhysicalReduceReceiptJson(physical)
            << ",\"stream_correctness\":{"
            << (configuredReceipt.effectiveExperts == 0
                    ? std::string("\"applicable\":false,\"status\":\"NOT_APPLICABLE\","
                                  "\"PASS\":null,\"reason\":\"DENSE_MODEL_NO_MOE_ROUTING\"")
                    : (std::string("\"applicable\":true,\"ROUTE_OK\":") +
                       std::to_string(Deep2::ReapPhysicalRouteOk()) +
                       ",\"ROUTE_DENIED\":" + std::to_string(Deep2::ReapPhysicalRouteDenied()) +
                       ",\"ACQUIRE_OK\":" + std::to_string(Deep2::ReapPhysicalAcquireOk()) +
                       ",\"ACQUIRE_DENIED\":" + std::to_string(Deep2::ReapPhysicalAcquireDenied()) +
                       ",\"TOPK_MISMATCH\":" + std::to_string(Deep2::ReapPhysicalTopKMismatch()) +
                       ",\"PASS\":" +
                       std::string((routeEvidence &&
                                    Deep2::ReapPhysicalRouteDenied() == 0 &&
                                    Deep2::ReapPhysicalTopKMismatch() == 0)
                                       ? "true"
                                       : "false")))
            << "}"
            << ",\"package_cache\":{"
            << "\"unique_block_identities\":" << packageUniqueBlocks
            << ",\"block_requests\":" << packageBlockRequests
            << ",\"repeated_requests\":" << packageRepeatedRequests
            << ",\"unique_decodes\":" << packageUniqueDecodes
            << ",\"cache_hits\":" << packageCacheHits
            << ",\"prefetch_requests\":" << packagePrefetched
            << ",\"decoded_bytes\":" << packageDecodedBytes
            << ",\"cache_budget_bytes\":"
            << packageCacheBudget
            << "}"
            << ",\"writer_invoked\":" << (physical.writerInvoked ? "true" : "false")
            << ",\"source_immutable\":true}\n";
    ClearPhysicalReducePlan();
    result.receipt = receipt.str();
    result.exitCode = runtimePass ? 0 : 4;
    if (!request.receiptPath.empty()) {
        std::ofstream out(request.receiptPath, std::ios::binary | std::ios::trunc);
        if (!out) {
            result.exitCode = 5;
        } else {
            out << result.receipt;
            if (!out) result.exitCode = 5;
        }
    }
    return result;
}

RuntimeResult RunRuntime(const RuntimeRequest& request) {
    try {
        return RunRuntimeImpl(request);
    } catch (const std::exception& ex) {
        RuntimeMark("EXCEPTION");
        RuntimeResult result{};
        result.exitCode = 4;
        result.receipt = std::string("{\"schema\":\"rawrxd.reap.runtime_receipt.v1\",\"status\":\"EXCEPTION\",\"reason\":") + quote(ex.what()) + "}\n";
        std::fprintf(stderr, "[REAP_RUNTIME_ERROR] %s\n", ex.what());
        std::fflush(stderr);
        return result;
    } catch (...) {
        RuntimeMark("UNKNOWN_EXCEPTION");
        RuntimeResult result{};
        result.exitCode = 4;
        result.receipt = "{\"schema\":\"rawrxd.reap.runtime_receipt.v1\",\"status\":\"UNKNOWN_EXCEPTION\"}\n";
        return result;
    }
}

} // namespace RawrXD::Reap
