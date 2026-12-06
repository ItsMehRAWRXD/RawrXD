// ============================================================================
// deep2_gpu_certify.cpp -- RAWRXD_DEEP2_GPU_QUANT_DOT_003
// ============================================================================
// Certifies the NATIVE GPU quant-dot path end to end on real GGUF weights:
//   * runs the full transformer forward with the GPU path enabled (no CPU pin)
//   * reports gpu_calls / cpu_calls / the exact fallback reason, if any
//   * re-runs the identical sequence CPU-pinned and compares the full logit
//     vectors of both executions (cosine, max_abs, argmax agreement)
//   * requires finite logits over the whole vocabulary
//
// With --reference-dir, certification requires zero CPU fallback, finite
// full-vocabulary logits, and argmax/cosine/max-error agreement with the
// independent reference at every tested position. The CPU-pinned executor is
// retained as a diagnostic comparison and is not the absolute oracle.
//
// Usage: deep2_gpu_certify.exe --model <gguf> [--tokens "1 185" ]
//        [--reference-dir <independent logits directory>] [--dump <dir>]
//        [--production-adapter]
// ============================================================================
#include <chrono>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <string>
#include <vector>

#include "ReapCpuCapture.hpp"
#include "runtime_graph_executor.hpp"
#include "universal_gguf.hpp"
#include "production_certify_adapter.hpp"  // QG20: production Deep2Engine certification path

using namespace RawrXD::Deep2;

namespace {

bool WriteLogits(const std::string& path, const std::vector<float>& v) {
    FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) return false;
    const size_t n = std::fwrite(v.data(), sizeof(float), v.size(), f);
    const int closeResult = std::fclose(f);
    return n == v.size() && closeResult == 0;
}

size_t FiniteCount(const std::vector<float>& v) {
    size_t n = 0;
    for (float x : v) if (std::isfinite(x)) ++n;
    return n;
}

std::string JsonEscape(const std::string& value) {
    std::string out;
    out.reserve(value.size() + 16);
    for (const unsigned char c : value) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

struct CertificationReceipt {
    std::string model;
    std::string status = "NOT_STARTED";
    std::string execution_status = "NOT_RUN";
    std::string certification_status = "NOT_CERTIFIED";
    std::string reason;
    std::string architecture;
    std::string provenance_sha256;
    std::string reference_dir;
    uint64_t elapsed_ms = 0;
    uint64_t mapped_bytes = 0;
    uint32_t shard_count = 0;
    size_t tensor_count = 0;
    size_t resolved_tensors = 0;
    size_t unmapped_tensors = 0;
    size_t unsupported_ops = 0;
    size_t token_count = 0;
    uint64_t gpu_calls = 0;
    uint64_t cpu_calls = 0;
    bool cpu_calls_measured = true;
    std::string execution_mode = "runtime_graph";
    std::vector<uint32_t> input_tokens;
    bool reference_provenance_verified = false;
    size_t nonfinite_logits = 0;
    bool gpu_cpu_internal_parity = false;
    bool independent_reference_parity = false;
    size_t reference_positions = 0;
    size_t reference_failures = 0;
    double reference_min_cosine = 0.0;
    double reference_max_abs = 0.0;
};

bool WriteReceipt(const std::string& dump, const CertificationReceipt& r) {
    std::error_code ec;
    std::filesystem::create_directories(dump, ec);
    if (ec) return false;
    std::ofstream out(std::filesystem::path(dump) / "full_model_receipt.json",
                      std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out << "{\n"
        << "  \"model\":\"" << JsonEscape(r.model) << "\",\n"
        << "  \"status\":\"" << JsonEscape(r.status) << "\",\n"
        << "  \"execution_status\":\"" << JsonEscape(r.execution_status) << "\",\n"
        << "  \"certification_status\":\"" << JsonEscape(r.certification_status) << "\",\n"
        << "  \"reason\":\"" << JsonEscape(r.reason) << "\",\n"
        << "  \"architecture\":\"" << JsonEscape(r.architecture) << "\",\n"
        << "  \"provenance_sha256\":\"" << JsonEscape(r.provenance_sha256) << "\",\n"
        << "  \"reference_dir\":\"" << JsonEscape(r.reference_dir) << "\",\n"
        << "  \"elapsed_ms\":" << r.elapsed_ms << ",\n"
        << "  \"mapped_bytes\":" << r.mapped_bytes << ",\n"
        << "  \"shard_count\":" << r.shard_count << ",\n"
        << "  \"tensor_count\":" << r.tensor_count << ",\n"
        << "  \"resolved_tensors\":" << r.resolved_tensors << ",\n"
        << "  \"unmapped_tensors\":" << r.unmapped_tensors << ",\n"
        << "  \"unsupported_ops\":" << r.unsupported_ops << ",\n"
        << "  \"token_count\":" << r.token_count << ",\n"
        << "  \"gpu_calls\":" << r.gpu_calls << ",\n"
        << "  \"cpu_calls\":" << r.cpu_calls << ",\n"
        << "  \"cpu_calls_measured\":" << (r.cpu_calls_measured ? "true" : "false") << ",\n"
        << "  \"execution_mode\":\"" << JsonEscape(r.execution_mode) << "\",\n"
        << "  \"reference_provenance_verified\":" << (r.reference_provenance_verified ? "true" : "false") << ",\n"
        << "  \"input_tokens\":[";
    for (size_t i = 0; i < r.input_tokens.size(); ++i) {
        if (i) out << ",";
        out << r.input_tokens[i];
    }
    out << "],\n"
        << "  \"nonfinite_logits\":" << r.nonfinite_logits << ",\n"
        << "  \"gpu_cpu_internal_parity\":" << (r.gpu_cpu_internal_parity ? "true" : "false") << ",\n"
        << "  \"independent_reference_parity\":" << (r.independent_reference_parity ? "true" : "false") << ",\n"
        << "  \"reference_positions\":" << r.reference_positions << ",\n"
        << "  \"reference_failures\":" << r.reference_failures << ",\n"
        << "  \"reference_min_cosine\":" << std::setprecision(10) << r.reference_min_cosine << ",\n"
        << "  \"reference_max_abs\":" << std::setprecision(10) << r.reference_max_abs << "\n"
        << "}\n";
    out.close();
    return static_cast<bool>(out);
}

bool ReadLogits(const std::string& path, std::vector<float>& values, size_t expectedCount) {
    values.clear();
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) return false;
    const std::streamoff bytes = in.tellg();
    if (bytes < 0 || bytes % static_cast<std::streamoff>(sizeof(float)) != 0) return false;
    if (static_cast<uint64_t>(bytes / static_cast<std::streamoff>(sizeof(float))) != expectedCount) return false;
    values.resize(expectedCount);
    in.seekg(0, std::ios::beg);
    return values.empty() || static_cast<bool>(in.read(reinterpret_cast<char*>(values.data()), bytes));
}

}  // namespace

int main(int argc, char* argv[]) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);

    const auto started = std::chrono::steady_clock::now();
    std::string model, tokensArg = "1 185", dump = "gpu_certify", reference;
    bool cpuCapture = false, productionAdapter = false,
         explicitDump = false, explicitTokens = false;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--model" && i + 1 < argc) model = argv[++i];
        else if (a == "--tokens" && i + 1 < argc) { tokensArg = argv[++i]; explicitTokens = true; }
        else if (a == "--dump" && i + 1 < argc) { dump = argv[++i]; explicitDump = true; }
        else if (a == "--cpu-capture") cpuCapture = true;
        else if (a == "--production-adapter") productionAdapter = true;
        else if (a == "--reference-dir" && i + 1 < argc) reference = argv[++i];
        else { std::printf("unknown arg %s\n", a.c_str()); return 1; }
    }
    if (cpuCapture && productionAdapter) {
        std::fprintf(stderr, "--cpu-capture and --production-adapter are mutually exclusive\n");
        return 1;
    }
    if (cpuCapture && (!explicitDump || !explicitTokens || !reference.empty() || model.empty())) {
        std::fprintf(stderr, "--cpu-capture requires --model, explicit --tokens and a new --dump directory; do not use --reference-dir\n");
        return 1;
    }
    if (cpuCapture) {
        std::error_code ec;
        if (std::filesystem::exists(dump, ec) || ec) {
            std::fprintf(stderr, "CPU capture requires a new output directory\n");
            return 1;
        }
    }
    CertificationReceipt receipt;
    receipt.model = model;
    receipt.execution_mode = productionAdapter ? "production_adapter" : (cpuCapture ? "cpu_capture" : "runtime_graph");
    if (productionAdapter) receipt.cpu_calls_measured = false;
    receipt.reference_dir = reference;
    std::error_code mkdir_error;
    if (!cpuCapture) std::filesystem::create_directories(dump, mkdir_error);
    auto finish = [&](int code, const char* status, const std::string& reason) {
        receipt.status = status;
        receipt.reason = reason;
        receipt.elapsed_ms = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - started).count());
        if (!WriteReceipt(dump, receipt)) {
            std::fprintf(stderr, "FAIL_RECEIPT_WRITE\n");
            return 1;
        }
        std::printf("CERT_STATUS=%s\nCERTIFICATION_STATUS=%s\nRECEIPT=%s/full_model_receipt.json\n",
                    receipt.status.c_str(), receipt.certification_status.c_str(), dump.c_str());
        return code;
    };
    if (mkdir_error) {
        return finish(1, "FAIL_RECEIPT_PATH", "cannot create dump directory: " + mkdir_error.message());
    }
    if (model.empty()) {
        std::printf("usage: deep2_gpu_certify.exe --model <gguf> [--tokens \"1 185\"] [--dump DIR] [--production-adapter]\n");
        return finish(1, "FAIL_ARGUMENTS", "--model is required");
    }
    std::vector<uint32_t> tokens;
    {
        try { tokens = reap_capture::ParseTokens(tokensArg); }
        catch (const std::exception& e) {
            if (cpuCapture) { std::fprintf(stderr, "FAIL_ARGUMENTS: %s\n", e.what()); return 1; }
            return finish(1, "FAIL_ARGUMENTS", e.what());
        }
    }
    if (tokens.empty()) { std::printf("no tokens\n"); return finish(1, "FAIL_ARGUMENTS", "no valid token ids"); }
    if (cpuCapture && tokens.size() < 2) {
        std::fprintf(stderr, "CPU capture requires at least one input and one next token\n");
        return 1;
    }
    receipt.token_count = tokens.size();
    receipt.input_tokens = tokens;
    std::printf("tokens:");
    for (auto t : tokens) std::printf(" %u", t);
    std::printf("\n");

    // QG20-D: exercise the authoritative Deep2Engine certification adapter.
    // The historical RuntimeGraph path remains the default diagnostic path.
    if (productionAdapter) {
        // Validate the reference input sequence before initializing any GPU.
        // This sidecar binds position order, not model identity or producer trust.
        if (!reference.empty()) {
            // Explicit convention: position p predicts the next token after
            // consuming input tokens [0,p], including the final input.
            std::ifstream convention(std::filesystem::path(reference) / "reference_position.txt",
                                     std::ios::binary);
            const std::string expected = "after_each_input_token_v1";
            std::string actual(expected.size(), '\0');
            if (!convention.read(actual.data(), static_cast<std::streamsize>(actual.size())) ||
                actual != expected)
                return finish(1, "FAIL_REFERENCE_CONVENTION", "missing or incompatible reference position convention");
            // Permit only EOF, LF, or CRLF after the exact convention identifier.
            int tail = convention.get();
            if (tail == '\r') tail = convention.get();
            if (tail == '\n') tail = convention.get();
            if (tail != std::char_traits<char>::eof() || convention.bad())
                return finish(1, "FAIL_REFERENCE_CONVENTION", "invalid reference convention suffix");
            std::ifstream manifest(std::filesystem::path(reference) / "reference_tokens.txt",
                                   std::ios::binary | std::ios::ate);
            if (!manifest || manifest.tellg() <= 0 || manifest.tellg() > 65536)
                return finish(1, "FAIL_REFERENCE_TOKENS", "missing or oversized reference_tokens.txt");
            const auto length = static_cast<size_t>(manifest.tellg());
            std::string raw(length, '\0');
            manifest.seekg(0);
            if (!manifest.read(raw.data(), static_cast<std::streamsize>(length)))
                return finish(1, "FAIL_REFERENCE_TOKENS", "cannot read reference token sequence");
            try {
                if (reap_capture::ParseTokens(raw) != tokens)
                    return finish(1, "FAIL_REFERENCE_TOKENS", "reference input sequence differs");
            } catch (const std::exception& e) {
                return finish(1, "FAIL_REFERENCE_TOKENS", e.what());
            }
        }
        rawrxd_certify::ProductionCertifyAdapter adapter;
        if (!adapter.initialize()) {
            return finish(2, "BLOCKED_PRODUCTION_INIT",
                          "ProductionCertifyAdapter failed Vulkan initialization");
        }
        if (!adapter.loadModel(model)) {
            return finish(1, "FAIL_PRODUCTION_LOAD",
                          "ProductionCertifyAdapter failed model load");
        }
        std::vector<int> productionTokens;
        productionTokens.reserve(tokens.size());
        for (uint32_t token : tokens) {
            if (token > static_cast<uint32_t>(std::numeric_limits<int>::max())) {
                return finish(1, "FAIL_PRODUCTION_TOKENS",
                              "token id exceeds adapter input range");
            }
            productionTokens.push_back(static_cast<int>(token));
        }
        std::vector<std::vector<float>> captured;
        if (!adapter.captureLogits(productionTokens, captured) || captured.size() != tokens.size()) {
            return finish(1, "FAIL_PRODUCTION_CAPTURE",
                          "ProductionCertifyAdapter did not produce complete logits");
        }
        for (size_t pos = 0; pos < captured.size(); ++pos) {
            if (captured[pos].size() != adapter.vocabSize()) {
                return finish(1, "FAIL_PRODUCTION_CAPTURE",
                              "production logits have unexpected vocabulary size");
            }
            const auto path = std::filesystem::path(dump) /
                ("production_logits_pos" + std::to_string(pos) + ".bin");
            if (!WriteLogits(path.string(), captured[pos])) {
                return finish(1, "FAIL_LOGIT_WRITE", "cannot persist production logits");
            }
        }
        receipt.gpu_calls = adapter.captureTelemetry().gemvSuccess;
        receipt.cpu_calls_measured = false;
        // Production adapter has no complete per-operator CPU dispatch counter.
        receipt.cpu_calls = 0;
        if (adapter.captureTelemetry().positions != captured.size() || receipt.gpu_calls == 0)
            return finish(2, "BLOCKED_PRODUCTION_TELEMETRY", "incomplete native GPU GEMV telemetry");
        if (reference.empty()) {
            receipt.execution_status = "PASS_PRODUCTION_CAPTURE";
            receipt.certification_status = "CAPTURE_ONLY_NOT_CERTIFIED";
            return finish(0, "PASS_PRODUCTION_CAPTURE",
                          "production logits captured; independent reference required");
        }
        // Compare independently recorded full-vocabulary logits. A reference
        // generated by this same run is not an independent oracle.
        double minCosine = 1.0, maxAbs = 0.0;
        for (size_t pos = 0; pos < captured.size(); ++pos) {
            const auto& gpu = captured[pos];
            std::vector<float> ref;
            const auto primary = (std::filesystem::path(reference) /
                ("ref_logits_pos" + std::to_string(pos) + ".bin")).string();
            const auto alternate = (std::filesystem::path(reference) /
                ("reference_logits_pos" + std::to_string(pos) + ".bin")).string();
            const bool loaded = ReadLogits(primary, ref, gpu.size()) ||
                                ReadLogits(alternate, ref, gpu.size());
            bool matches = loaded && !gpu.empty();
            size_t gpuArgmax = 0, refArgmax = 0;
            double dot = 0.0, gpuNorm = 0.0, refNorm = 0.0, posMax = 0.0;
            if (matches) {
                for (size_t i = 0; i < gpu.size(); ++i) {
                    if (!std::isfinite(gpu[i]) || !std::isfinite(ref[i])) {
                        matches = false;
                        ++receipt.nonfinite_logits;
                        break;
                    }
                    if (gpu[i] > gpu[gpuArgmax]) gpuArgmax = i;
                    if (ref[i] > ref[refArgmax]) refArgmax = i;
                    dot += double(gpu[i]) * double(ref[i]);
                    gpuNorm += double(gpu[i]) * double(gpu[i]);
                    refNorm += double(ref[i]) * double(ref[i]);
                    posMax = std::max(posMax, std::fabs(double(gpu[i]) - double(ref[i])));
                }
            }
            const double cosine = matches && gpuNorm > 0.0 && refNorm > 0.0
                ? dot / (std::sqrt(gpuNorm) * std::sqrt(refNorm)) : 0.0;
            matches = matches && std::isfinite(cosine) && std::isfinite(posMax) &&
                      gpuArgmax == refArgmax && cosine >= 0.99 && posMax < 2.0;
            ++receipt.reference_positions;
            if (!matches) ++receipt.reference_failures;
            minCosine = std::min(minCosine, cosine);
            maxAbs = std::max(maxAbs, posMax);
            std::printf("[production] pos=%zu reference=%s cosine=%.7f max_abs=%.4g %s\n",
                        pos, loaded ? "loaded" : "missing", cosine, posMax,
                        matches ? "PASS" : "FAIL");
        }
        receipt.reference_min_cosine = receipt.reference_positions ? minCosine : 0.0;
        receipt.reference_max_abs = maxAbs;
        receipt.independent_reference_parity = receipt.reference_positions == captured.size() &&
                                               receipt.reference_failures == 0;
        if (!receipt.independent_reference_parity) {
            receipt.execution_status = "FAIL_REFERENCE_PARITY";
            return finish(1, "FAIL_PRODUCTION_REFERENCE_PARITY",
                          "production logits failed independent reference comparison");
        }
        receipt.execution_status = "PASS_PRODUCTION_REFERENCE_PARITY";
        receipt.certification_status = "REFERENCE_PARITY_PASS_GPU_RESIDENCY_UNVERIFIED";
        return finish(0, "PASS_PRODUCTION_REFERENCE_PARITY",
                      "independent logits parity passed; full GPU residency and sustained execution not certified");
    }

    const Universal::IngestReport& rep = Universal::Ingest(model, false);
    if (!rep.ok) {
        if (cpuCapture) { std::fprintf(stderr, "BLOCKED_INGEST: %s\n", rep.error.c_str()); return 1; }
        std::printf("INGEST_FAIL: %s\n", rep.error.c_str());
        return finish(1, "BLOCKED_INGEST", rep.error);
    }
    const Universal::Provenance& provenance = Universal::GetProvenance();
    receipt.architecture = rep.spec.architecture;
    receipt.provenance_sha256 = provenance.sha256;
    receipt.mapped_bytes = rep.mapped_bytes ? rep.mapped_bytes : provenance.file_bytes;
    receipt.shard_count = rep.shard_count;
    receipt.tensor_count = rep.tensors.size();
    receipt.resolved_tensors = rep.resolved;
    for (const auto& tensor : rep.tensors) {
        if (!tensor.data || tensor.bytes == 0 || tensor.dims.empty()) ++receipt.unmapped_tensors;
    }
    receipt.unsupported_ops = rep.graph.unsupported;
    if (receipt.unmapped_tensors != 0 || receipt.resolved_tensors != receipt.tensor_count) {
        const std::string reason = "full tensor map incomplete: mapped=" +
            std::to_string(receipt.tensor_count - receipt.unmapped_tensors) +
            " total=" + std::to_string(receipt.tensor_count);
        return finish(2, "BLOCKED_INCOMPLETE_MODEL", reason);
    }
    if (receipt.unsupported_ops != 0) {
        std::string reason = "native graph contains " + std::to_string(receipt.unsupported_ops) + " unsupported operator(s)";
        bool first = true;
        for (const auto& op : rep.graph.ops) {
            const bool qwen4exp_blocker =
                op.op == Universal::Op::Qsa || op.op == Universal::Op::Gdn ||
                op.op == Universal::Op::Ple ||
                op.op == Universal::Op::Hyperconnection ||
                op.op == Universal::Op::SparseMoE;
            if ((!qwen4exp_blocker && op.op != Universal::Op::Unsupported) ||
                op.detail.empty()) continue;
            reason += first ? ": " : "; ";
            reason += op.detail;
            first = false;
        }
        return finish(2, "BLOCKED_NATIVE_GRAPH", reason);
    }
    std::printf("arch=%s blocks=%llu embd=%llu vocab=%llu experts=%llu used=%llu\n",
                rep.spec.architecture.c_str(), (unsigned long long)rep.spec.block_count,
                (unsigned long long)rep.spec.embd, (unsigned long long)rep.spec.vocab,
                (unsigned long long)rep.spec.expert_count,
                (unsigned long long)rep.spec.expert_used);

    // Explicit CPU-only capture returns before the GPU execution branch.
    // The final token is a teacher-forced target, not an additional input.
    if (cpuCapture) {
        try {
            reap_capture::Capture capture(dump, tokens, static_cast<size_t>(rep.spec.vocab));
            RuntimeGraph::Executor ex;
            ex.SetForceCpu(true);
            if (!ex.Bind(rep)) return finish(1, "FAIL_CPU_BIND", ex.Stats().error);
            for (size_t pos = 0; pos + 1 < tokens.size(); ++pos) {
                if (!ex.ExecuteToken(tokens[pos], pos))
                    return finish(1, "FAIL_CPU_EXECUTION", ex.LastError());
                receipt.gpu_calls = ex.Stats().gpu_calls;
                receipt.cpu_calls = ex.Stats().cpu_calls;
                if (receipt.gpu_calls != 0)
                    return finish(1, "FAIL_CPU_PIN", "CPU capture observed GPU dispatches");
                capture.Append(ex.Logits());
            }
            if (receipt.cpu_calls == 0)
                return finish(1, "FAIL_CPU_EXECUTION", "no recorded CPU kernel calls");
            receipt.token_count = capture.Count();
            receipt.execution_status = "PASS_CPU_CAPTURE";
            receipt.certification_status = "CAPTURE_ONLY_NOT_CERTIFIED";
            capture.Finish();
            return finish(0, "PASS_CPU_CAPTURE", "teacher-forced CPU logits captured; independent comparison required");
        } catch (const std::exception& e) {
            std::fprintf(stderr, "FAIL_CPU_CAPTURE: %s\n", e.what());
            return 1;
        }
    }

    // ---- GPU path (no CPU pin) --------------------------------------------
    std::vector<std::vector<float>> gpuLogits;
    {
        RuntimeGraph::Executor ex;
        if (!ex.Bind(rep)) {
            std::printf("BIND_FAIL(gpu): %s\n", ex.Stats().error.c_str());
            return finish(2, "BLOCKED_GPU_BIND", ex.Stats().error);
        }
        std::printf("[gpu] bound ops=%zu\n", ex.Stats().ops_total);
        for (size_t pos = 0; pos < tokens.size(); ++pos) {
            const auto t0 = std::chrono::steady_clock::now();
            const bool ok = ex.ExecuteToken(tokens[pos], pos);
            const auto t1 = std::chrono::steady_clock::now();
            if (!ok) {
                std::printf("EXEC_FAIL(gpu) pos=%zu err=%s\n", pos, ex.LastError().c_str());
                receipt.gpu_calls = ex.Stats().gpu_calls;
                receipt.cpu_calls = ex.Stats().cpu_calls;
                return finish(1, "FAIL_GPU_EXECUTION", ex.LastError());
            }
            gpuLogits.push_back(ex.Logits());
            std::printf("[gpu] pos=%zu token=%u %.1f ms ops=%zu\n", pos, tokens[pos],
                        std::chrono::duration<double, std::milli>(t1 - t0).count(),
                        ex.Stats().ops_total);
        }
        std::printf("[gpu] gpu_calls=%llu cpu_calls=%llu fallback=%s\n",
                    (unsigned long long)ex.Stats().gpu_calls,
                    (unsigned long long)ex.Stats().cpu_calls,
                    ex.Stats().fallback_reason.empty() ? "<none>" : ex.Stats().fallback_reason.c_str());
        receipt.gpu_calls = ex.Stats().gpu_calls;
        receipt.cpu_calls = ex.Stats().cpu_calls;
        if (receipt.gpu_calls == 0 || receipt.cpu_calls != 0) {
            return finish(2, "BLOCKED_GPU_FALLBACK", "GPU execution did not remain GPU-only");
        }
    }

    // ---- CPU-pinned reference (fresh executor, identical sequence) --------
    std::vector<std::vector<float>> cpuLogits;
    {
        RuntimeGraph::Executor ex;
        ex.SetForceCpu(true);
        if (!ex.Bind(rep)) {
            std::printf("BIND_FAIL(cpu): %s\n", ex.Stats().error.c_str());
            return finish(1, "FAIL_CPU_REFERENCE", ex.Stats().error);
        }
        for (size_t pos = 0; pos < tokens.size(); ++pos) {
            if (!ex.ExecuteToken(tokens[pos], pos)) {
                std::printf("EXEC_FAIL(cpu) pos=%zu err=%s\n", pos, ex.LastError().c_str());
                return finish(1, "FAIL_CPU_REFERENCE", ex.LastError());
            }
            cpuLogits.push_back(ex.Logits());
        }
        std::printf("[cpu] cpu_calls=%llu\n", (unsigned long long)ex.Stats().cpu_calls);
    }

    // ---- comparison -------------------------------------------------------
    bool internal_pass = true;
    bool reference_pass = !reference.empty();
    double reference_min_cosine = 1.0;
    double reference_max_abs = 0.0;
    size_t reference_positions = 0;
    size_t reference_failures = 0;
    size_t nonfinite_total = 0;
    for (size_t pos = 0; pos < tokens.size(); ++pos) {
        const std::vector<float>& g = gpuLogits[pos];
        const std::vector<float>& c = cpuLogits[pos];
        if (g.empty() || c.empty() || g.size() != c.size()) {
            std::printf("pos=%zu: invalid logits gpu=%zu cpu=%zu\n", pos, g.size(), c.size());
            internal_pass = false;
            continue;
        }
        const size_t n = std::min(g.size(), c.size());
        uint32_t ag = 0, ac = 0;
        double dot = 0, ng = 0, nc = 0, mx = 0;
        size_t finite = 0;
        for (size_t i = 0; i < n; ++i) {
            if (g[i] > g[ag]) ag = (uint32_t)i;
            if (c[i] > c[ac]) ac = (uint32_t)i;
            dot += double(g[i]) * double(c[i]);
            ng += double(g[i]) * double(g[i]);
            nc += double(c[i]) * double(c[i]);
            const double d = std::fabs(double(g[i]) - double(c[i]));
            if (d > mx) mx = d;
            if (std::isfinite(g[i]) && std::isfinite(c[i])) ++finite;
        }
        const double cos = ng > 0 && nc > 0 ? dot / (std::sqrt(ng) * std::sqrt(nc)) : 0.0;
        nonfinite_total += g.size() - finite;
        const bool ok = (finite == g.size()) && std::isfinite(cos) &&
                        std::isfinite(mx) && ag == ac && cos >= 0.999 && mx < 5.0;
        std::printf("pos=%zu vocab=%zu finite=%zu gpu_argmax=%u cpu_argmax=%u cos=%.7f max_abs=%.4g %s\n",
                    pos, g.size(), finite, ag, ac, cos, mx, ok ? "PASS" : "FAIL");
        if (!ok) internal_pass = false;
        char p1[512], p2[512];
        std::snprintf(p1, sizeof(p1), "%s/gpu_logits_pos%zu.bin", dump.c_str(), pos);
        std::snprintf(p2, sizeof(p2), "%s/cpu_logits_pos%zu.bin", dump.c_str(), pos);
        if (!WriteLogits(p1, g) || !WriteLogits(p2, c)) {
            receipt.execution_status = "FAIL";
            return finish(1, "FAIL_LOGIT_WRITE", "cannot persist comparison logits");
        }

        if (!reference.empty()) {
            std::vector<float> ref;
            char rp[512];
            std::snprintf(rp, sizeof(rp), "%s/ref_logits_pos%zu.bin", reference.c_str(), pos);
            bool loaded = ReadLogits(rp, ref, g.size());
            if (!loaded) {
                std::snprintf(rp, sizeof(rp), "%s/reference_logits_pos%zu.bin", reference.c_str(), pos);
                loaded = ReadLogits(rp, ref, g.size());
            }
            bool ref_ok = loaded && ref.size() == g.size();
            uint32_t ar = 0;
            double ref_dot = 0.0, ref_ng = 0.0, ref_nr = 0.0, ref_max = 0.0;
            if (ref_ok) {
                for (size_t i = 0; i < g.size(); ++i) {
                    if (!std::isfinite(g[i]) || !std::isfinite(ref[i])) {
                        ref_ok = false;
                        break;
                    }
                    if (ref[i] > ref[ar]) ar = static_cast<uint32_t>(i);
                    ref_dot += double(g[i]) * double(ref[i]);
                    ref_ng += double(g[i]) * double(g[i]);
                    ref_nr += double(ref[i]) * double(ref[i]);
                    ref_max = std::max(ref_max, std::fabs(double(g[i]) - double(ref[i])));
                }
            }
            const double ref_cos = ref_ng > 0.0 && ref_nr > 0.0
                ? ref_dot / (std::sqrt(ref_ng) * std::sqrt(ref_nr)) : 0.0;
            ref_ok = ref_ok && std::isfinite(ref_cos) && std::isfinite(ref_max) && ar == ag &&
                     ref_cos >= 0.99 && ref_max < 2.0;
            ++reference_positions;
            reference_min_cosine = std::min(reference_min_cosine, ref_cos);
            reference_max_abs = std::max(reference_max_abs, ref_max);
            if (!ref_ok) ++reference_failures;
            std::printf("pos=%zu independent_reference=%s cos=%.7f max_abs=%.4g %s\n",
                        pos, loaded ? "loaded" : "missing", ref_cos, ref_max,
                        ref_ok ? "PASS" : "FAIL");
        }
    }
    receipt.nonfinite_logits = nonfinite_total;
    receipt.gpu_cpu_internal_parity = internal_pass;
    receipt.reference_positions = reference_positions;
    receipt.reference_failures = reference_failures;
    receipt.reference_min_cosine = reference_positions ? reference_min_cosine : 0.0;
    receipt.reference_max_abs = reference_max_abs;
    receipt.independent_reference_parity = !tokens.empty() &&
        reference_positions == tokens.size() && reference_failures == 0;
    reference_pass = receipt.independent_reference_parity;
    if (!reference.empty() && !reference_pass) {
        receipt.execution_status = "FAIL";
        return finish(1, "FAIL_REFERENCE_PARITY", "GPU output failed independent reference parity");
    }
    receipt.execution_status = internal_pass ? "PASS" : "PASS_WITH_INTERNAL_DIAGNOSTIC";
    if (reference.empty()) {
        receipt.certification_status = "BLOCKED_NO_INDEPENDENT_REFERENCE";
        if (internal_pass) {
            std::printf("VERDICT=PASS_INTERNAL_ONLY\n");
            return finish(2, "EXECUTION_PASS_NOT_CERTIFIED",
                          "GPU/CPU comparison passed, but no independent reference logits were supplied");
        }
        std::printf("VERDICT=INTERNAL_DIAGNOSTIC_FAIL\n");
        return finish(2, "EXECUTION_PASS_WITH_INTERNAL_DIAGNOSTIC",
                      "GPU execution completed with finite logits and no CPU fallback, "
                      "but GPU/CPU internal diagnostic parity failed at one or more positions; "
                      "no independent reference logits were supplied");
    }
    if (!internal_pass || nonfinite_total != 0) {
        receipt.execution_status = "FAIL";
        receipt.certification_status = "FAIL_INTERNAL_PARITY";
        return finish(1, "FAIL_INTERNAL_PARITY", "internal numerical validation failed");
    }
    receipt.certification_status = "FULL_MODEL_CERTIFIED";
    std::printf("VERDICT=PASS_FULL_MODEL\n");
    return finish(0, "PASS_FULL_MODEL", "full model executed with GPU-only path and independent reference parity");
}
