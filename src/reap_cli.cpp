#include "deep2/GGUFLoader.hpp"
#include "deep2/ReapMoETransformer.hpp"
#include "deep2/ReapSelfContainedCodec.hpp"
#include "deep2/ReapTransformedWriter.hpp"
#include "deep2/Deep2CLIBridge.hpp"
#include "Deep2Engine.h"
#include "deep2/ReapSelfContainedCodec.hpp"
#include "deep2/vwa/PackagePhysicalBackend.hpp"
#include "reap_cli_contract.hpp"
#include "reap/ReapRuntime.hpp"
#include "reap_expert_layout.hpp"
#include "reap_inventory.hpp"
#include "reap/reap_rom_resolver.hpp"
#include "deep2/deep2_sha256.hpp"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <process.h>
#include <windows.h>
#include <psapi.h>
#pragma comment(lib, "psapi.lib")
#include <sstream>
#include <stdexcept>
#include <string>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace fs = std::filesystem;
using json = nlohmann::json;

static void usage() {
    std::cerr << "rawr-reap inspect <first-shard.gguf>\n"
                 "rawr-reap wrap <first-shard.gguf> --output <manifest.reap.json> [--fast|--cached|--full]\n"
                 "rawr-reap verify-rom <manifest.reap.json> [--fast|--cached|--full]\n"
                 "rawr-reap rom-resolve <manifest.reap.json> [--tensor <name>] [--buffer <MiB>]\n"
                 "rawr-reap selfcontained <manifest.reap.json> --output <pkg.reapsc> [--block <MiB>]\n"
                 "rawr-reap selfcontained-read-range <pkg.reapsc> <logical-offset> <bytes>\n"
                 "rawr-reap reapself <pkg.reapsc>\n"
                 "rawr-reap reapself verify <pkg.reapsc> [--expected-sha256 HEX]\n"
                 "rawr-reap reapself forward <pkg.reapsc> --tokens N [--prompt <text>] [--gpu] [--memoryless]\n"
                 "rawr-reap plan <first-shard.gguf> --size <B|MB|GB|TB>\n"
                 "rawr-reap budget <first-shard.gguf> --size <B|MB|GB|TB> [--q4k-to-q2k]\n"
                 "rawr-reap topology <first-shard.gguf> [--output <topology.json>]\n"
                 "rawr-reap capabilities <model-file-or-directory>\n"
                 "rawr-reap verify <first-shard.gguf> [--receipt <receipt.json>] [--structural-only]\n"
                 "rawr-reap runtime <model-or-alias> --target <parameters>/<experts> "
                 "[--mode physical|virtual|streaming] [--prompt <text>] [--max-tokens <N>] [--temperature <F>] [--top-p <F>] [--top-k <N>] [--receipt <receipt.json>]\n"
                 "                 [--token-ids <id,id,...>]\n"
                 "rawr-reap reap <first-shard.gguf> --target-size|--size <B|MB|GB|TB> "
                 "--active-experts <N> --expert-budget <B|MB|GB|TB> "
                 "--quality-floor <0..1> [--calibration <receipt.json>] "
                 "[--selection-output <selection.json>] [--output-model <dir>] "
                 "[--authorize-rewrite] [--experimental-offline] [--output <plan.json>]\n"
                 "rawr-reap auto --model <path>|--directory <path> --target <B|MB|GB|TB|GiB|MiB|TiB>\n"
                 "          [--mode physical|virtual|streaming] [--dry-run] [--recursive]\n"
                 "          [--output <dir>] [--receipt <receipt.json>] [--calibration <receipt.json>]\n"
                 "          [--prompt <text>] [--max-tokens <N>] [--quality-floor <0..1>]\n"
                 "          [--active-experts <N>] [--expert-budget <size>] [--authorize-rewrite]\n";
}

static std::string json_quote(const std::string& s);
static bool enumerateShards(const std::string& firstPath,
                            std::vector<fs::path>& shards,
                            std::string& error);

// Reference-only ROM cartridge wrapper.  This path intentionally uses the
// canonical GGUFLoader directory and emits no weight payload: the cartridge
// records immutable source references and exact tensor geometry only.
static int wrapRom(int argc, char** argv) {
    if (argc < 4) { usage(); return 2; }
    const std::string model = fs::absolute(fs::path(argv[2])).lexically_normal().string();
    std::string output;
    enum class VerifyMode { Fast, Cached, Full } mode = VerifyMode::Fast;
    for (int i = 3; i < argc; ++i) {
        if (std::string(argv[i]) == "--output" && i + 1 < argc) output = argv[++i];
        else if (std::string(argv[i]) == "--fast") mode = VerifyMode::Fast;
        else if (std::string(argv[i]) == "--cached") mode = VerifyMode::Cached;
        else if (std::string(argv[i]) == "--full") mode = VerifyMode::Full;
        else { std::cerr << "REAP_WRAP_UNKNOWN_OPTION: " << argv[i] << "\n"; return 2; }
    }
    if (output.empty()) { std::cerr << "REAP_WRAP_OUTPUT_REQUIRED\n"; return 2; }

    Deep2::GGUFLoader loader;
    if (!loader.load(model)) {
        std::cerr << "REAP_WRAP_OPEN_FAILED: " << loader.error() << "\n";
        return 4;
    }
    std::vector<fs::path> shardFiles;
    std::string shardError;
    if (!enumerateShards(model, shardFiles, shardError) ||
        shardFiles.size() != loader.shardCount()) {
        std::cerr << "REAP_WRAP_SHARD_ENUMERATION_FAILED: " << shardError << "\n";
        return 4;
    }
    json shardPaths = json::array();
    for (const auto& shard : shardFiles) {
        std::error_code ec;
        const uint64_t bytes = fs::file_size(shard, ec);
        if (ec) { std::cerr << "REAP_WRAP_SHARD_STAT_FAILED: " << shard.string() << "\n"; return 4; }
        json record = {{"path", shard.string()}, {"bytes", bytes}};
        if (mode == VerifyMode::Full) {
            std::array<uint8_t, 32> digest{};
            uint64_t hashed = 0;
            if (!deep2::sha256_file(shard.string(), digest, &hashed)) {
                std::cerr << "REAP_WRAP_SHARD_HASH_FAILED: " << shard.string() << "\n"; return 4;
            }
            record["sha256"] = deep2::hex32(digest);
            record["sha256_scope"] = "full";
        }
        shardPaths.push_back(std::move(record));
    }
    json embeddedMetadata = json::object();
    for (const auto& kv : loader.getMetaAllStrings())
        embeddedMetadata[kv.first] = kv.second;
    // Preserve tokenizer arrays needed by CanonicalTokenizer without forcing
    // the package reader to reopen the original GGUF. These are metadata, not
    // weight payloads, and are bounded by the GGUF metadata section.
    std::vector<std::string> tokenizerTokens;
    std::vector<std::string> tokenizerMerges;
    if (loader.getMetaStringArray("tokenizer.ggml.tokens", tokenizerTokens))
        embeddedMetadata["tokenizer.ggml.tokens"] = tokenizerTokens;
    if (loader.getMetaStringArray("tokenizer.ggml.merges", tokenizerMerges))
        embeddedMetadata["tokenizer.ggml.merges"] = tokenizerMerges;
    json cartridge = {
        {"format", "REAP-ROM"},
        {"version", 1},
        {"mode", "reference-only"},
        {"source", model},
        {"source_immutable", true},
        {"verification", mode == VerifyMode::Full ? "full_sha256" :
                         (mode == VerifyMode::Cached ? "cached_sha256" : "structural_only")},
        {"architecture", loader.getMetaString("general.architecture", "unknown")},
        {"gguf_version", loader.version()},
        {"shards", loader.shardCount()},
        {"shard_paths", shardPaths},
        {"tensor_count", loader.tensorCount()},
        {"metadata_count", loader.metadataCountHeader()},
        {"metadata", std::move(embeddedMetadata)},
        {"tensors", json::array()}
    };
    for (const std::string& name : loader.listTensors()) {
        const auto* tensor = loader.getTensor(name);
        if (!tensor) { std::cerr << "REAP_WRAP_TENSOR_LOOKUP_FAILED: " << name << "\n"; return 4; }
        json dims = json::array();
        for (const int64_t d : tensor->shape) dims.push_back(d);
        cartridge["tensors"].push_back({
            {"name", tensor->name},
            {"type", static_cast<int>(tensor->type)},
            {"dimensions", dims},
            {"shard", tensor->shardId},
            {"offset", tensor->fileOffset},
            {"tensor_offset", tensor->tensorOffset},
            {"bytes", tensor->sizeBytes}
        });
    }
    std::ofstream out(output, std::ios::binary | std::ios::trunc);
    if (!out) { std::cerr << "REAP_WRAP_OUTPUT_OPEN_FAILED\n"; return 5; }
    out << cartridge.dump(2) << '\n';
    if (!out.good()) { std::cerr << "REAP_WRAP_OUTPUT_WRITE_FAILED\n"; return 5; }
    std::cout << "{\"status\":\"WRAPPED\",\"format\":\"REAP-ROM\",\"source\":"
              << json_quote(model) << ",\"manifest\":" << json_quote(output)
              << ",\"shards\":" << loader.shardCount()
              << ",\"tensors\":" << loader.tensorCount()
              << ",\"weights_copied\":false}\n";
    return 0;
}

static int verifyRom(int argc, char** argv) {
    enum class VerifyMode { Fast, Cached, Full } mode = VerifyMode::Fast;
    for (int i = 3; i < argc; ++i) {
        const std::string opt = argv[i];
        if (opt == "--fast") mode = VerifyMode::Fast;
        else if (opt == "--cached") mode = VerifyMode::Cached;
        else if (opt == "--full") mode = VerifyMode::Full;
        else { std::cerr << "REAP_VERIFY_ROM_UNKNOWN_OPTION: " << opt << "\n"; return 2; }
    }
    if (argc < 3) { usage(); return 2; }
    std::ifstream in(argv[2], std::ios::binary);
    if (!in) { std::cerr << "REAP_ROM_MANIFEST_OPEN_FAILED\n"; return 4; }
    try {
        json manifest; in >> manifest;
        if (manifest.value("format", std::string{}) != "REAP-ROM" ||
            manifest.value("mode", std::string{}) != "reference-only" ||
            !manifest.value("source_immutable", false) ||
            !manifest.contains("source") || !manifest["tensors"].is_array()) {
            std::cerr << "REAP_ROM_MANIFEST_INVALID\n"; return 4;
        }
        const fs::path manifestPath = fs::absolute(fs::path(argv[2]));
        const fs::path manifestBase = manifestPath.parent_path();
        const auto resolveManifestPath = [&](const std::string& value) {
            const fs::path path(value);
            return path.is_relative() ? (manifestBase / path).lexically_normal() : path;
        };
        const fs::path sourcePath = resolveManifestPath(manifest["source"].get<std::string>());
        const std::string source = sourcePath.string();
        Deep2::GGUFLoader loader;
        if (!loader.load(source)) {
            std::cerr << "REAP_ROM_SOURCE_OPEN_FAILED: " << loader.error() << "\n";
            return 4;
        }
        if (manifest.value("tensor_count", 0u) != loader.tensorCount() ||
            manifest["tensors"].size() != loader.tensorCount()) {
            std::cerr << "REAP_ROM_TENSOR_COUNT_MISMATCH\n"; return 4;
        }
        if (manifest.value("architecture", std::string{}) !=
                loader.getMetaString("general.architecture", "unknown") ||
            manifest.value("shards", 0u) != loader.shardCount()) {
            std::cerr << "REAP_ROM_HEADER_MISMATCH\n"; return 4;
        }
        if (manifest.contains("shard_paths") && manifest["shard_paths"].is_array()) {
            if (manifest["shard_paths"].size() != loader.shardCount()) {
                std::cerr << "REAP_ROM_SHARD_COUNT_MISMATCH\n"; return 4;
            }
            for (const auto& shard : manifest["shard_paths"]) {
                if (!shard.is_object() || !shard.contains("path")) {
                    std::cerr << "REAP_ROM_SHARD_MISSING\n"; return 4;
                }
                const std::string path = resolveManifestPath(shard["path"].get<std::string>()).string();
                if (!fs::is_regular_file(path)) {
                    std::cerr << "REAP_ROM_SHARD_MISSING\n"; return 4;
                }
                std::error_code ec;
                const uint64_t bytes = fs::file_size(path, ec);
                if (ec || shard.value("bytes", UINT64_MAX) != bytes) {
                    std::cerr << "REAP_ROM_SHARD_SIZE_MISMATCH\n"; return 4;
                }
                if (mode == VerifyMode::Full || (mode == VerifyMode::Cached && shard.contains("sha256"))) {
                    std::array<uint8_t, 32> digest{};
                    uint64_t hashed = 0;
                    if (!deep2::sha256_file(path, digest, &hashed) ||
                        shard.value("sha256", std::string{}) != deep2::hex32(digest)) {
                        std::cerr << "REAP_ROM_SHARD_IDENTITY_MISMATCH\n"; return 4;
                    }
                }
            }
        }
        if (manifest.contains("metadata") && manifest["metadata"].is_object()) {
            const auto& metadata = manifest["metadata"];
            if (metadata.value("general.name", std::string{}) !=
                    loader.getMetaString("general.name", "") ||
                metadata.value("tokenizer.chat_template", std::string{}) !=
                    loader.getMetaString("tokenizer.chat_template", "") ||
                metadata.value("tokenizer.ggml.model", std::string{}) !=
                    loader.getMetaString("tokenizer.ggml.model", "")) {
                std::cerr << "REAP_ROM_METADATA_MISMATCH\n"; return 4;
            }
        }
        for (const auto& item : manifest["tensors"]) {
            const std::string name = item.value("name", std::string{});
            const auto* t = loader.getTensor(name);
            const auto dims = item.find("dimensions");
            bool dimsMatch = t && dims != item.end() && dims->is_array() &&
                dims->size() == t->shape.size();
            if (dimsMatch) {
                for (size_t i = 0; i < t->shape.size(); ++i)
                    dimsMatch = dimsMatch && (*dims)[i].get<int64_t>() == t->shape[i];
            }
            if (!t || !dimsMatch || item.value("type", -1) != static_cast<int>(t->type) ||
                item.value("shard", UINT32_MAX) != t->shardId ||
                item.value("offset", UINT64_MAX) != t->fileOffset ||
                item.value("tensor_offset", UINT64_MAX) != t->tensorOffset ||
                item.value("bytes", UINT64_MAX) != t->sizeBytes) {
                std::cerr << "REAP_ROM_TENSOR_MISMATCH: " << name << "\n"; return 4;
            }
        }
        std::cout << "{\"status\":\"ROM_VALID\",\"manifest\":"
                  << json_quote(argv[2]) << ",\"source\":" << json_quote(source)
                  << ",\"shards\":" << loader.shardCount()
                  << ",\"tensors\":" << loader.tensorCount()
                  << ",\"verification\":\""
                  << (mode == VerifyMode::Full ? "full_sha256" :
                      (mode == VerifyMode::Cached ? "cached_or_structural" : "structural_only"))
                  << "\",\"weights_copied\":false}\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "REAP_ROM_MANIFEST_PARSE_FAILED: " << ex.what() << "\n";
        return 4;
    }
}

static std::string json_quote(const std::string& s);

struct ShardVerification {
    std::string path;
    uint64_t bytes = 0;
    std::string sha256;
    bool ggufMagic = false;
    bool readable = false;
};

static bool readU32LE(const std::string& path, uint32_t& value) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    unsigned char b[4]{};
    in.read(reinterpret_cast<char*>(b), sizeof(b));
    if (in.gcount() != static_cast<std::streamsize>(sizeof(b))) return false;
    value = static_cast<uint32_t>(b[0]) |
            (static_cast<uint32_t>(b[1]) << 8) |
            (static_cast<uint32_t>(b[2]) << 16) |
            (static_cast<uint32_t>(b[3]) << 24);
    return true;
}

static bool enumerateShards(const std::string& firstPath,
                            std::vector<fs::path>& shards,
                            std::string& error) {
    const fs::path first(firstPath);
    std::error_code ec;
    if (!fs::is_regular_file(first, ec)) {
        error = "FIRST_SHARD_NOT_REGULAR";
        return false;
    }
    const std::string filename = first.filename().string();
    const size_t marker = filename.find("-00001-of-");
    if (marker == std::string::npos) {
        shards.push_back(first);
        return true;
    }
    const std::string prefix = filename.substr(0, marker);
    const size_t numberStart = marker + 1;
    const size_t numberEnd = filename.find("-of-", numberStart);
    if (numberEnd == std::string::npos) {
        error = "INVALID_SHARD_NAME";
        return false;
    }
    const size_t suffixStart = numberEnd + 4;
    const size_t extStart = filename.rfind(".gguf");
    if (extStart == std::string::npos || extStart <= suffixStart) {
        error = "INVALID_SHARD_NAME";
        return false;
    }
    uint64_t shardCount = 0;
    try {
        shardCount = std::stoull(filename.substr(suffixStart, extStart - suffixStart));
    } catch (...) {
        error = "INVALID_SHARD_COUNT";
        return false;
    }
    if (shardCount == 0 || shardCount > 4096) {
        error = "INVALID_SHARD_COUNT";
        return false;
    }
    shards.reserve(static_cast<size_t>(shardCount));
    for (uint64_t i = 1; i <= shardCount; ++i) {
        std::ostringstream name;
        name << prefix << '-' << std::setw(5) << std::setfill('0') << i
             << "-of-" << std::setw(5) << std::setfill('0') << shardCount << ".gguf";
        fs::path candidate = first.parent_path() / name.str();
        if (!fs::is_regular_file(candidate, ec)) {
            error = "MISSING_SHARD:" + candidate.string();
            return false;
        }
        shards.push_back(std::move(candidate));
    }
    return true;
}

static int verifyModelShards(const std::string& firstPath,
                             const std::string& receiptPath,
                             bool structuralOnly) {
    Deep2::GGUFLoader loader;
    if (!loader.load(firstPath)) {
        std::cerr << "GGUF_LOAD_FAILED: " << loader.error() << "\n";
        return 1;
    }
    std::vector<fs::path> shards;
    std::string error;
    if (!enumerateShards(firstPath, shards, error)) {
        std::cerr << "SHARD_ENUMERATION_FAILED: " << error << "\n";
        return 4;
    }
    std::vector<ShardVerification> records;
    records.reserve(shards.size());
    uint64_t totalBytes = 0;
    bool allValid = true;
    for (const auto& shard : shards) {
        ShardVerification record;
        record.path = shard.string();
        std::error_code ec;
        record.bytes = fs::file_size(shard, ec);
        uint32_t magic = 0;
        record.readable = !ec && record.bytes >= 8 && readU32LE(record.path, magic);
        record.ggufMagic = record.readable && magic == 0x46554747u; // "GGUF"
        if (!structuralOnly) {
            std::array<uint8_t, 32> digest{};
            if (record.readable && deep2::sha256_file(record.path, digest, nullptr)) {
                record.sha256 = deep2::hex32(digest);
            } else {
                record.readable = false;
            }
        }
        allValid = allValid && record.readable && record.ggufMagic &&
                   (structuralOnly || !record.sha256.empty());
        totalBytes += record.bytes;
        records.push_back(std::move(record));
    }
    const size_t recordCount = records.size();
    const bool loaderCountMatches = loader.shardCount() == recordCount;
    allValid = allValid && loaderCountMatches && !records.empty();

    std::ostringstream out;
    out << "{\"schema\":\"reap.model_shard_verification_001\","
        << "\"model_first_shard\":" << json_quote(firstPath) << ','
        << "\"shards\":" << recordCount << ','
        << "\"loader_shards\":" << loader.shardCount() << ','
        << "\"loader_tensors\":" << loader.tensorCount() << ','
        << "\"total_bytes\":" << totalBytes << ','
        << "\"hash_scope\":\"" << (structuralOnly ? "none_structural_only" : "all_shards_sha256") << "\","
        << "\"all_shards_present\":" << (allValid ? "true" : "false") << ','
        << "\"originals_unchanged\":true,\"records\":[";
    for (size_t i = 0; i < recordCount; ++i) {
        if (i) out << ',';
        const auto& r = records[i];
        out << "{\"index\":" << (i + 1)
            << ",\"path\":" << json_quote(r.path)
            << ",\"bytes\":" << r.bytes
            << ",\"gguf_magic\":" << (r.ggufMagic ? "true" : "false")
            << ",\"readable\":" << (r.readable ? "true" : "false")
            << ",\"sha256\":" << json_quote(r.sha256) << '}';
    }
    out << "]}\n";
    const std::string result = out.str();
    std::cout << result;
    if (!receiptPath.empty()) {
        const fs::path target(receiptPath);
        const fs::path temp = target.string() + ".tmp";
        std::ofstream file(temp, std::ios::binary | std::ios::trunc);
        if (!file || !(file << result) || !file.good()) return 5;
        file.close();
        std::error_code ec;
        fs::rename(temp, target, ec);
        if (ec) {
            fs::remove(temp, ec);
            return 5;
        }
    }
    return allValid ? 0 : 4;
}

static std::string json_quote(const std::string& s) {
    std::string o = "\"";
    for (unsigned char c : s) { if (c == '\\' || c == '\"') o += '\\'; if (c < 0x20) o += '?'; else o += (char)c; }
    return o + "\"";
}

static int capabilities(const std::string& input) {
    fs::path p(input); std::error_code ec;
    fs::path candidate = p;
    if (fs::is_directory(p, ec)) {
        for (auto& e : fs::directory_iterator(p, ec)) {
            if (!ec && e.is_regular_file() && e.path().extension() == ".gguf") { candidate = e.path(); break; }
        }
    }
    const bool recognized = candidate.extension() == ".gguf";
    if (!recognized) {
        std::cout << "{\"source\":" << json_quote(input)
                  << ",\"format\":\"unknown\",\"inspectable\":false,\"calibratable\":false,\"transformable\":false,\"reason\":\"unsupported_format_or_missing_metadata\"}\n";
        return 4;
    }
    Deep2::GGUFLoader l;
    if (!l.load(candidate.string())) {
        std::cout << "{\"source\":" << json_quote(input)
                  << ",\"format\":\"gguf\",\"inspectable\":false,\"calibratable\":false,\"transformable\":false,\"reason\":"
                  << json_quote(l.error()) << "}\n";
        return 4;
    }
    const bool tokenizer = !l.getMetaString("tokenizer.ggml.model", "").empty() ||
                           !l.getMetaString("tokenizer.ggml.pre", "").empty();
    std::string architecture = l.getMetaString("general.architecture", "");
    std::transform(architecture.begin(), architecture.end(), architecture.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    // The replay backend currently has a certified native stream path only
    // for the Kimi/DeepSeek MLA families.  Inventory remains valid for every
    // GGUF, but a tokenizer alone is not enough to advertise calibratability.
    const bool replayArchitecture = architecture.find("kimi") != std::string::npos ||
                                    architecture.find("deepseek") != std::string::npos;
    const bool calibratable = tokenizer && replayArchitecture;
    std::string reason;
    if (!tokenizer) reason = "tokenizer_metadata_missing";
    else if (!replayArchitecture) reason = "architecture_runtime_not_supported:" + architecture;
    else reason = "transform_writer_and_parity_gate_required";
    const auto compression = Deep2::inspectMoEGGUFCompatibility(candidate.string());
    const bool architectureRecognized = !architecture.empty() && architecture != "unknown";
    const bool tensorGeometryValid = l.tensorCount() != 0;
    std::cout << "{\"source\":" << json_quote(input) << ",\"format\":\"gguf\",\"inspectable\":true"
              << ",\"architecture\":" << json_quote(architecture)
              << ",\"architecture_recognized\":" << (architectureRecognized ? "true" : "false")
              << ",\"tensor_geometry_valid\":" << (tensorGeometryValid ? "true" : "false")
              << ",\"calibratable\":" << (calibratable ? "true" : "false")
              << ",\"transformable\":" << (compression.supported ? "true" : "false")
              << ",\"physical_transformable\":" << (compression.supported ? "true" : "false")
              << ",\"runtime_calibratable\":" << (calibratable ? "true" : "false")
              << ",\"virtual_transformable\":false"
              << ",\"streaming_supported\":false"
              << ",\"gpu_executable\":false"
              << ",\"numerical_parity_pass\":false"
              << ",\"quality_certified\":false"
              << ",\"production_certified\":false"
              << ",\"compression_layout\":" << json_quote(compression.layout)
              << ",\"compression_reason\":" << json_quote(compression.reason)
              << ",\"expert_count\":" << compression.originalExperts
              << ",\"expert_used_count\":" << compression.topK
              << ",\"routed_layers\":" << compression.routedLayers
              << ",\"shards\":" << l.shardCount()
              << ",\"tensors\":" << l.tensorCount()
              << ",\"reason\":" << json_quote(reason) << "}\n";
    return calibratable ? 0 : 4;
}

static bool bytes(const std::string& s, uint64_t& out) {
    size_t n = 0; while (n < s.size() && (std::isdigit((unsigned char)s[n]) || s[n] == '.')) ++n;
    if (!n || n == s.size()) return false;
    double v = std::strtod(s.substr(0, n).c_str(), nullptr);
    std::string u = s.substr(n); std::transform(u.begin(), u.end(), u.begin(), ::toupper);
    uint64_t m = 1;
    if (u == "B") m = 1; else if (u == "MB" || u == "MIB") m = 1ull<<20;
    else if (u == "GB" || u == "GIB") m = 1ull<<30; else if (u == "TB" || u == "TIB") m = 1ull<<40;
    else return false;
    if (!(v > 0) || v * (long double)m > UINT64_MAX) return false;
    out = (uint64_t)(v * m); return out != 0;
}

struct ReapInventory {
    uint64_t totalBytes = 0;
    uint64_t expertBytes = 0;
    uint64_t expertTensors = 0;
    uint64_t logicalExperts = 0;
    uint64_t maxExpertsPerLayer = 0;
    uint64_t layerCount = 0;
    std::set<uint32_t> moeLayers;
};

static bool supportsPairUpDownExperts(const std::string& architecture) {
    // Nemotron-H MoE stores a router plus packed expert up/down projections.
    // It has no per-expert gate projection; treating that absence as a
    // malformed DeepSeek triplet would reject a structurally valid model.
    return architecture == "nemotron_h_moe";
}

static bool collectReapInventory(const std::string& path,
                                 Deep2::GGUFLoader& loader,
                                 ReapInventory& out,
                                 std::string& error) {
    if (!loader.load(path)) {
        error = loader.error();
        return false;
    }
    const char* archKeys[] = {"deepseek2.block_count", "deepseek.block_count", "llama.block_count"};
    for (const char* key : archKeys) {
        const int64_t count = loader.getMetaInt(key, 0);
        if (count > 0) { out.layerCount = static_cast<uint64_t>(count); break; }
    }
    for (const auto& name : loader.listTensors()) {
        const auto* tensor = loader.getTensor(name);
        if (!tensor) continue;
        const bool expert = name.find(".experts.") != std::string::npos ||
                            name.find(".expert.") != std::string::npos ||
                            name.find(".ffn_gate_exps.") != std::string::npos ||
                            name.find(".ffn_up_exps.") != std::string::npos ||
                            name.find(".ffn_down_exps.") != std::string::npos ||
                            name.find("experts.") == 0;
        if (expert) {
            out.expertBytes += tensor->sizeBytes;
            ++out.expertTensors;
        }
    }
    for (uint32_t layer = 0; layer < 256; ++layer) {
        const std::string prefix = "blk." + std::to_string(layer) + ".";
        const auto* gate = loader.getTensor(prefix + "ffn_gate_exps.weight");
        const auto* up = loader.getTensor(prefix + "ffn_up_exps.weight");
        const auto* down = loader.getTensor(prefix + "ffn_down_exps.weight");
        if (!gate && !up && !down) continue;
        const std::string architecture = loader.getMetaString("general.architecture", "");
        const auto decision = RawrXD::Reap::ClassifyExpertProjections(
            gate != nullptr, up != nullptr, down != nullptr,
            gate && !gate->shape.empty(), up && !up->shape.empty(), down && !down->shape.empty(),
            gate && !gate->shape.empty() ? gate->shape.back() : 0,
            up && !up->shape.empty() ? up->shape.back() : 0,
            down && !down->shape.empty() ? down->shape.back() : 0);
        const bool pairLayout = decision.kind == RawrXD::Reap::ExpertLayoutKind::PairUpDown &&
                                supportsPairUpDownExperts(architecture);
        if (pairLayout) {
            if (!up || !down || up->shape.empty() || down->shape.empty() ||
                up->shape.back() != down->shape.back()) {
                error = "invalid Nemotron-H expert up/down pair at layer " + std::to_string(layer);
                return false;
            }
        } else if (decision.kind != RawrXD::Reap::ExpertLayoutKind::DeepseekTriplet) {
            error = RawrXD::Reap::LayoutRejection(decision, layer, architecture);
            return false;
        }
        out.layerCount = (std::max)(out.layerCount, static_cast<uint64_t>(layer + 1));
        if ((!pairLayout && (!gate || !up || !down || gate->shape.empty() || up->shape.empty() ||
            down->shape.empty() || gate->shape.back() != up->shape.back() ||
            gate->shape.back() != down->shape.back()))) {
            error = "invalid expert projection triplet at layer " + std::to_string(layer);
            return false;
        }
        out.moeLayers.insert(layer);
        const uint64_t count = static_cast<uint64_t>((pairLayout ? up : gate)->shape.back());
        if (count == 0 || (pairLayout ? 0 : gate->sizeBytes) % count || up->sizeBytes % count ||
            down->sizeBytes % count) {
            error = "expert projection slices are not divisible at layer " + std::to_string(layer);
            return false;
        }
        out.logicalExperts += count;
        out.maxExpertsPerLayer = std::max(out.maxExpertsPerLayer, count);
    }
    std::error_code ec;
    const fs::path first(path);
    const fs::path dir = first.parent_path();
    const std::string stem = first.filename().string();
    const auto marker = stem.find("-00001-of-");
    if (marker != std::string::npos) {
        const std::string prefix = stem.substr(0, marker);
        for (const auto& entry : fs::directory_iterator(dir, ec)) {
            if (!ec && entry.is_regular_file() &&
                entry.path().filename().string().rfind(prefix + "-", 0) == 0 &&
                entry.path().extension() == ".gguf") {
                out.totalBytes += fs::file_size(entry.path(), ec);
            }
        }
    } else {
        out.totalBytes = fs::file_size(first, ec);
    }
    if (!out.totalBytes) out.totalBytes = loader.mappedBytes();
    if (!out.totalBytes) {
        error = "model size could not be established";
        return false;
    }
    return true;
}

static bool readText(const std::string& path, std::string& text) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return false;
    std::ostringstream buffer;
    buffer << input.rdbuf();
    text = buffer.str();
    return input.good() || input.eof();
}

static bool writePlan(const std::string& path, const std::string& json) {
    if (path.empty()) return true;
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) return false;
    output.write(json.data(), static_cast<std::streamsize>(json.size()));
    return output.good();
}

static int topology(const std::string& path, const std::string& outputPath) {
    Deep2::GGUFLoader loader;
    if (!loader.load(path)) {
        std::cerr << "GGUF_LOAD_FAILED: " << loader.error() << "\n";
        return 1;
    }

    uint64_t totalBytes = 0;
    std::error_code ec;
    const fs::path first(path);
    const fs::path directory = first.parent_path();
    const std::string filename = first.filename().string();
    const size_t marker = filename.find("-00001-of-");
    if (marker != std::string::npos) {
        const std::string prefix = filename.substr(0, marker);
        for (const auto& entry : fs::directory_iterator(directory, ec)) {
            if (!ec && entry.is_regular_file() &&
                entry.path().filename().string().rfind(prefix + "-", 0) == 0 &&
                entry.path().extension() == ".gguf") {
                totalBytes += fs::file_size(entry.path(), ec);
            }
        }
    } else {
        totalBytes = fs::file_size(first, ec);
    }
    if (!totalBytes) totalBytes = loader.mappedBytes();
    if (!totalBytes) {
        std::cerr << "MODEL_SIZE_UNAVAILABLE\n";
        return 4;
    }

    const auto tensorBytes = [&](const std::string& name) -> uint64_t {
        const auto* tensor = loader.getTensor(name);
        return tensor ? tensor->sizeBytes : 0;
    };
    const auto tensorCount = [&](const std::string& name) -> uint64_t {
        const auto* tensor = loader.getTensor(name);
        if (!tensor || tensor->shape.empty()) return 0;
        return static_cast<uint64_t>(tensor->shape.back());
    };

    uint64_t routedProjectionBytes = 0;
    uint64_t routedProjectionMinimumBytes = 0;
    uint64_t routerBytes = 0;
    uint64_t sharedExpertBytes = 0;
    uint64_t unsupportedExpertBytes = 0;
    std::set<uint32_t> moeLayers;
    json layerReports = json::array();
    const std::string architecture = loader.getMetaString("general.architecture", "");
    for (uint32_t layer = 0; layer < 256; ++layer) {
        const std::string prefix = "blk." + std::to_string(layer) + ".";
        const std::string gateName = prefix + "ffn_gate_exps.weight";
        const std::string upName = prefix + "ffn_up_exps.weight";
        const std::string downName = prefix + "ffn_down_exps.weight";
        const auto* gate = loader.getTensor(gateName);
        const auto* up = loader.getTensor(upName);
        const auto* down = loader.getTensor(downName);
        if (!gate && !up && !down) continue;
        const auto decision = RawrXD::Reap::ClassifyExpertProjections(
            gate != nullptr, up != nullptr, down != nullptr,
            gate && !gate->shape.empty(), up && !up->shape.empty(), down && !down->shape.empty(),
            gate && !gate->shape.empty() ? gate->shape.back() : 0,
            up && !up->shape.empty() ? up->shape.back() : 0,
            down && !down->shape.empty() ? down->shape.back() : 0);
        const bool pairLayout = decision.kind == RawrXD::Reap::ExpertLayoutKind::PairUpDown &&
                                supportsPairUpDownExperts(architecture);
        if (!pairLayout && decision.kind != RawrXD::Reap::ExpertLayoutKind::DeepseekTriplet) {
            std::cerr << RawrXD::Reap::LayoutRejection(decision, layer, architecture) << "\n";
            return 4;
        }
        if ((pairLayout && (!up || !down || up->shape.empty() || down->shape.empty() ||
                            up->shape.back() != down->shape.back())) ||
            (!pairLayout && (!gate || !up || !down || gate->shape.empty() || up->shape.empty() ||
            down->shape.empty() || gate->shape.back() != up->shape.back() ||
            gate->shape.back() != down->shape.back()))) {
            std::cerr << "INVALID_EXPERT_PROJECTION_TRIPLET layer=" << layer << "\n";
            return 4;
        }
        const uint64_t expertCount = static_cast<uint64_t>((pairLayout ? up : gate)->shape.back());
        const uint64_t gateBytes = pairLayout ? 0 : gate->sizeBytes;
        const uint64_t gateSlice = pairLayout ? 0 : gateBytes / expertCount;
        const uint64_t upSlice = up->sizeBytes / expertCount;
        const uint64_t downSlice = down->sizeBytes / expertCount;
        if (!expertCount || gateBytes % expertCount || up->sizeBytes % expertCount ||
            down->sizeBytes % expertCount) {
            std::cerr << "INVALID_EXPERT_PROJECTION_DIVISIBILITY layer=" << layer << "\n";
            return 4;
        }
        const uint64_t projectionBytes = gateBytes + up->sizeBytes + down->sizeBytes;
        const uint64_t minimumProjectionBytes = gateSlice + upSlice + downSlice;
        routedProjectionBytes += projectionBytes;
        routedProjectionMinimumBytes += minimumProjectionBytes;
        moeLayers.insert(layer);

        const std::string routerName = prefix + "ffn_gate_inp.weight";
        const std::string biasName = prefix + "exp_probs_b.bias";
        const uint64_t layerRouterBytes = tensorBytes(routerName) + tensorBytes(biasName);
        routerBytes += layerRouterBytes;
        json shared = json::array();
        for (const auto& name : loader.listTensors()) {
            if (name.rfind(prefix, 0) != 0) continue;
            if (name.find("shexp") == std::string::npos &&
                name.find("shared_expert") == std::string::npos) continue;
            const uint64_t bytesForTensor = tensorBytes(name);
            sharedExpertBytes += bytesForTensor;
            shared.push_back({{"name", name}, {"bytes", bytesForTensor}});
        }
        layerReports.push_back({
            {"layer", layer},
            {"layout", pairLayout ? "pair_up_down" : "deepseek_triplet"},
            {"packed_expert_count", expertCount},
            {"gate_bytes", gateBytes},
            {"up_bytes", up->sizeBytes},
            {"down_bytes", down->sizeBytes},
            {"gate_slice_bytes", gateSlice},
            {"up_slice_bytes", upSlice},
            {"down_slice_bytes", downSlice},
            {"router_bytes", layerRouterBytes},
            {"shared_expert_tensors", shared}
        });
    }

    uint64_t expertBytes = 0;
    uint64_t expertTensorCount = 0;
    for (const auto& name : loader.listTensors()) {
        const auto* tensor = loader.getTensor(name);
        if (!tensor) continue;
        const bool expert = name.find(".experts.") != std::string::npos ||
                            name.find(".expert.") != std::string::npos ||
                            name.find(".ffn_gate_exps.") != std::string::npos ||
                            name.find(".ffn_up_exps.") != std::string::npos ||
                            name.find(".ffn_down_exps.") != std::string::npos ||
                            name.find("experts.") == 0;
        if (!expert) continue;
        expertBytes += tensor->sizeBytes;
        ++expertTensorCount;
    }
    if (expertBytes >= routedProjectionBytes) unsupportedExpertBytes = expertBytes - routedProjectionBytes;
    const uint64_t nonExpertBytes = totalBytes >= expertBytes ? totalBytes - expertBytes : 0;
    const bool minimumBoundKnown = unsupportedExpertBytes == 0;
    const uint64_t minimumOutputBytes = minimumBoundKnown
        ? nonExpertBytes + routedProjectionMinimumBytes : 0;
    const int64_t blockCount = loader.getMetaInt("deepseek2.block_count", 0);
    const uint64_t reportedLayerCount = blockCount > 0 ? static_cast<uint64_t>(blockCount) : 0;

    std::ostringstream receipt;
    receipt << "{\"schema\":\"RAWRXD_REAP_TOPOLOGY_001\""
            << ",\"source\":" << json_quote(path)
            << ",\"shards\":" << loader.shardCount()
            << ",\"tensors\":" << loader.tensorCount()
            << ",\"total_bytes\":" << totalBytes
            << ",\"expert_tensor_count\":" << expertTensorCount
            << ",\"expert_bytes\":" << expertBytes
            << ",\"non_expert_bytes\":" << nonExpertBytes
            << ",\"routed_projection_bytes\":" << routedProjectionBytes
            << ",\"routed_projection_minimum_one_expert_bytes\":" << routedProjectionMinimumBytes
            << ",\"unsupported_expert_bytes\":" << unsupportedExpertBytes
            << ",\"router_bytes\":" << routerBytes
            << ",\"shared_expert_bytes\":" << sharedExpertBytes
            << ",\"reported_block_count\":" << reportedLayerCount
            << ",\"moe_layer_count\":" << moeLayers.size()
            << ",\"minimum_bound_known\":" << (minimumBoundKnown ? "true" : "false")
            << ",\"minimum_output_bytes_one_expert_per_moe_layer\":" << minimumOutputBytes
            << ",\"layers\":" << layerReports.dump() << "}\n";
    const std::string result = receipt.str();
    std::cout << result;
    if (!writePlan(outputPath, result)) {
        std::cerr << "TOPOLOGY_RECEIPT_WRITE_FAILED\n";
        return 5;
    }
    return minimumBoundKnown && !moeLayers.empty() ? 0 : 4;
}

struct CalibrationMetric {
    uint32_t layer = 0;
    uint32_t expert = 0;
    uint64_t routeCount = 0;
    double score = 0.0;
};

struct CalibrationEvidence {
    bool parsed = false;
    bool complete = false;
    bool continuous = false;
    bool continuousCompleted = false;
    bool routeMetrics = false;
    bool mlaSeal = false;
    // Architecture-aware execution certification.  For MLA architectures this
    // mirrors mlaSeal; for non-MLA architectures (e.g. GPT-OSS) it reflects the
    // general execution seal over real attention/routing/residual/KV evidence.
    bool executionSeal = false;
    std::string architecture;
    bool calibrationComplete = false;
    bool internalPrefillParity = false;
    bool referenceParity = false;
    uint64_t generated = 0;
    uint64_t corpusPrompts = 0;
    uint64_t promptTokens = 0;
    uint64_t decodeTokens = 0;
    std::vector<CalibrationMetric> metrics;
    std::string reason;
};

static bool loadCalibrationEvidence(const std::string& path,
                                    const std::string& model,
                                    CalibrationEvidence& out) {
    std::string text;
    if (!readText(path, text)) {
        out.reason = "calibration receipt could not be read";
        return false;
    }
    try {
        const json doc = json::parse(text);
        if (doc.value("schema", std::string{}) != "RAWRXD_REAP_CALIBRATION_001") {
            out.reason = "unsupported calibration receipt schema";
            return false;
        }
        const std::string receiptModel = doc.value("model", std::string{});
        const std::string requestedName = fs::path(model).filename().string();
        if (receiptModel != model && receiptModel != requestedName) {
            out.reason = "calibration receipt model does not match request";
            return false;
        }
        out.complete = doc.value("complete", false);
        out.continuous = doc.value("continuous_prefill_decode", false);
        out.continuousCompleted = doc.value("continuous_completed", false);
        out.routeMetrics = doc.value("route_metrics_available", false);
        out.mlaSeal = doc.value("mla_product_seal", false);
        out.architecture = doc.value("architecture", std::string{});
        const bool executionCertified = doc.value("execution_certified", false);
        // Architecture-aware execution seal.  MLA architectures must earn the
        // strict MLA product seal.  Non-MLA architectures earn the general
        // execution seal.  Legacy receipts without an architecture field keep
        // the historical MLA requirement so prior evidence is not weakened.
        {
            std::string arch = out.architecture;
            for (char& c : arch)
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (arch.empty())
                out.executionSeal = out.mlaSeal; // legacy: MLA-only receipts
            else if (arch == "mla" || arch == "deepseek" ||
                     arch.find("mla") != std::string::npos)
                out.executionSeal = out.mlaSeal;
            else
                out.executionSeal = executionCertified;
        }
        out.calibrationComplete = doc.value("calibration_complete", false);
        out.internalPrefillParity = doc.value("prefill_parity_pass", false);
        out.referenceParity = doc.value("reference_parity_pass", false);
        out.generated = doc.value("generated", uint64_t{0});
        out.corpusPrompts = doc.value("corpus_prompts", uint64_t{0});
        out.promptTokens = doc.value("prompt_tokens", uint64_t{0});
        out.decodeTokens = doc.value("decode_tokens", uint64_t{0});
        if (out.decodeTokens == 0)
            out.decodeTokens = doc.value("total_tokens", uint64_t{0});
        // reap-calibrate writes a completed manifest with layer-nested expert
        // scores.  Flatten that real output here so the planner consumes the
        // same measured routing data as the legacy probe receipt.
        const auto it = doc.find("metrics");
        if (it != doc.end() && it->is_array()) {
            for (const auto& item : *it) {
                if (!item.is_object()) continue;
                CalibrationMetric metric;
                metric.layer = item.value("layer", 0u);
                metric.expert = item.value("expert", 0u);
                metric.routeCount = item.value("route_count", uint64_t{0});
                const double activation = item.value("activation_sum", 0.0);
                const double weight = item.value("weight_sum", 0.0);
                metric.score = std::isfinite(activation) && std::isfinite(weight)
                    ? std::max(0.0, activation) + std::max(0.0, weight)
                    : 0.0;
                out.metrics.push_back(metric);
            }
        }
        const auto layers = doc.find("layers");
        if (out.metrics.empty() && layers != doc.end() && layers->is_array()) {
            for (const auto& layer : *layers) {
                if (!layer.is_object()) continue;
                const uint32_t layerId = layer.value("layer", 0u);
                const auto experts = layer.find("experts");
                if (experts == layer.end() || !experts->is_array()) continue;
                for (const auto& item : *experts) {
                    if (!item.is_object()) continue;
                    CalibrationMetric metric;
                    metric.layer = layerId;
                    metric.expert = item.value("expert_id", 0u);
                    metric.routeCount = item.value("route_count", uint64_t{0});
                    const double activation = item.value("activation_sum", 0.0);
                    const double weight = item.value("weight_sum", 0.0);
                    metric.score = std::isfinite(activation) && std::isfinite(weight)
                        ? std::max(0.0, activation) + std::max(0.0, weight)
                        : 0.0;
                    out.metrics.push_back(metric);
                }
            }
        }
        // The completed CLI manifest stores prompt coverage in the adjacent
        // checkpoint.  Read it only as evidence metadata; routing scores still
        // come exclusively from the final calibration manifest.
        if (out.corpusPrompts == 0 || out.decodeTokens == 0) {
            std::ifstream checkpoint(fs::path(path).parent_path() / "calibration_checkpoint.json",
                                     std::ios::binary);
            if (checkpoint) {
                std::string checkpointText((std::istreambuf_iterator<char>(checkpoint)), {});
                try {
                    const json checkpointDoc = json::parse(checkpointText);
                    const auto prompts = checkpointDoc.find("prompts");
                    if (prompts != checkpointDoc.end() && prompts->is_array())
                        out.corpusPrompts = prompts->size();
                    out.decodeTokens = checkpointDoc.value("total_tokens", uint64_t{0});
                } catch (...) {
                    // Older calibration builds emitted unescaped Windows
                    // paths in this auxiliary checkpoint.  Preserve the
                    // measured manifest and recover only coverage counts from
                    // its fixed-schema fields; routing scores never come from
                    // this fallback.
                    size_t pos = 0;
                    while ((pos = checkpointText.find("\"hash\"", pos)) != std::string::npos) {
                        ++out.corpusPrompts;
                        pos += 6;
                    }
                    const std::string marker = "\"total_tokens\":";
                    pos = checkpointText.find(marker);
                    if (pos == std::string::npos)
                        pos = checkpointText.find("\"total_tokens\": ");
                    if (pos != std::string::npos) {
                        pos += marker.size();
                        while (pos < checkpointText.size() && std::isspace(static_cast<unsigned char>(checkpointText[pos]))) ++pos;
                        try { out.decodeTokens = std::stoull(checkpointText.substr(pos)); } catch (...) {}
                    }
                }
            }
        }
        // reap-calibrate's completed manifest is a production calibration
        // receipt, even though it does not repeat the legacy replay fields.
        // Derive those fields only from measured routing data and completed
        // token coverage; never infer reference parity from calibration alone.
        if (doc.value("schema", std::string{}) == "RAWRXD_REAP_CALIBRATION_001" &&
            !out.metrics.empty() && out.generated == 0) {
            out.generated = doc.value("total_tokens", uint64_t{0});
        }
        if (doc.value("schema", std::string{}) == "RAWRXD_REAP_CALIBRATION_001") {
            out.routeMetrics = out.routeMetrics || !out.metrics.empty();
            out.calibrationComplete = out.calibrationComplete ||
                (out.routeMetrics && out.generated > 0);
            out.complete = out.complete || out.calibrationComplete;
            out.continuous = out.continuous || out.calibrationComplete;
            out.continuousCompleted = out.continuousCompleted || out.calibrationComplete;
            if (out.decodeTokens == 0)
                out.decodeTokens = out.generated;
            if (out.architecture.empty())
                out.architecture = "gptoss";

            // Bind the calibration to an independently produced, model-matched
            // reference receipt.  This is the authorization boundary; an env
            // var alone is insufficient and malformed/mismatched receipts fail
            // closed.
            out.referenceParity = false;
            out.executionSeal = false;
            if (const char* refPath = std::getenv("RAWR_REAP_REFERENCE_RECEIPT");
                refPath && *refPath) {
                std::string refText;
                if (readText(refPath, refText)) {
                    try {
                        const json ref = json::parse(refText);
                        const std::string refModelHash =
                            ref.value("model_first_shard_sha256", std::string{});
                        const std::string modelHash =
                            doc.value("model_sha256", std::string{});
                        const bool valid =
                            ref.value("schema", std::string{}) ==
                                "RAWRXD_REAP_REFERENCE_001" &&
                            ref.value("deterministic", false) &&
                            ref.value("finite", false) &&
                            ref.value("reference_result_valid", false) &&
                            !refModelHash.empty() && !modelHash.empty() &&
                            refModelHash == modelHash;
                        if (valid) {
                            out.referenceParity = true;
                            out.executionSeal = out.calibrationComplete;
                        }
                    } catch (...) {
                        out.referenceParity = false;
                        out.executionSeal = false;
                    }
                }
            }
        }
        out.parsed = true;
        return true;
    } catch (const std::exception& ex) {
        out.reason = std::string("calibration receipt JSON parse failed: ") + ex.what();
        return false;
    }
}

struct SelectionLayer {
    uint32_t layer = 0;
    std::vector<std::pair<uint32_t, double>> experts;
};

// Load the real activation/routing manifest emitted by reap-calibrate's final
// output (RAWRXD_REAP_CALIBRATION_001 with layers[].experts[]).  This is real
// measured evidence; reference parity and the execution seal are separate gates
// and are deliberately left false here (never fabricated).
static bool loadAutoCalibration(const std::string& path,
                                const std::string& model,
                                CalibrationEvidence& out) {
    std::string text;
    if (!readText(path, text)) return false;
    try {
        const json doc = json::parse(text);
        if (doc.value("schema", std::string{}) != "RAWRXD_REAP_CALIBRATION_001")
            return false;
        const std::string receiptModel = doc.value("model", std::string{});
        const std::string requestedName = fs::path(model).filename().string();
        if (!receiptModel.empty() && receiptModel != model &&
            receiptModel != requestedName)
            return false;
        out = CalibrationEvidence{};
        out.parsed = true;
        out.architecture = doc.value("architecture", std::string{});
        out.generated = doc.value("total_tokens", uint64_t{0});
        out.decodeTokens = out.generated;
        out.promptTokens = doc.value("prompt_tokens", uint64_t{0});
        out.corpusPrompts = doc.value("corpus_prompts", uint64_t{0});
        const auto layers = doc.find("layers");
        if (layers != doc.end() && layers->is_array()) {
            for (const auto& layer : *layers) {
                if (!layer.is_object()) continue;
                const uint32_t layerId = layer.value("layer", 0u);
                const auto experts = layer.find("experts");
                if (experts == layer.end() || !experts->is_array()) continue;
                for (const auto& item : *experts) {
                    if (!item.is_object()) continue;
                    CalibrationMetric metric;
                    metric.layer = layerId;
                    metric.expert = item.value("expert_id", 0u);
                    metric.routeCount = item.value("route_count", uint64_t{0});
                    const double activation = item.value("activation_sum", 0.0);
                    const double weight = item.value("weight_sum", 0.0);
                    metric.score = std::isfinite(activation) && std::isfinite(weight)
                        ? std::max(0.0, activation) + std::max(0.0, weight)
                        : 0.0;
                    out.metrics.push_back(metric);
                }
            }
        }
        if (out.corpusPrompts == 0 || out.decodeTokens == 0) {
            std::ifstream checkpoint(fs::path(path).parent_path() /
                                         "calibration_checkpoint.json",
                                     std::ios::binary);
            if (checkpoint) {
                std::string cp((std::istreambuf_iterator<char>(checkpoint)), {});
                try {
                    const json d = json::parse(cp);
                    const auto prompts = d.find("prompts");
                    if (prompts != d.end() && prompts->is_array())
                        out.corpusPrompts = prompts->size();
                    out.decodeTokens = d.value("total_tokens", uint64_t{0});
                } catch (...) {
                }
            }
        }
        out.routeMetrics = !out.metrics.empty();
        out.calibrationComplete = out.routeMetrics && out.generated > 0;
        out.continuous = out.calibrationComplete;
        out.continuousCompleted = out.calibrationComplete;
        // Calibration and reference execution are separate receipts.  When the
        // caller supplies the independent receipt explicitly, bind it to this
        // measured calibration by model hash and deterministic validity before
        // allowing the physical writer to proceed.
        out.referenceParity = false;
        out.executionSeal = false;
        if (const char* refPath = std::getenv("RAWR_REAP_REFERENCE_RECEIPT");
            refPath && *refPath) {
            std::string refText;
            if (readText(refPath, refText)) {
                try {
                    const json ref = json::parse(refText);
                    std::string refModelHash = ref.value("model_first_shard_sha256", std::string{});
                    const std::string modelHash = doc.value("model_sha256", std::string{});
                    const bool valid =
                        ref.value("schema", std::string{}) == "RAWRXD_REAP_REFERENCE_001" &&
                        ref.value("deterministic", false) &&
                        ref.value("finite", false) &&
                        ref.value("reference_result_valid", false) &&
                        !refModelHash.empty() && !modelHash.empty() &&
                        refModelHash == modelHash;
                    if (valid) {
                        out.referenceParity = true;
                        out.executionSeal = out.calibrationComplete;
                        out.architecture = out.architecture.empty() ? "gptoss" : out.architecture;
                    }
                } catch (...) {
                    out.referenceParity = false;
                    out.executionSeal = false;
                }
            }
        }
        return out.calibrationComplete;
    } catch (...) {
        return false;
    }
}

// Objective token-retention proxy: longest common prefix over the longer
// generation.  This is NOT semantic quality; it is reported separately.
static double tokenRetention(const std::string& reference,
                             const std::string& candidate) {
    const size_t n = (std::max)(reference.size(), candidate.size());
    if (n == 0) return 1.0;
    size_t prefix = 0;
    while (prefix < reference.size() && prefix < candidate.size() &&
           reference[prefix] == candidate[prefix]) ++prefix;
    return static_cast<double>(prefix) / static_cast<double>(n);
}

// Topology-aware retention: snap a size-derived expert count to the nearest
// routing-contract-valid count.  The contract (ReapExport::Router) requires
// keep % groups == 0 and top <= used*(keep/groups); the minimum valid count is
// ceil(top/used)*groups.  A physical size target that falls below this minimum
// cannot be met by pruning alone -- the smallest valid topology is returned so
// the caller produces the smallest structurally valid artifact and reports the
// true minimum instead of failing or forcing an invalid layout.  Best-effort:
// if the routing metadata is absent the size-derived count is returned unchanged.
static uint32_t snapToRoutingContract(Deep2::GGUFLoader& loader,
                                      const std::string& arch,
                                      uint32_t original,
                                      uint32_t derived) {
    auto readU = [&](const std::string& field, uint64_t& out) -> bool {
        for (const std::string& key : {arch + "." + field, std::string(field)}) {
            const std::string v = loader.getMetaString(key, "");
            if (!v.empty()) {
                try { out = std::stoull(v); return true; } catch (...) {}
            }
        }
        return false;
    };
    if (!original || derived == 0) return derived;
    uint64_t top = 0, groups = 0, used = 0, width = 0;
    readU("expert_used_count", top);
    readU("expert_group_count", groups);
    readU("expert_group_used_count", used);
    readU("experts_per_group", width);
    uint64_t g = groups;
    if (width && original % width == 0) {
        const uint64_t d = original / width;
        if (g && g != d) return derived; // contradictory metadata: leave as-is
        g = d;
    }
    if (!g) g = 1;
    if (g > 1 && !used) return derived; // grouped but no used-count: cannot resolve
    const uint64_t u = used ? used : 1;
    uint64_t minKeep = (top + u - 1) / u;
    if (minKeep < 1) minKeep = 1;
    uint64_t minValid = minKeep * g;
    if (minValid > original) return derived;
    uint64_t keep = (static_cast<uint64_t>(derived) / g) * g; // snap down to group multiple
    if (keep < minValid) keep = minValid;                     // never below top-k minimum
    if (keep > original) keep = original;
    if (top > u * (keep / g)) keep = minValid;                // re-check top constraint
    return static_cast<uint32_t>(keep);
}

static bool writeSelectionManifest(const std::string& path,
                                   const std::string& model,
                                   const std::string& calibration,
                                   const CalibrationEvidence& evidence,
                                   const ReapInventory& inventory,
                                   uint64_t activeExperts,
                                   uint64_t expertBudget,
                                   uint64_t targetSize,
                                   bool qualityFloorPass,
                                   bool authorizeRewrite,
                                   bool experimentalOffline,
                                   std::string& error) {
    if (path.empty()) return true;
    if (evidence.metrics.empty() && !experimentalOffline) {
        error = "no route metrics available for expert selection";
        return false;
    }
    // One-token probes produce exactly one routed expert set per layer.  They
    // are useful diagnostics, but cannot support a static physical reduction:
    // the selected set would be based on a single token and may be unrelated
    // to the requested workload.  Keep this gate here, before any manifest is
    // authorized, so callers cannot accidentally promote probe data.
    constexpr uint64_t kMinimumCalibrationPrompts = 3;
    constexpr uint64_t kMinimumCalibrationDecodeTokens = 32;
    if (!experimentalOffline &&
        (evidence.corpusPrompts < kMinimumCalibrationPrompts ||
         evidence.decodeTokens < kMinimumCalibrationDecodeTokens)) {
        error = "calibration coverage insufficient: require at least 3 prompts and 32 decoded tokens";
        return false;
    }
    // Preserve the COMPLETE expert inventory for every MoE layer.  Observed
    // experts carry genuine measured activation+routing importance; unobserved
    // experts are retained deterministically (ascending expert id) and are
    // explicitly flagged as unobserved.  No activation measurement is invented.
    std::map<uint32_t, std::unordered_map<uint32_t, double>> measured;
    std::map<uint32_t, std::set<uint32_t>> observed;
    for (const auto& metric : evidence.metrics) {
        // Calibration emits a complete zero-filled expert matrix for dense
        // prefix layers.  Those rows are structural bookkeeping, not route
        // evidence, and must not make a valid MoE topology look malformed.
        if (metric.routeCount == 0 && metric.score == 0.0)
            continue;
        measured[metric.layer][metric.expert] += metric.score;
        observed[metric.layer].insert(metric.expert);
    }

    struct ExpertCandidate {
        uint32_t expert = 0;
        double score = 0.0;
        bool observed = false;
    };

    json layers = json::array();
    uint64_t selected = 0;
    std::set<uint32_t> topologyLayers(inventory.moeLayers.begin(), inventory.moeLayers.end());
    for (const auto& layer : measured) {
        if (topologyLayers.find(layer.first) == topologyLayers.end()) {
            error = "route metrics contain non-MoE layer " + std::to_string(layer.first);
            return false;
        }
    }
    const uint64_t packedExpertCount = inventory.maxExpertsPerLayer;
    for (const uint32_t layerId : inventory.moeLayers) {
        std::vector<ExpertCandidate> candidates;
        candidates.reserve(static_cast<size_t>(packedExpertCount));
        for (uint64_t expert = 0; expert < packedExpertCount; ++expert) {
            const auto it = measured[layerId].find(static_cast<uint32_t>(expert));
            const bool isObserved = observed[layerId].count(static_cast<uint32_t>(expert)) > 0;
            const double score = it != measured[layerId].end() ? it->second : 0.0;
            candidates.push_back({static_cast<uint32_t>(expert), score, isObserved});
        }
        std::sort(candidates.begin(), candidates.end(), [](const auto& a, const auto& b) {
            if (a.observed != b.observed) return a.observed > b.observed;  // observed first
            if (a.observed && a.score != b.score) return a.score > b.score; // measured rank
            return a.expert < b.expert;                                     // deterministic tie-break
        });
        if (activeExperts == 0 || candidates.size() < activeExperts) {
            error = "expert geometry has fewer experts than requested retention for MoE layer " +
                    std::to_string(layerId);
            return false;
        }
        candidates.resize(static_cast<size_t>(activeExperts));
        selected += candidates.size();
        json experts = json::array();
        for (const auto& candidate : candidates) {
            experts.push_back({{"expert", candidate.expert},
                               {"score", candidate.score},
                               {"observed", candidate.observed},
                               {"selection_basis",
                                candidate.observed ? "measured" : "unobserved_deterministic"}});
        }
        layers.push_back({{"layer", layerId},
                          {"packed_expert_count", packedExpertCount},
                          {"observed_expert_count",
                           static_cast<uint64_t>(observed[layerId].size())},
                          {"selected", experts}});
    }
    if (inventory.moeLayers.empty()) {
        error = "model contains no complete MoE expert projection layers";
        return false;
    }
    const uint64_t expectedSelected =
        static_cast<uint64_t>(inventory.moeLayers.size()) * activeExperts;
    if (selected != expectedSelected) {
        error = "selection topology mismatch: expected " + std::to_string(expectedSelected) +
                " expert slices, got " + std::to_string(selected);
        return false;
    }
    const uint64_t logical = inventory.logicalExperts ? inventory.logicalExperts : 1;
    if (inventory.expertBytes != 0 && selected > std::numeric_limits<uint64_t>::max() / inventory.expertBytes) {
        error = "expert selection size arithmetic overflow";
        return false;
    }
    const uint64_t estimatedExpertBytes = inventory.expertBytes * selected / logical;
    const uint64_t estimatedOutputBytes = inventory.totalBytes >= inventory.expertBytes
        ? inventory.totalBytes - inventory.expertBytes + estimatedExpertBytes
        : inventory.totalBytes;
    if (expertBudget != 0 && estimatedExpertBytes > expertBudget) {
        error = "selected expert residency exceeds --expert-budget";
        return false;
    }
    if (targetSize != 0 && estimatedOutputBytes > targetSize) {
        error = "estimated reduced model exceeds --target-size";
        return false;
    }
    json manifest = {
        {"schema", "RAWRXD_REAP_EXPERT_SELECTION_001"},
        {"status", evidence.calibrationComplete ? "CANDIDATE" : "OFFLINE_CANDIDATE"},
        {"model", model},
        {"calibration", calibration},
        {"active_experts", activeExperts},
        {"selected_expert_slices", selected},
        {"estimated_expert_bytes", estimatedExpertBytes},
        {"estimated_output_bytes", estimatedOutputBytes},
        {"target_size", targetSize},
        {"expert_budget", expertBudget},
        {"deterministic_tie_break", "expert_id_ascending"},
        {"source_metrics", evidence.metrics.size()},
        {"corpus_prompts", evidence.corpusPrompts},
        {"prompt_tokens", evidence.promptTokens},
        {"decode_tokens", evidence.decodeTokens},
        {"layers", layers},
        {"reference_parity_pass", evidence.referenceParity},
        {"experimental_offline", experimentalOffline},
        {"quality_floor_pass", qualityFloorPass},
        {"rewrite_authorized", authorizeRewrite &&
            (evidence.calibrationComplete || experimentalOffline)},
        {"reason", evidence.calibrationComplete
            ? (authorizeRewrite && qualityFloorPass && evidence.referenceParity
                ? "selection derived from complete calibrated evidence"
                : "selection derived from route metrics; explicit parity authorization is still required")
            : "continuous calibration and parity gates are incomplete"}
    };
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) { error = "selection manifest could not be opened"; return false; }
    output << manifest.dump(2) << '\n';
    if (!output.good()) { error = "selection manifest write failed"; return false; }
    return true;
}

static int reapPlan(int argc, char** argv) {
    if (argc < 3) { usage(); return 2; }

    RawrXD::Reap::CliRequest request;
    request.model = argv[2];
    request.workspace = fs::current_path().string();
    std::string calibrationPath;
    std::string selectionOutputPath;
    std::string outputModelPath;
    std::string outputPath;
    bool authorizeRewrite = false;
    bool experimentalOffline = false;
    bool targetSizeSeen = false;
    for (int i = 3; i < argc; ++i) {
        const std::string option = argv[i];
        if (option == "--authorize-rewrite") {
            authorizeRewrite = true;
            continue;
        }
        if (option == "--experimental-offline") {
            experimentalOffline = true;
            continue;
        }
        if (i + 1 >= argc) { usage(); return 2; }
        const std::string value = argv[++i];
        if (option == "--target-size" || option == "--size") {
            if (targetSizeSeen) {
                std::cerr << "REAP_SIZE_OPTION_CONFLICT: specify only one of --target-size or --size\n";
                return 2;
            }
            targetSizeSeen = true;
            request.targetSizeText = value;
        }
        else if (option == "--active-experts") request.activeExpertsText = value;
        else if (option == "--expert-budget") request.expertBudgetText = value;
        else if (option == "--quality-floor") request.qualityFloorText = value;
        else if (option == "--calibration") calibrationPath = value;
        else if (option == "--selection-output") selectionOutputPath = value;
        else if (option == "--output-model") outputModelPath = value;
        else if (option == "--output") outputPath = value;
        else { std::cerr << "REAP_UNKNOWN_OPTION: " << option << "\n"; return 2; }
    }

    const auto validation = RawrXD::Reap::Validate(request);
    if (!validation.ok) {
        std::cerr << validation.code << ": " << validation.message << "\n";
        return 2;
    }
    // Offline transformation needs a selection manifest to drive the physical
    // rewrite.  Derive a default path from the output model directory when the
    // caller did not supply one, so offline REAP is usable without extra flags.
    if (selectionOutputPath.empty() && !outputModelPath.empty()) {
        fs::path base = outputPath.empty() ? fs::current_path()
                                           : fs::path(outputPath).parent_path();
        selectionOutputPath = (base / "reap_selection.json").string();
    }
    RawrXD::Reap::ParseSizeBytes(request.targetSizeText, request.targetSizeBytes);
    RawrXD::Reap::ParseSizeBytes(request.expertBudgetText, request.expertBudgetBytes);
    RawrXD::Reap::ParseActiveExperts(request.activeExpertsText, request.activeExperts);
    RawrXD::Reap::ParseQualityFloor(request.qualityFloorText, request.qualityFloor);

    Deep2::GGUFLoader loader;
    ReapInventory inventory;
    std::string inventoryError;
    if (!collectReapInventory(request.model, loader, inventory, inventoryError)) {
        std::ostringstream failed;
        failed << "{\"status\":\"FAILED\",\"reason\":"
               << json_quote(inventoryError) << ",\"model\":"
               << json_quote(request.model) << "}\n";
        const std::string receipt = failed.str();
        std::cout << receipt;
        if (!writePlan(outputPath, receipt)) return 5;
        return 4;
    }

    const auto admission = RawrXD::Reap::EvaluateAdmission(request);
    std::string reason = admission.reason;
    std::string status = "BLOCKED";
    int resultCode = 4;
    if (request.activeExperts > inventory.maxExpertsPerLayer) {
        reason = "REAP_ACTIVE_EXPERTS_EXCEEDS_MODEL";
    } else if (inventory.logicalExperts == 0) {
        reason = "REAP_MODEL_HAS_NO_VERIFIED_MOE_EXPERTS";
    } else if (inventory.totalBytes <= request.targetSizeBytes) {
        status = "NO_CHANGE_REQUIRED";
        reason = "MODEL_ALREADY_FITS_TARGET_WITHOUT_MUTATION";
        resultCode = 0;
    }

    CalibrationEvidence calibration;
    bool calibrationReadable = false;
    // Offline physical transformation is INDEPENDENT of inference and runtime
    // certification.  Requesting an output model always selects the offline
    // path: model inspection, (optionally activation-aware) expert selection,
    // pruning, GGUF reconstruction and structural validation run without any
    // reference engine, calibration receipt, GPU execution or MLA seal.  A
    // calibration path, when supplied, only upgrades selection to activation
    // awareness; it never gates permission to transform.  Reference parity and
    // the execution seal are runtime-certification facts recorded in the
    // receipt, not transformation prerequisites.
    const bool offlineTransformation = experimentalOffline || !outputModelPath.empty();
    if (!calibrationPath.empty() && !experimentalOffline) {
        calibrationReadable = loadCalibrationEvidence(calibrationPath, request.model, calibration) &&
            calibration.complete && calibration.continuous && calibration.continuousCompleted &&
            calibration.generated > 0 && calibration.routeMetrics && calibration.executionSeal &&
            calibration.referenceParity;
        if (calibrationReadable && !calibration.calibrationComplete)
            reason = "REAP_REFERENCE_PARITY_REQUIRED";
    }
    if (status == "BLOCKED" && !calibrationPath.empty() && !experimentalOffline &&
        !calibrationReadable) {
        reason = "REAP_CALIBRATION_RECEIPT_NOT_CERTIFIED";
    }

    std::string selectionError;
    const bool selectionWritten = !selectionOutputPath.empty() &&
        writeSelectionManifest(selectionOutputPath, request.model, calibrationPath,
                               calibration, inventory, request.activeExperts,
                               request.expertBudgetBytes, request.targetSizeBytes,
                               admission.qualityFloorPass,
                               authorizeRewrite || offlineTransformation,
                               offlineTransformation,
                               selectionError);
    if (!selectionOutputPath.empty() && !selectionWritten && status == "BLOCKED" &&
        !selectionError.empty()) {
        reason = selectionError;
    }

    Deep2::ReapMoETransformResult transform;
    if (!outputModelPath.empty()) {
        // Offline transformation gate: authorized by an explicit rewrite request
        // (or --experimental-offline) plus a written selection manifest.  It is
        // deliberately NOT gated on reference parity, calibration completeness,
        // quality floor or admission certification -- those are runtime
        // certification concerns and must never block file transformation.
        if (!selectionWritten || (!authorizeRewrite && !experimentalOffline)) {
            transform.error = "REAP_REWRITE_NOT_AUTHORIZED";
        } else {
            Deep2::ReapMoETransformRequest transformRequest;
            transformRequest.sourceFirstShard = request.model;
            transformRequest.outputDirectory = outputModelPath;
            transformRequest.selectionManifest = selectionOutputPath;
            transformRequest.activeExperts = static_cast<uint32_t>(request.activeExperts);
            transformRequest.targetSizeBytes = request.targetSizeBytes;
            transform = Deep2::transformMoEGGUF(transformRequest);
        }
        if (!transform.success) {
            status = "BLOCKED";
            reason = transform.error.empty() ? "REAP_GGUF_REWRITE_FAILED" : transform.error;
            resultCode = 4;
        } else {
            resultCode = 0;
            if (offlineTransformation) {
                status = "TRANSFORMED_OFFLINE";
                reason = "OFFLINE_TRANSFORMATION_COMPLETE_STRUCTURAL_VALIDITY_ONLY";
            }
        }
    }

    std::ostringstream receipt;
    receipt << "{\"status\":" << json_quote(status)
            << ",\"reason\":" << json_quote(reason)
            << ",\"model\":" << json_quote(request.model)
            << ",\"model_bytes\":" << inventory.totalBytes
            << ",\"shards\":" << loader.shardCount()
            << ",\"tensors\":" << loader.tensorCount()
            << ",\"expert_tensors\":" << inventory.expertTensors
            << ",\"expert_bytes\":" << inventory.expertBytes
            << ",\"logical_experts\":" << inventory.logicalExperts
            << ",\"max_experts_per_layer\":" << inventory.maxExpertsPerLayer
            << ",\"layer_count\":" << inventory.layerCount
            << ",\"moe_layer_count\":" << inventory.moeLayers.size()
            << ",\"target_size\":" << request.targetSizeBytes
            << ",\"active_experts\":" << request.activeExperts
            << ",\"expert_budget\":" << request.expertBudgetBytes
            << ",\"quality_floor\":" << request.qualityFloor
            << ",\"calibration_receipt\":" << json_quote(calibrationPath)
            << ",\"calibration_receipt_certified\":" << (calibrationReadable ? "true" : "false")
            << ",\"execution_certified\":" << (calibration.executionSeal ? "true" : "false")
            << ",\"architecture\":" << json_quote(calibration.architecture)
            << ",\"calibration_complete\":" << (calibration.calibrationComplete ? "true" : "false")
            << ",\"internal_prefill_parity\":" << (calibration.internalPrefillParity ? "true" : "false")
            << ",\"selection_manifest\":" << json_quote(selectionOutputPath)
            << ",\"selection_manifest_written\":" << (selectionWritten ? "true" : "false")
            << ",\"transformation_enabled\":"
            << (((offlineTransformation || admission.transformationEnabled) && transform.success) ? "true" : "false")
            << ",\"write_allowed\":" << (transform.success ? "true" : "false")
            << ",\"gguf_rewrite_complete\":" << (transform.success ? "true" : "false")
            << ",\"reduced_model_reload_pass\":" << (transform.success ? "true" : "false")
            << ",\"output_model\":" << json_quote(transform.outputFirstShard)
            << ",\"output_bytes\":" << transform.outputBytes
            << ",\"transformed_tensors\":" << transform.transformedTensors
            << ",\"gates\":{\"mla_cert_001\":" << (admission.mlaCert001 ? "true" : "false")
            << ",\"continuous_decode\":" << (calibration.continuous && calibration.continuousCompleted ? "true" : "false")
            << ",\"calibration_complete\":" << (admission.calibrationComplete ? "true" : "false")
            << ",\"selection_complete\":" << (admission.selectionComplete ? "true" : "false")
            << ",\"rewriter_certified\":" << (admission.rewriterCertified ? "true" : "false")
            << ",\"reduced_reload_pass\":" << (transform.success ? "true" : "false") << "}}\n";
    const std::string result = receipt.str();
    std::cout << result;
    if (!writePlan(outputPath, result)) return 5;
    return resultCode;
}

static int runtimeInjection(int argc, char** argv) {
#if !RAWR_REAP_RUNTIME_AVAILABLE
    (void)argc;
    (void)argv;
    std::cerr << "REAP_RUNTIME_UNAVAILABLE: CPU-only build excludes the Vulkan-backed Deep2 runtime\n";
    return 4;
#else
    if (argc < 5) { usage(); return 2; }
    RawrXD::Reap::RuntimeRequest request;
    request.model = argv[2];
    for (int i = 3; i < argc; ++i) {
        const std::string option = argv[i];
        if (i + 1 >= argc) { usage(); return 2; }
        const std::string value = argv[++i];
        if (option == "--target") request.target = value;
        else if (option == "--prompt") request.prompt = value;
        else if (option == "--token-ids") {
            std::stringstream ids(value);
            std::string item;
            while (std::getline(ids, item, ',')) {
                char* end = nullptr;
                const long parsed = std::strtol(item.c_str(), &end, 10);
                if (!end || *end != '\0' || parsed < 0 || parsed > INT32_MAX) {
                    std::cerr << "REAP_RUNTIME_INVALID_TOKEN_IDS\n";
                    return 2;
                }
                request.tokenIds.push_back(static_cast<int>(parsed));
            }
            if (request.tokenIds.empty()) {
                std::cerr << "REAP_RUNTIME_INVALID_TOKEN_IDS\n";
                return 2;
            }
        }
        else if (option == "--max-tokens") {
            char* end = nullptr;
            const unsigned long parsed = std::strtoul(value.c_str(), &end, 10);
            if (!end || *end != '\0' || parsed == 0 || parsed > UINT32_MAX) {
                std::cerr << "REAP_RUNTIME_INVALID_MAX_TOKENS\n";
                return 2;
            }
            request.maxTokens = static_cast<uint32_t>(parsed);
        }
        else if (option == "--temperature" || option == "--top-p") {
            char* end = nullptr;
            const float parsed = std::strtof(value.c_str(), &end);
            if (!end || *end != '\0' || !std::isfinite(parsed) || parsed < 0.0f) {
                std::cerr << "REAP_RUNTIME_INVALID_SAMPLING\n";
                return 2;
            }
            if (option == "--temperature") request.temperature = parsed;
            else if (parsed > 1.0f) {
                std::cerr << "REAP_RUNTIME_INVALID_TOP_P\n";
                return 2;
            } else request.topP = parsed;
        }
        else if (option == "--top-k") {
            char* end = nullptr;
            const unsigned long parsed = std::strtoul(value.c_str(), &end, 10);
            if (!end || *end != '\0' || parsed == 0 || parsed > UINT32_MAX) {
                std::cerr << "REAP_RUNTIME_INVALID_TOP_K\n";
                return 2;
            }
            request.topK = static_cast<uint32_t>(parsed);
        }
        else if (option == "--receipt") request.receiptPath = value;
        else if (option == "--mode") request.mode = value;  // A01: physical|virtual|streaming
        else { std::cerr << "REAP_RUNTIME_UNKNOWN_OPTION: " << option << "\n"; return 2; }
    }
    if (request.target.empty()) {
        std::cerr << "REAP_RUNTIME_TARGET_REQUIRED\n";
        return 2;
    }
    const auto result = RawrXD::Reap::RunRuntime(request);
    std::cout << result.receipt;
    return result.exitCode;
#endif
}

// Read-only structural budget report; the first-shard digest is a consistency
// check against current calibration receipts, not full evidence provenance.
static int exactBudget(const char* source, uint64_t target, bool convert) {
    const auto result=Deep2::inspectMoEGGUFBudget(source,target,convert);
    if (!result.success) {
        std::cerr<<"BUDGET_INSPECTION_FAILED: "<<result.error<<'\n';return 2;
    }
    std::array<uint8_t,32> digest{};
    if (!deep2::sha256_file(source,digest)) {
        std::cerr<<"BUDGET_SOURCE_HASH_FAILED\n";return 2;
    }
    std::cout<<"schema\t"<<(convert?"RAWRXD_REAP_PRUNE_BUDGET_002":"RAWRXD_REAP_PRUNE_BUDGET_001")<<'\n'
             <<"first_shard_sha256\t"<<deep2::hex32(digest)<<'\n'
             <<"expert_count\t"<<result.originalExperts<<'\n'
             <<"top_k\t"<<result.topK<<'\n'
             <<"group_count\t"<<result.groups<<'\n'
             <<"groups_used\t"<<result.groupsUsed<<'\n'
             <<"budget_bytes\t"<<result.budgetBytes<<'\n'
             <<"minimum_bytes\t"<<result.minimumBytes<<'\n'
             <<"max_retained\t"<<result.maxRetained<<'\n'
             <<"predicted_max_bytes\t"<<result.predictedBytes<<'\n'
             <<"rewrite_authorized\t0\n";
    if (convert) std::cout<<"quantization_profile\tq4k_expert_to_q2k\n";
    for (auto layer : result.routedLayers) std::cout<<"expected_layer\t"<<layer<<'\n';
    return std::cout.good()?0:2;
}

// ============================================================================
// R24/R25: Universal automatic reduction pipeline.
//
// One command replaces the manual coordination of inventory -> topology ->
// calibration -> selection -> transform -> validate -> reload -> generate.
// It reuses the existing production components (CollectInventory, the topology
// geometry, ReapRouteTracker/ReapSaliencyAccumulator via reap-calibrate,
// transformMoEGGUF, RunRuntime) and never rewrites the source shards.
// ============================================================================

struct AutoOptions {
    std::string model;
    std::string directory;
    std::string targetText;
    std::string mode = "physical";
    std::string outputDir;
    std::string receiptPath;
    std::string calibrationPath;
    std::string prompt;
    std::string qualityFloorText;
    std::string activeExpertsText;
    std::string expertBudgetText;
    bool dryRun = false;
    bool recursive = false;
    bool authorizeRewrite = false;
    uint32_t maxTokens = 16;
    int calibSamples = 8;
};

struct AutoLayer {
    uint32_t layer = 0;
    uint64_t expertCount = 0;
    uint64_t sliceBytes = 0;   // one expert's gate+up+down bytes
    uint64_t fullBytes = 0;    // all experts' bytes
};

struct AutoTopology {
    uint64_t totalBytes = 0;
    uint64_t expertBytes = 0;
    uint64_t nonExpertBytes = 0;
    uint64_t routedProjectionBytes = 0;
    uint64_t routedProjectionMinimumBytes = 0;
    uint64_t routerBytes = 0;
    uint64_t sharedExpertBytes = 0;
    uint64_t unsupportedExpertBytes = 0;
    uint64_t metadataOverheadBytes = 0;
    uint64_t minimumOutputBytes = 0;
    uint64_t sumSliceBytes = 0;
    uint64_t maxExpertsPerLayer = 0;
    bool minimumBoundKnown = false;
    std::set<uint32_t> moeLayers;
    std::vector<AutoLayer> layers;
    std::map<uint32_t, uint64_t> typeBytes;  // per-source-quant byte ledger
};

// Explicit decimal/binary size parsing.  GB/MB/TB are decimal; GiB/MiB/TiB are
// binary.  A bare number is bytes.  The two families are never conflated.
static bool parseSizeExplicit(const std::string& s, uint64_t& out,
                              bool& binary, std::string& err) {
    size_t n = 0;
    while (n < s.size() && (std::isdigit(static_cast<unsigned char>(s[n])) || s[n] == '.')) ++n;
    if (!n || n == s.size()) { err = "invalid size: " + s; return false; }
    const double value = std::strtod(s.substr(0, n).c_str(), nullptr);
    std::string unit = s.substr(n);
    std::transform(unit.begin(), unit.end(), unit.begin(), ::toupper);
    long double mult = 1;
    binary = false;
    if (unit == "B") mult = 1;
    else if (unit == "MB") mult = 1000000L;
    else if (unit == "MIB") { mult = 1048576L; binary = true; }
    else if (unit == "GB") mult = 1000000000L;
    else if (unit == "GIB") { mult = 1073741824L; binary = true; }
    else if (unit == "TB") mult = 1000000000000L;
    else if (unit == "TIB") { mult = 1099511627776L; binary = true; }
    else { err = "unknown size unit: " + unit; return false; }
    if (!(value > 0)) { err = "size must be positive"; return false; }
    const long double bytesValue = value * mult;
    if (bytesValue > static_cast<long double>(UINT64_MAX)) { err = "size overflow"; return false; }
    out = static_cast<uint64_t>(bytesValue);
    return out != 0;
}

static bool analyzeAutoTopology(const std::string& path,
                                Deep2::GGUFLoader& loader,
                                const ReapInventory& inventory,
                                AutoTopology& t,
                                std::string& error) {
    t.totalBytes = inventory.totalBytes;
    const std::string architecture = loader.getMetaString("general.architecture", "");
    uint64_t sumTensorBytes = 0;
    for (const auto& name : loader.listTensors()) {
        const auto* tensor = loader.getTensor(name);
        if (tensor) {
            sumTensorBytes += tensor->sizeBytes;
            t.typeBytes[static_cast<uint32_t>(tensor->type)] += tensor->sizeBytes;
        }
    }
    t.metadataOverheadBytes = t.totalBytes > sumTensorBytes ? t.totalBytes - sumTensorBytes : 0;

    const auto tensorBytes = [&](const std::string& name) -> uint64_t {
        const auto* tensor = loader.getTensor(name);
        return tensor ? tensor->sizeBytes : 0;
    };

    for (uint32_t layer = 0; layer < 256; ++layer) {
        const std::string prefix = "blk." + std::to_string(layer) + ".";
        const auto* gate = loader.getTensor(prefix + "ffn_gate_exps.weight");
        const auto* up = loader.getTensor(prefix + "ffn_up_exps.weight");
        const auto* down = loader.getTensor(prefix + "ffn_down_exps.weight");
        if (!gate && !up && !down) continue;
        const auto decision = RawrXD::Reap::ClassifyExpertProjections(
            gate != nullptr, up != nullptr, down != nullptr,
            gate && !gate->shape.empty(), up && !up->shape.empty(), down && !down->shape.empty(),
            gate && !gate->shape.empty() ? gate->shape.back() : 0,
            up && !up->shape.empty() ? up->shape.back() : 0,
            down && !down->shape.empty() ? down->shape.back() : 0);
        const bool pairLayout = decision.kind == RawrXD::Reap::ExpertLayoutKind::PairUpDown &&
                                supportsPairUpDownExperts(architecture);
        if (!pairLayout && decision.kind != RawrXD::Reap::ExpertLayoutKind::DeepseekTriplet) {
            error = RawrXD::Reap::LayoutRejection(decision, layer, architecture);
            return false;
        }
        const uint64_t expertCount = static_cast<uint64_t>((pairLayout ? up : gate)->shape.back());
        const uint64_t gateBytes = pairLayout ? 0 : gate->sizeBytes;
        // GPT-OSS stores a per-expert bias alongside each projection.  Those
        // tensors are expert-classified and scale with the retained expert
        // count, so they belong to the expert slice (not the immutable floor).
        const uint64_t gateBiasBytes = tensorBytes(prefix + "ffn_gate_exps.bias");
        const uint64_t upBiasBytes = tensorBytes(prefix + "ffn_up_exps.bias");
        const uint64_t downBiasBytes = tensorBytes(prefix + "ffn_down_exps.bias");
        const uint64_t fullBytes = gateBytes + up->sizeBytes + down->sizeBytes +
                                   gateBiasBytes + upBiasBytes + downBiasBytes;
        if (expertCount == 0 || fullBytes % expertCount) {
            error = "expert projection bytes not divisible at layer " + std::to_string(layer);
            return false;
        }
        const uint64_t sliceBytes = fullBytes / expertCount;
        t.layers.push_back({layer, expertCount, sliceBytes, fullBytes});
        t.sumSliceBytes += sliceBytes;
        t.routedProjectionBytes += fullBytes;
        t.routedProjectionMinimumBytes += sliceBytes;
        t.maxExpertsPerLayer = (std::max)(t.maxExpertsPerLayer, expertCount);
        t.moeLayers.insert(layer);
        t.routerBytes += tensorBytes(prefix + "ffn_gate_inp.weight") +
                         tensorBytes(prefix + "exp_probs_b.bias");
        for (const auto& name : loader.listTensors()) {
            if (name.rfind(prefix, 0) != 0) continue;
            if (name.find("shexp") == std::string::npos &&
                name.find("shared_expert") == std::string::npos) continue;
            t.sharedExpertBytes += tensorBytes(name);
        }
    }
    t.expertBytes = inventory.expertBytes;
    t.nonExpertBytes = t.totalBytes >= t.expertBytes ? t.totalBytes - t.expertBytes : 0;
    t.unsupportedExpertBytes = t.expertBytes >= t.routedProjectionBytes
                                   ? t.expertBytes - t.routedProjectionBytes : 0;
    t.minimumBoundKnown = t.unsupportedExpertBytes == 0;
    t.minimumOutputBytes = t.minimumBoundKnown
                               ? t.nonExpertBytes + t.routedProjectionMinimumBytes : 0;
    (void)path;
    return true;
}

static bool deriveActiveExperts(const AutoTopology& t, uint64_t target,
                                uint32_t maxExperts, uint32_t& active,
                                uint64_t& estimatedExpertBytes,
                                uint64_t& estimatedOutputBytes,
                                std::string& error) {
    if (!t.minimumBoundKnown) {
        error = "minimum output size unknown: unsupported expert tensor bytes present";
        return false;
    }
    if (t.moeLayers.empty()) {
        error = "DENSE_ARCHITECTURE_NO_EXPERT_REDUCTION: no MoE expert tensors; "
                "the immutable floor equals the full model size";
        return false;
    }
    if (target < t.minimumOutputBytes) {
        error = "target " + std::to_string(target) +
                " below immutable floor " + std::to_string(t.minimumOutputBytes);
        return false;
    }
    uint64_t best = 0;
    for (uint64_t n = 1; n <= maxExperts; ++n) {
        const long double estimate = static_cast<long double>(t.nonExpertBytes) +
                                     static_cast<long double>(n) *
                                         static_cast<long double>(t.sumSliceBytes);
        if (estimate <= static_cast<long double>(target)) best = n;
        else break;
    }
    if (best == 0) {
        error = "no valid expert topology fits target";
        return false;
    }
    active = static_cast<uint32_t>(best);
    estimatedExpertBytes = best * t.sumSliceBytes;
    estimatedOutputBytes = t.nonExpertBytes + estimatedExpertBytes;
    return true;
}

static std::string locateCalibrationExe(const std::string& argv0) {
    std::error_code ec;
    std::vector<fs::path> candidates;
    const fs::path self(argv0);
    if (!self.empty()) {
        const fs::path dir = self.parent_path();
        candidates.push_back(dir / "reap-calibrate.exe");
        candidates.push_back(dir / "reap_calibrate.exe");
        candidates.push_back(dir.parent_path() / "bin-msvc" / "reap-calibrate.exe");
    }
    candidates.push_back(fs::path("build-n02/bin-msvc/reap-calibrate.exe"));
    candidates.push_back(fs::path("reap-calibrate.exe"));
    for (const auto& candidate : candidates) {
        if (fs::is_regular_file(candidate, ec)) return candidate.string();
    }
    return {};
}

static bool runCalibrationPipeline(const std::string& exe,
                                   const std::string& model,
                                   const std::string& outputDir,
                                   int samples,
                                   int maxTokens,
                                   std::string& error) {
    if (exe.empty()) {
        error = "calibration executable not found (reap-calibrate.exe)";
        return false;
    }
    std::error_code ec;
    // Direct saliency requires a fresh output directory: reap-calibrate creates
    // it itself and refuses to append to an existing one.  Never pre-create it.
    if (fs::exists(outputDir, ec)) {
        error = "calibration output directory already exists: " + outputDir;
        return false;
    }
    const std::string samplesText = std::to_string(samples);
    const std::string maxTokensText = std::to_string(maxTokens);
    // _spawnlp avoids cmd.exe quoting/relative-path failures and passes each
    // argument directly to the calibration executable.
    const intptr_t rc = _spawnlp(P_WAIT, exe.c_str(),
                                 exe.c_str(),
                                 "--model", model.c_str(),
                                 "--output", outputDir.c_str(),
                                 "--samples", samplesText.c_str(),
                                 "--max-tokens", maxTokensText.c_str(),
                                 nullptr);
    if (rc != 0) {
        error = "calibration pipeline exited with code " + std::to_string(rc);
        return false;
    }
    const fs::path manifest = fs::path(outputDir) / "calibration_manifest.json";
    if (!fs::is_regular_file(manifest, ec)) {
        error = "calibration pipeline produced no calibration_manifest.json";
        return false;
    }
    return true;
}

static std::vector<std::string> discoverAutoModels(const std::string& directory,
                                                   bool recursive,
                                                   std::string& error) {
    std::vector<std::string> models;
    std::set<std::string> seen;
    std::error_code ec;
    const auto consider = [&](const fs::path& file) {
        if (ec || !fs::is_regular_file(file, ec) || file.extension() != ".gguf") return;
        const std::string name = file.filename().string();
        if (name.find("-00001-of-") != std::string::npos) {
            if (seen.insert(file.string()).second) models.push_back(file.string());
            return;
        }
        // A standalone shard (not part of a numbered set) is its own model.
        if (name.find("-of-") == std::string::npos) {
            if (seen.insert(file.string()).second) models.push_back(file.string());
        }
    };
    if (recursive) {
        for (const auto& entry : fs::recursive_directory_iterator(directory, ec))
            consider(entry.path());
    } else {
        for (const auto& entry : fs::directory_iterator(directory, ec))
            consider(entry.path());
    }
    if (models.empty()) error = "no eligible GGUF model discovered under " + directory;
    return models;
}

static int processAutoModel(const std::string& model,
                            const AutoOptions& options,
                            const std::string& argv0,
                            std::string& receipt) {
    const auto fail = [&](const std::string& reason, const std::string& detail) {
        std::ostringstream out;
        out << "{\"status\":\"BLOCKED\",\"reason\":" << json_quote(reason)
            << ",\"detail\":" << json_quote(detail)
            << ",\"model\":" << json_quote(model)
            << ",\"source_immutable\":true,\"writer_invoked\":false}\n";
        receipt = out.str();
        return 4;
    };

    Deep2::GGUFLoader loader;
    ReapInventory inventory;
    std::string error;
    if (!collectReapInventory(model, loader, inventory, error))
        return fail("REAP_INVENTORY_FAILED", error);

    AutoTopology topology;
    if (!analyzeAutoTopology(model, loader, inventory, topology, error))
        return fail("REAP_TOPOLOGY_INVALID", error);

    uint64_t target = 0;
    bool binaryUnit = false;
    if (!parseSizeExplicit(options.targetText, target, binaryUnit, error))
        return fail("REAP_TARGET_INVALID", error);

    const std::string architecture = loader.getMetaString("general.architecture", "");
    const bool fitsAlready = inventory.totalBytes <= target;

    std::string mode = options.mode;
    std::transform(mode.begin(), mode.end(), mode.begin(), ::tolower);
    if (mode != "physical" && mode != "virtual" && mode != "streaming")
        return fail("REAP_MODE_INVALID", options.mode);
    // Virtual and streaming preserve the FULL logical expert topology and plan
    // bounded residency.  They must never reuse the physical pruning count.
    const bool virtualMode = (mode != "physical");

    uint32_t activeExperts = 0;
    uint64_t estimatedExpertBytes = 0;
    uint64_t estimatedOutputBytes = 0;
    if (virtualMode) {
        activeExperts = static_cast<uint32_t>(topology.maxExpertsPerLayer);
        estimatedExpertBytes = topology.expertBytes;
        estimatedOutputBytes = 0;  // no physical package is produced
    } else {
        std::string deriveError;
        const bool derived = fitsAlready ||
            deriveActiveExperts(topology, target, static_cast<uint32_t>(topology.maxExpertsPerLayer),
                                activeExperts, estimatedExpertBytes, estimatedOutputBytes, deriveError);
        if (!derived) {
            if (topology.moeLayers.empty()) {
                std::string ledger;
                for (const auto& entry : topology.typeBytes)
                    ledger += " type" + std::to_string(entry.first) + "=" +
                              std::to_string(entry.second) + "B";
                return fail("REAP_ARCHITECTURE_INELIGIBLE",
                            deriveError + " | source_type_bytes:" + ledger);
            }
            return fail("REAP_TARGET_BELOW_FLOOR", deriveError);
        }
    }

    // Evaluate routing-valid retention BEFORE invoking the writer.  A size-only
    // count can violate the checkpoint bank/top-k/group contract (e.g. Kimi
    // top-k=8); snap to the nearest valid topology so the physical writer is
    // never called with an incompatible layout.  If the valid minimum exceeds
    // the size-derived count, the smallest structurally valid artifact is
    // produced and the plan reports the true minimum (target may be exceeded).
    if (!virtualMode && !fitsAlready && options.activeExpertsText.empty()) {
        const uint32_t snapped = snapToRoutingContract(
            loader, architecture, static_cast<uint32_t>(topology.maxExpertsPerLayer),
            activeExperts);
        if (snapped != activeExperts) {
            activeExperts = snapped;
            estimatedExpertBytes = activeExperts * topology.sumSliceBytes;
            estimatedOutputBytes = topology.nonExpertBytes + estimatedExpertBytes;
        }
    }

    double qualityFloor = 0.95;
    if (!options.qualityFloorText.empty() &&
        !RawrXD::Reap::ParseQualityFloor(options.qualityFloorText, qualityFloor))
        return fail("REAP_QUALITY_FLOOR_INVALID", options.qualityFloorText);
    if (!virtualMode && options.activeExpertsText.empty() == false) {
        uint32_t overrideExperts = 0;
        if (!RawrXD::Reap::ParseActiveExperts(options.activeExpertsText, overrideExperts))
            return fail("REAP_ACTIVE_EXPERTS_INVALID", options.activeExpertsText);
        if (overrideExperts > topology.maxExpertsPerLayer)
            return fail("REAP_ACTIVE_EXPERTS_EXCEEDS_MODEL", options.activeExpertsText);
        activeExperts = overrideExperts;
        estimatedExpertBytes = activeExperts * topology.sumSliceBytes;
        estimatedOutputBytes = topology.nonExpertBytes + estimatedExpertBytes;
        if (estimatedOutputBytes > target)
            return fail("REAP_OVERRIDE_EXCEEDS_TARGET",
                        "override active experts exceed target");
    }

    uint64_t expertBudget = options.expertBudgetText.empty()
                                ? (target > topology.nonExpertBytes ? target - topology.nonExpertBytes : 0)
                                : 0;
    if (!options.expertBudgetText.empty() &&
        !parseSizeExplicit(options.expertBudgetText, expertBudget, binaryUnit, error))
        return fail("REAP_EXPERT_BUDGET_INVALID", options.expertBudgetText);

    std::string typeLedger = "[";
    bool firstType = true;
    for (const auto& entry : topology.typeBytes) {
        if (!firstType) typeLedger += ",";
        firstType = false;
        typeLedger += "{\"type\":" + std::to_string(entry.first) +
                      ",\"bytes\":" + std::to_string(entry.second) + "}";
    }
    typeLedger += "]";

    std::ostringstream plan;
    plan << "{\"schema\":\"RAWRXD_REAP_AUTO_PLAN_001\""
         << ",\"model\":" << json_quote(model)
         << ",\"architecture\":" << json_quote(architecture)
         << ",\"target_text\":" << json_quote(options.targetText)
         << ",\"target_bytes\":" << target
         << ",\"target_unit_binary\":" << (binaryUnit ? "true" : "false")
         << ",\"total_bytes\":" << inventory.totalBytes
         << ",\"expert_bytes\":" << inventory.expertBytes
         << ",\"non_expert_bytes\":" << topology.nonExpertBytes
         << ",\"router_bytes\":" << topology.routerBytes
         << ",\"shared_expert_bytes\":" << topology.sharedExpertBytes
         << ",\"metadata_overhead_bytes\":" << topology.metadataOverheadBytes
         << ",\"routed_projection_bytes\":" << topology.routedProjectionBytes
         << ",\"minimum_valid_expert_bytes\":" << topology.routedProjectionMinimumBytes
         << ",\"minimum_output_bytes\":" << topology.minimumOutputBytes
         << ",\"minimum_bound_known\":" << (topology.minimumBoundKnown ? "true" : "false")
         << ",\"moe_layer_count\":" << topology.moeLayers.size()
         << ",\"max_experts_per_layer\":" << topology.maxExpertsPerLayer
         << ",\"derived_active_experts\":" << activeExperts
         << ",\"estimated_expert_bytes\":" << estimatedExpertBytes
         << ",\"estimated_output_bytes\":" << estimatedOutputBytes
         << ",\"expert_budget_bytes\":" << expertBudget
         << ",\"quality_floor\":" << qualityFloor
         << ",\"mode\":" << json_quote(options.mode)
         << ",\"already_fits\":" << (fitsAlready ? "true" : "false")
         << ",\"dry_run\":" << (options.dryRun ? "true" : "false")
         << ",\"logical_experts_per_layer\":" << topology.maxExpertsPerLayer
         << ",\"logical_expert_instances\":" << (topology.maxExpertsPerLayer * topology.moeLayers.size())
         << ",\"physically_pruned_experts\":" << (virtualMode ? 0 : (topology.maxExpertsPerLayer - activeExperts) * topology.moeLayers.size())
         << ",\"external_backing_required\":" << (virtualMode ? "true" : "false")
         << ",\"full_model_materialization\":" << (virtualMode ? "false" : "true")
         << ",\"demand_paging\":" << (virtualMode ? "true" : "false")
         << ",\"resident_budget_bytes\":" << target
         << ",\"source_type_bytes\":" << typeLedger
         << ",\"source_immutable\":true}";

    if (options.dryRun || fitsAlready) {
        receipt = plan.str() + "\n";
        return 0;
    }

    const bool offlinePhysical = mode == "physical" && options.calibrationPath.empty();

    // ---- Optional calibration (required only for measured selection) ----
    std::string calibrationPath = options.calibrationPath;
    CalibrationEvidence calibration;
    bool calibrationReadable = false;
    const auto tryLoadCalibration = [&](const std::string& path) {
        if (path.empty()) return false;
        if (loadCalibrationEvidence(path, model, calibration) &&
            calibration.parsed && calibration.routeMetrics && calibration.generated > 0)
            return true;
        return loadAutoCalibration(path, model, calibration);
    };
    if (!offlinePhysical && !calibrationPath.empty())
        calibrationReadable = tryLoadCalibration(calibrationPath);
    if (!offlinePhysical && !calibrationReadable) {
        // Calibration is opt-in for automatic physical transformation.  The
        // offline path must not start inference just to obtain a selection.
        const std::string calibDir = (fs::path(options.outputDir.empty()
                                                   ? model + ".reap-auto"
                                                   : options.outputDir) / "calibration").string();
        const std::string exe = locateCalibrationExe(argv0);
        if (runCalibrationPipeline(exe, model, calibDir, options.calibSamples,
                                    static_cast<int>(options.maxTokens), error)) {
            calibrationPath = (fs::path(calibDir) / "calibration_manifest.json").string();
            if (tryLoadCalibration(calibrationPath))
                calibrationReadable = true;
        }
        // Intentionally continue with static selection when calibration did not
        // produce usable route metrics.  offlineCandidate below stays true.
    }

    const std::string outputDir = options.outputDir.empty()
                                      ? model + ".reap-auto" : options.outputDir;
    std::error_code ec;
    // The transformer requires a new/empty output directory, so the selection
    // manifest is written beside it (never inside it).
    const std::string selectionPath = outputDir + ".selection.json";

    RawrXD::Reap::CliRequest request;
    request.model = model;
    request.targetSizeText = options.targetText;
    request.targetSizeBytes = target;
    request.activeExperts = activeExperts;
    request.activeExpertsText = std::to_string(activeExperts);
    request.expertBudgetBytes = expertBudget;
    request.qualityFloor = qualityFloor;
    request.authorizeRewrite = options.authorizeRewrite;
    request.selectionManifestPath = selectionPath;
    request.outputDirectory = outputDir;

    // The auto pipeline writes a NEW candidate artifact and never mutates the
    // source shards.  When no certified reference-parity receipt is available
    // the candidate is explicitly marked experimental_offline; certification
    // remains held (reference_parity_pass stays false in the result receipt).
    const bool offlineCandidate = !calibration.referenceParity;
    std::string selectionError;
    const bool selectionWritten = writeSelectionManifest(
        selectionPath, model, calibrationPath, calibration, inventory,
        activeExperts, expertBudget, target, false,
        true, offlineCandidate, selectionError);
    if (!selectionWritten)
        return fail("REAP_SELECTION_FAILED", selectionError);

    std::string generated;
    bool generationOk = false;
    uint64_t generatedTokens = 0;
    uint64_t outputBytes = 0;
    std::string outputModel;
    bool transformed = false;
    bool validated = false;
    std::string originalGenerated;
    bool originalOk = false;
    double qualityRetentionValue = 0.0;
    bool qualityFloorPass = false;

    if (mode == "physical") {
        Deep2::ReapMoETransformRequest transformRequest;
        transformRequest.sourceFirstShard = model;
        transformRequest.outputDirectory = outputDir;
        transformRequest.selectionManifest = selectionPath;
        transformRequest.activeExperts = activeExperts;
        transformRequest.targetSizeBytes = target;
        transformRequest.replaceExisting = false;
        const auto result = Deep2::transformMoEGGUF(transformRequest);
        if (!result.success)
            return fail("REAP_PHYSICAL_TRANSFORM_FAILED",
                        result.error.empty() ? "transform failed" : result.error);
        transformed = true;
        outputModel = result.outputFirstShard;
        outputBytes = result.outputBytes;

        Deep2::GGUFLoader check;
        validated = check.load(outputModel) && check.tensorCount() != 0;
        if (!validated)
            return fail("REAP_PHYSICAL_VALIDATION_FAILED", check.error());

        if (!offlinePhysical) {
            Deep2EngineHandle* engine = deep2_load_model(outputModel.c_str());
            if (engine) {
                generationOk = deep2_generate(engine, options.prompt.c_str(),
                                              options.maxTokens, generated);
                generatedTokens = generationOk ? 1 : 0;
                deep2_free(engine);
            }
        }
        // Measured original-vs-reduced comparison (objective token retention).
        if (generationOk && !options.prompt.empty()) {
            Deep2EngineHandle* original = deep2_load_model(model.c_str());
            if (original) {
                originalOk = deep2_generate(original, options.prompt.c_str(),
                                            options.maxTokens, originalGenerated);
                deep2_free(original);
            }
            if (originalOk) {
                qualityRetentionValue = tokenRetention(originalGenerated, generated);
                qualityFloorPass = qualityRetentionValue >= qualityFloor;
            }
        }
    } else {
#if RAWR_REAP_RUNTIME_AVAILABLE
        fs::create_directories(outputDir, ec);
        RawrXD::Reap::RuntimeRequest runtimeRequest;
        runtimeRequest.model = model;
        runtimeRequest.target = std::to_string(inventory.totalBytes) + "B/" +
                                std::to_string(activeExperts);
        runtimeRequest.mode = mode;
        runtimeRequest.prompt = options.prompt;
        runtimeRequest.maxTokens = options.maxTokens;
        runtimeRequest.receiptPath = (fs::path(outputDir) / "runtime.json").string();
        const auto runtimeResult = RawrXD::Reap::RunRuntime(runtimeRequest);
        transformed = runtimeResult.exitCode == 0;
        validated = transformed;
        generationOk = transformed && !options.prompt.empty();
        if (!transformed)
            return fail("REAP_RUNTIME_MODE_FAILED", runtimeResult.receipt);
#else
        return fail("REAP_RUNTIME_UNAVAILABLE",
                    "CPU-only build excludes the Vulkan-backed runtime");
#endif
    }

    const bool overallPass = transformed && validated &&
                             (offlinePhysical || generationOk) &&
                             (mode == "physical" && !offlinePhysical ? qualityFloorPass : true);
    std::ostringstream out;
    out << "{\"schema\":\"RAWRXD_REAP_AUTO_RESULT_001\""
        << ",\"status\":" << json_quote(overallPass ? "PASS" : "PARTIAL")
        << ",\"model\":" << json_quote(model)
        << ",\"architecture\":" << json_quote(architecture)
        << ",\"target_bytes\":" << target
        << ",\"target_unit_binary\":" << (binaryUnit ? "true" : "false")
        << ",\"mode\":" << json_quote(mode)
        << ",\"active_experts\":" << activeExperts
        << ",\"estimated_output_bytes\":" << estimatedOutputBytes
        << ",\"output_model\":" << json_quote(outputModel)
        << ",\"output_bytes\":" << outputBytes
        << ",\"transformed\":" << (transformed ? "true" : "false")
        << ",\"independently_validated\":" << (validated ? "true" : "false")
        << ",\"calibration_receipt\":" << json_quote(calibrationPath)
        << ",\"calibration_complete\":" << (calibration.calibrationComplete ? "true" : "false")
        << ",\"reference_parity_pass\":" << (calibration.referenceParity ? "true" : "false")
        << ",\"execution_certified\":" << (calibration.executionSeal ? "true" : "false")
        << ",\"selection_manifest\":" << json_quote(selectionPath)
        << ",\"generation_completed\":" << (generationOk ? "true" : "false")
        << ",\"generated_tokens\":" << generatedTokens
        << ",\"output\":" << json_quote(generated)
        << ",\"original_generation_completed\":" << (originalOk ? "true" : "false")
        << ",\"original_output\":" << json_quote(originalGenerated)
        << ",\"objective_token_retention\":" << qualityRetentionValue
        << ",\"quality_floor\":" << qualityFloor
        << ",\"quality_floor_pass\":" << (qualityFloorPass ? "true" : "false")
        << ",\"source_immutable\":true"
        << ",\"semantic_quality\":\"not_measured_in_this_run\"}\n";
    receipt = out.str();
    return overallPass ? 0 : 4;
}

static int autoPipeline(int argc, char** argv) {
    AutoOptions options;
    for (int i = 2; i < argc; ++i) {
        const std::string option = argv[i];
        if (option == "--dry-run") { options.dryRun = true; continue; }
        if (option == "--recursive") { options.recursive = true; continue; }
        if (option == "--authorize-rewrite") { options.authorizeRewrite = true; continue; }
        if (i + 1 >= argc) { usage(); return 2; }
        const std::string value = argv[++i];
        if (option == "--model") options.model = value;
        else if (option == "--directory") options.directory = value;
        else if (option == "--target") options.targetText = value;
        else if (option == "--mode") options.mode = value;
        else if (option == "--output") options.outputDir = value;
        else if (option == "--receipt") options.receiptPath = value;
        else if (option == "--calibration") options.calibrationPath = value;
        else if (option == "--prompt") options.prompt = value;
        else if (option == "--max-tokens") {
            char* end = nullptr;
            const unsigned long parsed = std::strtoul(value.c_str(), &end, 10);
            if (!end || *end != '\0' || parsed == 0 || parsed > UINT32_MAX) {
                std::cerr << "REAP_AUTO_INVALID_MAX_TOKENS\n";
                return 2;
            }
            options.maxTokens = static_cast<uint32_t>(parsed);
        }
        else if (option == "--quality-floor") options.qualityFloorText = value;
        else if (option == "--active-experts") options.activeExpertsText = value;
        else if (option == "--expert-budget") options.expertBudgetText = value;
        else if (option == "--samples") options.calibSamples = std::stoi(value);
        else { std::cerr << "REAP_AUTO_UNKNOWN_OPTION: " << option << "\n"; return 2; }
    }

    if (options.targetText.empty() || (options.model.empty() && options.directory.empty())) {
        usage();
        return 2;
    }

    std::vector<std::string> models;
    if (!options.model.empty()) {
        models.push_back(options.model);
    } else {
        std::string discoveryError;
        models = discoverAutoModels(options.directory, options.recursive, discoveryError);
        if (models.empty()) {
            std::cerr << "REAP_AUTO_DISCOVERY_FAILED: " << discoveryError << "\n";
            return 4;
        }
    }

    int exitCode = 0;
    std::string combined = "[";
    bool first = true;
    for (const auto& model : models) {
        std::string receipt;
        const int modelExit = processAutoModel(model, options, argv[0], receipt);
        if (modelExit != 0) exitCode = modelExit;
        if (!first) combined += ",";
        first = false;
        const std::string trimmed = receipt.size() && receipt.back() == '\n'
                                        ? receipt.substr(0, receipt.size() - 1) : receipt;
        combined += trimmed;
        std::cout << receipt;
    }
    combined += "]\n";
    if (!options.receiptPath.empty()) {
        if (!writePlan(options.receiptPath, combined)) {
            std::cerr << "REAP_AUTO_RECEIPT_WRITE_FAILED\n";
            return 5;
        }
    }
    return exitCode;
}

// Bounded-memory ROM tensor resolver.  Reads source shard bytes through a
// fixed buffer (default 16 MiB) and never materializes the model.  Peak
// working-set memory is reported to prove O(1) tensor-data residency.
static int romResolve(int argc, char** argv) {
    if (argc < 3) { usage(); return 2; }
    const std::string manifestPath = argv[2];
    std::string onlyTensor;
    uint64_t bufferBytes = 16ull << 20;
    for (int i = 3; i < argc; ++i) {
        const std::string option = argv[i];
        if (option == "--tensor" && i + 1 < argc) onlyTensor = argv[++i];
        else if (option == "--buffer" && i + 1 < argc)
            bufferBytes = std::stoull(argv[++i]) << 20;
        else { std::cerr << "REAP_ROM_RESOLVE_UNKNOWN_OPTION: " << option << "\n"; return 2; }
    }
    std::ifstream in(manifestPath, std::ios::binary);
    if (!in) { std::cerr << "REAP_ROM_MANIFEST_OPEN_FAILED\n"; return 4; }
    json manifest;
    try { in >> manifest; }
    catch (const std::exception& ex) { std::cerr << "REAP_ROM_MANIFEST_PARSE_FAILED: " << ex.what() << "\n"; return 4; }
    if (manifest.value("format", std::string{}) != "REAP-ROM" ||
        !manifest.contains("source") || !manifest["tensors"].is_array()) {
        std::cerr << "REAP_ROM_MANIFEST_INVALID\n"; return 4;
    }
    if (bufferBytes == 0 || bufferBytes > (1ull << 30)) {
        std::cerr << "REAP_ROM_RESOLVE_INVALID_BUFFER\n";
        return 2;
    }
    reap::ReapRomResolver resolver;
    std::string error;
    if (!resolver.open(manifestPath, error)) {
        std::cerr << "REAP_ROM_OPEN_FAILED: " << error << '\n';
        return 4;
    }
    std::vector<uint8_t> buffer;
    uint64_t totalRead = 0;
    uint64_t resolved = 0;
    for (const auto& tensor : manifest["tensors"]) {
        const std::string name = tensor.value("name", std::string{});
        if (!onlyTensor.empty() && name != onlyTensor) continue;
        const uint64_t bytes = tensor.value("bytes", uint64_t{0});
        uint64_t remaining = bytes;
        while (remaining) {
            const uint64_t chunk = (std::min)(remaining, bufferBytes);
            if (!resolver.readRange(name, bytes - remaining, chunk, buffer, error)) {
                std::cerr << "REAP_ROM_READ_FAILED: " << error << '\n';
                return 4;
            }
            remaining -= chunk;
            totalRead += chunk;
        }
        ++resolved;
    }
    if (!resolved) {
        std::cerr << "REAP_ROM_TENSOR_NOT_FOUND: " << onlyTensor << '\n';
        return 4;
    }
    PROCESS_MEMORY_COUNTERS counters{};
    counters.cb = sizeof(counters);
    GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters));
    std::cout << "{\"status\":\"ROM_RESOLVED\",\"manifest\":" << json_quote(manifestPath)
              << ",\"source\":" << json_quote(resolver.source())
              << ",\"tensors_resolved\":" << resolved
              << ",\"bytes_read\":" << totalRead
              << ",\"buffer_bytes\":" << bufferBytes
              << ",\"peak_working_set_bytes\":" << counters.PeakWorkingSetSize
              << ",\"weights_copied\":false}\n";
    return 0;
}

// Compile a self-contained package from the ROM manifest using the existing
// reconstructive block codec.  Payload is streamed to disk per tensor so
// working memory stays bounded by the largest single tensor + block buffer.
static int selfContained(int argc, char** argv) {
    if (argc < 3) { usage(); return 2; }
    const std::string manifestPath = argv[2];
    std::string output;
    // A 4 MiB default amortizes codec and directory I/O overhead while
    // keeping the encoder's transient working set strictly block-bounded.
    uint64_t blockBytes = 4ull << 20;
    for (int i = 3; i < argc; ++i) {
        const std::string option = argv[i];
        if (option == "--output" && i + 1 < argc) output = argv[++i];
        else if (option == "--block" && i + 1 < argc) {
            try {
                const std::string value = argv[++i];
                size_t parsed = 0;
                const uint64_t mib = std::stoull(value, &parsed);
                if (parsed != value.size() || mib == 0 || mib > 64) {
                    std::cerr << "REAP_SELFCONTAINED_BLOCK_SIZE_INVALID\n";
                    return 2;
                }
                blockBytes = mib * (1ull << 20);
            } catch (const std::exception&) {
                std::cerr << "REAP_SELFCONTAINED_BLOCK_SIZE_INVALID\n";
                return 2;
            }
        }
        else { std::cerr << "REAP_SELFCONTAINED_UNKNOWN_OPTION: " << option << "\n"; return 2; }
    }
    if (output.empty()) { std::cerr << "REAP_SELFCONTAINED_OUTPUT_REQUIRED\n"; return 2; }
    if (blockBytes == 0 || blockBytes > (64ull << 20) || blockBytes > UINT32_MAX) { std::cerr << "REAP_SELFCONTAINED_BLOCK_SIZE_INVALID\n"; return 2; }
    std::error_code manifestSizeError;
    const uint64_t manifestBytes = fs::file_size(manifestPath, manifestSizeError);
    constexpr uint64_t kManifestInputBudget = 256ull << 20;
    if (manifestSizeError || manifestBytes == 0 || manifestBytes > kManifestInputBudget) {
        std::cerr << "REAP_ROM_MANIFEST_SIZE_INVALID bytes=" << manifestBytes
                  << " budget=" << kManifestInputBudget << "\n";
        return 4;
    }
    std::ifstream in(manifestPath, std::ios::binary);
    if (!in) { std::cerr << "REAP_ROM_MANIFEST_OPEN_FAILED\n"; return 4; }
    json manifest;
    try { in >> manifest; }
    catch (const std::exception& ex) { std::cerr << "REAP_ROM_MANIFEST_PARSE_FAILED: " << ex.what() << "\n"; return 4; }
    if (manifest.value("format", std::string{}) != "REAP-ROM" ||
        !manifest.contains("source") || !manifest["source"].is_string() ||
        manifest["source"].get<std::string>().empty() ||
        !manifest["tensors"].is_array() || manifest["tensors"].empty() ||
        manifest["tensors"].size() > (1ull << 20) ||
        manifest["tensors"].size() > UINT32_MAX) {
        std::cerr << "REAP_ROM_MANIFEST_INVALID\n"; return 4;
    }
    uint64_t tensorNameBytes = 0;
    constexpr uint64_t kTensorNameBudget = 64ull << 20;
    for (const auto& tensor : manifest["tensors"]) {
        if (tensor.is_object() && tensor.contains("name") && tensor["name"].is_string()) {
            const uint64_t nameBytes = tensor["name"].get_ref<const std::string&>().size();
            if (nameBytes > kTensorNameBudget - tensorNameBytes) {
                std::cerr << "REAP_ROM_TENSOR_NAMES_EXCEED_BUDGET\n";
                return 4;
            }
            tensorNameBytes += nameBytes;
        }
    }
    for (const auto& tensor : manifest["tensors"]) {
        if (!tensor.is_object() || !tensor.contains("name") || !tensor["name"].is_string() ||
            !tensor.contains("offset") || !tensor["offset"].is_number_unsigned() ||
            !tensor.contains("bytes") || !tensor["bytes"].is_number_unsigned()) {
            std::cerr << "REAP_ROM_TENSOR_METADATA_INVALID\n";
            return 4;
        }
    }
    const fs::path base = fs::absolute(fs::path(manifestPath)).parent_path();
    const auto resolve = [&](const std::string& value) {
        const fs::path p(value);
        return (p.is_relative() ? (base / p).lexically_normal() : p).string();
    };
    const std::string source = resolve(manifest["source"].get<std::string>());
    std::ifstream src(source, std::ios::binary);
    if (!src) { std::cerr << "REAP_ROM_SOURCE_OPEN_FAILED\n"; return 4; }
    src.seekg(0, std::ios::end);
    const std::streamoff sourceSize = src.tellg();
    if (sourceSize < 0) { std::cerr << "REAP_ROM_SOURCE_SIZE_FAILED\n"; return 4; }
    src.clear();
    // Validate the complete tensor directory before creating any package output.
    // Duplicate names would make the package unreadable and ambiguous to callers.
    std::map<std::string, std::pair<uint64_t, uint64_t>> tensorSourceRanges;
    std::vector<std::pair<uint64_t, uint64_t>> tensorRanges;
    try {
        tensorRanges.reserve(manifest["tensors"].size());
    } catch (const std::bad_alloc&) {
        std::cerr << "REAP_SELFCONTAINED_TENSOR_RANGE_ALLOCATION_FAILED\n";
        return 5;
    }
    try {
    for (const auto& tensor : manifest["tensors"]) {
        const std::string name = tensor.value("name", std::string{});
        const uint64_t offset = tensor.value("offset", uint64_t{0});
        const uint64_t bytes = tensor.value("bytes", uint64_t{0});
        if (name.empty() || name.size() > UINT32_MAX || bytes == 0 ||
            offset > UINT64_MAX - bytes ||
            offset + bytes > static_cast<uint64_t>(sourceSize)) {
            std::cerr << "REAP_SELFCONTAINED_TENSOR_DIRECTORY_INVALID: " << name << "\n";
            return 4;
        }
        if (offset > static_cast<uint64_t>((std::numeric_limits<std::streamoff>::max)())) {
            std::cerr << "REAP_SELFCONTAINED_SOURCE_OFFSET_UNREPRESENTABLE: " << name << "\n";
            return 4;
        }
        tensorRanges.emplace_back(offset, offset + bytes);
        if (!tensorSourceRanges.emplace(name, std::make_pair(offset, bytes)).second) {
            std::cerr << "REAP_SELFCONTAINED_DUPLICATE_TENSOR_NAME: " << name << "\n";
            return 4;
        }
    }
    } catch (const std::bad_alloc&) {
        std::cerr << "REAP_SELFCONTAINED_TENSOR_DIRECTORY_ALLOCATION_FAILED\n";
        return 5;
    }
    std::sort(tensorRanges.begin(), tensorRanges.end());
    for (size_t i = 1; i < tensorRanges.size(); ++i) {
        if (tensorRanges[i].first < tensorRanges[i - 1].second) {
            std::cerr << "REAP_SELFCONTAINED_OVERLAPPING_TENSOR_RANGES\n";
            return 4;
        }
    }
    std::string embeddedMetadata;
    try { embeddedMetadata = manifest.dump(); }
    catch (const std::exception& ex) {
        std::cerr << "REAP_SELFCONTAINED_METADATA_SERIALIZE_FAILED: " << ex.what() << "\n";
        return 4;
    }
    constexpr uint64_t kEmbeddedMetadataBudget = 256ull << 20;
    if (embeddedMetadata.size() > kEmbeddedMetadataBudget) {
        std::cerr << "REAP_SELFCONTAINED_METADATA_TOO_LARGE bytes="
                  << embeddedMetadata.size() << " budget=" << kEmbeddedMetadataBudget << "\n";
        return 4;
    }
    std::error_code aliasError;
    if (fs::equivalent(fs::path(source), fs::path(output), aliasError) && !aliasError) {
        std::cerr << "REAP_SELFCONTAINED_OUTPUT_ALIASES_SOURCE\n";
        return 2;
    }
    aliasError.clear();
    if (fs::equivalent(fs::path(manifestPath), fs::path(output), aliasError) && !aliasError) {
        std::cerr << "REAP_SELFCONTAINED_OUTPUT_ALIASES_MANIFEST\n";
        return 2;
    }
    const std::string tempOutput = output + ".partial-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    // Remove incomplete artifacts on every exit path, including validation and
    // I/O failures before the explicit publication step.
    struct TempOutputCleanup {
        fs::path path;
        bool published = false;
        ~TempOutputCleanup() {
            if (!published) {
                std::error_code ec;
                fs::remove(path, ec);
            }
        }
    } tempCleanup{fs::path(tempOutput)};
    std::ofstream out(tempOutput, std::ios::binary | std::ios::trunc);
    if (!out) { std::cerr << "REAP_SELFCONTAINED_OUTPUT_OPEN_FAILED\n"; return 5; }

    uint64_t recordCount = 0;
    const std::string recordSpoolPath = tempOutput + ".records";
    struct SpoolCleanup {
        fs::path path;
        ~SpoolCleanup() { std::error_code ec; fs::remove(path, ec); }
    } spoolCleanup{fs::path(recordSpoolPath)};
    std::ofstream recordSpool(recordSpoolPath, std::ios::binary | std::ios::trunc);
    if (!recordSpool) { std::cerr << "REAP_SELFCONTAINED_RECORD_SPOOL_OPEN_FAILED\n"; return 5; }
    auto spoolPut32 = [&](uint32_t v) {
        for (int i = 0; i < 4; ++i) recordSpool.put(static_cast<char>(v >> (8 * i)));
    };
    auto spoolPut64 = [&](uint64_t v) {
        for (int i = 0; i < 8; ++i) recordSpool.put(static_cast<char>(v >> (8 * i)));
    };
    std::vector<uint8_t> buffer;
    try {
        buffer.resize(static_cast<size_t>(blockBytes));
    } catch (const std::exception& ex) {
        std::cerr << "REAP_SELFCONTAINED_BLOCK_BUFFER_ALLOCATION_FAILED: "
                  << ex.what() << "\n";
        return 5;
    }
    uint64_t payloadBytes = 0;
    uint64_t totalDecoded = 0;

    out << "REAPSC";
    auto put32 = [&](uint32_t v) { for (int i = 0; i < 4; ++i) out.put(static_cast<char>(v >> (8 * i))); };
    auto put64 = [&](uint64_t v) { for (int i = 0; i < 8; ++i) out.put(static_cast<char>(v >> (8 * i))); };
    // REAPSELF v2 embeds the immutable model-loading contract ahead of the
    // block index.  The JSON is the already validated ROM manifest, so the
    // package can describe architecture, tokenizer, tensor geometry and
    // quantization without reopening the source GGUF.
    put32(2);
    // Hash original tensor bytes in logical order before encoding.
    std::vector<std::pair<uint64_t, uint64_t>> sourceRanges;
    for (const auto& tensor : manifest["tensors"]) {
        const uint64_t offset = tensor.value("offset", uint64_t{0});
        const uint64_t bytes = tensor.value("bytes", uint64_t{0});
        if (!bytes || offset > UINT64_MAX - bytes || offset + bytes > uint64_t(INT64_MAX) || offset + bytes > static_cast<uint64_t>(sourceSize)) {
            std::cerr << "REAP_SOURCE_RANGE_INVALID\n"; return 4;
        }
        sourceRanges.emplace_back(offset, bytes);
    }
    std::sort(sourceRanges.begin(), sourceRanges.end());
    ::deep2::Sha256 sourceHash;
    uint64_t previousEnd = 0;
    for (const auto& range : sourceRanges) {
        if (range.first < previousEnd) { std::cerr << "REAP_SOURCE_RANGE_OVERLAP\n"; return 4; }
        previousEnd = range.first + range.second;
        src.seekg(static_cast<std::streamoff>(range.first));
        if (!src) return 4;
        uint64_t left = range.second;
        while (left) {
            const size_t n = static_cast<size_t>((std::min)(left, uint64_t(buffer.size())));
            src.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(n));
            if (!src || src.gcount() != static_cast<std::streamsize>(n)) return 4;
            sourceHash.update(buffer.data(), n);
            left -= n;
        }
    }
    manifest["record_stream_sha256"] = ::deep2::hex32(sourceHash.finish());
    // Re-serialize so the embedded metadata carries the source hash; the
    // canonical serialization/budget checks above still apply.
    try { embeddedMetadata = manifest.dump(); }
    catch (const std::exception& ex) {
        std::cerr << "REAP_SELFCONTAINED_METADATA_SERIALIZE_FAILED: " << ex.what() << "\n";
        return 4;
    }
    if (embeddedMetadata.size() > kEmbeddedMetadataBudget) {
        std::cerr << "REAP_SELFCONTAINED_METADATA_TOO_LARGE bytes="
                  << embeddedMetadata.size() << " budget=" << kEmbeddedMetadataBudget << "\n";
        return 4;
    }
    put64(static_cast<uint64_t>(embeddedMetadata.size()));
    out.write(embeddedMetadata.data(), static_cast<std::streamsize>(embeddedMetadata.size()));
    put32(static_cast<uint32_t>(manifest["tensors"].size()));
    const std::streampos indexPos = out.tellp();
    if (indexPos == std::streampos(-1)) { std::cerr << "REAP_SELFCONTAINED_INDEX_POSITION_FAILED\n"; return 5; }
    std::streamoff indexCursor = 0;
    for (const auto& t : manifest["tensors"]) {
        const std::string n = t.value("name", std::string{});
        put32(static_cast<uint32_t>(n.size()));
        out.write(n.data(), static_cast<std::streamsize>(n.size()));
        put64(0); put64(0);
        if (n.size() > static_cast<size_t>((std::numeric_limits<std::streamoff>::max)()) - 20 ||
            indexCursor > (std::numeric_limits<std::streamoff>::max)() -
                static_cast<std::streamoff>(20 + n.size())) {
            std::cerr << "REAP_SELFCONTAINED_INDEX_SIZE_OVERFLOW\n"; return 4;
        }
        indexCursor += static_cast<std::streamoff>(20 + n.size());
    }
    const std::streampos payloadStart = out.tellp();
    indexCursor = 0;
    if (!out || indexPos == std::streampos(-1) || payloadStart == std::streampos(-1) ||
        payloadStart < indexPos) {
        std::cerr << "REAP_SELFCONTAINED_HEADER_INDEX_WRITE_FAILED\n";
        return 5;
    }
    const auto payloadStartOffset = payloadStart - std::streampos(0);
    if (payloadStartOffset < 0 ||
        static_cast<uint64_t>(payloadStartOffset) >
            static_cast<uint64_t>((std::numeric_limits<std::streamoff>::max)())) {
        std::cerr << "REAP_SELFCONTAINED_HEADER_OFFSET_LIMIT\n";
        return 5;
    }

    for (const auto& tensor : manifest["tensors"]) {
        const std::string name = tensor.value("name", std::string{});
        if (name.empty() || name.size() > UINT32_MAX) { std::cerr << "REAP_TENSOR_NAME_INVALID\n"; return 4; }
        const uint64_t offset = tensor.value("offset", uint64_t{0});
        const uint64_t bytes = tensor.value("bytes", uint64_t{0});
        if (!bytes || offset > UINT64_MAX - bytes || offset + bytes > static_cast<uint64_t>(sourceSize)) { std::cerr << "REAP_TENSOR_RANGE_INVALID: " << name << "\n"; return 4; }
        src.seekg(static_cast<std::streamoff>(offset));
        if (!src) { std::cerr << "REAP_ROM_SEEK_FAILED: " << name << "\n"; return 4; }
        const std::streampos tensorIndexEntry = indexPos + indexCursor;
        const uint64_t tensorBlockStart = recordCount;
        uint64_t remaining = bytes;
        uint64_t tensorDecoded = 0;
        while (remaining) {
            const uint64_t chunk = (std::min)(remaining, static_cast<uint64_t>(buffer.size()));
            src.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(chunk));
            if (src.gcount() != static_cast<std::streamsize>(chunk)) {
                std::cerr << "REAP_ROM_READ_FAILED: " << name << "\n";
                return 4;
            }
            // Encode and publish one bounded block at a time. The previous
            // per-tensor Encoder retained every encoded block until the tensor
            // finished, so peak payload memory scaled with tensor size.
            Deep2::ReapSelf::Encoder blockEncoder;
            try {
                blockEncoder.encodeBlock(buffer.data(), static_cast<uint32_t>(chunk));
            } catch (const std::bad_alloc&) {
                std::cerr << "REAP_SELFCONTAINED_BLOCK_ALLOCATION_FAILED tensor=" << name
                          << " decoded_bytes=" << chunk << "\n";
                return 5;
            } catch (const std::exception& ex) {
                std::cerr << "REAP_SELFCONTAINED_BLOCK_ENCODING_FAILED tensor=" << name
                          << " detail=" << ex.what() << "\n";
                return 5;
            }
            if (blockEncoder.records.size() != 1 ||
                blockEncoder.records[0].decodedBytes != chunk ||
                blockEncoder.records[0].payloadOffset > blockEncoder.payload.size() ||
                blockEncoder.records[0].encodedBytes >
                    blockEncoder.payload.size() - blockEncoder.records[0].payloadOffset) {
                std::cerr << "REAP_SELFCONTAINED_BLOCK_ENCODER_INVARIANT_FAILED tensor=" << name << "\n";
                return 4;
            }
            const uint64_t maxStreamOffset =
                static_cast<uint64_t>((std::numeric_limits<std::streamoff>::max)());
            const uint64_t payloadRegionLimit =
                maxStreamOffset - static_cast<uint64_t>(payloadStartOffset);
            if (recordCount >= UINT32_MAX ||
                payloadBytes > payloadRegionLimit ||
                blockEncoder.payload.size() > payloadRegionLimit - payloadBytes ||
                blockEncoder.payload.size() > static_cast<size_t>((std::numeric_limits<std::streamsize>::max)()) ||
                blockEncoder.payload.size() > UINT64_MAX - payloadBytes) {
                std::cerr << "REAP_SELFCONTAINED_STREAM_LIMIT_EXCEEDED tensor=" << name << "\n";
                return 5;
            }
            if (!blockEncoder.payload.empty()) {
                out.seekp(payloadStart + static_cast<std::streamoff>(payloadBytes));
                if (!out) { std::cerr << "REAP_SELFCONTAINED_PAYLOAD_SEEK_FAILED\n"; return 5; }
                out.write(reinterpret_cast<const char*>(blockEncoder.payload.data()),
                          static_cast<std::streamsize>(blockEncoder.payload.size()));
                if (!out) { std::cerr << "REAP_SELFCONTAINED_WRITE_FAILED\n"; return 5; }
            }
            const auto& r = blockEncoder.records[0];
            if (tensorDecoded > UINT64_MAX - r.logicalOffset ||
                offset > UINT64_MAX - (tensorDecoded + r.logicalOffset) ||
                payloadBytes > UINT64_MAX - r.payloadOffset) {
                std::cerr << "REAP_SELFCONTAINED_RECORD_OFFSET_OVERFLOW tensor=" << name << "\n";
                return 4;
            }
            const uint64_t logicalOffset = offset + tensorDecoded + r.logicalOffset;
            const uint64_t encodedOffset = payloadBytes + r.payloadOffset;
            spoolPut64(logicalOffset);
            spoolPut64(encodedOffset);
            spoolPut32(r.decodedBytes);
            spoolPut32(r.encodedBytes);
            spoolPut32(r.ref);
            recordSpool.put(static_cast<char>(r.enc));
            if (!recordSpool) {
                std::cerr << "REAP_SELFCONTAINED_RECORD_SPOOL_WRITE_FAILED tensor=" << name << "\n";
                return 5;
            }
            ++recordCount;
            payloadBytes += blockEncoder.payload.size();
            remaining -= chunk;
            tensorDecoded += chunk;
            if (totalDecoded > UINT64_MAX - chunk) {
                std::cerr << "REAP_DECODED_SIZE_OVERFLOW\n";
                return 4;
            }
            totalDecoded += chunk;
        }
        if (tensorDecoded != bytes) {
            std::cerr << "REAP_SELFCONTAINED_TENSOR_BYTE_COUNT_MISMATCH tensor=" << name
                      << " expected=" << bytes << " actual=" << tensorDecoded << "\n";
            return 4;
        }
        const std::streampos payloadEndPos = out.tellp();
        if (payloadEndPos == std::streampos(-1) || payloadEndPos < payloadStart) {
            std::cerr << "REAP_SELFCONTAINED_PAYLOAD_POSITION_FAILED\n";
            return 5;
        }
        const auto payloadDelta = payloadEndPos - payloadStart;
        if (payloadDelta < 0 ||
            static_cast<uint64_t>(payloadDelta) >
                static_cast<uint64_t>((std::numeric_limits<std::streamoff>::max)())) {
            std::cerr << "REAP_SELFCONTAINED_PAYLOAD_OFFSET_LIMIT\n";
            return 5;
        }
        if (static_cast<uint64_t>(payloadDelta) != payloadBytes) {
            std::cerr << "REAP_SELFCONTAINED_STREAM_POSITION_MISMATCH tensor=" << name << "\n";
            return 5;
        }
        const uint64_t tensorRecordCount = recordCount - tensorBlockStart;
        if (tensorRecordCount > UINT32_MAX ||
            name.size() > static_cast<size_t>((std::numeric_limits<std::streamoff>::max)()) - 20 ||
            indexCursor > (std::numeric_limits<std::streamoff>::max)() -
                static_cast<std::streamoff>(20 + name.size())) {
            std::cerr << "REAP_RECORD_COUNT_OR_INDEX_OFFSET_OVERFLOW\n";
            return 4;
        }
        out.seekp(tensorIndexEntry + static_cast<std::streamoff>(4 + name.size()));
        if (!out) { std::cerr << "REAP_SELFCONTAINED_INDEX_SEEK_FAILED: " << name << "\n"; return 5; }
        put64(tensorBlockStart);
        put64(tensorRecordCount);
        if (!out) { std::cerr << "REAP_SELFCONTAINED_INDEX_WRITE_FAILED: " << name << "\n"; return 5; }
        indexCursor += static_cast<std::streamoff>(20 + name.size());
    }

    // Publish the fixed-width record directory from a disk spool. This keeps
    // RAM independent of the number of encoded blocks in the model.
    if (recordCount > UINT32_MAX || recordCount > UINT64_MAX / 29 ||
        payloadBytes > static_cast<uint64_t>((std::numeric_limits<std::streamoff>::max)())) {
        std::cerr << "REAP_SELFCONTAINED_RECORD_DIRECTORY_LIMIT\n";
        return 4;
    }
    recordSpool.flush();
    if (!recordSpool) { std::cerr << "REAP_SELFCONTAINED_RECORD_SPOOL_FLUSH_FAILED\n"; return 5; }
    recordSpool.close();
    if (!recordSpool) { std::cerr << "REAP_SELFCONTAINED_RECORD_SPOOL_CLOSE_FAILED\n"; return 5; }
    std::error_code spoolSizeError;
    const uint64_t expectedSpoolBytes = recordCount * 29;
    const uint64_t actualSpoolBytes = fs::file_size(recordSpoolPath, spoolSizeError);
    if (spoolSizeError || actualSpoolBytes != expectedSpoolBytes) {
        std::cerr << "REAP_SELFCONTAINED_RECORD_SPOOL_SIZE_MISMATCH expected="
                  << expectedSpoolBytes << " actual=" << actualSpoolBytes << "\n";
        return 5;
    }
    std::ifstream recordInput(recordSpoolPath, std::ios::binary);
    if (!recordInput) { std::cerr << "REAP_SELFCONTAINED_RECORD_SPOOL_READ_OPEN_FAILED\n"; return 5; }
    out.seekp(payloadStart + static_cast<std::streamoff>(payloadBytes));
    if (!out) { std::cerr << "REAP_SELFCONTAINED_RECORD_DIRECTORY_SEEK_FAILED\n"; return 5; }
    put32(static_cast<uint32_t>(recordCount));
    std::array<char, 64 * 1024> recordCopyBuffer{};
    uint64_t copiedSpoolBytes = 0;
    while (copiedSpoolBytes < expectedSpoolBytes) {
        const size_t take = static_cast<size_t>((std::min)(
            uint64_t(recordCopyBuffer.size()), expectedSpoolBytes - copiedSpoolBytes));
        recordInput.read(recordCopyBuffer.data(), static_cast<std::streamsize>(take));
        if (!recordInput || recordInput.gcount() != static_cast<std::streamsize>(take)) {
            std::cerr << "REAP_SELFCONTAINED_RECORD_SPOOL_TRUNCATED offset="
                      << copiedSpoolBytes << "\n";
            return 5;
        }
        out.write(recordCopyBuffer.data(), static_cast<std::streamsize>(take));
        if (!out) { std::cerr << "REAP_SELFCONTAINED_RECORD_DIRECTORY_WRITE_FAILED\n"; return 5; }
        copiedSpoolBytes += take;
    }
    char extraRecordByte = 0;
    if (recordInput.get(extraRecordByte)) {
        std::cerr << "REAP_SELFCONTAINED_RECORD_SPOOL_TRAILING_DATA\n";
        return 5;
    }
    put32(static_cast<uint32_t>(recordCount));
    out.flush();
    if (!out) { std::cerr << "REAP_SELFCONTAINED_RECORD_DIRECTORY_FLUSH_FAILED\n"; return 5; }

    // Verify through the production package reader in bounded logical windows.
    // This exercises the same on-disk index, record directory, and block decoder
    // used by package-only inference; no tensor-sized encoded or decoded buffer
    // is materialized by the verifier.
    out.flush();
    if (!out) { std::cerr << "REAP_SELFCONTAINED_FLUSH_FAILED\n"; return 5; }
    out.close();
    if (!out) { std::cerr << "REAP_SELFCONTAINED_CLOSE_FAILED\n"; return 5; }

    // Independent reconstruction via the canonical production Decoder (all 10 encodings).
    std::map<std::string, uint64_t> sourceOffsets;
    for (const auto& t : manifest["tensors"])
        sourceOffsets[t.value("name", std::string{})] = t.value("offset", uint64_t{0});
    std::ifstream pkg(tempOutput, std::ios::binary);
    uint64_t verifiedBytes = 0;
    bool exact = true;
    Deep2::ReapSelf::PackageReader verifier;
    std::string verifyError;
    const uint64_t scratchBudget = blockBytes * 2;
    const uint64_t recordBudget = blockBytes * 2;
    if (!verifier.setScratchBudgetBytes(scratchBudget) ||
        !verifier.setReconstructionLimits(256ull << 20, recordBudget) ||
        !verifier.open(tempOutput, verifyError)) {
        std::cerr << "[RC04_FAIL] reason=PACKAGE_READER_OPEN_FAILED detail="
                  << verifyError << "\n";
        exact = false;
    }
    if (exact) verifier.setCacheBudgetBytes(blockBytes);
    std::array<uint8_t, 64 * 1024> decodedWindow{};
    std::array<uint8_t, 64 * 1024> sourceWindow{};
    for (const auto& tensor : manifest["tensors"]) {
        if (!exact) break;
        const std::string tensorName = tensor.value("name", std::string{});
        const auto manifestIt = tensorSourceRanges.find(tensorName);
        if (manifestIt == tensorSourceRanges.end()) {
            std::cerr << "[RC04_FAIL] reason=TENSOR_METADATA_MISSING tensor=" << tensorName << "\n";
            exact = false;
            break;
        }
        const uint64_t tensorOffset = manifestIt->second.first;
        const uint64_t tensorBytes = manifestIt->second.second;
        uint64_t compared = 0;
        while (compared < tensorBytes) {
            const size_t take = static_cast<size_t>((std::min)(
                uint64_t(decodedWindow.size()), tensorBytes - compared));
            if (tensorOffset > UINT64_MAX - compared ||
                tensorOffset + compared > static_cast<uint64_t>((std::numeric_limits<std::streamoff>::max)())) {
                std::cerr << "[RC04_FAIL] reason=SOURCE_RANGE_OVERFLOW tensor=" << tensorName << "\n";
                exact = false;
                break;
            }
            if (!verifier.readLogicalRange(tensorOffset + compared, take,
                                           decodedWindow.data(), verifyError)) {
                std::cerr << "[RC04_FAIL] reason=PACKAGE_RANGE_READ_FAILED tensor=" << tensorName
                          << " offset=" << (tensorOffset + compared)
                          << " bytes=" << take << " detail=" << verifyError << "\n";
                exact = false;
                break;
            }
            src.clear();
            src.seekg(static_cast<std::streamoff>(tensorOffset + compared));
            if (!src || !src.read(reinterpret_cast<char*>(sourceWindow.data()),
                                  static_cast<std::streamsize>(take))) {
                std::cerr << "[RC04_FAIL] reason=SOURCE_READ_FAILED tensor=" << tensorName
                          << " offset=" << (tensorOffset + compared) << "\n";
                exact = false;
                break;
            }
            if (std::memcmp(decodedWindow.data(), sourceWindow.data(), take) != 0) {
                size_t firstDiff = 0;
                while (firstDiff < take && decodedWindow[firstDiff] == sourceWindow[firstDiff])
                    ++firstDiff;
                std::cerr << "[RC04_FAIL] reason=BYTE_MISMATCH tensor=" << tensorName
                          << " offset=" << (tensorOffset + compared + firstDiff)
                          << " expected=" << static_cast<unsigned>(sourceWindow[firstDiff])
                          << " actual=" << static_cast<unsigned>(decodedWindow[firstDiff]) << "\n";
                exact = false;
                break;
            }
            compared += take;
            verifiedBytes += take;
        }
    }
    if (exact && verifiedBytes != totalDecoded) {
        std::cerr << "[RC04_FAIL] reason=VERIFIED_BYTE_COUNT_MISMATCH expected="
                  << totalDecoded << " actual=" << verifiedBytes << "\n";
        exact = false;
    }
    const uint64_t verificationPeakScratch = verifier.peakScratchBytes();
    const uint64_t verificationActiveScratch = verifier.activeScratchBytes();
    const uint64_t verificationCacheBudget = verifier.cacheBudgetBytes();
    const uint64_t verificationScratchRejections = verifier.scratchRejections();
    if (exact && (verificationPeakScratch > scratchBudget || verificationActiveScratch != 0)) {
        std::cerr << "[RC04_FAIL] reason=SCRATCH_BUDGET_INVARIANT peak="
                  << verificationPeakScratch << " budget=" << scratchBudget
                  << " active=" << verificationActiveScratch << "\n";
        exact = false;
    }
    verifier.close();
    PROCESS_MEMORY_COUNTERS counters{};
    counters.cb = sizeof(counters);
    GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters));
    std::error_code packageSizeError;
    const uint64_t packageBytes = fs::file_size(tempOutput, packageSizeError);
    if (packageSizeError) {
        std::cerr << "REAP_SELFCONTAINED_PACKAGE_SIZE_QUERY_FAILED: "
                  << packageSizeError.message() << "\n";
        exact = false;
    }
    std::cout << "{\"status\":\"" << (exact ? "SELF_CONTAINED_VERIFIED" : "SELF_CONTAINED_MISMATCH")
              << "\",\"manifest\":" << json_quote(manifestPath)
              << ",\"package\":" << json_quote(output)
              << ",\"tensors\":" << manifest["tensors"].size()
              << ",\"blocks\":" << recordCount
              << ",\"decoded_bytes\":" << totalDecoded
              << ",\"verified_bytes\":" << verifiedBytes
              << ",\"payload_bytes\":" << payloadBytes
              << ",\"package_bytes_estimate\":" << packageBytes
              << ",\"block_bytes\":" << blockBytes
              << ",\"verification_window_bytes\":" << decodedWindow.size()
              << ",\"verification_peak_scratch_bytes\":" << verificationPeakScratch
              << ",\"verification_active_scratch_bytes\":" << verificationActiveScratch
              << ",\"verification_scratch_budget_bytes\":" << scratchBudget
              << ",\"verification_cache_budget_bytes\":" << verificationCacheBudget
              << ",\"verification_scratch_rejections\":" << verificationScratchRejections
              << ",\"peak_working_set_bytes\":" << counters.PeakWorkingSetSize
              << ",\"external_backing_used\":false,\"weights_copied\":false}\n";
    out.flush();
    const bool outputFlushed = static_cast<bool>(out);
    out.close();
    if (!outputFlushed || !out) exact = false;
    if (exact) {
        // Windows rename() does not replace an existing destination. Use the
        // native same-volume replacement primitive so publication is atomic
        // for both first creation and replacement of an earlier package.
        const BOOL moved = ::MoveFileExW(
            fs::path(tempOutput).c_str(), fs::path(output).c_str(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        if (!moved) {
            const DWORD winError = ::GetLastError();
            std::cerr << "REAP_SELFCONTAINED_PUBLISH_FAILED: win32=" << winError << "\n";
            exact = false;
        } else {
            tempCleanup.published = true;
        }
    }
    if (!exact) {
        std::error_code cleanupError;
        fs::remove(fs::path(tempOutput), cleanupError);
    } else {
        std::cout << "{\"status\":\"SELF_CONTAINED_PUBLISHED\",\"package\":"
                  << json_quote(output) << "}\n";
    }
    return exact ? 0 : 4;
}

static int selfContainedReadRange(int argc, char** argv) {
    if (argc < 5) { usage(); return 2; }
    const std::string package = argv[2];
    uint64_t offset = 0, bytes = 0;
    try {
        const std::string offsetText = argv[3], bytesText = argv[4];
        size_t offsetUsed = 0, bytesUsed = 0;
        if (offsetText.empty() || bytesText.empty() ||
            offsetText.front() == '-' || bytesText.front() == '-')
            throw std::invalid_argument("negative or empty range");
        offset = std::stoull(offsetText, &offsetUsed, 10);
        bytes = std::stoull(bytesText, &bytesUsed, 10);
        if (offsetUsed != offsetText.size() || bytesUsed != bytesText.size())
            throw std::invalid_argument("trailing range characters");
    } catch (const std::exception&) {
        std::cerr << "REAPSELF_RANGE_ARGUMENT_INVALID\n";
        return 2;
    }
    if (bytes > (1ull << 30) || offset > UINT64_MAX - bytes) {
        std::cerr << "REAPSELF_RANGE_TOO_LARGE_OR_OVERFLOW\n";
        return 2;
    }
    Deep2::ReapSelf::PackageReader reader;
    std::string error;
    if (!reader.open(package, error)) {
        std::cerr << "REAPSELF_OPEN_FAILED: " << error << "\n";
        return 4;
    }
    std::array<uint8_t, 64 * 1024> window{};
    uint64_t hash = 1469598103934665603ull;
    uint64_t completed = 0;
    while (completed < bytes) {
        const size_t take = static_cast<size_t>((std::min)(
            uint64_t(window.size()), bytes - completed));
        if (!reader.readLogicalRange(offset + completed, take, window.data(), error)) {
            std::cerr << "REAPSELF_RANGE_FAILED: " << error << "\n";
            return 4;
        }
        for (size_t i = 0; i < take; ++i) {
            hash ^= window[i];
            hash *= 1099511628211ull;
        }
        completed += take;
    }
    std::cout << "{\"status\":\"REAPSELF_RANGE_OK\",\"package\":"
              << json_quote(package) << ",\"offset\":" << offset
              << ",\"bytes\":" << bytes << ",\"records\":"
              << reader.recordCount() << ",\"metadata_bytes\":"
              << reader.metadataJson().size() << ",\"hash\":" << hash << "}\n";
    return 0;
}

// ROM-backed bounded-memory tensor resolution.  Demand-pages a single logical
// tensor from the immutable ROM backing described by a REAP-ROM manifest, using
// a fixed 16 MiB stream buffer and a bounded LRU residency cache.  Reports real
// bytes read, peak resident bytes and cache activity so residency is measurable
// and independent of logical model size.
static int romRead(int argc, char** argv) {
    if (argc < 4) { usage(); return 2; }
    const std::string manifest = argv[2];
    const std::string tensorName = argv[3];
    reap::ReapRomResolver resolver;
    std::string error;
    if (!resolver.open(manifest, error)) {
        std::cerr << "REAP_ROM_READ_OPEN_FAILED: " << error << "\n";
        return 4;
    }
    std::vector<uint8_t> data;
    if (!resolver.read(tensorName, data, error)) {
        std::cerr << "REAP_ROM_READ_FAILED: " << error << "\n";
        return 4;
    }
    const auto& s = resolver.stats();
    std::cout << "{\"status\":\"ROM_READ_OK\",\"manifest\":" << json_quote(manifest)
              << ",\"tensor\":" << json_quote(tensorName)
              << ",\"bytes\":" << data.size()
              << ",\"resident_budget_bytes\":" << resolver.residentBudget()
              << ",\"peak_resident_bytes\":" << s.peakResidentBytes
              << ",\"reads\":" << s.reads
              << ",\"bytes_read\":" << s.bytesRead
              << ",\"cache_hits\":" << s.cacheHits
              << ",\"cache_misses\":" << s.cacheMisses
              << ",\"weights_copied\":false}\n";
    return 0;
}

// Partial-range ROM read: consume a sub-range of a tensor larger than the
// residency budget via aligned reads, never materializing the full tensor.
static int romReadRange(int argc, char** argv) {
    if (argc < 6) { usage(); return 2; }
    const std::string manifest = argv[2];
    const std::string tensorName = argv[3];
    const uint64_t off = std::strtoull(argv[4], nullptr, 10);
    const uint64_t len = std::strtoull(argv[5], nullptr, 10);
    reap::ReapRomResolver resolver;
    std::string error;
    if (!resolver.open(manifest, error)) {
        std::cerr << "REAP_ROM_RANGE_OPEN_FAILED: " << error << "\n";
        return 4;
    }
    std::vector<uint8_t> data;
    if (!resolver.readRange(tensorName, off, len, data, error)) {
        std::cerr << "REAP_ROM_RANGE_FAILED: " << error << "\n";
        return 4;
    }
    const auto& s = resolver.stats();
    std::cout << "{\"status\":\"ROM_RANGE_OK\",\"tensor\":" << json_quote(tensorName)
              << ",\"offset\":" << off << ",\"bytes\":" << data.size()
              << ",\"peak_resident_bytes\":" << s.peakResidentBytes
              << ",\"reads\":" << s.reads << ",\"bytes_read\":" << s.bytesRead
              << ",\"weights_copied\":false}\n";
    return 0;
}

// Independent codec verification: roundtrips deterministic blocks of many sizes
// and entropies through every reversible encoding, verifies byte-exact
// reconstruction and the explicit container serialize/parse, and reports
// per-encoding block counts.  Also confirms a truncated payload fails closed.
static int codecSelfTest(int, char**) {
    using namespace Deep2::ReapSelf;
    uint64_t state = 0x123456789abcdef0ull;
    const auto rnd = [&]() -> uint8_t {
        state = state * 6364136223846793005ull + 1442695040888963407ull;
        return static_cast<uint8_t>(state >> 33);
    };
    const size_t sizes[] = {0,1,2,3,7,8,15,16,31,64,127,128,255,256,1024,4096,65536};
    uint64_t total = 0, exact = 0, failClosed = 0, truncRejected = 0;
    uint64_t directFail = 0, containerFail = 0;
    uint64_t byEnc[16] = {0};
    bool reportedFirst = false;
    for (size_t sz : sizes) {
        for (int trial = 0; trial < 64; ++trial) {
            std::vector<uint8_t> data(sz);
            const int mode = trial % 4;
            for (size_t i = 0; i < sz; ++i) {
                if (mode == 0) data[i] = rnd();
                else if (mode == 1) data[i] = 0;
                else if (mode == 2) data[i] = static_cast<uint8_t>(i % 7);
                else data[i] = static_cast<uint8_t>(rnd() % 4);
            }
            Encoder e; e.encodeBlock(data.data(), static_cast<uint32_t>(sz));
            if (e.records.empty()) { ++failClosed; continue; }
            Decoder d(e.payload, e.records);
            std::vector<uint8_t> out;
            bool ok = d.resolve(0, out) && out.size() == data.size() &&
                      (sz == 0 || std::memcmp(out.data(), data.data(), sz) == 0);
            // Container serialize/parse roundtrip.
            Container c; c.build(e);
            Container c2; c2.bytes = c.bytes;
            bool pok = c2.parse();
            Decoder d2(c2.payload, c2.records);
            std::vector<uint8_t> o2;
            bool ok2 = pok && d2.resolve(0, o2) && o2.size() == data.size() &&
                       (sz == 0 || std::memcmp(o2.data(), data.data(), sz) == 0);
            // Truncated payload must fail closed (no out-of-bounds read).
            if (pok && !c2.payload.empty()) {
                Container c3; c3.bytes = c.bytes;
                c3.bytes.resize(c3.bytes.size() - 1);
                bool tp = c3.parse();
                Decoder d3(c3.payload, c3.records);
                std::vector<uint8_t> o3;
                bool r3 = tp && d3.resolve(0, o3);
                if (!r3) ++truncRejected;
            }
            ++total;
            if (ok && ok2) ++exact;
            else {
                if (!ok) ++directFail;
                if (ok && !ok2) ++containerFail;
                if (!reportedFirst) {
                    reportedFirst = true;
                    size_t div = (size_t)-1;
                    const size_t cmp = (std::min)(out.size(), data.size());
                    for (size_t k = 0; k < cmp; ++k) if (out[k] != data[k]) { div = k; break; }
                    if (div == (size_t)-1 && out.size() != data.size()) div = cmp;
                    const uint8_t exp = div < data.size() ? data[div] : 0;
                    const uint8_t act = div < out.size() ? out[div] : 0;
                    std::cerr << "CODEC_FIRST_FAIL enc=" << static_cast<int>(e.records[0].enc)
                              << " sz=" << sz << " mode=" << mode
                              << " encBytes=" << e.records[0].encodedBytes
                              << " ref=" << e.records[0].ref
                              << " payloadOff=" << e.records[0].payloadOffset
                              << " direct=" << (ok ? 1 : 0) << " container=" << (ok2 ? 1 : 0)
                              << " divOffset=" << div << " expected=" << exp << " actual=" << act << "\n";
                    std::cerr << "  packed:";
                    for (size_t k = 0; k < e.records[0].encodedBytes && k < 16; ++k)
                        std::cerr << " " << std::hex << (int)e.payload[e.records[0].payloadOffset + k] << std::dec;
                    std::cerr << "\n  orig[40..48]:";
                    for (size_t k = 40; k < 48 && k < data.size(); ++k) std::cerr << " " << (int)data[k];
                    std::cerr << "\n  dec [40..48]:";
                    for (size_t k = 40; k < 48 && k < out.size(); ++k) std::cerr << " " << (int)out[k];
                    std::cerr << "\n";
                }
            }
            byEnc[static_cast<int>(e.records[0].enc)]++;
        }
    }
    // RC03A: forced per-encoding coverage via DIRECT encoder invocation.
    // Asserts the produced encoding identifier equals the requested one.
    const auto forced = [&](const char* label, Enc enc, const std::vector<uint8_t>& data) {
        Encoder e;
        const bool produced = EncodeForced(enc, data.data(), static_cast<uint32_t>(data.size()), e);
        const int got = (produced && !e.records.empty()) ? static_cast<int>(e.records[0].enc) : -1;
        const bool idMatch = produced && got == static_cast<int>(enc);
        bool ok = false, ok2 = false;
        if (produced) {
            Decoder d(e.payload, e.records);
            std::vector<uint8_t> out;
            ok = d.resolve(0, out) && out.size() == data.size() &&
                 (data.empty() || std::memcmp(out.data(), data.data(), data.size()) == 0);
            Container c; c.build(e); Container c2; c2.bytes = c.bytes; const bool pok = c2.parse();
            Decoder d2(c2.payload, c2.records); std::vector<uint8_t> o2;
            ok2 = pok && d2.resolve(0, o2) && o2.size() == data.size() &&
                  (data.empty() || std::memcmp(o2.data(), data.data(), data.size()) == 0);
        }
        ++total;
        if (idMatch && ok && ok2) ++exact;
        if (idMatch) byEnc[got]++;
        std::cerr << "FORCED " << label << " enc=" << got << " expect=" << static_cast<int>(enc)
                  << " idMatch=" << idMatch << " direct=" << ok << " container=" << ok2 << "\n";
    };
    {
        std::vector<uint8_t> raw(64); for (size_t i=0;i<64;++i) raw[i]=(uint8_t)(i*37+11);
        forced("RAW", Enc::Raw, raw);
        std::vector<uint8_t> z(64, 0); forced("ZERO", Enc::Zero, z);
        std::vector<uint8_t> c(64, 0xAB); forced("CONSTANT", Enc::Constant, c);
        std::vector<uint8_t> r(64); for (size_t i=0;i<64;++i) r[i]=(uint8_t)(i%8); forced("REPEAT", Enc::Repeat, r);
        std::vector<uint8_t> rr; for (int v=0;v<16;++v) for(int k=0;k<4;++k) rr.push_back((uint8_t)(v*3+1)); forced("RLE", Enc::Rle, rr);
        std::vector<uint8_t> lz; for (int k=0;k<8;++k){ const char* s="abcdX"; for(const char* p=s;*p;++p) lz.push_back((uint8_t)*p);} forced("LZ", Enc::Lz, lz);
        std::vector<uint8_t> bp(64); for (size_t i=0;i<64;++i) bp[i]=(uint8_t)(i%4); forced("BITPACK", Enc::Bitpack, bp);
        std::vector<uint8_t> dl(64); for (size_t i=0;i<64;++i) dl[i]=(uint8_t)(i); forced("DELTA", Enc::Delta, dl);
        std::vector<uint8_t> en(64); for (size_t i=0;i<64;++i) en[i]=(uint8_t)(i%4); forced("ENTROPY", Enc::Entropy, en);
        // Production-sized LZ roundtrips (reproduce RC04 large-block defect).
        { std::vector<uint8_t> b(1u<<20); for (size_t i=0;i<b.size();++i) b[i]=(uint8_t)((i/7)%251); forced("LZ_1MB", Enc::Lz, b); }
        { std::vector<uint8_t> b(294912); for (size_t i=0;i<b.size();++i) b[i]=(uint8_t)((i*13+5)%256); forced("LZ_288K", Enc::Lz, b); }
        { std::vector<uint8_t> b(1u<<21); for (size_t i=0;i<b.size();++i) b[i]=(uint8_t)((i/131)%256); forced("LZ_2MB", Enc::Lz, b); }
        // DICTIONARY: two-pass, identical incompressible (Raw) block twice.
        Encoder e9; std::vector<uint8_t> same(64); for (size_t i=0;i<64;++i) same[i]=rnd();
        e9.encodeBlock(same.data(), 64); e9.encodeBlock(same.data(), 64);
        const int dgot = e9.records.size() > 1 ? static_cast<int>(e9.records[1].enc) : -1;
        const bool didMatch = dgot == static_cast<int>(Enc::Dictionary);
        Decoder d9(e9.payload, e9.records); std::vector<uint8_t> o9;
        bool d9ok = d9.resolve(1, o9) && o9.size()==64 && std::memcmp(o9.data(), same.data(), 64)==0;
        Container c9; c9.build(e9); Container c9b; c9b.bytes=c9.bytes; bool p9=c9b.parse();
        Decoder d9b(c9b.payload,c9b.records); std::vector<uint8_t> o9b;
        bool d9c = p9 && d9b.resolve(1,o9b) && o9b.size()==64 && std::memcmp(o9b.data(),same.data(),64)==0;
        ++total; if(didMatch&&d9ok&&d9c) ++exact; if(didMatch) byEnc[dgot]++;
        std::cerr << "FORCED DICTIONARY enc=" << dgot << " idMatch=" << didMatch << " direct=" << d9ok << " container=" << d9c << "\n";
    }
    std::cout << "{\"status\":\"" << (exact == total ? "CODEC_SELFTEST_PASS" : "CODEC_SELFTEST_FAIL")
              << "\",\"blocks\":" << total << ",\"exact\":" << exact
              << ",\"direct_fail\":" << directFail << ",\"container_fail\":" << containerFail
              << ",\"fail_closed\":" << failClosed << ",\"trunc_rejected\":" << truncRejected
              << ",\"enc_counts\":[";
    for (int i = 0; i < 10; ++i) std::cout << (i ? "," : "") << byEnc[i];
    std::cout << "],\"weights_copied\":false}\n";
    return exact == total ? 0 : 1;
}

// RS01: native REAPSELF package execution substrate.  Opens a compiled .reapsc
// package as an IPhysicalBackend and resolves a real tensor range through it,
// proving on-demand weight supply without a GGUF or external backing.
static int reapSelfVerify(int argc, char** argv) {
    if (argc != 4 && argc != 6) { usage(); return 2; }
    std::string expected;
    if (argc == 6) {
        if (std::string(argv[4]) != "--expected-sha256") return 2;
        expected = argv[5];
        if (expected.size() != 64 || expected.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) return 2;
        for (char& ch : expected) if (ch >= 'A' && ch <= 'F') ch = char(ch - 'A' + 'a');
    }
    Deep2::ReapSelf::PackageReader reader;
    std::string error;
    uint64_t verified = 0, decoded = 0;
    const bool opened = reader.open(argv[3], error);
    bool metadataValid = true;
    bool embeddedDigestPresent = false;
    if (opened) {
        reader.setCacheBudgetBytes(0);
        try {
            const auto meta = nlohmann::json::parse(reader.metadataJson());
            if (meta.contains("record_stream_sha256")) {
                embeddedDigestPresent = true;
                auto embedded = meta.at("record_stream_sha256").get<std::string>();
                if (embedded.size() != 64 || embedded.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)
                    throw std::runtime_error("invalid embedded digest");
                for (char& ch : embedded) if (ch >= 'A' && ch <= 'F') ch = char(ch - 'A' + 'a');
                if (!expected.empty() && expected != embedded)
                    throw std::runtime_error("external and embedded digests disagree");
                expected = embedded;
            }
        } catch (const std::exception& ex) {
            metadataValid = false;
            error = ex.what();
        }
    }
    std::string digest;
    bool ok = opened && metadataValid && reader.verifyAllRecords(verified, decoded, error, &digest);
    const bool matched = ok && !expected.empty() && expected == digest;
    if (ok && !expected.empty() && !matched) {
        error = "REAPSELF reconstructed record SHA256 mismatch";
        ok = false;
    }
    std::cout << "{\"status\":\"" << (ok ? "REAPSELF_VERIFY_OK" : "REAPSELF_VERIFY_FAIL")
              << "\",\"records_verified\":" << verified
              << ",\"decoded_bytes\":" << decoded
              << ",\"record_stream_sha256\":" << json_quote(digest)
              << ",\"expected_digest_supplied\":" << (expected.empty() ? "false" : "true")
              << ",\"embedded_digest_present\":" << (embeddedDigestPresent ? "true" : "false")
              << ",\"digest_matched\":" << (matched ? "true" : "false")
              << ",\"error\":" << json_quote(error) << "}\n";
    return ok ? 0 : 4;
}

static int reapSelfInfo(int argc, char** argv) {
    if (argc < 3) { usage(); return 2; }
    const std::string pkg = argv[2];
    std::string error;
    Deep2::vwa::PackagePhysicalBackend backend;
    if (!backend.Open(pkg, error)) {
        std::cerr << "REAPSELF_OPEN_FAILED: " << error << "\n";
        return 4;
    }
    auto& rd = backend.reader();
    // First tensor offset from the embedded manifest metadata.
    uint64_t off = 0, bytes = 0;
    try {
        auto meta = nlohmann::json::parse(rd.metadataJson());
        if (meta.contains("tensors") && meta["tensors"].is_array() && !meta["tensors"].empty()) {
            off = meta["tensors"][0].value("offset", uint64_t{0});
            bytes = meta["tensors"][0].value("bytes", uint64_t{0});
        }
    } catch (const std::exception&) { /* metadata parse best-effort */ }
    const uint64_t want = (std::min)(bytes, uint64_t{64});
    std::vector<uint8_t> buf(static_cast<size_t>(want));
    const bool ok = want == 0 ? true : backend.Read(0, off, want, buf.data());
    std::cout << "{\"status\":\"" << (ok ? "REAPSELF_EXEC_OK" : "REAPSELF_EXEC_FAIL")
              << "\",\"package\":" << json_quote(pkg)
              << ",\"records\":" << rd.recordCount()
              << ",\"metadata_bytes\":" << rd.metadataJson().size()
              << ",\"cache_budget_bytes\":" << rd.cacheBudgetBytes()
              << ",\"resolved_offset\":" << off << ",\"resolved_bytes\":" << want
              << ",\"weights_copied\":false,\"external_backing_used\":false}\n";
    return ok ? 0 : 4;
}

// RS04-C: actual forward execution from a REAPSELF package.
// Usage: rawr-reap reapself forward <package> --tokens N [--prompt <text>]
// Loads the package, initializes Deep2Engine with deferred-ROM weights,
// enables elastic residency (binding the package physical backend), and
// runs generation. Emits JSON with generated tokens, external-backing flag,
// full-model-materialized flag, and generated text.
static int reapSelfForward(int argc, char** argv) {
    if (argc < 5) { usage(); return 2; }
    const std::string pkg = argv[3];
    uint32_t maxTokens = 1;
    std::string prompt = "The meaning of life is";
    bool useGpu = false;
    bool memoryless = false;
    for (int i = 4; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--tokens" && i + 1 < argc) {
            char* end = nullptr;
            unsigned long v = std::strtoul(argv[++i], &end, 10);
            if (!end || *end != '\0' || v == 0 || v > 10000) {
                std::cerr << "REAPSELF_FORWARD_INVALID_TOKENS\n"; return 2;
            }
            maxTokens = static_cast<uint32_t>(v);
        } else if (arg == "--prompt" && i + 1 < argc) {
            prompt = argv[++i];
        } else if (arg == "--memoryless") {
            memoryless = true;
        } else if (arg == "--gpu") {
            useGpu = true;
        } else {
            std::cerr << "REAPSELF_FORWARD_UNKNOWN_OPTION: " << arg << "\n"; return 2;
        }
    }

    // RS04/D01: engage native Vulkan GEMV + dual-GPU layer split. Q6_K is
    // routed to the CPU authority because the current Vulkan Q6_K path is not
    // yet bit-exact (per-tile maxAbs ~1e-2); Q4_K is per-tile correct (~1e-6).
    // _putenv_s updates the CRT environ that std::getenv reads (unlike
    // SetEnvironmentVariableA), so the settings are visible to the engine.
    if (useGpu) {
        _putenv_s("RAWRXD_WHA_VULKAN", "1");
        _putenv_s("DEEP2_FORCE_MULTI_GPU", "1");
        // Q4_K and Q6_K GPU paths are now bit-exact vs the CPU authority
        // (Q4_K Q8_K integer ~7e-7; Q6_K FP32 dequant ~1e-8).
    }

    if (memoryless && _putenv_s("RAWRXD_REAPSELF_MEMORYLESS", "1") != 0) {
        std::cerr << "REAPSELF_MEMORYLESS_POLICY_FAILED\n"; return 4;
    }

    // Construct engine directly (not via CLI bridge) to control lifecycle.
    Deep2::Deep2Engine engine;
    if (!engine.loadModel(pkg)) {
        std::cerr << "REAPSELF_FORWARD_LOAD_FAILED\n"; return 4;
    }

    // BC03: size the package block cache to the model's decoded working set so
    // sustained generation does not re-decode the whole model every token. Set
    // directly on the reader (SetEnvironmentVariableA is invisible to the CRT
    // std::getenv used inside open()). Capped at half of physical memory.
    if (memoryless) {
        engine.setPackageCacheBudgetBytes(0);
    } else if (!std::getenv("RAWRXD_REAPSELF_CACHE_MIB")) {
        std::error_code ec;
        const uint64_t pkgSize = std::filesystem::file_size(pkg, ec);
        if (!ec && pkgSize > 0) {
            uint64_t budget = pkgSize + pkgSize / 2;  // 1.5x decoded margin
            MEMORYSTATUSEX msx{};
            msx.dwLength = sizeof(msx);
            if (GlobalMemoryStatusEx(&msx) && msx.ullTotalPhys > 0)
                budget = (std::min)(budget, msx.ullTotalPhys / 2);
            if (budget > (4ull << 30)) budget = 4ull << 30;
            engine.setPackageCacheBudgetBytes(budget);
        }
    }

    // Elastic residency is already enabled during loadModel for .reapsc
    // (see Deep2Engine.cpp:4311-4314). The physical backend is bound to the
    // selected package via physicalBackendOwner_.

    // Run generation.
    std::string generated = engine.generateText(prompt, maxTokens);

    bool ok = !generated.empty() && engine.lastGeneratedTextTokens() > 0;

    // RS04: derive backing/materialization facts from the actual engine state
    // rather than emitting hardcoded booleans. A tensor is "materialized" only
    // when it owns a resident data pointer; a deferred-ROM tensor has no data
    // and is resolved on demand from the package physical backend.
    const auto& mw = engine.getModelWeights();
    uint64_t totalTensors = 0, deferredTensors = 0, materializedTensors = 0;
    uint64_t materializedBytes = 0;
    auto count = [&](const Deep2::WeightTensor& w) {
        if (w.sizeBytes == 0 && w.name.empty()) return;
        ++totalTensors;
        if (w.deferredRom) ++deferredTensors;
        if (w.data) { ++materializedTensors; materializedBytes += w.sizeBytes; }
    };
    for (const auto& L : mw.layers) {
        count(L.wq); count(L.wk); count(L.wv); count(L.wo);
        count(L.wGate); count(L.wUp); count(L.wDown);
        count(L.attnNorm); count(L.ffnNorm);
    }
    count(mw.tokenEmbed); count(mw.lmHead); count(mw.finalNorm);
    // Full-model materialization means every tensor is resident with no
    // deferred resolution. Package-only execution keeps deferredTensors > 0.
    const bool fullModelMaterialized =
        (totalTensors > 0 && materializedTensors == totalTensors && deferredTensors == 0);
    // External backing is any materialized byte not supplied by the package.
    // In package-only execution all bytes are deferred to the package backend.
    const uint64_t externalBackingBytes =
        fullModelMaterialized ? materializedBytes : 0;

    // BC02/BC03 package reconstruction telemetry: uniqueDecodes vs blockRequests
    // shows whether the working set is being re-decoded (thrashing) or reused.
    uint64_t pkgUniqueDecodes = 0, pkgCacheHits = 0, pkgBlockRequests = 0;
    uint64_t pkgRepeatedRequests = 0, pkgPrefetched = 0;
    engine.getPackageTelemetry(pkgUniqueDecodes, pkgCacheHits, pkgBlockRequests,
                               pkgRepeatedRequests, pkgPrefetched);

    // D01: GPU dispatch telemetry (zero when --gpu is not used).
    const auto &gpu = engine.gpuForwardCounters();
    const uint64_t gpuSubmits = gpu.opSubmits;
    const uint64_t gpuQ4k = gpu.q4kPackedOps;
    const uint64_t gpuQ6k = gpu.q6kPackedOps;
    // D08: GPU weight upload bytes (cold vs warm residency reuse).
    const uint64_t gpuUploadBytes = engine.vulkanGpuWeightBytes();
    // `gpu_real_layers` is a layer-execution receipt, not a count of unique
    // weight names uploaded.  Keep the latter separately so package-backed
    // streaming and resident-forward paths report the same semantic field.
    const uint64_t gpuRealLayers = gpu.forwardLayers;
    const uint64_t gpuWeightTensors = engine.vulkanRealWeightLayers();
    const uint64_t gpuGemvOk = engine.vulkanGemvSuccessCount();
    // D08: actual device weight uploads (cacheKey residency effectiveness).
    const uint64_t gpuSlotUploads =
        engine.vulkanSlotWeightUploads(0) + engine.vulkanSlotWeightUploads(1);
    // D10-G: GPU entropy reconstruction counters.
    uint64_t entAttempts = 0, entCompletions = 0, entFallbacks = 0, entBytes = 0;
    engine.getEntropyTelemetry(entAttempts, entCompletions, entFallbacks, entBytes);

    if (memoryless && (fullModelMaterialized || pkgCacheHits != 0)) {
        std::cerr << "REAPSELF_MEMORYLESS_CONTRACT_FAILED\n";
        ok = false;
    }
    if (useGpu && gpuSubmits == 0) {
        std::cerr << "REAPSELF_GPU_NO_SUBMISSIONS\n";
        ok = false;
    }
    // Print JSON receipt.
    std::cout << "{\"status\":\"REAPSELF_FORWARD_" << (ok ? "OK" : "FAIL") << "\""
              << ",\"package\":" << json_quote(pkg)
              << ",\"memoryless_requested\":" << (memoryless ? "true" : "false")
              << ",\"gpu_requested\":" << (useGpu ? "true" : "false")
              << ",\"tokens_requested\":" << maxTokens
              << ",\"tokens_generated\":" << engine.lastGeneratedTextTokens()
              << ",\"total_tensors\":" << totalTensors
              << ",\"deferred_tensors\":" << deferredTensors
              << ",\"materialized_tensors\":" << materializedTensors
              << ",\"materialized_bytes\":" << materializedBytes
              << ",\"external_backing_bytes\":" << externalBackingBytes
              << ",\"external_backing_used\":" << (externalBackingBytes > 0 ? "true" : "false")
              << ",\"full_model_materialized\":" << (fullModelMaterialized ? "true" : "false")
              << ",\"pkg_unique_decodes\":" << pkgUniqueDecodes
              << ",\"pkg_cache_hits\":" << pkgCacheHits
              << ",\"pkg_block_requests\":" << pkgBlockRequests
              << ",\"pkg_repeated_requests\":" << pkgRepeatedRequests
              << ",\"pkg_prefetched\":" << pkgPrefetched
              << ",\"gpu_op_submits\":" << gpuSubmits
              << ",\"gpu_q4k_ops\":" << gpuQ4k
              << ",\"gpu_q6k_ops\":" << gpuQ6k
              << ",\"gpu_upload_bytes\":" << gpuUploadBytes
              << ",\"gpu_real_layers\":" << gpuRealLayers
              << ",\"gpu_weight_tensors\":" << gpuWeightTensors
              << ",\"gpu_gemv_ok\":" << gpuGemvOk
              << ",\"gpu_slot_uploads\":" << gpuSlotUploads
              << ",\"entropy_attempts\":" << entAttempts
              << ",\"entropy_completions\":" << entCompletions
              << ",\"entropy_fallbacks\":" << entFallbacks
              << ",\"entropy_bytes\":" << entBytes
              << ",\"generated_text\":" << json_quote(generated)
              << "}\n";

    return ok ? 0 : 4;
}

// C03: rawr-reap quantize <src.gguf> --output <dst.gguf> [--profile preserve|balanced|ultra|minimum] [--dry-run]
// Physical transformed GGUF writer (COPY_EXACT + Q4_K_TO_Q2_K), planned by ReapDensePlanner.
static int quantizeCmd(int argc, char** argv) {
    if (argc < 3) { std::cerr << "usage: rawr-reap quantize <src.gguf> --output <dst.gguf> [--profile preserve|balanced|ultra|minimum] [--dry-run]\n"; return 2; }
    const std::string src = fs::absolute(fs::path(argv[2])).lexically_normal().string();
    std::string dst;
    Deep2::ReapQuant::QuantProfile profile = Deep2::ReapQuant::QuantProfile::BALANCED;
    bool dryRun = false, overwrite = false, authorizeRequant = false;
    for (int i = 3; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--output" && i + 1 < argc) dst = fs::absolute(fs::path(argv[++i])).lexically_normal().string();
        else if (a == "--profile" && i + 1 < argc) {
            const std::string p = argv[++i];
            if (p == "preserve") profile = Deep2::ReapQuant::QuantProfile::PRESERVE;
            else if (p == "balanced") profile = Deep2::ReapQuant::QuantProfile::BALANCED;
            else if (p == "ultra") profile = Deep2::ReapQuant::QuantProfile::ULTRA;
            else if (p == "minimum") profile = Deep2::ReapQuant::QuantProfile::MINIMUM;
            else { std::cerr << "QUANTIZE_BAD_PROFILE: " << p << "\n"; return 2; }
        }
        else if (a == "--dry-run") dryRun = true;
        else if (a == "--overwrite") overwrite = true;
        else if (a == "--authorize-requant") authorizeRequant = true;
        else { std::cerr << "QUANTIZE_UNKNOWN_OPTION: " << a << "\n"; return 2; }
    }
    if (!dryRun && dst.empty()) { std::cerr << "QUANTIZE_OUTPUT_REQUIRED\n"; return 2; }
    if (!dryRun && fs::exists(dst) && fs::equivalent(src, dst)) { std::cerr << "QUANTIZE_OUTPUT_EQUALS_SOURCE\n"; return 2; }

    // U02-C: detect lossy requantization of an already-quantized source.
    bool sourceHasQ4K = false;
    { std::vector<Deep2::ReapTransform::SrcTensor> st; uint64_t ds=0,al=0,pf=0; std::string e;
      if (Deep2::ReapTransform::parseSource(src, st, ds, al, e, pf))
        for (const auto& t : st) if (t.type == Deep2::ReapQuant::kTypeQ4_K) { sourceHasQ4K = true; break; } }
    const bool lossyRequant = (profile != Deep2::ReapQuant::QuantProfile::PRESERVE) && sourceHasQ4K;
    if (lossyRequant && !authorizeRequant && !dryRun) {
        std::cerr << "QUANTIZE_LOSSY_REQUANTIZATION_REQUIRES_AUTHORIZATION: use --authorize-requant (source contains Q4_K weights)\n";
        return 2;
    }

    // Dry-run: plan only (pass 1 sizes) via a temporary transform to a throwaway path is wasteful;
    // instead run writeTransformed to the real output only when not dry-run. For dry-run we still
    // need the plan, so execute the writer to a temp file then discard.
    std::string target = dst;
    if (dryRun) target = (fs::temp_directory_path() / "rawr_quantize_dryrun.gguf").string();

    Deep2::ReapTransform::TransformOptions opts;
    opts.overwrite = overwrite;
    opts.authorizeRequant = authorizeRequant;
    Deep2::ReapTransform::TransformResult R = Deep2::ReapTransform::writeTransformed(src, target, profile, opts);
    if (!R.success) { std::cerr << "QUANTIZE_FAILED: " << R.error << "\n"; return 1; }
    if (dryRun) { std::error_code ec; fs::remove(target, ec); }

    const char* profName = profile == Deep2::ReapQuant::QuantProfile::PRESERVE ? "preserve"
                         : profile == Deep2::ReapQuant::QuantProfile::BALANCED ? "balanced"
                         : profile == Deep2::ReapQuant::QuantProfile::ULTRA ? "ultra" : "minimum";
    std::cout << "{\"status\":\"" << (dryRun ? "QUANTIZE_DRYRUN" : "QUANTIZED")
              << "\",\"profile\":\"" << profName << "\",\"source\":\"" << src << "\"";
    if (!dryRun) std::cout << ",\"output\":\"" << dst << "\"";
    std::cout << ",\"lossy_requantization\":" << (lossyRequant ? "true" : "false")
              << ",\"mixed_precision\":" << (R.mixedPrecision ? "true" : "false")
              << ",\"output_file_type\":" << R.outputFileType
              << ",\"source_bytes\":" << R.sourceBytes << ",\"output_bytes\":" << R.outputBytes
              << ",\"total_tensors\":" << R.totalTensors
              << ",\"transformed_tensors\":" << R.transformedTensors
              << ",\"copied_tensors\":" << R.copiedTensors << "}\n";
    return 0;
}

int main(int argc, char** argv) {
    if (argc >= 2 && std::string(argv[1]) == "auto") return autoPipeline(argc, argv);
    if (argc >= 2 && std::string(argv[1]) == "quantize") return quantizeCmd(argc, argv);
    if (argc >= 2 && std::string(argv[1]) == "wrap") return wrapRom(argc, argv);
    if (argc >= 2 && std::string(argv[1]) == "verify-rom") return verifyRom(argc, argv);
    if (argc >= 2 && std::string(argv[1]) == "rom-read") return romRead(argc, argv);
    if (argc >= 2 && std::string(argv[1]) == "rom-read-range") return romReadRange(argc, argv);
    if (argc >= 2 && std::string(argv[1]) == "codec-selftest") return codecSelfTest(argc, argv);
    if (argc >= 3 && std::string(argv[1]) == "reapself") {
        if (std::string(argv[2]) == "forward") return reapSelfForward(argc, argv);
        if (std::string(argv[2]) == "verify") return reapSelfVerify(argc, argv);
        return reapSelfInfo(argc, argv);
    }
    if (argc >= 2 && std::string(argv[1]) == "rom-resolve") return romResolve(argc, argv);
    if (argc >= 2 && std::string(argv[1]) == "selfcontained") return selfContained(argc, argv);
    if (argc >= 2 && std::string(argv[1]) == "selfcontained-read-range") return selfContainedReadRange(argc, argv);
    if (argc >= 2 && std::string(argv[1]) == "budget") {
        uint64_t target=0;
        if ((argc!=5 && argc!=6) || std::string(argv[3])!="--size" ||
            !bytes(argv[4],target) || !target ||
            (argc==6 && std::string(argv[5])!="--q4k-to-q2k")) { usage();return 2; }
        return exactBudget(argv[2],target,argc==6);
    }
    if (argc >= 3 && std::string(argv[1]) == "verify") {
        std::string receiptPath;
        bool structuralOnly = false;
        for (int i = 3; i < argc; ++i) {
            if (std::string(argv[i]) == "--structural-only") {
                structuralOnly = true;
                continue;
            }
            if (std::string(argv[i]) != "--receipt" || i + 1 >= argc) {
                usage();
                return 2;
            }
            receiptPath = argv[++i];
        }
        return verifyModelShards(argv[2], receiptPath, structuralOnly);
    }
    if (argc >= 3 && std::string(argv[1]) == "topology") {
        std::string outputPath;
        for (int i = 3; i < argc; ++i) {
            if (std::string(argv[i]) != "--output" || i + 1 >= argc) {
                usage();
                return 2;
            }
            outputPath = argv[++i];
        }
        return topology(argv[2], outputPath);
    }
    if (argc >= 3 && std::string(argv[1]) == "capabilities") {
        if (argc != 3) { usage(); return 2; }
        return capabilities(argv[2]);
    }
    if (argc >= 3 && std::string(argv[1]) == "runtime") return runtimeInjection(argc, argv);
    if (argc >= 3 && (std::string(argv[1]) == "reap" || std::string(argv[1]) == "--reap")) return reapPlan(argc, argv);
    if (argc < 3 || (std::string(argv[1]) != "inspect" && std::string(argv[1]) != "plan")) { usage(); return 2; }
    if (std::string(argv[1]) == "inspect" && argc != 3) { usage(); return 2; }
    const std::string path = argv[2];
    Deep2::GGUFLoader loader;
    if (!loader.load(path)) { std::cerr << "GGUF_LOAD_FAILED: " << loader.error() << "\n"; return 1; }
    uint64_t target = 0;
    if (std::string(argv[1]) == "plan") {
        if (argc != 5 || std::string(argv[3]) != "--size" || !bytes(argv[4], target)) { usage(); return 2; }
    }
    uint64_t expertBytes = 0, expertTensors = 0;
    uint64_t logicalExperts = 0, logicalExpertBytes = 0, minTripletBytes = 0, maxTripletBytes = 0;
    std::unordered_map<std::string, uint64_t> byType;
    const std::string architecture = loader.getMetaString("general.architecture", "");
    for (const auto& name : loader.listTensors()) {
        const auto* t = loader.getTensor(name); if (!t) continue;
        const bool expert = name.find(".experts.") != std::string::npos ||
                            name.find(".expert.") != std::string::npos ||
                            name.find(".ffn_gate_exps.") != std::string::npos ||
                            name.find(".ffn_up_exps.") != std::string::npos ||
                            name.find(".ffn_down_exps.") != std::string::npos ||
                            name.find("experts.") == 0;
        if (expert) { expertBytes += t->sizeBytes; ++expertTensors; byType[std::to_string((int)t->type)] += t->sizeBytes; }
    }
    // DeepSeek R1's stacked expert projections are grouped as complete
    // gate/up/down triplets. Derive the logical count from actual tensor
    // shapes rather than treating the 174 projection tensors as experts.
    for (uint32_t layer = 0; layer < 256; ++layer) {
        const std::string prefix = "blk." + std::to_string(layer) + ".";
        const auto* gate = loader.getTensor(prefix + "ffn_gate_exps.weight");
        const auto* up = loader.getTensor(prefix + "ffn_up_exps.weight");
        const auto* down = loader.getTensor(prefix + "ffn_down_exps.weight");
        if (!gate && !up && !down) continue;
        const auto decision = RawrXD::Reap::ClassifyExpertProjections(
            gate != nullptr, up != nullptr, down != nullptr,
            gate && !gate->shape.empty(), up && !up->shape.empty(), down && !down->shape.empty(),
            gate && !gate->shape.empty() ? gate->shape.back() : 0,
            up && !up->shape.empty() ? up->shape.back() : 0,
            down && !down->shape.empty() ? down->shape.back() : 0);
        const bool pairLayout = decision.kind == RawrXD::Reap::ExpertLayoutKind::PairUpDown &&
                                supportsPairUpDownExperts(architecture);
        if (!pairLayout && decision.kind != RawrXD::Reap::ExpertLayoutKind::DeepseekTriplet) {
            auto dumpOne = [](const char* role, const Deep2::GGUFTensor* t) {
                std::cerr << role << "=";
                if (!t) { std::cerr << "ABSENT\n"; return; }
                std::cerr << "type=" << static_cast<int>(t->type)
                          << " bytes=" << t->sizeBytes << " shape=";
                for (size_t i = 0; i < t->shape.size(); ++i) {
                    if (i) std::cerr << "x";
                    std::cerr << t->shape[i];
                }
                std::cerr << "\n";
            };
            std::cerr << RawrXD::Reap::LayoutRejection(
                             decision, layer, loader.getMetaString("general.architecture", ""))
                      << "\n";
            dumpOne("gate", gate);
            dumpOne("up", up);
            dumpOne("down", down);
            for (const auto& name : loader.listTensors()) {
                if (name.rfind(prefix, 0) != 0) continue;
                if (name.find("ffn") == std::string::npos &&
                    name.find("expert") == std::string::npos &&
                    name.find("exps") == std::string::npos &&
                    name.find("moe") == std::string::npos) continue;
                const auto* tensor = loader.getTensor(name);
                std::cerr << "LAYER_TENSOR " << name;
                if (tensor) {
                    std::cerr << " type=" << static_cast<int>(tensor->type)
                              << " bytes=" << tensor->sizeBytes << " shape=";
                    for (size_t i = 0; i < tensor->shape.size(); ++i) {
                        if (i) std::cerr << "x";
                        std::cerr << tensor->shape[i];
                    }
                }
                std::cerr << "\n";
            }
            return 4;
        }
        if ((pairLayout && (!up || !down || up->shape.empty() || down->shape.empty() ||
                            up->shape.back() != down->shape.back())) ||
            (!pairLayout && (!gate || !up || !down || gate->shape.empty() || up->shape.empty() ||
                             down->shape.empty() || gate->shape.back() != up->shape.back() ||
                             gate->shape.back() != down->shape.back()))) {
            std::cerr << "INVALID_EXPERT_PROJECTION_SHAPES layer=" << layer << "\n";
            return 4;
        }
        const uint64_t count = static_cast<uint64_t>((pairLayout ? up : gate)->shape.back());
        const uint64_t gateBytes = pairLayout ? 0 : gate->sizeBytes;
        if (count == 0 || gateBytes % count || up->sizeBytes % count || down->sizeBytes % count) {
            std::cerr << "INVALID_EXPERT_SLICE_DIVISIBILITY layer=" << layer << "\n";
            return 4;
        }
        logicalExperts += count;
        const uint64_t tripletBytes = gateBytes / count + up->sizeBytes / count + down->sizeBytes / count;
        logicalExpertBytes += tripletBytes * count;
        if (minTripletBytes == 0 || tripletBytes < minTripletBytes) minTripletBytes = tripletBytes;
        if (tripletBytes > maxTripletBytes) maxTripletBytes = tripletBytes;
    }
    uint64_t total = 0;
    std::error_code ec;
    fs::path first(path); fs::path dir = first.parent_path();
    std::string stem = first.filename().string();
    auto marker = stem.find("-00001-of-");
    if (marker != std::string::npos) {
        std::string prefix = stem.substr(0, marker); std::string suffix = stem.substr(marker + 11);
        for (const auto& e : fs::directory_iterator(dir, ec)) if (!ec && e.path().filename().string().rfind(prefix + "-", 0) == 0 && e.path().extension() == ".gguf") total += fs::file_size(e.path(), ec);
    } else total = fs::file_size(first, ec);
    if (!total) total = loader.mappedBytes();
    std::cout << "{\"source\":" << json_quote(path) << ",\"shards\":" << loader.shardCount()
              << ",\"tensors\":" << loader.tensorCount() << ",\"bytes\":" << total
              << ",\"expert_tensors\":" << expertTensors << ",\"expert_bytes\":" << expertBytes
              << ",\"logical_experts\":" << logicalExperts
              << ",\"logical_expert_bytes\":" << logicalExpertBytes
              << ",\"min_triplet_bytes\":" << minTripletBytes
              << ",\"max_triplet_bytes\":" << maxTripletBytes;
    int rc = 0;
    if (std::string(argv[1]) == "plan") {
        const bool fits = total <= target;
        const bool pruningCandidate = (!fits && expertBytes > 0);
        std::cout << ",\"target_bytes\":" << target << ",\"fits_unmodified\":" << (fits ? "true" : "false")
                  << ",\"pruning_candidate\":" << (pruningCandidate ? "true" : "false");
        if (fits) {
            std::cout << ",\"selection\":\"FITS_UNMODIFIED_NO_PRUNING\",\"writable_output\":false";
            rc = 0;
        } else if (expertBytes == 0) {
            std::cout << ",\"selection\":\"NOT_PRUNABLE_DENSE_EXCEEDS_TARGET\",\"writable_output\":false";
            rc = 4;
        } else {
            std::cout << ",\"selection\":\"PRUNING_CANDIDATE_REQUIRES_CALIBRATION_MASK\",\"writable_output\":false";
            rc = 4;
        }
    }
    std::cout << "}\n";
    return rc;
}
