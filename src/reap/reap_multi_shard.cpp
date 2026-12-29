// reap_multi_shard.cpp — REAP Batch 1 Gate 08
// Multi-shard support: validates shard identity, ordering, logical address
// geometry, and cross-shard tensor continuity for REAP packages.
//
// Distinguishes:
//   - Declared physical shard count (from metadata "shard_count")
//   - Metadata shard_paths entries (explicit shard declarations)
//   - Physical shard files (filesystem existence)
//   - Logical payload ranges (tensor block coverage)
//   - Auxiliary layout records (__reap_layout_prefix__)
//
// Usage: reap_multi_shard.exe <package.reapsc> [--output <receipt.json>]
// Storage-independent; no RNG; fail-closed.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

#include "deep2/ReapSelfContainedCodec.hpp"

namespace fs = std::filesystem;
using namespace Deep2::ReapSelf;

struct ShardRef {
    std::string path;
    uint32_t index = 0;
    uint32_t count = 0;
    bool exists = false;
    bool valid_naming = false;
    uint64_t bytes = 0;
};

struct LogicalRange {
    uint64_t start = 0;
    uint64_t end = 0;
    bool operator<(const LogicalRange& other) const noexcept {
        if (start != other.start) return start < other.start;
        return end < other.end;
    }
};

// Minimal JSON helpers
static bool skip_ws(const std::string& json, size_t& pos) {
    while (pos < json.size() && (json[pos]==' '||json[pos]=='\n'||json[pos]=='\t'||json[pos]=='\r')) ++pos;
    return pos < json.size();
}

static bool parse_json_string(const std::string& json, size_t& pos, std::string& out) {
    if (pos >= json.size() || json[pos] != '"') return false;
    ++pos;
    out.clear();
    while (pos < json.size() && json[pos] != '"') {
        if (json[pos] == '\\' && pos + 1 < json.size()) { out += json[++pos]; ++pos; }
        else { out += json[pos]; ++pos; }
    }
    if (pos >= json.size()) return false;
    ++pos;
    return true;
}

static bool parse_json_uint(const std::string& json, size_t& pos, uint64_t& out) {
    while (pos < json.size() && (json[pos]==' '||json[pos]=='\n'||json[pos]=='\t'||json[pos]=='\r')) ++pos;
    if (pos >= json.size() || json[pos] < '0' || json[pos] > '9') return false;
    out = 0;
    while (pos < json.size() && json[pos] >= '0' && json[pos] <= '9') {
        if (out > UINT64_MAX / 10) return false;
        out = out * 10 + (json[pos] - '0');
        ++pos;
    }
    return true;
}

static bool skip_json_value(const std::string& json, size_t& pos) {
    skip_ws(json, pos);
    if (pos >= json.size()) return false;
    if (json[pos] == '"') {
        ++pos;
        while (pos < json.size() && json[pos] != '"') {
            if (json[pos] == '\\' && pos + 1 < json.size()) ++pos;
            ++pos;
        }
        if (pos < json.size()) ++pos;
    } else if (json[pos] == '{') {
        int depth = 1; ++pos;
        while (pos < json.size() && depth > 0) {
            if (json[pos] == '{') ++depth;
            else if (json[pos] == '}') --depth;
            ++pos;
        }
    } else if (json[pos] == '[') {
        int depth = 1; ++pos;
        while (pos < json.size() && depth > 0) {
            if (json[pos] == '[') ++depth;
            else if (json[pos] == ']') --depth;
            ++pos;
        }
    } else {
        while (pos < json.size() && json[pos] != ',' && json[pos] != '}' && json[pos] != ']' &&
               json[pos] != ' ' && json[pos] != '\n' && json[pos] != '\t' && json[pos] != '\r') ++pos;
    }
    return pos < json.size();
}

static bool parse_json_array_start(const std::string& json, size_t& pos) {
    skip_ws(json, pos);
    return pos < json.size() && json[pos] == '[';
}

static bool parse_json_object_start(const std::string& json, size_t& pos) {
    skip_ws(json, pos);
    return pos < json.size() && json[pos] == '{';
}

// Parse shard_paths array from metadata JSON
static bool parse_shard_paths(const std::string& json, std::vector<ShardRef>& shards) {
    size_t keyPos = json.find("\"shard_paths\"");
    if (keyPos == std::string::npos) return false;
    size_t colonPos = json.find(':', keyPos);
    if (colonPos == std::string::npos) return false;
    size_t arrPos = colonPos + 1;
    if (!parse_json_array_start(json, arrPos)) return false;
    size_t pos = arrPos + 1;

    while (pos < json.size()) {
        skip_ws(json, pos);
        if (pos >= json.size() || json[pos] == ']') break;
        if (!parse_json_object_start(json, pos)) return false;
        ++pos; // skip '{'

        ShardRef sr;
        while (pos < json.size()) {
            skip_ws(json, pos);
            if (pos >= json.size() || json[pos] == '}') break;

            std::string key;
            if (!parse_json_string(json, pos, key)) break;
            skip_ws(json, pos);
            if (pos >= json.size() || json[pos] != ':') break;
            ++pos;
            skip_ws(json, pos);

            if (key == "path") {
                if (!parse_json_string(json, pos, sr.path)) break;
            } else if (key == "bytes") {
                if (!parse_json_uint(json, pos, sr.bytes)) break;
            } else if (key == "sha256") {
                // Skip SHA-256 string
                if (!skip_json_value(json, pos)) break;
            } else if (key == "shard_index") {
                uint64_t v = 0;
                if (!parse_json_uint(json, pos, v)) break;
                sr.index = static_cast<uint32_t>(v);
            } else if (key == "shard_count") {
                uint64_t v = 0;
                if (!parse_json_uint(json, pos, v)) break;
                sr.count = static_cast<uint32_t>(v);
            } else {
                if (!skip_json_value(json, pos)) break;
            }
            skip_ws(json, pos);
            if (pos < json.size() && json[pos] == ',') ++pos;
        }
        if (!sr.path.empty()) shards.push_back(sr);
    }
    return true;
}

// Parse canonical shard name: prefix-NNNN-of-NNNN.gguf
static bool parse_shard_name(const std::string& filename, uint32_t& index, uint32_t& count) {
    size_t ofPos = filename.rfind("-of-");
    if (ofPos == std::string::npos) return false;
    size_t dashPos = ofPos;
    while (dashPos > 0 && filename[dashPos - 1] != '-') --dashPos;
    if (dashPos == 0) return false;

    std::string indexStr = filename.substr(dashPos + 1, ofPos - dashPos - 1);
    std::string countStr = filename.substr(ofPos + 4);

    for (char c : indexStr) { if (c < '0' || c > '9') return false; }
    for (char c : countStr) { if (c < '0' || c > '9') return false; }

    index = static_cast<uint32_t>(std::stoul(indexStr));
    count = static_cast<uint32_t>(std::stoul(countStr));
    return true;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr,
            "Usage: reap_multi_shard.exe <package.reapsc> [--output <receipt.json>]\n");
        return 1;
    }

    std::string packagePath = argv[1];
    std::string outputPath;

    for (int i = 2; i < argc; ++i) {
        if (std::string(argv[i]) == "--output" && i + 1 < argc) {
            outputPath = argv[++i];
        }
    }

    std::error_code ec;
    if (!fs::exists(packagePath, ec)) {
        std::fprintf(stderr, "ERROR: package not found: %s\n", packagePath.c_str());
        return 1;
    }

    PackageReader reader;
    std::string error;
    if (!reader.open(packagePath, error)) {
        std::fprintf(stderr, "ERROR: package open failed: %s\n", error.c_str());
        std::ostringstream json;
        json << "{\"schema\":\"rawrxd.reap.multi_shard.v1\",\"gate\":\"B1_G08_multi_shard_support\","
             << "\"package\":\"" << packagePath << "\",\"package_open\":false,\"pass\":false,"
             << "\"open_error\":\"" << error << "\"}\n";
        if (!outputPath.empty()) {
            std::ofstream out(outputPath, std::ios::trunc);
            out << json.str();
            out.close();
        } else {
            std::printf("%s", json.str().c_str());
        }
        std::printf("GATE08_PASS=0\n");
        return 1;
    }

    std::string metadataJson = reader.metadataJson();
    uint64_t recordCount = reader.recordCount();
    uint64_t logicalExtent = reader.logicalExtent();
    uint64_t entropyRecordCount = reader.entropyRecordCount();

    // Parse shard_paths from metadata
    std::vector<ShardRef> declaredShards;
    bool hasShardPaths = parse_shard_paths(metadataJson, declaredShards);

    // Read declared shard_count from metadata
    uint32_t declaredShardCount = 1;
    size_t scPos = metadataJson.find("\"shard_count\"");
    if (scPos != std::string::npos) {
        size_t colonPos = metadataJson.find(':', scPos);
        if (colonPos != std::string::npos) {
            uint64_t v = 0;
            size_t valPos = colonPos + 1;
            if (parse_json_uint(metadataJson, valPos, v)) {
                declaredShardCount = static_cast<uint32_t>(v);
            }
        }
    }

    // Validate shard declarations
    std::vector<std::string> shardErrors;
    bool shardNamingValid = true;
    bool shardOrderingValid = true;
    bool shardsExist = true;
    bool uniqueShards = true;
    bool noLogicalGaps = true;
    bool noLogicalOverlaps = true;
    bool singleShardReadOk = true;

    if (hasShardPaths && !declaredShards.empty()) {
        // Multi-shard package: validate each declared shard
        for (size_t i = 0; i < declaredShards.size(); ++i) {
            auto& sr = declaredShards[i];

            // Check file existence
            if (!fs::exists(sr.path, ec)) {
                sr.exists = false;
                shardsExist = false;
                shardErrors.push_back("shard " + std::to_string(i) + " missing: " + sr.path);
                continue;
            }
            sr.exists = true;
            sr.bytes = fs::file_size(sr.path, ec);

            // Check canonical naming
            std::string filename = fs::path(sr.path).filename().string();
            uint32_t idx = 0, cnt = 0;
            if (!parse_shard_name(filename, idx, cnt)) {
                sr.valid_naming = false;
                shardNamingValid = false;
                shardErrors.push_back("shard " + std::to_string(i) + " non-canonical name: " + filename);
            } else {
                sr.valid_naming = true;

                // Check ordering
                if (static_cast<uint32_t>(i) != idx) {
                    shardOrderingValid = false;
                    shardErrors.push_back("shard index mismatch at position " +
                                          std::to_string(i) + ": got " + std::to_string(idx));
                }

                // Check shard_count consistency
                if (cnt != declaredShardCount) {
                    shardOrderingValid = false;
                    shardErrors.push_back("shard count mismatch: declared " +
                                          std::to_string(declaredShardCount) + ", got " +
                                          std::to_string(cnt));
                }
            }
        }

        // Check for duplicates
        std::unordered_map<std::string, int> pathCount;
        for (const auto& sr : declaredShards) {
            pathCount[sr.path]++;
        }
        for (const auto& [path, cnt] : pathCount) {
            if (cnt > 1) {
                uniqueShards = false;
                shardErrors.push_back("duplicate shard path: " + path);
            }
        }

        // Check shard count matches declared
        if (static_cast<uint32_t>(declaredShards.size()) != declaredShardCount) {
            shardOrderingValid = false;
            shardErrors.push_back("shard count mismatch: declared " +
                                  std::to_string(declaredShardCount) + ", found " +
                                  std::to_string(declaredShards.size()));
        }
    } else {
        // Single-shard package: the package itself is the only shard
        declaredShards.push_back({packagePath, 0, 1, true, true, fs::file_size(packagePath, ec)});
        declaredShardCount = 1;
    }

    // Parse tensor entries from metadata to check logical address geometry
    size_t tensorsPos = metadataJson.find("\"tensors\"");
    if (tensorsPos != std::string::npos) {
        size_t bracketPos = metadataJson.find('[', tensorsPos);
        if (bracketPos != std::string::npos) {
            size_t pos = bracketPos + 1;
            std::vector<LogicalRange> logicalRanges;
            uint64_t firstTensorOffset = UINT64_MAX;

            while (pos < metadataJson.size()) {
                skip_ws(metadataJson, pos);
                if (pos >= metadataJson.size() || metadataJson[pos] == ']') break;

                while (pos < metadataJson.size() && metadataJson[pos] != '{') ++pos;
                if (pos >= metadataJson.size()) break;
                ++pos;

                uint64_t offset = UINT64_MAX;
                uint64_t bytes = 0;

                while (pos < metadataJson.size() && metadataJson[pos] != '}') {
                    skip_ws(metadataJson, pos);
                    if (pos >= metadataJson.size() || metadataJson[pos] == '}') break;

                    std::string key;
                    if (!parse_json_string(metadataJson, pos, key)) break;
                    skip_ws(metadataJson, pos);
                    if (pos >= metadataJson.size() || metadataJson[pos] != ':') break;
                    ++pos;
                    skip_ws(metadataJson, pos);

                    if (key == "offset") {
                        if (!parse_json_uint(metadataJson, pos, offset)) break;
                    } else if (key == "bytes") {
                        if (!parse_json_uint(metadataJson, pos, bytes)) break;
                    } else {
                        if (!skip_json_value(metadataJson, pos)) break;
                    }
                    skip_ws(metadataJson, pos);
                    if (pos < metadataJson.size() && metadataJson[pos] == ',') ++pos;
                }

                if (offset != UINT64_MAX) {
                    logicalRanges.push_back({offset, offset + bytes});
                    if (offset < firstTensorOffset) firstTensorOffset = offset;
                }
            }

            // Sort by offset and check for gaps/overlaps
            std::sort(logicalRanges.begin(), logicalRanges.end());
            uint64_t currentEnd = 0;
            bool first = true;
            for (const auto& r : logicalRanges) {
                if (!first && r.start < currentEnd) {
                    noLogicalOverlaps = false;
                    shardErrors.push_back("logical overlap at " + std::to_string(r.start));
                }
                if (!first && r.start > currentEnd) {
                    noLogicalGaps = false;
                    shardErrors.push_back("logical gap at " + std::to_string(currentEnd));
                }
                currentEnd = (r.end > currentEnd) ? r.end : currentEnd;
                first = false;
            }
        }
    }

    // Execute single-shard range read verification
    // Read near the end of logical extent where tensor data always exists.
    // Avoid offset 0 because minimum packages may not have __reap_layout_prefix__.
    uint64_t testOffset = 0;
    if (logicalExtent >= 4096) {
        testOffset = logicalExtent - 4096;
    }

    std::string readErrStr;
    if (logicalExtent > 0) {
        uint64_t readBytes = (std::min)(static_cast<uint64_t>(4096), logicalExtent - testOffset);
        std::string readErr;
        if (!reader.readLogicalRange(testOffset, readBytes, (uint8_t*)nullptr, readErr)) {
            // nullptr may not be supported; try with a real buffer
            std::vector<uint8_t> testBuf(readBytes);
            if (!reader.readLogicalRange(testOffset, readBytes, testBuf.data(), readErr)) {
                singleShardReadOk = false;
                shardErrors.push_back("single-shard range read at offset " +
                                      std::to_string(testOffset) + " failed: " + readErr);
                readErrStr = readErr;
            }
        }
    }

    // Summary
    bool gatePass = shardNamingValid && shardOrderingValid && shardsExist &&
                    uniqueShards && noLogicalGaps && noLogicalOverlaps &&
                    singleShardReadOk && logicalExtent > 0;

    // Emit receipt
    std::ostringstream json;
    json << "{\n";
    json << "  \"schema\": \"rawrxd.reap.multi_shard.v2\",\n";
    json << "  \"gate\": \"B1_G08_multi_shard_support\",\n";
    json << "  \"package\": \"" << packagePath << "\",\n";
    json << "  \"package_open\": true,\n";
    json << "  \"pass\": " << (gatePass ? "true" : "false") << ",\n";
    json << "  \"summary\": {\n";
    json << "    \"declared_shard_count\": " << declaredShardCount << ",\n";
    json << "    \"metadata_shard_entries\": " << declaredShards.size() << ",\n";
    json << "    \"has_shard_paths\": " << (hasShardPaths ? "true" : "false") << ",\n";
    json << "    \"shard_naming_valid\": " << (shardNamingValid ? "true" : "false") << ",\n";
    json << "    \"shard_ordering_valid\": " << (shardOrderingValid ? "true" : "false") << ",\n";
    json << "    \"shards_exist\": " << (shardsExist ? "true" : "false") << ",\n";
    json << "    \"unique_shards\": " << (uniqueShards ? "true" : "false") << ",\n";
    json << "    \"no_logical_gaps\": " << (noLogicalGaps ? "true" : "false") << ",\n";
    json << "    \"no_logical_overlaps\": " << (noLogicalOverlaps ? "true" : "false") << ",\n";
    json << "    \"single_shard_read_ok\": " << (singleShardReadOk ? "true" : "false") << ",\n";
    json << "    \"logical_extent\": " << logicalExtent << ",\n";
    json << "    \"record_count\": " << recordCount << ",\n";
    json << "    \"test_read_offset\": " << testOffset << ",\n";
    if (!readErrStr.empty())
        json << "    \"test_read_error\": \"" << readErrStr << "\"\n";
    json << "  },\n";
    json << "  \"validation\": {\n";
    json << "    \"shard_identity_valid\": " << (shardNamingValid ? "true" : "false") << ",\n";
    json << "    \"shard_ordering_valid\": " << (shardOrderingValid ? "true" : "false") << ",\n";
    json << "    \"no_missing_shards\": " << (shardsExist ? "true" : "false") << ",\n";
    json << "    \"no_duplicate_shards\": " << (uniqueShards ? "true" : "false") << ",\n";
    json << "    \"no_logical_gaps\": " << (noLogicalGaps ? "true" : "false") << ",\n";
    json << "    \"no_logical_overlaps\": " << (noLogicalOverlaps ? "true" : "false") << ",\n";
    json << "    \"single_shard_range_read\": " << (singleShardReadOk ? "true" : "false") << "\n";
    json << "  }\n";
    json << "}\n";

    if (!outputPath.empty()) {
        std::ofstream out(outputPath, std::ios::trunc);
        if (!out) {
            std::fprintf(stderr, "ERROR: cannot write output: %s\n", outputPath.c_str());
            reader.close();
            return 1;
        }
        out << json.str();
        out.close();
        std::printf("RECEIPT_WRITTEN=%s\n", outputPath.c_str());
    } else {
        std::printf("%s", json.str().c_str());
    }

    std::printf("GATE08_PASS=%d\n", gatePass ? 1 : 0);
    std::printf("DECLARED_SHARD_COUNT=%u\n", declaredShardCount);
    std::printf("METADATA_SHARD_ENTRIES=%zu\n", declaredShards.size());
    std::printf("LOGICAL_EXTENT=%llu\n", (unsigned long long)logicalExtent);

    reader.close();
    return gatePass ? 0 : 1;
}
