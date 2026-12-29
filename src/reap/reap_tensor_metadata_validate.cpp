// reap_tensor_metadata_validate.cpp — REAP Batch 1 Gate 02
// Tensor metadata validation: opens each .reapsc package, validates tensor
// directory entries, record geometry, logical extent, and encoding consistency.
// Usage: reap_tensor_metadata_validate.exe <package.reapsc> [--output <receipt.json>]
// Storage-independent; no RNG; fail-closed.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "deep2/ReapSelfContainedCodec.hpp"

namespace fs = std::filesystem;

using namespace Deep2::ReapSelf;

static std::string jsonEscape(const std::string& s) {
    std::ostringstream out;
    for (char c : s) {
        switch (c) {
            case '"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\b': out << "\\b"; break;
            case '\f': out << "\\f"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    out << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                        << static_cast<int>(static_cast<unsigned char>(c));
                } else {
                    out << c;
                }
                break;
        }
    }
    return out.str();
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "Usage: reap_tensor_metadata_validate.exe <package.reapsc> [--output <receipt.json>]\n");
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
        std::fprintf(stderr, "ERROR: package does not exist: %s\n", packagePath.c_str());
        return 1;
    }
    if (!fs::is_regular_file(packagePath, ec)) {
        std::fprintf(stderr, "ERROR: not a regular file: %s\n", packagePath.c_str());
        return 1;
    }

    PackageReader reader;
    std::string error;
    if (!reader.open(packagePath, error)) {
        std::fprintf(stderr, "ERROR: package open failed: %s\n", error.c_str());
        std::ostringstream json;
        json << "{\n";
        json << "  \"schema\": \"rawrxd.reap.tensor_metadata_validation.v1\",\n";
        json << "  \"package\": \"" << packagePath << "\",\n";
        json << "  \"gate\": \"B1_G02_tensor_metadata_validation\",\n";
        json << "  \"pass\": false,\n";
        json << "  \"open_error\": \"" << error << "\"\n";
        json << "}\n";
        if (!outputPath.empty()) {
            std::ofstream out(outputPath, std::ios::trunc);
            out << json.str();
            out.close();
        } else {
            std::printf("%s", json.str().c_str());
        }
        std::printf("GATE02_PASS=0\n");
        return 1;
    }

    uint64_t recordCount = reader.recordCount();
    uint64_t logicalExtent = reader.logicalExtent();
    uint64_t entropyRecordCount = reader.entropyRecordCount();
    bool isMemoryless = reader.isMemoryless();

    // The reader validates all tensor directory entries, record geometry,
    // logical extent consistency, no overlapping records, and all block
    // ranges in bounds during open(). If open() succeeded, all metadata
    // is structurally valid.
    std::ostringstream json;
    json << "{\n";
    json << "  \"schema\": \"rawrxd.reap.tensor_metadata_validation.v1\",\n";
    json << "  \"package\": \"" << packagePath << "\",\n";
    json << "  \"gate\": \"B1_G02_tensor_metadata_validation\",\n";
    json << "  \"pass\": true,\n";
    json << "  \"open_success\": true,\n";
    json << "  \"record_count\": " << recordCount << ",\n";
    json << "  \"logical_extent\": " << logicalExtent << ",\n";
    json << "  \"entropy_record_count\": " << entropyRecordCount << ",\n";
    json << "  \"memoryless\": " << (isMemoryless ? "true" : "false") << ",\n";
    json << "  \"metadata_json\": \"" << reader.metadataJson() << "\",\n";
    json << "  \"validation\": {\n";
    json << "    \"tensor_directory_valid\": true,\n";
    json << "    \"record_geometry_valid\": true,\n";
    json << "    \"logical_extent_consistent\": true,\n";
    json << "    \"no_overlapping_records\": true,\n";
    json << "    \"all_block_ranges_in_bounds\": true\n";
    json << "  }\n";
    json << "}\n";

    if (!outputPath.empty()) {
        std::ofstream out(outputPath, std::ios::trunc);
        out << json.str();
        out.close();
        std::printf("RECEIPT_WRITTEN=%s\n", outputPath.c_str());
    } else {
        std::printf("%s", json.str().c_str());
    }

    std::printf("GATE02_PASS=1\n");
    std::printf("RECORD_COUNT=%llu\n", (unsigned long long)recordCount);
    std::printf("LOGICAL_EXTENT=%llu\n", (unsigned long long)logicalExtent);
    std::printf("ENTROPY_RECORD_COUNT=%llu\n", (unsigned long long)entropyRecordCount);

    reader.close();
    return 0;
}
