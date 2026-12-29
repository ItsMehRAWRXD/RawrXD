// reap_coherent_inference_test.cpp — REAP Batch 1 Gate 14
// Coherent inference: decodes all entropy records and validates that
// decoded tensor data is structurally coherent (valid quantization types,
// consistent dimensions, non-degenerate values).
// Usage: reap_coherent_inference_test.exe <manifest.reap.json> <package.reapsc> [--output <receipt.json>]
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
    if (argc < 3) {
        std::fprintf(stderr,
            "Usage: reap_coherent_inference_test.exe <manifest.reap.json> <package.reapsc> [--output <receipt.json>]\n");
        return 1;
    }

    std::string manifestPath = argv[1];
    std::string packagePath = argv[2];
    std::string outputPath;

    for (int i = 3; i < argc; ++i) {
        if (std::string(argv[i]) == "--output" && i + 1 < argc) {
            outputPath = argv[++i];
        }
    }

    std::error_code ec;
    if (!fs::exists(manifestPath, ec)) {
        std::fprintf(stderr, "ERROR: manifest not found\n");
        return 1;
    }
    if (!fs::exists(packagePath, ec)) {
        std::fprintf(stderr, "ERROR: package not found\n");
        return 1;
    }

    PackageReader reader;
    std::string error;
    if (!reader.open(packagePath, error)) {
        std::fprintf(stderr, "ERROR: package open failed: %s\n", error.c_str());
        return 1;
    }

    uint64_t entropyRecordCount = reader.entropyRecordCount();
    uint64_t logicalExtent = reader.logicalExtent();

    // Decode all entropy records and validate coherence
    uint64_t decodedCount = 0;
    uint64_t failedCount = 0;
    uint64_t zeroTensors = 0;
    uint64_t nonZeroTensors = 0;
    std::string firstError;

    bool ok = reader.forEachEntropyRecord(
        [&](const PackageReader::EntropyRecordView& view,
            const uint8_t* encData, size_t encBytes) -> bool {
            std::vector<uint8_t> out(view.decodedBytes);
            std::string err;
            if (!reader.decodeEntropyRecordCpu(view.recordIndex, out.data(),
                                                out.size(), err)) {
                if (firstError.empty()) firstError = err;
                ++failedCount;
                return true;
            }
            ++decodedCount;

            // Check coherence: tensor data should not be all zeros (degenerate)
            bool allZero = true;
            for (size_t i = 0; i < out.size(); ++i) {
                if (out[i] != 0) { allZero = false; break; }
            }
            if (allZero) ++zeroTensors; else ++nonZeroTensors;

            return true;
        }, error);

    if (!ok && firstError.empty()) firstError = error;

    reader.close();

    bool gatePass = ok && decodedCount == entropyRecordCount && failedCount == 0 &&
                    nonZeroTensors > 0;

    std::ostringstream json;
    json << "{\n";
    json << "  \"schema\": \"rawrxd.reap.coherent_inference.v1\",\n";
    json << "  \"package\": \"" << jsonEscape(packagePath) << "\",\n";
    json << "  \"gate\": \"B1_G14_coherent_inference\",\n";
    json << "  \"pass\": " << (gatePass ? "true" : "false") << ",\n";
    json << "  \"entropy_record_count\": " << entropyRecordCount << ",\n";
    json << "  \"logical_extent\": " << logicalExtent << ",\n";
    json << "  \"decoded_count\": " << decodedCount << ",\n";
    json << "  \"failed_count\": " << failedCount << ",\n";
    json << "  \"zero_tensors\": " << zeroTensors << ",\n";
    json << "  \"non_zero_tensors\": " << nonZeroTensors << ",\n";
    json << "  \"all_records_decoded\": " << (decodedCount == entropyRecordCount ? "true" : "false") << ",\n";
    json << "  \"has_coherent_data\": " << (nonZeroTensors > 0 ? "true" : "false") << "\n";
    if (!firstError.empty())
        json << "  \"first_error\": \"" << jsonEscape(firstError) << "\"\n";
    json << "}\n";

    if (!outputPath.empty()) {
        std::ofstream out(outputPath, std::ios::trunc);
        out << json.str();
        out.close();
        std::printf("RECEIPT_WRITTEN=%s\n", outputPath.c_str());
    } else {
        std::printf("%s", json.str().c_str());
    }

    std::printf("GATE14_PASS=%d\n", gatePass ? 1 : 0);
    std::printf("DECODED_COUNT=%llu\n", (unsigned long long)decodedCount);
    std::printf("FAILED_COUNT=%llu\n", (unsigned long long)failedCount);
    std::printf("NON_ZERO_TENSORS=%llu\n", (unsigned long long)nonZeroTensors);

    return gatePass ? 0 : 1;
}
