// reap_entropy_decode.cpp — REAP Batch 1 Gate 03
// Entropy decoding: iterates all Enc::Entropy records in a .reapsc package,
// decodes each via the CPU reference decoder, and verifies decoded byte count.
// Usage: reap_entropy_decode.exe <package.reapsc> [--output <receipt.json>]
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
        std::fprintf(stderr, "Usage: reap_entropy_decode.exe <package.reapsc> [--output <receipt.json>]\n");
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

    PackageReader reader;
    std::string error;
    if (!reader.open(packagePath, error)) {
        std::fprintf(stderr, "ERROR: package open failed: %s\n", error.c_str());
        std::ostringstream json;
        json << "{\n";
        json << "  \"schema\": \"rawrxd.reap.entropy_decoding.v1\",\n";
        json << "  \"package\": \"" << jsonEscape(packagePath) << "\",\n";
        json << "  \"gate\": \"B1_G03_entropy_decoding\",\n";
        json << "  \"pass\": false,\n";
        json << "  \"open_error\": \"" << jsonEscape(error) << "\"\n";
        json << "}\n";
        if (!outputPath.empty()) {
            std::ofstream out(outputPath, std::ios::trunc);
            out << json.str();
            out.close();
        } else {
            std::printf("%s", json.str().c_str());
        }
        std::printf("GATE03_PASS=0\n");
        return 1;
    }

    uint64_t recordCount = reader.recordCount();
    uint64_t entropyRecordCount = reader.entropyRecordCount();

    // Iterate all entropy records and decode each via CPU reference decoder.
    uint64_t decodedCount = 0;
    uint64_t failedCount = 0;
    uint64_t totalDecodedBytes = 0;
    std::string firstError;

    std::vector<uint8_t> encoded;
    bool ok = reader.forEachEntropyRecord(
        [&](const PackageReader::EntropyRecordView& view,
            const uint8_t* encData, size_t encBytes) -> bool {
            std::vector<uint8_t> out(view.decodedBytes);
            std::string err;
            if (!reader.decodeEntropyRecordCpu(view.recordIndex, out.data(),
                                                out.size(), err)) {
                if (firstError.empty()) firstError = err;
                ++failedCount;
                return true; // continue iterating
            }
            ++decodedCount;
            totalDecodedBytes += view.decodedBytes;
            return true; // continue
        }, error);

    if (!ok && firstError.empty()) firstError = error;

    // Zero entropy records means there is nothing to decode — classify as
    // not applicable rather than a pass.
    bool gatePass = ok && entropyRecordCount > 0 && failedCount == 0 &&
                    decodedCount == entropyRecordCount;

    std::ostringstream json;
    json << "{\n";
    json << "  \"schema\": \"rawrxd.reap.entropy_decoding.v1\",\n";
    json << "  \"package\": \"" << jsonEscape(packagePath) << "\",\n";
    json << "  \"gate\": \"B1_G03_entropy_decoding\",\n";
    json << "  \"pass\": " << (gatePass ? "true" : "false") << ",\n";
    json << "  \"record_count\": " << recordCount << ",\n";
    json << "  \"entropy_record_count\": " << entropyRecordCount << ",\n";
    json << "  \"decoded_count\": " << decodedCount << ",\n";
    json << "  \"failed_count\": " << failedCount << ",\n";
    json << "  \"total_decoded_bytes\": " << totalDecodedBytes << ",\n";
    if (!firstError.empty())
        json << "  \"first_error\": \"" << jsonEscape(firstError) << "\",\n";
    json << "  \"all_entropy_records_decoded\": " << (decodedCount == entropyRecordCount ? "true" : "false") << "\n";
    json << "}\n";

    if (!outputPath.empty()) {
        std::ofstream out(outputPath, std::ios::trunc);
        out << json.str();
        out.close();
        std::printf("RECEIPT_WRITTEN=%s\n", outputPath.c_str());
    } else {
        std::printf("%s", json.str().c_str());
    }

    std::printf("GATE03_PASS=%d\n", gatePass ? 1 : 0);
    std::printf("ENTROPY_RECORD_COUNT=%llu\n", (unsigned long long)entropyRecordCount);
    std::printf("DECODED_COUNT=%llu\n", (unsigned long long)decodedCount);
    std::printf("FAILED_COUNT=%llu\n", (unsigned long long)failedCount);
    std::printf("TOTAL_DECODED_BYTES=%llu\n", (unsigned long long)totalDecodedBytes);

    reader.close();
    return gatePass ? 0 : 1;
}
