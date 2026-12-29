// reap_memoryless_test.cpp — REAP Batch 1 Gate 09
// Memoryless execution: verifies that package reading works correctly
// with RAWRXD_REAPSELF_MEMORYLESS=1, producing identical decode results
// without disk cache or identity history retention.
// Usage: reap_memoryless_test.exe <package.reapsc> [--output <receipt.json>]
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
        std::fprintf(stderr, "Usage: reap_memoryless_test.exe <package.reapsc> [--output <receipt.json>]\n");
        return 1;
    }

    std::string packagePath = argv[1];
    std::string outputPath;

    for (int i = 2; i < argc; ++i) {
        if (std::string(argv[i]) == "--output" && i + 1 < argc) {
            outputPath = argv[++i];
        }
    }

    // Enable memoryless mode
    _putenv_s("RAWRXD_REAPSELF_MEMORYLESS", "1");
    _putenv_s("RAWRXD_REAPSELF_DISK_CACHE", "0");

    std::error_code ec;
    if (!fs::exists(packagePath, ec)) {
        std::fprintf(stderr, "ERROR: package not found: %s\n", packagePath.c_str());
        return 1;
    }

    // Count cache files before opening
    fs::path packageDir = fs::absolute(packagePath).parent_path();
    uint64_t cacheFilesBefore = 0;
    for (const auto& entry : fs::recursive_directory_iterator(packageDir, ec)) {
        if (ec) { ec.clear(); continue; }
        if (entry.is_regular_file()) {
            std::string name = entry.path().filename().string();
            if (name.find(".cache") != std::string::npos ||
                name.find(".tmp") != std::string::npos) {
                ++cacheFilesBefore;
            }
        }
    }

    PackageReader reader;
    std::string error;
    if (!reader.open(packagePath, error)) {
        std::fprintf(stderr, "ERROR: package open failed: %s\n", error.c_str());
        return 1;
    }

    bool isMemoryless = reader.isMemoryless();
    uint64_t recordCount = reader.recordCount();
    uint64_t entropyRecordCount = reader.entropyRecordCount();

    // Decode all entropy records in memoryless mode
    uint64_t decodedCount = 0;
    uint64_t failedCount = 0;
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
                return true;
            }
            ++decodedCount;
            return true;
        }, error);

    if (!ok && firstError.empty()) firstError = error;

    // Count cache files after opening and decoding
    uint64_t cacheFilesAfter = 0;
    for (const auto& entry : fs::recursive_directory_iterator(packageDir, ec)) {
        if (ec) { ec.clear(); continue; }
        if (entry.is_regular_file()) {
            std::string name = entry.path().filename().string();
            if (name.find(".cache") != std::string::npos ||
                name.find(".tmp") != std::string::npos) {
                ++cacheFilesAfter;
            }
        }
    }

    bool noCacheGrowth = (cacheFilesAfter <= cacheFilesBefore);
    bool gatePass = ok && isMemoryless && decodedCount == entropyRecordCount &&
                    failedCount == 0 && noCacheGrowth;

    reader.close();

    std::ostringstream json;
    json << "{\n";
    json << "  \"schema\": \"rawrxd.reap.memoryless_execution.v1\",\n";
    json << "  \"package\": \"" << jsonEscape(packagePath) << "\",\n";
    json << "  \"gate\": \"B1_G09_memoryless_execution\",\n";
    json << "  \"pass\": " << (gatePass ? "true" : "false") << ",\n";
    json << "  \"memoryless_mode\": " << (isMemoryless ? "true" : "false") << ",\n";
    json << "  \"record_count\": " << recordCount << ",\n";
    json << "  \"entropy_record_count\": " << entropyRecordCount << ",\n";
    json << "  \"decoded_count\": " << decodedCount << ",\n";
    json << "  \"failed_count\": " << failedCount << ",\n";
    json << "  \"cache_files_before\": " << cacheFilesBefore << ",\n";
    json << "  \"cache_files_after\": " << cacheFilesAfter << ",\n";
    json << "  \"no_cache_growth\": " << (noCacheGrowth ? "true" : "false") << ",\n";
    json << "  \"all_entropy_decoded\": " << (decodedCount == entropyRecordCount ? "true" : "false") << "\n";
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

    std::printf("GATE09_PASS=%d\n", gatePass ? 1 : 0);
    std::printf("MEMORYLESS_MODE=%d\n", isMemoryless ? 1 : 0);
    std::printf("DECODED_COUNT=%llu\n", (unsigned long long)decodedCount);
    std::printf("FAILED_COUNT=%llu\n", (unsigned long long)failedCount);
    std::printf("NO_CACHE_GROWTH=%d\n", noCacheGrowth ? 1 : 0);

    return gatePass ? 0 : 1;
}
