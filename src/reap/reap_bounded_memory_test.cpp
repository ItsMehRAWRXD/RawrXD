// reap_bounded_memory_test.cpp — REAP Batch 1 Gate 10
// Bounded memory consumption: measures peak RSS during sustained
// entropy record decoding and verifies it stays within declared budget.
// Usage: reap_bounded_memory_test.exe <package.reapsc> [--output <receipt.json>]
// Storage-independent; no RNG; fail-closed.

#ifdef _WIN32
#include <windows.h>
#include <psapi.h>
#endif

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

#ifdef _WIN32
static SIZE_T getPeakWorkingSet() {
    PROCESS_MEMORY_COUNTERS pmc;
    pmc.cb = sizeof(pmc);
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
        return pmc.PeakWorkingSetSize;
    }
    return 0;
}
#else
static SIZE_T getPeakWorkingSet() { return 0; }
#endif

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "Usage: reap_bounded_memory_test.exe <package.reapsc> [--output <receipt.json>]\n");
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
    uint64_t packageSize = fs::file_size(packagePath, ec);

    // Enable memoryless mode for this test
    _putenv_s("RAWRXD_REAPSELF_MEMORYLESS", "1");
    _putenv_s("RAWRXD_REAPSELF_DISK_CACHE", "0");

    SIZE_T peakBefore = getPeakWorkingSet();

    PackageReader reader;
    std::string error;
    if (!reader.open(packagePath, error)) {
        std::fprintf(stderr, "ERROR: package open failed: %s\n", error.c_str());
        return 1;
    }

    uint64_t recordCount = reader.recordCount();
    uint64_t entropyRecordCount = reader.entropyRecordCount();

    // Read all entropy records sequentially (simulating sustained inference)
    uint64_t decodedCount = 0;
    uint64_t failedCount = 0;
    uint64_t totalBytesDecoded = 0;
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
            totalBytesDecoded += view.decodedBytes;
            return true;
        }, error);

    if (!ok && firstError.empty()) firstError = error;

    SIZE_T peakAfter = getPeakWorkingSet();
    SIZE_T peakDelta = peakAfter > peakBefore ? peakAfter - peakBefore : 0;

    // Budget: package size + 50MB overhead for reader metadata, block tables, etc.
    uint64_t budgetBytes = packageSize + (50ull * 1024ull * 1024ull);
    bool withinBudget = (uint64_t)peakDelta <= budgetBytes;

    reader.close();

    bool gatePass = ok && decodedCount == entropyRecordCount && failedCount == 0 &&
                    withinBudget;

    std::ostringstream json;
    json << "{\n";
    json << "  \"schema\": \"rawrxd.reap.bounded_memory_consumption.v1\",\n";
    json << "  \"package\": \"" << jsonEscape(packagePath) << "\",\n";
    json << "  \"gate\": \"B1_G10_bounded_memory_consumption\",\n";
    json << "  \"pass\": " << (gatePass ? "true" : "false") << ",\n";
    json << "  \"package_size_bytes\": " << packageSize << ",\n";
    json << "  \"peak_working_set_before\": " << (unsigned long long)peakBefore << ",\n";
    json << "  \"peak_working_set_after\": " << (unsigned long long)peakAfter << ",\n";
    json << "  \"peak_delta_bytes\": " << (unsigned long long)peakDelta << ",\n";
    json << "  \"budget_bytes\": " << budgetBytes << ",\n";
    json << "  \"within_budget\": " << (withinBudget ? "true" : "false") << ",\n";
    json << "  \"record_count\": " << recordCount << ",\n";
    json << "  \"entropy_record_count\": " << entropyRecordCount << ",\n";
    json << "  \"decoded_count\": " << decodedCount << ",\n";
    json << "  \"failed_count\": " << failedCount << ",\n";
    json << "  \"total_bytes_decoded\": " << totalBytesDecoded << "\n";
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

    std::printf("GATE10_PASS=%d\n", gatePass ? 1 : 0);
    std::printf("PEAK_DELTA_BYTES=%llu\n", (unsigned long long)peakDelta);
    std::printf("BUDGET_BYTES=%llu\n", (unsigned long long)budgetBytes);
    std::printf("WITHIN_BUDGET=%d\n", withinBudget ? 1 : 0);

    return gatePass ? 0 : 1;
}
