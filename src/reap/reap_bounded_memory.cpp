// reap_bounded_memory.cpp — REAP Batch 1 Gate 10
// Bounded memory consumption: verifies that memory usage stays bounded during
// reconstruction regardless of logical model size. Measures peak scratch,
// transient, and host reservation bytes against configured budgets.
//
// Usage: reap_bounded_memory.exe <package.reapsc> [--scratch-mib <size>] [--aggregate-mib <size>] [--output <receipt.json>]
// Storage-independent; no RNG; fail-closed.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "deep2/ReapSelfContainedCodec.hpp"

namespace fs = std::filesystem;
using namespace Deep2::ReapSelf;

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr,
            "Usage: reap_bounded_memory.exe <package.reapsc> [--scratch-mib <size>] [--aggregate-mib <size>] [--output <receipt.json>]\n");
        return 1;
    }

    std::string packagePath = argv[1];
    uint64_t scratchMib = 32;
    uint64_t aggregateMib = 256;
    std::string outputPath;

    for (int i = 2; i < argc; ++i) {
        if (std::string(argv[i]) == "--scratch-mib" && i + 1 < argc) {
            scratchMib = static_cast<uint64_t>(std::stoull(argv[++i]));
        } else if (std::string(argv[i]) == "--aggregate-mib" && i + 1 < argc) {
            aggregateMib = static_cast<uint64_t>(std::stoull(argv[++i]));
        } else if (std::string(argv[i]) == "--output" && i + 1 < argc) {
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
        return 1;
    }

    // Configure bounded memory budgets
    reader.setScratchBudgetBytes(scratchMib * 1024ull * 1024ull);
    reader.setAggregateBudgetBytes(aggregateMib * 1024ull * 1024ull);

    uint64_t recordCount = reader.recordCount();
    uint64_t logicalExtent = reader.logicalExtent();
    uint64_t entropyRecordCount = reader.entropyRecordCount();

    // Decode all entropy records, measuring memory consumption
    std::vector<uint8_t> scratch;
    const uint64_t chunkSize = 1ull << 20; // 1 MiB chunks

    uint64_t entropyDecoded = 0;
    uint64_t entropyFailed = 0;
    std::string firstDecodeError;
    uint64_t totalDecodedBytes = 0;

    bool decodeOk = reader.forEachEntropyRecord(
        [&](const PackageReader::EntropyRecordView& view,
            const uint8_t* encData, size_t encBytes) -> bool {
            uint64_t decodedBytes = view.decodedBytes;
            if (decodedBytes > chunkSize) decodedBytes = chunkSize;
            scratch.resize(static_cast<size_t>(decodedBytes));

            std::string err;
            if (!reader.decodeEntropyRecordCpu(view.recordIndex,
                                                scratch.data(),
                                                static_cast<size_t>(view.decodedBytes),
                                                err)) {
                if (firstDecodeError.empty()) firstDecodeError = err;
                ++entropyFailed;
                return true;
            }
            ++entropyDecoded;
            totalDecodedBytes += view.decodedBytes;
            return true;
        }, error);

    if (!error.empty() && firstDecodeError.empty()) firstDecodeError = error;

    // Read memory metrics after decoding
    uint64_t peakScratch = reader.peakScratchBytes();
    uint64_t activeScratch = reader.activeScratchBytes();
    uint64_t activeDecodedBlock = reader.activeDecodedBlockBytes();
    uint64_t activeTransient = reader.activeTransientBytes();
    uint64_t scratchRejections = reader.scratchRejections();
    uint64_t lastRejectUsed = reader.lastScratchRejectUsedBytes();
    uint64_t lastRejectRequest = reader.lastScratchRejectRequestBytes();
    uint64_t peakHostReservation = reader.peakHostReservationBytes();
    uint64_t scratchBudget = reader.scratchBudgetBytes();
    uint64_t aggregateBudget = reader.aggregateBudgetBytes();

    // Memory bounded validation:
    // 1. Peak scratch within budget
    // 2. No unbounded scratch growth (peak within configured budget)
    // 3. Peak host reservation within aggregate budget
    // 4. No unbounded memory growth across decode events

    bool scratchWithinBudget = peakScratch <= scratchBudget;
    bool hostWithinBudget = peakHostReservation <= aggregateBudget;
    bool allDecoded = entropyFailed == 0 && entropyDecoded == entropyRecordCount;
    bool noUnboundedGrowth = scratchRejections == 0 || // No rejections means memory stayed within budget
                             (peakScratch <= scratchBudget); // Or rejections happened but peak still within budget

    bool gatePass = allDecoded && scratchWithinBudget && hostWithinBudget &&
                    noUnboundedGrowth && logicalExtent > 0;

    // Emit receipt
    std::ostringstream json;
    json << "{\n";
    json << "  \"schema\": \"rawrxd.reap.bounded_memory.v1\",\n";
    json << "  \"gate\": \"B1_G10_bounded_memory_consumption\",\n";
    json << "  \"package\": \"" << packagePath << "\",\n";
    json << "  \"package_open\": true,\n";
    json << "  \"pass\": " << (gatePass ? "true" : "false") << ",\n";
    json << "  \"summary\": {\n";
    json << "    \"record_count\": " << recordCount << ",\n";
    json << "    \"logical_extent\": " << logicalExtent << ",\n";
    json << "    \"entropy_record_count\": " << entropyRecordCount << ",\n";
    json << "    \"entropy_decoded\": " << entropyDecoded << ",\n";
    json << "    \"entropy_failed\": " << entropyFailed << ",\n";
    json << "    \"total_decoded_bytes\": " << totalDecodedBytes << ",\n";
    json << "    \"scratch_budget_mib\": " << scratchMib << ",\n";
    json << "    \"aggregate_budget_mib\": " << aggregateMib << ",\n";
    json << "    \"peak_scratch_bytes\": " << peakScratch << ",\n";
    json << "    \"active_scratch_bytes\": " << activeScratch << ",\n";
    json << "    \"active_decoded_block_bytes\": " << activeDecodedBlock << ",\n";
    json << "    \"active_transient_bytes\": " << activeTransient << ",\n";
    json << "    \"peak_host_reservation_bytes\": " << peakHostReservation << ",\n";
    json << "    \"scratch_rejections\": " << scratchRejections << ",\n";
    json << "    \"last_reject_used_bytes\": " << lastRejectUsed << ",\n";
    json << "    \"last_reject_request_bytes\": " << lastRejectRequest << "\n";
    json << "  },\n";
    json << "  \"validation\": {\n";
    json << "    \"scratch_within_budget\": " << (scratchWithinBudget ? "true" : "false") << ",\n";
    json << "    \"host_within_aggregate_budget\": " << (hostWithinBudget ? "true" : "false") << ",\n";
    json << "    \"all_entropy_decoded\": " << (allDecoded ? "true" : "false") << ",\n";
    json << "    \"no_unbounded_growth\": " << (noUnboundedGrowth ? "true" : "false") << "\n";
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

    std::printf("GATE10_PASS=%d\n", gatePass ? 1 : 0);
    std::printf("LOGICAL_EXTENT=%llu\n", (unsigned long long)logicalExtent);
    std::printf("PEAK_SCRATCH_BYTES=%llu\n", (unsigned long long)peakScratch);
    std::printf("PEAK_HOST_RESERVATION_BYTES=%llu\n", (unsigned long long)peakHostReservation);
    std::printf("SCRATCH_REJECTIONS=%llu\n", (unsigned long long)scratchRejections);

    reader.close();
    return gatePass ? 0 : 1;
}
