// entropy_gpu_parity_test.cpp - CPU-vs-Vulkan entropy decode parity over every
// Enc::Entropy record of a REAPSELF package.
//
// CPU reference : PackageReader::decodeEntropyRecordCpu (decodeIntoUncached).
// GPU candidate : VulkanCompute::SubmitEntropyAsync -> CompleteEntropyTicketToLease
//                 -> readDeviceLease -> ReleaseDeviceLease (device-resident path).
// Devices       : --ordinal N or --luid HEX (resolved via ResolvePhysicalOrdinalByLuid),
//                 repeatable. --concurrent runs one VulkanCompute per device on its
//                 own thread at the same time; otherwise devices run one after another.
// Exit 0 only if the record count matches --expect-blocks (when given) and every
// record is byte-identical on every device.
#include "deep2/ReapSelfContainedCodec.hpp"
#include "deep2/vulkan_compute.h"
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>
#include <chrono>
#include <latch>

using Deep2::VulkanCompute;
using Deep2::VulkanPhysicalInfo;
using Deep2::ReapSelf::PackageReader;

namespace {
struct Block {
    PackageReader::EntropyRecordView view;
    std::vector<uint8_t> enc, cpu;
};
struct DevResult {
    uint32_t ordinal = 0;
    std::string name;
    bool initOk = false;
    uint64_t checked = 0, matched = 0, mismatched = 0, gpuFailed = 0;
    std::vector<std::string> lines;
    uint64_t gpuDispatches = 0;
    uint64_t cpuFallbacks = 0;
    uint64_t startNs = 0;
    uint64_t endNs = 0;
    bool batched = false;
};

static uint64_t monotonicNowNs() noexcept {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
}

void runDevice(uint32_t ordinal, const std::vector<Block>& blocks, DevResult& res,
               uint64_t maxReport, std::latch* startBarrier = nullptr) {
    res.ordinal = ordinal;
    auto vk = std::make_unique<VulkanCompute>(ordinal);
    if (!vk->initialize()) { res.lines.push_back("init failed"); return; }
    res.initOk = true;
    res.name = vk->physicalInfo().name;
    vk->resetEntropyTelemetry();
    
    if (startBarrier) startBarrier->arrive_and_wait();
    
    res.startNs = monotonicNowNs();
    std::vector<uint8_t> gpu;
    char buf[512];
    for (const Block& b : blocks) {
        ++res.checked;
        const uint64_t rec = b.view.recordIndex;
        gpu.assign(b.cpu.size(), 0xCD);
        const int ticket = vk->SubmitEntropyAsync(b.enc.data(), b.enc.size(), b.cpu.size());
        int lease = -1;
        if (ticket > 0) lease = vk->CompleteEntropyTicketToLease(ticket, 10ull * 1000 * 1000 * 1000);
        bool ok = lease >= 0 && vk->readDeviceLease(lease, gpu.data(), gpu.size());
        if (lease >= 0) vk->ReleaseDeviceLease(lease);
        if (!ok) {
            ++res.gpuFailed;
            std::snprintf(buf, sizeof buf, "GPU_FAIL rec=%" PRIu64 " ticket=%d lease=%d enc=%u dec=%u",
                          rec, ticket, lease, b.view.encodedBytes, b.view.decodedBytes);
            res.lines.push_back(buf);
            continue;
        }
        if (std::memcmp(gpu.data(), b.cpu.data(), gpu.size()) == 0) { ++res.matched; continue; }
        ++res.mismatched;
        size_t first = 0, count = 0;
        bool have = false;
        for (size_t k = 0; k < gpu.size(); ++k)
            if (gpu[k] != b.cpu[k]) { if (!have) { first = k; have = true; } ++count; }
        if (res.mismatched <= maxReport) {
            std::snprintf(buf, sizeof buf,
                "MISMATCH rec=%" PRIu64 " logical=0x%" PRIx64 " enc=%u dec=%u bad_bytes=%zu first_off=%zu cpu=0x%02X gpu=0x%02X",
                rec, b.view.logicalOffset, b.view.encodedBytes, b.view.decodedBytes,
                count, first, b.cpu[first], gpu[first]);
            std::string line = buf;
            // up to 8 further differing offsets with exact values
            size_t shown = 0;
            for (size_t k = first + 1; k < gpu.size() && shown < 8; ++k)
                if (gpu[k] != b.cpu[k]) {
                    std::snprintf(buf, sizeof buf, " [%zu]=%02X/%02X", k, b.cpu[k], gpu[k]);
                    line += buf; ++shown;
                }
            res.lines.push_back(line);
        }
    }
    res.endNs = monotonicNowNs();
    res.gpuDispatches = vk->gpuEntropyDispatchCount();
    res.cpuFallbacks = vk->cpuEntropyFallbackCount();
}

// Batched path: submit up to tier blocks in one SubmitEntropyLeaseBatch call,
// then read back each lease and compare against CPU reference.
void runDeviceBatched(uint32_t ordinal, const std::vector<Block>& blocks, DevResult& res,
                      uint64_t maxReport, uint64_t tier) {
    res.ordinal = ordinal;
    auto vk = std::make_unique<VulkanCompute>(ordinal);
    if (!vk->initialize()) { res.lines.push_back("init failed"); return; }
    res.initOk = true;
    res.name = vk->physicalInfo().name;
    vk->resetEntropyTelemetry();

    res.startNs = monotonicNowNs();

    const uint64_t submitCount = std::min(tier, static_cast<uint64_t>(blocks.size()));

    std::vector<Deep2::VulkanCompute::EntropyBlockInput> inputs;
    inputs.reserve(submitCount);
    for (uint64_t i = 0; i < submitCount; ++i) {
        const Block& b = blocks[i];
        inputs.push_back({b.enc.data(), b.enc.size(), b.cpu.size()});
    }

    const std::vector<int> leases = vk->SubmitEntropyLeaseBatch(inputs);
    res.checked = static_cast<uint64_t>(leases.size());

    char buf[512];
    for (size_t i = 0; i < leases.size(); ++i) {
        const Block& b = blocks[i];
        const int lease = leases[i];
        std::vector<uint8_t> gpu(b.cpu.size(), 0xCD);
        bool ok = lease >= 0 && vk->readDeviceLease(lease, gpu.data(), gpu.size());
        if (lease >= 0) vk->ReleaseDeviceLease(lease);
        if (!ok) {
            ++res.gpuFailed;
            std::snprintf(buf, sizeof buf, "GPU_FAIL rec=%" PRIu64 " lease=%d enc=%u dec=%u",
                          b.view.recordIndex, lease, b.view.encodedBytes, b.view.decodedBytes);
            res.lines.push_back(buf);
            continue;
        }
        if (std::memcmp(gpu.data(), b.cpu.data(), gpu.size()) == 0) { ++res.matched; continue; }
        ++res.mismatched;
        size_t first = 0, count = 0;
        bool have = false;
        for (size_t k = 0; k < gpu.size(); ++k)
            if (gpu[k] != b.cpu[k]) { if (!have) { first = k; have = true; } ++count; }
        if (res.mismatched <= maxReport) {
            std::snprintf(buf, sizeof buf,
                "MISMATCH rec=%" PRIu64 " logical=0x%" PRIx64 " enc=%u dec=%u bad_bytes=%zu first_off=%zu cpu=0x%02X gpu=0x%02X",
                b.view.recordIndex, b.view.logicalOffset, b.view.encodedBytes, b.view.decodedBytes,
                count, first, b.cpu[first], gpu[first]);
            std::string line = buf;
            size_t shown = 0;
            for (size_t k = first + 1; k < gpu.size() && shown < 8; ++k)
                if (gpu[k] != b.cpu[k]) {
                    std::snprintf(buf, sizeof buf, " [%zu]=%02X/%02X", k, b.cpu[k], gpu[k]);
                    line += buf; ++shown;
                }
            res.lines.push_back(line);
        }
    }
    res.endNs = monotonicNowNs();
    res.gpuDispatches = vk->gpuEntropyDispatchCount();
    res.cpuFallbacks = vk->cpuEntropyFallbackCount();
}

void printResult(const DevResult& r) {
    std::printf("DEVICE ordinal=%u name=\"%s\" init=%d checked=%" PRIu64 " matched=%" PRIu64
                " mismatched=%" PRIu64 " gpu_failed=%" PRIu64 "\n",
                r.ordinal, r.name.c_str(), r.initOk ? 1 : 0, r.checked, r.matched,
                r.mismatched, r.gpuFailed);
    for (const auto& l : r.lines) std::printf("  ord%u %s\n", r.ordinal, l.c_str());
}
} // namespace

int main(int argc, char** argv) {
    std::string pkg;
    std::vector<uint32_t> ordinals;
    bool concurrent = false, list = false, batched = false;
    int64_t expect = -1;
    int64_t maxBlocks = -1;  // -1 = unlimited; --max-blocks N limits execution to first N blocks
    uint64_t maxReport = 64;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> const char* { return (i + 1 < argc) ? argv[++i] : nullptr; };
        if (a == "--package") { const char* v = next(); if (v) pkg = v; }
        else if (a == "--ordinal") { const char* v = next(); if (v) ordinals.push_back((uint32_t)std::strtoul(v, nullptr, 10)); }
        else if (a == "--luid") {
            const char* v = next(); if (!v) return 2;
            uint32_t o = 0;
            const uint64_t luid = std::strtoull(v, nullptr, 16);
            if (!VulkanCompute::ResolvePhysicalOrdinalByLuid(luid, o)) {
                std::fprintf(stderr, "no Vulkan device with LUID %s\n", v); return 2;
            }
            ordinals.push_back(o);
        }
        else if (a == "--name") {
            // Select by substring of the Vulkan device name (stable across reboots,
            // unlike LUID / enumeration ordinal).
            const char* v = next(); if (!v) return 2;
            bool found = false;
            for (const VulkanPhysicalInfo& d : VulkanCompute::EnumeratePhysicalDevices())
                if (d.name.find(v) != std::string::npos) { ordinals.push_back(d.ordinal); found = true; break; }
            if (!found) { std::fprintf(stderr, "no Vulkan device name contains '%s'\n", v); return 2; }
        }        else if (a == "--concurrent") concurrent = true;
        else if (a == "--list-devices") list = true;
        else if (a == "--expect-blocks") { const char* v = next(); if (v) expect = std::strtoll(v, nullptr, 10); }
        else if (a == "--max-blocks") { const char* v = next(); if (v) maxBlocks = std::strtoll(v, nullptr, 10); }
        else if (a == "--max-report") { const char* v = next(); if (v) maxReport = std::strtoull(v, nullptr, 10); }
        else if (a == "--batched") batched = true;
        else { std::fprintf(stderr, "unknown arg %s\n", a.c_str()); return 2; }
    }
    if (list) {
        for (const VulkanPhysicalInfo& d : VulkanCompute::EnumeratePhysicalDevices())
            std::printf("VKDEV ordinal=%u name=\"%s\" vendor=0x%04X device=0x%04X luid=%016" PRIX64 " luid_valid=%d localGB=%.2f\n",
                        d.ordinal, d.name.c_str(), d.vendorId, d.deviceId, d.luid,
                        d.luidValid ? 1 : 0, d.deviceLocalBytes / 1073741824.0);
        if (pkg.empty()) return 0;
    }
    if (pkg.empty() || ordinals.empty()) {
        std::fprintf(stderr, "usage: --package P (--ordinal N | --luid HEX)... [--concurrent] [--expect-blocks N] [--max-blocks N]\n");
        return 2;
    }
    PackageReader reader;
    std::string err;
    if (!reader.open(pkg, err)) { std::fprintf(stderr, "open failed: %s\n", err.c_str()); return 3; }
    const uint64_t n = reader.entropyRecordCount();
    std::printf("PACKAGE %s records=%" PRIu64 " entropy_records=%" PRIu64 "\n", pkg.c_str(),
                reader.recordCount(), n);
    if (n == UINT64_MAX) { std::fprintf(stderr, "record table unreadable\n"); return 3; }
    std::vector<Block> blocks;
    uint64_t cpuFail = 0;
    const bool ok = reader.forEachEntropyRecord(
        [&](const PackageReader::EntropyRecordView& v, const uint8_t* e, size_t eb) {
            Block b; b.view = v; b.enc.assign(e, e + eb); b.cpu.resize(v.decodedBytes);
            std::string derr;
            if (!reader.decodeEntropyRecordCpu(v.recordIndex, b.cpu.data(), b.cpu.size(), derr)) {
                std::printf("CPU_FAIL rec=%" PRIu64 " %s\n", v.recordIndex, derr.c_str());
                ++cpuFail; return true;
            }
            blocks.push_back(std::move(b));
            return true;
        }, err);
    if (!ok) { std::fprintf(stderr, "entropy view failed: %s\n", err.c_str()); return 3; }
    std::printf("CPU_REFERENCE decoded=%zu failed=%" PRIu64 "\n", blocks.size(), cpuFail);
    if (maxBlocks >= 0) {
        if (maxBlocks <= 0) {
            std::fprintf(stderr, "[ERR] --max-blocks must be > 0 (got %lld)\n", maxBlocks);
            return 2;
        }
        if (blocks.size() > static_cast<size_t>(maxBlocks)) {
            blocks.resize(static_cast<size_t>(maxBlocks));
            std::printf("MAX_BLOCKS truncated decoded=%zu to %" PRId64 "\n", blocks.size(), maxBlocks);
        }
    }

    bool pass = cpuFail == 0 && (expect < 0 || (uint64_t)expect == blocks.size());
    if (expect >= 0 && (uint64_t)expect != blocks.size())
        std::printf("COUNT_MISMATCH expected=%" PRId64 " actual=%zu\n", expect, blocks.size());

    std::vector<DevResult> results(ordinals.size());
    if (concurrent) {
        std::latch startBarrier(ordinals.size());
        std::vector<std::thread> ts;
        for (size_t i = 0; i < ordinals.size(); ++i)
            ts.emplace_back([&, i] { if (batched) runDeviceBatched(ordinals[i], blocks, results[i], maxReport, expect); else runDevice(ordinals[i], blocks, results[i], maxReport, &startBarrier); });
        for (auto& t : ts) t.join();
        
        // Concurrent overlap verification
        if (ordinals.size() >= 2) {
            uint64_t overlapStart = 0;
            uint64_t overlapEnd = UINT64_MAX;
            for (const auto& r : results) {
                if (r.startNs > overlapStart) overlapStart = r.startNs;
                if (r.endNs < overlapEnd) overlapEnd = r.endNs;
            }
            int64_t overlapNs = 0;
            if (overlapEnd > overlapStart) {
                overlapNs = static_cast<int64_t>(overlapEnd - overlapStart);
            }
            std::printf("CONCURRENT_OVERLAP overlap_ms=%.3f",
                        static_cast<double>(overlapNs) / 1e6);
            for (const auto& r : results) {
                std::printf(" gpu%u_dispatches=%llu gpu%u_fallbacks=%llu",
                            r.ordinal, static_cast<unsigned long long>(r.gpuDispatches),
                            r.ordinal, static_cast<unsigned long long>(r.cpuFallbacks));
            }
            std::printf("\n");
            
            // Verify telemetry
            const bool telemetryValid = (overlapNs > 0);
            for (const auto& r : results) {
                if (r.cpuFallbacks != 0) { pass = false; }
                if (batched) {
                    if (r.gpuDispatches == 0) { pass = false; }
                } else {
                    if (r.gpuDispatches < r.checked) { pass = false; }
                }
            }
            if (!telemetryValid) {
                std::printf("TELEMETRY_WARNING: No concurrent overlap detected (overlapNs=%lld)\n", overlapNs);
                pass = false;
            }
        }
    } else {
        for (size_t i = 0; i < ordinals.size(); ++i) {
            if (batched) runDeviceBatched(ordinals[i], blocks, results[i], maxReport, expect);
            else runDevice(ordinals[i], blocks, results[i], maxReport);
        }
    }
    for (const auto& r : results) {
        printResult(r);
        std::printf("  TELEMETRY gpu_dispatches=%llu cpu_fallbacks=%llu\n",
                    static_cast<unsigned long long>(r.gpuDispatches),
                    static_cast<unsigned long long>(r.cpuFallbacks));
        if (!r.initOk || r.mismatched || r.gpuFailed || r.matched != r.checked) pass = false;
        if (r.cpuFallbacks != 0) {
            std::printf("  TELEMETRY_FAIL: cpu_fallbacks=%llu (expected 0)\n",
                        static_cast<unsigned long long>(r.cpuFallbacks));
            pass = false;
        }
        if (batched) {
            if (r.gpuDispatches == 0) {
                std::printf("  TELEMETRY_FAIL: gpu_dispatches=%llu (expected >= 1 for batched)\n",
                            static_cast<unsigned long long>(r.gpuDispatches));
                pass = false;
            }
        } else {
            if (r.gpuDispatches < r.checked) {
                std::printf("  TELEMETRY_FAIL: gpu_dispatches=%llu < checked=%llu\n",
                            static_cast<unsigned long long>(r.gpuDispatches),
                            static_cast<unsigned long long>(r.checked));
                pass = false;
            }
        }
    }
    const char* modeLabel = batched ? (concurrent ? "concurrent+batched" : "single+batched") : (concurrent ? "concurrent" : "sequential");
    std::printf("ENTROPY_PARITY mode=%s devices=%zu %s\n", modeLabel,
                ordinals.size(), pass ? "PASS" : "FAIL");
    return pass ? 0 : 1;
}