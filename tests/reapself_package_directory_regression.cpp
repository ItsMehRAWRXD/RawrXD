#include "deep2/ReapSelfContainedCodec.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <atomic>
#include <vector>

namespace {
void put32(std::ostream& out, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) out.put(static_cast<char>(value >> (8 * i)));
}
void put64(std::ostream& out, uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) out.put(static_cast<char>(value >> (8 * i)));
}
struct Tensor { std::string name; uint64_t first; uint64_t count; };
struct Record { uint64_t logical; uint64_t payload; uint32_t decoded; uint32_t encoded; uint32_t ref; uint8_t kind; };

bool writePackage(const std::filesystem::path& path,
                  const std::vector<Tensor>& tensors,
                  const std::vector<uint8_t>& payload,
                  const std::vector<Record>& records,
                  uint32_t directoryCountOverride = UINT32_MAX) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write("REAPSC", 6);
    put32(out, 2);
    put64(out, 2);
    out.write("{}", 2);
    put32(out, static_cast<uint32_t>(tensors.size()));
    for (const auto& tensor : tensors) {
        put32(out, static_cast<uint32_t>(tensor.name.size()));
        out.write(tensor.name.data(), static_cast<std::streamsize>(tensor.name.size()));
        put64(out, tensor.first);
        put64(out, tensor.count);
    }
    if (!payload.empty())
        out.write(reinterpret_cast<const char*>(payload.data()),
                  static_cast<std::streamsize>(payload.size()));
    put32(out, directoryCountOverride == UINT32_MAX
        ? static_cast<uint32_t>(records.size()) : directoryCountOverride);
    for (const auto& record : records) {
        put64(out, record.logical);
        put64(out, record.payload);
        put32(out, record.decoded);
        put32(out, record.encoded);
        put32(out, record.ref);
        out.put(static_cast<char>(record.kind));
    }
    put32(out, static_cast<uint32_t>(records.size()));
    out.flush();
    return static_cast<bool>(out);
}
bool opens(const std::filesystem::path& path, bool expected) {
    Deep2::ReapSelf::PackageReader reader;
    std::string error;
    const bool actual = reader.open(path.string(), error);
    reader.close();
    return actual == expected;
}
bool readsExact(const std::filesystem::path& path, uint64_t offset,
                const std::vector<uint8_t>& expected) {
    Deep2::ReapSelf::PackageReader reader;
    std::string error;
    if (!reader.open(path.string(), error)) return false;
    std::vector<uint8_t> actual(expected.size());
    const bool ok = reader.readLogicalRange(offset, actual.size(), actual.data(), error);
    reader.close();
    return ok && actual == expected;
}
bool closeAndReopen(const std::filesystem::path& first,
                    const std::filesystem::path& second) {
    Deep2::ReapSelf::PackageReader reader;
    std::string error;
    std::array<uint8_t, 1> out{};
    if (!reader.open(first.string(), error) ||
        !reader.readLogicalRange(0, 1, out.data(), error) || out[0] != 0x5a)
        return false;
    reader.close();
    if (!reader.open(second.string(), error)) return false;
    out[0] = 0;
    const bool ok = reader.readLogicalRange(0, 1, out.data(), error) && out[0] == 0xa5;
    reader.close();
    return ok;
}
bool independentReaders(const std::filesystem::path& first,
                        const std::filesystem::path& second) {
    Deep2::ReapSelf::PackageReader a, b;
    std::string errorA, errorB;
    if (!a.open(first.string(), errorA) || !b.open(second.string(), errorB)) return false;
    std::atomic<bool> ok{true};
    std::thread ta([&] {
        std::array<uint8_t, 1> out{};
        std::string error;
        if (!a.readLogicalRange(0, out.size(), out.data(), error) || out[0] != 0x5a)
            ok.store(false, std::memory_order_relaxed);
    });
    std::thread tb([&] {
        std::array<uint8_t, 1> out{};
        std::string error;
        if (!b.readLogicalRange(0, out.size(), out.data(), error) || out[0] != 0xa5)
            ok.store(false, std::memory_order_relaxed);
    });
    ta.join();
    tb.join();
    a.close();
    b.close();
    return ok.load(std::memory_order_relaxed);
}
bool rereadsWithoutCache(const std::filesystem::path& path,
                         const std::vector<uint8_t>& expected) {
    Deep2::ReapSelf::PackageReader reader;
    std::string error;
    if (!reader.open(path.string(), error)) return false;
    reader.setCacheBudgetBytes(0);
    for (unsigned i = 0; i < 4; ++i) {
        std::vector<uint8_t> actual(expected.size());
        if (!reader.readLogicalRange(0, actual.size(), actual.data(), error) ||
            actual != expected) {
            reader.close();
            return false;
        }
    }
    const bool decodedRepeatedly = reader.decodeEvents() >= 4;
    reader.close();
    return decodedRepeatedly;
}
bool concurrentReadsExact(const std::filesystem::path& path,
                          const std::vector<uint8_t>& expected) {
    Deep2::ReapSelf::PackageReader reader;
    std::string error;
    constexpr uint64_t budget = 1ull << 20;
    if (!reader.setScratchBudgetBytes(budget) || !reader.open(path.string(), error))
        return false;
    std::atomic<bool> ok{true};
    std::vector<std::thread> workers;
    for (unsigned i = 0; i < 8; ++i) {
        workers.emplace_back([&] {
            std::vector<uint8_t> actual(expected.size());
            std::string localError;
            if (!reader.readLogicalRange(0, actual.size(), actual.data(), localError) ||
                actual != expected) ok.store(false, std::memory_order_relaxed);
        });
    }
    for (auto& worker : workers) worker.join();
    const bool scratchBounded = reader.peakScratchBytes() > 0 &&
        reader.peakScratchBytes() <= budget && reader.activeScratchBytes() == 0;
    reader.close();
    return ok.load(std::memory_order_relaxed) && scratchBounded;
}
}

int main() {
    const auto root = std::filesystem::temp_directory_path();
    const auto stem = "rawrxd-reapself-directory-" +
        std::to_string(static_cast<unsigned long long>(
            std::filesystem::file_time_type::clock::now().time_since_epoch().count()));
    const auto path = root / (stem + ".reapsc");
    const auto cleanup = [&] { std::error_code ec; std::filesystem::remove(path, ec); };
    const std::vector<uint8_t> oneByte{0x5a};
    const std::vector<Record> oneRecord{{0, 0, 1, 1, 0, 0}};
    int failures = 0;
    auto check = [&](const char* name, bool ok) {
        if (!ok) { std::fprintf(stderr, "FAIL %s\n", name); ++failures; }
    };
    std::atomic<uint64_t> snapshotBucket{0};
    bool earlySnapshots = false;
    for (uint64_t request = 1; request < 20; ++request)
        earlySnapshots = earlySnapshots || Deep2::ReapSelf::claimStatsSnapshot(snapshotBucket, request);
    check("stats-snapshot-waits-for-20-requests", !earlySnapshots);
    check("stats-snapshot-claims-request-20", Deep2::ReapSelf::claimStatsSnapshot(snapshotBucket, 20));
    check("stats-snapshot-does-not-repeat-in-bucket", !Deep2::ReapSelf::claimStatsSnapshot(snapshotBucket, 39));
    check("stats-snapshot-claims-next-bucket", Deep2::ReapSelf::claimStatsSnapshot(snapshotBucket, 40));

    std::atomic<uint64_t> concurrentBucket{0};
    std::atomic<unsigned> concurrentClaims{0};
    std::vector<std::thread> claimers;
    for (unsigned i = 0; i < 16; ++i) {
        claimers.emplace_back([&] {
            if (Deep2::ReapSelf::claimStatsSnapshot(concurrentBucket, 60))
                concurrentClaims.fetch_add(1, std::memory_order_relaxed);
        });
    }
    for (auto& thread : claimers) thread.join();
    check("stats-snapshot-single-claim-under-concurrency", concurrentClaims.load() == 1);


    check("write-valid", writePackage(path, {{"tensor", 0, 1}}, oneByte, oneRecord));
    check("valid-package-opens", opens(path, true));
    check("raw-range-byte-exact", readsExact(path, 0, oneByte));
    check("concurrent-identical-reads-byte-exact", concurrentReadsExact(path, oneByte));
    check("cache-disabled-rereads-remain-exact", rereadsWithoutCache(path, oneByte));

    const auto secondPath = root / (stem + "-second.reapsc");
    check("write-second-package", writePackage(secondPath, {{"tensor", 0, 1}},
        {0xa5}, {{0, 0, 1, 1, 0, 0}}));
    check("independent-reader-file-isolation", independentReaders(path, secondPath));
    check("reader-close-reopen-switches-package", closeAndReopen(path, secondPath));
    { std::error_code ec; std::filesystem::remove(secondPath, ec); }

    check("write-count-mismatch", writePackage(path, {{"tensor", 0, 1}},
        oneByte, oneRecord, 0));
    check("record-count-prefix-mismatch-rejected", opens(path, false));

    check("write-duplicate-name", writePackage(path,
        {{"same", 0, 1}, {"same", 1, 1}}, {0x11, 0x22},
        {{0, 0, 1, 1, 0, 0}, {1, 1, 1, 1, 0, 0}}));
    check("duplicate-tensor-name-rejected", opens(path, false));

    check("write-invalid-encoding", writePackage(path, {{"tensor", 0, 1}},
        oneByte, {{0, 0, 1, 1, 0, 0xff}}));
    check("invalid-record-encoding-rejected", opens(path, false));

    check("write-zero-codec", writePackage(path, {{"zero", 0, 1}}, {},
        {{0, 0, 4, 0, 0, 1}}));
    check("zero-codec-package-opens", opens(path, true));
    check("zero-codec-reconstructs", readsExact(path, 0, {0, 0, 0, 0}));

    check("write-empty-package", writePackage(path, {}, {}, {}));
    check("empty-package-opens", opens(path, true));

        check("write-orphan", writePackage(path, {}, oneByte, oneRecord));
    check("orphan-record-rejected", opens(path, false));

    check("write-overlap", writePackage(path,
        {{"a", 0, 1}, {"b", 1, 1}}, oneByte,
        {{0, 0, 1, 1, 0, 0}, {1, 0, 1, 1, 0, 0}}));
    check("overlapping-payload-rejected", opens(path, false));

    check("write-payload-gap", writePackage(path, {{"tensor", 0, 1}},
        {0x11, 0x22}, {{0, 1, 1, 1, 0, 0}}));
    check("unowned-payload-rejected", opens(path, false));

    check("write-logical-overlap", writePackage(path,
        {{"a", 0, 1}, {"b", 1, 1}}, {0x11, 0x22},
        {{0, 0, 1, 1, 0, 0}, {0, 1, 1, 1, 0, 0}}));
    check("overlapping-logical-records-rejected", opens(path, false));

    check("write-budget", writePackage(path, {{"tensor", 0, 1}}, oneByte, oneRecord));
    {
        Deep2::ReapSelf::PackageReader reader;
        std::string error;
        check("directory-budget-configures", reader.setReconstructionLimits(2, 1024));
        check("directory-budget-rejects", !reader.open(path.string(), error));
    }
    {
        Deep2::ReapSelf::PackageReader reader;
        std::string error;
        check("scratch-budget-configures", reader.setScratchBudgetBytes(1));
        check("scratch-budget-opens", reader.open(path.string(), error));
        std::array<uint8_t, 1> out{};
        check("scratch-budget-rejects-range", !reader.readLogicalRange(0, 1, out.data(), error));
    }

    cleanup();
    if (failures) {
        std::fprintf(stderr, "REAPSELF_DIRECTORY_REGRESSION_FAIL failures=%d\n", failures);
        return 1;
    }
    std::puts("REAPSELF_DIRECTORY_REGRESSION_PASS");
    return 0;
}
