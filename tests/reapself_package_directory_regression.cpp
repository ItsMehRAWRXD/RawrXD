#include "deep2/ReapSelfContainedCodec.hpp"

#include <array>
#include <cstdint>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <stop_token>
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
bool writeTruncatedHeader(const std::filesystem::path& path) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write("REA", 3);
    out.flush();
    return static_cast<bool>(out);
}
bool writeTruncatedTensorDirectory(const std::filesystem::path& path) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write("REAPSC", 6);
    put32(out, 2);
    put64(out, 2);
    out.write("{}", 2);
    put32(out, 1);
    put32(out, 4);
    out.write("xy", 2); // declared four-byte name, only two bytes present
    out.flush();
    return static_cast<bool>(out);
}

bool writeInvalidUtf8Metadata(const std::filesystem::path& path) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write("REAPSC", 6);
    put32(out, 2);
    put64(out, 1);
    out.put(static_cast<char>(0xff));
    put32(out, 0); // tensor count
    put32(out, 0); // record directory count
    put32(out, 0); // footer count
    out.flush();
    return static_cast<bool>(out);
}

bool writeTruncatedMetadata(const std::filesystem::path& path) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write("REAPSC", 6);
    put32(out, 2);
    put64(out, 32);
    const std::array<char, 32> metadata{};
    out.write(metadata.data(), static_cast<std::streamsize>(metadata.size()));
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
bool readsZeroLength(const std::filesystem::path& path) {
    Deep2::ReapSelf::PackageReader reader;
    std::string error;
    if (!reader.open(path.string(), error)) return false;
    const bool ok = reader.readLogicalRange(0, 0, nullptr, error);
    reader.close();
    return ok;
}

bool rejectsRange(const std::filesystem::path& path, uint64_t offset, uint64_t bytes) {
    Deep2::ReapSelf::PackageReader reader;
    std::string error;
    if (!reader.open(path.string(), error)) return false;
    std::vector<uint8_t> actual(static_cast<size_t>(bytes));
    const bool readOk = reader.readLogicalRange(offset, bytes, actual.data(), error);
    reader.close();
    return !readOk;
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
bool packageWriterRoundTrip(const std::filesystem::path& path) {
    std::vector<uint8_t> source(4096);
    for (size_t i = 0; i < source.size(); ++i)
        source[i] = static_cast<uint8_t>((i * 73u + i / 7u + 19u) & 0xffu);
    Deep2::ReapSelf::Encoder encoder;
    encoder.encodeBlock(source.data(), static_cast<uint32_t>(source.size()));
    const std::string metadata = R"({"tensors":[{"name":"tensor","offset":0,"bytes":4096,"type":0,"dimensions":[4096]}]})";
    std::string error;
    const std::vector<Deep2::ReapSelf::PackageTensorEntry> tensors{{"tensor", 0, 1}};
    if (!Deep2::ReapSelf::PackageWriter::write(path.string(), metadata, tensors,
            encoder.payload, encoder.records, error)) return false;
    Deep2::ReapSelf::PackageReader reader;
    if (!reader.open(path.string(), error)) return false;
    std::vector<uint8_t> decoded(source.size());
    const bool readOk = reader.readLogicalRange(0, decoded.size(), decoded.data(), error);
    reader.close();
    if (!readOk || decoded != source) return false;
    // Existing destinations must be refused, never overwritten.
    return !Deep2::ReapSelf::PackageWriter::write(path.string(), metadata, tensors,
        encoder.payload, encoder.records, error);
}

bool closeWaitsForActiveRead(const std::filesystem::path& path) {
    std::vector<uint8_t> source(4096);
    for (size_t i = 0; i < source.size(); ++i)
        source[i] = static_cast<uint8_t>((i * 73u + i / 7u + 19u) & 0xffu);
    std::vector<uint8_t> encoded;
    Deep2::ReapSelf::EncodeEntropy(source.data(),
        static_cast<uint32_t>(source.size()), encoded);
    if (encoded.empty()) return false;
    const Deep2::ReapSelf::BlockRec record{
        0, 0, static_cast<uint32_t>(source.size()),
        static_cast<uint32_t>(encoded.size()), 0,
        Deep2::ReapSelf::Enc::Entropy
    };
    const std::vector<Deep2::ReapSelf::PackageTensorEntry> tensors{{"tensor", 0, 1}};
    std::string error;
    if (!Deep2::ReapSelf::PackageWriter::write(path.string(), R"({"tensors":[]})",
            tensors, encoded, {record}, error)) return false;

    Deep2::ReapSelf::PackageReader reader;
    if (!reader.open(path.string(), error)) return false;
    std::atomic<bool> decoderEntered{false};
    reader.setGpuDecoder([&](const uint8_t*, size_t, uint8_t*, size_t) {
        decoderEntered.store(true, std::memory_order_release);
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        return false; // exercise the verified CPU fallback while close is waiting
    });
    std::vector<uint8_t> decoded(source.size());
    std::atomic<bool> readOk{false};
    std::thread readThread([&] {
        std::string localError;
        readOk.store(reader.readLogicalRange(0, decoded.size(), decoded.data(), localError),
                     std::memory_order_release);
    });
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!decoderEntered.load(std::memory_order_acquire) &&
           std::chrono::steady_clock::now() < deadline)
        std::this_thread::yield();
    const bool entered = decoderEntered.load(std::memory_order_acquire);
    reader.close(); // must wait for the active read's shared lifecycle lease
    readThread.join();
    return entered && readOk.load(std::memory_order_acquire) && decoded == source;
}

bool packageWriterCanonicalCatalog(const std::filesystem::path& path) {
    const uint8_t first = 0x12, second = 0x34;
    Deep2::ReapSelf::Encoder encoder;
    encoder.encodeBlock(&first, 1);
    encoder.encodeBlock(&second, 1);
    const std::vector<Deep2::ReapSelf::PackageTensorEntry> tensors{
        {"zeta", 1, 1}, {"alpha", 0, 1}
    };
    std::string error;
    if (!Deep2::ReapSelf::PackageWriter::write(path.string(), R"({"tensors":[]})",
            tensors, encoder.payload, encoder.records, error)) return false;
    Deep2::ReapSelf::PackageReader reader;
    if (!reader.open(path.string(), error)) return false;
    const auto firstName = reader.tensorName(0);
    const auto secondName = reader.tensorName(1);
    std::array<uint8_t, 2> decoded{};
    const bool ok = reader.tensorCount() == 2 &&
        firstName == "alpha" && secondName == "zeta" &&
        reader.readLogicalRange(0, decoded.size(), decoded.data(), error) &&
        decoded[0] == first && decoded[1] == second;
    reader.close();
    return ok;
}

bool crossBlockRangeWithinScratchBudget(const std::filesystem::path& path) {
    constexpr uint32_t blockBytes = 32768;
    constexpr uint64_t rangeOffset = blockBytes - 1;
    constexpr uint64_t rangeBytes = blockBytes + 2;
    std::vector<uint8_t> payload(size_t(blockBytes) * 3u);
    for (size_t i = 0; i < payload.size(); ++i)
        payload[i] = static_cast<uint8_t>((i * 29u + 7u) & 0xffu);
    const std::vector<Tensor> tensors{{"cross-block", 0, 3}};
    const std::vector<Record> records{
        {0, 0, blockBytes, blockBytes, 0, 0},
        {blockBytes, blockBytes, blockBytes, blockBytes, 0, 0},
        {uint64_t(blockBytes) * 2u, uint64_t(blockBytes) * 2u,
         blockBytes, blockBytes, 0, 0}
    };
    if (!writePackage(path, tensors, payload, records)) return false;
    Deep2::ReapSelf::PackageReader reader;
    std::string error;
    // The range directory is charged to the same shared scratch budget as
    // block decodes (d7fe62d7), so the budget is one range plus a bounded
    // directory allowance. It stays below two blocks: holding more than one
    // decoded block at a time would exceed it.
    constexpr uint64_t directoryAllowance = 4096;
    constexpr uint64_t scratchBudget = rangeBytes + directoryAllowance;
    static_assert(scratchBudget < 2ull * blockBytes, "budget must exclude a second live block");
    if (!reader.setScratchBudgetBytes(scratchBudget) || !reader.open(path.string(), error))
        return false;
    reader.setCacheBudgetBytes(0);
    std::vector<uint8_t> actual(static_cast<size_t>(rangeBytes));
    const bool readOk = reader.readLogicalRange(rangeOffset, rangeBytes, actual.data(), error);
    const std::vector<uint8_t> expected(
        payload.begin() + static_cast<std::ptrdiff_t>(rangeOffset),
        payload.begin() + static_cast<std::ptrdiff_t>(rangeOffset + rangeBytes));
    const bool bounded = reader.peakScratchBytes() <= scratchBudget &&
                         reader.activeScratchBytes() == 0 &&
                         reader.decodeEvents() == 3;
    reader.close();
    return readOk && actual == expected && bounded;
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
    using Deep2::ReapSelf::PackageReader;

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

    using Deep2::ReapSelf::PackageReader;
    check("worker-default-hardware", PackageReader::resolveWorkerCount(8, nullptr) == 8);
    check("worker-default-minimum", PackageReader::resolveWorkerCount(0, nullptr) == 4);
    check("worker-default-maximum", PackageReader::resolveWorkerCount(64, nullptr) == 16);
    check("worker-valid-override", PackageReader::resolveWorkerCount(8, "3") == 3);
    check("worker-invalid-suffix-rejected", PackageReader::resolveWorkerCount(8, "3workers") == 8);
    check("worker-zero-override-rejected", PackageReader::resolveWorkerCount(8, "0") == 8);
    check("worker-negative-override-rejected", PackageReader::resolveWorkerCount(8, "-1") == 8);
    check("worker-over-limit-override-rejected", PackageReader::resolveWorkerCount(8, "33") == 8);
    check("worker-trailing-space-rejected", PackageReader::resolveWorkerCount(8, "2 ") == 8);
    check("worker-empty-override-defaults", PackageReader::resolveWorkerCount(8, "") == 8);

    PackageReader poolReader;
    std::atomic<unsigned> poolCalls{0};
    std::thread poolA([&] { poolReader.parallelFor(4, [&](size_t) {
        poolCalls.fetch_add(1, std::memory_order_relaxed);
    }); });
    std::thread poolB([&] { poolReader.parallelFor(4, [&](size_t) {
        poolCalls.fetch_add(1, std::memory_order_relaxed);
    }); });
    poolA.join();
    poolB.join();
    check("concurrent-pool-callers-both-complete", poolCalls.load() == 8);
    poolReader.close();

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


    check("write-truncated-header", writeTruncatedHeader(path));
    check("truncated-header-rejected", opens(path, false));

    check("write-truncated-tensor-directory", writeTruncatedTensorDirectory(path));
    check("truncated-tensor-directory-rejected", opens(path, false));

    check("write-truncated-payload", writePackage(path, {{"tensor", 0, 1}},
        {}, {{0, 0, 1, 1, 0, 0}}));
    check("truncated-payload-rejected", opens(path, false));

    check("write-dictionary-chain", writePackage(path, {{"tensor", 0, 3}},
        {0x11}, {{0, 0, 1, 1, 0, 0}, {1, 0, 1, 0, 0, 4}, {2, 0, 1, 0, 1, 4}}));
    check("dictionary-chain-rejects-non-raw-target", opens(path, false));

    check("write-invalid-delta-width", writePackage(path, {{"tensor", 0, 1}},
        {0, 0, 0}, {{0, 0, 2, 3, 9, 5}}));
    check("invalid-delta-width-rejected", opens(path, false));

    check("write-invalid-bitpack-width", writePackage(path, {{"tensor", 0, 1}},
        {}, {{0, 0, 2, 0, 0, 6}}));
    check("invalid-bitpack-width-rejected", opens(path, false));

    check("write-invalid-repeat-period", writePackage(path, {{"tensor", 0, 1}},
        {0x11}, {{0, 0, 4, 1, 5, 3}}));
    check("invalid-repeat-period-rejected", opens(path, false));

    check("write-truncated-metadata", writeTruncatedMetadata(path));
    check("metadata-without-required-tensor-count-rejected", opens(path, false));

    check("write-invalid-utf8-metadata", writeInvalidUtf8Metadata(path));
    check("invalid-utf8-metadata-rejected", opens(path, false));

    const std::string invalidUtf8Name(1, static_cast<char>(0xff));
    check("write-invalid-utf8-tensor-name", writePackage(path,
        {{invalidUtf8Name, 0, 1}}, oneByte, oneRecord));
    check("invalid-utf8-tensor-name-rejected", opens(path, false));

    std::string nulName("a");
    nulName.push_back(static_cast<char>(0));
    nulName.push_back('b');
    check("write-nul-tensor-name", writePackage(path,
        {{nulName, 0, 1}}, oneByte, oneRecord));
    check("embedded-nul-tensor-name-rejected", opens(path, false));

    check("valid-utf8-tensor-name-accepted", writePackage(path,
        {{"t\xc3\xa9nso", 0, 1}}, oneByte, oneRecord) && opens(path, true));

    const auto writerPath = root / (stem + "-writer.reapsc");
    check("production-package-writer-reader-roundtrip", packageWriterRoundTrip(writerPath));
    { std::error_code ec; std::filesystem::remove(writerPath, ec); }
    const auto canonicalWriterPath = root / (stem + "-canonical-writer.reapsc");
    check("writer-canonicalizes-tensor-directory-order",
          packageWriterCanonicalCatalog(canonicalWriterPath));
    { std::error_code ec; std::filesystem::remove(canonicalWriterPath, ec); }
    const auto closeRacePath = root / (stem + "-close-race.reapsc");
    check("close-waits-for-active-package-read", closeWaitsForActiveRead(closeRacePath));
    { std::error_code ec; std::filesystem::remove(closeRacePath, ec); }

    check("write-valid", writePackage(path, {{"tensor", 0, 1}}, oneByte, oneRecord));
    check("valid-package-opens", opens(path, true));
    check("raw-range-byte-exact", readsExact(path, 0, oneByte));
    check("zero-length-range-read-is-a-noop", readsZeroLength(path));
    {
        Deep2::ReapSelf::PackageReader reader;
        std::string error;
        std::stop_source cancellation;
        cancellation.request_stop();
        std::array<uint8_t, 1> untouched{{0xa5}};
        const bool opened = reader.open(path.string(), error);
        const bool cancelled = opened && !reader.readLogicalRange(
            0, untouched.size(), untouched.data(), error, cancellation.get_token());
        check("pre-cancelled-range-does-not-publish-bytes",
              cancelled && untouched[0] == 0xa5);
        reader.close();
    }

    check("write-boundary-package", writePackage(path, {{"tensor", 0, 2}},
        {0x31, 0x72}, {{0, 0, 1, 1, 0, 0}, {1, 1, 1, 1, 0, 0}}));
    check("exact-last-byte-boundary-read", readsExact(path, 1, {0x72}));
    check("exact-first-byte-boundary-read", readsExact(path, 0, {0x31}));

    check("write-logical-gap-package", writePackage(path, {{"gap", 0, 2}},
        {0x31, 0x72}, {{0, 0, 1, 1, 0, 0}, {2, 1, 1, 1, 0, 0}}));
    check("logical-gap-range-fails-closed", rejectsRange(path, 0, 3));

    check("write-truncated-footer-source", writePackage(path,
        {{"tensor", 0, 1}}, oneByte, oneRecord));
    {
        std::error_code ec;
        const auto size = std::filesystem::file_size(path, ec);
        if (!ec && size > 2) std::filesystem::resize_file(path, size - 2, ec);
        check("truncated-footer-fixture-created", !ec);
    }
    check("truncated-footer-rejected", opens(path, false));
    // The following reads need the intact one-byte package again; the
    // truncated-footer fixture above overwrote it in place.
    check("rewrite-valid-after-truncation", writePackage(path, {{"tensor", 0, 1}}, oneByte, oneRecord));
    check("concurrent-identical-reads-byte-exact", concurrentReadsExact(path, oneByte));
    check("cache-disabled-rereads-remain-exact", rereadsWithoutCache(path, oneByte));
    const auto rangePath = root / (stem + "-cross-range.reapsc");
    check("three-block-range-stays-within-scratch-budget",
          crossBlockRangeWithinScratchBudget(rangePath));
    { std::error_code ec; std::filesystem::remove(rangePath, ec); }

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

    check("write-raw-with-nonzero-reference", writePackage(path, {{"tensor", 0, 1}},
        oneByte, {{0, 0, 1, 1, 1, 0}}));
    check("raw-codec-rejects-unused-reference", opens(path, false));

    check("write-entropy-with-nonzero-reference", writePackage(path, {{"tensor", 0, 1}},
        oneByte, {{0, 0, 1, 1, 1, 7}}));
    check("entropy-codec-rejects-unused-reference", opens(path, false));

    check("write-dictionary-with-noncanonical-payload-offset", writePackage(path,
        {{"tensor", 0, 2}}, oneByte,
        {{0, 0, 1, 1, 0, 0}, {1, 1, 1, 0, 0, 4}}));
    check("dictionary-rejects-noncanonical-payload-offset", opens(path, false));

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
