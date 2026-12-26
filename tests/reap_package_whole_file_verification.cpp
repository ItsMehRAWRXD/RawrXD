#include "../src/deep2/ReapSelfContainedCodec.hpp"
#include "../src/deep2/deep2_sha256.hpp"
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/stat.h>
#include <vector>

static int fail(const char* message) {
    std::fprintf(stderr, "FAIL: %s\n", message);
    return 1;
}

int main() {
    const char* package = std::getenv("RAWRXD_GPTOSS_REAPSC");
    const char* source = std::getenv("RAWRXD_GPTOSS_SOURCE");
    if (!package || !*package || !source || !*source) {
        std::fprintf(stderr, "SKIP: RAWRXD_GPTOSS_REAPSC and RAWRXD_GPTOSS_SOURCE must both be set\n");
        return 77;
    }

    FILE* original = std::fopen(source, "rb");
    if (!original) {
        std::fprintf(stderr, "FAIL: cannot open source %s\n", source);
        return 1;
    }
    const int seekRc = _fseeki64(original, 0, SEEK_END);
    if (seekRc != 0) {
        std::fclose(original);
        return fail("cannot seek source to end");
    }
    const long long size = _ftelli64(original);
    if (size <= 0) {
        std::fclose(original);
        return fail("source size is not positive");
    }
    std::rewind(original);

    std::array<uint8_t, 32> sourceDigest{};
    uint64_t hashedSourceBytes = 0;
    const bool sourceHashed = deep2::sha256_file(source, sourceDigest, &hashedSourceBytes);
    if (!sourceHashed || hashedSourceBytes != static_cast<uint64_t>(size)) {
        std::fclose(original);
        return fail("cannot hash source or hashed size differs from source size");
    }
    struct _stat64 pkgStat{};
    if (_stat64(package, &pkgStat) != 0) {
        std::fclose(original);
        return fail("cannot stat package");
    }

    Deep2::ReapSelf::PackageReader reader;
    std::string error;
    const bool opened = reader.open(package, error);
    if (!opened) {
        std::fclose(original);
        std::fprintf(stderr, "FAIL: cannot open package %s: %s\n", package, error.c_str());
        return 1;
    }
    const uint64_t records = reader.recordCount();
    if (records == 0) {
        std::fclose(original);
        return fail("package record count is zero");
    }

    const size_t chunk = 8u * 1024u * 1024u;
    std::vector<uint8_t> decoded(chunk), expected(chunk);
    deep2::Sha256 decodedHash;
    deep2::Sha256 expectedHash;
    uint64_t offset = 0;
    uint64_t chunks = 0;
    while (offset < static_cast<uint64_t>(size)) {
        const size_t n = static_cast<size_t>((std::min<uint64_t>)(chunk, static_cast<uint64_t>(size) - offset));
        const size_t got = std::fread(expected.data(), 1, n, original);
        if (got != n) {
            std::fclose(original);
            std::fprintf(stderr, "FAIL: short source read at offset %llu\n", static_cast<unsigned long long>(offset));
            return 1;
        }
        const bool decodedOk = reader.readLogicalRange(offset, n, decoded.data(), error);
        if (!decodedOk) {
            std::fclose(original);
            std::fprintf(stderr, "FAIL: package read at offset %llu: %s\n", static_cast<unsigned long long>(offset), error.c_str());
            return 1;
        }
        if (std::memcmp(decoded.data(), expected.data(), n) != 0) {
            std::fclose(original);
            std::fprintf(stderr, "FAIL: content mismatch at offset %llu length %llu\n",
                static_cast<unsigned long long>(offset),
                static_cast<unsigned long long>(n));
            return 1;
        }
        decodedHash.update(decoded.data(), n);
        expectedHash.update(expected.data(), n);
        offset += n;
        ++chunks;
    }
    std::fclose(original);
    if (offset != static_cast<uint64_t>(size)) {
        return fail("compared byte count does not equal source size");
    }
    if (chunks == 0) {
        return fail("no chunks compared");
    }
    const std::string sourceHex = deep2::hex32(sourceDigest);
    const std::string decodedHex = deep2::hex32(decodedHash.finish());
    const std::string expectedHex = deep2::hex32(expectedHash.finish());
    if (decodedHex != sourceHex || expectedHex != sourceHex) {
        std::fprintf(stderr, "FAIL: sha256 mismatch source=%s decoded=%s streamed_source=%s\n",
            sourceHex.c_str(), decodedHex.c_str(), expectedHex.c_str());
        return 1;
    }
    std::printf("records=%llu source_bytes=%llu package_bytes=%llu decoded_bytes=%llu chunks=%llu\n",
        static_cast<unsigned long long>(records),
        static_cast<unsigned long long>(size),
        static_cast<unsigned long long>(pkgStat.st_size),
        static_cast<unsigned long long>(offset),
        static_cast<unsigned long long>(chunks));
    std::printf("source_sha256=%s\ndecoded_sha256=%s\n", sourceHex.c_str(), decodedHex.c_str());
    return 0;
}
