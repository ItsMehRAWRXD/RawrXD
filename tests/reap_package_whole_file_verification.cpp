#include "../src/deep2/ReapSelfContainedCodec.hpp"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <vector>

int main() {
    const char* package = std::getenv("RAWRXD_GPTOSS_REAPSC");
    const char* source = std::getenv("RAWRXD_GPTOSS_SOURCE");
    assert(package && *package && source && *source);

    FILE* original = std::fopen(source, "rb");
    assert(original);
    assert(_fseeki64(original, 0, SEEK_END) == 0);
    const long long size = _ftelli64(original);
    assert(size > 0);
    std::rewind(original);

    Deep2::ReapSelf::PackageReader reader;
    std::string error;
    assert(reader.open(package, error));
    const size_t chunk = 8u * 1024u * 1024u;
    std::vector<uint8_t> decoded(chunk), expected(chunk);
    uint64_t offset = 0;
    uint64_t chunks = 0;
    while (offset < static_cast<uint64_t>(size)) {
        const size_t n = static_cast<size_t>((std::min<uint64_t>)(chunk, static_cast<uint64_t>(size) - offset));
        assert(std::fread(expected.data(), 1, n, original) == n);
        assert(reader.readLogicalRange(offset, n, decoded.data(), error));
        assert(std::memcmp(decoded.data(), expected.data(), n) == 0);
        offset += n;
        ++chunks;
    }
    std::fclose(original);
    assert(offset == static_cast<uint64_t>(size));
    std::printf("records=%llu bytes=%llu chunks=%llu\n",
        static_cast<unsigned long long>(reader.recordCount()),
        static_cast<unsigned long long>(offset),
        static_cast<unsigned long long>(chunks));
    return 0;
}
