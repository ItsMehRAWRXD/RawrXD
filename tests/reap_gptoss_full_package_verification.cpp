#include "../src/deep2/ReapSelfContainedCodec.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

static uint64_t fnv1a(const uint8_t* data, size_t size, uint64_t hash) {
    for (size_t i = 0; i < size; ++i) {
        hash ^= data[i];
        hash *= 1099511628211ull;
    }
    return hash;
}

int main() {
    const char* package = std::getenv("RAWRXD_GPTOSS_REAPSC");
    if (!package || !*package) {
        std::fprintf(stderr, "RAWRXD_GPTOSS_REAPSC is required\n");
        return 2;
    }

    Deep2::ReapSelf::PackageReader reader;
    std::string error;
    if (!reader.open(package, error)) {
        std::fprintf(stderr, "PACKAGE_OPEN_FAIL=%s\n", error.c_str());
        return 1;
    }
    if (reader.recordCount() != 1985) {
        std::fprintf(stderr, "RECORD_COUNT_FAIL=%llu\n",
                     static_cast<unsigned long long>(reader.recordCount()));
        return 1;
    }

    uint64_t verified = 0;
    uint64_t logicalBytes = 0;
    uint64_t decodedHash = 1469598103934665603ull;
    for (uint64_t i = 0; i < reader.recordCount(); ++i) {
        Deep2::ReapSelf::PackageReader::RecordView record{};
        if (!reader.readRecordView(i, record, error) || !record.decodedBytes) {
            std::fprintf(stderr, "RECORD_METADATA_FAIL=%llu\n",
                         static_cast<unsigned long long>(i));
            return 1;
        }
        std::vector<uint8_t> decoded(record.decodedBytes);
        if (!reader.readLogicalRange(record.logicalOffset, record.decodedBytes,
                                     decoded.data(), error)) {
            std::fprintf(stderr, "RECORD_DECODE_FAIL=%llu error=%s\n",
                         static_cast<unsigned long long>(i), error.c_str());
            return 1;
        }
        decodedHash = fnv1a(decoded.data(), decoded.size(), decodedHash);
        logicalBytes += record.decodedBytes;
        ++verified;
    }

    std::printf("FULL_PACKAGE_VERIFY records=%llu logical_bytes=%llu "
                 "decoded_fnv1a=%016llx\n",
                 static_cast<unsigned long long>(verified),
                 static_cast<unsigned long long>(logicalBytes),
                 static_cast<unsigned long long>(decodedHash));
    std::printf("FULL_PACKAGE_VERIFY_PASS\n");
    return 0;
}
