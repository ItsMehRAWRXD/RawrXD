#include "deep2/GGUFLoader.hpp"
#include "deep2/ReapSelfContainedCodec.hpp"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace {
struct Digest {
    uint64_t value = 1469598103934665603ull;
    void add(const uint8_t* p, size_t n) noexcept {
        for (size_t i = 0; i < n; ++i) {
            value ^= p[i];
            value *= 1099511628211ull;
        }
    }
};

bool fail(const char* what) {
    std::fprintf(stderr, "SOURCE_EQUIVALENCE_FAIL=%s\n", what);
    return false;
}
}

int main(int argc, char** argv) {
    if (argc != 3) {
        std::fprintf(stderr, "usage: reapself_source_equivalence <source.gguf> <package.reapsc>\n");
        return 2;
    }
    const std::string sourcePath = argv[1];
    const std::string packagePath = argv[2];

    Deep2::GGUFLoader source;
    if (!source.load(sourcePath, false)) return fail("source_load") ? 1 : 1;
    Deep2::ReapSelf::PackageReader package;
    std::string error;
    if (!package.open(packagePath, error)) return fail("package_open") ? 1 : 1;

    nlohmann::json metadata;
    try { metadata = nlohmann::json::parse(package.metadataJson()); }
    catch (...) { return fail("package_metadata") ? 1 : 1; }
    if (!metadata.contains("tensors") || !metadata["tensors"].is_array())
        return fail("package_tensor_catalog") ? 1 : 1;

    struct Location { uint64_t offset = 0; uint64_t bytes = 0; uint32_t type = 0; std::vector<int64_t> dims; };
    std::map<std::string, Location> packageTensors;
    for (const auto& item : metadata["tensors"]) {
        const std::string name = item.value("name", std::string{});
        if (name.empty() || packageTensors.find(name) != packageTensors.end())
            return fail("duplicate_or_empty_tensor") ? 1 : 1;
        Location loc;
        loc.offset = item.value("offset", uint64_t{0});
        loc.bytes = item.value("bytes", uint64_t{0});
        loc.type = item.value("type", 0u);
        if (item.contains("dimensions") && item["dimensions"].is_array())
            for (const auto& d : item["dimensions"]) loc.dims.push_back(d.get<int64_t>());
        packageTensors.emplace(name, std::move(loc));
    }

    std::vector<uint8_t> expected(1u << 20), actual(1u << 20);
    uint64_t compared = 0, matching = 0, mismatching = 0;
    std::string firstTensor;
    uint64_t firstOffset = 0;
    uint8_t firstExpected = 0, firstActual = 0;
    size_t matchedTensors = 0;

    for (const std::string& name : source.listTensors()) {
        const Deep2::GGUFTensor* tensor = source.getTensor(name);
        auto it = packageTensors.find(name);
        if (!tensor) return fail("source_descriptor") ? 1 : 1;
        if (it == packageTensors.end()) return fail("missing_tensor") ? 1 : 1;
        const Location& loc = it->second;
        if (static_cast<uint32_t>(tensor->type) != loc.type ||
            tensor->sizeBytes != loc.bytes || tensor->shape != loc.dims)
            return fail("descriptor_mismatch") ? 1 : 1;
        if (loc.offset > UINT64_MAX - loc.bytes)
            return fail("logical_range_overflow") ? 1 : 1;
        ++matchedTensors;

        Digest sourceDigest, packageDigest;
        for (uint64_t off = 0; off < tensor->sizeBytes;) {
            const size_t n = static_cast<size_t>((std::min<uint64_t>)(expected.size(), tensor->sizeBytes - off));
            if (!tensor->data || !package.readLogicalRange(loc.offset + off, n, actual.data(), error))
                return fail("bounded_read") ? 1 : 1;
            std::memcpy(expected.data(), static_cast<const uint8_t*>(tensor->data) + off, n);
            sourceDigest.add(expected.data(), n);
            packageDigest.add(actual.data(), n);
            for (size_t i = 0; i < n; ++i) {
                ++compared;
                if (expected[i] == actual[i]) ++matching;
                else {
                    ++mismatching;
                    if (firstTensor.empty()) {
                        firstTensor = name; firstOffset = off + i;
                        firstExpected = expected[i]; firstActual = actual[i];
                    }
                }
            }
            off += n;
        }
        if (sourceDigest.value != packageDigest.value)
            std::fprintf(stderr, "TENSOR_HASH_MISMATCH=%s\n", name.c_str());
    }
    if (matchedTensors != source.listTensors().size() || packageTensors.size() != matchedTensors)
        return fail("tensor_count_mismatch") ? 1 : 1;

    std::printf("SOURCE_TENSOR_COUNT=%zu\nPACKAGE_TENSOR_COUNT=%zu\nMATCHED_TENSORS=%zu\n",
                source.listTensors().size(), packageTensors.size(), matchedTensors);
    std::printf("COMPARED_LOGICAL_BYTES=%llu\nMATCHING_BYTES=%llu\nMISMATCHING_BYTES=%llu\n",
                static_cast<unsigned long long>(compared), static_cast<unsigned long long>(matching),
                static_cast<unsigned long long>(mismatching));
    if (!firstTensor.empty())
        std::printf("FIRST_MISMATCH_TENSOR=%s\nFIRST_MISMATCH_OFFSET=%llu\nEXPECTED=%02X\nACTUAL=%02X\n",
                    firstTensor.c_str(), static_cast<unsigned long long>(firstOffset), firstExpected, firstActual);
    std::printf("SOURCE_EQUIVALENCE=%s\n", mismatching == 0 ? "PASS" : "FAIL");
    return mismatching == 0 ? 0 : 1;
}
