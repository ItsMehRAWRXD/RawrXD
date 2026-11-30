// reap_residency_probe.cpp
//
// Real-file admission probe for the metadata-only GGUF -> TensorResidencyCache
// boundary.  It deliberately does not initialize Vulkan or copy the model: it
// proves that descriptor offsets resolve to bounded, shared file mappings and
// that concurrent users receive the same owned mapping.

#include "GGUFLoader.hpp"
#include "TensorResidencyCache.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

struct ShardRange {
    std::filesystem::path path;
    uint64_t offset = 0;
    uint64_t bytes = 0;
    std::string name;
    uint32_t shard = 0;
};

std::vector<std::filesystem::path> ShardPaths(const std::filesystem::path& first,
                                              uint32_t count) {
    if (count <= 1)
        return {first};

    const std::string leaf = first.filename().string();
    const size_t marker = leaf.find("-of-");
    const size_t dash = leaf.rfind('-', marker == std::string::npos ? 0 : marker - 1);
    const size_t ext = leaf.rfind(".gguf");
    if (marker == std::string::npos || dash == std::string::npos || ext == std::string::npos)
        return {};

    const std::string prefix = leaf.substr(0, dash + 1);
    const size_t width = marker - dash - 1;
    std::vector<std::filesystem::path> paths;
    paths.reserve(count);
    for (uint32_t i = 1; i <= count; ++i) {
        std::ostringstream name;
        name << prefix << std::setw(static_cast<int>(width)) << std::setfill('0') << i
             << leaf.substr(marker, ext - marker) << ".gguf";
        paths.push_back(first.parent_path() / name.str());
    }
    return paths;
}

bool ReadBoundaryByte(const gguf_shard_cache::Mapping* mapping, uint64_t bytes,
                      uint8_t& value) {
    if (!mapping || !mapping->data || mapping->tensor_bytes < bytes || bytes == 0)
        return false;
    const auto* p = static_cast<const uint8_t*>(mapping->data);
    value = static_cast<uint8_t>(p[0] ^ p[bytes - 1]);
    return true;
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: reap-residency-probe <real.gguf>\n";
        return 2;
    }

    const std::filesystem::path modelPath(argv[1]);
    const Deep2::GGUFLoadResult result =
        Deep2::GGUFLoader::LoadMetadata(modelPath.string().c_str());
    if (!result.success || !result.loader) {
        std::cerr << "RESIDENCY_PROBE_LOAD_FAIL " << result.error << "\n";
        return 3;
    }
    if (result.mmapBound != 0 || result.tensors.empty()) {
        std::cerr << "RESIDENCY_PROBE_METADATA_BOUNDARY_FAIL mmap="
                  << result.mmapBound << " tensors=" << result.tensors.size() << "\n";
        return 4;
    }

    // Exercise the loader mode transition only on a genuinely small fixture.
    // Never create a full mapping for the 621 GB Kimi checkpoint just to test
    // the state machine; that path is covered by the metadata-only Kimi run.
    bool transitionChecked = false;
    if (result.totalSize <= 1ull * 1024ull * 1024ull * 1024ull) {
        Deep2::GGUFLoader transition;
        if (!transition.loadMetadataOnly(modelPath.string()) ||
            transition.mappedBytes() != 0 ||
            !transition.load(modelPath.string()) ||
            transition.mappedBytes() != transition.fileBytes() ||
            !transition.loadMetadataOnly(modelPath.string()) ||
            transition.mappedBytes() != 0) {
            std::cerr << "RESIDENCY_PROBE_LOADER_TRANSITION_FAIL\n";
            return 4;
        }
        transitionChecked = true;
    }

    std::vector<ShardRange> candidates;
    for (const auto& tensor : result.tensors) {
        // Keep the probe bounded while selecting real tensor payloads rather
        // than manufacturing a synthetic file or reading the whole model.
        if (tensor.size == 0 || tensor.size > 64ull * 1024ull * 1024ull)
            continue;
        candidates.push_back({{}, tensor.dataOffset, tensor.size, tensor.name, tensor.shardId});
        if (candidates.size() == 2)
            break;
    }
    if (candidates.empty()) {
        std::cerr << "RESIDENCY_PROBE_NO_BOUNDED_TENSOR\n";
        return 5;
    }

    const auto shardPaths = ShardPaths(modelPath, result.shardCount);
    if (shardPaths.size() != result.shardCount) {
        std::cerr << "RESIDENCY_PROBE_SHARD_NAME_FAIL count=" << result.shardCount << "\n";
        return 6;
    }

    uint64_t maxBytes = 0;
    for (const auto& candidate : candidates)
        maxBytes = (std::max)(maxBytes, candidate.bytes);

    gguf_shard_cache::TensorResidencyCache::Config config;
    config.max_active = 16;
    config.max_resident_bytes = (std::max)(256ull * 1024ull * 1024ull,
                                           maxBytes * 2ull);
    gguf_shard_cache::TensorResidencyCache cache(config);
    for (uint32_t shard = 0; shard < shardPaths.size(); ++shard) {
        if (!std::filesystem::exists(shardPaths[shard]) ||
            !cache.register_shard(shard, shardPaths[shard].string())) {
            std::cerr << "RESIDENCY_PROBE_REGISTER_FAIL shard=" << shard << "\n";
            return 7;
        }
    }

    for (auto& candidate : candidates)
        candidate.path = shardPaths[candidate.shard];

    std::vector<gguf_shard_cache::Mapping*> held;
    held.reserve(candidates.size());
    uint8_t boundary = 0;
    for (const auto& candidate : candidates) {
        auto* mapping = cache.acquire(candidate.shard, candidate.offset, candidate.bytes);
        if (!ReadBoundaryByte(mapping, candidate.bytes, boundary)) {
            std::cerr << "RESIDENCY_PROBE_ACQUIRE_FAIL tensor=" << candidate.name
                      << " shard=" << candidate.shard << " offset=" << candidate.offset
                      << " bytes=" << candidate.bytes << "\n";
            for (auto* heldMapping : held) cache.release(heldMapping);
            return 8;
        }
        held.push_back(mapping);
        cache.release(mapping);
    }

    const auto& shared = candidates.front();
    auto* primary = cache.acquire(shared.shard, shared.offset, shared.bytes);
    if (!primary) {
        std::cerr << "RESIDENCY_PROBE_PRIMARY_ACQUIRE_FAIL\n";
        return 9;
    }

    constexpr size_t kThreads = 4;
    std::vector<gguf_shard_cache::Mapping*> concurrent(kThreads, nullptr);
    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (size_t i = 0; i < kThreads; ++i) {
        workers.emplace_back([&, i] {
            concurrent[i] = cache.acquire(shared.shard, shared.offset, shared.bytes);
        });
    }
    for (auto& worker : workers)
        worker.join();

    bool sharedOwner = true;
    for (auto* mapping : concurrent) {
        sharedOwner = sharedOwner && mapping != nullptr &&
                      mapping->allocation_id == primary->allocation_id;
    }
    for (auto* mapping : concurrent)
        cache.release(mapping);
    cache.release(primary);

    const auto diagnostics = cache.diagnostics();
    const bool bounded = cache.resident_bytes() <= cache.resident_budget_bytes();
    std::cout << "RESIDENCY_PROBE_PASS=1\n"
              << "SHARDS=" << result.shardCount << "\n"
              << "TENSORS=" << result.tensors.size() << "\n"
              << "MAPPED_BYTES=" << result.loader->mappedBytes() << "\n"
              << "FILE_BYTES=" << result.totalSize << "\n"
              << "LOADER_TRANSITION_CHECKED=" << (transitionChecked ? 1 : 0) << "\n"
              << "CANDIDATE_TENSORS=" << candidates.size() << "\n"
              << "CONCURRENT_SHARED_OWNER=" << (sharedOwner ? 1 : 0) << "\n"
              << "RESIDENT_BYTES=" << cache.resident_bytes() << "\n"
              << "RESIDENT_BUDGET=" << cache.resident_budget_bytes() << "\n"
              << "ACQUISITIONS=" << diagnostics.acquisitions << "\n"
              << "INVALID_RELEASES=" << diagnostics.invalid_releases << "\n"
              << "BOUNDARY_READ_XOR=" << static_cast<unsigned>(boundary) << "\n"
              << "BOUNDED=" << (bounded ? 1 : 0) << "\n";

    return sharedOwner && bounded ? 0 : 10;
}
