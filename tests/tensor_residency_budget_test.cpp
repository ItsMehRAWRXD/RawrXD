#include "deep2/TensorResidencyCache.hpp"

#include <cstdio>
#include <fstream>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>

int main() {
    namespace fs = std::filesystem;
    const fs::path path = fs::temp_directory_path() / "rawrxd_tensor_residency_budget_test.bin";
    {
        std::ofstream file(path, std::ios::binary | std::ios::trunc);
        if (!file) {
            std::cerr << "RESIDENCY_BUDGET_TEMPFILE_FAIL\n";
            return 1;
        }
        file.seekp(256 * 1024 - 1);
        file.put('\0');
    }
    gguf_shard_cache::TensorResidencyCache::Config config;
    config.max_active = 8;
    config.max_resident_bytes = 128 * 1024;
    auto cache = std::make_unique<gguf_shard_cache::TensorResidencyCache>(config);
    if (!cache->register_shard(0, path.string())) {
        std::cerr << "RESIDENCY_BUDGET_REGISTER_FAIL\n";
        cache.reset();
        fs::remove(path);
        return 2;
    }

    // Keep the first view pinned. On Windows the first request includes its
    // allocation-granularity delta, so the second view must fail closed when
    // the exact mapped bytes exceed the configured budget.
    auto* first = cache->acquire(0, 1, 64 * 1024);
    if (!first || cache->resident_bytes() != first->map_len ||
        cache->resident_budget_bytes() != 128 * 1024) {
        std::cerr << "RESIDENCY_BUDGET_FIRST_ACQUIRE_FAIL\n";
        cache.reset();
        fs::remove(path);
        return 3;
    }
    auto* secondWhilePinned = cache->acquire(0, 64 * 1024, 64 * 1024);
    if (secondWhilePinned != nullptr) {
        std::cerr << "RESIDENCY_BUDGET_PINNED_OVERADMIT_FAIL\n";
        cache.reset();
        fs::remove(path);
        return 4;
    }

    cache->release(first);
    auto* second = cache->acquire(0, 64 * 1024, 64 * 1024);
    if (!second || cache->resident_bytes() > cache->resident_budget_bytes()) {
        std::cerr << "RESIDENCY_BUDGET_RECLAIM_FAIL\n";
        cache.reset();
        fs::remove(path);
        return 5;
    }

    cache->release(second);
    if (!cache->clear()) return 6;
    int failures = 0;
    const auto check = [&](bool ok, const char* name) {
        if (!ok) { ++failures; std::cerr << name << '\n'; }
    };

    // K1: shard ownership and lifecycle regression checks.
    {
        using gguf_shard_cache::ShardHandle;
        ShardHandle h;
        const auto empty = path.string() + ".empty";
        { std::ofstream file(empty, std::ios::binary | std::ios::trunc); }
        check(!h.open(""), "K1_EMPTY_PATH");
        check(h.size == 0, "K1_EMPTY_PATH_SIZE");
        check(!h.open(empty), "K1_EMPTY_FILE");
        check(h.size == 0, "K1_EMPTY_FILE_SIZE");
        check(!h.open(fs::temp_directory_path().string()), "K1_DIRECTORY");
        check(h.size == 0, "K1_DIRECTORY_SIZE");
        check(h.open(path.string()), "K1_OPEN_VALID");
        check(h.size == 256 * 1024, "K1_VALID_SIZE");
        check(!h.open(path.string()), "K1_DOUBLE_OPEN");
        check(h.size == 256 * 1024, "K1_DOUBLE_OPEN_PRESERVES_SIZE");
        ShardHandle moved(std::move(h));
        check(h.size == 0, "K1_MOVED_FROM_SIZE");
        check(moved.size == 256 * 1024, "K1_MOVED_TO_SIZE");
        moved.close();
        check(moved.size == 0, "K1_CLOSE_RESETS_SIZE");
        check(moved.open(path.string()), "K1_REOPEN");
        moved.close();
        check(moved.size == 0, "K1_RECLOSE");
        fs::remove(empty);
    }

    // KICKER_INSERT
    cache.reset();
    fs::remove(path);
    if (failures != 0) return 7;
    std::cout << "TENSOR_RESIDENCY_BUDGET_TEST_PASS\n";
    return 0;
}
