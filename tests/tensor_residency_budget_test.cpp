#include "deep2/TensorResidencyCache.hpp"
#include "deep2/ResidencyBudget.hpp"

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
        check(h.path.empty(), "K1_EMPTY_PATH_IDENTITY");
        check(!h.open(empty), "K1_EMPTY_FILE");
        check(h.size == 0, "K1_EMPTY_FILE_SIZE");
        check(h.path.empty(), "K1_EMPTY_FILE_IDENTITY");
        check(!h.open(fs::temp_directory_path().string()), "K1_DIRECTORY");
        check(h.size == 0, "K1_DIRECTORY_SIZE");
        check(h.path.empty(), "K1_DIRECTORY_IDENTITY");
        check(h.open(path.string()), "K1_OPEN_VALID");
        check(h.size == 256 * 1024, "K1_VALID_SIZE");
        check(h.path == path.string(), "K1_VALID_IDENTITY");
        check(!h.open(path.string()), "K1_DOUBLE_OPEN");
        check(h.size == 256 * 1024, "K1_DOUBLE_OPEN_PRESERVES_SIZE");
        check(h.path == path.string(), "K1_DOUBLE_OPEN_PRESERVES_IDENTITY");
        ShardHandle moved(std::move(h));
        check(h.size == 0, "K1_MOVED_FROM_SIZE");
        check(h.path.empty(), "K1_MOVED_FROM_IDENTITY");
        check(moved.size == 256 * 1024, "K1_MOVED_TO_SIZE");
        check(moved.path == path.string(), "K1_MOVED_TO_IDENTITY");
        moved.close();
        check(moved.size == 0, "K1_CLOSE_RESETS_SIZE");
        check(moved.path.empty(), "K1_CLOSE_RESETS_IDENTITY");
        check(moved.open(path.string()), "K1_REOPEN");
        moved.close();
        check(moved.size == 0, "K1_RECLOSE");
        check(moved.path.empty(), "K1_RECLOSE_IDENTITY");
        fs::remove(empty);
    }

    // K2: admission, accounting and pinned mapping regression checks.
    {
        using Cache = gguf_shard_cache::TensorResidencyCache;
        Cache::Config cfg;
        cfg.max_active = 2;
        cfg.max_resident_bytes = 128 * 1024;
        Cache c(cfg);
        check(!c.register_shard(0, ""), "K2_INVALID_REGISTER");
        check(c.register_shard(0, path.string()), "K2_REGISTER_RETRY");
        check(!c.register_shard(0, path.string()), "K2_DUPLICATE_REGISTER");
        check(c.acquire(1, 0, 1) == nullptr, "K2_UNKNOWN_SHARD");
        check(c.acquire(0, 0, 0) == nullptr, "K2_ZERO_LENGTH");
        check(c.acquire(0, 256 * 1024, 1) == nullptr, "K2_EOF");
        check(c.acquire(0, 1, UINT64_MAX) == nullptr, "K2_OVERFLOW");
        auto* a = c.acquire(0, 0, 64 * 1024);
        check(a != nullptr, "K2_VALID_ACQUIRE");
        check(c.resident_bytes() == 64 * 1024, "K2_INITIAL_CHARGE");
        auto* same = c.acquire(0, 0, 32 * 1024);
        check(a != nullptr && same == a, "K2_REUSE");
        check(c.resident_count() == 1, "K2_REUSE_COUNT");
        check(!c.clear(), "K2_PINNED_CLEAR");
        c.release(same);
        c.release(a);
        check(c.clear(), "K2_CLEAR_AFTER_RELEASE");
        check(c.resident_bytes() == 0, "K2_CLEAR_BYTES");
        check(c.resident_count() == 0, "K2_CLEAR_COUNT");
    }

    // Residency admission/accounting regression: exercise real mapped views.
    {
        check(!cache->register_shard(0, path.string()), "R2_DUPLICATE_SHARD");
        check(cache->acquire(0, 0, 0) == nullptr, "R2_ZERO_LENGTH");
        check(cache->acquire(0, 256 * 1024, 1) == nullptr, "R2_RANGE_END");
        const auto before = cache->diagnostics().acquisitions;
        auto* a = cache->acquire(0, 0, 4096);
        check(a != nullptr, "R2_FIRST_ACQUIRE");
        if (a) {
            auto* b = cache->acquire(0, 0, 4096);
            check(b == a, "R2_REUSE_MAPPING");
            check(cache->diagnostics().acquisitions == before + 2, "R2_REUSE_COUNT");
            const auto bytes = cache->resident_bytes();
            check(!cache->clear(), "R2_PINNED_CLEAR_REJECT");
            check(cache->resident_bytes() == bytes, "R2_PINNED_BYTES_PRESERVED");
            if (b) cache->release(b);
            cache->release(a);
        }
        check(cache->clear(), "R2_UNPINNED_CLEAR");
        check(cache->resident_bytes() == 0, "R2_CLEAR_ACCOUNTING");
        check(cache->reserve_external(4096), "R2_RESERVE");
        check(!cache->release_external(4097), "R2_UNDERFLOW_REJECT");
        check(cache->external_resident_bytes() == 4096, "R2_UNDERFLOW_PRESERVES_CHARGE");
        check(cache->release_external(4096), "R2_EXACT_RELEASE");
        check(cache->resident_bytes() == 0, "R2_FINAL_ACCOUNTING");
    }

    // K3: deterministic eviction and shared-budget regression checks.
    {
        using Cache = gguf_shard_cache::TensorResidencyCache;
        Cache::Config cfg;
        cfg.max_active = 2;
        cfg.max_resident_bytes = 128 * 1024;
        Cache c(cfg);
        check(c.register_shard(0, path.string()), "K3_REGISTER");
        auto* a = c.acquire(0, 0, 64 * 1024);
        check(a != nullptr, "K3_A");
        auto* b = c.acquire(0, 64 * 1024, 64 * 1024);
        check(b != nullptr, "K3_B");
        c.release(b);
        check(c.acquire(0, 0, 192 * 1024) == nullptr, "K3_IMPOSSIBLE");
        check(c.diagnostics().evictions == 0, "K3_IMPOSSIBLE_NO_EVICTION");
        auto* d = c.acquire(0, 128 * 1024, 64 * 1024);
        check(d != nullptr, "K3_D");
        check(c.diagnostics().evictions == 1, "K3_SKIP_PINNED");
        c.release(a);
        c.release(d);
        auto* e = c.acquire(0, 192 * 1024, 64 * 1024);
        check(e != nullptr, "K3_E");
        check(c.diagnostics().evictions == 2, "K3_EVICT_OLDEST");
        auto* dAgain = c.acquire(0, 128 * 1024, 64 * 1024);
        check(dAgain != nullptr, "K3_D_REUSE");
        check(c.diagnostics().evictions == 2, "K3_REUSE_NO_EVICTION");
        c.release(dAgain);
        c.release(e);
        check(c.clear(), "K3_CLEAR");
        check(c.reserve_external(64 * 1024), "K3_EXTERNAL_RESERVE");
        check(!c.release_external(64 * 1024 + 1), "K3_EXTERNAL_UNDERFLOW");
        const bool released = c.release_external(64 * 1024);
        check(released && c.resident_bytes() == 0, "K3_EXTERNAL_BALANCE");
    }

    // K4: destructor cleanup and admission edge-case regression batch.
    {
        using Cache = gguf_shard_cache::TensorResidencyCache;
        Cache::Config cfg;
        cfg.max_active = 1;
        cfg.max_resident_bytes = 96 * 1024;
        auto owned = std::make_unique<Cache>(cfg);
        check(owned->register_shard(0, path.string()), "K4_REGISTER");
        check(owned->reserve_external(32 * 1024), "K4_EXTERNAL_CHARGE");
        check(owned->external_resident_bytes() == 32 * 1024, "K4_CHARGE_VISIBLE");
        check(!owned->reserve_external(65 * 1024), "K4_OVERBUDGET_REJECT");
        check(owned->external_resident_bytes() == 32 * 1024, "K4_REJECT_PRESERVES_CHARGE");
        auto* pinned = owned->acquire(0, 0, 64 * 1024);
        check(pinned != nullptr, "K4_EXACT_BUDGET_ACQUIRE");
        check(owned->resident_bytes() == 96 * 1024, "K4_TOTAL_BUDGET");
        check(owned->resident_count() == 1, "K4_PINNED_COUNT");
        check(!owned->clear(), "K4_PINNED_CLEAR_REJECT");
        check(owned->resident_count() == 1, "K4_FAILED_CLEAR_PRESERVES_VIEW");
        check(owned->acquire(0, 128 * 1024, 1) == nullptr, "K4_PINNED_SLOT_REJECT");
        check(!owned->reserve_external(1), "K4_EXHAUSTED_RESERVE_REJECT");
        check(owned->release_external(32 * 1024), "K4_RELEASE_EXTERNAL");
        check(owned->resident_bytes() == 64 * 1024, "K4_RELEASE_PRESERVES_MAPPING");
        check(owned->reserve_external(32 * 1024), "K4_RECHARGE");
        check(owned->external_resident_bytes() == 32 * 1024, "K4_RECHARGE_VISIBLE");
        // Deliberately leave a view pinned: destruction must unmap it
        // even though an explicit clear correctly refuses to do so.
        owned.reset();
    }

    // K5: successful-release accounting must exclude duplicate/invalid releases.
    {
        using Cache = gguf_shard_cache::TensorResidencyCache;
        Cache::Config cfg;
        cfg.max_active = 2;
        cfg.max_resident_bytes = 128 * 1024;
        Cache c(cfg);
        check(c.register_shard(0, path.string()), "K5_REGISTER");
        const auto baseline = c.diagnostics();
        check(baseline.releases == 0, "K5_ZERO_RELEASES");
        check(baseline.underflow_releases == 0, "K5_ZERO_UNDERFLOWS");
        c.release(nullptr);
        check(c.diagnostics().releases == 0, "K5_NULL_NOT_RELEASED");
        auto* first = c.acquire(0, 0, 4096);
        check(first != nullptr, "K5_ACQUIRE_FIRST");
        if (first) {
            check(c.diagnostics().acquisitions == 1, "K5_ACQUIRE_ACCOUNTED");
            c.release(first);
            check(c.diagnostics().releases == 1, "K5_VALID_RELEASE_COUNTED");
            c.release(first);
            check(c.diagnostics().releases == 1, "K5_DOUBLE_RELEASE_NOT_SUCCESS");
            check(c.diagnostics().underflow_releases == 1, "K5_DOUBLE_RELEASE_DIAGNOSED");
            auto* second = c.acquire(0, 0, 4096);
            check(second == first, "K5_REACQUIRE_REUSES_VIEW");
            check(c.diagnostics().acquisitions == 2, "K5_REACQUIRE_ACCOUNTED");
            c.release(second);
            check(c.diagnostics().releases == 2, "K5_SECOND_VALID_RELEASE");
            check(c.diagnostics().underflow_releases == 1, "K5_NO_SPURIOUS_UNDERFLOW");
        }
        check(c.clear(), "K5_FINAL_CLEAR");
        check(c.resident_bytes() == 0, "K5_FINAL_BYTES_ZERO");
    }

    {
        using Deep2::ResidencyBudget;
        using Deep2::admitMeasuredModel;
        check(!admitMeasuredModel(ResidencyBudget{},1,0,0,0),"MEASURED_UNKNOWN");
        check(!admitMeasuredModel(ResidencyBudget{100,0,0,0,0},1,0,0,0),"MEASURED_NO_DRIVER_BUDGET");
        check(!admitMeasuredModel(ResidencyBudget{0,100,0,0,0},1,0,0,0),"MEASURED_NO_PHYSICAL");
        const ResidencyBudget b{100,90,20,5,5};
        check(Deep2::usableVRAM(b)==60,"MEASURED_USABLE");
        check(!admitMeasuredModel(b,0,0,0,0),"MEASURED_NO_WEIGHTS");
        check(admitMeasuredModel(b,40,10,5,5),"MEASURED_EXACT_FIT");
        check(!admitMeasuredModel(b,41,10,5,5),"MEASURED_OVERFLOW_ONE");
        check(!admitMeasuredModel(b,60,1,0,0),"MEASURED_KV");
        check(!admitMeasuredModel(b,59,0,2,0),"MEASURED_SCRATCH");
        check(!admitMeasuredModel(b,59,0,0,2),"MEASURED_STAGING");
        check(!admitMeasuredModel(b,UINT64_MAX,1,0,0),"MEASURED_NO_WRAP");
        check(!admitMeasuredModel(ResidencyBudget{100,90,91,0,0},1,0,0,0),"MEASURED_OVERUSED");
        check(!admitMeasuredModel(ResidencyBudget{100,90,0,90,0},1,0,0,0),"MEASURED_PENDING");
        check(!admitMeasuredModel(ResidencyBudget{100,90,0,0,90},1,0,0,0),"MEASURED_MARGIN");
        check(admitMeasuredModel(ResidencyBudget{90,100,0,0,0},90,0,0,0),"MEASURED_PHYSICAL_CAP");
        check(Deep2::usableVRAM(ResidencyBudget{100,100,40,40,21})==0,"MEASURED_COMBINED_SATURATION");
        check(Deep2::usableVRAM(ResidencyBudget{UINT64_MAX,UINT64_MAX,UINT64_MAX-2,1,1})==0,"MEASURED_MAX_BOUNDARY");
        check(!admitMeasuredModel(ResidencyBudget{100,100,0,0,0},1,UINT64_MAX,UINT64_MAX,UINT64_MAX),"MEASURED_REQUIREMENT_SUM_NO_WRAP");
    }

    cache.reset();
    fs::remove(path);
    if (failures != 0) return 7;
    std::cout << "TENSOR_RESIDENCY_BUDGET_TEST_PASS\n";
    return 0;
}
