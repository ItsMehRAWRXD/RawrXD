#include "../src/core/ResidencyManager.hpp"
#include <cassert>
#include <cstdio>
#include <fstream>
#include <vector>

int main() {
    using namespace rawrxd::core;

    // 1. Create a real 1 MiB test file with deterministic byte pattern
    const std::wstring test_path = L"build\\residency_verify_1mb.bin";
    {
        std::ofstream ofs("build\\residency_verify_1mb.bin", std::ios::binary | std::ios::trunc);
        assert(ofs.is_open());
        std::vector<uint8_t> buf(1024ULL * 1024ULL * 2ULL);
        for (size_t i = 0; i < buf.size(); ++i) {
            buf[i] = static_cast<uint8_t>((i * 31 + 7) & 0xFF);
        }
        ofs.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
    }

    // 2. Initialize with a 256 KiB budget (4 x 64 KiB slices max) to force LRU eviction
    ResidencyManager mgr;
    ResidencyConfig cfg{};
    cfg.ram_budget_bytes = 256ULL * 1024ULL;
    cfg.high_watermark_bytes = 192ULL * 1024ULL;
    cfg.low_watermark_bytes = 128ULL * 1024ULL;
    cfg.worker_threads = 2;

    assert(mgr.Initialize(cfg) == ResidencyStatus::Ok);
    assert(mgr.OpenBackingFile(test_path) == ResidencyStatus::Ok);

    // 3. Test unaligned offset (offset 1000, size 4096 -> maps 64 KiB at 0, returns ptr + 1000)
    auto lease0 = mgr.AcquireSync(1, 1000, 4096, true);
    assert(lease0.status == ResidencyStatus::Ok);
    assert(lease0.data != nullptr);
    const auto* p0 = static_cast<const uint8_t*>(lease0.data);
    assert(p0[0] == static_cast<uint8_t>((1000 * 31 + 7) & 0xFF));
    assert(mgr.ReleaseSlice(1, true) == ResidencyStatus::Ok);

    // 4. Test concurrent shared_future on same slice_id
    auto f1 = mgr.AcquireAsync(2, 131072, 8192, true);
    auto f2 = mgr.AcquireAsync(2, 131072, 8192, true);
    auto r1 = f1.get();
    auto r2 = f2.get();
    assert(r1.status == ResidencyStatus::Ok && r2.status == ResidencyStatus::Ok);
    assert(r1.data == r2.data);
    assert(mgr.ReleaseSlice(2, true) == ResidencyStatus::Ok);

    // 5. Force evictions across 8 slices (512 KiB > 256 KiB budget)
    for (uint64_t i = 10; i < 18; ++i) {
        auto l = mgr.AcquireSync(i, i * 65536ULL, 4096, false);
        assert(l.status == ResidencyStatus::Ok);
    }
    auto stats = mgr.GetStats();
    assert(stats.resident_bytes <= cfg.ram_budget_bytes);
    assert(stats.evictions > 0);

    mgr.Shutdown();
    std::printf("PASS: Resident=%llu Evictions=%llu Hits=%llu Misses=%llu\n",
        stats.resident_bytes, stats.evictions, stats.cache_hits, stats.cache_misses);
    return 0;
}