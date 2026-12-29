// Fabric residency and FabricSpace acceptance tests.
#include "fabric_space.h"

#include <windows.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

extern "C" {
int FabricPageTableInit(uint32_t page_count, uint64_t initial_cursor);
int FabricPageTableShutdown(void);
int FabricShardTableInit(void);
int64_t FabricShardTableOpen(const wchar_t* path);
int FabricShardTableShutdown(void);
}

static int g_failures = 0;
#define CHECK(cond, msg)                                              \
    do {                                                              \
        if (!(cond)) {                                                \
            std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, msg);  \
            ++g_failures;                                             \
        }                                                             \
    } while (0)

static uint8_t pattern(uint32_t shard, uint64_t off) {
    return static_cast<uint8_t>((off * 131u + shard * 17u + (off >> 12)) & 0xFFu);
}

static bool matches(const void* p, uint32_t shard, uint64_t off, uint64_t len) {
    const uint8_t* b = static_cast<const uint8_t*>(p);
    for (uint64_t i = 0; i < len; ++i)
        if (b[i] != pattern(shard, off + i)) return false;
    return true;
}

static FabricSpaceStatsBlock stats() {
    FabricSpaceStatsBlock s{};
    FabricSpaceStats(&s);
    return s;
}

int main() {
    constexpr uint32_t kShards = 24;
    constexpr uint64_t kSize = 1024 * 1024 + 123;
    constexpr uint64_t kGranule = 65536;
    wchar_t tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    std::vector<std::wstring> paths;
    for (uint32_t s = 0; s < kShards; ++s) {
        std::wstring p = std::wstring(tmp) + L"fabric_res_" + std::to_wstring(GetCurrentProcessId()) +
                         L"_" + std::to_wstring(s) + L".bin";
        std::vector<uint8_t> buf(kSize);
        for (uint64_t i = 0; i < kSize; ++i) buf[i] = pattern(s, i);
        HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        DWORD w = 0;
        WriteFile(h, buf.data(), static_cast<DWORD>(kSize), &w, nullptr);
        CloseHandle(h);
        paths.push_back(p);
    }

    // Lease API
    CHECK(FabricShardTableInit() == 1, "shard table init");
    int64_t slot = FabricShardTableOpen(paths[0].c_str());
    CHECK(slot >= 0, "shard open");
    CHECK(FabricPageTableInit(8, 0) == 0, "page table init");
    CHECK(FabricLeaseInit(8192) == 1, "lease init");
    uint64_t g0 = 0, g1 = 0, g2 = 0, gq = 0;
    void* a0 = FabricLeaseAcquireEx(0, (uint32_t)slot, 100, 4096, &g0);
    CHECK(a0 && g0 && matches(a0, 0, 100, 4096), "lease acquire");
    void* a0b = FabricLeaseAcquireEx(0, (uint32_t)slot, 100, 4096, &gq);
    CHECK(a0b == a0 && gq == g0, "lease reuse");
    CHECK(FabricLeaseEvict(0, g0) == 0, "pinned lease not evicted");
    CHECK(FabricLeaseRelease(0, g0) == 1 && FabricLeaseRelease(0, g0) == 1, "lease release");
    CHECK(FabricLeaseRelease(0, g0) == 0, "lease double release rejected");
    void* a1 = FabricLeaseAcquireEx(1, (uint32_t)slot, 8192, 4096, &g1);
    CHECK(a1 != nullptr, "second lease");
    void* a2 = FabricLeaseAcquireEx(2, (uint32_t)slot, 16384, 4096, &g2);
    CHECK(a2 && matches(a2, 0, 16384, 4096), "budget eviction admits new lease");
    CHECK(FabricLeaseQuery(0, &gq) == 0, "unpinned lease evicted");
    CHECK(FabricLeaseAcquireEx(3, (uint32_t)slot, 0, 4096, &gq) == nullptr, "all pinned rejects");
    CHECK(FabricLeaseRelease(1, g1) == 1 && FabricLeaseRelease(2, g2) == 1, "release");
    CHECK(FabricLeaseEvict(1, g1) == 1, "explicit evict");
    uint64_t g1b = 0;
    CHECK(FabricLeaseAcquireEx(1, (uint32_t)slot, 8192, 4096, &g1b) != nullptr && g1b != g1, "new generation");
    CHECK(FabricLeaseRelease(1, g1) == 0, "FS08 stale lease rejected");
    CHECK(FabricLeaseShutdown() == 0, "shutdown refused while pinned");
    CHECK(FabricLeaseRelease(1, g1b) == 1, "release current");
    CHECK(FabricLeaseAcquireEx(4, (uint32_t)slot, kSize - 10, 4096, &gq) == nullptr, "out of range lease");
    CHECK(FabricLeaseShutdown() == 1, "lease shutdown");
    FabricPageTableShutdown();
    FabricShardTableShutdown();

    // FabricSpace
    DWORD handlesBefore = 0, handlesAfter = 0;
    GetProcessHandleCount(GetCurrentProcess(), &handlesBefore);
    const uint64_t budget = 4 * kGranule;
    CHECK(FabricSpaceInit(budget) == 1, "space init");
    CHECK(stats().capacity == 3435973836800ull, "FS01 capacity");
    std::vector<uint64_t> base(kShards);
    for (uint32_t s = 0; s < kShards; ++s) {
        int64_t id = FabricSpaceMapShard(paths[s].c_str());
        CHECK(id == s, "FS02 map shard");
        uint64_t size = 0;
        CHECK(FabricSpaceShardInfo(s, &base[s], &size) == 1 && size == kSize, "shard info");
        if (s) CHECK(base[s] >= base[s - 1] + kSize, "logical layout");
    }
    CHECK(stats().shards == kShards && stats().mapped_bytes == kShards * kSize, "FS02 all shards");

    std::vector<uint8_t> out(kSize);
    for (uint32_t s = 0; s < kShards; ++s) {
        CHECK(FabricSpaceRead(base[s] + 777, out.data(), 700000) == 1 && matches(out.data(), s, 777, 700000),
              "FS03 unaligned read");
    }
    CHECK(stats().peak_view_bytes <= budget, "FS06 peak within budget");
    CHECK(stats().evictions > 0, "FS06 evictions happened");
    CHECK(FabricSpaceRead(base[0] + kSize - 5, out.data(), 10) == 0, "cross-shard read rejected");

    const void* stable = FabricSpaceResolve(base[5] + 4096, 4096);
    CHECK(stable && matches(stable, 5, 4096, 4096), "resolve");
    FabricSpaceTrim();
    CHECK(stats().views == 0, "trim clears unpinned");
    CHECK(matches(stable, 5, 4096, 4096) && FabricSpaceResolve(base[5] + 4096, 4096) == stable, "FS04 stable");

    FabricSpaceLease l1{}, l2{}, l3{};
    const void* p1 = FabricSpaceAcquire(base[1] + 10, 1000, &l1);
    const void* p2 = FabricSpaceAcquire(base[1] + 10, 1000, &l2);
    CHECK(p1 && p1 == p2 && l1.id == l2.id && stats().views == 1, "FS05 reuse");
    FabricSpaceTrim();
    CHECK(stats().views == 1 && matches(p1, 1, 10, 1000), "FS07 pinned survives trim");
    CHECK(FabricSpaceDestroy() == 0, "destroy refused while pinned");
    CHECK(FabricSpaceRelease(l1.id, l1.generation) == 1 && FabricSpaceRelease(l2.id, l2.generation) == 1, "release");
    CHECK(FabricSpaceRelease(l1.id, l1.generation) == 0, "double release rejected");
    FabricSpaceTrim();
    const void* p3 = FabricSpaceAcquire(base[2], 1000, &l3);
    CHECK(p3 && l3.id == l1.id && l3.generation != l1.generation, "slot reused");
    CHECK(FabricSpaceRelease(l1.id, l1.generation) == 0, "FS08 stale space lease");

    FabricSpaceLease big{};
    const void* pb = FabricSpaceAcquire(base[3], 3 * kGranule, &big);
    CHECK(pb != nullptr, "fill budget");
    FabricSpaceLease none{};
    CHECK(FabricSpaceAcquire(base[4], 2 * kGranule, &none) == nullptr, "FS06 reject when pinned");
    CHECK(FabricSpaceAcquire(base[4], 5 * kGranule, &none) == nullptr, "FS06 oversize rejected");
    FabricSpaceRelease(big.id, big.generation);
    FabricSpaceRelease(l3.id, l3.generation);
    CHECK(FabricSpaceDestroy() == 1, "destroy");

    // FS09 concurrent access
    CHECK(FabricSpaceInit(16 * kGranule) == 1, "space reinit");
    for (uint32_t s = 0; s < kShards; ++s) {
        FabricSpaceMapShard(paths[s].c_str());
        FabricSpaceShardInfo(s, &base[s], nullptr);
    }
    std::atomic<int> bad{0};
    std::vector<std::thread> threads;
    for (uint32_t t = 0; t < 8; ++t) {
        threads.emplace_back([&, t] {
            std::vector<uint8_t> buf(kGranule);
            for (uint32_t i = 0; i < 300; ++i) {
                uint32_t s = (t * 7 + i) % kShards;
                uint64_t off = (uint64_t(i) * 4099 + t * 31) % (kSize - kGranule);
                if (!FabricSpaceRead(base[s] + off, buf.data(), 40000) || !matches(buf.data(), s, off, 40000))
                    ++bad;
                if ((i & 31) == 0) FabricSpaceTrim();
            }
        });
    }
    for (auto& th : threads) th.join();
    CHECK(bad == 0, "FS09 concurrent reads");
    CHECK(stats().pins == 0 && stats().peak_view_bytes <= 16 * kGranule, "FS09 accounting");
    CHECK(FabricSpaceDestroy() == 1, "FS11 destroy");
    CHECK(stats().views == 0 && stats().shards == 0, "FS11 cleared");
    GetProcessHandleCount(GetCurrentProcess(), &handlesAfter);
    CHECK(handlesAfter <= handlesBefore + 8, "FS11 handles released");

    for (auto& p : paths) CHECK(DeleteFileW(p.c_str()) != 0, "FS11 file released");
    std::printf(g_failures ? "fabric_residency_test FAILED (%d)\n" : "fabric_residency_test PASSED\n", g_failures);
    return g_failures ? 1 : 0;
}
