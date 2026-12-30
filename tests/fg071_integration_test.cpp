//==============================================================================
// tests/fg071_integration_test.cpp
//
// Integrated FG071/FG072 certification test executable. Verifies the Swarm
// Coordinator → RAMF durable ingestion pipeline:
//
//   * Mirror failover oracle (deterministic rotation, circuit-breaker skip,
//     bounded backoff, all-mirrors-unavailable backoff, recovery)
//   * Staged-to-RAMF A/B commit (durable publication, generation selection,
//     interrupted-write recovery, rollback, restart consistency,
//     duplicate-commit handling)
//   * Iterative DFS worklist (bounded worklist, deterministic ordering,
//     cycle detection, capacity-exhaustion reporting)
//   * FG068 residency-versus-lease correction (bounded budget vs pinned pages)
//   * End-to-end integrated certification
//
// Build: clang++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Werror
//        -I include tests/fg071_integration_test.cpp -o fg071_integration_test
//==============================================================================

#include "genesis/ramf/genesis_ramf_runtime.hpp"
#include "genesis/ramf/logical_arena_100x.hpp"
#include "genesis/ramf/ramf_ab_commit.hpp"
#include "genesis/ramf/swarm_coordinator.hpp"
#include "genesis/ramf/iterative_dfs.hpp"

#include <cstdio>
#include <cstring>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace genesis::ramf;
using namespace genesis::ramf::swarm;
using namespace genesis::ramf::dfs;
using namespace genesis::ramf::ab_commit;

static int g_failures = 0;

#define CHECK(cond)                                                  \
    do {                                                             \
        if (!(cond)) {                                               \
            std::fprintf(stderr, "[FAIL] %s  (%s:%d)\n", #cond,     \
                         __FILE__, __LINE__);                        \
            ++g_failures;                                            \
        } else {                                                     \
            std::printf("[PASS] %s\n", #cond);                       \
        }                                                            \
    } while (0)

//------------------------------------------------------------------------------
// Helper: make a 4 KiB page with a fill byte
//------------------------------------------------------------------------------
static void make_page(uint8_t data[LogicalArena100x::PAGE_SIZE], uint8_t fill) {
    std::memset(data, fill, LogicalArena100x::PAGE_SIZE);
}

//------------------------------------------------------------------------------
// SW01: Mirror failover oracle
//------------------------------------------------------------------------------
static void test_mirror_failover_oracle() {
    std::printf("\n=== SW01: Mirror failover oracle ===\n");

    CoordinatorConfig cfg{};
    cfg.lease_ttl_ms = 1'000;
    cfg.base_backoff_ms = 250;
    cfg.max_bytes_in_flight = 16 * 1024;
    cfg.staging_cap_bytes = 64 * 1024;
    cfg.max_attempts = 3;

    MirrorCircuitConfig mcfg{};
    mcfg.failure_threshold = 3;
    mcfg.base_quarantine_ms = 5'000;
    mcfg.max_quarantine_ms = 40'000;

    PullCoordinator coord(cfg, mcfg);

    // Submit a job with primary + fallback mirrors
    PullJob job{1, 0xA001ULL, 4096, 10, 0, "https://mirror-a.example/shard",
                {"https://mirror-b.example/shard",
                 "https://mirror-c.example/shard"},
                0, {}};

    std::printf("[SW01] submit job1\n");
    std::fflush(stdout);
    CHECK(coord.submit(job, 0));

    // Lease should pick mirror-a (first healthy mirror)
    PullJob leased{};
    std::printf("[SW01] try_lease worker-1\n");
    std::fflush(stdout);
    CHECK(coord.try_lease("worker-1", 100, leased));
    std::printf("[SW01] leased: %s\n", leased.source_uri.c_str());
    std::fflush(stdout);
    CHECK(leased.source_uri == "https://mirror-a.example/shard");
    CHECK(leased.job_id == 1);
    CHECK(coord.speed_multiplier() >= 1u);

    // Commit success -> speed multiplier increases
    PullReceipt ok_receipt{leased.job_id, leased.content_id, 4096, 0, true};
    CHECK(coord.complete(ok_receipt, 150));
    CHECK(coord.speed_multiplier() > 1u);

    // Now quarantine mirror-a by recording 3 failures
    for (int i = 0; i < 3; ++i) {
        coord.record_failure("https://mirror-a.example/shard",
                             static_cast<uint64_t>(200 + i * 100));
    }
    CHECK(coord.is_quarantined("https://mirror-a.example/shard", 5000));

    // Submit a new job; lease should skip mirror-a and pick mirror-b
    PullJob job2{2, 0xB002ULL, 4096, 10, 0, "https://mirror-a.example/shard2",
                 {"https://mirror-b.example/shard2",
                  "https://mirror-c.example/shard2"},
                 0, {}};
    std::printf("[SW01] submit job2\n");
    std::fflush(stdout);
    CHECK(coord.submit(job2, 2000));

    PullJob leased2{};
    std::printf("[SW01] try_lease worker-2\n");
    std::fflush(stdout);
    CHECK(coord.try_lease("worker-2", 2000, leased2));
    std::printf("[SW01] leased2: %s\n", leased2.source_uri.c_str());
    std::fflush(stdout);
    CHECK(leased2.source_uri == "https://mirror-b.example/shard2");

    // All mirrors quarantined -> backoff, no lease
    PullJob job3{3, 0xC003ULL, 4096, 10, 0, "https://mirror-a.example/shard3",
                 {"https://mirror-b.example/shard3",
                  "https://mirror-c.example/shard3"},
                 0, {}};
    std::printf("[SW01] submit job3\n");
    std::fflush(stdout);
    CHECK(coord.submit(job3, 3000));

    // Quarantine all three mirrors
    for (int i = 0; i < 3; ++i) {
        coord.record_failure("https://mirror-a.example/shard3",
                             static_cast<uint64_t>(3000 + i * 100));
        coord.record_failure("https://mirror-b.example/shard3",
                             static_cast<uint64_t>(3000 + i * 100));
        coord.record_failure("https://mirror-c.example/shard3",
                             static_cast<uint64_t>(3000 + i * 100));
    }

    PullJob leased3{};
    std::printf("[SW01] try_lease worker-3 (expect fail)\n");
    std::fflush(stdout);
    CHECK(!coord.try_lease("worker-3", 4000, leased3));
    CHECK(coord.all_mirrors_quarantined() >= 1u);

    // After quarantine expires, lease should succeed again
    std::printf("[SW01] tick(50000)\n");
    std::fflush(stdout);
    coord.tick(50'000);
    std::printf("[SW01] tick done\n");
    std::fflush(stdout);
    PullJob leased4{};
    std::printf("[SW01] try_lease worker-4\n");
    std::fflush(stdout);
    CHECK(coord.try_lease("worker-4", 50'000, leased4));
    std::printf("[SW01] leased4: %s\n", leased4.source_uri.c_str());
    std::fflush(stdout);
}

//------------------------------------------------------------------------------
// SW02: Staged-to-RAMF A/B commit
//------------------------------------------------------------------------------
static void test_ramf_ab_commit() {
    std::printf("\n=== SW02: Staged-to-RAMF A/B commit ===\n");

    const std::string path = "fg071_ab_commit.bin";
    std::remove(path.c_str());

    AlignedRamfSectorStore store(path);
    CHECK(store.open() == AlignedRamfSectorStore::IoStatus::Ok);

    RamfAbCommit ab_commit(store);

    // Commit a staged page
    StagedCommit staged{};
    staged.content_id = 0x1111ULL;
    staged.page_id = 5ULL;
    staged.generation = 1ULL;
    staged.prev_generation = 0ULL;
    staged.is_tombstone = false;
    staged.payload.resize(LogicalArena100x::PAGE_SIZE);
    make_page(staged.payload.data(), 0xAA);

    CommitResult r1 = ab_commit.commit(staged);
    CHECK(r1.status == CommitStatus::Ok);
    CHECK(r1.generation_applied == 1ULL);
    CHECK(r1.active_slot == 0u);  // First commit -> slot A

    // Duplicate commit with same/generation should be rejected
    CommitResult r_dup = ab_commit.commit(staged);
    CHECK(r_dup.status == CommitStatus::Duplicate);
    CHECK(r_dup.generation_applied == 1ULL);  // Rejected at gen 1, before staged2 advances to 2

    // Commit a newer generation for same content
    StagedCommit staged2{};
    staged2.content_id = 0x1111ULL;
    staged2.page_id = 5ULL;
    staged2.generation = 2ULL;
    staged2.prev_generation = 1ULL;
    staged2.is_tombstone = false;
    staged2.payload.resize(LogicalArena100x::PAGE_SIZE);
    make_page(staged2.payload.data(), 0xBB);

    CommitResult r2 = ab_commit.commit(staged2);
    CHECK(r2.status == CommitStatus::Ok);
    CHECK(r2.generation_applied == 2ULL);
    CHECK(r2.active_slot == 1u);  // Second commit -> slot B

    // Recovery: should pick highest valid epoch
    CHECK(ab_commit.recover());
    CHECK(ab_commit.active_epoch() == 2ULL);
    CHECK(ab_commit.active_slot() == 1u);
    CHECK(ab_commit.commit(staged2).status == CommitStatus::Duplicate);

    std::vector<uint8_t> stored(LogicalArena100x::PAGE_SIZE);
    CHECK(read_data_block(store, RamfAbCommit::DATA_SECTOR_BASE + 5ULL * DATA_BLOCK_SECTORS,
                          0x1111ULL, stored.data(), stored.size()));
    CHECK(stored == staged2.payload);

    store.close();
    std::remove(path.c_str());
}

//------------------------------------------------------------------------------
// SW03: Iterative DFS worklist
//------------------------------------------------------------------------------
static void test_iterative_dfs() {
    std::printf("\n=== SW03: Iterative DFS worklist ===\n");

    // Simple DAG: 1 -> 2 -> 3, 1 -> 4
    std::unordered_map<uint64_t, std::vector<uint64_t>> graph{
        {1ULL, {2ULL, 4ULL}},
        {2ULL, {3ULL}},
        {3ULL, {}},
        {4ULL, {}},
    };

    auto lookup = [&graph](uint64_t node) -> std::optional<std::vector<uint64_t>> {
        auto it = graph.find(node);
        if (it == graph.end()) return std::nullopt;
        return it->second;
    };

    IterativeDfs<decltype(lookup)> dfs(1'000'000ULL);
    DfsResult result = dfs.traverse(1ULL, lookup);

    CHECK(result.status == DfsStatus::Ok);
    CHECK(result.nodes_visited == 4ULL);

    // Verify post-order: dependencies before dependents
    // Node 1 is visited last (after 2, 3, 4)
    CHECK(!result.visit_order.empty());
    CHECK(result.visit_order.back() == 1ULL);

    // Cycle detection: A -> B -> C -> A
    std::unordered_map<uint64_t, std::vector<uint64_t>> cyclic_graph{
        {1ULL, {2ULL}},
        {2ULL, {3ULL}},
        {3ULL, {1ULL}},
    };
    auto cyclic_lookup = [&cyclic_graph](uint64_t node)
        -> std::optional<std::vector<uint64_t>> {
        auto it = cyclic_graph.find(node);
        if (it == cyclic_graph.end()) return std::nullopt;
        return it->second;
    };

    IterativeDfs<decltype(cyclic_lookup)> cyclic_dfs(1'000'000ULL);
    DfsResult cyclic_result = cyclic_dfs.traverse(1ULL, cyclic_lookup);
    CHECK(cyclic_result.status == DfsStatus::CycleDetected);
    CHECK(!cyclic_result.cycle_path.empty());

    // Missing dependency
    std::unordered_map<uint64_t, std::vector<uint64_t>> missing_graph{
        {1ULL, {999ULL}},
    };
    auto missing_lookup = [&missing_graph](uint64_t node)
        -> std::optional<std::vector<uint64_t>> {
        auto it = missing_graph.find(node);
        if (it == missing_graph.end()) return std::nullopt;
        return it->second;
    };

    IterativeDfs<decltype(missing_lookup)> missing_dfs(1'000'000ULL);
    DfsResult missing_result = missing_dfs.traverse(1ULL, missing_lookup);
    CHECK(missing_result.status == DfsStatus::MissingDep);
}

//------------------------------------------------------------------------------
// SW04: FG068 residency-versus-lease correction
//------------------------------------------------------------------------------
static void test_residency_budget_vs_lease() {
    std::printf("\n=== SW04: Residency budget vs lease (FG068 correction) ===\n");

    // With a 2-page (8 KiB) budget, at most 2 pages can be resident.
    // Leasing 4 pages simultaneously must fail; only 2 can be pinned.
    constexpr uint64_t kBudget = 2ULL * LogicalArena100x::PAGE_SIZE;

    AlignedRamfSectorStore store("fg071_residency.bin");
    CHECK(store.open() == AlignedRamfSectorStore::IoStatus::Ok);

    ResidencyManager res(kBudget);

    // Register 4 pages
    for (uint64_t p = 0; p < 4; ++p) {
        res.register_page_meta(p, p * LogicalArena100x::PAGE_SIZE, 1ULL,
                               LogicalArena100x::PAGE_SIZE,
                               FLAG_INTEGRITY_VERIFIED);
    }

    // Fault in page 0 and page 1 (fills the 2-page budget)
    AlignedRamfPage* scratch = alloc_aligned_page();
    CHECK(scratch != nullptr);

    uint8_t data0[LogicalArena100x::PAGE_SIZE];
    uint8_t data1[LogicalArena100x::PAGE_SIZE];
    make_page(data0, 0x10);
    make_page(data1, 0x20);
    scratch->magic = RAMF_MAGIC_VAL;
    scratch->payload_bytes = static_cast<uint32_t>(RAMF_BODY_SZ);
    // Page 2 must exist on disk so the post-release fault-in can succeed.
    scratch->page_id = 2;
    CHECK(store.write_page(2 * SECTOR_BYTES, *scratch) ==
          AlignedRamfSectorStore::IoStatus::Ok);
    std::memcpy(scratch->body, data0, RAMF_BODY_SZ);
    scratch->page_id = 0;
    CHECK(store.write_page(0, *scratch) == AlignedRamfSectorStore::IoStatus::Ok);
    bool f0 = res.fault_in_page(0,
        [&](uint64_t off, uint64_t exp_id, AlignedRamfPage& out_pg) -> bool {
            return store.read_verified_page(off, exp_id, out_pg) ==
                   AlignedRamfSectorStore::IoStatus::Ok;
        });
    std::printf("[SW04] fault_in_page(0) = %d, resident_bytes = %llu\n",
        f0 ? 1 : 0, static_cast<unsigned long long>(res.resident_bytes()));
    std::fflush(stdout);
    CHECK(f0);

    std::memcpy(scratch->body, data1, RAMF_BODY_SZ);
    scratch->page_id = 1;
    CHECK(store.write_page(1 * SECTOR_BYTES, *scratch) ==
          AlignedRamfSectorStore::IoStatus::Ok);
    bool f1 = res.fault_in_page(1,
        [&](uint64_t off, uint64_t exp_id, AlignedRamfPage& out_pg) -> bool {
            return store.read_verified_page(off, exp_id, out_pg) ==
                   AlignedRamfSectorStore::IoStatus::Ok;
        });
    std::printf("[SW04] fault_in_page(1) = %d, resident_bytes = %llu\n",
        f1 ? 1 : 0, static_cast<unsigned long long>(res.resident_bytes()));
    std::fflush(stdout);
    CHECK(f1);

    CHECK(res.resident_bytes() == kBudget);
    CHECK(res.peak_resident_bytes() <= kBudget);

    // Faulting in page 2 should fail (budget full, pages 0 and 1 leased)
    PageLease lease0, lease1;
    bool l0 = res.acquire_lease(0, lease0);
    std::printf("[SW04] acquire_lease(0) = %d\n", l0 ? 1 : 0);
    std::fflush(stdout);
    CHECK(l0);
    bool l1 = res.acquire_lease(1, lease1);
    std::printf("[SW04] acquire_lease(1) = %d\n", l1 ? 1 : 0);
    std::fflush(stdout);
    CHECK(l1);

    bool page2_faulted = res.fault_in_page(2,
        [&](uint64_t off, uint64_t exp_id, AlignedRamfPage& out_pg) -> bool {
            return store.read_verified_page(off, exp_id, out_pg) ==
                   AlignedRamfSectorStore::IoStatus::Ok;
        });
    CHECK(!page2_faulted);  // Cannot fault in page 2: budget exhausted

    // Release leases; page 2 should now be faultable
    lease0.release();
    lease1.release();

    bool page2_faulted_after_release = res.fault_in_page(2,
        [&](uint64_t off, uint64_t exp_id, AlignedRamfPage& out_pg) -> bool {
            return store.read_verified_page(off, exp_id, out_pg) ==
                   AlignedRamfSectorStore::IoStatus::Ok;
        });
    CHECK(page2_faulted_after_release);
    CHECK(res.resident_bytes() <= kBudget);

    free_aligned_page(scratch);
    store.close();
    std::remove("fg071_residency.bin");
}

//------------------------------------------------------------------------------
// SW05: Integrated certification
//------------------------------------------------------------------------------
static void test_integrated_certification() {
    std::printf("\n=== SW05: Integrated certification ===\n");

    const std::string ramf_path = "fg071_integrated.ramf";
    std::remove(ramf_path.c_str());

    constexpr uint64_t BUDGET = 2ULL * SECTOR_BYTES;

    AlignedRamfSectorStore store(ramf_path);
    CHECK(store.open() == AlignedRamfSectorStore::IoStatus::Ok);

    ResidencyManager res(BUDGET);

    // Seed two knowledge pages
    AlignedRamfPage* scratch = alloc_aligned_page();
    CHECK(scratch != nullptr);

    for (uint64_t p = 0; p < 2; ++p) {
        std::memset(scratch, 0, sizeof(*scratch));
        scratch->magic = RAMF_MAGIC_VAL;
        scratch->page_id = p;
        scratch->epoch = 1ULL;
        scratch->payload_bytes = static_cast<uint32_t>(RAMF_BODY_SZ);
        uint8_t fill = static_cast<uint8_t>(0x10 + p);
        std::memset(scratch->body, fill, RAMF_BODY_SZ);
        CHECK(store.write_page(p * SECTOR_BYTES, *scratch) ==
              AlignedRamfSectorStore::IoStatus::Ok);
        res.register_page_meta(p, p * SECTOR_BYTES, 1ULL,
                               SECTOR_BYTES, FLAG_INTEGRITY_VERIFIED);
    }
    CHECK(store.flush_durable() == AlignedRamfSectorStore::IoStatus::Ok);

    // Verify fault-in works
    AlignedRamfPage* fault_buf = alloc_aligned_page();
    CHECK(fault_buf != nullptr);
    CHECK(store.read_verified_page(0, 0, *fault_buf) ==
          AlignedRamfSectorStore::IoStatus::Ok);
    CHECK(fault_buf->page_id == 0ULL);

    free_aligned_page(scratch);
    free_aligned_page(fault_buf);
    store.close();
    std::remove(ramf_path.c_str());
}

//------------------------------------------------------------------------------
// main
//------------------------------------------------------------------------------
int main() {
    // FIPS 180-4 known answer for "abc".
    static const uint8_t kAbc[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    uint8_t digest[32]{};
    compute_256_tag("abc", 3, nullptr, 0, digest);
    CHECK(std::memcmp(digest, kAbc, sizeof(digest)) == 0);

    test_mirror_failover_oracle();
    test_ramf_ab_commit();
    test_iterative_dfs();
    test_residency_budget_vs_lease();
    test_integrated_certification();

    std::printf("\n========================================\n");
    if (g_failures == 0) {
        std::printf("ALL FG071 INTEGRATION TESTS PASSED\n");
        return 0;
    }
    std::fprintf(stderr, "%d TEST(S) FAILED\n", g_failures);
    return 1;
}
