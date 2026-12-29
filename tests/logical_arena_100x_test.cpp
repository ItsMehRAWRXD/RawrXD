//==============================================================================
// tests/logical_arena_100x_test.cpp
//
// Standwide (no gtest) verification of genesis::ramf::LogicalArena100x:
//   * write/read round-trip
//   * zero-page elision
//   * content-addressed deduplication
//   * physical capacity cap
//   * flush_all + cold-restart persistence
//   * dual A/B ping-pong metadata recovery (torn / stale peer slot)
//
// Build: clang++ -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror
//        -I include tests/logical_arena_100x_test.cpp -o logical_arena_100x_test
//==============================================================================

#include "genesis/ramf/genesis_ramf_runtime.hpp"
#include "genesis/ramf/logical_arena_100x.hpp"

#include <array>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

using namespace genesis::ramf;

static int g_failures = 0;

#define CHECK(cond)                                                  \
    do {                                                             \
        if (!(cond)) {                                               \
            std::cerr << "FAIL: " << #cond                          \
                      << "  (" << __FILE__ << ":" << __LINE__ << ")" \
                      << std::endl;                                  \
            ++g_failures;                                            \
        } else {                                                     \
            std::cout << "ok:   " << #cond << std::endl;             \
        }                                                            \
    } while (0)

static void make_page(uint8_t data[LogicalArena100x::PAGE_SIZE], uint8_t fill) {
    std::memset(data, fill, LogicalArena100x::PAGE_SIZE);
}

//------------------------------------------------------------------------------
// Test 1: basic write/read round-trip
//------------------------------------------------------------------------------
static void test_basic_round_trip() {
    std::cout << "\n=== Test 1: basic write/read round-trip ===" << std::endl;
    std::string path = "arena_test_basic.bin";
    std::remove(path.c_str());

    AlignedRamfSectorStore store(path);
    CHECK(store.open() == AlignedRamfSectorStore::IoStatus::Ok);

    LogicalArena100x arena(store, 64ULL * 1024ULL * 1024ULL); // 64 MiB cap

    uint8_t data[LogicalArena100x::PAGE_SIZE];
    make_page(data, 0x42);
    CHECK(arena.write_page(0, data));

    uint8_t out[LogicalArena100x::PAGE_SIZE];
    std::memset(out, 0, sizeof(out));
    CHECK(arena.read_page(0, out));
    CHECK(std::memcmp(out, data, LogicalArena100x::PAGE_SIZE) == 0);

    // Different page, different content
    make_page(data, 0xAB);
    CHECK(arena.write_page(7, data));
    std::memset(out, 0, sizeof(out));
    CHECK(arena.read_page(7, out));
    CHECK(std::memcmp(out, data, LogicalArena100x::PAGE_SIZE) == 0);

    // Page 0 still intact
    std::memset(out, 0, sizeof(out));
    CHECK(arena.read_page(0, out));
    uint8_t expected[LogicalArena100x::PAGE_SIZE];
    make_page(expected, 0x42);
    CHECK(std::memcmp(out, expected, LogicalArena100x::PAGE_SIZE) == 0);

    // Out of range
    CHECK(!arena.read_page(LogicalArena100x::LOGICAL_BYTES / LogicalArena100x::PAGE_SIZE, out));

    std::remove(path.c_str());
}

//------------------------------------------------------------------------------
// Test 2: zero-page elision
//------------------------------------------------------------------------------
static void test_zero_page_elision() {
    std::cout << "\n=== Test 2: zero-page elision ===" << std::endl;
    std::string path = "arena_test_zero.bin";
    std::remove(path.c_str());

    AlignedRamfSectorStore store(path);
    CHECK(store.open() == AlignedRamfSectorStore::IoStatus::Ok);

    LogicalArena100x arena(store, 64ULL * 1024ULL * 1024ULL);

    // Unmapped page reads as zeros
    uint8_t out[LogicalArena100x::PAGE_SIZE];
    std::memset(out, 0xFF, sizeof(out));
    CHECK(arena.read_page(12345, out));
    bool all_zero = true;
    for (size_t i = 0; i < sizeof(out); ++i) {
        if (out[i] != 0) { all_zero = false; break; }
    }
    CHECK(all_zero);

    // Writing a zero page consumes 0 physical bytes
    uint8_t zeros[LogicalArena100x::PAGE_SIZE] = {};
    CHECK(arena.write_page(42, zeros));
    CHECK(arena.physical_bytes_used() == 0);

    // Mapping then releasing returns to zero
    uint8_t nonzero[LogicalArena100x::PAGE_SIZE];
    make_page(nonzero, 0x01);
    CHECK(arena.write_page(42, nonzero));
    CHECK(arena.physical_bytes_used() == LogicalArena100x::PAGE_SIZE);
    CHECK(arena.write_page(42, zeros)); // release
    CHECK(arena.physical_bytes_used() == 0);

    std::memset(out, 0xFF, sizeof(out));
    CHECK(arena.read_page(42, out));
    all_zero = true;
    for (size_t i = 0; i < sizeof(out); ++i) {
        if (out[i] != 0) { all_zero = false; break; }
    }
    CHECK(all_zero);

    std::remove(path.c_str());
}

//------------------------------------------------------------------------------
// Test 3: content-addressed deduplication
//------------------------------------------------------------------------------
static void test_dedup() {
    std::cout << "\n=== Test 3: content-addressed deduplication ===" << std::endl;
    std::string path = "arena_test_dedup.bin";
    std::remove(path.c_str());

    AlignedRamfSectorStore store(path);
    CHECK(store.open() == AlignedRamfSectorStore::IoStatus::Ok);

    LogicalArena100x arena(store, 64ULL * 1024ULL * 1024ULL);

    // Map 50,000 logical pages to identical content -> 1 physical block
    uint8_t page[LogicalArena100x::PAGE_SIZE];
    make_page(page, 0x77);

    for (uint64_t p = 0; p < 50000ULL; ++p) {
        CHECK(arena.write_page(p, page));
    }

    CHECK(arena.mapped_logical_pages() == 50000ULL);
    CHECK(arena.physical_bytes_used() == LogicalArena100x::PAGE_SIZE);
    CHECK(arena.resident_blocks() == 1ULL);

    // Read back a few logical pages; all should match
    uint8_t out[LogicalArena100x::PAGE_SIZE];
    for (uint64_t p : {0ULL, 12345ULL, 49999ULL}) {
        std::memset(out, 0, sizeof(out));
        CHECK(arena.read_page(p, out));
        CHECK(std::memcmp(out, page, LogicalArena100x::PAGE_SIZE) == 0);
    }

    // Different content gets a second block
    uint8_t page2[LogicalArena100x::PAGE_SIZE];
    make_page(page2, 0x99);
    CHECK(arena.write_page(100000ULL, page2));
    CHECK(arena.physical_bytes_used() == 2ULL * LogicalArena100x::PAGE_SIZE);
    CHECK(arena.resident_blocks() == 2ULL);

    // Overwrite a logical page with new unique content
    uint8_t page3[LogicalArena100x::PAGE_SIZE];
    make_page(page3, 0x55);
    CHECK(arena.write_page(0, page3));
    // Logical page 0 now points to page3; page (0x77) still referenced by 49,999 others
    CHECK(arena.physical_bytes_used() == 3ULL * LogicalArena100x::PAGE_SIZE);

    std::memset(out, 0, sizeof(out));
    CHECK(arena.read_page(0, out));
    CHECK(std::memcmp(out, page3, LogicalArena100x::PAGE_SIZE) == 0);
    std::memset(out, 0, sizeof(out));
    CHECK(arena.read_page(1, out));
    CHECK(std::memcmp(out, page, LogicalArena100x::PAGE_SIZE) == 0);

    std::remove(path.c_str());
}

//------------------------------------------------------------------------------
// Test 4: physical capacity cap
//------------------------------------------------------------------------------
static void test_physical_cap() {
    std::cout << "\n=== Test 4: physical capacity cap ===" << std::endl;
    std::string path = "arena_test_cap.bin";
    std::remove(path.c_str());

    AlignedRamfSectorStore store(path);
    CHECK(store.open() == AlignedRamfSectorStore::IoStatus::Ok);

    // 3 blocks cap = 12 KiB
    LogicalArena100x arena(store, 3ULL * LogicalArena100x::PAGE_SIZE);

    uint8_t p1[LogicalArena100x::PAGE_SIZE], p2[LogicalArena100x::PAGE_SIZE],
            p3[LogicalArena100x::PAGE_SIZE], p4[LogicalArena100x::PAGE_SIZE];
    make_page(p1, 0x11);
    make_page(p2, 0x22);
    make_page(p3, 0x33);
    make_page(p4, 0x44);

    CHECK(arena.write_page(0, p1));
    CHECK(arena.write_page(1, p2));
    CHECK(arena.write_page(2, p3));
    CHECK(arena.physical_bytes_used() == 3ULL * LogicalArena100x::PAGE_SIZE);

    // 4th unique block exceeds cap -> write fails
    CHECK(!arena.write_page(3, p4));
    CHECK(arena.physical_bytes_used() == 3ULL * LogicalArena100x::PAGE_SIZE);

    // Page 3 is unmapped -> reads as zeros
    uint8_t out[LogicalArena100x::PAGE_SIZE];
    std::memset(out, 0xFF, sizeof(out));
    CHECK(arena.read_page(3, out));
    bool all_zero = true;
    for (size_t i = 0; i < sizeof(out); ++i) {
        if (out[i] != 0) { all_zero = false; break; }
    }
    CHECK(all_zero);

    std::remove(path.c_str());
}

//------------------------------------------------------------------------------
// Test 5: flush_all + cold restart persistence
//------------------------------------------------------------------------------
static void test_persistence() {
    std::cout << "\n=== Test 5: flush + cold restart persistence ===" << std::endl;
    std::string path = "arena_test_persist.bin";
    std::remove(path.c_str());

    {
        AlignedRamfSectorStore store(path);
        CHECK(store.open() == AlignedRamfSectorStore::IoStatus::Ok);

        LogicalArena100x arena(store, 64ULL * 1024ULL * 1024ULL);

        uint8_t p1[LogicalArena100x::PAGE_SIZE], p2[LogicalArena100x::PAGE_SIZE];
        make_page(p1, 0xAA);
        make_page(p2, 0xBB);

        CHECK(arena.write_page(1000ULL, p1));
        CHECK(arena.write_page(2000ULL, p2));

        // Persist to disk
        CHECK(arena.flush_all());
        CHECK(arena.active_meta_slot() == 0u);   // first save -> slot A
        CHECK(arena.active_meta_epoch() == 1ULL); // epoch 1
    }

    // Cold restart: new store + new arena, load metadata
    {
        AlignedRamfSectorStore store(path);
        CHECK(store.open() == AlignedRamfSectorStore::IoStatus::Ok);

        LogicalArena100x arena(store, 64ULL * 1024ULL * 1024ULL);
        CHECK(arena.load_metadata_header());

        // Catalog restored
        CHECK(arena.mapped_logical_pages() == 2ULL);
        CHECK(arena.active_meta_slot() == 0u);
        CHECK(arena.active_meta_epoch() == 1ULL);

        // Resident blocks are empty until faulted in
        CHECK(arena.resident_blocks() == 0ULL);

        // Fault in page 1000 from disk
        uint8_t out[LogicalArena100x::PAGE_SIZE];
        std::memset(out, 0, sizeof(out));
        CHECK(arena.read_page_fault_in(1000ULL, out));
        uint8_t expected[LogicalArena100x::PAGE_SIZE];
        make_page(expected, 0xAA);
        CHECK(std::memcmp(out, expected, LogicalArena100x::PAGE_SIZE) == 0);

        // Fault in page 2000 from disk
        std::memset(out, 0, sizeof(out));
        CHECK(arena.read_page_fault_in(2000ULL, out));
        make_page(expected, 0xBB);
        CHECK(std::memcmp(out, expected, LogicalArena100x::PAGE_SIZE) == 0);

        // Unmapped logical page reads as zeros
        std::memset(out, 0xFF, sizeof(out));
        CHECK(arena.read_page_fault_in(99999ULL, out));
        bool all_zero = true;
        for (size_t i = 0; i < sizeof(out); ++i) {
            if (out[i] != 0) { all_zero = false; break; }
        }
        CHECK(all_zero);
    }

    std::remove(path.c_str());
}

//------------------------------------------------------------------------------
// Test 6: A/B ping-pong metadata recovery
//------------------------------------------------------------------------------
static void test_ab_recovery() {
    std::cout << "\n=== Test 6: A/B ping-pong metadata recovery ===" << std::endl;
    std::string path = "arena_test_ab.bin";
    std::remove(path.c_str());

    // Phase 1: write data, flush (slot A, epoch 1)
    {
        AlignedRamfSectorStore store(path);
        CHECK(store.open() == AlignedRamfSectorStore::IoStatus::Ok);

        LogicalArena100x arena(store, 64ULL * 1024ULL * 1024ULL);
        uint8_t p[LogicalArena100x::PAGE_SIZE];
        make_page(p, 0xCC);
        CHECK(arena.write_page(5000ULL, p));
        CHECK(arena.flush_all());
        CHECK(arena.active_meta_slot() == 0u);   // slot A
        CHECK(arena.active_meta_epoch() == 1ULL); // epoch 1
    }

    // Phase 2: corrupt slot B (sector 1) with garbage
    {
        AlignedRamfSectorStore store(path);
        CHECK(store.open() == AlignedRamfSectorStore::IoStatus::Ok);

        // Write a page with bad magic to sector 1 (slot B)
        AlignedRamfPage bad{};
        bad.magic = 0xDEADBEEFCAFEF00DULL; // invalid magic
        bad.page_id = 1;
        CHECK(store.write_page(1ULL * genesis::ramf::PAGE_STRIDE, bad)
              == AlignedRamfSectorStore::IoStatus::Ok);
        CHECK(store.flush_durable() == AlignedRamfSectorStore::IoStatus::Ok);
    }

    // Phase 3: load should fall back to slot A (epoch 1), peer degraded
    {
        AlignedRamfSectorStore store(path);
        CHECK(store.open() == AlignedRamfSectorStore::IoStatus::Ok);

        LogicalArena100x arena(store, 64ULL * 1024ULL * 1024ULL);
        CHECK(arena.load_metadata_header());
        CHECK(arena.active_meta_slot() == 0u);   // slot A
        CHECK(arena.active_meta_epoch() == 1ULL); // epoch 1
        CHECK(arena.peer_slot_degraded() == true); // slot B corrupt
        CHECK(arena.mapped_logical_pages() == 1ULL);

        uint8_t out[LogicalArena100x::PAGE_SIZE];
        std::memset(out, 0, sizeof(out));
        CHECK(arena.read_page_fault_in(5000ULL, out));
        uint8_t expected[LogicalArena100x::PAGE_SIZE];
        make_page(expected, 0xCC);
        CHECK(std::memcmp(out, expected, LogicalArena100x::PAGE_SIZE) == 0);
    }

    // Phase 4: write new data, flush (slot B, epoch 2) -> self-heals
    {
        AlignedRamfSectorStore store(path);
        CHECK(store.open() == AlignedRamfSectorStore::IoStatus::Ok);

        LogicalArena100x arena(store, 64ULL * 1024ULL * 1024ULL);
        CHECK(arena.load_metadata_header());

        uint8_t p[LogicalArena100x::PAGE_SIZE];
        make_page(p, 0xDD);
        CHECK(arena.write_page(6000ULL, p));
        CHECK(arena.flush_all());
        CHECK(arena.active_meta_slot() == 1u);   // slot B
        CHECK(arena.active_meta_epoch() == 2ULL); // epoch 2
        CHECK(arena.peer_slot_degraded() == false); // self-healed
    }

    // Phase 5: corrupt slot A, load should pick slot B (epoch 2)
    {
        AlignedRamfSectorStore store(path);
        CHECK(store.open() == AlignedRamfSectorStore::IoStatus::Ok);

        // Corrupt slot A (sector 0)
        AlignedRamfPage bad{};
        bad.magic = 0xDEADBEEFDEADBEEFULL; // invalid magic
        bad.page_id = 0;
        CHECK(store.write_page(0ULL * genesis::ramf::PAGE_STRIDE, bad)
              == AlignedRamfSectorStore::IoStatus::Ok);
        CHECK(store.flush_durable() == AlignedRamfSectorStore::IoStatus::Ok);

        LogicalArena100x arena(store, 64ULL * 1024ULL * 1024ULL);
        CHECK(arena.load_metadata_header());
        CHECK(arena.active_meta_slot() == 1u);   // slot B (highest valid epoch)
        CHECK(arena.active_meta_epoch() == 2ULL); // epoch 2
        CHECK(arena.peer_slot_degraded() == true); // slot A corrupt
        CHECK(arena.mapped_logical_pages() == 2ULL);

        uint8_t out[LogicalArena100x::PAGE_SIZE];
        std::memset(out, 0, sizeof(out));
        CHECK(arena.read_page_fault_in(6000ULL, out));
        uint8_t expected[LogicalArena100x::PAGE_SIZE];
        make_page(expected, 0xDD);
        CHECK(std::memcmp(out, expected, LogicalArena100x::PAGE_SIZE) == 0);
    }

    std::remove(path.c_str());
}

//------------------------------------------------------------------------------
// Test 7: Address boundary & overflow protection across 3,200 GiB
//------------------------------------------------------------------------------
static void test_address_bounds_and_overflow() {
    std::cout << "\n=== Test 7: address bounds & overflow protection ===" << std::endl;
    std::string path = "arena_test_bounds.bin";
    std::remove(path.c_str());

    AlignedRamfSectorStore store(path);
    CHECK(store.open() == AlignedRamfSectorStore::IoStatus::Ok);

    constexpr uint64_t kPageBytes = LogicalArena100x::PAGE_SIZE;
    constexpr uint64_t kTotalPages =
        LogicalArena100x::LOGICAL_BYTES / kPageBytes;
    constexpr uint64_t kLastValidPage = kTotalPages - 1ULL;

    LogicalArena100x arena(store, 64ULL * 1024ULL * 1024ULL);

    uint8_t first_in[LogicalArena100x::PAGE_SIZE];
    uint8_t last_in[LogicalArena100x::PAGE_SIZE];
    uint8_t oob_in[LogicalArena100x::PAGE_SIZE];
    uint8_t out[LogicalArena100x::PAGE_SIZE];
    make_page(first_in, 0x11);
    make_page(last_in, 0x77);
    make_page(oob_in, 0x99);

    CHECK(arena.write_page(0ULL, first_in));
    CHECK(arena.write_page(kLastValidPage, last_in));

    std::memset(out, 0, sizeof(out));
    CHECK(arena.read_page(0ULL, out));
    CHECK(std::memcmp(out, first_in, LogicalArena100x::PAGE_SIZE) == 0);

    std::memset(out, 0, sizeof(out));
    CHECK(arena.read_page(kLastValidPage, out));
    CHECK(std::memcmp(out, last_in, LogicalArena100x::PAGE_SIZE) == 0);

    // Out-of-range and multiplication-overflow guards
    CHECK(!arena.write_page(kTotalPages, oob_in));
    CHECK(!arena.write_page(std::numeric_limits<uint64_t>::max(), oob_in));
    CHECK(!arena.read_page(kTotalPages, out));
    CHECK(!arena.read_page(std::numeric_limits<uint64_t>::max(), out));

    std::remove(path.c_str());
}

//------------------------------------------------------------------------------
// Test 8: Copy-on-write isolation between deduplicated aliases
//------------------------------------------------------------------------------
static void test_cow_isolation_across_aliases() {
    std::cout << "\n=== Test 8: CoW isolation across aliases ===" << std::endl;
    std::string path = "arena_test_cow.bin";
    std::remove(path.c_str());

    constexpr uint64_t kCap = 16ULL * LogicalArena100x::PAGE_SIZE;
    AlignedRamfSectorStore store(path);
    CHECK(store.open() == AlignedRamfSectorStore::IoStatus::Ok);
    LogicalArena100x arena(store, kCap);

    uint8_t shared[LogicalArena100x::PAGE_SIZE];
    uint8_t forked[LogicalArena100x::PAGE_SIZE];
    make_page(shared, 0x3A);
    make_page(forked, 0xC5);

    constexpr uint64_t kAliasA = 1024ULL;
    constexpr uint64_t kAliasB = (1ULL << 24) + 7ULL;
    constexpr uint64_t kAliasC = (1ULL << 28) + 9ULL;

    CHECK(arena.write_page(kAliasA, shared));
    CHECK(arena.write_page(kAliasB, shared));
    CHECK(arena.write_page(kAliasC, shared));

    // Three aliases share one unique physical block
    CHECK(arena.physical_bytes_used() == LogicalArena100x::PAGE_SIZE);

    // Mutate alias B -> must allocate a second block without altering A or C
    CHECK(arena.write_page(kAliasB, forked));
    CHECK(arena.physical_bytes_used() == 2ULL * LogicalArena100x::PAGE_SIZE);

    uint8_t ra[LogicalArena100x::PAGE_SIZE];
    uint8_t rb[LogicalArena100x::PAGE_SIZE];
    uint8_t rc[LogicalArena100x::PAGE_SIZE];

    std::memset(ra, 0, sizeof(ra));
    std::memset(rb, 0, sizeof(rb));
    std::memset(rc, 0, sizeof(rc));

    CHECK(arena.read_page(kAliasA, ra));
    CHECK(std::memcmp(ra, shared, LogicalArena100x::PAGE_SIZE) == 0);

    CHECK(arena.read_page(kAliasB, rb));
    CHECK(std::memcmp(rb, forked, LogicalArena100x::PAGE_SIZE) == 0);

    CHECK(arena.read_page(kAliasC, rc));
    CHECK(std::memcmp(rc, shared, LogicalArena100x::PAGE_SIZE) == 0);

    std::remove(path.c_str());
}

//------------------------------------------------------------------------------
// Test 9: Refcount reclamation on overwrite, zero-elision, and eviction
//------------------------------------------------------------------------------
static void test_refcount_reclamation_and_eviction() {
    std::cout << "\n=== Test 9: refcount reclamation & eviction ===" << std::endl;
    std::string path = "arena_test_refcount.bin";
    std::remove(path.c_str());

    constexpr uint64_t kCap = 2ULL * LogicalArena100x::PAGE_SIZE;
    AlignedRamfSectorStore store(path);
    CHECK(store.open() == AlignedRamfSectorStore::IoStatus::Ok);
    LogicalArena100x arena(store, kCap);

    uint8_t p1[LogicalArena100x::PAGE_SIZE];
    uint8_t p2[LogicalArena100x::PAGE_SIZE];
    uint8_t p3[LogicalArena100x::PAGE_SIZE];
    uint8_t zero[LogicalArena100x::PAGE_SIZE] = {};
    make_page(p1, 0x21);
    make_page(p2, 0x42);
    make_page(p3, 0x84);

    CHECK(arena.write_page(10ULL, p1));
    CHECK(arena.write_page(11ULL, p1));  // dedup: same content as page 10
    CHECK(arena.physical_bytes_used() == LogicalArena100x::PAGE_SIZE);

    // Overwrite 10 with p2; p1 still has refcount 1 at 11
    CHECK(arena.write_page(10ULL, p2));
    CHECK(arena.physical_bytes_used() == 2ULL * LogicalArena100x::PAGE_SIZE);

    // Zero-elide 11 -> drops last ref to p1, reclaiming its physical slot
    CHECK(arena.write_page(11ULL, zero));
    CHECK(arena.physical_bytes_used() == LogicalArena100x::PAGE_SIZE);

    // Write p3 within cap (may trigger eviction of cold block)
    CHECK(arena.write_page(12ULL, p3));
    CHECK(arena.physical_bytes_used() <= kCap);
    CHECK(arena.flush_all());

    uint8_t o2[LogicalArena100x::PAGE_SIZE];
    uint8_t o3[LogicalArena100x::PAGE_SIZE];
    uint8_t oz[LogicalArena100x::PAGE_SIZE];
    std::memset(o2, 0, sizeof(o2));
    std::memset(o3, 0, sizeof(o3));
    std::memset(oz, 0, sizeof(oz));

    CHECK(arena.read_page(10ULL, o2));
    CHECK(std::memcmp(o2, p2, LogicalArena100x::PAGE_SIZE) == 0);

    CHECK(arena.read_page(12ULL, o3));
    CHECK(std::memcmp(o3, p3, LogicalArena100x::PAGE_SIZE) == 0);

    CHECK(arena.read_page(11ULL, oz));
    bool all_zero = true;
    for (size_t i = 0; i < sizeof(oz); ++i) {
        if (oz[i] != 0) { all_zero = false; break; }
    }
    CHECK(all_zero);

    std::remove(path.c_str());
}

//------------------------------------------------------------------------------
// main
//------------------------------------------------------------------------------
int main() {
    test_basic_round_trip();
    test_zero_page_elision();
    test_dedup();
    test_physical_cap();
    test_persistence();
    test_ab_recovery();
    test_address_bounds_and_overflow();
    test_cow_isolation_across_aliases();
    test_refcount_reclamation_and_eviction();

    std::cout << "\n========================================" << std::endl;
    if (g_failures == 0) {
        std::cout << "ALL TESTS PASSED" << std::endl;
        return 0;
    }
    std::cerr << g_failures << " TEST(S) FAILED" << std::endl;
    return 1;
}
