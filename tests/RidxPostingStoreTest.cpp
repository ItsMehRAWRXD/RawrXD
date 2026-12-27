#include "../src/reap/RidxPostingStore.h"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

// Direct C ABI hooks for tamper-detection test
extern "C" {
    std::uint64_t FabricPhysicalInit();
    std::uint64_t FabricPhysicalOpen(const wchar_t* path);
    std::uint64_t FabricPhysicalClose();
    void*         FabricPageAcquire(std::uint64_t page_id,
                                    std::uint64_t shard_slot,
                                    std::uint64_t shard_offset,
                                    std::uint64_t length);
    std::uint64_t FabricPageRelease(std::uint64_t page_id);
    std::uint64_t FabricPageEvict(std::uint64_t page_id);
}

#define RIDX_CHECK(cond, msg)                                                                  \
    do {                                                                                       \
        if (!(cond)) {                                                                         \
            std::cerr << "FAIL [" << __FILE__ << ":" << __LINE__ << "]: " << (msg) << "\n";   \
            std::exit(1);                                                                      \
        }                                                                                      \
    } while (false)

using namespace rawrxd::reap;

namespace {

std::wstring temp_store_path() {
    auto dir = std::filesystem::temp_directory_path();
    auto full = dir / L"rawrxd_fg065_ridx_test.bin";
    std::error_code ec;
    std::filesystem::remove(full, ec);
    return full.wstring();
}

void test_format_and_cold_reopen() {
    const std::wstring path = temp_store_path();
    constexpr std::uint64_t kCap = 16ULL * 1024 * 1024; // 16 MiB

    {
        RidxPostingStore store(0, 64);
        RIDX_CHECK(store.create_or_format(path, kCap), "create_or_format succeeded");
        RIDX_CHECK(store.add_record(10, {"alpha", "beta", "gamma"}), "add record 10");
        RIDX_CHECK(store.add_record(25, {"beta", "delta"}), "add record 25");
        RIDX_CHECK(store.add_record(42, {"alpha", "delta", "omega"}), "add record 42");
        RIDX_CHECK(store.commit(), "commit succeeded");

        const auto st = store.stats();
        RIDX_CHECK(st.live_postings == 8, "8 live postings recorded");
        RIDX_CHECK(st.peak_resident_pages <= 64, "peak resident pages <= 64");
        store.close();
    }

    // Reopen from disk and verify deterministic ascending queries
    {
        RidxPostingStore reopened(0, 64);
        RIDX_CHECK(reopened.open(path), "cold open succeeded");

        auto r_alpha = reopened.query("alpha");
        RIDX_CHECK((r_alpha == std::vector<RecordID>{10, 42}), "query('alpha') == {10, 42}");

        auto r_beta_top1 = reopened.query("beta", 1);
        RIDX_CHECK((r_beta_top1 == std::vector<RecordID>{10}), "query('beta', top_k=1) == {10}");

        auto r_after = reopened.query("alpha", 0, 10);
        RIDX_CHECK((r_after == std::vector<RecordID>{42}), "cursor pagination after=10 == {42}");

        auto r_and = reopened.query_and({"alpha", "delta"});
        RIDX_CHECK((r_and == std::vector<RecordID>{42}), "query_and({'alpha','delta'}) == {42}");

        auto r_or = reopened.query_or({"gamma", "omega"});
        RIDX_CHECK((r_or == std::vector<RecordID>{10, 42}), "query_or({'gamma','omega'}) == {10, 42}");

        reopened.close();
    }
    std::cout << "  PASS: Format, commit, and cold-reopen persistence\n";
}

void test_supersede_remove_and_compaction_recycling() {
    const std::wstring path = temp_store_path();
    constexpr std::uint64_t kCap = 16ULL * 1024 * 1024;

    RidxPostingStore store(0, 64);
    RIDX_CHECK(store.create_or_format(path, kCap), "create store");

    // Insert 400 records sharing "shared_tok" (> 2 pages of 168 slots/page)
    for (RecordID id = 1; id <= 400; ++id) {
        RIDX_CHECK(store.add_record(id, {"shared_tok", "tag_" + std::to_string(id % 10)}),
                   "bulk insert");
    }

    const std::uint64_t pages_before = store.stats().allocated_data_pages;

    // Supersede 350 of them off "shared_tok" -> triggers inline compaction + free-page recycling
    for (RecordID id = 1; id <= 350; ++id) {
        RIDX_CHECK(store.supersede_record(id, {"shared_tok"}, {"replacement_tok"}),
                   "supersede record");
    }

    auto remaining = store.query("shared_tok");
    RIDX_CHECK(remaining.size() == 50, "50 remaining live records on shared_tok");
    RIDX_CHECK(remaining.front() == 351 && remaining.back() == 400, "exact range 351..400");
    RIDX_CHECK(store.stats().compactions >= 1, "inline chain compaction triggered");

    // Insert new records to verify free-list pages are reused without growing high-water LBA
    for (RecordID id = 1001; id <= 1150; ++id) {
        RIDX_CHECK(store.add_record(id, {"recycled_tok"}), "insert into recycled pages");
    }
    RIDX_CHECK(store.stats().allocated_data_pages <= pages_before + 2,
               "free-list pages recycled without unbounded growth");

    store.close();
    std::cout << "  PASS: Supersede, tombstone compaction, and free-page recycling\n";
}

void test_resident_page_budget_cap() {
    const std::wstring path = temp_store_path();
    constexpr std::uint64_t kCap = 32ULL * 1024 * 1024;

    // Enforce strict 16-page (64 KiB) ceiling across 500 distinct buckets
    RidxPostingStore store(0, 16);
    RIDX_CHECK(store.create_or_format(path, kCap), "create budget test store");

    for (RecordID id = 1; id <= 500; ++id) {
        RIDX_CHECK(store.add_record(id, {"distinct_bucket_tok_" + std::to_string(id)}),
                   "insert across distinct buckets");
        RIDX_CHECK(store.stats().resident_pages <= 16, "resident pages never exceed 16");
    }

    for (RecordID id = 1; id <= 500; ++id) {
        auto res = store.query("distinct_bucket_tok_" + std::to_string(id));
        RIDX_CHECK(res.size() == 1 && res[0] == id, "query returns exact record");
        RIDX_CHECK(store.stats().resident_pages <= 16, "query resident pages never exceed 16");
    }

    // Negative queries must exercise Bloom skip path
    for (int miss = 0; miss < 100; ++miss) {
        auto empty = store.query("nonexistent_probe_" + std::to_string(miss));
        RIDX_CHECK(empty.empty(), "negative query returns empty");
    }
    RIDX_CHECK(store.stats().resident_pages <= 16, "peak resident pages <= 16");

    store.close();
    std::cout << "  PASS: Strict resident page cap & Bloom skip filtering\n";
}

void test_ab_superblock_crash_rollback() {
    const std::wstring path = temp_store_path();
    constexpr std::uint64_t kCap = 16ULL * 1024 * 1024;

    {
        RidxPostingStore store(0, 64);
        RIDX_CHECK(store.create_or_format(path, kCap), "format store"); // gen 1 -> Page 0
        RIDX_CHECK(store.add_record(100, {"surviving_key"}), "add key");
        RIDX_CHECK(store.commit(), "commit gen 2 -> Page 1");
        RIDX_CHECK(store.add_record(200, {"second_key"}), "add second key");
        RIDX_CHECK(store.commit(), "commit gen 3 -> Page 0");
        store.close();
    }

    // Corrupt latest superblock (Page 0, gen 3) directly on disk; Page 1 (gen 2) must recover
    RIDX_CHECK(FabricPhysicalInit() != 0, "init fabric");
    RIDX_CHECK(FabricPhysicalOpen(path.c_str()) != 0, "open raw fabric");
    void* p0 = FabricPageAcquire(0, 0, 0, 4096);
    RIDX_CHECK(p0 != nullptr, "acquire page 0");
    static_cast<std::uint8_t*>(p0)[16] ^= 0xFF; // Flip byte in generation_seq / payload
    RIDX_CHECK(FabricPageRelease(0) != 0, "release page 0");
    RIDX_CHECK(FabricPageEvict(0) != 0, "evict page 0");
    RIDX_CHECK(FabricPhysicalClose() != 0, "close raw fabric");

    {
        RidxPostingStore recovered(0, 64);
        RIDX_CHECK(recovered.open(path), "open succeeds via valid backup Superblock B");
        auto res = recovered.query("surviving_key");
        RIDX_CHECK((res == std::vector<RecordID>{100}), "recovered gen 2 state intact");
        recovered.close();
    }

    std::cout << "  PASS: Dual A/B ping-pong superblock SHA-256 tamper rollback\n";
}

} // namespace

int main() {
    std::cout << "=== RawrXD FG065 RidxPostingStore Verification ===\n";
    test_format_and_cold_reopen();
    test_supersede_remove_and_compaction_recycling();
    test_resident_page_budget_cap();
    test_ab_superblock_crash_rollback();
    std::cout << "=== ALL FG065 TESTS PASSED ===\n";
    return 0;
}
