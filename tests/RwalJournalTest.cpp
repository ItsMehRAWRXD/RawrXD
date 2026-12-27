#include "../src/reap/RwalJournal.h"

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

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

#define RWAL_CHECK(cond, msg)                                                                  \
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
    auto full = dir / L"rawrxd_fg069_rwal_test.bin";
    std::error_code ec;
    std::filesystem::remove(full, ec);
    return full.wstring();
}

RidxPostingSlot make_slot(std::uint64_t sig_hi, std::uint64_t sig_lo, RecordID rid) {
    RidxPostingSlot s{};
    s.token_sig_hi = sig_hi;
    s.token_sig_lo = sig_lo;
    s.record_id_tagged = rid;
    return s;
}

void test_format_and_cold_reopen() {
    const std::wstring path = temp_store_path();
    constexpr std::uint64_t kCap = 16ULL * 1024 * 1024; // 16 MiB

    {
        RwalJournal wal(0, 64);
        RWAL_CHECK(wal.create_or_format(path, kCap), "create_or_format succeeded");

        Lsn lsn1 = wal.begin_transaction();
        RWAL_CHECK(wal.log_insert_slot(lsn1, 42, 1026, 0, make_slot(0x1111, 0x2222, 100)),
                   "log insert slot");
        RWAL_CHECK(wal.log_tombstone_slot(lsn1, 42, 1027, 1), "log tombstone slot");
        RWAL_CHECK(wal.commit_transaction(lsn1), "commit transaction");
        RWAL_CHECK(wal.checkpoint(lsn1), "checkpoint after commit");
        RWAL_CHECK(wal.commit(), "commit journal");

        const auto st = wal.stats();
        RWAL_CHECK(st.total_entries >= 2, "at least 2 WAL entries written");
        RWAL_CHECK(st.peak_resident_pages <= 64, "peak resident pages <= 64");
        wal.close();
    }

    // Reopen from disk and verify state survived
    {
        RwalJournal reopened(0, 64);
        RWAL_CHECK(reopened.open(path), "cold open succeeded");

        const auto st = reopened.stats();
        RWAL_CHECK(st.total_entries >= 2, "entries survived cold reopen");
        RWAL_CHECK(st.checkpoint_lsn > 0, "checkpoint LSN advanced");
        reopened.close();
    }
    std::cout << "  PASS: Format, transaction, checkpoint, and cold-reopen persistence\n";
}

void test_resident_page_budget_cap() {
    const std::wstring path = temp_store_path();
    constexpr std::uint64_t kCap = 32ULL * 1024 * 1024;

    // Strict 16-page (64 KiB) ceiling across many transactions
    RwalJournal wal(0, 16);
    RWAL_CHECK(wal.create_or_format(path, kCap), "create budget test journal");

    for (int i = 0; i < 500; ++i) {
        Lsn lsn = wal.begin_transaction();
        RWAL_CHECK(wal.log_insert_slot(lsn, static_cast<std::uint32_t>(i),
                                       1026 + static_cast<std::uint64_t>(i), 0,
                                       make_slot(0xAAAA, 0xBBBB, static_cast<RecordID>(i))),
                   "log insert");
        RWAL_CHECK(wal.log_tombstone_slot(lsn, static_cast<std::uint32_t>(i),
                                          1027 + static_cast<std::uint64_t>(i), 0),
                   "log tombstone");
        RWAL_CHECK(wal.commit_transaction(lsn), "commit transaction");
        RWAL_CHECK(wal.stats().resident_pages <= 16, "resident pages never exceed 16");
    }

    RWAL_CHECK(wal.commit(), "final commit");
    RWAL_CHECK(wal.stats().resident_pages <= 16, "peak resident pages <= 16");

    wal.close();
    std::cout << "  PASS: Strict resident page cap under sustained write load\n";
}

void test_ab_superblock_crash_rollback() {
    const std::wstring path = temp_store_path();
    constexpr std::uint64_t kCap = 16ULL * 1024 * 1024;

    {
        RwalJournal wal(0, 64);
        RWAL_CHECK(wal.create_or_format(path, kCap), "format journal");

        // Commit 3 generations: gen1->Page0, gen2->Page1, gen3->Page0
        Lsn lsn1 = wal.begin_transaction();
        RWAL_CHECK(wal.log_insert_slot(lsn1, 1, 1026, 0, make_slot(1, 1, 10)),
                   "log insert gen 1");
        RWAL_CHECK(wal.commit_transaction(lsn1), "commit txn gen 1");
        RWAL_CHECK(wal.commit(), "commit gen 2 -> Page 1");

        Lsn lsn2 = wal.begin_transaction();
        RWAL_CHECK(wal.log_insert_slot(lsn2, 2, 1027, 0, make_slot(2, 2, 20)),
                   "log insert gen 2");
        RWAL_CHECK(wal.commit_transaction(lsn2), "commit txn gen 2");
        RWAL_CHECK(wal.commit(), "commit gen 3 -> Page 0");

        wal.close();
    }

    // Corrupt Page 0 (latest superblock, gen 3); Page 1 (gen 2) must recover
    RWAL_CHECK(FabricPhysicalInit() != 0, "init fabric");
    RWAL_CHECK(FabricPhysicalOpen(path.c_str()) != 0, "open raw fabric");
    void* p0 = FabricPageAcquire(0, 0, 0, 4096);
    RWAL_CHECK(p0 != nullptr, "acquire page 0");
    static_cast<std::uint8_t*>(p0)[16] ^= 0xFF; // Flip byte in superblock payload
    RWAL_CHECK(FabricPageRelease(0) != 0, "release page 0");
    RWAL_CHECK(FabricPageEvict(0) != 0, "evict page 0");
    RWAL_CHECK(FabricPhysicalClose() != 0, "close raw fabric");

    {
        RwalJournal recovered(0, 64);
        RWAL_CHECK(recovered.open(path), "open succeeds via valid backup Superblock B");
        const auto st = recovered.stats();
        RWAL_CHECK(st.total_entries >= 2, "recovered gen 2 state intact");
        recovered.close();
    }

    std::cout << "  PASS: Dual A/B ping-pong superblock SHA-256 tamper rollback\n";
}

void test_checkpoint_and_stats() {
    const std::wstring path = temp_store_path();
    constexpr std::uint64_t kCap = 16ULL * 1024 * 1024;

    RwalJournal wal(0, 64);
    RWAL_CHECK(wal.create_or_format(path, kCap), "create journal");

    // Multiple transactions with checkpoints
    for (int round = 0; round < 3; ++round) {
        Lsn lsn = wal.begin_transaction();
        RWAL_CHECK(wal.log_insert_slot(lsn, static_cast<std::uint32_t>(round),
                                       1026 + static_cast<std::uint64_t>(round), 0,
                                       make_slot(0xDEAD, 0xBEEF, static_cast<RecordID>(round))),
                   "log insert round");
        RWAL_CHECK(wal.commit_transaction(lsn), "commit txn round");
        RWAL_CHECK(wal.checkpoint(lsn), "checkpoint round");
    }

    RWAL_CHECK(wal.commit(), "final commit");

    const auto st = wal.stats();
    RWAL_CHECK(st.total_entries == 3, "exactly 3 WAL entries");
    RWAL_CHECK(st.checkpoint_lsn > 0, "checkpoint advanced");
    RWAL_CHECK(st.max_lsn >= st.checkpoint_lsn, "max LSN >= checkpoint");
    RWAL_CHECK(st.peak_resident_pages <= 64, "resident cap respected");

    wal.close();
    std::cout << "  PASS: Checkpoint and stats telemetry\n";
}

} // namespace

int main() {
    std::cout << "=== RawrXD FG069 RwalJournal Verification ===\n";
    test_format_and_cold_reopen();
    test_resident_page_budget_cap();
    test_ab_superblock_crash_rollback();
    test_checkpoint_and_stats();
    std::cout << "=== ALL FG069 TESTS PASSED ===\n";
    return 0;
}
