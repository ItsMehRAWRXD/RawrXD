#include "../src/reap/Rambridge.h"
#include "../src/reap/RampRecon.h"
#include "../src/fabric/fabric_store.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#define RAMP_CHECK(cond, msg)                                                                   \
    do {                                                                                        \
        if (!(cond)) {                                                                          \
            std::cerr << "FAIL [" << __FILE__ << ":" << __LINE__ << "]: " << (msg) << "\n";    \
            std::exit(1);                                                                       \
        }                                                                                       \
    } while (false)

using namespace rawrxd::reap;

constexpr std::uint64_t kCap = 8ULL * 1024 * 1024;

struct Fixture {
    std::wstring ramf, ridx, wal;

    explicit Fixture(const wchar_t* name) {
        const auto dir = std::filesystem::temp_directory_path();
        const std::wstring base = (dir / (std::wstring(L"rawrxd_fg066_") + name)).wstring();
        ramf = base + L"_ramf.bin";
        ridx = base + L"_ridx.bin";
        wal = base + L"_wal.bin";
        cleanup();
    }
    ~Fixture() { cleanup(); }

    void cleanup() const {
        for (const std::wstring& f : {ramf, ridx, ridx + L".recon_temp", wal, wal + L".progress",
                                      wal + L".progress.tmp"}) {
            std::error_code ec;
            std::filesystem::remove(f, ec);
        }
    }

    void create_ramf(std::uint64_t pages = 32) const {
        void* s = FabricStoreCreate(ramf.c_str(), pages * kRamfPageSize);
        RAMP_CHECK(s != nullptr, "create ramf");
        FabricStoreClose(s);
    }

    void write_raw(std::uint64_t lba, const RamfPage& page) const {
        void* s = FabricStoreOpen(ramf.c_str());
        RAMP_CHECK(s != nullptr, "open ramf");
        std::uint64_t n = 0;
        RAMP_CHECK(FabricStoreWriteAt(s, lba * kRamfPageSize, &page, kRamfPageSize, &n) != 0,
                   "write ramf page");
        FabricStoreClose(s);
    }

    void write_page(std::uint64_t lba, const std::vector<RamfPostingEntry>& entries) const {
        write_raw(lba, make_page(lba, entries));
    }

    static RamfPage make_page(std::uint64_t lba, const std::vector<RamfPostingEntry>& entries) {
        RamfPage page{};
        std::memcpy(page.header.magic, "RAMF", 4);
        page.header.version = kRamfVersion;
        page.header.entry_count = static_cast<std::uint32_t>(entries.size());
        page.header.page_seq = lba;
        for (std::size_t i = 0; i < entries.size(); ++i) {
            page.entries[i] = entries[i];
        }
        page.header.crc32 = ramf_page_crc(page);
        return page;
    }

    bool init(RampReconEngine& e) const { return e.initialize(ramf, ridx, wal, kCap); }
};

using Ids = std::vector<RecordID>;

// ---------------------------------------------------------------------------
// Test 1: Rambridge address mapping (mirrors rambridge_3200GiB.S)
// ---------------------------------------------------------------------------
void test_rambridge_mapping() {
    // Case 1: address 0 -> segment 0, offset 0
    auto [seg, off] = Rambridge::map(0);
    RAMP_CHECK(seg == 0 && off == 0, "map(0) == (0, 0)");

    // Case 2: last byte of segment 0
    std::tie(seg, off) = Rambridge::map(34359738367ULL);
    RAMP_CHECK(seg == 0 && off == 34359738367LL, "map(segment0_last) == (0, 34359738367)");

    // Case 3: first byte of segment 1
    std::tie(seg, off) = Rambridge::map(34359738368ULL);
    RAMP_CHECK(seg == 1 && off == 0, "map(segment1_first) == (1, 0)");

    // Case 4: last byte of segment 1
    std::tie(seg, off) = Rambridge::map(68719476735ULL);
    RAMP_CHECK(seg == 1 && off == 34359738367LL, "map(segment1_last) == (1, 34359738367)");

    // Case 5: first byte of segment 2
    std::tie(seg, off) = Rambridge::map(68719476736ULL);
    RAMP_CHECK(seg == 2 && off == 0, "map(segment2_first) == (2, 0)");

    // Case 6: segment 7 start
    std::tie(seg, off) = Rambridge::map(240518168576ULL);
    RAMP_CHECK(seg == 7 && off == 0, "map(segment7_first) == (7, 0)");

    // Case 7: segment 7 end
    std::tie(seg, off) = Rambridge::map(274877906943ULL);
    RAMP_CHECK(seg == 7 && off == 34359738367LL, "map(segment7_end) == (7, 34359738367)");

    // Case 8: segment 8 start
    std::tie(seg, off) = Rambridge::map(274877906944ULL);
    RAMP_CHECK(seg == 8 && off == 0, "map(segment8_first) == (8, 0)");

    // Case 9: segment 99 start
    std::tie(seg, off) = Rambridge::map(3401614098432ULL);
    RAMP_CHECK(seg == 99 && off == 0, "map(segment99_first) == (99, 0)");

    // Case 10: last byte of segment 99 (max valid address)
    std::tie(seg, off) = Rambridge::map(3435973836799ULL);
    RAMP_CHECK(seg == 99 && off == 34359738367LL, "map(segment99_last) == (99, 34359738367)");

    // Case 11: out of range
    std::tie(seg, off) = Rambridge::map(3435973836800ULL);
    RAMP_CHECK(seg == -1 && off == -1, "map(out_of_range) == (-1, -1)");

    // Capacity check
    RAMP_CHECK(Rambridge::logical_capacity_gib() == 3200, "capacity == 3200 GiB");
    RAMP_CHECK(Rambridge::in_range(3435973836799ULL), "max valid in range");
    RAMP_CHECK(!Rambridge::in_range(3435973836800ULL), "out of range not in range");

    std::cout << "  PASS: Rambridge address mapping (11/11 boundary cases)\n";
}

// ---------------------------------------------------------------------------
// Test 2: Format + reconstruct with synthetic RAMF pages
// ---------------------------------------------------------------------------
void test_format_and_reconstruct() {
    Fixture f(L"basic");
    f.create_ramf();
    f.write_page(1, {{1, 10}, {1, 25}, {1, 42}});
    f.write_page(2, {{2, 25}, {2, 100}});

    RampReconEngine engine(0, 64);
    RAMP_CHECK(f.init(engine), "engine initialize");
    RAMP_CHECK(engine.reconstruct(), "engine reconstruct");
    RAMP_CHECK(engine.is_complete(), "reconstruction complete");

    const auto st = engine.stats();
    RAMP_CHECK(st.ramf_pages_scanned == 2, "RAMF pages scanned");
    RAMP_CHECK(st.ramf_pages_reconstructed == 2, "RAMF pages reconstructed");
    RAMP_CHECK(st.records_inserted == 5, "records inserted");
    RAMP_CHECK(st.wal_entries_logged == 5, "WAL entries logged");
    RAMP_CHECK(engine.query_token_id(1) == (Ids{10, 25, 42}), "token 1 postings");
    RAMP_CHECK(engine.query_token_id(2) == (Ids{25, 100}), "token 2 postings");
    RAMP_CHECK(engine.query_token_id(3).empty(), "absent token");
    RAMP_CHECK(!std::filesystem::exists(f.ridx + L".recon_temp"), "staging file consumed");
    engine.close();

    RampReconEngine reopened(0, 64);
    RAMP_CHECK(f.init(reopened) && reopened.is_complete(), "completed state persists");
    RAMP_CHECK(reopened.query_token_id(2) == (Ids{25, 100}), "postings persist");
    reopened.close();
    std::cout << "  PASS: Format + reconstruct with synthetic RAMF pages\n";
}

// ---------------------------------------------------------------------------
// Test 3: Resident page cap during reconstruction
// ---------------------------------------------------------------------------
void test_resident_page_cap() {
    Fixture f(L"cap");
    f.create_ramf();
    for (std::uint64_t lba = 1; lba <= 20; ++lba) {
        std::vector<RamfPostingEntry> entries;
        for (std::uint64_t i = 0; i < 40; ++i) {
            entries.push_back({lba * 997 + i * 131, lba * 100 + i});
        }
        f.write_page(lba, entries);
    }

    RampReconEngine engine(0, 8);
    RAMP_CHECK(f.init(engine), "engine init");
    RAMP_CHECK(engine.reconstruct(), "engine reconstruct");
    RAMP_CHECK(engine.is_complete(), "complete");
    RAMP_CHECK(engine.query_token_id(5 * 997 + 131) == (Ids{501}), "posting under tight cap");
    const auto st = engine.stats();
    RAMP_CHECK(st.records_inserted == 800, "all records inserted");
    RAMP_CHECK(st.peak_resident_pages > 0 && st.peak_resident_pages <= 8, "combined peak <= 8");
    engine.close();
    std::cout << "  PASS: Resident page cap during reconstruction\n";
}

// ---------------------------------------------------------------------------
// Test 4: Interrupted reconstruction and resume
// ---------------------------------------------------------------------------
void test_interrupt_and_resume() {
    Fixture f(L"resume");
    f.create_ramf();
    for (std::uint64_t lba = 1; lba <= 5; ++lba) {
        f.write_page(lba, {{1, lba * 1000}});
    }

    {
        RampReconEngine engine(0, 64);
        RAMP_CHECK(f.init(engine), "engine init");
        RAMP_CHECK(engine.reconstruct_pages(2), "partial rebuild");
        RAMP_CHECK(!engine.is_complete(), "partial rebuild incomplete");
        RAMP_CHECK(engine.progress().ramf_pages_processed == 2, "two pages processed");
        engine.close();
    }
    {
        RampReconEngine engine2(0, 64);
        RAMP_CHECK(f.init(engine2), "engine2 init");
        RAMP_CHECK(!engine2.is_complete(), "resumed engine starts incomplete");
        RAMP_CHECK(engine2.progress().last_ramf_lba == 2, "checkpoint restored");
        RAMP_CHECK(engine2.resume(), "resume");
        RAMP_CHECK(engine2.is_complete(), "resume completes");
        const auto st = engine2.stats();
        RAMP_CHECK(st.ramf_pages_scanned == 5, "all 5 RAMF pages scanned");
        RAMP_CHECK(st.ramf_pages_reconstructed == 3, "only remaining pages processed");
        RAMP_CHECK(engine2.query_token_id(1) == (Ids{1000, 2000, 3000, 4000, 5000}),
                   "resumed result complete");
        engine2.close();
    }
    std::cout << "  PASS: Interrupted reconstruction and resume\n";
}

// ---------------------------------------------------------------------------
// Test 5: Rambridge out-of-range rejection during reconstruction
// ---------------------------------------------------------------------------
void test_rambridge_rejection() {
    Fixture f(L"range");
    f.create_ramf();
    f.write_page(1, {{1, Rambridge::kLogicalCapacity - 1}, {1, Rambridge::kLogicalCapacity}});

    RampReconEngine engine(0, 64);
    RAMP_CHECK(f.init(engine) && engine.reconstruct(), "reconstruct");
    RAMP_CHECK(engine.stats().rambridge_invalid_addrs == 1, "out-of-range record counted");
    RAMP_CHECK(engine.query_token_id(1) == (Ids{Rambridge::kLogicalCapacity - 1}),
               "only in-range record stored");
    engine.close();
    std::cout << "  PASS: Rambridge out-of-range rejection\n";
}

void test_missing_ramf() {
    Fixture f(L"missing");
    RampReconEngine engine(0, 64);
    RAMP_CHECK(!f.init(engine), "missing RAMF rejected");
    RAMP_CHECK(!engine.reconstruct(), "uninitialized engine refuses work");
    RAMP_CHECK(!std::filesystem::exists(f.ridx), "no index created");
    std::cout << "  PASS: Missing RAMF file\n";
}

void test_corrupt_ramf() {
    for (int mode = 0; mode < 4; ++mode) {
        Fixture f(L"corrupt");
        f.create_ramf();
        f.write_page(1, {{1, 10}});
        RamfPage page = Fixture::make_page(2, {{1, 20}});
        switch (mode) {
        case 0: page.entries[0].record_id = 21; break;                       // CRC mismatch
        case 1: page.header.version = 2; page.header.crc32 = ramf_page_crc(page); break;
        case 2: page.header.entry_count = 255; page.header.crc32 = ramf_page_crc(page); break;
        default: page.header.magic[0] = 'X'; page.header.crc32 = ramf_page_crc(page); break;
        }
        f.write_raw(2, page);
        RampReconEngine engine(0, 64);
        RAMP_CHECK(f.init(engine), "engine init");
        RAMP_CHECK(!engine.reconstruct(), "corrupt RAMF page rejected");
        RAMP_CHECK(!engine.is_complete(), "corrupt rebuild incomplete");
        engine.close();
    }
    std::cout << "  PASS: Corrupt RAMF pages rejected\n";
}

void test_wal_replay() {
    Fixture f(L"wal");
    f.create_ramf();
    for (std::uint64_t lba = 1; lba <= 3; ++lba) {
        f.write_page(lba, {{1, lba}});
    }
    {
        RampReconEngine engine(0, 64);
        RAMP_CHECK(f.init(engine) && engine.reconstruct_pages(1), "partial rebuild");
        engine.close();
    }
    {
        // A committed WAL entry that never reached the staging index.
        RwalJournal wal(0, 4);
        RAMP_CHECK(wal.open(f.wal), "open wal");
        const Lsn txn = wal.begin_transaction();
        RidxPostingSlot slot{7, 0, 77};
        RAMP_CHECK(wal.log_insert_slot(txn, 7, 2, 0, slot) && wal.commit_transaction(txn),
                   "log committed entry");
        const Lsn uncommitted = wal.begin_transaction();
        RidxPostingSlot lost{8, 0, 88};
        RAMP_CHECK(wal.log_insert_slot(uncommitted, 8, 2, 1, lost), "log prepared entry");
        wal.close();
    }
    RampReconEngine engine(0, 64);
    RAMP_CHECK(f.init(engine) && engine.resume(), "resume with pending WAL");
    RAMP_CHECK(engine.stats().wal_entries_replayed == 1, "one WAL entry replayed");
    RAMP_CHECK(engine.query_token_id(7) == (Ids{77}), "replayed posting present");
    RAMP_CHECK(engine.query_token_id(8).empty(), "prepared posting ignored");
    RAMP_CHECK(engine.query_token_id(1) == (Ids{1, 2, 3}), "remaining pages rebuilt");
    engine.close();
    std::cout << "  PASS: WAL replay after interruption\n";
}

void test_corrupt_progress() {
    Fixture f(L"progress");
    f.create_ramf();
    f.write_page(1, {{1, 1}});
    f.write_page(2, {{1, 2}});
    {
        RampReconEngine engine(0, 64);
        RAMP_CHECK(f.init(engine) && engine.reconstruct_pages(1), "partial rebuild");
        engine.close();
    }
    void* s = FabricStoreOpen((f.wal + L".progress").c_str());
    RAMP_CHECK(s != nullptr, "open progress");
    const std::uint8_t bad = 0xEE;
    std::uint64_t n = 0;
    RAMP_CHECK(FabricStoreWriteAt(s, 24, &bad, 1, &n) != 0, "corrupt progress");
    FabricStoreClose(s);

    RampReconEngine engine(0, 64);
    RAMP_CHECK(!f.init(engine), "corrupt progress rejected");
    std::cout << "  PASS: Corrupt progress file rejected\n";
}

void test_failed_promotion() {
    Fixture f(L"promote");
    f.create_ramf();
    f.write_page(1, {{1, 10}});
    {
        RampReconEngine engine(0, 64);
        RAMP_CHECK(f.init(engine) && engine.reconstruct(), "initial rebuild");
        engine.close();
    }
    f.write_page(1, {{1, 20}});

    RampReconEngine engine(0, 64);
    RAMP_CHECK(f.init(engine), "engine init");
    // Hold the live index open without delete sharing so replacement fails.
    HANDLE lock = CreateFileW(f.ridx.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    RAMP_CHECK(lock != INVALID_HANDLE_VALUE, "lock live index");
    RAMP_CHECK(!engine.reconstruct(), "promotion fails while locked");
    RAMP_CHECK(!engine.is_complete(), "failed promotion incomplete");
    CloseHandle(lock);

    {
        RidxPostingStore live(0, 8);
        RAMP_CHECK(live.open(f.ridx), "live index still valid");
        RAMP_CHECK(live.query_raw({1, 1, 0}) == (Ids{10}), "original live contents preserved");
        live.close();
    }
    RAMP_CHECK(engine.resume() && engine.is_complete(), "promotion retry succeeds");
    RAMP_CHECK(engine.query_token_id(1) == (Ids{20}), "new contents promoted");
    engine.close();
    std::cout << "  PASS: Failed promotion preserves the live index\n";
}

void test_store_isolation() {
    Fixture a(L"iso_a");
    Fixture b(L"iso_b");
    a.create_ramf();
    b.create_ramf();
    a.write_page(1, {{1, 100}});
    a.write_page(2, {{1, 101}});
    b.write_page(1, {{1, 200}});
    b.write_page(2, {{1, 201}});

    RampReconEngine ea(0, 16), eb(0, 16);
    RAMP_CHECK(a.init(ea) && b.init(eb), "both engines init");
    RAMP_CHECK(ea.reconstruct_pages(1) && eb.reconstruct_pages(1), "interleaved rebuild");
    RAMP_CHECK(ea.reconstruct_pages(1) && eb.reconstruct_pages(1), "both finish");
    RAMP_CHECK(ea.query_token_id(1) == (Ids{100, 101}), "engine A isolated");
    RAMP_CHECK(eb.query_token_id(1) == (Ids{200, 201}), "engine B isolated");
    ea.close();
    eb.close();
    std::cout << "  PASS: Concurrent store isolation\n";
}

void test_empty_and_repeated() {
    Fixture f(L"empty");
    f.create_ramf();
    RampReconEngine engine(0, 64);
    RAMP_CHECK(f.init(engine), "engine init");
    RAMP_CHECK(engine.reconstruct() && engine.is_complete(), "empty RAMF rebuild");
    RAMP_CHECK(engine.stats().ramf_pages_scanned == 0, "no pages scanned");
    RAMP_CHECK(engine.query_token_id(1).empty(), "empty result");

    f.write_page(1, {{1, 5}});
    RAMP_CHECK(engine.reconstruct() && engine.is_complete(), "second rebuild");
    RAMP_CHECK(engine.query_token_id(1) == (Ids{5}), "second result");

    f.write_page(1, {{1, 6}});
    RAMP_CHECK(engine.reconstruct() && engine.is_complete(), "third rebuild");
    RAMP_CHECK(engine.query_token_id(1) == (Ids{6}), "stale posting replaced");
    engine.close();
    std::cout << "  PASS: Empty RAMF and repeated reconstruction\n";
}

int main() {
    std::cout << "=== RawrXD FG066 RampRecon Verification ===\n";
    test_rambridge_mapping();
    test_format_and_reconstruct();
    test_resident_page_cap();
    test_interrupt_and_resume();
    test_rambridge_rejection();
    test_missing_ramf();
    test_corrupt_ramf();
    test_wal_replay();
    test_corrupt_progress();
    test_failed_promotion();
    test_store_isolation();
    test_empty_and_repeated();
    std::cout << "=== ALL FG066 TESTS PASSED ===\n";
    return 0;
}
