#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "Rambridge.h"
#include "RidxPostingStore.h"
#include "RwalJournal.h"

namespace rawrxd::reap {

// ---------------------------------------------------------------------------
// FG066 Constants
// ---------------------------------------------------------------------------
inline constexpr std::size_t   kRamfPageSize      = 4096;
inline constexpr std::size_t   kRamfEntriesPerPage = 254;   // (4096 - 32) / 16
inline constexpr std::uint64_t kRamfInvalidLba    = 0;
inline constexpr std::uint32_t kRamfVersion       = 1;
inline constexpr std::size_t   kRampMinResidentPages = 8;   // Staging + WAL minimum
inline constexpr std::uint64_t kRampCheckpointInterval = 64;

// ---------------------------------------------------------------------------
// On-Disk RAMF Page Structures (4096-Byte Sector Aligned)
// ---------------------------------------------------------------------------
#pragma pack(push, 1)

struct RamfPageHeader {
    char          magic[4];          // "RAMF"
    std::uint32_t version;           // 1
    std::uint32_t entry_count;       // Number of valid posting entries [0..254]
    std::uint64_t next_page;         // Next chained RAMF page LBA (0 = end)
    std::uint64_t page_seq;          // Monotonic page sequence number
    std::uint32_t crc32;             // Integrity over header + entry data
};
static_assert(sizeof(RamfPageHeader) == 32, "RamfPageHeader must be 32 bytes");

struct RamfPostingEntry {
    std::uint64_t token_id;          // Source token identifier (RAMF-native)
    std::uint64_t record_id;         // Document/record identifier
};
static_assert(sizeof(RamfPostingEntry) == 16, "RamfPostingEntry must be 16 bytes");

struct RamfPage {
    RamfPageHeader        header;
    RamfPostingEntry      entries[kRamfEntriesPerPage];
};
static_assert(sizeof(RamfPage) == kRamfPageSize, "RamfPage must be 4096 bytes");

#pragma pack(pop)

// CRC-32 over a RAMF page header (with crc32 zeroed) and its valid entries.
[[nodiscard]] std::uint32_t ramf_page_crc(const RamfPage& page) noexcept;

// ---------------------------------------------------------------------------
// Reconstruction Progress (checkpointed between passes)
// ---------------------------------------------------------------------------
struct RampReconProgress {
    std::uint64_t ramf_pages_total      = 0;
    std::uint64_t ramf_pages_processed  = 0;
    std::uint64_t records_reconstructed = 0;
    std::uint64_t last_ramf_lba         = kRamfInvalidLba;
    std::uint64_t wal_lsn_at_start      = 0;
    bool          reconstruction_complete = false;
};

// ---------------------------------------------------------------------------
// RampReconStats
// ---------------------------------------------------------------------------
struct RampReconStats {
    std::uint64_t ramf_pages_scanned    = 0;
    std::uint64_t ramf_pages_reconstructed = 0;
    std::uint64_t records_inserted      = 0;
    std::uint64_t wal_entries_logged    = 0;
    std::uint64_t wal_entries_replayed  = 0;
    std::size_t   peak_resident_pages   = 0;
    std::uint64_t rambridge_invalid_addrs = 0;
};

// ---------------------------------------------------------------------------
// RampReconEngine: Bounded RIDX Reconstruction from RAMF Pages
//
// While a rebuild is running only the staging RIDX and the WAL hold resident
// pages. The live RIDX is opened for queries once the rebuild is promoted.
// ---------------------------------------------------------------------------
class RampReconEngine {
public:
    RampReconEngine(std::uint32_t shard_slot = 0,
                    std::size_t   max_resident_pages = kRidxMaxResidentPages);
    ~RampReconEngine();

    RampReconEngine(const RampReconEngine&) = delete;
    RampReconEngine& operator=(const RampReconEngine&) = delete;

    // Lifecycle
    bool initialize(const std::wstring& ramf_path,
                    const std::wstring& ridx_path,
                    const std::wstring& wal_path,
                    std::uint64_t        capacity_bytes);
    void close();

    // Run a complete reconstruction from the first RAMF page.
    bool reconstruct();

    // Process at most max_pages RAMF pages, starting or continuing a rebuild.
    // Promotes the result once the last page has been processed.
    bool reconstruct_pages(std::uint64_t max_pages);

    // Resume an interrupted reconstruction from the last checkpoint.
    bool resume();

    // Query results
    [[nodiscard]] bool is_complete() const noexcept;
    [[nodiscard]] RampReconStats stats() const noexcept;
    [[nodiscard]] RampReconProgress progress() const noexcept;

    // Query the reconstructed RIDX
    [[nodiscard]] std::vector<RecordID> query(std::string_view token,
                                              std::size_t      top_k = 0,
                                              RecordID         after_record_id = 0) const;
    [[nodiscard]] std::vector<RecordID> query_token_id(std::uint64_t token_id,
                                                       std::size_t   top_k = 0,
                                                       RecordID      after_record_id = 0) const;

private:
    enum class ProgressState { kMissing, kLoaded, kCorrupt };

    bool begin_rebuild();
    bool continue_rebuild();
    bool run_pages(std::uint64_t max_pages);
    bool finish_rebuild();

    bool read_ramf_page(std::uint64_t lba, RamfPage& page) const;
    bool phase_enumerate_ramf_pages();
    bool reconstruct_single_page(std::uint64_t ramf_lba);
    bool replay_wal();
    bool phase_checkpoint_progress();
    bool promote_temp_to_live();
    bool open_live_for_query();
    bool open_wal();
    void update_peak();

    bool save_progress() const;
    ProgressState load_progress();

    std::uint32_t           shard_slot_         = 0;
    std::size_t             max_resident_pages_ = kRidxMaxResidentPages;
    std::size_t             ridx_staging_pages_ = 0;
    std::size_t             wal_pages_          = 0;

    std::wstring            ramf_path_;
    std::wstring            ridx_path_;
    std::wstring            ridx_temp_path_;
    std::wstring            wal_path_;
    std::uint64_t           capacity_bytes_     = 0;

    void*                   ramf_store_         = nullptr;
    bool                    initialized_        = false;
    bool                    complete_           = false;
    bool                    rebuilding_         = false;
    bool                    has_progress_       = false;

    RidxPostingStore        ridx_store_;        // Live RIDX
    RidxPostingStore        ridx_temp_store_;   // Staging RIDX
    RwalJournal             wal_journal_;

    RampReconProgress       progress_;
    RampReconStats          stats_;

    std::vector<std::uint64_t> ramf_page_lbas_;
    std::size_t             next_page_idx_       = 0;
};
} // namespace rawrxd::reap
