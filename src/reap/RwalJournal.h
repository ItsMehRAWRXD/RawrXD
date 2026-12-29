#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "RidxPostingStore.h"

namespace rawrxd::reap {

// ---------------------------------------------------------------------------
// FG069 Constants & Structural Invariants
// ---------------------------------------------------------------------------
inline constexpr std::size_t   kRwalPageSize          = 4096;
inline constexpr std::size_t   kRwalMaxResidentPages  = 64;     // 256 KiB hard ceiling
inline constexpr std::uint32_t kRwalBucketCount       = 65536;  // Power of 2
inline constexpr std::uint64_t kRwalSuperblockPageA   = 0;
inline constexpr std::uint64_t kRwalSuperblockPageB   = 1;
inline constexpr std::uint64_t kRwalEntryStartLba     = 2;
inline constexpr std::uint64_t kRwalInvalidLba        = 0;
inline constexpr std::uint64_t kRwalInitialLsn        = 1;

using RecordID = std::uint64_t;
using Lsn      = std::uint64_t;

// ---------------------------------------------------------------------------
// WAL Record Operation Types
// ---------------------------------------------------------------------------
enum class WalOpType : std::uint8_t {
    kInsertSlot     = 0,   // Insert a posting slot into a bucket chain
    kTombstoneSlot  = 1,   // Tombstone a posting slot
    kSuperblockMarker = 2, // Superblock commit boundary marker
};

// ---------------------------------------------------------------------------
// On-Disk Binary Structures (4096-Byte Sector Aligned)
// ---------------------------------------------------------------------------
#pragma pack(push, 1)

struct WalSuperblock {
    char          magic[8];          // "RWAL0001"
    std::uint32_t version;           // 1
    std::uint64_t head_lba;          // First WAL entry page LBA
    std::uint64_t tail_lba;          // Last WAL entry page LBA
    std::uint64_t checkpoint_lsn;    // All entries <= this LSN are applied
    std::uint64_t total_entries;     // Total WAL entries written
    std::uint64_t next_free_page;    // High-water LBA for new WAL entry pages
    std::uint64_t free_list_head;    // Intrusive free-page LBA stack (0 = empty)
    std::uint8_t  reserved[4004];    // Zero-padded to 4064 bytes
    std::uint8_t  sha256[32];        // FabricSHA256 over bytes [0..4063]
};
static_assert(sizeof(WalSuperblock) == kRwalPageSize, "WalSuperblock must be 4096 bytes");

struct WalPageHeader {
    char          magic[4];          // "WALP"
    std::uint32_t entry_count;       // Number of valid entries in this page
    std::uint64_t next_lba;          // Next chained WAL page LBA (0 = end)
    std::uint32_t crc32;             // Integrity over bytes [0..15] + entry data
};
static_assert(sizeof(WalPageHeader) == 20, "WalPageHeader must be 20 bytes");

struct WalEntry {
    Lsn           lsn;               // Monotonic log sequence number
    WalOpType     op_type;           // Insert / Tombstone / SuperblockMarker
    std::uint32_t bucket_idx;        // Target bucket index
    std::uint64_t page_id;           // RIDX page containing the slot
    std::uint16_t slot_index;        // Slot index within the page
    std::uint8_t  status;            // 0=prepared, 1=committed, 2=abandoned
    std::uint8_t  pad[4];            // Padding to reach 28 bytes
    // Variable payload follows header:
    //   kInsertSlot:     RidxPostingSlot (24 bytes)
    //   kTombstoneSlot:  (none)
    //   kSuperblockMarker: (none)
};
static_assert(sizeof(WalEntry) == 28, "WalEntry header must be 28 bytes");

inline constexpr std::size_t kWalEntryPayloadSize = 24; // RidxPostingSlot size
inline constexpr std::size_t kWalEntryFixedSize   = sizeof(WalEntry) + kWalEntryPayloadSize; // 52 bytes

#pragma pack(pop)

// ---------------------------------------------------------------------------
// Diagnostics & Telemetry
// ---------------------------------------------------------------------------
struct RwalStats {
    Lsn           checkpoint_lsn      = 0;
    Lsn           max_lsn             = 0;
    std::uint64_t total_entries       = 0;
    std::uint64_t committed_entries   = 0;
    std::uint64_t prepared_entries    = 0;
    std::uint64_t allocated_pages     = 0;
    std::size_t   resident_pages      = 0;
    std::size_t   peak_resident_pages = 0;
    std::uint64_t page_acquires       = 0;
    std::uint64_t page_evictions      = 0;
    std::uint64_t recoveries          = 0;
    std::uint64_t rollbacks           = 0;
};

// One committed WAL entry prepared for replay
struct WalReplayEntry {
    WalEntry        entry;
    RidxPostingSlot payload;   // Valid for kInsertSlot, zero otherwise
};

// ---------------------------------------------------------------------------
// RwalJournal: Write-Ahead Log over fabric_physical
// ---------------------------------------------------------------------------
class RwalJournal {
public:
    explicit RwalJournal(std::uint32_t shard_slot = 0,
                         std::size_t   max_resident_pages = kRwalMaxResidentPages);
    ~RwalJournal();

    RwalJournal(const RwalJournal&) = delete;
    RwalJournal& operator=(const RwalJournal&) = delete;

    // Lifecycle
    bool create_or_format(const std::wstring& storage_path, std::uint64_t capacity_bytes);
    bool open(const std::wstring& storage_path);
    bool commit();
    void close();
    [[nodiscard]] bool is_open() const noexcept { return is_open_; }

    // Transaction boundary
    [[nodiscard]] Lsn begin_transaction();

    // Log a page modification before it is applied to RIDX (write-ahead)
    //   page_image: full 24-byte RidxPostingSlot for INSERT; unused for TOMBSTONE
    bool log_insert_slot(Lsn            txn_lsn,
                         std::uint32_t  bucket_idx,
                         std::uint64_t  page_id,
                         std::uint16_t  slot_index,
                         const RidxPostingSlot& slot);

    bool log_tombstone_slot(Lsn           txn_lsn,
                            std::uint32_t bucket_idx,
                            std::uint64_t page_id,
                            std::uint16_t  slot_index);

    // Mark all prepared entries up to max_lsn as committed
    bool commit_transaction(Lsn max_lsn);

    // Recovery: replay committed WAL entries into a RIDX store
    // Returns number of entries replayed
    [[nodiscard]] std::uint64_t recover(std::uint64_t& replayed_entries);

    // Collect committed, uncheckpointed entries with their payloads in LSN order.
    // Returns false if the journal is closed or a WAL page is corrupt.
    bool pending_entries(std::vector<WalReplayEntry>& out) const;

    // Abandon prepared entries left by an interrupted writer. Returns the number abandoned.
    std::uint64_t rollback_prepared();

    // Advance checkpoint (call after successful RIDX commit)
    bool checkpoint(Lsn lsn);

    [[nodiscard]] RwalStats stats() const noexcept;

private:
    struct FrameSlot {
        std::uint64_t page_id    = kRwalInvalidLba;
        std::uint8_t* fabric_ptr = nullptr;
        std::uint16_t pin_count  = 0;
        bool          occupied   = false;
        bool          ref_bit    = false;
        bool          dirty      = false;
    };

    class PageLease {
    public:
        PageLease() noexcept = default;
        PageLease(const RwalJournal* store, std::size_t frame_idx) noexcept
            : store_(store), frame_idx_(frame_idx) {}
        ~PageLease();

        PageLease(const PageLease&) = delete;
        PageLease& operator=(const PageLease&) = delete;
        PageLease(PageLease&& other) noexcept;
        PageLease& operator=(PageLease&& other) noexcept;

        [[nodiscard]] bool valid() const noexcept { return store_ != nullptr; }
        [[nodiscard]] std::uint8_t* data() const noexcept;
        void mark_dirty() noexcept;

    private:
        const RwalJournal* store_     = nullptr;
        std::size_t             frame_idx_ = 0;
    };

    // Internal helpers
    [[nodiscard]] PageLease acquire_page(std::uint64_t page_id) const;
    void unpin_frame(std::size_t frame_idx) const noexcept;
    bool flush_all_frames() const;
    void evict_all_frames() const;
    void close_store();
    bool append_entry(const WalEntry& entry, const void* payload, std::size_t payload_len);

    [[nodiscard]] std::uint64_t allocate_wal_page();
    bool free_wal_page(std::uint64_t page_id);

    [[nodiscard]] std::uint32_t compute_entry_crc32(const WalEntry& entry,
                                                    const std::uint8_t* payload,
                                                    std::size_t      payload_len) const noexcept;
    [[nodiscard]] bool verify_superblock(const WalSuperblock& sb) const noexcept;
    void sign_superblock(WalSuperblock& sb) const noexcept;

    [[nodiscard]] Lsn next_lsn() noexcept;

    // WAL entry page scanning
    [[nodiscard]] std::uint64_t scan_wal_page(std::uint64_t page_id,
                                              std::vector<WalEntry>& entries_out) const;

    void*                   store_              = nullptr;
    std::uint32_t           shard_slot_         = 0;
    std::size_t             max_resident_pages_ = kRwalMaxResidentPages;
    bool                    is_open_            = false;
    WalSuperblock           superblock_{};
    mutable std::array<FrameSlot, kRwalMaxResidentPages> frames_{};
    mutable std::size_t   clock_hand_          = 0;
    mutable std::size_t   resident_count_      = 0;
    mutable std::size_t   peak_resident_count_ = 0;
    mutable Lsn           current_lsn_         = kRwalInitialLsn;
    mutable std::uint64_t page_acquires_       = 0;
    mutable std::uint64_t page_evictions_      = 0;
    std::uint64_t         recoveries_          = 0;
    std::uint64_t         rollbacks_           = 0;
};
} // namespace rawrxd::reap
