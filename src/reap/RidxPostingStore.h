#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace rawrxd::reap {

// ---------------------------------------------------------------------------
// FG065 Constants & Structural Invariants
// ---------------------------------------------------------------------------
inline constexpr std::size_t   kRidxPageSize          = 4096;
inline constexpr std::size_t   kRidxMaxResidentPages  = 64;     // 256 KiB hard ceiling
inline constexpr std::uint32_t kRidxBucketCount       = 65536;  // Power of 2
inline constexpr std::uint32_t kRidxBucketsPerPage    = 64;     // 64 * 64B = 4096B
inline constexpr std::uint64_t kRidxSuperblockPageA   = 0;
inline constexpr std::uint64_t kRidxSuperblockPageB   = 1;
inline constexpr std::uint64_t kRidxDirectoryStartLba = 2;
inline constexpr std::uint64_t kRidxDirectoryPages    = kRidxBucketCount / kRidxBucketsPerPage; // 1024
inline constexpr std::uint64_t kRidxDataStartLba      = kRidxDirectoryStartLba + kRidxDirectoryPages; // 1026
inline constexpr std::uint64_t kRidxInvalidLba        = 0;
inline constexpr std::size_t   kRidxSlotsPerPage      = 168;    // 32B hdr + 168 * 24B = 4064B
inline constexpr std::uint64_t kRidxTombstoneFlag     = (1ULL << 63);
inline constexpr std::uint64_t kRidxRecordIdMask      = ~kRidxTombstoneFlag;

using RecordID = std::uint64_t;

// ---------------------------------------------------------------------------
// On-Disk Binary Structures (4096-Byte Sector Aligned)
// ---------------------------------------------------------------------------
#pragma pack(push, 1)

struct RidxSuperblock {
    char          magic[8];          // "RIDX0002"
    std::uint32_t version;           // 2
    std::uint32_t bucket_count;      // 65536
    std::uint64_t generation_seq;    // Monotonic A/B ping-pong sequence
    std::uint64_t total_records;     // Approximate live postings count
    std::uint64_t total_tombstones;  // Total tombstone slots across store
    std::uint64_t next_free_page;    // High-water LBA (starts at 1026)
    std::uint64_t free_list_head;    // Intrusive LIFO free-page LBA (0 = empty)
    std::uint8_t  reserved[4008];    // Zero-padded to 4064 bytes
    std::uint8_t  sha256[32];        // FabricSHA256 over bytes [0..4063]
};
static_assert(sizeof(RidxSuperblock) == kRidxPageSize, "RidxSuperblock must be 4096 bytes");

struct RidxBucketEntry {
    std::uint64_t head_page;         // First posting page LBA (0 = empty)
    std::uint64_t tail_page;         // Last posting page LBA (0 = empty)
    std::uint32_t live_count;        // Active non-tombstone postings in chain
    std::uint32_t tombstone_count;   // Tombstone postings in chain
    std::uint64_t min_record_id;     // Minimum RecordID in chain (UINT64_MAX if empty)
    std::uint64_t max_record_id;     // Maximum RecordID in chain (0 if empty)
    std::uint64_t bloom_filter;      // 64-bit 2-hash Bloom filter over token_sig_hi
    std::uint64_t entry_checksum;    // Integrity hash of bytes [0..55]
    std::uint8_t  reserved[8];       // Pad to 64 bytes
};
static_assert(sizeof(RidxBucketEntry) == 64, "RidxBucketEntry must be 64 bytes");

struct RidxPostingPageHeader {
    char          magic[4];          // "RDXP"
    std::uint16_t slot_count;        // Number of valid slots [0..168]
    std::uint16_t flags;             // Reserved flags
    std::uint64_t next_page;         // Next chained posting page LBA (0 = end)
    std::uint64_t min_record_id;     // Page-level minimum RecordID
    std::uint64_t max_record_id;     // Page-level maximum RecordID
};
static_assert(sizeof(RidxPostingPageHeader) == 32, "RidxPostingPageHeader must be 32 bytes");

struct RidxPostingSlot {
    std::uint64_t token_sig_hi;      // SHA-256 bytes [0..7]
    std::uint64_t token_sig_lo;      // SHA-256 bytes [8..15]
    std::uint64_t record_id_tagged;  // Bit 63 = tombstone, bits [0..62] = RecordID
};
static_assert(sizeof(RidxPostingSlot) == 24, "RidxPostingSlot must be 24 bytes");

struct RidxPostingPage {
    RidxPostingPageHeader header;
    RidxPostingSlot       slots[kRidxSlotsPerPage];
    std::uint8_t          padding[kRidxPageSize - sizeof(RidxPostingPageHeader) -
                                  (kRidxSlotsPerPage * sizeof(RidxPostingSlot))];
};
static_assert(sizeof(RidxPostingPage) == kRidxPageSize, "RidxPostingPage must be 4096 bytes");

#pragma pack(pop)

// ---------------------------------------------------------------------------
// Diagnostics & Telemetry
// ---------------------------------------------------------------------------
struct RidxStats {
    std::uint64_t generation_seq       = 0;
    std::uint64_t live_postings        = 0;
    std::uint64_t tombstones           = 0;
    std::uint64_t allocated_data_pages = 0;
    std::uint64_t free_list_pages      = 0;
    std::size_t   resident_pages       = 0;
    std::size_t   peak_resident_pages  = 0;
    std::uint64_t bloom_skips          = 0;
    std::uint64_t range_skips          = 0;
    std::uint64_t page_acquires        = 0;
    std::uint64_t page_evictions       = 0;
    std::uint64_t compactions          = 0;
};

// ---------------------------------------------------------------------------
// RidxPostingStore: Disk-Backed Associative Index over fabric_physical
// ---------------------------------------------------------------------------
class RidxPostingStore {
public:
    explicit RidxPostingStore(std::uint32_t shard_slot = 0,
                              std::size_t   max_resident_pages = kRidxMaxResidentPages);
    ~RidxPostingStore();

    RidxPostingStore(const RidxPostingStore&) = delete;
    RidxPostingStore& operator=(const RidxPostingStore&) = delete;

    // Lifecycle & Crash-Atomic Superblock Management
    bool create_or_format(const std::wstring& storage_path, std::uint64_t capacity_bytes);
    bool open(const std::wstring& storage_path);
    bool commit();
    void close();
    [[nodiscard]] bool is_open() const noexcept { return is_open_; }

    // Mutations (Deterministic ID-Ascending Maintenance + Tombstone Supersession)
    bool add_record(RecordID record_id, const std::vector<std::string>& tokens);
    bool remove_record(RecordID record_id, const std::vector<std::string>& old_tokens);
    bool supersede_record(RecordID record_id,
                          const std::vector<std::string>& old_tokens,
                          const std::vector<std::string>& new_tokens);

    // Token digest used for raw posting insertion and query planning
    struct TokenDigest {
        std::uint32_t bucket_idx;
        std::uint64_t sig_hi;
        std::uint64_t sig_lo;
    };

    // Raw posting insertion for reconstruction (bypasses string token digestion)
    bool insert_raw_posting(const TokenDigest& td, RecordID record_id);

    // Query postings stored under a raw token digest
    [[nodiscard]] std::vector<RecordID> query_raw(const TokenDigest& td,
                                                  std::size_t        top_k = 0,
                                                  RecordID           after_record_id = 0) const;

    // Deterministic Queries (Strict Ascending RecordID Order)
    [[nodiscard]] std::vector<RecordID> query(std::string_view token,
                                              std::size_t      top_k = 0,
                                              RecordID         after_record_id = 0) const;

    [[nodiscard]] std::vector<RecordID> query_and(const std::vector<std::string>& tokens,
                                                  std::size_t                     top_k = 0,
                                                  RecordID                        after_record_id = 0) const;

    [[nodiscard]] std::vector<RecordID> query_or(const std::vector<std::string>& tokens,
                                                 std::size_t                     top_k = 0,
                                                 RecordID                        after_record_id = 0) const;

    // Explicit Bucket Compaction & Telemetry
    bool compact_bucket(std::uint32_t bucket_idx);
    [[nodiscard]] RidxStats stats() const noexcept;

private:
    struct FrameSlot {
        std::uint64_t page_id    = kRidxInvalidLba;
        std::uint8_t* fabric_ptr = nullptr;
        std::uint16_t pin_count  = 0;
        bool          occupied   = false;
        bool          ref_bit    = false;
        bool          dirty      = false;
    };

    class PageLease {
    public:
        PageLease() noexcept = default;
        PageLease(const RidxPostingStore* store, std::size_t frame_idx) noexcept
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
        const RidxPostingStore* store_     = nullptr;
        std::size_t             frame_idx_ = 0;
    };

    // Internal Helpers
    [[nodiscard]] TokenDigest digest_token(std::string_view token) const;
    [[nodiscard]] std::uint64_t compute_bucket_checksum(const RidxBucketEntry& entry) const noexcept;
    [[nodiscard]] bool verify_superblock(const RidxSuperblock& sb) const noexcept;
    void sign_superblock(RidxSuperblock& sb) const noexcept;

    [[nodiscard]] PageLease acquire_page(std::uint64_t page_id) const;
    void unpin_frame(std::size_t frame_idx) const noexcept;
    bool flush_all_frames() const;
    void evict_all_frames() const;
    void close_store();

    [[nodiscard]] std::uint64_t allocate_data_page();
    bool free_data_page(std::uint64_t page_id);

    bool insert_single_posting(const TokenDigest& td, RecordID record_id);
    bool tombstone_single_posting(const TokenDigest& td, RecordID record_id);
    bool compact_bucket_internal(std::uint32_t bucket_idx);
    [[nodiscard]] std::vector<RecordID> scan_token_bucket(const TokenDigest& td,
                                                          std::size_t        top_k,
                                                          RecordID           after_record_id) const;

    void*                   store_              = nullptr;
    std::uint32_t           shard_slot_         = 0;
    std::size_t             max_resident_pages_ = kRidxMaxResidentPages;
    bool                    is_open_            = false;
    RidxSuperblock          superblock_{};
    mutable std::array<FrameSlot, kRidxMaxResidentPages> frames_{};
    mutable std::size_t   clock_hand_          = 0;
    mutable std::size_t   resident_count_      = 0;
    mutable std::size_t   peak_resident_count_ = 0;
    mutable std::uint64_t bloom_skips_         = 0;
    mutable std::uint64_t range_skips_         = 0;
    mutable std::uint64_t page_acquires_       = 0;
    mutable std::uint64_t page_evictions_      = 0;
    std::uint64_t         compactions_         = 0;
};
} // namespace rawrxd::reap
