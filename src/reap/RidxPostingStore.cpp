#include "RidxPostingStore.h"

#include <algorithm>
#include <cstring>
#include <iterator>
#include <limits>
#include <utility>

// ---------------------------------------------------------------------------
// MASM64 fabric_physical.asm C ABI Declarations
// ---------------------------------------------------------------------------
extern "C" {
    std::uint64_t FabricPhysicalInit();
    std::uint64_t FabricPhysicalCreate(const wchar_t* path, std::uint64_t capacity_bytes);
    std::uint64_t FabricPhysicalOpen(const wchar_t* path);
    std::uint64_t FabricPhysicalClose();
    void*         FabricPageAcquire(std::uint64_t page_id,
                                    std::uint64_t shard_slot,
                                    std::uint64_t shard_offset,
                                    std::uint64_t length);
    std::uint64_t FabricPageRelease(std::uint64_t page_id);
    std::uint64_t FabricPageEvict(std::uint64_t page_id);
    void          FabricSHA256(const void* input, std::uint64_t len, void* output_32B);
}

namespace rawrxd::reap {

namespace {

constexpr char kSuperblockMagic[8] = {'R', 'I', 'D', 'X', '0', '0', '0', '2'};
constexpr char kPostingPageMagic[4] = {'R', 'D', 'X', 'P'};

inline std::uint64_t load_le64(const std::uint8_t* p) noexcept {
    std::uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline std::uint64_t bloom_mask(std::uint64_t sig_hi) noexcept {
    const std::uint32_t b1 = static_cast<std::uint32_t>(sig_hi & 63ULL);
    const std::uint32_t b2 = static_cast<std::uint32_t>((sig_hi >> 32) & 63ULL);
    return (1ULL << b1) | (1ULL << b2);
}

inline std::uint64_t splitmix64(std::uint64_t x) noexcept {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

inline int compare_slot_key(const RidxPostingSlot& slot,
                            std::uint64_t sig_hi,
                            std::uint64_t sig_lo,
                            RecordID record_id) noexcept {
    if (slot.token_sig_hi != sig_hi) {
        return (slot.token_sig_hi < sig_hi) ? -1 : 1;
    }
    if (slot.token_sig_lo != sig_lo) {
        return (slot.token_sig_lo < sig_lo) ? -1 : 1;
    }
    const RecordID slot_id = slot.record_id_tagged & kRidxRecordIdMask;
    if (slot_id != record_id) {
        return (slot_id < record_id) ? -1 : 1;
    }
    return 0;
}

} // namespace

// ---------------------------------------------------------------------------
// RAII PageLease Implementation
// ---------------------------------------------------------------------------
RidxPostingStore::PageLease::~PageLease() {
    if (store_ != nullptr) {
        store_->unpin_frame(frame_idx_);
    }
}

RidxPostingStore::PageLease::PageLease(PageLease&& other) noexcept
    : store_(other.store_), frame_idx_(other.frame_idx_) {
    other.store_ = nullptr;
    other.frame_idx_ = 0;
}

RidxPostingStore::PageLease& RidxPostingStore::PageLease::operator=(PageLease&& other) noexcept {
    if (this != &other) {
        if (store_ != nullptr) {
            store_->unpin_frame(frame_idx_);
        }
        store_ = other.store_;
        frame_idx_ = other.frame_idx_;
        other.store_ = nullptr;
        other.frame_idx_ = 0;
    }
    return *this;
}

std::uint8_t* RidxPostingStore::PageLease::data() const noexcept {
    if (store_ == nullptr) {
        return nullptr;
    }
    return store_->frames_[frame_idx_].fabric_ptr;
}

void RidxPostingStore::PageLease::mark_dirty() noexcept {
    if (store_ != nullptr) {
        store_->frames_[frame_idx_].dirty = true;
    }
}

// ---------------------------------------------------------------------------
// Constructor & Destructor
// ---------------------------------------------------------------------------
RidxPostingStore::RidxPostingStore(std::uint32_t shard_slot, std::size_t max_resident_pages)
    : shard_slot_(shard_slot),
      max_resident_pages_(std::clamp<std::size_t>(max_resident_pages, 4, kRidxMaxResidentPages)) {}

RidxPostingStore::~RidxPostingStore() {
    close();
}

// ---------------------------------------------------------------------------
// Cryptographic Hashing & Integrity Helpers
// ---------------------------------------------------------------------------
RidxPostingStore::TokenDigest RidxPostingStore::digest_token(std::string_view token) const {
    std::uint8_t hash[32]{};
    const std::uint8_t empty_byte = 0;
    const void* ptr = token.empty() ? static_cast<const void*>(&empty_byte)
                                    : static_cast<const void*>(token.data());
    FabricSHA256(ptr, static_cast<std::uint64_t>(token.size()), hash);

    TokenDigest td{};
    td.sig_hi = load_le64(hash);
    td.sig_lo = load_le64(hash + 8);
    td.bucket_idx = static_cast<std::uint32_t>(td.sig_hi & (kRidxBucketCount - 1));
    return td;
}

std::uint64_t RidxPostingStore::compute_bucket_checksum(const RidxBucketEntry& entry) const noexcept {
    std::uint64_t acc = 0x243f6a8885a308d3ULL;
    acc = splitmix64(acc ^ entry.head_page);
    acc = splitmix64(acc ^ entry.tail_page);
    acc = splitmix64(acc ^ ((static_cast<std::uint64_t>(entry.live_count) << 32) | entry.tombstone_count));
    acc = splitmix64(acc ^ entry.min_record_id);
    acc = splitmix64(acc ^ entry.max_record_id);
    acc = splitmix64(acc ^ entry.bloom_filter);
    return acc;
}

void RidxPostingStore::sign_superblock(RidxSuperblock& sb) const noexcept {
    std::memset(sb.sha256, 0, sizeof(sb.sha256));
    FabricSHA256(&sb, offsetof(RidxSuperblock, sha256), sb.sha256);
}

bool RidxPostingStore::verify_superblock(const RidxSuperblock& sb) const noexcept {
    if (std::memcmp(sb.magic, kSuperblockMagic, sizeof(kSuperblockMagic)) != 0) {
        return false;
    }
    if (sb.version != 2 || sb.bucket_count != kRidxBucketCount) {
        return false;
    }
    if (sb.next_free_page < kRidxDataStartLba) {
        return false;
    }
    std::uint8_t expected[32]{};
    FabricSHA256(&sb, offsetof(RidxSuperblock, sha256), expected);
    return std::memcmp(expected, sb.sha256, sizeof(expected)) == 0;
}

// ---------------------------------------------------------------------------
// 64-Frame Clock Resident Cache (Hard Ceiling Enforcement)
// ---------------------------------------------------------------------------
RidxPostingStore::PageLease RidxPostingStore::acquire_page(std::uint64_t page_id) const {
    // 1. Fast hit path in 64-slot resident frame table
    for (std::size_t i = 0; i < max_resident_pages_; ++i) {
        if (frames_[i].occupied && frames_[i].page_id == page_id) {
            frames_[i].pin_count++;
            frames_[i].ref_bit = true;
            return PageLease(this, i);
        }
    }

    // 2. Find an empty slot or evict an unpinned frame via Clock hand
    std::size_t target_idx = max_resident_pages_;
    for (std::size_t i = 0; i < max_resident_pages_; ++i) {
        if (!frames_[i].occupied) {
            target_idx = i;
            break;
        }
    }

    if (target_idx == max_resident_pages_) {
        // Sweep up to 2 * max_resident_pages_ looking for pin_count == 0
        const std::size_t max_steps = max_resident_pages_ * 2;
        for (std::size_t step = 0; step < max_steps; ++step) {
            FrameSlot& cand = frames_[clock_hand_];
            const std::size_t idx = clock_hand_;
            clock_hand_ = (clock_hand_ + 1) % max_resident_pages_;

            if (cand.pin_count > 0) {
                continue;
            }
            if (cand.ref_bit) {
                cand.ref_bit = false;
                continue;
            }

            // Release and evict victim back to fabric_physical storage
            const std::uint64_t victim_page = cand.page_id;
            FabricPageRelease(victim_page);
            FabricPageEvict(victim_page);
            page_evictions_++;

            cand = FrameSlot{};
            resident_count_--;
            target_idx = idx;
            break;
        }
    }

    if (target_idx == max_resident_pages_) {
        // All frames are simultaneously pinned
        return PageLease{};
    }

    // 3. Acquire physical page from fabric_physical (4096-byte page aligned)
    const std::uint64_t shard_offset = page_id * kRidxPageSize;
    void* ptr = FabricPageAcquire(page_id, shard_slot_, shard_offset, kRidxPageSize);
    if (ptr == nullptr) {
        return PageLease{};
    }

    page_acquires_++;
    FrameSlot& slot = frames_[target_idx];
    slot.page_id = page_id;
    slot.fabric_ptr = static_cast<std::uint8_t*>(ptr);
    slot.pin_count = 1;
    slot.occupied = true;
    slot.ref_bit = true;
    slot.dirty = false;

    resident_count_++;
    if (resident_count_ > peak_resident_count_) {
        peak_resident_count_ = resident_count_;
    }

    return PageLease(this, target_idx);
}

void RidxPostingStore::unpin_frame(std::size_t frame_idx) const noexcept {
    if (frame_idx < max_resident_pages_ && frames_[frame_idx].occupied &&
        frames_[frame_idx].pin_count > 0) {
        frames_[frame_idx].pin_count--;
    }
}

bool RidxPostingStore::flush_all_frames() const {
    // Release and evict dirty frames so fabric_physical writes them back cleanly
    for (std::size_t i = 0; i < max_resident_pages_; ++i) {
        FrameSlot& f = frames_[i];
        if (!f.occupied) {
            continue;
        }
        if (f.pin_count != 0) {
            return false;
        }
        if (f.dirty) {
            const std::uint64_t pid = f.page_id;
            if (FabricPageRelease(pid) == 0 || FabricPageEvict(pid) == 0) {
                return false;
            }
            page_evictions_++;
            f = FrameSlot{};
            resident_count_--;
        }
    }
    return true;
}

void RidxPostingStore::evict_all_frames() const {
    for (std::size_t i = 0; i < max_resident_pages_; ++i) {
        FrameSlot& f = frames_[i];
        if (f.occupied) {
            FabricPageRelease(f.page_id);
            FabricPageEvict(f.page_id);
            page_evictions_++;
            f = FrameSlot{};
        }
    }
    resident_count_ = 0;
    clock_hand_ = 0;
}

// ---------------------------------------------------------------------------
// Lifecycle: Format, Open, Crash-Atomic Ping-Pong Commit, Close
// ---------------------------------------------------------------------------
bool RidxPostingStore::create_or_format(const std::wstring& storage_path,
                                        std::uint64_t capacity_bytes) {
    close();
    const std::uint64_t min_bytes = kRidxDataStartLba * kRidxPageSize;
    if (capacity_bytes < min_bytes) {
        return false;
    }
    if (FabricPhysicalInit() == 0) {
        return false;
    }
    if (FabricPhysicalCreate(storage_path.c_str(), capacity_bytes) == 0) {
        return false;
    }

    // Format 1,024 bucket directory pages (Pages 2..1025)
    for (std::uint64_t dir_offset = 0; dir_offset < kRidxDirectoryPages; ++dir_offset) {
        const std::uint64_t page_id = kRidxDirectoryStartLba + dir_offset;
        PageLease lease = acquire_page(page_id);
        if (!lease.valid()) {
            FabricPhysicalClose();
            return false;
        }
        auto* entries = reinterpret_cast<RidxBucketEntry*>(lease.data());
        for (std::uint32_t b = 0; b < kRidxBucketsPerPage; ++b) {
            RidxBucketEntry empty{};
            empty.min_record_id = std::numeric_limits<std::uint64_t>::max();
            empty.max_record_id = 0;
            empty.entry_checksum = compute_bucket_checksum(empty);
            entries[b] = empty;
        }
        lease.mark_dirty();
    }

    // Initialize Superblock A (gen = 1) and Superblock B (gen = 0)
    RidxSuperblock sb_a{};
    std::memcpy(sb_a.magic, kSuperblockMagic, sizeof(kSuperblockMagic));
    sb_a.version = 2;
    sb_a.bucket_count = kRidxBucketCount;
    sb_a.generation_seq = 1;
    sb_a.total_records = 0;
    sb_a.total_tombstones = 0;
    sb_a.next_free_page = kRidxDataStartLba;
    sb_a.free_list_head = kRidxInvalidLba;
    sign_superblock(sb_a);
    RidxSuperblock sb_b = sb_a;
    sb_b.generation_seq = 0;
    sign_superblock(sb_b);

    {
        PageLease lease_a = acquire_page(kRidxSuperblockPageA);
        PageLease lease_b = acquire_page(kRidxSuperblockPageB);
        if (!lease_a.valid() || !lease_b.valid()) {
            FabricPhysicalClose();
            return false;
        }
        std::memcpy(lease_a.data(), &sb_a, sizeof(RidxSuperblock));
        std::memcpy(lease_b.data(), &sb_b, sizeof(RidxSuperblock));
        lease_a.mark_dirty();
        lease_b.mark_dirty();
    }

    if (!flush_all_frames()) {
        FabricPhysicalClose();
        return false;
    }
    superblock_ = sb_a;
    is_open_ = true;
    return true;
}

bool RidxPostingStore::open(const std::wstring& storage_path) {
    close();
    if (FabricPhysicalInit() == 0) {
        return false;
    }
    if (FabricPhysicalOpen(storage_path.c_str()) == 0) {
        return false;
    }

    RidxSuperblock sb_a{};
    RidxSuperblock sb_b{};
    {
        PageLease lease_a = acquire_page(kRidxSuperblockPageA);
        PageLease lease_b = acquire_page(kRidxSuperblockPageB);
        if (!lease_a.valid() || !lease_b.valid()) {
            FabricPhysicalClose();
            return false;
        }
        std::memcpy(&sb_a, lease_a.data(), sizeof(RidxSuperblock));
        std::memcpy(&sb_b, lease_b.data(), sizeof(RidxSuperblock));
    }

    const bool valid_a = verify_superblock(sb_a);
    const bool valid_b = verify_superblock(sb_b);
    if (!valid_a && !valid_b) {
        evict_all_frames();
        FabricPhysicalClose();
        return false;
    }

    if (valid_a && (!valid_b || sb_a.generation_seq >= sb_b.generation_seq)) {
        superblock_ = sb_a;
    } else {
        superblock_ = sb_b;
    }

    is_open_ = true;
    return true;
}

bool RidxPostingStore::commit() {
    if (!is_open_) {
        return false;
    }

    // 1. Flush all dirty directory & posting pages to physical storage first
    if (!flush_all_frames()) {
        return false;
    }

    // 2. Advance generation sequence and write to inactive ping-pong slot
    superblock_.generation_seq++;
    sign_superblock(superblock_);
    const std::uint64_t target_sb_page =
        ((superblock_.generation_seq & 1ULL) == 1ULL) ? kRidxSuperblockPageA : kRidxSuperblockPageB;

    {
        PageLease sb_lease = acquire_page(target_sb_page);
        if (!sb_lease.valid()) {
            return false;
        }
        std::memcpy(sb_lease.data(), &superblock_, sizeof(RidxSuperblock));
        sb_lease.mark_dirty();
    }

    return flush_all_frames();
}

void RidxPostingStore::close() {
    if (is_open_) {
        commit();
        evict_all_frames();
        FabricPhysicalClose();
        is_open_ = false;
    }
}

// ---------------------------------------------------------------------------
// Intrusive Free-List Page Allocator
// ---------------------------------------------------------------------------
std::uint64_t RidxPostingStore::allocate_data_page() {
    std::uint64_t allocated_lba = kRidxInvalidLba;
    if (superblock_.free_list_head != kRidxInvalidLba) {
        allocated_lba = superblock_.free_list_head;
        PageLease lease = acquire_page(allocated_lba);
        if (!lease.valid()) {
            return kRidxInvalidLba;
        }
        std::uint64_t next_free = kRidxInvalidLba;
        std::memcpy(&next_free, lease.data(), sizeof(next_free));
        superblock_.free_list_head = next_free;
        auto* page = reinterpret_cast<RidxPostingPage*>(lease.data());
        std::memset(page, 0, sizeof(RidxPostingPage));
        std::memcpy(page->header.magic, kPostingPageMagic, sizeof(kPostingPageMagic));
        page->header.min_record_id = std::numeric_limits<std::uint64_t>::max();
        lease.mark_dirty();
        return allocated_lba;
    }

    allocated_lba = superblock_.next_free_page;
    PageLease lease = acquire_page(allocated_lba);
    if (!lease.valid()) {
        return kRidxInvalidLba;
    }
    superblock_.next_free_page++;
    auto* page = reinterpret_cast<RidxPostingPage*>(lease.data());
    std::memset(page, 0, sizeof(RidxPostingPage));
    std::memcpy(page->header.magic, kPostingPageMagic, sizeof(kPostingPageMagic));
    page->header.min_record_id = std::numeric_limits<std::uint64_t>::max();
    lease.mark_dirty();
    return allocated_lba;
}

bool RidxPostingStore::free_data_page(std::uint64_t page_id) {
    if (page_id < kRidxDataStartLba) {
        return false;
    }
    PageLease lease = acquire_page(page_id);
    if (!lease.valid()) {
        return false;
    }
    std::memset(lease.data(), 0, kRidxPageSize);
    std::memcpy(lease.data(), &superblock_.free_list_head, sizeof(superblock_.free_list_head));
    superblock_.free_list_head = page_id;
    lease.mark_dirty();
    return true;
}

// ---------------------------------------------------------------------------
// Mutations: Add, Tombstone-Remove, Supersede, and Inline Chain Compaction
// ---------------------------------------------------------------------------
bool RidxPostingStore::insert_single_posting(const TokenDigest& td, RecordID record_id) {
    const RecordID clean_id = record_id & kRidxRecordIdMask;
    const std::uint64_t dir_page_id = kRidxDirectoryStartLba + (td.bucket_idx / kRidxBucketsPerPage);
    const std::uint32_t dir_slot_idx = td.bucket_idx % kRidxBucketsPerPage;

    PageLease dir_lease = acquire_page(dir_page_id);
    if (!dir_lease.valid()) {
        return false;
    }
    auto* dir_entries = reinterpret_cast<RidxBucketEntry*>(dir_lease.data());
    RidxBucketEntry bucket = dir_entries[dir_slot_idx];
    if (compute_bucket_checksum(bucket) != bucket.entry_checksum) {
        return false;
    }

    RidxPostingSlot new_slot{};
    new_slot.token_sig_hi = td.sig_hi;
    new_slot.token_sig_lo = td.sig_lo;
    new_slot.record_id_tagged = clean_id;

    // Fast path: empty bucket
    if (bucket.head_page == kRidxInvalidLba) {
        const std::uint64_t new_lba = allocate_data_page();
        if (new_lba == kRidxInvalidLba) {
            return false;
        }
        PageLease page_lease = acquire_page(new_lba);
        if (!page_lease.valid()) {
            return false;
        }
        auto* page = reinterpret_cast<RidxPostingPage*>(page_lease.data());
        page->header.slot_count = 1;
        page->header.min_record_id = clean_id;
        page->header.max_record_id = clean_id;
        page->slots[0] = new_slot;
        page_lease.mark_dirty();

        bucket.head_page = new_lba;
        bucket.tail_page = new_lba;
        bucket.live_count = 1;
        bucket.min_record_id = clean_id;
        bucket.max_record_id = clean_id;
        bucket.bloom_filter |= bloom_mask(td.sig_hi);
        bucket.entry_checksum = compute_bucket_checksum(bucket);
        dir_entries[dir_slot_idx] = bucket;
        dir_lease.mark_dirty();
        superblock_.total_records++;
        return true;
    }

    // Monotonic append fast path when clean_id >= bucket.max_record_id
    if (clean_id >= bucket.max_record_id && bucket.tail_page != kRidxInvalidLba) {
        PageLease tail_lease = acquire_page(bucket.tail_page);
        if (!tail_lease.valid()) {
            return false;
        }
        auto* tail_page = reinterpret_cast<RidxPostingPage*>(tail_lease.data());

        // Check duplicate or tombstone resurrection in tail page
        for (std::uint16_t i = 0; i < tail_page->header.slot_count; ++i) {
            if (compare_slot_key(tail_page->slots[i], td.sig_hi, td.sig_lo, clean_id) == 0) {
                if ((tail_page->slots[i].record_id_tagged & kRidxTombstoneFlag) != 0) {
                    tail_page->slots[i].record_id_tagged = clean_id;
                    tail_lease.mark_dirty();
                    bucket.live_count++;
                    bucket.tombstone_count--;
                    bucket.bloom_filter |= bloom_mask(td.sig_hi);
                    bucket.entry_checksum = compute_bucket_checksum(bucket);
                    dir_entries[dir_slot_idx] = bucket;
                    dir_lease.mark_dirty();
                    superblock_.total_records++;
                    superblock_.total_tombstones--;
                }
                return true; // Idempotent already-present posting
            }
        }

        if (tail_page->header.slot_count < kRidxSlotsPerPage) {
            const std::uint16_t pos = tail_page->header.slot_count;
            tail_page->slots[pos] = new_slot;
            tail_page->header.slot_count++;
            tail_page->header.min_record_id = std::min(tail_page->header.min_record_id, clean_id);
            tail_page->header.max_record_id = std::max(tail_page->header.max_record_id, clean_id);
            tail_lease.mark_dirty();
            bucket.live_count++;
            bucket.min_record_id = std::min(bucket.min_record_id, clean_id);
            bucket.max_record_id = std::max(bucket.max_record_id, clean_id);
            bucket.bloom_filter |= bloom_mask(td.sig_hi);
            bucket.entry_checksum = compute_bucket_checksum(bucket);
            dir_entries[dir_slot_idx] = bucket;
            dir_lease.mark_dirty();
            superblock_.total_records++;
            return true;
        }

        // Allocate new tail page
        const std::uint64_t next_lba = allocate_data_page();
        if (next_lba == kRidxInvalidLba) {
            return false;
        }
        PageLease next_lease = acquire_page(next_lba);
        if (!next_lease.valid()) {
            return false;
        }
        auto* next_page = reinterpret_cast<RidxPostingPage*>(next_lease.data());
        next_page->header.slot_count = 1;
        next_page->header.min_record_id = clean_id;
        next_page->header.max_record_id = clean_id;
        next_page->slots[0] = new_slot;
        next_lease.mark_dirty();
        tail_page->header.next_page = next_lba;
        tail_lease.mark_dirty();

        bucket.tail_page = next_lba;
        bucket.live_count++;
        bucket.min_record_id = std::min(bucket.min_record_id, clean_id);
        bucket.max_record_id = std::max(bucket.max_record_id, clean_id);
        bucket.bloom_filter |= bloom_mask(td.sig_hi);
        bucket.entry_checksum = compute_bucket_checksum(bucket);
        dir_entries[dir_slot_idx] = bucket;
        dir_lease.mark_dirty();
        superblock_.total_records++;
        return true;
    }

    // Out-of-order insertion path: collect chain slots, insert sorted, rewrite chain
    std::vector<RidxPostingSlot> merged;
    merged.reserve(bucket.live_count + bucket.tombstone_count + 1);
    std::vector<std::uint64_t> chain_pages;
    std::uint64_t cur = bucket.head_page;
    while (cur != kRidxInvalidLba) {
        chain_pages.push_back(cur);
        PageLease pl = acquire_page(cur);
        if (!pl.valid()) {
            return false;
        }
        const auto* p = reinterpret_cast<const RidxPostingPage*>(pl.data());
        for (std::uint16_t i = 0; i < p->header.slot_count; ++i) {
            merged.push_back(p->slots[i]);
        }
        cur = p->header.next_page;
    }

    bool inserted_or_resurrected = false;
    auto it = std::lower_bound(
        merged.begin(), merged.end(), new_slot,
        [](const RidxPostingSlot& a, const RidxPostingSlot& b) {
            return compare_slot_key(a, b.token_sig_hi, b.token_sig_lo,
                                    b.record_id_tagged & kRidxRecordIdMask) < 0;
        });
    if (it != merged.end() &&
        compare_slot_key(*it, td.sig_hi, td.sig_lo, clean_id) == 0) {
        if ((it->record_id_tagged & kRidxTombstoneFlag) != 0) {
            it->record_id_tagged = clean_id;
            bucket.live_count++;
            bucket.tombstone_count--;
            superblock_.total_records++;
            superblock_.total_tombstones--;
        }
        inserted_or_resurrected = true;
    }
    if (!inserted_or_resurrected) {
        merged.insert(it, new_slot);
        bucket.live_count++;
        superblock_.total_records++;
    }

    const std::size_t needed_pages =
        (merged.size() + kRidxSlotsPerPage - 1) / kRidxSlotsPerPage;
    while (chain_pages.size() < needed_pages) {
        const std::uint64_t extra = allocate_data_page();
        if (extra == kRidxInvalidLba) {
            return false;
        }
        chain_pages.push_back(extra);
    }

    std::size_t cursor = 0;
    for (std::size_t p_idx = 0; p_idx < needed_pages; ++p_idx) {
        PageLease pl = acquire_page(chain_pages[p_idx]);
        if (!pl.valid()) {
            return false;
        }
        auto* p = reinterpret_cast<RidxPostingPage*>(pl.data());
        std::memset(p, 0, sizeof(RidxPostingPage));
        std::memcpy(p->header.magic, kPostingPageMagic, sizeof(kPostingPageMagic));
        p->header.next_page = (p_idx + 1 < needed_pages) ? chain_pages[p_idx + 1] : kRidxInvalidLba;
        const std::size_t take = std::min<std::size_t>(kRidxSlotsPerPage, merged.size() - cursor);
        p->header.slot_count = static_cast<std::uint16_t>(take);
        std::uint64_t p_min = std::numeric_limits<std::uint64_t>::max();
        std::uint64_t p_max = 0;
        for (std::size_t s = 0; s < take; ++s) {
            p->slots[s] = merged[cursor + s];
            const RecordID rid = p->slots[s].record_id_tagged & kRidxRecordIdMask;
            p_min = std::min(p_min, rid);
            p_max = std::max(p_max, rid);
        }
        p->header.min_record_id = p_min;
        p->header.max_record_id = p_max;
        pl.mark_dirty();
        cursor += take;
    }

    bucket.head_page = chain_pages.front();
    bucket.tail_page = chain_pages[needed_pages - 1];
    bucket.min_record_id = std::min(bucket.min_record_id, clean_id);
    bucket.max_record_id = std::max(bucket.max_record_id, clean_id);
    bucket.bloom_filter |= bloom_mask(td.sig_hi);
    bucket.entry_checksum = compute_bucket_checksum(bucket);
    dir_entries[dir_slot_idx] = bucket;
    dir_lease.mark_dirty();
    return true;
}

bool RidxPostingStore::tombstone_single_posting(const TokenDigest& td, RecordID record_id) {
    const RecordID clean_id = record_id & kRidxRecordIdMask;
    const std::uint64_t dir_page_id = kRidxDirectoryStartLba + (td.bucket_idx / kRidxBucketsPerPage);
    const std::uint32_t dir_slot_idx = td.bucket_idx % kRidxBucketsPerPage;

    bool trigger_compact = false;
    {
        PageLease dir_lease = acquire_page(dir_page_id);
        if (!dir_lease.valid()) {
            return false;
        }
        auto* dir_entries = reinterpret_cast<RidxBucketEntry*>(dir_lease.data());
        RidxBucketEntry bucket = dir_entries[dir_slot_idx];
        if (compute_bucket_checksum(bucket) != bucket.entry_checksum) {
            return false;
        }
        if (bucket.head_page == kRidxInvalidLba || bucket.live_count == 0) {
            return true;
        }
        const std::uint64_t bm = bloom_mask(td.sig_hi);
        if ((bucket.bloom_filter & bm) != bm) {
            return true;
        }

        std::uint64_t cur = bucket.head_page;
        while (cur != kRidxInvalidLba) {
            PageLease pl = acquire_page(cur);
            if (!pl.valid()) {
                return false;
            }
            auto* p = reinterpret_cast<RidxPostingPage*>(pl.data());
            const std::uint64_t next = p->header.next_page;
            if (clean_id >= p->header.min_record_id && clean_id <= p->header.max_record_id) {
                for (std::uint16_t i = 0; i < p->header.slot_count; ++i) {
                    if (compare_slot_key(p->slots[i], td.sig_hi, td.sig_lo, clean_id) == 0) {
                        if ((p->slots[i].record_id_tagged & kRidxTombstoneFlag) == 0) {
                            p->slots[i].record_id_tagged |= kRidxTombstoneFlag;
                            pl.mark_dirty();
                            bucket.live_count--;
                            bucket.tombstone_count++;
                            bucket.entry_checksum = compute_bucket_checksum(bucket);
                            dir_entries[dir_slot_idx] = bucket;
                            dir_lease.mark_dirty();
                            if (superblock_.total_records > 0) {
                                superblock_.total_records--;
                            }
                            superblock_.total_tombstones++;
                            if (bucket.tombstone_count >= 32 &&
                                bucket.tombstone_count * 2 > bucket.live_count) {
                                trigger_compact = true;
                            }
                        }
                        cur = kRidxInvalidLba;
                        break;
                    }
                }
            }
            if (cur != kRidxInvalidLba) {
                cur = next;
            }
        }
    }

    if (trigger_compact) {
        return compact_bucket_internal(td.bucket_idx);
    }
    return true;
}

bool RidxPostingStore::compact_bucket(std::uint32_t bucket_idx) {
    if (!is_open_ || bucket_idx >= kRidxBucketCount) {
        return false;
    }
    return compact_bucket_internal(bucket_idx);
}

bool RidxPostingStore::compact_bucket_internal(std::uint32_t bucket_idx) {
    const std::uint64_t dir_page_id = kRidxDirectoryStartLba + (bucket_idx / kRidxBucketsPerPage);
    const std::uint32_t dir_slot_idx = bucket_idx % kRidxBucketsPerPage;

    PageLease dir_lease = acquire_page(dir_page_id);
    if (!dir_lease.valid()) {
        return false;
    }
    auto* dir_entries = reinterpret_cast<RidxBucketEntry*>(dir_lease.data());
    RidxBucketEntry bucket = dir_entries[dir_slot_idx];
    if (bucket.head_page == kRidxInvalidLba || bucket.tombstone_count == 0) {
        return true;
    }

    std::vector<RidxPostingSlot> live_slots;
    live_slots.reserve(bucket.live_count);
    std::vector<std::uint64_t> old_pages;
    std::uint64_t cur = bucket.head_page;
    while (cur != kRidxInvalidLba) {
        old_pages.push_back(cur);
        PageLease pl = acquire_page(cur);
        if (!pl.valid()) {
            return false;
        }
        const auto* p = reinterpret_cast<const RidxPostingPage*>(pl.data());
        for (std::uint16_t i = 0; i < p->header.slot_count; ++i) {
            if ((p->slots[i].record_id_tagged & kRidxTombstoneFlag) == 0) {
                live_slots.push_back(p->slots[i]);
            }
        }
        cur = p->header.next_page;
    }

    const std::uint64_t reclaimed_tombstones = bucket.tombstone_count;
    if (superblock_.total_tombstones >= reclaimed_tombstones) {
        superblock_.total_tombstones -= reclaimed_tombstones;
    } else {
        superblock_.total_tombstones = 0;
    }

    if (live_slots.empty()) {
        for (std::uint64_t pid : old_pages) {
            free_data_page(pid);
        }
        bucket.head_page = kRidxInvalidLba;
        bucket.tail_page = kRidxInvalidLba;
        bucket.live_count = 0;
        bucket.tombstone_count = 0;
        bucket.min_record_id = std::numeric_limits<std::uint64_t>::max();
        bucket.max_record_id = 0;
        bucket.bloom_filter = 0;
        bucket.entry_checksum = compute_bucket_checksum(bucket);
        dir_entries[dir_slot_idx] = bucket;
        dir_lease.mark_dirty();
        compactions_++;
        return true;
    }

    const std::size_t needed_pages =
        (live_slots.size() + kRidxSlotsPerPage - 1) / kRidxSlotsPerPage;
    std::uint64_t new_bloom = 0;
    std::uint64_t new_min = std::numeric_limits<std::uint64_t>::max();
    std::uint64_t new_max = 0;
    std::size_t cursor = 0;

    for (std::size_t p_idx = 0; p_idx < needed_pages; ++p_idx) {
        PageLease pl = acquire_page(old_pages[p_idx]);
        if (!pl.valid()) {
            return false;
        }
        auto* p = reinterpret_cast<RidxPostingPage*>(pl.data());
        std::memset(p, 0, sizeof(RidxPostingPage));
        std::memcpy(p->header.magic, kPostingPageMagic, sizeof(kPostingPageMagic));
        p->header.next_page = (p_idx + 1 < needed_pages) ? old_pages[p_idx + 1] : kRidxInvalidLba;
        const std::size_t take = std::min<std::size_t>(kRidxSlotsPerPage, live_slots.size() - cursor);
        p->header.slot_count = static_cast<std::uint16_t>(take);
        std::uint64_t p_min = std::numeric_limits<std::uint64_t>::max();
        std::uint64_t p_max = 0;
        for (std::size_t s = 0; s < take; ++s) {
            p->slots[s] = live_slots[cursor + s];
            const RecordID rid = p->slots[s].record_id_tagged & kRidxRecordIdMask;
            p_min = std::min(p_min, rid);
            p_max = std::max(p_max, rid);
            new_bloom |= bloom_mask(p->slots[s].token_sig_hi);
        }
        p->header.min_record_id = p_min;
        p->header.max_record_id = p_max;
        new_min = std::min(new_min, p_min);
        new_max = std::max(new_max, p_max);
        pl.mark_dirty();
        cursor += take;
    }

    // Recycle vacated trailing pages onto intrusive free list
    for (std::size_t p_idx = needed_pages; p_idx < old_pages.size(); ++p_idx) {
        free_data_page(old_pages[p_idx]);
    }

    bucket.head_page = old_pages.front();
    bucket.tail_page = old_pages[needed_pages - 1];
    bucket.live_count = static_cast<std::uint32_t>(live_slots.size());
    bucket.tombstone_count = 0;
    bucket.min_record_id = new_min;
    bucket.max_record_id = new_max;
    bucket.bloom_filter = new_bloom;
    bucket.entry_checksum = compute_bucket_checksum(bucket);
    dir_entries[dir_slot_idx] = bucket;
    dir_lease.mark_dirty();
    compactions_++;
    return true;
}

bool RidxPostingStore::add_record(RecordID record_id, const std::vector<std::string>& tokens) {
    if (!is_open_) {
        return false;
    }
    std::vector<std::string> unique_tokens = tokens;
    std::sort(unique_tokens.begin(), unique_tokens.end());
    unique_tokens.erase(std::unique(unique_tokens.begin(), unique_tokens.end()), unique_tokens.end());
    for (const auto& tok : unique_tokens) {
        if (!insert_single_posting(digest_token(tok), record_id)) {
            return false;
        }
    }
    return true;
}

bool RidxPostingStore::remove_record(RecordID record_id,
                                     const std::vector<std::string>& old_tokens) {
    if (!is_open_) {
        return false;
    }
    std::vector<std::string> unique_tokens = old_tokens;
    std::sort(unique_tokens.begin(), unique_tokens.end());
    unique_tokens.erase(std::unique(unique_tokens.begin(), unique_tokens.end()), unique_tokens.end());
    for (const auto& tok : unique_tokens) {
        if (!tombstone_single_posting(digest_token(tok), record_id)) {
            return false;
        }
    }
    return true;
}

bool RidxPostingStore::supersede_record(RecordID record_id,
                                        const std::vector<std::string>& old_tokens,
                                        const std::vector<std::string>& new_tokens) {
    if (!is_open_) {
        return false;
    }
    std::vector<std::string> old_sorted = old_tokens;
    std::sort(old_sorted.begin(), old_sorted.end());
    old_sorted.erase(std::unique(old_sorted.begin(), old_sorted.end()), old_sorted.end());
    std::vector<std::string> new_sorted = new_tokens;
    std::sort(new_sorted.begin(), new_sorted.end());
    new_sorted.erase(std::unique(new_sorted.begin(), new_sorted.end()), new_sorted.end());

    std::vector<std::string> to_remove;
    std::set_difference(old_sorted.begin(), old_sorted.end(),
                        new_sorted.begin(), new_sorted.end(),
                        std::back_inserter(to_remove));
    std::vector<std::string> to_add;
    std::set_difference(new_sorted.begin(), new_sorted.end(),
                        old_sorted.begin(), old_sorted.end(),
                        std::back_inserter(to_add));

    for (const auto& tok : to_remove) {
        if (!tombstone_single_posting(digest_token(tok), record_id)) {
            return false;
        }
    }
    for (const auto& tok : to_add) {
        if (!insert_single_posting(digest_token(tok), record_id)) {
            return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Deterministic Queries: Single-Token, Multi-Token AND, Multi-Token OR
// ---------------------------------------------------------------------------
std::vector<RecordID> RidxPostingStore::scan_token_bucket(const TokenDigest& td,
                                                          std::size_t        top_k,
                                                          RecordID           after_record_id) const {
    std::vector<RecordID> results;
    if (!is_open_) {
        return results;
    }

    RidxBucketEntry bucket{};
    {
        const std::uint64_t dir_page_id = kRidxDirectoryStartLba + (td.bucket_idx / kRidxBucketsPerPage);
        const std::uint32_t dir_slot_idx = td.bucket_idx % kRidxBucketsPerPage;
        PageLease dir_lease = acquire_page(dir_page_id);
        if (!dir_lease.valid()) {
            return results;
        }
        const auto* dir_entries = reinterpret_cast<const RidxBucketEntry*>(dir_lease.data());
        bucket = dir_entries[dir_slot_idx];
    }

    if (bucket.head_page == kRidxInvalidLba || bucket.live_count == 0) {
        return results;
    }

    // 1. O(1) 64-bit Bloom negative filter
    const std::uint64_t bm = bloom_mask(td.sig_hi);
    if ((bucket.bloom_filter & bm) != bm) {
        bloom_skips_++;
        return results;
    }

    // 2. O(1) Bucket range cursor filter
    if (after_record_id > 0 && bucket.max_record_id <= after_record_id) {
        range_skips_++;
        return results;
    }

    std::uint64_t cur = bucket.head_page;
    while (cur != kRidxInvalidLba) {
        PageLease pl = acquire_page(cur);
        if (!pl.valid()) {
            break;
        }
        const auto* p = reinterpret_cast<const RidxPostingPage*>(pl.data());
        const std::uint64_t next = p->header.next_page;
        if (after_record_id > 0 && p->header.max_record_id <= after_record_id) {
            range_skips_++;
            cur = next;
            continue;
        }
        for (std::uint16_t i = 0; i < p->header.slot_count; ++i) {
            const RidxPostingSlot& s = p->slots[i];
            if ((s.record_id_tagged & kRidxTombstoneFlag) != 0) {
                continue;
            }
            if (s.token_sig_hi != td.sig_hi || s.token_sig_lo != td.sig_lo) {
                continue;
            }
            const RecordID rid = s.record_id_tagged & kRidxRecordIdMask;
            if (after_record_id > 0 && rid <= after_record_id) {
                continue;
            }
            results.push_back(rid);
        }
        cur = next;
    }

    std::sort(results.begin(), results.end());
    results.erase(std::unique(results.begin(), results.end()), results.end());
    if (top_k > 0 && results.size() > top_k) {
        results.resize(top_k);
    }
    return results;
}

std::vector<RecordID> RidxPostingStore::query(std::string_view token,
                                              std::size_t      top_k,
                                              RecordID         after_record_id) const {
    if (!is_open_) {
        return {};
    }
    return scan_token_bucket(digest_token(token), top_k, after_record_id);
}

std::vector<RecordID> RidxPostingStore::query_and(const std::vector<std::string>& tokens,
                                                  std::size_t                     top_k,
                                                  RecordID                        after_record_id) const {
    if (!is_open_ || tokens.empty()) {
        return {};
    }

    struct TermPlan {
        TokenDigest   td;
        std::uint32_t est_count;
    };

    std::vector<TermPlan> plans;
    plans.reserve(tokens.size());
    for (const auto& tok : tokens) {
        TokenDigest td = digest_token(tok);
        const std::uint64_t dir_page_id = kRidxDirectoryStartLba + (td.bucket_idx / kRidxBucketsPerPage);
        const std::uint32_t dir_slot_idx = td.bucket_idx % kRidxBucketsPerPage;
        PageLease dir_lease = acquire_page(dir_page_id);
        if (!dir_lease.valid()) {
            return {};
        }
        const auto* dir_entries = reinterpret_cast<const RidxBucketEntry*>(dir_lease.data());
        const RidxBucketEntry& b = dir_entries[dir_slot_idx];
        if (b.head_page == kRidxInvalidLba || b.live_count == 0) {
            return {};
        }
        const std::uint64_t bm = bloom_mask(td.sig_hi);
        if ((b.bloom_filter & bm) != bm) {
            bloom_skips_++;
            return {};
        }
        if (after_record_id > 0 && b.max_record_id <= after_record_id) {
            range_skips_++;
            return {};
        }
        plans.push_back(TermPlan{td, b.live_count});
    }

    // Order by rarest bucket first
    std::sort(plans.begin(), plans.end(),
              [](const TermPlan& a, const TermPlan& b) { return a.est_count < b.est_count; });

    std::vector<RecordID> candidate = scan_token_bucket(plans[0].td, 0, after_record_id);
    if (candidate.empty()) {
        return {};
    }

    for (std::size_t t = 1; t < plans.size() && !candidate.empty(); ++t) {
        const RecordID min_cand = candidate.front();
        const RecordID seek_after = (min_cand > 0) ? (min_cand - 1) : 0;
        std::vector<RecordID> next_list = scan_token_bucket(plans[t].td, 0, seek_after);
        std::vector<RecordID> intersected;
        intersected.reserve(std::min(candidate.size(), next_list.size()));
        std::set_intersection(candidate.begin(), candidate.end(),
                              next_list.begin(), next_list.end(),
                              std::back_inserter(intersected));
        candidate = std::move(intersected);
    }

    if (top_k > 0 && candidate.size() > top_k) {
        candidate.resize(top_k);
    }
    return candidate;
}

std::vector<RecordID> RidxPostingStore::query_or(const std::vector<std::string>& tokens,
                                                 std::size_t                     top_k,
                                                 RecordID                        after_record_id) const {
    if (!is_open_ || tokens.empty()) {
        return {};
    }

    std::vector<RecordID> merged;
    for (const auto& tok : tokens) {
        std::vector<RecordID> part = scan_token_bucket(digest_token(tok), 0, after_record_id);
        merged.insert(merged.end(), part.begin(), part.end());
    }
    std::sort(merged.begin(), merged.end());
    merged.erase(std::unique(merged.begin(), merged.end()), merged.end());
    if (top_k > 0 && merged.size() > top_k) {
        merged.resize(top_k);
    }
    return merged;
}

RidxStats RidxPostingStore::stats() const noexcept {
    RidxStats st{};
    st.generation_seq = superblock_.generation_seq;
    st.live_postings = superblock_.total_records;
    st.tombstones = superblock_.total_tombstones;
    st.allocated_data_pages = (superblock_.next_free_page >= kRidxDataStartLba)
        ? (superblock_.next_free_page - kRidxDataStartLba)
        : 0;
    st.resident_pages = resident_count_;
    st.peak_resident_pages = peak_resident_count_;
    st.bloom_skips = bloom_skips_;
    st.range_skips = range_skips_;
    st.page_acquires = page_acquires_;
    st.page_evictions = page_evictions_;
    st.compactions = compactions_;
    return st;
}

} // namespace rawrxd::reap
