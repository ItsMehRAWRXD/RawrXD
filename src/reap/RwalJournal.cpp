#include "RwalJournal.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <utility>

#include "../fabric/fabric_store.h"

namespace rawrxd::reap {

namespace {

constexpr char kSuperblockMagic[8] = {'R', 'W', 'A', 'L', '0', '0', '0', '1'};
constexpr char kWalPageMagic[4]     = {'W', 'A', 'L', 'P'};

inline std::uint32_t crc32_update(std::uint32_t crc, std::uint8_t byte) noexcept {
    crc ^= byte;
    for (int i = 0; i < 8; ++i) {
        if (crc & 1)
            crc = (crc >> 1) ^ 0xEDB88320UL;
        else
            crc >>= 1;
    }
    return crc;
}

inline std::uint32_t compute_crc32(const void* data, std::size_t len,
                                   std::uint32_t seed = 0xFFFFFFFFUL) noexcept {
    std::uint32_t crc = seed;
    const std::uint8_t* p = static_cast<const std::uint8_t*>(data);
    for (std::size_t i = 0; i < len; ++i) {
        crc = crc32_update(crc, p[i]);
    }
    return crc ^ 0xFFFFFFFFUL;
}

inline std::size_t entry_bytes(WalOpType op) noexcept {
    return op == WalOpType::kInsertSlot ? kWalEntryFixedSize : sizeof(WalEntry);
}

// Walk a WAL page. Returns false on a malformed page.
bool measure_wal_page(const std::uint8_t* page, std::size_t& used) noexcept {
    WalPageHeader hdr{};
    std::memcpy(&hdr, page, sizeof(hdr));
    used = 0;
    if (std::memcmp(hdr.magic, kWalPageMagic, sizeof(kWalPageMagic)) != 0) {
        return false;
    }
    const std::size_t available = kRwalPageSize - sizeof(WalPageHeader);
    for (std::uint32_t e = 0; e < hdr.entry_count; ++e) {
        if (used + sizeof(WalEntry) > available) {
            return false;
        }
        WalEntry entry{};
        std::memcpy(&entry, page + sizeof(WalPageHeader) + used, sizeof(entry));
        if (static_cast<std::uint8_t>(entry.op_type) >
                static_cast<std::uint8_t>(WalOpType::kSuperblockMarker) ||
            entry.status > 2) {
            return false;
        }
        used += entry_bytes(entry.op_type);
        if (used > available) {
            return false;
        }
    }
    return true;
}

std::uint32_t wal_page_crc(const std::uint8_t* page, std::size_t used) noexcept {
    const std::uint32_t head = compute_crc32(page, offsetof(WalPageHeader, crc32));
    return compute_crc32(page + sizeof(WalPageHeader), used, head);
}

void seal_wal_page(std::uint8_t* page, std::size_t used) noexcept {
    const std::uint32_t crc = wal_page_crc(page, used);
    std::memcpy(page + offsetof(WalPageHeader, crc32), &crc, sizeof(crc));
}

bool verify_wal_page(const std::uint8_t* page, std::size_t& used) noexcept {
    if (!measure_wal_page(page, used)) {
        return false;
    }
    std::uint32_t crc = 0;
    std::memcpy(&crc, page + offsetof(WalPageHeader, crc32), sizeof(crc));
    return crc == wal_page_crc(page, used);
}

} // namespace

// ---------------------------------------------------------------------------
// RAII PageLease Implementation
// ---------------------------------------------------------------------------
RwalJournal::PageLease::~PageLease() {
    if (store_ != nullptr) {
        store_->unpin_frame(frame_idx_);
    }
}

RwalJournal::PageLease::PageLease(PageLease&& other) noexcept
    : store_(other.store_), frame_idx_(other.frame_idx_) {
    other.store_ = nullptr;
    other.frame_idx_ = 0;
}

RwalJournal::PageLease& RwalJournal::PageLease::operator=(PageLease&& other) noexcept {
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

std::uint8_t* RwalJournal::PageLease::data() const noexcept {
    if (store_ == nullptr) {
        return nullptr;
    }
    return store_->frames_[frame_idx_].fabric_ptr;
}

void RwalJournal::PageLease::mark_dirty() noexcept {
    if (store_ != nullptr) {
        store_->frames_[frame_idx_].dirty = true;
    }
}

// ---------------------------------------------------------------------------
// Constructor & Destructor
// ---------------------------------------------------------------------------
RwalJournal::RwalJournal(std::uint32_t shard_slot, std::size_t max_resident_pages)
    : shard_slot_(shard_slot),
      max_resident_pages_(std::clamp<std::size_t>(max_resident_pages, 4, kRwalMaxResidentPages)) {}

RwalJournal::~RwalJournal() {
    close();
}

// ---------------------------------------------------------------------------
// LSN & Integrity Helpers
// ---------------------------------------------------------------------------
Lsn RwalJournal::next_lsn() noexcept {
    return current_lsn_++;
}

std::uint32_t RwalJournal::compute_entry_crc32(const WalEntry& entry,
                                                const std::uint8_t* payload,
                                                std::size_t      payload_len) const noexcept {
    std::uint32_t crc = compute_crc32(&entry, sizeof(entry));
    if (payload && payload_len > 0) {
        crc = compute_crc32(payload, payload_len, crc);
    }
    return crc;
}

void RwalJournal::sign_superblock(WalSuperblock& sb) const noexcept {
    std::memset(sb.sha256, 0, sizeof(sb.sha256));
    FabricSHA256(&sb, offsetof(WalSuperblock, sha256), sb.sha256);
}

bool RwalJournal::verify_superblock(const WalSuperblock& sb) const noexcept {
    if (std::memcmp(sb.magic, kSuperblockMagic, sizeof(kSuperblockMagic)) != 0) {
        return false;
    }
    if (sb.version != 1) {
        return false;
    }
    if (sb.next_free_page < kRwalEntryStartLba) {
        return false;
    }
    std::uint8_t expected[32]{};
    FabricSHA256(&sb, offsetof(WalSuperblock, sha256), expected);
    return std::memcmp(expected, sb.sha256, sizeof(expected)) == 0;
}

// ---------------------------------------------------------------------------
// 64-Frame Clock Resident Cache
// ---------------------------------------------------------------------------
RwalJournal::PageLease RwalJournal::acquire_page(std::uint64_t page_id) const {
    // 1. Fast hit path
    for (std::size_t i = 0; i < max_resident_pages_; ++i) {
        if (frames_[i].occupied && frames_[i].page_id == page_id) {
            frames_[i].pin_count++;
            frames_[i].ref_bit = true;
            return PageLease(this, i);
        }
    }

    // 2. Find empty slot or Clock-evict an unpinned frame
    std::size_t target_idx = max_resident_pages_;
    for (std::size_t i = 0; i < max_resident_pages_; ++i) {
        if (!frames_[i].occupied) {
            target_idx = i;
            break;
        }
    }

    if (target_idx == max_resident_pages_) {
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

            const std::uint64_t victim_page = cand.page_id;
            FabricStorePageRelease(store_, victim_page);
            FabricStorePageEvict(store_, victim_page);
            page_evictions_++;

            cand = FrameSlot{};
            resident_count_--;
            target_idx = idx;
            break;
        }
    }

    if (target_idx == max_resident_pages_) {
        return PageLease{};
    }

    // 3. Acquire from fabric_physical
    void* ptr = FabricStorePageAcquire(store_, page_id);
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

void RwalJournal::unpin_frame(std::size_t frame_idx) const noexcept {
    if (frame_idx < max_resident_pages_ && frames_[frame_idx].occupied &&
        frames_[frame_idx].pin_count > 0) {
        frames_[frame_idx].pin_count--;
    }
}

bool RwalJournal::flush_all_frames() const {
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
            if (FabricStorePageRelease(store_, pid) == 0 || FabricStorePageEvict(store_, pid) == 0) {
                return false;
            }
            page_evictions_++;
            f = FrameSlot{};
            resident_count_--;
        }
    }
    return true;
}

void RwalJournal::evict_all_frames() const {
    for (std::size_t i = 0; i < max_resident_pages_; ++i) {
        FrameSlot& f = frames_[i];
        if (f.occupied) {
            FabricStorePageRelease(store_, f.page_id);
            FabricStorePageEvict(store_, f.page_id);
            page_evictions_++;
            f = FrameSlot{};
        }
    }
    resident_count_ = 0;
    clock_hand_ = 0;
}

// ---------------------------------------------------------------------------
// Lifecycle: Format, Open, Commit, Close
// ---------------------------------------------------------------------------
bool RwalJournal::create_or_format(const std::wstring& storage_path,
                                   std::uint64_t capacity_bytes) {
    close();
    const std::uint64_t min_bytes = kRwalEntryStartLba * kRwalPageSize;
    if (capacity_bytes < min_bytes) {
        return false;
    }
    store_ = FabricStoreCreate(storage_path.c_str(), capacity_bytes);
    if (store_ == nullptr) {
        return false;
    }

    // Format WAL entry pages (Pages 2+) as empty
    // We'll format them lazily on first use; just initialize superblocks now

    // Superblock A (gen = 1) and Superblock B (gen = 0)
    WalSuperblock sb_a{};
    std::memcpy(sb_a.magic, kSuperblockMagic, sizeof(kSuperblockMagic));
    sb_a.version = 1;
    sb_a.head_lba = kRwalInvalidLba;
    sb_a.tail_lba = kRwalInvalidLba;
    sb_a.checkpoint_lsn = 0;
    sb_a.total_entries = 0;
    sb_a.next_free_page = kRwalEntryStartLba;
    sb_a.free_list_head = kRwalInvalidLba;
    sign_superblock(sb_a);

    // Superblock B starts empty (Page B is the inactive ping-pong slot)
    WalSuperblock sb_b{};
    std::memcpy(sb_b.magic, kSuperblockMagic, sizeof(kSuperblockMagic));
    sb_b.version = 1;
    sb_b.head_lba = kRwalInvalidLba;
    sb_b.tail_lba = kRwalInvalidLba;
    sb_b.checkpoint_lsn = 0;
    sb_b.total_entries = 0;
    sb_b.next_free_page = kRwalEntryStartLba;
    sb_b.free_list_head = kRwalInvalidLba;
    sign_superblock(sb_b);
    {
        PageLease lease_a = acquire_page(kRwalSuperblockPageA);
        PageLease lease_b = acquire_page(kRwalSuperblockPageB);
        if (!lease_a.valid() || !lease_b.valid()) {
            close_store();
            return false;
        }
        std::memcpy(lease_a.data(), &sb_a, sizeof(WalSuperblock));
        std::memset(lease_b.data(), 0, sizeof(WalSuperblock));
        lease_a.mark_dirty();
        lease_b.mark_dirty();
    }

    if (!flush_all_frames()) {
        close_store();
        return false;
    }
    superblock_ = sb_a;
    current_lsn_ = kRwalInitialLsn;
    is_open_ = true;
    return true;
}

bool RwalJournal::open(const std::wstring& storage_path) {
    close();
    store_ = FabricStoreOpen(storage_path.c_str());
    if (store_ == nullptr) {
        return false;
    }

    WalSuperblock sb_a{};
    WalSuperblock sb_b{};
    {
        PageLease lease_a = acquire_page(kRwalSuperblockPageA);
        PageLease lease_b = acquire_page(kRwalSuperblockPageB);
        if (!lease_a.valid() || !lease_b.valid()) {
            close_store();
            return false;
        }
        std::memcpy(&sb_a, lease_a.data(), sizeof(WalSuperblock));
        std::memcpy(&sb_b, lease_b.data(), sizeof(WalSuperblock));
    }

    const bool valid_a = verify_superblock(sb_a);
    const bool valid_b = verify_superblock(sb_b);
    if (!valid_a && !valid_b) {
        close_store();
        return false;
    }

    // Select the valid superblock - for WAL, we want the one with the most entries
    // (most recent state). Use total_entries as the recency indicator.
    const bool a_is_newer = sb_a.total_entries > sb_b.total_entries ||
        (sb_a.total_entries == sb_b.total_entries && sb_a.checkpoint_lsn >= sb_b.checkpoint_lsn);
    if (valid_a && (!valid_b || a_is_newer)) {
        superblock_ = sb_a;
    } else {
        superblock_ = sb_b;
    }

    current_lsn_ = superblock_.checkpoint_lsn + 1;
    if (current_lsn_ < kRwalInitialLsn) {
        current_lsn_ = kRwalInitialLsn;
    }

    // Continue numbering after the newest logged entry.
    if (superblock_.tail_lba != kRwalInvalidLba) {
        std::vector<WalEntry> tail;
        if (scan_wal_page(superblock_.tail_lba, tail) == 0) {
            close_store();
            return false;
        }
        for (const WalEntry& e : tail) {
            if (e.lsn >= current_lsn_) {
                current_lsn_ = e.lsn + 1;
            }
        }
    }

    is_open_ = true;
    return true;
}

bool RwalJournal::commit() {
    if (!is_open_) {
        return false;
    }

    // 1. Flush all dirty WAL entry pages first
    if (!flush_all_frames()) {
        return false;
    }

    // 2. Write superblock to inactive ping-pong slot
    // Toggle between Page 0 and Page 1 based on total_entries parity
    const std::uint64_t target_sb_page =
        ((superblock_.total_entries & 1ULL) == 1ULL) ? kRwalSuperblockPageA : kRwalSuperblockPageB;

    sign_superblock(superblock_);
    {
        PageLease sb_lease = acquire_page(target_sb_page);
        if (!sb_lease.valid()) {
            return false;
        }
        std::memcpy(sb_lease.data(), &superblock_, sizeof(WalSuperblock));
        sb_lease.mark_dirty();
    }

    return flush_all_frames();
}

void RwalJournal::close_store() {
    // Any frames still held here belong to a failed open/format; drop them.
    frames_.fill(FrameSlot{});
    resident_count_ = 0;
    clock_hand_ = 0;
    if (store_ != nullptr) {
        FabricStoreClose(store_);
        store_ = nullptr;
    }
}

void RwalJournal::close() {
    if (is_open_) {
        commit();
        close_store();
        is_open_ = false;
    }
}

// ---------------------------------------------------------------------------
// WAL Page Allocation / Free List
// ---------------------------------------------------------------------------
std::uint64_t RwalJournal::allocate_wal_page() {
    std::uint64_t allocated_lba = kRwalInvalidLba;
    if (superblock_.free_list_head != kRwalInvalidLba) {
        allocated_lba = superblock_.free_list_head;
        PageLease lease = acquire_page(allocated_lba);
        if (!lease.valid()) {
            return kRwalInvalidLba;
        }
        std::uint64_t next_free = kRwalInvalidLba;
        std::memcpy(&next_free, lease.data(), sizeof(next_free));
        superblock_.free_list_head = next_free;
        // Initialize the WAL page header
        std::memset(lease.data(), 0, kRwalPageSize);
        auto* hdr = reinterpret_cast<WalPageHeader*>(lease.data());
        std::memcpy(hdr->magic, kWalPageMagic, sizeof(kWalPageMagic));
        hdr->entry_count = 0;
        hdr->next_lba = kRwalInvalidLba;
        hdr->crc32 = 0;
        lease.mark_dirty();
        return allocated_lba;
    }

    allocated_lba = superblock_.next_free_page;
    PageLease lease = acquire_page(allocated_lba);
    if (!lease.valid()) {
        return kRwalInvalidLba;
    }
    superblock_.next_free_page++;
    std::memset(lease.data(), 0, kRwalPageSize);
    auto* hdr = reinterpret_cast<WalPageHeader*>(lease.data());
    std::memcpy(hdr->magic, kWalPageMagic, sizeof(kWalPageMagic));
    hdr->entry_count = 0;
    hdr->next_lba = kRwalInvalidLba;
    hdr->crc32 = 0;
    lease.mark_dirty();
    return allocated_lba;
}

bool RwalJournal::free_wal_page(std::uint64_t page_id) {
    if (page_id < kRwalEntryStartLba) {
        return false;
    }
    PageLease lease = acquire_page(page_id);
    if (!lease.valid()) {
        return false;
    }
    std::memset(lease.data(), 0, kRwalPageSize);
    std::memcpy(lease.data(), &superblock_.free_list_head, sizeof(superblock_.free_list_head));
    superblock_.free_list_head = page_id;
    lease.mark_dirty();
    return true;
}

// ---------------------------------------------------------------------------
// Transaction & Entry Logging
// ---------------------------------------------------------------------------
Lsn RwalJournal::begin_transaction() {
    return next_lsn();
}

bool RwalJournal::append_entry(const WalEntry& entry, const void* payload, std::size_t payload_len) {
    std::uint64_t tail_page = superblock_.tail_lba;
    if (tail_page == kRwalInvalidLba) {
        tail_page = allocate_wal_page();
        if (tail_page == kRwalInvalidLba) {
            return false;
        }
        superblock_.head_lba = tail_page;
        superblock_.tail_lba = tail_page;
    }

    PageLease tail_lease = acquire_page(tail_page);
    if (!tail_lease.valid()) {
        return false;
    }
    std::size_t used = 0;
    if (!measure_wal_page(tail_lease.data(), used)) {
        return false;
    }
    auto* hdr = reinterpret_cast<WalPageHeader*>(tail_lease.data());
    const std::size_t entry_size = sizeof(WalEntry) + payload_len;
    const std::size_t available = kRwalPageSize - sizeof(WalPageHeader);

    if (used + entry_size > available) {
        const std::uint64_t new_page = allocate_wal_page();
        if (new_page == kRwalInvalidLba) {
            return false;
        }
        hdr->next_lba = new_page;
        seal_wal_page(tail_lease.data(), used);
        tail_lease.mark_dirty();

        PageLease new_lease = acquire_page(new_page);
        if (!new_lease.valid()) {
            return false;
        }
        superblock_.tail_lba = new_page;
        tail_lease = std::move(new_lease);
        hdr = reinterpret_cast<WalPageHeader*>(tail_lease.data());
        used = 0;
    }

    std::uint8_t* write_pos = tail_lease.data() + sizeof(WalPageHeader) + used;
    std::memcpy(write_pos, &entry, sizeof(WalEntry));
    if (payload_len > 0) {
        std::memcpy(write_pos + sizeof(WalEntry), payload, payload_len);
    }
    hdr->entry_count++;
    seal_wal_page(tail_lease.data(), used + entry_size);
    tail_lease.mark_dirty();

    superblock_.total_entries++;
    if (entry.lsn >= current_lsn_) {
        current_lsn_ = entry.lsn + 1;
    }
    return true;
}

bool RwalJournal::log_insert_slot(Lsn            txn_lsn,
                                  std::uint32_t  bucket_idx,
                                  std::uint64_t  page_id,
                                  std::uint16_t  slot_index,
                                  const RidxPostingSlot& slot) {
    if (!is_open_) {
        return false;
    }
    WalEntry entry{};
    entry.lsn = txn_lsn;
    entry.op_type = WalOpType::kInsertSlot;
    entry.bucket_idx = bucket_idx;
    entry.page_id = page_id;
    entry.slot_index = slot_index;
    return append_entry(entry, &slot, kWalEntryPayloadSize);
}

bool RwalJournal::log_tombstone_slot(Lsn           txn_lsn,
                                     std::uint32_t bucket_idx,
                                     std::uint64_t page_id,
                                     std::uint16_t  slot_index) {
    if (!is_open_) {
        return false;
    }
    WalEntry entry{};
    entry.lsn = txn_lsn;
    entry.op_type = WalOpType::kTombstoneSlot;
    entry.bucket_idx = bucket_idx;
    entry.page_id = page_id;
    entry.slot_index = slot_index;
    return append_entry(entry, nullptr, 0);
}

bool RwalJournal::commit_transaction(Lsn max_lsn) {
    if (!is_open_) {
        return false;
    }
    // Mark every prepared entry with lsn <= max_lsn as committed.
    bool any_dirty = false;
    std::uint64_t cur = superblock_.head_lba;
    while (cur != kRwalInvalidLba) {
        PageLease pl = acquire_page(cur);
        std::size_t used = 0;
        if (!pl.valid() || !measure_wal_page(pl.data(), used)) {
            return false;
        }
        auto* hdr = reinterpret_cast<WalPageHeader*>(pl.data());
        bool page_dirty = false;
        std::size_t offset = 0;
        while (offset < used) {
            auto* we = reinterpret_cast<WalEntry*>(pl.data() + sizeof(WalPageHeader) + offset);
            if (we->lsn <= max_lsn && we->status == 0) {
                we->status = 1;
                page_dirty = true;
            }
            offset += entry_bytes(we->op_type);
        }
        if (page_dirty) {
            seal_wal_page(pl.data(), used);
            pl.mark_dirty();
            any_dirty = true;
        }
        cur = hdr->next_lba;
    }
    return any_dirty ? flush_all_frames() : true;
}

// ---------------------------------------------------------------------------
// Recovery
// ---------------------------------------------------------------------------
bool RwalJournal::pending_entries(std::vector<WalReplayEntry>& out) const {
    out.clear();
    if (!is_open_) {
        return false;
    }
    std::uint64_t cur = superblock_.head_lba;
    std::uint64_t visited = 0;
    while (cur != kRwalInvalidLba) {
        if (++visited > superblock_.next_free_page) {
            return false;  // Cycle in the page chain
        }
        PageLease pl = acquire_page(cur);
        std::size_t used = 0;
        if (!pl.valid() || !verify_wal_page(pl.data(), used)) {
            return false;
        }
        WalPageHeader hdr{};
        std::memcpy(&hdr, pl.data(), sizeof(hdr));
        std::size_t offset = 0;
        while (offset < used) {
            const std::uint8_t* src = pl.data() + sizeof(WalPageHeader) + offset;
            WalReplayEntry item{};
            std::memcpy(&item.entry, src, sizeof(WalEntry));
            if (item.entry.op_type == WalOpType::kInsertSlot) {
                std::memcpy(&item.payload, src + sizeof(WalEntry), kWalEntryPayloadSize);
            }
            if (item.entry.status == 1 && item.entry.lsn > superblock_.checkpoint_lsn) {
                out.push_back(item);
            }
            offset += entry_bytes(item.entry.op_type);
        }
        cur = hdr.next_lba;
    }
    return true;
}

std::uint64_t RwalJournal::rollback_prepared() {
    if (!is_open_) {
        return 0;
    }
    std::uint64_t abandoned = 0;
    std::uint64_t cur = superblock_.head_lba;
    while (cur != kRwalInvalidLba) {
        PageLease pl = acquire_page(cur);
        std::size_t used = 0;
        if (!pl.valid() || !measure_wal_page(pl.data(), used)) {
            break;
        }
        auto* hdr = reinterpret_cast<WalPageHeader*>(pl.data());
        bool page_dirty = false;
        std::size_t offset = 0;
        while (offset < used) {
            auto* we = reinterpret_cast<WalEntry*>(pl.data() + sizeof(WalPageHeader) + offset);
            if (we->status == 0) {
                we->status = 2;
                ++abandoned;
                page_dirty = true;
            }
            offset += entry_bytes(we->op_type);
        }
        if (page_dirty) {
            seal_wal_page(pl.data(), used);
            pl.mark_dirty();
        }
        cur = hdr->next_lba;
    }
    rollbacks_ += abandoned;
    return abandoned;
}

std::uint64_t RwalJournal::recover(std::uint64_t& replayed_entries) {
    replayed_entries = 0;
    if (!is_open_) {
        return 0;
    }
    std::vector<WalReplayEntry> pending;
    if (pending_entries(pending)) {
        replayed_entries = pending.size();
    }
    recoveries_++;
    return replayed_entries;
}

bool RwalJournal::checkpoint(Lsn lsn) {
    if (!is_open_) {
        return false;
    }
    if (lsn > superblock_.checkpoint_lsn) {
        superblock_.checkpoint_lsn = lsn;
    }
    return true;
}

// ---------------------------------------------------------------------------
// WAL Page Scanning (for recovery replay into RIDX)
// ---------------------------------------------------------------------------
std::uint64_t RwalJournal::scan_wal_page(std::uint64_t page_id,
                                         std::vector<WalEntry>& entries_out) const {
    PageLease pl = acquire_page(page_id);
    std::size_t used = 0;
    if (!pl.valid() || !verify_wal_page(pl.data(), used)) {
        return 0;
    }
    std::uint64_t count = 0;
    std::size_t offset = 0;
    while (offset < used) {
        WalEntry entry{};
        std::memcpy(&entry, pl.data() + sizeof(WalPageHeader) + offset, sizeof(entry));
        entries_out.push_back(entry);
        ++count;
        offset += entry_bytes(entry.op_type);
    }
    return count;
}

// ---------------------------------------------------------------------------
// Intrusive free-list support (used internally)
// ---------------------------------------------------------------------------
// (free_wal_page is implemented above)

// ---------------------------------------------------------------------------
// Telemetry
// ---------------------------------------------------------------------------
RwalStats RwalJournal::stats() const noexcept {
    RwalStats st{};
    st.checkpoint_lsn = superblock_.checkpoint_lsn;
    st.max_lsn = current_lsn_ - 1;
    st.total_entries = superblock_.total_entries;
    st.allocated_pages = (superblock_.next_free_page >= kRwalEntryStartLba)
        ? (superblock_.next_free_page - kRwalEntryStartLba)
        : 0;
    st.resident_pages = resident_count_;
    st.peak_resident_pages = peak_resident_count_;
    st.page_acquires = page_acquires_;
    st.page_evictions = page_evictions_;
    st.recoveries = recoveries_;
    st.rollbacks = rollbacks_;
    return st;
}

} // namespace rawrxd::reap
