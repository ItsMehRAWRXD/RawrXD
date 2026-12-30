#pragma once

//==============================================================================
// genesis_ramf_runtime.hpp
//
// Dependency-free (C++20 standard library only) RAMF sector store and
// aligned page allocation. Provides the on-disk page format, a file-backed
// sector store, SHA-256 based 256-bit integrity tags, and aligned page
// allocation used by the LogicalArena100x content-addressed arena.
//
// No Qt, no Vulkan, no external libraries. Win32-native via the C runtime.
//==============================================================================

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <utility>
#include <mutex>
#include <functional>
#include <unordered_map>
#include <memory>
#ifdef _MSC_VER
#include <io.h>
#endif

#ifdef _MSC_VER
#   include <windows.h>
#endif

namespace genesis::ramf {

//------------------------------------------------------------------------------
// Constants
//------------------------------------------------------------------------------

static constexpr uint64_t SECTOR_BYTES   = 4096ULL;   // logical sector / page size
static constexpr size_t   RAMF_HDR_SZ    = 76;        // fixed header size
static constexpr size_t   RAMF_TAG_SZ    = 32;        // 256-bit integrity tag
static constexpr size_t   RAMF_BODY_SZ   = SECTOR_BYTES - RAMF_HDR_SZ;  // in-page payload bytes
static constexpr uint64_t RAMF_MAGIC_VAL = 0x52414D4650414745ULL; // "RAMFPAGE"
static constexpr uint64_t INVALID_PAGE_ID = ~0ULL;    // sentinel for invalid page id

//------------------------------------------------------------------------------
// Page state flags
//------------------------------------------------------------------------------

enum PageStateFlag : uint32_t {
    FLAG_NONE               = 0x0000u,
    FLAG_SLOT_ACTIVE        = 0x0001u,
    FLAG_RESIDENT_IN_CACHE  = 0x0002u,
    FLAG_DIRTY_UNFLUSHED    = 0x0004u,
    FLAG_IO_IN_FLIGHT       = 0x0008u,
    FLAG_LEASED_ACTIVE      = 0x0010u,
    FLAG_INTEGRITY_VERIFIED = 0x0020u,
    FLAG_QUARANTINED_BAD    = 0x0040u,
    FLAG_PREFETCH_SPEC      = 0x0080u,
};

//------------------------------------------------------------------------------
// PageSlot - metadata about a resident page slot
//------------------------------------------------------------------------------

struct AlignedRamfPage; // forward declaration

struct PageSlot {
    uint64_t page_id{0};
    uint64_t disk_offset{0};
    uint64_t epoch{0};
    uint32_t page_bytes{SECTOR_BYTES};
    uint32_t state_flags{FLAG_NONE};
    uint32_t lease_count{0};
    uint64_t last_access_tick{0};
    AlignedRamfPage* buf{nullptr};
};

// Forward declarations for aligned page allocation (defined later in this header).
AlignedRamfPage* alloc_aligned_page() noexcept;
void free_aligned_page(AlignedRamfPage* pg) noexcept;

//------------------------------------------------------------------------------
// PageLease - RAII lease guard for resident pages
//------------------------------------------------------------------------------

class ResidencyManager;

class PageLease {
public:
    PageLease() noexcept = default;
    PageLease(ResidencyManager* mgr, uint64_t page_id) noexcept
        : mgr_(mgr), page_id_(page_id) {}
    PageLease(const PageLease&) = delete;
    PageLease& operator=(const PageLease&) = delete;

    PageLease(PageLease&& other) noexcept
        : mgr_(other.mgr_), page_id_(other.page_id_) {
        other.mgr_ = nullptr;
        other.page_id_ = 0;
    }

    PageLease& operator=(PageLease&& other) noexcept {
        if (this != &other) {
            release();
            mgr_ = other.mgr_;
            page_id_ = other.page_id_;
            other.mgr_ = nullptr;
            other.page_id_ = 0;
        }
        return *this;
    }

    ~PageLease() { release(); }

    void release() noexcept;
    bool valid() const noexcept { return mgr_ != nullptr; }
    uint64_t page_id() const noexcept { return page_id_; }

private:
    ResidencyManager* mgr_{nullptr};
    uint64_t page_id_{0};
};

//------------------------------------------------------------------------------
// ResidencyManager - bounded residency with LRU eviction
//------------------------------------------------------------------------------

class ResidencyManager {
public:
    using FaultVerifyFn = std::function<bool(uint64_t page_id,
                                             uint64_t expected_page_id,
                                             AlignedRamfPage& out_page)>;
    using FlushDirtyFn = std::function<bool(uint64_t disk_offset,
                                            AlignedRamfPage& page)>;

    explicit ResidencyManager(uint64_t budget_bytes) noexcept
        : budget_bytes_(budget_bytes) {}

    ~ResidencyManager() {
        // Discard all resident buffers without flushing on destruction.
        std::lock_guard<std::mutex> lock(mu_);
        for (auto& kv : pages_) {
            if (kv.second.buf != nullptr) {
                free_aligned_page(kv.second.buf);
                kv.second.buf = nullptr;
            }
        }
    }

    ResidencyManager(const ResidencyManager&) = delete;
    ResidencyManager& operator=(const ResidencyManager&) = delete;

    // Register page metadata without allocating a buffer.
    void register_page_meta(uint64_t page_id, uint64_t disk_offset,
                            uint64_t epoch, uint32_t page_bytes = SECTOR_BYTES,
                            uint32_t flags = FLAG_SLOT_ACTIVE);

    // Fault a page into residency by reading from disk via callback.
    // Returns false if budget is exceeded or the page is quarantined.
    bool fault_in_page(uint64_t page_id, const FaultVerifyFn& fault_verify_fn);

    // Acquire a lease on a resident page. Fails if not resident or quarantined.
    bool acquire_lease(uint64_t page_id, PageLease& out_lease);
    void release_lease(uint64_t page_id) noexcept;

    // Reclaim bytes by evicting unleased, clean pages. Dirty pages are flushed
    // via the callback before being released.
    bool reclaim_bytes(uint64_t required_free_bytes,
                       const FlushDirtyFn& flush_dirty,
                       uint64_t* out_evicted_count = nullptr);

    uint64_t resident_bytes() const noexcept;
    uint64_t peak_resident_bytes() const noexcept;
    bool any_active_leases() const noexcept;

private:
    static bool evictable(const PageSlot& s) noexcept;
    void evict_buffer_locked(PageSlot& s) noexcept;
    void update_peak_locked() noexcept;

    uint64_t budget_bytes_{0};
    uint64_t resident_bytes_{0};
    uint64_t peak_resident_bytes_{0};
    uint64_t clock_tick_{0};
    mutable std::mutex mu_;
    std::unordered_map<uint64_t, PageSlot> pages_;
};

// Inline PageLease::release after ResidencyManager is defined
inline void PageLease::release() noexcept {
    if (mgr_ != nullptr) {
        mgr_->release_lease(page_id_);
        mgr_ = nullptr;
        page_id_ = 0;
    }
}

//------------------------------------------------------------------------------
// ResidencyManager method implementations
//------------------------------------------------------------------------------

inline void ResidencyManager::register_page_meta(
    uint64_t page_id, uint64_t disk_offset, uint64_t epoch,
    uint32_t page_bytes, uint32_t flags) {
    std::lock_guard<std::mutex> lock(mu_);
    PageSlot& s = pages_[page_id];
    s.page_id = page_id;
    s.disk_offset = disk_offset;
    s.epoch = epoch;
    s.page_bytes = page_bytes;
    s.state_flags = (s.state_flags & (FLAG_RESIDENT_IN_CACHE |
                                      FLAG_DIRTY_UNFLUSHED |
                                      FLAG_QUARANTINED_BAD |
                                      FLAG_INTEGRITY_VERIFIED)) |
                    flags | FLAG_SLOT_ACTIVE;
    if (s.lease_count > 0) s.state_flags |= FLAG_LEASED_ACTIVE;
}

inline void ResidencyManager::evict_buffer_locked(PageSlot& s) noexcept {
    if (s.buf != nullptr) {
        free_aligned_page(s.buf);
        s.buf = nullptr;
    }
    if ((s.state_flags & FLAG_RESIDENT_IN_CACHE) != 0) {
        resident_bytes_ =
            (resident_bytes_ >= s.page_bytes)
                ? (resident_bytes_ - s.page_bytes)
                : 0;
        s.state_flags &= ~FLAG_RESIDENT_IN_CACHE;
    }
    s.state_flags &= ~FLAG_DIRTY_UNFLUSHED;
}

inline void ResidencyManager::update_peak_locked() noexcept {
    if (resident_bytes_ > peak_resident_bytes_) {
        peak_resident_bytes_ = resident_bytes_;
    }
}

inline bool ResidencyManager::evictable(const PageSlot& s) noexcept {
    return s.buf != nullptr && s.lease_count == 0 &&
           (s.state_flags & FLAG_RESIDENT_IN_CACHE) != 0 &&
           (s.state_flags & (FLAG_LEASED_ACTIVE | FLAG_IO_IN_FLIGHT | FLAG_DIRTY_UNFLUSHED)) == 0;
}

inline bool ResidencyManager::fault_in_page(
    uint64_t page_id, const FaultVerifyFn& fault_verify_fn) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = pages_.find(page_id);
    if (it == pages_.end()) return false;
    PageSlot& s = it->second;
    if ((s.state_flags & FLAG_QUARANTINED_BAD) != 0) return false;

    if ((s.state_flags & FLAG_RESIDENT_IN_CACHE) != 0 && s.buf != nullptr) {
        s.last_access_tick = ++clock_tick_;
        return true;
    }

    if (s.page_bytes > budget_bytes_) return false;

    // Evict clean, unleased pages in LRU order to make room.
    PageSlot* victim = nullptr;
    if (resident_bytes_ + s.page_bytes > budget_bytes_) {
        uint64_t reclaimable = 0;
        for (auto& kv : pages_) {
            const PageSlot& c = kv.second;
            if (evictable(c)) reclaimable += c.page_bytes;
        }
        if (resident_bytes_ - reclaimable + s.page_bytes > budget_bytes_) return false;
    }

    AlignedRamfPage* p = alloc_aligned_page();
    if (!p) return false;

    if (!fault_verify_fn(s.disk_offset, page_id, *p)) {
        free_aligned_page(p);
        return false;
    }

    while (resident_bytes_ + s.page_bytes > budget_bytes_) {
        victim = nullptr;
        for (auto& kv : pages_) {
            PageSlot& c = kv.second;
            if (evictable(c) && (!victim || c.last_access_tick < victim->last_access_tick))
                victim = &c;
        }
        if (!victim) {
            free_aligned_page(p);
            return false;
        }
        evict_buffer_locked(*victim);
    }

    s.buf = p;
    s.state_flags |= (FLAG_RESIDENT_IN_CACHE | FLAG_INTEGRITY_VERIFIED);
    s.last_access_tick = ++clock_tick_;
    resident_bytes_ += s.page_bytes;
    update_peak_locked();
    return true;
}

inline bool ResidencyManager::acquire_lease(uint64_t page_id,
                                            PageLease& out_lease) {
    out_lease.release();
    std::lock_guard<std::mutex> lock(mu_);
    auto it = pages_.find(page_id);
    if (it == pages_.end()) return false;
    PageSlot& s = it->second;
    if ((s.state_flags & (FLAG_QUARANTINED_BAD | FLAG_IO_IN_FLIGHT)) != 0)
        return false;
    if ((s.state_flags & FLAG_RESIDENT_IN_CACHE) == 0 || !s.buf) return false;

    ++s.lease_count;
    s.state_flags |= FLAG_LEASED_ACTIVE;
    s.last_access_tick = ++clock_tick_;
    out_lease = PageLease(this, page_id);
    return true;
}

inline void ResidencyManager::release_lease(uint64_t page_id) noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = pages_.find(page_id);
    if (it == pages_.end()) return;
    PageSlot& s = it->second;
    if (s.lease_count > 0) {
        --s.lease_count;
        if (s.lease_count == 0) s.state_flags &= ~FLAG_LEASED_ACTIVE;
    }
}

inline bool ResidencyManager::reclaim_bytes(
    uint64_t required_free_bytes, const FlushDirtyFn& flush_dirty,
    uint64_t* out_evicted_count) {
    std::lock_guard<std::mutex> lock(mu_);
    uint64_t evicted = 0;
    const uint64_t target =
        (required_free_bytes >= budget_bytes_)
            ? 0ULL
            : (budget_bytes_ - required_free_bytes);

    while (resident_bytes_ > target) {
        PageSlot* victim = nullptr;
        for (auto& kv : pages_) {
            PageSlot& s = kv.second;
            if ((s.state_flags & FLAG_RESIDENT_IN_CACHE) == 0 || !s.buf)
                continue;
            if (s.lease_count > 0 ||
                (s.state_flags & FLAG_LEASED_ACTIVE) != 0)
                continue;
            if ((s.state_flags & FLAG_IO_IN_FLIGHT) != 0) continue;
            if (!victim || s.last_access_tick < victim->last_access_tick)
                victim = &s;
        }
        if (!victim) {
            if (out_evicted_count) *out_evicted_count = evicted;
            return (resident_bytes_ <= target);
        }
        if ((victim->state_flags & FLAG_DIRTY_UNFLUSHED) != 0) {
            if (!flush_dirty || !flush_dirty(victim->disk_offset, *victim->buf)) {
                victim->state_flags |= FLAG_QUARANTINED_BAD;
                if (out_evicted_count) *out_evicted_count = evicted;
                return false;
            }
            victim->state_flags &= ~FLAG_DIRTY_UNFLUSHED;
        }
        evict_buffer_locked(*victim);
        ++evicted;
    }
    if (out_evicted_count) *out_evicted_count = evicted;
    return true;
}

inline uint64_t ResidencyManager::resident_bytes() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    return resident_bytes_;
}

inline uint64_t ResidencyManager::peak_resident_bytes() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    return peak_resident_bytes_;
}

inline bool ResidencyManager::any_active_leases() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& kv : pages_) {
        if (kv.second.lease_count > 0) return true;
    }
    return false;
}

//------------------------------------------------------------------------------
// Aligned page (defined first so PAGE_STRIDE can reference sizeof)
//------------------------------------------------------------------------------

struct alignas(64) AlignedRamfPage {
    uint64_t  magic;         // RAMF_MAGIC_VAL
    uint32_t  version_major; // 1
    uint32_t  version_minor; // 0
    uint64_t  page_id;       // sector id this page belongs to
    uint64_t  epoch;         // metadata epoch or content hash
    uint32_t  flags;         // page flags
    uint32_t  record_count;  // number of logical records in payload
    uint32_t  payload_bytes; // valid bytes in body[]
    uint8_t   integrity_tag[RAMF_TAG_SZ]{};
    uint8_t   body[RAMF_BODY_SZ]{};  // payload fits in remaining sector space
};

static_assert(sizeof(AlignedRamfPage) == SECTOR_BYTES, "AlignedRamfPage must equal one sector");

// Stride between consecutive sectors on disk: no overlap between adjacent pages.
static constexpr size_t PAGE_STRIDE = sizeof(AlignedRamfPage);

//------------------------------------------------------------------------------
// SHA-256 based 256-bit integrity tag
//------------------------------------------------------------------------------

namespace detail {

inline uint32_t rotr32(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32 - n));
}

inline uint32_t load_be32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) <<  8) |
           (static_cast<uint32_t>(p[3]));
}

inline void store_be32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >>  8);
    p[3] = static_cast<uint8_t>(v);
}

class Sha256 {
public:
    Sha256() noexcept { init(); }

    void update(const void* data, size_t len) noexcept {
        const uint8_t* src = static_cast<const uint8_t*>(data);
        while (len > 0) {
            const size_t space = 64 - buflen_;
            const size_t take = (len < space) ? len : space;
            std::memcpy(buf_ + buflen_, src, take);
            buflen_ += take;
            src += take;
            len -= take;
            total_ += take;
            if (buflen_ == 64) {
                transform(buf_);
                buflen_ = 0;
            }
        }
    }

    void finalize(uint8_t hash[32]) noexcept {
        const uint64_t total_bits = total_ * 8ULL;

        // Append 0x80 then zero-pad until length % 64 == 56, then append
        // the 64-bit big-endian bit length.
        uint8_t pad[128];
        size_t pad_len = 0;
        pad[pad_len++] = 0x80;
        while ((buflen_ + pad_len) % 64 != 56) {
            pad[pad_len++] = 0x00;
        }
        for (int i = 7; i >= 0; --i) {
            pad[pad_len++] = static_cast<uint8_t>(total_bits >> (i * 8));
        }

        update(pad, pad_len);

        // Output digest, big-endian.
        for (int i = 0; i < 8; ++i) {
            store_be32(hash + i * 4, h_[i]);
        }
    }

private:
    void init() noexcept {
        h_[0] = 0x6a09e667u; h_[1] = 0xbb67ae85u; h_[2] = 0x3c6ef372u; h_[3] = 0xa54ff53au;
        h_[4] = 0x510e527fu; h_[5] = 0x9b05688cu; h_[6] = 0x1f83d9abu; h_[7] = 0x5be0cd19u;
        buflen_ = 0;
        total_  = 0;
    }

    static constexpr uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
        0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
        0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
        0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
        0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
        0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };

    void transform(const uint8_t block[64]) noexcept {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = load_be32(block + i * 4);
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
        uint32_t e = h_[4], f = h_[5], g = h_[6], hh = h_[7];

        for (int i = 0; i < 64; ++i) {
            const uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = hh + S1 + ch + k[i] + w[i];
            const uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = S0 + maj;

            hh = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d;
        h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += hh;
    }

    uint32_t h_[8];
    uint8_t  buf_[64];
    size_t   buflen_;
    uint64_t total_;
};

} // namespace detail

// compute_256_tag: SHA-256 over [data, len) followed by [extra, extra_len).
// Writes the 32-byte digest to out.
inline void compute_256_tag(const void* data, size_t len,
                            const void* extra, size_t extra_len,
                            uint8_t out[32]) noexcept {
    detail::Sha256 sha;
    if (data && len > 0) sha.update(data, len);
    if (extra && extra_len > 0) sha.update(extra, extra_len);
    sha.finalize(out);
}

//------------------------------------------------------------------------------
// Aligned page allocation (respects alignas(64) on AlignedRamfPage)
//------------------------------------------------------------------------------

inline AlignedRamfPage* alloc_aligned_page() noexcept {
    // new honors alignas since C++17.
    return new AlignedRamfPage();
}

inline void free_aligned_page(AlignedRamfPage* pg) noexcept {
    delete pg;
}

//------------------------------------------------------------------------------
// File-backed sector store
//------------------------------------------------------------------------------

class AlignedRamfSectorStore {
public:
    enum class IoStatus { Ok, Error, NotFound };

    explicit AlignedRamfSectorStore(std::string path)
        : path_(std::move(path)), file_(nullptr) {}

    ~AlignedRamfSectorStore() {
        if (file_) {
            std::fclose(file_);
            file_ = nullptr;
        }
    }

    AlignedRamfSectorStore(const AlignedRamfSectorStore&) = delete;
    AlignedRamfSectorStore& operator=(const AlignedRamfSectorStore&) = delete;

    // Open (creating if necessary) the backing file. Must be called before any
    // I/O. Returns IoStatus::Ok on success.
    IoStatus open() {
        if (file_) return IoStatus::Ok;

#ifdef _MSC_VER
        errno_t err = ::fopen_s(&file_, path_.c_str(), "r+b");
        if (err != 0 || !file_) {
            err = ::fopen_s(&file_, path_.c_str(), "w+b");
        }
#else
        file_ = std::fopen(path_.c_str(), "r+b");
        if (!file_) {
            file_ = std::fopen(path_.c_str(), "w+b");
        }
#endif
        return file_ ? IoStatus::Ok : IoStatus::Error;
    }

    // Write a full page at the given byte offset.
    IoStatus write_page(uint64_t byte_offset, const AlignedRamfPage& page) {
        if (!file_) {
            const auto st = open();
            if (st != IoStatus::Ok) return st;
        }

        if (!seek(byte_offset)) {
            return IoStatus::Error;
        }
        const size_t written = std::fwrite(&page, sizeof(AlignedRamfPage), 1, file_);
        return (written == 1) ? IoStatus::Ok : IoStatus::Error;
    }

    // Read a page at the given byte offset and verify magic + page_id match
    // the expected sector_id. Returns IoStatus::NotFound when the offset is
    // past end-of-file (treat as an empty/uninitialized sector).
    IoStatus read_verified_page(uint64_t byte_offset, uint64_t sector_id,
                                AlignedRamfPage& out) {
        if (!file_) {
            const auto st = open();
            if (st != IoStatus::Ok) return st;
        }

        if (!seek(byte_offset)) {
            return IoStatus::Error;
        }
        const size_t read = std::fread(&out, sizeof(AlignedRamfPage), 1, file_);
        if (read != 1) {
            return IoStatus::NotFound;
        }
        if (out.magic != RAMF_MAGIC_VAL) {
            return IoStatus::NotFound;
        }
        if (out.page_id != sector_id) {
            return IoStatus::NotFound;
        }
        return IoStatus::Ok;
    }

    // Flush OS buffers to disk for durability.
    IoStatus flush_durable() {
        if (!file_) return IoStatus::Ok;
        if (std::fflush(file_) != 0) return IoStatus::Error;

#ifdef _MSC_VER
        if (_commit(_fileno(file_)) != 0) return IoStatus::Error;
#else
        // MinGW: fflush is sufficient for the test harness.
        (void)0;
#endif
        return IoStatus::Ok;
    }

    bool is_open() const noexcept { return file_ != nullptr; }

    // Close the file handle.
    void close() noexcept {
        if (file_) {
            std::fclose(file_);
            file_ = nullptr;
        }
    }

private:
    bool seek(uint64_t byte_offset) noexcept {
#ifdef _WIN32
        return _fseeki64(file_, static_cast<long long>(byte_offset), SEEK_SET) == 0;
#else
        return fseeko(file_, static_cast<off_t>(byte_offset), SEEK_SET) == 0;
#endif
    }

    std::string path_;
    FILE*       file_;
};

// A full 4 KiB payload does not fit in one sector body, so each data block
// occupies two consecutive sectors starting at first_sector.
static constexpr uint64_t DATA_BLOCK_SECTORS = 2ULL;

inline bool write_data_block(AlignedRamfSectorStore& store, uint64_t first_sector,
                             uint64_t tag, const uint8_t* data, size_t len) {
    if (len > SECTOR_BYTES) return false;
    AlignedRamfPage* pg = alloc_aligned_page();
    if (!pg) return false;
    uint8_t digest[RAMF_TAG_SZ]{};
    compute_256_tag(data, len, nullptr, 0, digest);
    bool ok = true;
    for (uint64_t i = 0; ok && i < DATA_BLOCK_SECTORS; ++i) {
        const size_t off = static_cast<size_t>(i) * RAMF_BODY_SZ;
        size_t n = len > off ? len - off : 0;
        if (n > RAMF_BODY_SZ) n = RAMF_BODY_SZ;
        std::memset(pg, 0, sizeof(*pg));
        pg->magic         = RAMF_MAGIC_VAL;
        pg->version_major = 1u;
        pg->page_id       = first_sector + i;
        pg->epoch         = tag;
        pg->record_count  = 1u;
        pg->payload_bytes = static_cast<uint32_t>(n);
        std::memcpy(pg->integrity_tag, digest, RAMF_TAG_SZ);
        if (n) std::memcpy(pg->body, data + off, n);
        ok = store.write_page(pg->page_id * PAGE_STRIDE, *pg) ==
             AlignedRamfSectorStore::IoStatus::Ok;
    }
    free_aligned_page(pg);
    return ok;
}

inline bool read_data_block(AlignedRamfSectorStore& store, uint64_t first_sector,
                            uint64_t tag, uint8_t* out, size_t len) {
    if (len > SECTOR_BYTES) return false;
    AlignedRamfPage* pg = alloc_aligned_page();
    if (!pg) return false;
    uint8_t stored[RAMF_TAG_SZ]{};
    bool ok = true;
    for (uint64_t i = 0; ok && i < DATA_BLOCK_SECTORS; ++i) {
        const uint64_t sector = first_sector + i;
        const size_t off = static_cast<size_t>(i) * RAMF_BODY_SZ;
        size_t n = len > off ? len - off : 0;
        if (n > RAMF_BODY_SZ) n = RAMF_BODY_SZ;
        ok = store.read_verified_page(sector * PAGE_STRIDE, sector, *pg) ==
                 AlignedRamfSectorStore::IoStatus::Ok &&
             pg->epoch == tag && pg->payload_bytes == n;
        if (!ok) break;
        if (i == 0) std::memcpy(stored, pg->integrity_tag, RAMF_TAG_SZ);
        else ok = std::memcmp(stored, pg->integrity_tag, RAMF_TAG_SZ) == 0;
        if (n) std::memcpy(out + off, pg->body, n);
    }
    free_aligned_page(pg);
    if (!ok) return false;
    uint8_t digest[RAMF_TAG_SZ]{};
    compute_256_tag(out, len, nullptr, 0, digest);
    return std::memcmp(stored, digest, RAMF_TAG_SZ) == 0;
}

} // namespace genesis::ramf
