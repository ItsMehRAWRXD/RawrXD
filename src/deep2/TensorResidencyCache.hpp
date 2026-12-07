#ifndef TENSOR_RESIDENCY_CACHE_HPP
#define TENSOR_RESIDENCY_CACHE_HPP
// ============================================================================
// TensorResidencyCache.hpp  —  hotpatch #5
// ----------------------------------------------------------------------------
// Keeps a bounded set of tensor mappings hot. Instead of open/mmap/close/munmap
// per slingshot(), we maintain one descriptor per shard and a small LRU cache
// of active mappings. Memory stays bounded: only MAX_ACTIVE tensors resident.
//
// Design:
//   - One fd/handle per shard (never repeatedly open/close).
//   - LRU eviction when cache is full.
//   - Reference counting so concurrent users don't evict each other.
//   - Page-aware: adjacent tensors may share a mapping.
//
// Header-only, C++17, cross-OS. No #pragma once. No global state.
// ============================================================================
#include <cstdint>
#include <string>
#include <limits>
#include <string_view>
#include <vector>
#include <unordered_map>
#include <list>
#include <mutex>
#include <memory>
#include <optional>
#include <functional>
#include <algorithm>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
#else
  #include <fcntl.h>
  #include <unistd.h>
  #include <sys/mman.h>
  #include <sys/stat.h>
#endif

namespace gguf_shard_cache {

// ============================================================================
// ShardHandle — one fd/handle per shard, kept open for the lifetime.
// ============================================================================
struct ShardHandle {
    std::string path;
    uint64_t    size = 0;
#if defined(_WIN32)
    HANDLE h = INVALID_HANDLE_VALUE;
#else
    int fd = -1;
#endif

    bool is_open() const noexcept {
#if defined(_WIN32)
        return h != INVALID_HANDLE_VALUE;
#else
        return fd >= 0;
#endif
    }

    bool open(const std::string& p) {
        if (is_open()) return path == p;
        path = p;
#if defined(_WIN32)
        h = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER sz;
        if (!GetFileSizeEx(h, &sz)) { close(); return false; }
        size = (uint64_t)sz.QuadPart;
#else
        fd = ::open(path.c_str(), O_RDONLY);
        if (fd < 0) return false;
        struct stat st;
        if (::fstat(fd, &st) != 0) { close(); return false; }
        size = (uint64_t)st.st_size;
#endif
        return true;
    }

    void close() {
#if defined(_WIN32)
        if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); h = INVALID_HANDLE_VALUE; }
#else
        if (fd >= 0) { ::close(fd); fd = -1; }
#endif
    }

    ~ShardHandle() { close(); }
    ShardHandle() = default;
    ShardHandle(const ShardHandle&) = delete;
    ShardHandle& operator=(const ShardHandle&) = delete;
    ShardHandle(ShardHandle&& o) noexcept {
#if defined(_WIN32)
        h = o.h; o.h = INVALID_HANDLE_VALUE;
#else
        fd = o.fd; o.fd = -1;
#endif
        path = std::move(o.path); size = o.size;
    }
};

struct MappingKey {
    uint32_t shard = 0;
    uint64_t aligned_offset = 0;
    uint64_t map_length = 0;
    uint64_t tensor_offset = 0;

    bool operator==(const MappingKey& other) const noexcept {
        return shard == other.shard && aligned_offset == other.aligned_offset &&
               map_length == other.map_length && tensor_offset == other.tensor_offset;
    }
};

// ============================================================================
// Mapping — one mmap/MapView per tensor (or group of adjacent tensors).
// ============================================================================
struct Mapping {
    void*    base = nullptr;   // page-aligned mapping base
    uint64_t map_len = 0;      // total mapped bytes
    void*    data = nullptr;   // user pointer = base + delta
    uint64_t tensor_offset = 0;
    uint64_t tensor_bytes = 0;
    uint32_t shard = 0;
    uint32_t refcount = 0;
    uint64_t allocation_id = 0;
    uint64_t generation = 0;
    uint64_t last_use = 0;
    std::list<MappingKey>::iterator lru_it;
};

// ============================================================================
// TensorResidencyCache — bounded LRU cache of mappings.
// ============================================================================
class TensorResidencyCache {
public:
    static constexpr uint32_t MAX_ACTIVE = 8;

    struct Config {
        uint32_t max_active = MAX_ACTIVE;
        uint64_t page_size = 4096;
        // Hard resident mapping budget. Zero preserves the historical
        // max_active-only behavior. Pinned mappings are never evicted to make
        // room; acquisition fails closed when the budget cannot be met.
        uint64_t max_resident_bytes = 0;
    };

    struct Diagnostics {
        uint64_t acquisitions = 0;
        uint64_t cache_hits = 0;
        uint64_t cache_misses = 0;
        uint64_t map_failures = 0;
        uint64_t budget_rejections = 0;
        uint64_t external_reservations = 0;
        uint64_t external_releases = 0;
        uint64_t external_token_release_rejections = 0;
        uint64_t resets = 0;
        uint64_t reset_rejections = 0;
        uint64_t external_reservations_active = 0;
        uint64_t external_reservations_high_water = 0;
        uint64_t resident_high_water_bytes = 0;
        uint64_t pinned_pressure_rejections = 0;
        uint64_t shard_registrations = 0;
        uint64_t shard_registration_idempotent = 0;
        uint64_t shard_replacement_rejections = 0;
        uint64_t shard_unregistrations = 0;
        uint64_t shard_unregister_rejections = 0;
        uint64_t releases = 0;
        uint64_t invalid_releases = 0;
        uint64_t underflow_releases = 0;
        uint64_t evictions = 0;
        uint64_t stale_lru_entries = 0;
        uint64_t accounting_errors = 0;
        uint64_t unmaps = 0;
    };

    TensorResidencyCache() : TensorResidencyCache(Config{}) {}

    explicit TensorResidencyCache(Config cfg) : cfg_(cfg), tick_(0) {
#if !defined(_WIN32)
        // Bit-mask alignment requires a non-zero power-of-two page size.
        // Recover invalid caller configuration to the host page size instead
        // of producing wrapped offsets or undefined admission behavior.
        if (cfg_.page_size == 0 || (cfg_.page_size & (cfg_.page_size - 1)) != 0) {
            const long host_page = ::sysconf(_SC_PAGESIZE);
            cfg_.page_size = host_page > 0 ? static_cast<uint64_t>(host_page) : 4096u;
        }
#endif
#if defined(_WIN32)
        // MapViewOfFile requires alignment to the system allocation granularity
        // (typically 64 KiB), not the 4 KiB page size. Using page_size for
        // alignment on Windows can cause MapViewOfFile to fail with
        // ERROR_INVALID_PARAMETER even when the requested range is valid.
        SYSTEM_INFO si;
        GetNativeSystemInfo(&si);
        cfg_.page_size = (uint64_t)si.dwAllocationGranularity;
#endif
    }

    ~TensorResidencyCache() { clear(); }

    // Register a shard path. Must be called before any acquire on that shard.
    bool register_shard(uint32_t idx, const std::string& path) {
        if (path.empty()) return false;
        std::lock_guard<std::mutex> lk(m_);
        if (idx >= shards_.size()) shards_.resize(static_cast<size_t>(idx) + 1);
        // Registration is idempotent for the same path and cannot silently
        // replace an open shard underneath mappings created from its handle.
        if (shards_[idx].is_open()) {
            if (shards_[idx].path == path) {
                ++diagnostics_.shard_registration_idempotent;
                return true;
            }
            ++diagnostics_.shard_replacement_rejections;
            return false;
        }
        const bool opened = shards_[idx].open(path);
        if (opened) ++diagnostics_.shard_registrations;
        return opened;
    }

    // Explicitly retire a shard descriptor. Any pinned mapping from the shard
    // makes this fail closed; unpinned mappings are unmapped before close.
    bool unregister_shard(uint32_t idx) {
        std::lock_guard<std::mutex> lk(m_);
        if (idx >= shards_.size() || !shards_[idx].is_open()) return false;

        for (const auto& entry : map_) {
            if (entry.first.shard == idx && entry.second.refcount != 0) {
                ++diagnostics_.shard_unregister_rejections;
                return false;
            }
        }

        for (auto it = map_.begin(); it != map_.end();) {
            if (it->first.shard != idx) {
                ++it;
                continue;
            }
            lru_.erase(it->second.lru_it);
            unmap(it->second);
            it = map_.erase(it);
        }
        shards_[idx].close();
        shards_[idx].path.clear();
        shards_[idx].size = 0;
        ++diagnostics_.shard_unregistrations;
        return true;
    }

    class MappingLease {
    public:
        MappingLease() = default;
        MappingLease(TensorResidencyCache* owner, Mapping* mapping)
            : owner_(owner), mapping_(mapping) {}
        ~MappingLease() { reset(); }
        MappingLease(const MappingLease&) = delete;
        MappingLease& operator=(const MappingLease&) = delete;
        MappingLease(MappingLease&& other) noexcept
            : owner_(other.owner_), mapping_(other.mapping_) {
            other.owner_ = nullptr;
            other.mapping_ = nullptr;
        }
        MappingLease& operator=(MappingLease&& other) noexcept {
            if (this != &other) {
                reset();
                owner_ = other.owner_;
                mapping_ = other.mapping_;
                other.owner_ = nullptr;
                other.mapping_ = nullptr;
            }
            return *this;
        }
        Mapping* get() const noexcept { return mapping_; }
        Mapping* operator->() const noexcept { return mapping_; }
        explicit operator bool() const noexcept { return mapping_ != nullptr; }
        void reset() {
            if (owner_ && mapping_) owner_->release(mapping_);
            owner_ = nullptr;
            mapping_ = nullptr;
        }
    private:
        TensorResidencyCache* owner_ = nullptr;
        Mapping* mapping_ = nullptr;
    };

    class ExternalReservationLease {
    public:
        ExternalReservationLease() = default;
        ExternalReservationLease(TensorResidencyCache* owner, uint64_t token, uint64_t bytes)
            : owner_(owner), token_(token), bytes_(bytes) {}
        ~ExternalReservationLease() { reset(); }
        ExternalReservationLease(const ExternalReservationLease&) = delete;
        ExternalReservationLease& operator=(const ExternalReservationLease&) = delete;
        ExternalReservationLease(ExternalReservationLease&& other) noexcept
            : owner_(other.owner_), token_(other.token_), bytes_(other.bytes_) {
            other.owner_ = nullptr;
            other.token_ = 0;
            other.bytes_ = 0;
        }
        ExternalReservationLease& operator=(ExternalReservationLease&& other) noexcept {
            if (this != &other) {
                reset();
                owner_ = other.owner_;
                token_ = other.token_;
                bytes_ = other.bytes_;
                other.owner_ = nullptr;
                other.token_ = 0;
                other.bytes_ = 0;
            }
            return *this;
        }
        uint64_t bytes() const noexcept { return bytes_; }
        explicit operator bool() const noexcept { return owner_ != nullptr && bytes_ != 0; }
        uint64_t token() const noexcept { return token_; }
        void reset() {
            if (owner_ && token_ && bytes_) owner_->release_external_token(token_);
            owner_ = nullptr;
            token_ = 0;
            bytes_ = 0;
        }
    private:
        TensorResidencyCache* owner_ = nullptr;
        uint64_t token_ = 0;
        uint64_t bytes_ = 0;
    };

    // Acquire a mapping for tensor [offset, offset+bytes) in shard.
    // Returns nullptr if the tensor cannot be mapped (out of cache slots,
    // shard not registered, or requested range outside shard file bounds).
    Mapping* acquire(uint32_t shard_idx, uint64_t offset, uint64_t bytes) {
        std::lock_guard<std::mutex> lk(m_);

        // Validate shard exists and is registered. A zero-length file can be
        // successfully opened, so descriptor state—not file size—is authoritative.
        if (shard_idx >= shards_.size() || !shards_[shard_idx].is_open()) {
            return nullptr;
        }
        if (bytes == 0) return nullptr;

        // Bounds check: requested range must be within shard file (no overflow)
        if (offset > shards_[shard_idx].size ||
            bytes > shards_[shard_idx].size - offset) {
            return nullptr;
        }

        // Page-align the request (allocation granularity on Windows, page size on Unix)
        uint64_t pgsz = cfg_.page_size;
        uint64_t aligned_off = offset & ~(pgsz - 1);
        uint64_t delta = offset - aligned_off;
        if (bytes > (std::numeric_limits<uint64_t>::max)() - delta) return nullptr;
        uint64_t map_len = bytes + delta;
#if defined(_WIN32)
        if (map_len > static_cast<uint64_t>((std::numeric_limits<SIZE_T>::max)())) return nullptr;
#else
        if (map_len > static_cast<uint64_t>((std::numeric_limits<size_t>::max)())) return nullptr;
#endif

        // Reuse any resident view at this aligned offset that covers the
        // request.  Multiple tensors can begin in the same allocation-granule
        // window with different lengths; a smaller pinned view must never be
        // unmapped just because a later tensor needs a larger view.
        for (auto it = map_.begin(); it != map_.end(); ++it) {
            if (it->first.shard != shard_idx || it->first.aligned_offset != aligned_off ||
                it->first.tensor_offset != offset || delta + bytes > it->second.map_len)
                continue;
            it->second.refcount++;
            it->second.last_use = ++tick_;
            ++diagnostics_.cache_hits;
            ++diagnostics_.acquisitions;
            lru_.splice(lru_.begin(), lru_, it->second.lru_it);
            return &it->second;
        }
        ++diagnostics_.cache_misses;
        // Enforce both the entry count and the optional byte budget before
        // creating a new mapping. The mapped length includes the alignment
        // delta, so this is the exact resident charge, not tensor_bytes alone.
        const auto over_budget = [&]() {
            if (cfg_.max_resident_bytes == 0) return false;
            const uint64_t resident = total_resident_bytes_locked();
            return resident > cfg_.max_resident_bytes ||
                   map_len > cfg_.max_resident_bytes - resident;
        };
        if (cfg_.max_resident_bytes != 0 &&
            over_budget()) {
            size_t attempts = map_.size();
            while (attempts-- > 0 &&
                   (map_.size() >= cfg_.max_active ||
                    over_budget())) {
                evict_lru();
            }
        } else {
            size_t attempts = map_.size();
            while (attempts-- > 0 && map_.size() >= cfg_.max_active) evict_lru();
        }
        if (map_.size() >= cfg_.max_active ||
            (cfg_.max_resident_bytes != 0 &&
             over_budget())) {
            ++diagnostics_.budget_rejections;
            bool any_unpinned = false;
            for (const auto& entry : map_) {
                if (entry.second.refcount == 0) {
                    any_unpinned = true;
                    break;
                }
            }
            if (!map_.empty() && !any_unpinned) ++diagnostics_.pinned_pressure_rejections;
            return nullptr;  // pinned entries or hard budget prevent admission
        }

        // Create new mapping
        Mapping m;
        m.shard = shard_idx;
        m.tensor_offset = offset;
        m.tensor_bytes = bytes;
        m.last_use = ++tick_;
        m.refcount = 1;
        m.allocation_id = ++next_allocation_id_;
        m.generation = generation_;

#if defined(_WIN32)
        HANDLE fh = shards_[shard_idx].h;
        DWORD hi = (DWORD)(aligned_off >> 32);
        DWORD lo = (DWORD)(aligned_off & 0xFFFFFFFFu);
        HANDLE fm = CreateFileMapping(fh, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (!fm) {
            ++diagnostics_.map_failures;
            return nullptr;
        }
        void* base = MapViewOfFile(fm, FILE_MAP_READ, hi, lo, (SIZE_T)map_len);
        CloseHandle(fm);
        if (!base) {
            ++diagnostics_.map_failures;
            return nullptr;
        }
        m.base = base;
        m.data = (char*)base + delta;
        m.map_len = map_len;
#else
        int fd = shards_[shard_idx].fd;
        void* base = ::mmap(nullptr, (size_t)map_len, PROT_READ, MAP_PRIVATE,
                            fd, (off_t)aligned_off);
        if (base == MAP_FAILED) {
            ++diagnostics_.map_failures;
            return nullptr;
        }
        m.base = base;
        m.data = (char*)base + delta;
        m.map_len = map_len;
#endif

        MappingKey key{shard_idx, aligned_off, map_len, offset};
        auto lru_it = lru_.insert(lru_.begin(), key);
        auto ins = map_.emplace(key, std::move(m));
        if (!ins.second) {
            unmap(ins.first->second);
            lru_.erase(lru_it);
            return nullptr;
        }
        resident_bytes_ += ins.first->second.map_len;
        ins.first->second.lru_it = lru_it;
        ++diagnostics_.acquisitions;
        diagnostics_.resident_high_water_bytes =
            (std::max)(diagnostics_.resident_high_water_bytes, total_resident_bytes_locked());
        return &ins.first->second;
    }

    MappingLease acquire_lease(uint32_t shard_idx, uint64_t offset, uint64_t bytes) {
        return MappingLease(this, acquire(shard_idx, offset, bytes));
    }

    // Release a mapping (decrement refcount). If refcount hits 0, the mapping
    // becomes eligible for LRU eviction, but is NOT immediately unmapped.
    void release(Mapping* m) {
        if (!m) return;
        std::lock_guard<std::mutex> lk(m_);
        auto it = std::find_if(map_.begin(), map_.end(),
            [m](const auto& entry) { return &entry.second == m; });
        if (it == map_.end() || it->second.generation != generation_) {
            ++diagnostics_.invalid_releases;
            return;
        }
        ++diagnostics_.releases;
        if (it->second.refcount == 0) {
            ++diagnostics_.underflow_releases;
            return;
        }
        --it->second.refcount;
    }

    // Force unmap everything.
    void clear() {
        std::lock_guard<std::mutex> lk(m_);
        for (auto& kv : map_) {
            unmap(kv.second);
        }
        map_.clear();
        lru_.clear();
        ++generation_;
        if (generation_ == 0) generation_ = 1;
        tick_ = 0;
    }

    size_t resident_count() const {
        std::lock_guard<std::mutex> lk(m_);
        return map_.size();
    }

    uint64_t resident_bytes() const {
        std::lock_guard<std::mutex> lk(m_);
        return total_resident_bytes_locked();
    }

    // Charge a bounded non-mapped buffer (for example, browser evidence
    // retained by HEXMag) against the same hard residency budget used by
    // tensor mappings.  A zero budget intentionally rejects external
    // charges: callers must opt into a finite REAP budget before retaining
    // data.  The caller must release exactly the amount it reserved.
    bool reserve_external(uint64_t bytes) {
        if (bytes == 0) return false;
        std::lock_guard<std::mutex> lk(m_);
        if (cfg_.max_resident_bytes == 0) return false;
        if (bytes > cfg_.max_resident_bytes) {
            ++diagnostics_.budget_rejections;
            return false;
        }
        auto fits = [&]() {
            const uint64_t resident = total_resident_bytes_locked();
            return resident <= cfg_.max_resident_bytes - bytes;
        };
        size_t attempts = map_.size();
        while (!fits() && attempts-- > 0) {
            if (!evict_lru()) break;
        }
        if (!fits()) {
            ++diagnostics_.budget_rejections;
            return false;
        }
        external_resident_bytes_ += bytes;
        ++diagnostics_.external_reservations;
        ++diagnostics_.external_reservations_active;
        diagnostics_.external_reservations_high_water =
            (std::max)(diagnostics_.external_reservations_high_water,
                       diagnostics_.external_reservations_active);
        diagnostics_.resident_high_water_bytes =
            (std::max)(diagnostics_.resident_high_water_bytes, total_resident_bytes_locked());
        return true;
    }

    ExternalReservationLease reserve_external_lease(uint64_t bytes) {
        if (!reserve_external(bytes)) return ExternalReservationLease{};
        std::lock_guard<std::mutex> lk(m_);
        if (next_external_token_ == (std::numeric_limits<uint64_t>::max)()) {
            external_resident_bytes_ -= bytes;
            --diagnostics_.external_reservations_active;
            ++diagnostics_.accounting_errors;
            return ExternalReservationLease{};
        }
        const uint64_t token = ++next_external_token_;
        try {
            external_tokens_.emplace(token, bytes);
        } catch (...) {
            external_resident_bytes_ -= bytes;
            --diagnostics_.external_reservations_active;
            ++diagnostics_.accounting_errors;
            return ExternalReservationLease{};
        }
        return ExternalReservationLease(this, token, bytes);
    }

    bool release_external_token(uint64_t token) {
        if (!token) return false;
        std::lock_guard<std::mutex> lk(m_);
        auto it = external_tokens_.find(token);
        if (it == external_tokens_.end()) {
            ++diagnostics_.external_token_release_rejections;
            return false;
        }
        const uint64_t bytes = it->second;
        if (bytes > external_resident_bytes_) {
            ++diagnostics_.accounting_errors;
            return false;
        }
        external_resident_bytes_ -= bytes;
        external_tokens_.erase(it);
        ++diagnostics_.external_releases;
        if (diagnostics_.external_reservations_active != 0)
            --diagnostics_.external_reservations_active;
        else
            ++diagnostics_.accounting_errors;
        return true;
    }

    bool release_external(uint64_t bytes) {
        if (bytes == 0) return false;
        std::lock_guard<std::mutex> lk(m_);
        // Token-owned reservations must be released by their exact token;
        // legacy byte-count release cannot consume another owner's budget.
        if (!external_tokens_.empty()) {
            ++diagnostics_.external_token_release_rejections;
            return false;
        }
        // Reject accounting underflow instead of silently erasing every
        // outstanding external reservation.
        if (bytes > external_resident_bytes_) return false;
        external_resident_bytes_ -= bytes;
        ++diagnostics_.external_releases;
        if (diagnostics_.external_reservations_active != 0)
            --diagnostics_.external_reservations_active;
        else
            ++diagnostics_.accounting_errors;
        return true;
    }

    uint64_t external_resident_bytes() const {
        std::lock_guard<std::mutex> lk(m_);
        return external_resident_bytes_;
    }

    uint64_t resident_budget_bytes() const {
        std::lock_guard<std::mutex> lk(m_);
        return cfg_.max_resident_bytes;
    }

    size_t open_shard_count() const {
        std::lock_guard<std::mutex> lk(m_);
        return static_cast<size_t>(std::count_if(
            shards_.begin(), shards_.end(),
            [](const ShardHandle& shard) { return shard.is_open(); }));
    }

    double cache_hit_ratio() const {
        std::lock_guard<std::mutex> lk(m_);
        const uint64_t total = diagnostics_.cache_hits + diagnostics_.cache_misses;
        return total == 0 ? 0.0 :
            static_cast<double>(diagnostics_.cache_hits) / static_cast<double>(total);
    }

    uint64_t generation() const {
        std::lock_guard<std::mutex> lk(m_);
        return generation_;
    }

    size_t pinned_count() const {
        std::lock_guard<std::mutex> lk(m_);
        return static_cast<size_t>(std::count_if(
            map_.begin(), map_.end(),
            [](const auto& entry) { return entry.second.refcount != 0; }));
    }

    bool reset_if_idle() {
        std::lock_guard<std::mutex> lk(m_);
        if (external_resident_bytes_ != 0 || !external_tokens_.empty()) {
            ++diagnostics_.reset_rejections;
            return false;
        }
        for (const auto& entry : map_) {
            if (entry.second.refcount != 0) {
                ++diagnostics_.reset_rejections;
                return false;
            }
        }
        for (auto& kv : map_) unmap(kv.second);
        map_.clear();
        lru_.clear();
        for (auto& shard : shards_) shard.close();
        shards_.clear();
        resident_bytes_ = 0;
        tick_ = 0;
        ++generation_;
        if (generation_ == 0) generation_ = 1;
        ++diagnostics_.resets;
        return true;
    }

    Diagnostics diagnostics() const {
        std::lock_guard<std::mutex> lk(m_);
        return diagnostics_;
    }

private:
    Config cfg_;
    std::vector<ShardHandle> shards_;
    std::list<MappingKey> lru_;
    mutable std::mutex m_;
    uint64_t tick_;
    uint64_t resident_bytes_ = 0;
    uint64_t external_resident_bytes_ = 0;
    uint64_t next_allocation_id_ = 0;
    uint64_t next_external_token_ = 0;
    uint64_t generation_ = 1;
    std::unordered_map<uint64_t, uint64_t> external_tokens_;
    Diagnostics diagnostics_{};

    uint64_t total_resident_bytes_locked() const {
        if (external_resident_bytes_ >
            (std::numeric_limits<uint64_t>::max)() - resident_bytes_) {
            return (std::numeric_limits<uint64_t>::max)();
        }
        return resident_bytes_ + external_resident_bytes_;
    }

    struct PairHash {
        size_t operator()(const MappingKey& key) const noexcept {
            size_t h = std::hash<uint64_t>{}((static_cast<uint64_t>(key.shard) << 32) ^ key.aligned_offset);
            h ^= std::hash<uint64_t>{}(key.map_length) + static_cast<size_t>(0x9e3779b97f4a7c15ull) +
                 (h << 6) + (h >> 2);
            h ^= std::hash<uint64_t>{}(key.tensor_offset) + static_cast<size_t>(0x517cc1b727220a95ull) +
                 (h << 6) + (h >> 2);
            return h;
        }
    };

    std::unordered_map<MappingKey, Mapping, PairHash> map_;
    void unmap(Mapping& m) {
        if (!m.base) return;
 #if defined(_WIN32)
        UnmapViewOfFile(m.base);
#else
        ::munmap(m.base, (size_t)m.map_len);
#endif
        if (m.map_len <= resident_bytes_) {
            resident_bytes_ -= m.map_len;
        } else {
            resident_bytes_ = 0;
            ++diagnostics_.accounting_errors;
        }
        m.base = nullptr;
        m.data = nullptr;
        m.map_len = 0;
        ++diagnostics_.unmaps;
    }

    // Evict the least recently used mapping. Returns true if an entry was
    // evicted, false if no entry could be evicted (all pinned or empty).
    bool evict_lru() {
        // Walk from least-recently-used toward most-recently-used, skipping
        // pinned entries. A pinned LRU entry must not prevent eviction of a
        // different, unpinned mapping elsewhere in the cache.
        for (auto lruIt = lru_.end(); lruIt != lru_.begin();) {
            --lruIt;
            auto mapIt = map_.find(*lruIt);
            if (mapIt == map_.end()) {
                lruIt = lru_.erase(lruIt);
                ++diagnostics_.stale_lru_entries;
                return true;
            }
            if (mapIt->second.refcount != 0) continue;
            unmap(mapIt->second);
            ++diagnostics_.evictions;
            map_.erase(mapIt);
            lru_.erase(lruIt);
            return true;
        }
        return false;
    }
};

} // namespace gguf_shard_cache

#endif // TENSOR_RESIDENCY_CACHE_HPP
