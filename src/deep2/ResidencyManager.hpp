// ============================================================================
// VAL-051.7 — ResidencyManager
// Centralized bounded-window tensor residency with LRU eviction.
// ============================================================================

#ifndef RESIDENCY_MANAGER_HPP
#define RESIDENCY_MANAGER_HPP

#include <cstdint>
#include <cstdio>
#include <cstddef>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <utility>
#include <memory>
#include <mutex>
#include <functional>
#include <future>
#include <fstream>
#include <exception>
#include <chrono>
#include <algorithm>
#include <optional>
#include <atomic>

namespace Deep2 {

// Forward declarations
class ResidencyManager;
class DeferredResidencyCallbacks;
struct ResidencyLifetime {
    std::recursive_mutex mutex;
    std::atomic<bool> alive{true};
};

// ============================================================================
// ResidencyLease — RAII wrapper for tensor residency
// ============================================================================
class ResidencyLease {
public:
    ResidencyLease() = default;
    ResidencyLease(ResidencyManager* mgr, std::string name,
                   void* data, size_t bytes, uint64_t generation) noexcept;
    ~ResidencyLease();

    // Move-only
    ResidencyLease(ResidencyLease&& other) noexcept;
    ResidencyLease& operator=(ResidencyLease&& other) noexcept;
    ResidencyLease(const ResidencyLease&) = delete;
    ResidencyLease& operator=(const ResidencyLease&) = delete;

    bool valid() const { return mgr_ && data_ && lifetime_ && lifetime_->alive.load(); }
    void* data() const { return valid() ? data_ : nullptr; }
    size_t bytes() const { return bytes_; }
    uint64_t generation() const { return generation_; }
    const std::string& name() const { return name_; }

    void release();

private:
    ResidencyManager* mgr_ = nullptr;
    std::shared_ptr<ResidencyLifetime> lifetime_;
    std::string name_;
    void* data_ = nullptr;
    size_t bytes_ = 0;
    uint64_t generation_ = 0;
};

// ============================================================================
// Residency Configuration
// ============================================================================
struct ResidencyConfig {
    // Maximum resident bytes at any time (excluding alignment overhead)
    size_t maxResidentBytes = 512ULL * 1024 * 1024;  // 512 MB default

    // Page alignment (platform-specific, usually 4096 or 65536)
    size_t pageAlignment = 4096;

    // Mapping granularity — minimum bytes to map at once
    size_t mapGranularity = 65536;

    // Policy for tensors larger than maxResidentBytes
    enum class OversizePolicy {
        Fail = 0,           // Reject oversize tensors
        DedicatedWindow = 1 // Map in dedicated oversized window
    };
    OversizePolicy oversizePolicy = OversizePolicy::DedicatedWindow;

    // Whether to track per-tensor statistics
    bool trackPerTensorStats = true;

    // Whether to validate source bytes on every remap
    bool validateOnRemap = true;
};

// ============================================================================
// Tensor Residency State
// ============================================================================
enum class TensorResidencyState : uint8_t {
    Cold = 0,          // NVMe only, not mapped
    Loading = 1,       // NVMe -> RAM in progress
    Warm = 2,          // RAM resident, not in use
    Uploading = 3,     // RAM -> VRAM in progress
    Hot = 4,           // VRAM resident
    Computing = 5,     // actively referenced by kernel
    EvictPending = 6,  // compute complete, eligible for eviction
    Failed = 7
};

// ============================================================================
// Resident Tensor Entry
// ============================================================================
struct ResidentTensor {
    std::string name;
    void* data = nullptr;           // Pointer to resident bytes
    size_t tensorOffset = 0;        // Offset within GGUF file
    size_t tensorBytes = 0;         // Actual tensor byte size
    size_t mappedBytes = 0;         // Mapped bytes (aligned)
    size_t mappedOffset = 0;        // Page-aligned mapped offset
    uint64_t generation = 0;        // Incremented on every eviction/remap
    uint64_t lastUseSequence = 0;   // For LRU
    size_t leaseCount = 0;          // Active leases
    TensorResidencyState state = TensorResidencyState::Cold;

    // Source validation
    std::vector<uint8_t> sourceChecksum;  // Optional: SHA-256 or CRC
};

// ============================================================================
// ResidencyManager
// Centralized owner of all tensor mapping/remapping/eviction.
// ============================================================================
class ResidencyManager {
public:
    // ── Lifecycle ────────────────────────────────────────────────────
    ResidencyManager() = default;
    ~ResidencyManager();

    // Non-copyable, non-movable
    ResidencyManager(const ResidencyManager&) = delete;
    ResidencyManager& operator=(const ResidencyManager&) = delete;

    // Initialize with configuration
    bool Initialize(const ResidencyConfig& config);

    // Shutdown: joins asynchronous workers before releasing mappings.
    // Outstanding caller-owned leases block the operation without invalidation.
    void Shutdown();

    // Reset for new sequence (keeps config)
    void Reset();

    // ── Tensor Registration ──────────────────────────────────────────
    // Register a tensor's source metadata (from GGUF loader)
    bool RegisterTensor(const std::string& name,
                        size_t fileOffset,
                        size_t tensorBytes,
                        const void* sourceData,
                        uint32_t shardId = 0);
    // Retain a caller-owned immutable byte range across asynchronous remaps.
    bool RegisterOwnedTensor(const std::string& name, size_t fileOffset,
                             size_t tensorBytes, std::shared_ptr<const void> source,
                             uint32_t shardId = 0);

    // Register a file-backed tensor. The open read-only stream is retained
    // until shutdown; the caller must not modify its backing file.
    bool RegisterFileTensor(const std::string& name, const std::string& path,
                            size_t fileOffset, size_t tensorBytes, uint32_t shardId = 0);

    // Remove an unpinned descriptor and its resident allocation, if any.
    bool UnregisterTensor(const std::string& name);

    // ── Acquisition ──────────────────────────────────────────────────
    // Acquire a lease on a tensor. May trigger eviction/remap.
    // Returns true on success; caller receives data pointer + generation.
    bool AcquireTensor(const std::string& name,
                       void*& outData,
                       size_t& outBytes,
                       uint64_t& outGeneration);

    // Acquire a lease as RAII wrapper (preferred API).
    ResidencyLease AcquireLease(const std::string& name);

    // Async acquisition uses manager-owned bounded workers. A rejected request
    // returns an invalid lease. Release live leases before explicit Shutdown().
    std::future<ResidencyLease> AcquireAsync(const std::string& name);

    // Prefetch a tensor into residency without acquiring a lease.
    bool PrefetchAsync(const std::string& name);
    // Cancel queued (not already admitted) work without resetting live mappings.
    bool CancelQueuedAsync();
    // Snapshot of workers that have not finished executing.
    size_t GetPendingAsyncCount();

    // ── Release ──────────────────────────────────────────────────────
    // Release one lease on a tensor.
    bool ReleaseTensor(const std::string& name);
    // Checked release: a stale mapping generation cannot decrement a new pin.
    bool ReleaseTensor(const std::string& name, uint64_t generation);

    // ── Validation ───────────────────────────────────────────────────
    // Validate that a pointer + generation is still valid.
    bool ValidateLease(const std::string& name,
                       uint64_t generation) const;

    // ── Eviction ─────────────────────────────────────────────────────
    // Force eviction of a specific tensor (if evictable).
    bool EvictTensor(const std::string& name);

    // Evict oldest eligible tensor(s) to free at least needBytes.
    bool EvictToMakeRoom(size_t needBytes);

    // ── Queries ──────────────────────────────────────────────────────
    size_t GetCurrentResidentBytes() const { std::lock_guard<std::mutex> lock(mutex_); return currentResidentBytes_; }
    size_t GetPeakResidentBytes() const { std::lock_guard<std::mutex> lock(mutex_); return peakResidentBytes_; }
    size_t GetMaxResidentBytes() const { std::lock_guard<std::mutex> lock(mutex_); return config_.maxResidentBytes; }
    uint64_t GetTotalAcquires() const { std::lock_guard<std::mutex> lock(mutex_); return totalAcquires_; }
    uint64_t GetTotalReleases() const { std::lock_guard<std::mutex> lock(mutex_); return totalReleases_; }
    uint64_t GetTotalEvictions() const { std::lock_guard<std::mutex> lock(mutex_); return totalEvictions_; }
    uint64_t GetTotalRemaps() const { std::lock_guard<std::mutex> lock(mutex_); return totalRemaps_; }
    size_t GetActiveLeaseCount() const;
    size_t GetRegisteredTensorCount() const;
    size_t GetRegisteredBytes() const;
    size_t GetOpenBackingFileCount() const;
    struct Snapshot {
        bool initialized = false;
        size_t registeredBytes = 0, residentBytes = 0, peakBytes = 0, budgetBytes = 0;
        size_t registeredTensors = 0, residentTensors = 0, activeLeases = 0;
        size_t ownedSources = 0, borrowedSources = 0, fileSources = 0, openBackingFiles = 0;
        uint64_t acquires = 0, releases = 0, evictions = 0, remaps = 0;
    };
    Snapshot GetSnapshot() const {
        std::lock_guard<std::mutex> lock(mutex_);
        Snapshot result;
        result.initialized = initialized_;
        result.registeredBytes = registeredBytes_;
        result.residentBytes = currentResidentBytes_;
        result.peakBytes = peakResidentBytes_;
        result.budgetBytes = config_.maxResidentBytes;
        result.registeredTensors = sources_.size();
        result.acquires = totalAcquires_;
        result.releases = totalReleases_;
        result.evictions = totalEvictions_;
        result.remaps = totalRemaps_;
        for (const auto& kv : sources_) {
            if (kv.second.backingFile) ++result.fileSources;
            else if (kv.second.sourceOwner) ++result.ownedSources;
            else ++result.borrowedSources;
        }
        for (const auto& kv : residents_) {
            if (kv.second.data) ++result.residentTensors;
            result.activeLeases += kv.second.leaseCount;
        }
        for (const auto& kv : backingFiles_)
            if (!kv.second.expired()) ++result.openBackingFiles;
        return result;
    }
    TensorResidencyState GetTensorState(const std::string& name) const;

    // ── Diagnostics ──────────────────────────────────────────────────
    void PrintStats() const;
    void DumpResidentTensors() const;

    // ── Counter Integration ──────────────────────────────────────────
    void SetCounterCallbacks(
        std::function<void(size_t)> onAcquire,
        std::function<void(size_t)> onRelease,
        std::function<void(size_t)> onMap,
        std::function<void(size_t)> onUnmap,
        std::function<void(size_t)> onEvict,
        std::function<void()> onStaleLease,
        std::function<void()> onResidencyError);

private:
    friend class ResidencyLease;
    std::shared_ptr<ResidencyLifetime> lifetime_ = std::make_shared<ResidencyLifetime>();
    ResidencyConfig config_;
    bool initialized_ = false;

    // Resident tensor registry
    std::map<std::string, ResidentTensor> residents_;

    // Source tensor registry (metadata from GGUF)
    struct SourceTensor {
        size_t fileOffset = 0;
        size_t tensorBytes = 0;
        const void* sourceData = nullptr;
        std::shared_ptr<const void> sourceOwner;
        uint32_t shardId = 0;
        std::shared_ptr<std::ifstream> backingFile;
    };
    std::map<std::string, SourceTensor> sources_;
    // Exact path keys; all seek/read operations are serialized by mutex_.
    std::map<std::string, std::weak_ptr<std::ifstream>> backingFiles_;

    // Accounting
    // Checked cumulative descriptor accounting; Reset() preserves this registry.
    size_t registeredBytes_ = 0;
    size_t currentResidentBytes_ = 0;
    size_t peakResidentBytes_ = 0;
    uint64_t totalAcquires_ = 0;
    uint64_t totalReleases_ = 0;
    uint64_t totalEvictions_ = 0;
    uint64_t totalRemaps_ = 0;
    uint64_t useSequence_ = 0;
    // Never reset across Reset()/Shutdown(): old generations must not revive.
    uint64_t nextGeneration_ = 0;
    uint64_t lifecycleEpoch_ = 0;

    // Thread safety
    mutable std::mutex mutex_;
    std::mutex prefetchMutex_;
    std::vector<std::future<void>> prefetchFutures_;
    std::set<std::pair<std::string, uint64_t>> pendingPrefetchKeys_; // prefetchMutex_ held
    bool prefetchClosing_ = false;
    static constexpr size_t MaxPrefetchTasks = 64;
    void StopPrefetch() noexcept;

    // Counter callbacks (optional, for ResidencyCounters integration)
    std::function<void(size_t)> cbOnAcquire_;
    std::function<void(size_t)> cbOnRelease_;
    std::function<void(size_t)> cbOnMap_;
    std::function<void(size_t)> cbOnUnmap_;
    std::function<void(size_t)> cbOnEvict_;
    std::function<void()> cbOnStaleLease_;
    std::function<void()> cbOnResidencyError_;

    bool RegisterTensorImpl(const std::string& name, size_t fileOffset, size_t tensorBytes,
                            const void* sourceData, uint32_t shardId,
                            std::shared_ptr<const void> sourceOwner);
    bool AcquireTensorImpl(const std::string& name, void*& outData, size_t& outBytes,
                           uint64_t& outGeneration, std::optional<uint64_t> epoch);
    ResidencyLease AcquireLeaseForEpoch(const std::string& name, uint64_t epoch);
    bool ReleaseTensorImpl(const std::string& name, std::optional<uint64_t> generation);

    // Internal helpers (mutex_ held by caller)
    bool EvictToMakeRoomLocked(size_t needBytes, DeferredResidencyCallbacks& observers);
    bool MapTensor(const std::string& name, ResidentTensor& entry);
    bool UnmapTensor(const std::string& name, ResidentTensor& entry);
    bool RemapTensor(const std::string& name, ResidentTensor& entry);
    size_t AlignedSize(size_t bytes) const;
    size_t AlignedOffset(size_t offset) const;
    void UpdatePeakBytes();
    void InvokeCounterCallbacks();
};

// ============================================================================
// ResidencyLease inline implementation
// ============================================================================
inline ResidencyLease::ResidencyLease(ResidencyManager* mgr, std::string name,
                                       void* data, size_t bytes, uint64_t generation) noexcept
    : mgr_(mgr), lifetime_(mgr ? mgr->lifetime_ : nullptr), name_(std::move(name)), data_(data), bytes_(bytes), generation_(generation) {}

inline ResidencyLease::~ResidencyLease() {
    release();
}

inline ResidencyLease::ResidencyLease(ResidencyLease&& other) noexcept
    : mgr_(other.mgr_), lifetime_(std::move(other.lifetime_)), name_(std::move(other.name_)),
      data_(other.data_), bytes_(other.bytes_), generation_(other.generation_) {
    other.mgr_ = nullptr;
    other.data_ = nullptr;
    other.bytes_ = 0;
    other.generation_ = 0;
}

inline ResidencyLease& ResidencyLease::operator=(ResidencyLease&& other) noexcept {
    if (this != &other) {
        release();
        mgr_ = other.mgr_;
        lifetime_ = std::move(other.lifetime_);
        name_ = std::move(other.name_);
        data_ = other.data_;
        bytes_ = other.bytes_;
        generation_ = other.generation_;
        other.mgr_ = nullptr;
        other.data_ = nullptr;
        other.bytes_ = 0;
        other.generation_ = 0;
    }
    return *this;
}

inline void ResidencyLease::release() {
    // Invalidate before notifying release observers; a callback may re-enter
    // release() on this very lease.
    auto* manager = mgr_;
    auto lifetime = std::move(lifetime_);
    const auto generation = generation_;
    std::string name = std::move(name_);
    mgr_ = nullptr;
    data_ = nullptr;
    bytes_ = 0;
    generation_ = 0;
    if (manager && lifetime && !name.empty()) {
        std::lock_guard<std::recursive_mutex> guard(lifetime->mutex);
        if (lifetime->alive.load()) manager->ReleaseTensor(name, generation);
    }
}

// ============================================================================
// ResidencyManager inline helpers (header-only implementation)
// ============================================================================
inline ResidencyLease ResidencyManager::AcquireLease(const std::string& name) {
    std::string ownedName(name); // allocate before acquiring a pin
    void* data = nullptr;
    size_t bytes = 0;
    uint64_t generation = 0;
    if (AcquireTensor(ownedName, data, bytes, generation)) {
        return ResidencyLease(this, std::move(ownedName), data, bytes, generation);
    }
    return ResidencyLease();
}

inline std::future<ResidencyLease> ResidencyManager::AcquireAsync(const std::string& name) {
    auto promise = std::make_shared<std::promise<ResidencyLease>>();
    auto result = promise->get_future();
    uint64_t epoch = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!initialized_ || sources_.find(name) == sources_.end()) {
            promise->set_value(ResidencyLease{});
            return result;
        }
        epoch = lifecycleEpoch_;
    }
    std::lock_guard<std::mutex> lock(prefetchMutex_);
    if (prefetchClosing_) {
        promise->set_value(ResidencyLease{});
        return result;
    }
    prefetchFutures_.erase(
        std::remove_if(prefetchFutures_.begin(), prefetchFutures_.end(),
            [](std::future<void>& task) {
                if (!task.valid()) return true;
                if (task.wait_for(std::chrono::seconds(0)) != std::future_status::ready) return false;
                try { task.get(); }
                catch (...) { std::fputs("[ResidencyManager] async acquisition worker failed\n", stderr); }
                return true;
            }), prefetchFutures_.end());
    if (prefetchFutures_.size() >= MaxPrefetchTasks) {
        promise->set_value(ResidencyLease{});
        return result;
    }
    try {
        prefetchFutures_.reserve(prefetchFutures_.size() + 1);
        prefetchFutures_.push_back(std::async(std::launch::async, [this, name, promise, epoch]() mutable {
            try {
                promise->set_value(AcquireLeaseForEpoch(name, epoch));
            } catch (...) {
                promise->set_exception(std::current_exception());
            }
            // Do not retain a lease in a completed worker's shared state.
            promise.reset();
        }));
    } catch (...) {
        promise->set_exception(std::current_exception());
    }
    return result;
}


} // namespace Deep2

#endif // RESIDENCY_MANAGER_HPP
