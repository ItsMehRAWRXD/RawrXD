#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace rawrxd::core {

enum class ResidencyStatus : uint32_t {
    Ok = 0,
    InvalidArgument = 1,
    NotInitialized = 2,
    FileOpenFailed = 3,
    MappingFailed = 4,
    OutOfMemory = 5,
    Evicted = 6,
    Cancelled = 7,
    ShuttingDown = 8,
    IoReadFailed = 9,
    PinLimitExceeded = 10
};

struct ResidencyConfig {
    uint64_t ram_budget_bytes = 8ULL * 1024ULL * 1024ULL * 1024ULL;   // 8 GiB default
    uint64_t high_watermark_bytes = 7ULL * 1024ULL * 1024ULL * 1024ULL;
    uint64_t low_watermark_bytes = 5ULL * 1024ULL * 1024ULL * 1024ULL;
    uint32_t worker_threads = 2;
    uint32_t max_queue_depth = 1024;
    bool lock_pages_in_working_set = false;
    bool discard_on_evict = true;
};

struct ResidencyStats {
    uint64_t resident_bytes = 0;
    uint64_t pinned_bytes = 0;
    uint64_t budget_bytes = 0;
    uint64_t total_acquires = 0;
    uint64_t cache_hits = 0;
    uint64_t cache_misses = 0;
    uint64_t evictions = 0;
    uint64_t bytes_read = 0;
    uint64_t bytes_evicted = 0;
    uint64_t queued_prefetches = 0;
    uint64_t cancelled_prefetches = 0;
    uint32_t resident_slice_count = 0;
    uint32_t pinned_slice_count = 0;
};

struct SliceLease {
    uint64_t slice_id = 0;
    uint64_t file_offset = 0;
    uint64_t size_bytes = 0;
    const void* data = nullptr;
    ResidencyStatus status = ResidencyStatus::NotInitialized;
};

class ResidencyManager {
public:
    ResidencyManager();
    ~ResidencyManager();

    ResidencyManager(const ResidencyManager&) = delete;
    ResidencyManager& operator=(const ResidencyManager&) = delete;
    ResidencyManager(ResidencyManager&&) = delete;
    ResidencyManager& operator=(ResidencyManager&&) = delete;

    // Lifecycle & Backing Store
    ResidencyStatus Initialize(const ResidencyConfig& config);
    ResidencyStatus OpenBackingFile(const std::wstring& file_path);
    void Shutdown();

    // Alignment helpers (64 KiB Windows allocation granularity)
    static constexpr uint64_t kGranularityBytes = 65536ULL;
    static uint64_t AlignedOffset(uint64_t offset) noexcept;
    static uint64_t AlignedSize(uint64_t offset, uint64_t size) noexcept;

    // Synchronous & Asynchronous Residency API
    SliceLease AcquireSync(uint64_t slice_id, uint64_t file_offset, uint64_t size_bytes, bool pin = true);
    std::shared_future<SliceLease> AcquireAsync(uint64_t slice_id, uint64_t file_offset, uint64_t size_bytes, bool pin = true);
    uint64_t PrefetchAsync(uint64_t slice_id, uint64_t file_offset, uint64_t size_bytes);

    // Pinning, Release & Eviction Control
    ResidencyStatus ReleaseSlice(uint64_t slice_id, bool unpin = true);
    ResidencyStatus UnpinSlice(uint64_t slice_id);
    uint64_t EvictToTarget(uint64_t target_resident_bytes);
    void PurgeAllUnpinned();
    uint32_t CancelPendingPrefetches();

    // Telemetry
    ResidencyStats GetStats() const;
    bool IsInitialized() const noexcept;

private:
    struct SliceEntry {
        uint64_t slice_id = 0;
        uint64_t requested_offset = 0;
        uint64_t requested_size = 0;
        uint64_t aligned_offset = 0;
        uint64_t aligned_size = 0;
        uint8_t* mapped_base = nullptr;
        uint8_t* user_ptr = nullptr;
        uint32_t pin_count = 0;
        uint64_t last_access_tick = 0;
        bool resident = false;
        bool in_flight = false;
        std::shared_ptr<std::promise<SliceLease>> promise;
        std::shared_future<SliceLease> shared_fut;
    };

    struct WorkItem {
        uint64_t request_id = 0;
        uint64_t slice_id = 0;
        uint64_t file_offset = 0;
        uint64_t size_bytes = 0;
        bool pin = false;
        bool is_prefetch = false;
        std::atomic<bool> cancelled{false};
    };

    void WorkerLoop();
    SliceLease MaterializeSliceLocked(std::unique_lock<std::mutex>& lock, uint64_t slice_id, uint64_t file_offset, uint64_t size_bytes, bool pin);
    uint64_t EvictLocked(uint64_t bytes_needed);
    void UnmapEntryLocked(SliceEntry& entry);
    void CloseBackingHandlesLocked();

    mutable std::mutex mutex_;
    std::condition_variable queue_cv_;
    std::condition_variable inflight_cv_;

    ResidencyConfig config_{};
    bool initialized_ = false;
    bool shutting_down_ = false;

    HANDLE file_handle_ = INVALID_HANDLE_VALUE;
    HANDLE mapping_handle_ = nullptr;
    uint64_t backing_file_size_ = 0;
    uint32_t system_granularity_ = 65536U;

    std::unordered_map<uint64_t, SliceEntry> slices_;
    std::deque<std::shared_ptr<WorkItem>> work_queue_;
    std::vector<std::thread> workers_;

    std::atomic<uint64_t> access_clock_{1};
    std::atomic<uint64_t> next_request_id_{1};

    // Accounting
    uint64_t resident_bytes_ = 0;
    uint64_t pinned_bytes_ = 0;
    uint64_t total_acquires_ = 0;
    uint64_t cache_hits_ = 0;
    uint64_t cache_misses_ = 0;
    uint64_t evictions_ = 0;
    uint64_t bytes_read_ = 0;
    uint64_t bytes_evicted_ = 0;
    uint64_t queued_prefetches_ = 0;
    uint64_t cancelled_prefetches_ = 0;
};

} // namespace rawrxd::core