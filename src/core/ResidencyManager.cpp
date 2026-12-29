#include "ResidencyManager.hpp"

#include <algorithm>
#include <cstring>
#include <utility>

namespace rawrxd::core {

namespace {

using DiscardVirtualMemoryFn = DWORD(WINAPI*)(PVOID VirtualAddress, SIZE_T Size);

DiscardVirtualMemoryFn ResolveDiscardVirtualMemory() noexcept {
    static DiscardVirtualMemoryFn fn = []() noexcept -> DiscardVirtualMemoryFn {
        HMODULE k32 = ::GetModuleHandleW(L"kernel32.dll");
        if (!k32) {
            return nullptr;
        }
        return reinterpret_cast<DiscardVirtualMemoryFn>(
            ::GetProcAddress(k32, "DiscardVirtualMemory"));
    }();
    return fn;
}

} // namespace

ResidencyManager::ResidencyManager() {
    SYSTEM_INFO si{};
    ::GetSystemInfo(&si);
    if (si.dwAllocationGranularity >= 4096U) {
        system_granularity_ = si.dwAllocationGranularity;
    }
}

ResidencyManager::~ResidencyManager() {
    Shutdown();
}

uint64_t ResidencyManager::AlignedOffset(uint64_t offset) noexcept {
    return offset & ~(kGranularityBytes - 1ULL);
}

uint64_t ResidencyManager::AlignedSize(uint64_t offset, uint64_t size) noexcept {
    if (size == 0) {
        return 0;
    }
    const uint64_t base = AlignedOffset(offset);
    const uint64_t end = offset + size;
    if (end < offset) {
        return 0; // Overflow guard
    }
    const uint64_t rem = end % kGranularityBytes;
    const uint64_t aligned_end = (rem == 0) ? end : (end + (kGranularityBytes - rem));
    return aligned_end - base;
}

ResidencyStatus ResidencyManager::Initialize(const ResidencyConfig& config) {
    if (config.ram_budget_bytes < kGranularityBytes) {
        return ResidencyStatus::InvalidArgument;
    }

    std::unique_lock<std::mutex> lock(mutex_);
    if (initialized_) {
        lock.unlock();
        Shutdown();
        lock.lock();
    }

    config_ = config;
    if (config_.high_watermark_bytes == 0 || config_.high_watermark_bytes > config_.ram_budget_bytes) {
        config_.high_watermark_bytes = (config_.ram_budget_bytes * 9ULL) / 10ULL;
    }
    if (config_.low_watermark_bytes == 0 || config_.low_watermark_bytes >= config_.high_watermark_bytes) {
        config_.low_watermark_bytes = (config_.ram_budget_bytes * 7ULL) / 10ULL;
    }
    if (config_.worker_threads == 0) {
        config_.worker_threads = 1;
    }
    if (config_.max_queue_depth == 0) {
        config_.max_queue_depth = 256;
    }

    shutting_down_ = false;
    initialized_ = true;

    workers_.reserve(config_.worker_threads);
    for (uint32_t i = 0; i < config_.worker_threads; ++i) {
        workers_.emplace_back(&ResidencyManager::WorkerLoop, this);
    }

    return ResidencyStatus::Ok;
}

ResidencyStatus ResidencyManager::OpenBackingFile(const std::wstring& file_path) {
    if (file_path.empty()) {
        return ResidencyStatus::InvalidArgument;
    }

    std::unique_lock<std::mutex> lock(mutex_);
    if (!initialized_ || shutting_down_) {
        return ResidencyStatus::NotInitialized;
    }

    // Drain any active work before swapping backing file
    while (!work_queue_.empty()) {
        auto item = work_queue_.front();
        work_queue_.pop_front();
        item->cancelled.store(true, std::memory_order_release);
    }
    inflight_cv_.wait(lock, [this]() {
        for (const auto& kv : slices_) {
            if (kv.second.in_flight) {
                return false;
            }
        }
        return true;
    });

    for (auto& kv : slices_) {
        UnmapEntryLocked(kv.second);
    }
    slices_.clear();
    resident_bytes_ = 0;
    pinned_bytes_ = 0;
    CloseBackingHandlesLocked();

    HANDLE hFile = ::CreateFileW(
        file_path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_RANDOM_ACCESS,
        nullptr);

    if (hFile == INVALID_HANDLE_VALUE) {
        return ResidencyStatus::FileOpenFailed;
    }

    LARGE_INTEGER li_size{};
    if (!::GetFileSizeEx(hFile, &li_size) || li_size.QuadPart <= 0) {
        ::CloseHandle(hFile);
        return ResidencyStatus::FileOpenFailed;
    }

    HANDLE hMap = ::CreateFileMappingW(
        hFile,
        nullptr,
        PAGE_READONLY,
        0,
        0,
        nullptr);

    if (!hMap) {
        ::CloseHandle(hFile);
        return ResidencyStatus::MappingFailed;
    }

    file_handle_ = hFile;
    mapping_handle_ = hMap;
    backing_file_size_ = static_cast<uint64_t>(li_size.QuadPart);
    return ResidencyStatus::Ok;
}

void ResidencyManager::Shutdown() {
    std::vector<std::thread> local_workers;
    {
        std::unique_lock<std::mutex> lock(mutex_);
        if (!initialized_ && workers_.empty()) {
            CloseBackingHandlesLocked();
            return;
        }
        shutting_down_ = true;

        while (!work_queue_.empty()) {
            auto item = work_queue_.front();
            work_queue_.pop_front();
            item->cancelled.store(true, std::memory_order_release);
            if (!item->is_prefetch) {
                auto it = slices_.find(item->slice_id);
                if (it != slices_.end() && it->second.in_flight && it->second.promise) {
                    SliceLease cancelled_lease{};
                    cancelled_lease.slice_id = item->slice_id;
                    cancelled_lease.status = ResidencyStatus::ShuttingDown;
                    it->second.in_flight = false;
                    it->second.promise->set_value(cancelled_lease);
                    it->second.promise.reset();
                }
            }
        }
        local_workers.swap(workers_);
    }

    queue_cv_.notify_all();
    for (auto& t : local_workers) {
        if (t.joinable()) {
            t.join();
        }
    }

    std::unique_lock<std::mutex> lock(mutex_);
    for (auto& kv : slices_) {
        if (kv.second.in_flight && kv.second.promise) {
            SliceLease lease{};
            lease.slice_id = kv.first;
            lease.status = ResidencyStatus::ShuttingDown;
            kv.second.promise->set_value(lease);
            kv.second.promise.reset();
            kv.second.in_flight = false;
        }
        UnmapEntryLocked(kv.second);
    }
    slices_.clear();
    resident_bytes_ = 0;
    pinned_bytes_ = 0;
    CloseBackingHandlesLocked();
    initialized_ = false;
    shutting_down_ = false;
}

SliceLease ResidencyManager::AcquireSync(uint64_t slice_id, uint64_t file_offset, uint64_t size_bytes, bool pin) {
    SliceLease lease{};
    lease.slice_id = slice_id;
    lease.file_offset = file_offset;
    lease.size_bytes = size_bytes;

    if (size_bytes == 0) {
        lease.status = ResidencyStatus::InvalidArgument;
        return lease;
    }

    std::unique_lock<std::mutex> lock(mutex_);
    if (!initialized_ || shutting_down_) {
        lease.status = ResidencyStatus::NotInitialized;
        return lease;
    }
    if (!mapping_handle_ || file_offset + size_bytes > backing_file_size_ || file_offset + size_bytes < file_offset) {
        lease.status = ResidencyStatus::InvalidArgument;
        return lease;
    }

    ++total_acquires_;

    // Wait if another thread/worker is already materializing this slice
    while (true) {
        auto it = slices_.find(slice_id);
        if (it != slices_.end() && it->second.in_flight) {
            inflight_cv_.wait(lock);
            if (shutting_down_) {
                lease.status = ResidencyStatus::ShuttingDown;
                return lease;
            }
            continue;
        }
        break;
    }

    auto it = slices_.find(slice_id);
    if (it != slices_.end() && it->second.resident &&
        it->second.requested_offset == file_offset &&
        it->second.requested_size == size_bytes) {
        ++cache_hits_;
        it->second.last_access_tick = access_clock_.fetch_add(1, std::memory_order_relaxed);
        if (pin) {
            if (it->second.pin_count == 0) {
                pinned_bytes_ += it->second.aligned_size;
            }
            ++it->second.pin_count;
        }
        lease.data = it->second.user_ptr;
        lease.status = ResidencyStatus::Ok;
        return lease;
    }

    ++cache_misses_;
    return MaterializeSliceLocked(lock, slice_id, file_offset, size_bytes, pin);
}

std::shared_future<SliceLease> ResidencyManager::AcquireAsync(uint64_t slice_id, uint64_t file_offset, uint64_t size_bytes, bool pin) {
    std::unique_lock<std::mutex> lock(mutex_);

    auto make_immediate = [](SliceLease&& result) -> std::shared_future<SliceLease> {
        std::promise<SliceLease> p;
        p.set_value(std::move(result));
        return p.get_future().share();
    };

    if (!initialized_ || shutting_down_) {
        SliceLease err{};
        err.slice_id = slice_id;
        err.status = ResidencyStatus::NotInitialized;
        return make_immediate(std::move(err));
    }

    if (size_bytes == 0 || !mapping_handle_ ||
        file_offset + size_bytes > backing_file_size_ ||
        file_offset + size_bytes < file_offset) {
        SliceLease err{};
        err.slice_id = slice_id;
        err.file_offset = file_offset;
        err.size_bytes = size_bytes;
        err.status = ResidencyStatus::InvalidArgument;
        return make_immediate(std::move(err));
    }

    ++total_acquires_;

    auto it = slices_.find(slice_id);
    if (it != slices_.end()) {
        if (it->second.in_flight && it->second.shared_fut.valid()) {
            ++cache_hits_;
            return it->second.shared_fut;
        }
        if (it->second.resident &&
            it->second.requested_offset == file_offset &&
            it->second.requested_size == size_bytes) {
            ++cache_hits_;
            it->second.last_access_tick = access_clock_.fetch_add(1, std::memory_order_relaxed);
            if (pin) {
                if (it->second.pin_count == 0) {
                    pinned_bytes_ += it->second.aligned_size;
                }
                ++it->second.pin_count;
            }
            SliceLease hit{};
            hit.slice_id = slice_id;
            hit.file_offset = file_offset;
            hit.size_bytes = size_bytes;
            hit.data = it->second.user_ptr;
            hit.status = ResidencyStatus::Ok;
            return make_immediate(std::move(hit));
        }
        // Existing slice has different bounds and is idle: unmap old before replacing
        UnmapEntryLocked(it->second);
    }
    ++cache_misses_;
    auto prom = std::make_shared<std::promise<SliceLease>>();
    std::shared_future<SliceLease> sfut = prom->get_future().share();
    SliceEntry& entry = slices_[slice_id];
    entry.slice_id = slice_id;
    entry.requested_offset = file_offset;
    entry.requested_size = size_bytes;
    entry.in_flight = true;
    entry.promise = prom;
    entry.shared_fut = sfut;
    auto item = std::make_shared<WorkItem>();
    item->request_id = next_request_id_.fetch_add(1, std::memory_order_relaxed);
    item->slice_id = slice_id;
    item->file_offset = file_offset;
    item->size_bytes = size_bytes;
    item->pin = pin;
    item->is_prefetch = false;
    work_queue_.push_back(std::move(item));
    queue_cv_.notify_one();
    return sfut;
}

uint64_t ResidencyManager::PrefetchAsync(uint64_t slice_id, uint64_t file_offset, uint64_t size_bytes) {
    if (size_bytes == 0) {
        return 0;
    }
    std::unique_lock<std::mutex> lock(mutex_);
    if (!initialized_ || shutting_down_ || !mapping_handle_) {
        return 0;
    }
    if (file_offset + size_bytes > backing_file_size_ || file_offset + size_bytes < file_offset) {
        return 0;
    }
    if (work_queue_.size() >= config_.max_queue_depth) {
        return 0;
    }
    auto it = slices_.find(slice_id);
    if (it != slices_.end() && (it->second.resident || it->second.in_flight)) {
        return 0;
    }
    auto item = std::make_shared<WorkItem>();
    item->request_id = next_request_id_.fetch_add(1, std::memory_order_relaxed);
    item->slice_id = slice_id;
    item->file_offset = file_offset;
    item->size_bytes = size_bytes;
    item->pin = false;
    item->is_prefetch = true;
    ++queued_prefetches_;
    const uint64_t req_id = item->request_id;
    work_queue_.push_back(std::move(item));
    queue_cv_.notify_one();
    return req_id;
}

ResidencyStatus ResidencyManager::ReleaseSlice(uint64_t slice_id, bool unpin) {
    std::unique_lock<std::mutex> lock(mutex_);
    auto it = slices_.find(slice_id);
    if (it == slices_.end() || !it->second.resident) {
        return ResidencyStatus::Evicted;
    }
    if (unpin && it->second.pin_count > 0) {
        --it->second.pin_count;
        if (it->second.pin_count == 0 && pinned_bytes_ >= it->second.aligned_size) {
            pinned_bytes_ -= it->second.aligned_size;
        }
    }
    it->second.last_access_tick = access_clock_.fetch_add(1, std::memory_order_relaxed);
    return ResidencyStatus::Ok;
}

ResidencyStatus ResidencyManager::UnpinSlice(uint64_t slice_id) {
    return ReleaseSlice(slice_id, true);
}

uint64_t ResidencyManager::EvictToTarget(uint64_t target_resident_bytes) {
    std::unique_lock<std::mutex> lock(mutex_);
    if (resident_bytes_ <= target_resident_bytes) {
        return 0;
    }
    return EvictLocked(resident_bytes_ - target_resident_bytes);
}

void ResidencyManager::PurgeAllUnpinned() {
    std::unique_lock<std::mutex> lock(mutex_);
    for (auto it = slices_.begin(); it != slices_.end();) {
        if (!it->second.in_flight && it->second.pin_count == 0) {
            UnmapEntryLocked(it->second);
            it = slices_.erase(it);
        } else {
            ++it;
        }
    }
}

uint32_t ResidencyManager::CancelPendingPrefetches() {
    std::unique_lock<std::mutex> lock(mutex_);
    uint32_t cancelled_count = 0;
    for (auto it = work_queue_.begin(); it != work_queue_.end();) {
        if ((*it)->is_prefetch) {
            (*it)->cancelled.store(true, std::memory_order_release);
            ++cancelled_count;
            ++cancelled_prefetches_;
            it = work_queue_.erase(it);
        } else {
            ++it;
        }
    }
    return cancelled_count;
}

ResidencyStats ResidencyManager::GetStats() const {
    std::unique_lock<std::mutex> lock(mutex_);
    ResidencyStats s{};
    s.resident_bytes = resident_bytes_;
    s.pinned_bytes = pinned_bytes_;
    s.budget_bytes = config_.ram_budget_bytes;
    s.total_acquires = total_acquires_;
    s.cache_hits = cache_hits_;
    s.cache_misses = cache_misses_;
    s.evictions = evictions_;
    s.bytes_read = bytes_read_;
    s.bytes_evicted = bytes_evicted_;
    s.queued_prefetches = queued_prefetches_;
    s.cancelled_prefetches = cancelled_prefetches_;
    for (const auto& kv : slices_) {
        if (kv.second.resident) {
            ++s.resident_slice_count;
            if (kv.second.pin_count > 0) {
                ++s.pinned_slice_count;
            }
        }
    }
    return s;
}

bool ResidencyManager::IsInitialized() const noexcept {
    std::unique_lock<std::mutex> lock(mutex_);
    return initialized_ && !shutting_down_;
}

void ResidencyManager::WorkerLoop() {
    while (true) {
        std::shared_ptr<WorkItem> item;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            queue_cv_.wait(lock, [this]() {
                return shutting_down_ || !work_queue_.empty();
            });
            if (shutting_down_ && work_queue_.empty()) {
                return;
            }
            item = std::move(work_queue_.front());
            work_queue_.pop_front();
        }
        if (item->cancelled.load(std::memory_order_acquire)) {
            continue;
        }
        std::unique_lock<std::mutex> lock(mutex_);
        if (shutting_down_) {
            if (!item->is_prefetch) {
                auto it = slices_.find(item->slice_id);
                if (it != slices_.end() && it->second.in_flight && it->second.promise) {
                    SliceLease shut{};
                    shut.slice_id = item->slice_id;
                    shut.status = ResidencyStatus::ShuttingDown;
                    it->second.in_flight = false;
                    auto p = std::move(it->second.promise);
                    inflight_cv_.notify_all();
                    lock.unlock();
                    p->set_value(shut);
                }
            }
            continue;
        }
        if (item->is_prefetch) {
            auto it = slices_.find(item->slice_id);
            if (it != slices_.end() && (it->second.resident || it->second.in_flight)) {
                continue;
            }
            (void)MaterializeSliceLocked(lock, item->slice_id, item->file_offset, item->size_bytes, false);
        } else {
            SliceLease result = MaterializeSliceLocked(lock, item->slice_id, item->file_offset, item->size_bytes, item->pin);
            auto it = slices_.find(item->slice_id);
            std::shared_ptr<std::promise<SliceLease>> prom;
            if (it != slices_.end()) {
                it->second.in_flight = false;
                prom = std::move(it->second.promise);
            }
            inflight_cv_.notify_all();
            if (prom) {
                lock.unlock();
                prom->set_value(result);
            }
        }
    }
}

SliceLease ResidencyManager::MaterializeSliceLocked(
    std::unique_lock<std::mutex>& lock,
    uint64_t slice_id,
    uint64_t file_offset,
    uint64_t size_bytes,
    bool pin) {
    SliceLease lease{};
    lease.slice_id = slice_id;
    lease.file_offset = file_offset;
    lease.size_bytes = size_bytes;
    const uint64_t aligned_off = AlignedOffset(file_offset);
    uint64_t aligned_len = AlignedSize(file_offset, size_bytes);
    if (aligned_off + aligned_len > backing_file_size_) {
        aligned_len = backing_file_size_ - aligned_off;
    }
    if (aligned_len == 0) {
        lease.status = ResidencyStatus::InvalidArgument;
        return lease;
    }
    // Enforce budget via LRU eviction of unpinned slices
    if (resident_bytes_ + aligned_len > config_.high_watermark_bytes) {
        const uint64_t target = (config_.low_watermark_bytes > aligned_len)
            ? (config_.low_watermark_bytes - aligned_len)
            : 0ULL;
        if (resident_bytes_ > target) {
            EvictLocked(resident_bytes_ - target);
        }
    }
    if (resident_bytes_ + aligned_len > config_.ram_budget_bytes) {
        EvictLocked((resident_bytes_ + aligned_len) - config_.ram_budget_bytes);
        if (resident_bytes_ + aligned_len > config_.ram_budget_bytes) {
            lease.status = ResidencyStatus::PinLimitExceeded;
            return lease;
        }
    }
    HANDLE hMap = mapping_handle_;
    const bool lock_ws = config_.lock_pages_in_working_set;
    const uint64_t delta = file_offset - aligned_off;
    // Release mutex during OS page mapping and fault-in I/O
    lock.unlock();
    const DWORD offset_high = static_cast<DWORD>((aligned_off >> 32) & 0xFFFFFFFFULL);
    const DWORD offset_low = static_cast<DWORD>(aligned_off & 0xFFFFFFFFULL);
    void* view = ::MapViewOfFile(
        hMap,
        FILE_MAP_READ,
        offset_high,
        offset_low,
        static_cast<SIZE_T>(aligned_len));
    if (!view) {
        lock.lock();
        lease.status = ResidencyStatus::MappingFailed;
        return lease;
    }
    // Prefetch virtual memory range into physical RAM (Win8+ / Win10 / Win11)
    WIN32_MEMORY_RANGE_ENTRY range{};
    range.VirtualAddress = view;
    range.NumberOfBytes = static_cast<SIZE_T>(aligned_len);
    ::PrefetchVirtualMemory(::GetCurrentProcess(), 1, &range, 0);
    if (lock_ws) {
        ::VirtualLock(view, static_cast<SIZE_T>(aligned_len));
    }
    // Touch first and last byte to guarantee page-table commit
    volatile uint8_t sink = 0;
    const auto* bytes = static_cast<const uint8_t*>(view);
    sink ^= bytes[delta];
    sink ^= bytes[delta + size_bytes - 1ULL];
    (void)sink;
    lock.lock();
    if (shutting_down_) {
        if (lock_ws) {
            ::VirtualUnlock(view, static_cast<SIZE_T>(aligned_len));
        }
        ::UnmapViewOfFile(view);
        lease.status = ResidencyStatus::ShuttingDown;
        return lease;
    }
    SliceEntry& entry = slices_[slice_id];
    if (entry.resident && entry.mapped_base) {
        UnmapEntryLocked(entry);
    }
    entry.slice_id = slice_id;
    entry.requested_offset = file_offset;
    entry.requested_size = size_bytes;
    entry.aligned_offset = aligned_off;
    entry.aligned_size = aligned_len;
    entry.mapped_base = static_cast<uint8_t*>(view);
    entry.user_ptr = entry.mapped_base + delta;
    entry.last_access_tick = access_clock_.fetch_add(1, std::memory_order_relaxed);
    entry.resident = true;
    resident_bytes_ += aligned_len;
    bytes_read_ += aligned_len;
    if (pin) {
        if (entry.pin_count == 0) {
            pinned_bytes_ += aligned_len;
        }
        ++entry.pin_count;
    }
    lease.data = entry.user_ptr;
    lease.status = ResidencyStatus::Ok;
    return lease;
}

uint64_t ResidencyManager::EvictLocked(uint64_t bytes_needed) {
    if (bytes_needed == 0) {
        return 0;
    }
    struct Candidate {
        uint64_t slice_id;
        uint64_t tick;
        uint64_t size;
    };
    std::vector<Candidate> candidates;
    candidates.reserve(slices_.size());
    for (const auto& kv : slices_) {
        if (kv.second.resident && !kv.second.in_flight && kv.second.pin_count == 0) {
            candidates.push_back(Candidate{
                kv.first,
                kv.second.last_access_tick,
                kv.second.aligned_size});
        }
    }
    std::sort(candidates.begin(), candidates.end(), [](const Candidate& a, const Candidate& b) {
        return a.tick < b.tick;
    });
    uint64_t freed = 0;
    for (const auto& c : candidates) {
        if (freed >= bytes_needed) {
            break;
        }
        auto it = slices_.find(c.slice_id);
        if (it != slices_.end() && it->second.resident && !it->second.in_flight && it->second.pin_count == 0) {
            freed += it->second.aligned_size;
            ++evictions_;
            UnmapEntryLocked(it->second);
            slices_.erase(it);
        }
    }
    return freed;
}

void ResidencyManager::UnmapEntryLocked(SliceEntry& entry) {
    if (!entry.resident || !entry.mapped_base) {
        entry.resident = false;
        entry.mapped_base = nullptr;
        entry.user_ptr = nullptr;
        return;
    }
    if (config_.lock_pages_in_working_set) {
        ::VirtualUnlock(entry.mapped_base, static_cast<SIZE_T>(entry.aligned_size));
    }
    if (config_.discard_on_evict) {
        if (auto discard_fn = ResolveDiscardVirtualMemory()) {
            discard_fn(entry.mapped_base, static_cast<SIZE_T>(entry.aligned_size));
        }
    }
    ::UnmapViewOfFile(entry.mapped_base);
    if (resident_bytes_ >= entry.aligned_size) {
        resident_bytes_ -= entry.aligned_size;
    } else {
        resident_bytes_ = 0;
    }
    if (entry.pin_count > 0) {
        if (pinned_bytes_ >= entry.aligned_size) {
            pinned_bytes_ -= entry.aligned_size;
        } else {
            pinned_bytes_ = 0;
        }
    }
    bytes_evicted_ += entry.aligned_size;
    entry.mapped_base = nullptr;
    entry.user_ptr = nullptr;
    entry.aligned_size = 0;
    entry.pin_count = 0;
    entry.resident = false;
}

void ResidencyManager::CloseBackingHandlesLocked() {
    if (mapping_handle_) {
        ::CloseHandle(mapping_handle_);
        mapping_handle_ = nullptr;
    }
    if (file_handle_ != INVALID_HANDLE_VALUE) {
        ::CloseHandle(file_handle_);
        file_handle_ = INVALID_HANDLE_VALUE;
    }
    backing_file_size_ = 0;
}

} // namespace rawrxd::core