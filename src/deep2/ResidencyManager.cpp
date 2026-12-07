// ============================================================================
// ResidencyManager.cpp — Centralized Tensor Residency Implementation
// ============================================================================

#include "ResidencyManager.hpp"
#include "ResidencyCounters.hpp"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <limits>
#include <filesystem>

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace Deep2
{

// Capture observers while the manager lock is held; notify after the lock
// has been destroyed. An observer failure must not strand a live lease.
class DeferredResidencyCallbacks {
    std::vector<std::function<void()>> pending_;
public:
    template<class Callback, class... Args>
    void add(const Callback& callback, Args... args) noexcept {
        if (!callback) return;
        try {
            pending_.emplace_back([callback, args...] { callback(args...); });
        } catch (...) {
            ResidencyCounters::OnResidencyError();
            fprintf(stderr, "[ResidencyManager] observer capture failed\n");
        }
    }
    ~DeferredResidencyCallbacks() noexcept {
        for (auto& callback : pending_) {
            try { callback(); }
            catch (...) {
                ResidencyCounters::OnResidencyError();
                fprintf(stderr, "[ResidencyManager] observer notification failed\n");
            }
        }
    }
};

// ============================================================================
// Lifecycle
// ============================================================================
ResidencyManager::~ResidencyManager()
{
    // Set teardown flag first so new acquisitions are rejected
    shuttingDown_.store(true, std::memory_order_release);

    // Drain any in-flight async prefetches/acquires BEFORE taking mutex_.
    // This avoids lock ordering issues (prefetchMutex_ before mutex_).
    DrainPendingPrefetches();

    // Invalidate escaped RAII handles before destroying manager storage.
    std::lock_guard<std::recursive_mutex> lifetimeGuard(lifetime_->mutex);
    lifetime_->alive.store(false);
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_) return;
    for (auto& kv : residents_) {
        if (kv.second.data) {
            ResidencyCounters::OnUnmap(kv.second.mappedBytes);
            UnmapTensor(kv.first, kv.second);
        }
    }
    // Explicit Shutdown() remains the notifying lifecycle operation. Do not
    // call external observers while the manager itself is being destroyed.
}

void ResidencyManager::StopPrefetch() noexcept
{
    std::vector<std::future<void>> pending;
    {
        std::lock_guard<std::mutex> lock(prefetchMutex_);
        prefetchClosing_ = true;
        pending.reserve(pendingPrefetches_.size());
        for (auto& f : pendingPrefetches_) {
            if (f.valid()) pending.push_back(std::move(f));
        }
        pendingPrefetches_.clear();
    }
    for (auto& task : pending) {
        if (!task.valid()) continue;
        try { task.get(); }
        catch (...) {
            ResidencyCounters::OnResidencyError();
            fprintf(stderr, "[ResidencyManager] asynchronous worker failed during drain\n");
        }
    }
    // All workers have joined; no in-flight identity may outlive the drain.
    std::lock_guard<std::mutex> lock(prefetchMutex_);
    pendingPrefetchKeys_.clear();
}

std::future<ResidencyLease> ResidencyManager::AcquireAsync(const std::string& name)
{
    auto promise = std::make_shared<std::promise<ResidencyLease>>();
    auto result = promise->get_future();
    uint64_t epoch = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!initialized_ || shutdownAdmissionClosed_ || sources_.find(name) == sources_.end()) {
            promise->set_value(ResidencyLease{});
            return result;
        }
        epoch = lifecycleEpoch_;
    }
    std::lock_guard<std::mutex> lock(prefetchMutex_);
    prefetchFutures_.erase(
        std::remove_if(prefetchFutures_.begin(), prefetchFutures_.end(),
            [](std::future<void>& task) {
                if (!task.valid()) return true;
                if (task.wait_for(std::chrono::seconds(0)) != std::future_status::ready) return false;
                try { task.get(); }
                catch (...) { ResidencyCounters::OnResidencyError(); }
                return true;
            }), prefetchFutures_.end());
    if (prefetchClosing_ || prefetchFutures_.size() >= MaxPrefetchTasks) {
        promise->set_value(ResidencyLease{});
        return result;
    }
    try {
        prefetchFutures_.reserve(prefetchFutures_.size() + 1);
        prefetchFutures_.push_back(std::async(std::launch::async,
            [this, name, epoch, promise] {
                try { promise->set_value(AcquireLeaseForEpoch(name, epoch)); }
                catch (...) {
                    ResidencyCounters::OnResidencyError();
                    promise->set_exception(std::current_exception());
                }
            }));
    } catch (...) {
        ResidencyCounters::OnResidencyError();
        promise->set_exception(std::current_exception());
    }
    return result;
}

bool ResidencyManager::PrefetchAsync(const std::string& name)
{
    uint64_t epoch = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!initialized_ || shutdownAdmissionClosed_ || sources_.find(name) == sources_.end()) return false;
        epoch = lifecycleEpoch_;
    }
    std::lock_guard<std::mutex> lock(prefetchMutex_);
    if (prefetchClosing_) return false;
    // Observe failures from fire-and-forget workers before retiring them.
    prefetchFutures_.erase(
        std::remove_if(prefetchFutures_.begin(), prefetchFutures_.end(),
            [](std::future<void>& task) {
                if (!task.valid()) return true;
                if (task.wait_for(std::chrono::seconds(0)) != std::future_status::ready) return false;
                try { task.get(); }
                catch (...) { ResidencyCounters::OnResidencyError(); }
                return true;
            }), prefetchFutures_.end());
    const auto key = std::make_pair(name, epoch);
    if (pendingPrefetchKeys_.count(key)) return true; // coalesced, not a new worker
    if (prefetchFutures_.size() >= MaxPrefetchTasks) return false;
    try {
        pendingPrefetchKeys_.insert(key);
        // Reserve before starting the worker: vector growth must not wait for
        // an untracked worker while holding prefetchMutex_.
        prefetchFutures_.reserve(prefetchFutures_.size() + 1);
        prefetchFutures_.push_back(std::async(std::launch::async, [this, name, epoch, key] {
            try {
                auto lease = AcquireLeaseForEpoch(name, epoch);
                // Acquisition may already have reported a residency error; avoid double-counting.
                if (!lease.valid())
                    fprintf(stderr, "[ResidencyManager] prefetch did not acquire a lease\n");
            } catch (...) {
                ResidencyCounters::OnResidencyError();
                fprintf(stderr, "[ResidencyManager] prefetch worker failed\n");
            }
            std::lock_guard<std::mutex> done(prefetchMutex_);
            pendingPrefetchKeys_.erase(key);
        }));
    } catch (...) {
        pendingPrefetchKeys_.erase(key);
        ResidencyCounters::OnResidencyError();
        fprintf(stderr, "[ResidencyManager] prefetch scheduling failed\n");
        return false;
    }
    return true; // accepted for execution, not a completion receipt
}

bool ResidencyManager::CancelQueuedAsync()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_ || shutdownAdmissionClosed_ || lifecycleEpoch_ == (std::numeric_limits<uint64_t>::max)()) return false;
    ++lifecycleEpoch_;
    return true;
}

size_t ResidencyManager::GetPendingAsyncCount()
{
    std::lock_guard<std::mutex> lock(prefetchMutex_);
    size_t pending = 0;
    for (auto& task : prefetchFutures_)
        if (task.valid() && task.wait_for(std::chrono::seconds(0)) != std::future_status::ready)
            ++pending;
    return pending;
}

bool ResidencyManager::Initialize(const ResidencyConfig& config)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (initialized_)
    {
        if (shutdownAdmissionClosed_) return false;
        printf("[ResidencyManager] Already initialized\n");
        return true;
    }
    if (config.pageAlignment < sizeof(void*) ||
        (config.pageAlignment & (config.pageAlignment - 1)) != 0 ||
        config.maxResidentBytes == 0)
        return false;
    config_ = config;
    shutdownAdmissionClosed_ = false;
    // Reopen asynchronous admissions only after a validated new initialization.
    {
        std::lock_guard<std::mutex> prefetchLock(prefetchMutex_);
        prefetchClosing_ = false;
    }
    // A new initialization starts a fresh accounting session.
    currentResidentBytes_ = 0;
    peakResidentBytes_ = 0;
    totalAcquires_ = 0;
    totalReleases_ = 0;
    totalEvictions_ = 0;
    totalRemaps_ = 0;
    useSequence_ = 0;
    initialized_ = true;
    prefetchClosing_ = false;
    shuttingDown_.store(false, std::memory_order_release);
    printf("[ResidencyManager] Initialized: maxResidentBytes=%zu, alignment=%zu, granularity=%zu\n",
           config_.maxResidentBytes, config_.pageAlignment, config_.mapGranularity);
    return true;
}

void ResidencyManager::Shutdown()
{
    // Set teardown flag first so new acquisitions are rejected before
    // we take the mutex and drain state.
    shuttingDown_.store(true, std::memory_order_release);

    // Close admission before joining any workers. Never wait while mutex_
    // is held because workers need that lock to retire their leases.
    std::unique_lock<std::mutex> shutdownGuard(shutdownMutex_, std::try_to_lock);
    if (!shutdownGuard.owns_lock()) return;
    {
        std::lock_guard<std::mutex> admissionGuard(mutex_);
        shutdownAdmissionClosed_ = true;
    }
    // Drain any in-flight async prefetches/acquires BEFORE taking mutex_.
    // This avoids lock ordering issues (prefetchMutex_ before mutex_).
    DrainPendingPrefetches();

    // Join manager-owned work before unmapping storage; do not hold mutex_
    // while futures wait for workers that require it.
    StopPrefetch();
    // Destroy external source owners only after the manager mutex is released.
    decltype(sources_) removedSources;
    DeferredResidencyCallbacks observers;

    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_)
        return;

    // Count leases without re-entering mutex_ (GetActiveLeaseCount also locks).
    size_t activeLeases = 0;
    for (const auto& kv : residents_)
    {
        activeLeases += kv.second.leaseCount;
    }
    if (activeLeases > 0)
    {
        // A blocked explicit shutdown must leave the manager usable.
        shutdownAdmissionClosed_ = false;
        {
            std::lock_guard<std::mutex> prefetchLock(prefetchMutex_);
            prefetchClosing_ = false;
        }
        fprintf(stderr, "[ResidencyManager] SHUTDOWN_BLOCKED: %zu active leases\n", activeLeases);
        return;
    }

    // Unmap all residents
    for (auto& kv : residents_)
    {
        if (kv.second.state == TensorResidencyState::Warm || kv.second.state == TensorResidencyState::Computing ||
            kv.second.state == TensorResidencyState::EvictPending)
        {
            const auto bytes = kv.second.data ? kv.second.mappedBytes : 0;
            UnmapTensor(kv.first, kv.second);
            if (bytes != 0) {
                ResidencyCounters::OnUnmap(bytes);
                observers.add(cbOnUnmap_, bytes);
            }
        }
    }
    residents_.clear();
    removedSources.swap(sources_);
    backingFiles_.clear();
    registeredBytes_ = 0;
    currentResidentBytes_ = 0;
    initialized_ = false;
    ++lifecycleEpoch_;
    prefetchClosing_ = true;

    printf("[ResidencyManager] Shutdown complete\n");
}

void ResidencyManager::DrainPendingPrefetches()
{
    // Move pending futures out under lock, then wait for each outside the lock
    // so callbacks can run without holding mutex_.
    std::deque<std::future<void>> prefetchFutures;
    std::deque<std::shared_future<ResidencyLease>> acquireFutures;
    {
        std::lock_guard<std::mutex> lk(prefetchMutex_);
        prefetchFutures.swap(pendingPrefetches_);
        acquireFutures.swap(pendingAcquires_);
    }
    for (auto& f : prefetchFutures)
    {
        if (f.valid())
        {
            try { f.get(); }
            catch (...) { /* async acquisition exceptions are teardown-safe */ }
        }
    }
    for (auto& f : acquireFutures)
    {
        if (f.valid())
        {
            try { f.get(); }
            catch (...) { /* async acquisition exceptions are teardown-safe */ }
        }
    }
}

void ResidencyManager::Reset()
{
    // Set teardown flag so new acquisitions are rejected during reset.
    shuttingDown_.store(true, std::memory_order_release);

    // Drain any in-flight async prefetches before taking mutex_.
    // This avoids lock ordering issues (prefetchMutex_ before mutex_).
    DrainPendingPrefetches();

    DeferredResidencyCallbacks observers;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_ || shutdownAdmissionClosed_)
        return;

    for (const auto& kv : residents_)
    {
        if (kv.second.leaseCount != 0)
        {
            fprintf(stderr, "[ResidencyManager] RESET_BLOCKED: active leases\n");
            // Clear teardown flag so subsequent async operations can proceed.
            shuttingDown_.store(false, std::memory_order_release);
            return;
        }
    }

    for (auto& kv : residents_)
    {
        if (kv.second.state == TensorResidencyState::Warm || kv.second.state == TensorResidencyState::Computing ||
            kv.second.state == TensorResidencyState::EvictPending)
        {
            const auto bytes = kv.second.data ? kv.second.mappedBytes : 0;
            UnmapTensor(kv.first, kv.second);
            if (bytes != 0) {
                ResidencyCounters::OnUnmap(bytes);
                observers.add(cbOnUnmap_, bytes);
            }
        }
    }
    residents_.clear();
    // Keep sources_ registered; reset per-sequence high-water accounting too.
    currentResidentBytes_ = 0;
    peakResidentBytes_ = 0;
    totalAcquires_ = 0;
    totalReleases_ = 0;
    totalEvictions_ = 0;
    totalRemaps_ = 0;
    useSequence_ = 0;
    ++lifecycleEpoch_;

    printf("[ResidencyManager] Reset complete\n");

    // Clear teardown flag so subsequent async operations can proceed.
    shuttingDown_.store(false, std::memory_order_release);
}

// ============================================================================
// Tensor Registration
// ============================================================================
bool ResidencyManager::RegisterTensor(const std::string& name, size_t fileOffset, size_t tensorBytes,
                                      const void* sourceData, uint32_t shardId)
{
    return RegisterTensorImpl(name, fileOffset, tensorBytes, sourceData, shardId, {});
}

bool ResidencyManager::RegisterOwnedTensor(const std::string& name, size_t fileOffset, size_t tensorBytes,
                                           std::shared_ptr<const void> source, uint32_t shardId)
{
    const void* data = source.get();
    if (!data || source.use_count() == 0) return false;
    return RegisterTensorImpl(name, fileOffset, tensorBytes, data, shardId, std::move(source));
}

bool ResidencyManager::RegisterTensorImpl(const std::string& name, size_t fileOffset, size_t tensorBytes,
                                           const void* sourceData, uint32_t shardId,
                                           std::shared_ptr<const void> sourceOwner)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_ || shutdownAdmissionClosed_)
    {
        fprintf(stderr, "[ResidencyManager] ERROR: not initialized\n");
        return false;
    }
    if (tensorBytes == 0 || name.empty() || !sourceData ||
        tensorBytes > (std::numeric_limits<size_t>::max)() - (config_.pageAlignment - 1) ||
        fileOffset > (std::numeric_limits<size_t>::max)() - tensorBytes)
    {
        fprintf(stderr, "[ResidencyManager] ERROR: invalid descriptor '%s' bytes=%zu\n", name.c_str(), tensorBytes);
        return false;
    }

    SourceTensor src;
    src.fileOffset = fileOffset;
    src.tensorBytes = tensorBytes;
    src.sourceData = sourceData;
    src.sourceOwner = std::move(sourceOwner);
    src.shardId = shardId;
    if (sources_.find(name) != sources_.end() ||
        src.tensorBytes > (std::numeric_limits<size_t>::max)() - registeredBytes_)
        return false;
    sources_.emplace(name, std::move(src));
    registeredBytes_ += tensorBytes;

    const bool isFirst = (sources_.size() == 1);
    const bool isMilestone = (sources_.size() % 100 == 0) || (sources_.size() > 500 && sources_.size() < 510);

    if (isFirst || isMilestone)
    {
        size_t zeroOffsetCount = 0;
        for (const auto& kv : sources_)
            if (kv.second.fileOffset == 0)
                ++zeroOffsetCount;
        printf("[ResidencyManager] this=%p  Registered '%s': shard=%u offset=%zu bytes=%zu  |  "
               "registry_size=%zu  registeredBytes=%zu  zeroOffset=%zu  maxResidentBytes=%zu\n",
               (void*)this, name.c_str(), shardId, fileOffset, tensorBytes, sources_.size(), registeredBytes_,
               zeroOffsetCount, config_.maxResidentBytes);
    }
    return true;
}

bool ResidencyManager::RegisterFileTensor(const std::string& name, const std::string& path,
                                           size_t fileOffset, size_t tensorBytes, uint32_t shardId)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_ || shutdownAdmissionClosed_ || name.empty() || path.empty() || tensorBytes == 0 ||
        sources_.find(name) != sources_.end() ||
        tensorBytes > (std::numeric_limits<size_t>::max)() - (config_.pageAlignment - 1) ||
        tensorBytes > (std::numeric_limits<size_t>::max)() - registeredBytes_ ||
        fileOffset > (std::numeric_limits<size_t>::max)() - tensorBytes)
        return false;
    const auto streamMax = static_cast<uintmax_t>((std::numeric_limits<std::streamoff>::max)());
    if (static_cast<uintmax_t>(fileOffset) + static_cast<uintmax_t>(tensorBytes) > streamMax)
        return false;
    // Resolve aliases before indexing the cache. Reject directories and
    // special files: tensor backing sources must be ordinary immutable files.
    std::error_code ec;
    const auto canonical = std::filesystem::canonical(path, ec);
    if (ec || !std::filesystem::is_regular_file(canonical, ec) || ec) return false;
    const auto encoded = canonical.u8string();
    const std::string key(encoded.begin(), encoded.end());
    std::shared_ptr<std::ifstream> file;
    auto existing = backingFiles_.find(key);
    if (existing != backingFiles_.end()) file = existing->second.lock();

    if (!file) {
        file = std::make_shared<std::ifstream>(key, std::ios::binary | std::ios::in);
        if (!file->is_open()) return false;
        backingFiles_[key] = file;
    }

    SourceTensor src;
    src.fileOffset = fileOffset;
    src.tensorBytes = tensorBytes;
    src.sourceData = nullptr;  // File-backed: read on demand
    src.sourceOwner = file;    // Retain stream
    src.shardId = shardId;
    src.backingFile = file;
    sources_.emplace(name, std::move(src));
    registeredBytes_ += tensorBytes;
    return true;
}

bool ResidencyManager::UnregisterTensor(const std::string& name)
{
    DeferredResidencyCallbacks observers;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_ || shutdownAdmissionClosed_ || lifecycleEpoch_ == (std::numeric_limits<uint64_t>::max)()) return false;
    auto srcIt = sources_.find(name);
    if (srcIt == sources_.end() || srcIt->second.tensorBytes > registeredBytes_) return false;
    auto resIt = residents_.find(name);
    if (resIt != residents_.end()) {
        if (resIt->second.leaseCount != 0 || resIt->second.state == TensorResidencyState::Computing) return false;
        if (resIt->second.data) {
            const auto bytes = resIt->second.mappedBytes;
            if (bytes > currentResidentBytes_) return false;
            UnmapTensor(name, resIt->second);
            currentResidentBytes_ -= bytes;
            ResidencyCounters::OnUnmap(bytes);
            observers.add(cbOnUnmap_, bytes);
        }
        residents_.erase(resIt);
    }
    return true;
}

// ============================================================================
// Acquisition
// ============================================================================
bool ResidencyManager::AcquireTensor(const std::string& name,
                                     void*& outData,
                                     size_t& outBytes,
                                     uint64_t& outGeneration)
{
    return AcquireTensorImpl(name, outData, outBytes, outGeneration, std::nullopt);
}

ResidencyLease ResidencyManager::AcquireLease(const std::string& name)
{
    void* data = nullptr;
    size_t bytes = 0;
    uint64_t generation = 0;
    const bool ok = AcquireTensorImpl(name, data, bytes, generation, std::nullopt);
    if (!ok) return ResidencyLease();
    return ResidencyLease(this, name, data, bytes, generation);
}

std::future<ResidencyLease> ResidencyManager::AcquireAsync(const std::string& name)
{
    if (shuttingDown_.load(std::memory_order_acquire)) {
        return std::future<ResidencyLease>();  // empty future: teardown in progress
    }

    DeferredResidencyCallbacks observers;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_) {
        fprintf(stderr, "[ResidencyManager] ERROR: not initialized\n");
        observers.add(cbOnResidencyError_);
        ResidencyCounters::OnResidencyError();
        return std::future<ResidencyLease>();
    }
    if (shutdownAdmissionClosed_) {
        return std::future<ResidencyLease>();
    }
    if (lifecycleEpoch_ == (std::numeric_limits<uint64_t>::max)()) {
        return std::future<ResidencyLease>();
    }

    auto fut = std::async(std::launch::async, [this, name]() {
        return AcquireLease(name);
    });
    // Track for teardown synchronization.
    {
        std::lock_guard<std::mutex> lk(prefetchMutex_);
        pendingAcquires_.push_back(fut.share());
    }
    return fut;
}

bool ResidencyManager::PrefetchAsync(const std::string& name)
{
    if (shuttingDown_.load(std::memory_order_acquire)) {
        return false;  // teardown in progress
    }
    uint64_t epoch = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!initialized_ || sources_.find(name) == sources_.end()) return false;
        epoch = lifecycleEpoch_;
    }
    std::lock_guard<std::mutex> lock(prefetchMutex_);
    if (prefetchClosing_) return false;
    // Observe failures from fire-and-forget workers before retiring them.
    prefetchFutures_.erase(
        std::remove_if(prefetchFutures_.begin(), prefetchFutures_.end(),
            [](std::future<void>& task) {
                if (!task.valid()) return true;
                if (task.wait_for(std::chrono::seconds(0)) != std::future_status::ready) return false;
                try { task.get(); }
                catch (...) { ResidencyCounters::OnResidencyError(); }
                return true;
            }), prefetchFutures_.end());
    const auto key = std::make_pair(name, epoch);
    if (pendingPrefetchKeys_.count(key)) return true; // coalesced, not a new worker
    if (prefetchFutures_.size() >= MaxPrefetchTasks) return false;
    try {
        // Reserve before starting the worker: vector growth must not wait for
        // an untracked worker while holding prefetchMutex_.
        prefetchFutures_.reserve(prefetchFutures_.size() + 1);
        prefetchFutures_.push_back(std::async(std::launch::async, [this, name, epoch] {
            try {
                auto lease = AcquireLeaseForEpoch(name, epoch);
                if (!lease.valid())
                    fprintf(stderr, "[ResidencyManager] prefetch did not acquire a lease\n");
            } catch (...) {
                ResidencyCounters::OnResidencyError();
                fprintf(stderr, "[ResidencyManager] prefetch worker failed\n");
            }
            std::lock_guard<std::mutex> done(prefetchMutex_);
            pendingPrefetchKeys_.erase(key);
        }));
    } catch (...) {
        pendingPrefetchKeys_.erase(key);
        ResidencyCounters::OnResidencyError();
        fprintf(stderr, "[ResidencyManager] prefetch scheduling failed\n");
        return false;
    }
    return true; // accepted for execution, not a completion receipt
}

ResidencyLease ResidencyManager::AcquireLeaseForEpoch(const std::string& name, uint64_t epoch)
{
    void* data = nullptr;
    size_t bytes = 0;
    uint64_t generation = 0;
    const bool ok = AcquireTensorImpl(name, data, bytes, generation, epoch);
    if (!ok) return ResidencyLease();
    return ResidencyLease(this, name, data, bytes, generation);
}

bool ResidencyManager::CancelQueuedAsync()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_ || lifecycleEpoch_ == (std::numeric_limits<uint64_t>::max)()) return false;
    ++lifecycleEpoch_;
    return true;
}

size_t ResidencyManager::GetPendingAsyncCount()
{
    std::lock_guard<std::mutex> lock(prefetchMutex_);
    size_t pending = 0;
    for (auto& task : prefetchFutures_)
        if (task.valid() && task.wait_for(std::chrono::seconds(0)) != std::future_status::ready)
            ++pending;
    return pending;
}

// ============================================================================
// Release
// ============================================================================
bool ResidencyManager::ReleaseTensor(const std::string& name)
{
    return ReleaseTensorImpl(name, std::nullopt);
}

bool ResidencyManager::ReleaseTensor(const std::string& name, uint64_t generation)
{
    return ReleaseTensorImpl(name, generation);
}

bool ResidencyManager::ReleaseTensorImpl(const std::string& name, std::optional<uint64_t> generation)
{
    DeferredResidencyCallbacks observers;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_)
    {
        fprintf(stderr, "[ResidencyManager] ERROR: not initialized\n");
        return false;
    }

    auto resIt = residents_.find(name);
    if (resIt == residents_.end())
    {
        fprintf(stderr, "[ResidencyManager] ERROR: release unknown tensor '%s'\n", name.c_str());
        observers.add(cbOnResidencyError_);
        ResidencyCounters::OnReleaseError();
        return false;
    }

    ResidentTensor& entry = resIt->second;
    if (generation && entry.generation != *generation)
    {
        observers.add(cbOnStaleLease_);
        ResidencyCounters::OnStaleLease();
        return false;
    }
    if (entry.leaseCount == 0)
    {
        fprintf(stderr, "[ResidencyManager] ERROR: double release '%s'\n", name.c_str());
        observers.add(cbOnResidencyError_);
        ResidencyCounters::OnReleaseError();
        return false;
    }

    entry.leaseCount--;
    totalReleases_++;

    observers.add(cbOnRelease_, entry.mappedBytes);
    ResidencyCounters::OnRelease(entry.mappedBytes);

    if (entry.leaseCount == 0)
    {
        entry.state = TensorResidencyState::EvictPending;
        printf("[ResidencyManager] Released '%s': now evictable\n", name.c_str());
    }
    else
    {
        printf("[ResidencyManager] Released '%s': leases remaining=%zu\n", name.c_str(), entry.leaseCount);
    }
    return true;
}

// ============================================================================
// Validation
// ============================================================================
bool ResidencyManager::ValidateLease(const std::string& name, uint64_t generation) const
{
    DeferredResidencyCallbacks observers;
    std::lock_guard<std::mutex> lock(mutex_);
    auto resIt = residents_.find(name);
    if (resIt == residents_.end())
        return false;
    const ResidentTensor& entry = resIt->second;
    if (entry.state != TensorResidencyState::Computing && entry.state != TensorResidencyState::Warm &&
        entry.state != TensorResidencyState::EvictPending)
    {
        return false;
    }
    if (entry.leaseCount == 0 || entry.generation != generation)
    {
        // Stale lease detected
        observers.add(cbOnStaleLease_);
        ResidencyCounters::OnStaleLease();
        return false;
    }
    return true;
}

// ============================================================================
// Eviction
// ============================================================================
bool ResidencyManager::EvictTensor(const std::string& name)
{
    DeferredResidencyCallbacks observers;
    std::lock_guard<std::mutex> lock(mutex_);
    auto resIt = residents_.find(name);
    if (resIt == residents_.end())
        return false;

    ResidentTensor& entry = resIt->second;
    if (entry.leaseCount != 0 || entry.state == TensorResidencyState::Computing)
    {
        fprintf(stderr, "[ResidencyManager] WARNING: cannot evict active tensor '%s'\n", name.c_str());
        return false;
    }
    if (entry.state == TensorResidencyState::Cold)
    {
        return true;  // Already unmapped
    }

    UnmapTensor(name, entry);
    entry.state = TensorResidencyState::Cold;
    // A new mapping receives a fresh manager-wide generation.
    currentResidentBytes_ -= entry.mappedBytes;
    totalEvictions_++;

    observers.add(cbOnEvict_, entry.mappedBytes);
    observers.add(cbOnUnmap_, entry.mappedBytes);
    ResidencyCounters::OnEvict(entry.mappedBytes);
    ResidencyCounters::OnUnmap(entry.mappedBytes);

    printf("[ResidencyManager] Evicted '%s': freed %zu bytes\n", name.c_str(), entry.mappedBytes);
    return true;
}

bool ResidencyManager::EvictToMakeRoom(size_t needBytes)
{
    DeferredResidencyCallbacks observers;
    std::lock_guard<std::mutex> lock(mutex_);
    return EvictToMakeRoomLocked(needBytes, observers);
}

bool ResidencyManager::EvictToMakeRoomLocked(size_t needBytes, DeferredResidencyCallbacks& observers)
{
    // Assumes mutex is already held by caller.
    if (!initialized_ || needBytes == 0) return false;
    const bool oversize = needBytes > config_.maxResidentBytes;
    if (oversize && config_.oversizePolicy != ResidencyConfig::OversizePolicy::DedicatedWindow)
        return false;
    // Dedicated windows are exclusive; ordinary admissions must obey the budget.
    const size_t allowedExisting = oversize ? 0 : config_.maxResidentBytes - needBytes;
    if (currentResidentBytes_ <= allowedExisting)
    {
        return true;  // Already enough room
    }

    size_t freed = 0;
    const size_t target = currentResidentBytes_ - allowedExisting;

    // Build LRU list: evictable tensors sorted by lastUseSequence
    std::vector<std::pair<uint64_t, std::string>> candidates;
    for (auto& kv : residents_)
    {
        if (kv.second.state == TensorResidencyState::EvictPending && kv.second.leaseCount == 0)
        {
            candidates.push_back({kv.second.lastUseSequence, kv.first});
        }
    }
    size_t available = 0;
    for (const auto& cand : candidates)
    {
        const size_t bytes = residents_.at(cand.second).mappedBytes;
        if (bytes >= target - available) { available = target; break; }
        available += bytes;
    }
    if (available < target) return false;
    std::sort(candidates.begin(), candidates.end());

    for (auto& cand : candidates)
    {
        if (freed >= target)
            break;
        const std::string& name = cand.second;
        auto resIt = residents_.find(name);
        if (resIt == residents_.end())
            continue;
        ResidentTensor& entry = resIt->second;

        if (entry.leaseCount != 0 || entry.state == TensorResidencyState::Computing)
            continue;

        const size_t entryBytes = entry.mappedBytes;
        UnmapTensor(name, entry);
        freed += entryBytes;
        currentResidentBytes_ -= entryBytes;
        totalEvictions_++;

        observers.add(cbOnEvict_, entryBytes);
        observers.add(cbOnUnmap_, entryBytes);
        ResidencyCounters::OnEvict(entryBytes);
        ResidencyCounters::OnUnmap(entryBytes);

        entry.state = TensorResidencyState::Cold;
        printf("[ResidencyManager] LRU evicted '%s': freed %zu bytes\n", name.c_str(), entryBytes);
    }
    return freed >= target;
}

// ============================================================================
// Mapping / Remapping
// ============================================================================
bool ResidencyManager::MapTensor(const std::string& name, ResidentTensor& entry)
{
    // Platform-specific memory mapping implementation.
    // This is a stub; the actual implementation depends on the platform
    // and whether the source is file-backed or memory-backed.
    (void)name;
    (void)entry;
    return false;
}

bool ResidencyManager::UnmapTensor(const std::string& name, ResidentTensor& entry)
{
    (void)name;
    (void)entry;
    return false;
}

bool ResidencyManager::RemapTensor(const std::string& name, ResidentTensor& entry)
{
    (void)name;
    (void)entry;
    return false;
}

size_t ResidencyManager::AlignedSize(size_t bytes) const
{
    if (bytes == 0) return 0;
    const size_t align = config_.pageAlignment;
    return (bytes + align - 1) & ~(align - 1);
}

size_t ResidencyManager::AlignedOffset(size_t offset) const
{
    if (offset == 0) return 0;
    const size_t align = config_.pageAlignment;
    return (offset + align - 1) & ~(align - 1);
}

void ResidencyManager::UpdatePeakBytes()
{
    if (currentResidentBytes_ > peakResidentBytes_)
        peakResidentBytes_ = currentResidentBytes_;
}

void ResidencyManager::InvokeCounterCallbacks()
{
    // Called under mutex_ to propagate accounting to callbacks
    // Implementation depends on specific callback setup
}

// ============================================================================
// Queries
// ============================================================================
size_t ResidencyManager::GetActiveLeaseCount() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    size_t count = 0;
    for (const auto& kv : residents_)
        count += kv.second.leaseCount;
    return count;
}

size_t ResidencyManager::GetRegisteredTensorCount() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return sources_.size();
}

size_t ResidencyManager::GetRegisteredBytes() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return registeredBytes_;
}

size_t ResidencyManager::GetOpenBackingFileCount() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    size_t count = 0;
    for (const auto& kv : backingFiles_)
        if (!kv.second.expired()) ++count;
    return count;
}

TensorResidencyState ResidencyManager::GetTensorState(const std::string& name) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = residents_.find(name);
    return (it != residents_.end()) ? it->second.state : TensorResidencyState::Cold;
}

// ============================================================================
// Diagnostics
// ============================================================================
void ResidencyManager::PrintStats() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    printf("[ResidencyManager] Stats: registered=%zu resident=%zu peak=%zu budget=%zu "
           "acquires=%llu releases=%llu evictions=%llu remaps=%llu\n",
           registeredBytes_, currentResidentBytes_, peakResidentBytes_, config_.maxResidentBytes,
           (unsigned long long)totalAcquires_, (unsigned long long)totalReleases_,
           (unsigned long long)totalEvictions_, (unsigned long long)totalRemaps_);
}

void ResidencyManager::DumpResidentTensors() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& kv : residents_) {
        if (kv.second.data) {
            printf("  %s: state=%d bytes=%zu gen=%llu leases=%zu seq=%llu\n",
                   kv.first.c_str(), (int)kv.second.state, kv.second.mappedBytes,
                   (unsigned long long)kv.second.generation, kv.second.leaseCount,
                   (unsigned long long)kv.second.lastUseSequence);
        }
    }
}

void ResidencyManager::SetCounterCallbacks(
    std::function<void(size_t)> onAcquire,
    std::function<void(size_t)> onRelease,
    std::function<void(size_t)> onMap,
    std::function<void(size_t)> onUnmap,
    std::function<void(size_t)> onEvict,
    std::function<void()> onStaleLease,
    std::function<void()> onResidencyError)
{
    cbOnAcquire_ = std::move(onAcquire);
    cbOnRelease_ = std::move(onRelease);
    cbOnMap_ = std::move(onMap);
    cbOnUnmap_ = std::move(onUnmap);
    cbOnEvict_ = std::move(onEvict);
    cbOnStaleLease_ = std::move(onStaleLease);
    cbOnResidencyError_ = std::move(onResidencyError);
}

} // namespace Deep2