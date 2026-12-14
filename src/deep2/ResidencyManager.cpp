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

bool ResidencyManager::RegisterFileTensor(const std::string& name, const std::string& path,
                                           size_t fileOffset, size_t tensorBytes, uint32_t shardId,
                                           uint64_t logicalExtent)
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
    if (!file) file = std::make_shared<std::ifstream>(canonical, std::ios::binary | std::ios::ate);
    if (!file->is_open()) return false;
    file->clear();
    // For REAPSELF package-backed tensors (logicalExtent != 0), the physical
    // compressed file size is not the logical address-space boundary. Tensor
    // offsets point into the reconstructed GGUF coordinate space, which can
    // exceed the compressed package's physical file size. Skip the physical
    // size validation and rely solely on the package logical extent check
    // below. Ordinary GGUF-backed tensors (logicalExtent == 0) still validate
    // against the physical file size.
    uint64_t extent;
    if (logicalExtent != 0) {
        extent = logicalExtent;
    } else {
        if (!*file) return false;
        const auto length = file->tellg();
        if (length < std::streampos(0)) return false;
        extent = static_cast<uint64_t>(length);
    }
    // Overflow-safe range check: offset <= extent && length <= extent - offset
    if (fileOffset > extent || tensorBytes > extent - fileOffset)
        return false;
    SourceTensor src;
    src.fileOffset = fileOffset;
    src.tensorBytes = tensorBytes;
    src.shardId = shardId;
    src.backingFile = file;
    const auto cached = backingFiles_.try_emplace(key, file);
    if (!cached.second) cached.first->second = file;
    try {
        sources_.emplace(name, std::move(src));
    } catch (...) {
        if (cached.second) backingFiles_.erase(cached.first);
        throw;
    }
    registeredBytes_ += tensorBytes;
    return true;
}

// AcquireLease is defined inline in ResidencyManager.hpp (pins after
// allocating the owned name); a second out-of-line body would be a redefinition.

bool ResidencyManager::AcquireTensor(const std::string& name,
                                     void*& outData,
                                     size_t& outBytes,
                                     uint64_t& outGeneration)
{
    return AcquireTensorImpl(name, outData, outBytes, outGeneration, std::nullopt);
}

void ResidencyManager::UpdatePeakBytes()
{
    if (currentResidentBytes_ > peakResidentBytes_)
        peakResidentBytes_ = currentResidentBytes_;
}

size_t ResidencyManager::GetOpenBackingFileCount() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    size_t count = 0;
    for (const auto& kv : backingFiles_)
        if (!kv.second.expired()) ++count;
    return count;
}

void ResidencyManager::StopPrefetch() noexcept
{
    std::vector<std::future<void>> pending;
    {
        std::lock_guard<std::mutex> lock(prefetchMutex_);
        prefetchClosing_ = true;
        pending.reserve(prefetchFutures_.size());
        for (auto& f : prefetchFutures_) {
            if (f.valid()) pending.push_back(std::move(f));
        }
        prefetchFutures_.clear();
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

bool ResidencyManager::RegisterOwnedTensor(const std::string& name, size_t fileOffset, size_t tensorBytes,
                                           std::shared_ptr<const void> source, uint32_t shardId)
{
    const void* data = source.get();
    if (!data || source.use_count() == 0) return false;
    return RegisterTensorImpl(name, fileOffset, tensorBytes, data, shardId, std::move(source));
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

size_t ResidencyManager::AlignedOffset(size_t offset) const
{
    size_t align = config_.pageAlignment;
    return (offset / align) * align;
}

bool ResidencyManager::CancelQueuedAsync()
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_ || shutdownAdmissionClosed_ || lifecycleEpoch_ == (std::numeric_limits<uint64_t>::max)()) return false;
    ++lifecycleEpoch_;
    return true;
}

void ResidencyManager::InvokeCounterCallbacks()
{
    // Called under mutex_ to propagate accounting to callbacks
    // Implementation depends on specific callback setup
}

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

std::future<ResidencyLease> ResidencyManager::AcquireAsync(const std::string& name)
{
    auto promise = std::make_shared<std::promise<ResidencyLease>>();
    auto result = promise->get_future();
    uint64_t epoch = 0;
    // Teardown in progress (Reset/Shutdown/destructor): reject with an
    // invalid lease rather than an empty future.
    if (shuttingDown_.load(std::memory_order_acquire)) {
        promise->set_value(ResidencyLease{});
        return result;
    }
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

bool ResidencyManager::RegisterTensor(const std::string& name, size_t fileOffset, size_t tensorBytes,
                                      const void* sourceData, uint32_t shardId)
{
    return RegisterTensorImpl(name, fileOffset, tensorBytes, sourceData, shardId, {});
}

size_t ResidencyManager::GetRegisteredTensorCount() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return sources_.size();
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

size_t ResidencyManager::GetActiveLeaseCount() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    size_t count = 0;
    for (const auto& kv : residents_)
        count += kv.second.leaseCount;
    return count;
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
        fileOffset > (std::numeric_limits<size_t>::max() - tensorBytes))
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

void ResidencyManager::DrainPendingPrefetches()
{
    // Move pending futures out under lock, then wait for each outside the lock
    // so callbacks can run without holding mutex_.
    std::vector<std::future<void>> prefetchFutures;
    std::deque<std::shared_future<ResidencyLease>> acquireFutures;
    {
        std::lock_guard<std::mutex> lk(prefetchMutex_);
        prefetchFutures.swap(prefetchFutures_);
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

bool ResidencyManager::UnregisterTensor(const std::string& name)
{
    // Keep the removed source alive until after releasing mutex_, because an
    // externally supplied shared owner can have a user-defined deleter.
    SourceTensor removed;
    DeferredResidencyCallbacks observers;
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_ || shutdownAdmissionClosed_ || lifecycleEpoch_ == (std::numeric_limits<uint64_t>::max)()) return false;
    auto src = sources_.find(name);
    if (src == sources_.end() || src->second.tensorBytes > registeredBytes_) return false;
    auto res = residents_.find(name);
    if (res != residents_.end()) {
        auto& entry = res->second;
        if (entry.leaseCount != 0 || entry.state == TensorResidencyState::Computing) return false;
        if (entry.data) {
            const auto bytes = entry.mappedBytes;
            if (bytes > currentResidentBytes_) return false;
            UnmapTensor(name, entry);
            currentResidentBytes_ -= bytes;
            ResidencyCounters::OnUnmap(bytes);
            observers.add(cbOnUnmap_, bytes);
        }
        residents_.erase(res);
    }
    registeredBytes_ -= src->second.tensorBytes;
    removed = std::move(src->second);
    sources_.erase(src);
    // Pending requests must not accidentally acquire a re-registered name.
    ++lifecycleEpoch_;
    return true;
}

size_t ResidencyManager::GetRegisteredBytes() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return registeredBytes_;
}

// ============================================================================
// Restored implementations (source: git d2fdcc65e9 = 2b4ac93bb6 + fail-closed
// eviction accounting). The 04be584d merge replaced these with stubs or dropped them.
// ============================================================================

ResidencyLease ResidencyManager::AcquireLeaseForEpoch(const std::string& name, uint64_t epoch)
{
    std::string ownedName(name);
    void* data = nullptr;
    size_t bytes = 0;
    uint64_t generation = 0;
    if (AcquireTensorImpl(ownedName, data, bytes, generation, epoch))
        return ResidencyLease(this, std::move(ownedName), data, bytes, generation);
    return {};
}

bool ResidencyManager::AcquireTensorImpl(const std::string& name, void*& outData, size_t& outBytes,
                                         uint64_t& outGeneration, std::optional<uint64_t> epoch)
{
    DeferredResidencyCallbacks observers;
    std::lock_guard<std::mutex> lock(mutex_);
    outData = nullptr;
    outBytes = 0;
    outGeneration = 0;

    if (epoch && *epoch != lifecycleEpoch_) return false;
    if (shutdownAdmissionClosed_) return false;
    if (!initialized_)
    {
        fprintf(stderr, "[ResidencyManager] ERROR: not initialized\n");
        observers.add(cbOnResidencyError_);
        ResidencyCounters::OnResidencyError();
        return false;
    }

    // Check source exists
    auto srcIt = sources_.find(name);
    if (srcIt == sources_.end())
    {
        fprintf(stderr, "[ResidencyManager] ERROR: unknown tensor '%s'\n", name.c_str());
        observers.add(cbOnResidencyError_);
        ResidencyCounters::OnTensorAcquireFailure();
        return false;
    }

    const size_t needBytes = srcIt->second.tensorBytes;

    // Check oversize policy
    if (AlignedSize(needBytes) > config_.maxResidentBytes && config_.oversizePolicy == ResidencyConfig::OversizePolicy::Fail)
    {
        fprintf(stderr, "[ResidencyManager] ERROR: tensor '%s' (%zu bytes) exceeds maxResidentBytes (%zu)\n",
                name.c_str(), needBytes, config_.maxResidentBytes);
        observers.add(cbOnResidencyError_);
        ResidencyCounters::OnTensorAcquireFailure();
        return false;
    }

    // Already resident?
    auto resIt = residents_.find(name);
    if (resIt != residents_.end())
    {
        ResidentTensor& entry = resIt->second;
        if (entry.state == TensorResidencyState::Warm || entry.state == TensorResidencyState::Computing ||
            entry.state == TensorResidencyState::EvictPending)
        {
            // Reuse existing mapping
            if (entry.leaseCount == (std::numeric_limits<size_t>::max)()) return false;
            entry.leaseCount++;
            entry.state = TensorResidencyState::Computing;
            entry.lastUseSequence = ++useSequence_;
            totalAcquires_++;

            observers.add(cbOnAcquire_, entry.mappedBytes);
            ResidencyCounters::OnAcquire(entry.mappedBytes);

            outData = entry.data;
            outBytes = entry.tensorBytes;
            outGeneration = entry.generation;
            return true;
        }
    }

    if (nextGeneration_ == (std::numeric_limits<uint64_t>::max)()) return false;

    // Need to map — check capacity and evict if necessary
    if (!EvictToMakeRoomLocked(AlignedSize(needBytes), observers))
    {
        fprintf(stderr, "[ResidencyManager] ERROR: cannot make room for '%s' (%zu bytes)\n", name.c_str(), needBytes);
        observers.add(cbOnResidencyError_);
        ResidencyCounters::OnTensorAcquireFailure();
        return false;
    }

    // Create new resident entry
    ResidentTensor entry;
    entry.name = name;
    entry.tensorOffset = srcIt->second.fileOffset;
    entry.tensorBytes = needBytes;
    entry.mappedBytes = AlignedSize(needBytes);
    entry.mappedOffset = AlignedOffset(entry.tensorOffset);
    entry.generation = ++nextGeneration_;
    entry.leaseCount = 1;
    entry.state = TensorResidencyState::Computing;
    entry.lastUseSequence = ++useSequence_;

    // Map
    if (!MapTensor(name, entry))
    {
        fprintf(stderr, "[ResidencyManager] ERROR: failed to map '%s'\n", name.c_str());
        observers.add(cbOnResidencyError_);
        ResidencyCounters::OnMappingError();
        return false;
    }

    // Validate against source if enabled
    if (config_.validateOnRemap && srcIt->second.sourceData)
    {
        if (memcmp(entry.data, srcIt->second.sourceData, needBytes) != 0)
        {
            fprintf(stderr, "[ResidencyManager] ERROR: remap validation failed for '%s'\n", name.c_str());
            UnmapTensor(name, entry);
            observers.add(cbOnResidencyError_);
            ResidencyCounters::OnResidencyError();
            return false;
        }
    }

    ResidentTensor* committed = nullptr;
    try {
        // Allocate the registry node before transferring ownership of the view.
        auto it = residents_.try_emplace(name).first;
        it->second = std::move(entry);
        committed = &it->second;
    } catch (...) {
        UnmapTensor(name, entry);
        throw;
    }
    currentResidentBytes_ += committed->mappedBytes;
    totalAcquires_++;
    totalRemaps_++;
    UpdatePeakBytes();

    observers.add(cbOnAcquire_, committed->mappedBytes);
    observers.add(cbOnMap_, committed->mappedBytes);
    ResidencyCounters::OnAcquire(committed->mappedBytes);
    ResidencyCounters::OnMap(committed->mappedBytes);
    ResidencyCounters::OnRemap(committed->mappedBytes);

    outData = committed->data;
    outBytes = committed->tensorBytes;
    outGeneration = committed->generation;

    printf("[ResidencyManager] Acquired '%s': data=%p bytes=%zu gen=%llu\n", name.c_str(), committed->data,
           committed->tensorBytes, (unsigned long long)committed->generation);
    return true;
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

    // Invalid accounting is not an authorization to free the view and then
    // wrap the resident-byte counter. Leave ownership unchanged on failure.
    const size_t bytes = entry.mappedBytes;
    if (!entry.data || !bytes || bytes > currentResidentBytes_) {
        ResidencyCounters::OnResidencyError();
        observers.add(cbOnResidencyError_);
        return false;
    }
    UnmapTensor(name, entry);
    entry.state = TensorResidencyState::Cold;
    // A new mapping receives a fresh manager-wide generation.
    currentResidentBytes_ -= bytes;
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
    // First validate every prospective retirement while the manager mutex
    // is held. Do not begin unmapping if the ledger cannot pay for the set of
    // mappings required to satisfy this demand.
    std::sort(candidates.begin(), candidates.end());
    size_t cumulativeCharge = 0;
    for (const auto& cand : candidates)
    {
        const auto& entry = residents_.at(cand.second);
        const size_t bytes = entry.mappedBytes;
        if (!entry.data || bytes == 0 ||
            cumulativeCharge > currentResidentBytes_ ||
            bytes > currentResidentBytes_ - cumulativeCharge) {
            observers.add(cbOnResidencyError_);
            ResidencyCounters::OnResidencyError();
            return false;
        }
        cumulativeCharge += bytes;
        available += (std::min)(bytes, target - available);
        if (available >= target) break;
    }
    if (available < target) return false;

    for (auto& cand : candidates)
    {
        if (freed >= target)
            break;
        const std::string& name = cand.second;
        auto resIt = residents_.find(name);
        if (resIt == residents_.end())
            continue;
        ResidentTensor& entry = resIt->second;
        if (entry.state != TensorResidencyState::EvictPending || entry.leaseCount != 0)
            continue;

        const size_t entryBytes = entry.mappedBytes;
        // Defensive recheck: never mutate ownership or counters on a
        // mismatched resident-byte charge.
        if (!entry.data || !entryBytes || entryBytes > currentResidentBytes_)
            return false;
        UnmapTensor(name, entry);
        entry.state = TensorResidencyState::Cold;
        currentResidentBytes_ -= entryBytes;
        freed += (std::min)(entryBytes, target - freed);
        totalEvictions_++;

        observers.add(cbOnEvict_, entryBytes);
        observers.add(cbOnUnmap_, entryBytes);
        ResidencyCounters::OnEvict(entryBytes);
        ResidencyCounters::OnUnmap(entryBytes);

        printf("[ResidencyManager] EvictToMakeRoom: evicted '%s' (%zu bytes)\n", name.c_str(), entryBytes);
    }

    return currentResidentBytes_ <= allowedExisting;
}

bool ResidencyManager::MapTensor(const std::string& name, ResidentTensor& entry)
{
    // Platform-specific mapping using actual memory-mapped files
    auto srcIt = sources_.find(name);
    if (srcIt == sources_.end())
    {
        fprintf(stderr, "[ResidencyManager] ERROR: source not found for '%s'\n", name.c_str());
        return false;
    }

    const SourceTensor& src = srcIt->second;
    if (!src.sourceData && !src.backingFile) return false;

#ifdef _WIN32
    entry.data = _aligned_malloc(entry.mappedBytes, config_.pageAlignment);
#else
    entry.data = aligned_alloc(config_.pageAlignment, entry.mappedBytes);
#endif
    if (!entry.data) return false;
    if (src.sourceData) {
        memcpy(entry.data, src.sourceData, entry.tensorBytes);
    } else {
        auto& file = *src.backingFile;
        file.clear();
        file.seekg(static_cast<std::streamoff>(src.fileOffset), std::ios::beg);
        if (!file) {
            UnmapTensor(name, entry);
            return false;
        }
        size_t done = 0;
        constexpr size_t chunkLimit = 1024 * 1024;
        while (done < entry.tensorBytes) {
            const size_t chunk = (std::min)(chunkLimit, entry.tensorBytes - done);
            file.read(static_cast<char*>(entry.data) + done, static_cast<std::streamsize>(chunk));
            if (file.gcount() != static_cast<std::streamsize>(chunk) || !file) {
                UnmapTensor(name, entry);
                return false;
            }
            done += chunk;
        }
    }
    if (entry.mappedBytes > entry.tensorBytes)
        memset(static_cast<uint8_t*>(entry.data) + entry.tensorBytes, 0,
               entry.mappedBytes - entry.tensorBytes);

    return true;
}

bool ResidencyManager::UnmapTensor(const std::string& name, ResidentTensor& entry)
{
    (void)name;
    if (entry.data)
    {
#ifdef _WIN32
        _aligned_free(entry.data);
#else
        free(entry.data);
#endif
        entry.data = nullptr;
    }
    entry.state = TensorResidencyState::Cold;
    return true;
}

bool ResidencyManager::RemapTensor(const std::string& name, ResidentTensor& entry)
{
    UnmapTensor(name, entry);
    if (nextGeneration_ == (std::numeric_limits<uint64_t>::max)()) return false;
    entry.generation = ++nextGeneration_;
    return MapTensor(name, entry);
}

size_t ResidencyManager::AlignedSize(size_t bytes) const
{
    size_t align = config_.pageAlignment;
    return ((bytes + align - 1) / align) * align;
}

TensorResidencyState ResidencyManager::GetTensorState(const std::string& name) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = residents_.find(name);
    if (it == residents_.end())
        return TensorResidencyState::Cold;
    return it->second.state;
}

void ResidencyManager::PrintStats() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    printf("\n============================================================\n");
    printf("ResidencyManager Stats\n");
    printf("============================================================\n");
    printf("currentResidentBytes = %zu\n", currentResidentBytes_);
    printf("peakResidentBytes    = %zu\n", peakResidentBytes_);
    printf("maxResidentBytes     = %zu\n", config_.maxResidentBytes);
    printf("totalAcquires        = %llu\n", (unsigned long long)totalAcquires_);
    printf("totalReleases        = %llu\n", (unsigned long long)totalReleases_);
    printf("totalEvictions       = %llu\n", (unsigned long long)totalEvictions_);
    printf("totalRemaps          = %llu\n", (unsigned long long)totalRemaps_);
    size_t activeLeases = 0;
    for (const auto& kv : residents_)
    {
        activeLeases += kv.second.leaseCount;
    }
    printf("activeLeases         = %zu\n", activeLeases);
    printf("residentTensors      = %zu\n", residents_.size());
    printf("============================================================\n");
}

void ResidencyManager::DumpResidentTensors() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    printf("\n--- Resident Tensors ---\n");
    for (const auto& kv : residents_)
    {
        const ResidentTensor& e = kv.second;
        const char* stateStr = "Unknown";
        switch (e.state)
        {
            case TensorResidencyState::Cold:
                stateStr = "Cold";
                break;
            case TensorResidencyState::Loading:
                stateStr = "Loading";
                break;
            case TensorResidencyState::Warm:
                stateStr = "Warm";
                break;
            case TensorResidencyState::Uploading:
                stateStr = "Uploading";
                break;
            case TensorResidencyState::Hot:
                stateStr = "Hot";
                break;
            case TensorResidencyState::Computing:
                stateStr = "Computing";
                break;
            case TensorResidencyState::EvictPending:
                stateStr = "EvictPending";
                break;
            case TensorResidencyState::Failed:
                stateStr = "Failed";
                break;
        }
        printf("  '%s': state=%s data=%p bytes=%zu/%zu gen=%llu leases=%zu seq=%llu\n", e.name.c_str(), stateStr,
               e.data, e.tensorBytes, e.mappedBytes, (unsigned long long)e.generation, e.leaseCount,
               (unsigned long long)e.lastUseSequence);
    }
    printf("------------------------\n");
}

void ResidencyManager::SetCounterCallbacks(std::function<void(size_t)> onAcquire, std::function<void(size_t)> onRelease,
                                           std::function<void(size_t)> onMap, std::function<void(size_t)> onUnmap,
                                           std::function<void(size_t)> onEvict, std::function<void()> onStaleLease,
                                           std::function<void()> onResidencyError)
{
    std::lock_guard<std::mutex> lock(mutex_);
    cbOnAcquire_ = onAcquire;
    cbOnRelease_ = onRelease;
    cbOnMap_ = onMap;
    cbOnUnmap_ = onUnmap;
    cbOnEvict_ = onEvict;
    cbOnStaleLease_ = onStaleLease;
    cbOnResidencyError_ = onResidencyError;
}

} // namespace Deep2
