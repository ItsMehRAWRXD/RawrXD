// ============================================================================
// ElasticResidencyManager.cpp
// VAL-051.7+ � Unified tensor residency implementation
// ============================================================================

#include "ElasticResidencyManager.hpp"
#include "lavapath/BatchD_UnifiedAsyncMove.hpp"
#include "lavapath/FreeTokenMicroZone.hpp"
#include "lavapath/FutureConsumerSpace.hpp"
#include "vwa/VwaPhysical.hpp"
#include "QuantKernelRegistry.hpp"
#include "ResidencyTrace.hpp"
#include "TelemetrySinks.hpp"
#include "StreamTransferCounters.hpp"
#include <cstdio>
#include <cstring>
#include <algorithm>
#include <stdexcept>
#include <limits>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#include <fcntl.h>
#endif

#include "VwaRangeAbi.hpp"
#include "VwaRangePopulate.hpp"
#include "QuantTypeTable.hpp"
namespace Deep2 {

namespace {
// Map Elastic TensorFormat ? certified quant blockBytes (no second GGML table).
unsigned long BlockBytesForFormat(TensorFormat fmt) {
    uint32_t ggml = 0;
    switch (fmt) {
    case TensorFormat::FP32: ggml = 0; break;
    case TensorFormat::FP16: ggml = 1; break;
    case TensorFormat::Q4_0: ggml = 2; break;
    case TensorFormat::Q4_1: ggml = 3; break;
    case TensorFormat::Q5_0: ggml = 6; break;
    case TensorFormat::Q5_1: ggml = 7; break;
    case TensorFormat::Q8_0: ggml = 8; break;
    case TensorFormat::Q2_K: ggml = 10; break;
    case TensorFormat::Q3_K: ggml = 11; break;
    case TensorFormat::Q4_K: ggml = 12; break;
    case TensorFormat::Q5_K: ggml = 13; break;
    case TensorFormat::Q6_K: ggml = 14; break;
    default: return 0;
    }
    return static_cast<unsigned long>(QuantTypeBlockBytes(ggml));
}

// Host VirtualAlloc is not GPU DMA � B7 must not seal on this path.
std::atomic<uint64_t> g_vwaHostStagingHot{0};
std::atomic<uint64_t> g_vwaHotWithNullGpu{0};
} // namespace

// ============================================================================
// Lifecycle
// ============================================================================
ElasticResidencyManager::ElasticResidencyManager() = default;

ElasticResidencyManager::~ElasticResidencyManager() {
    Shutdown();
}

bool ElasticResidencyManager::Initialize(const ElasticResidencyConfig& config) {
    std::lock_guard<std::mutex> lock(tensorsMutex_);
    if (initialized_.load()) {
        printf("[ElasticResidencyManager] Already initialized\n");
        return true;
    }
    config_ = config;
    initialized_.store(true);
    shutdownRequested_.store(false);

    /* DualStick/Vulkan: weights already device-resident. Scheduler + GhostCache
     * raced FreeToken/FutureConsumer and AV'd at generate (STACK elastic=1).
     * Passiveive mode = registry + hit accounting only. */
    if (config_.suppressHostVramMoves) {
        ghostCache_.reset();
        printf("[ElasticResidencyManager] PASSIVE vulkan/DualStick "
               "(no scheduler, no GhostCache)\n");
    } else {
        if (config_.useGhostCache) {
            ghostCache_ = std::make_unique<GhostCache>(config_.ghostCacheCapacity);
            printf("[ElasticResidencyManager] GhostCache enabled: capacity=%zu entries\n",
                   config_.ghostCacheCapacity);
        }
        schedulerThread_ = std::thread(&ElasticResidencyManager::SchedulerThreadBody, this);
    }

    /* FreeToken micro-zones: fixed Hot sticks for 120B+ stream (never realloc). */
    {
        const char* ft = std::getenv("FREETOKEN_MICROZONE");
        if ((!ft || ft[0] != '0') && !freetoken::Pool().live) {
            size_t zb = FREETOKEN_ZONE_BYTES;
            if (config_.maxHotBytes && config_.maxHotBytes < zb * FREETOKEN_ZONE_COUNT)
                zb = config_.maxHotBytes / FREETOKEN_ZONE_COUNT;
            if (zb < (1ull << 20)) zb = (1ull << 20);
            freetoken::Init(zb, /*sticks=*/4); /* N-way >2 sticks rubbed */
            future::InitFromPhysicalPool();
            freetoken::EmitWitness(stderr);
            future::EmitLaw(stderr);
        }
    }

    printf("[ElasticResidencyManager] Initialized: warmCompressed=%zu MB, warmStaged=%zu MB, hot=%zu MB, lookahead=%u\n",
           config_.maxWarmCompressedBytes / (1024*1024),
           config_.maxWarmStagedBytes / (1024*1024),
           config_.maxHotBytes / (1024*1024),
           config_.prefetchLookahead);
    return true;
}

void ElasticResidencyManager::ApplyDynamicCaps(const ElasticResidencyConfig& caps) {
    // Keep used = max; only publish fields that are dynamic budgets/lookahead.
    const size_t warmUsed = warmCompressedUsed_.load();
    const size_t stagedUsed = warmStagedUsed_.load();
    const size_t hotUsed = hotUsed_.load();
    if (caps.maxWarmCompressedBytes >= warmUsed)
        config_.maxWarmCompressedBytes = caps.maxWarmCompressedBytes;
    if (caps.maxWarmStagedBytes >= stagedUsed)
        config_.maxWarmStagedBytes = caps.maxWarmStagedBytes;
    if (caps.maxHotBytes >= hotUsed)
        config_.maxHotBytes = caps.maxHotBytes;
    config_.prefetchLookahead = caps.prefetchLookahead;
    if (caps.moeHotExpertCount)
        config_.moeHotExpertCount = caps.moeHotExpertCount;
}

void ElasticResidencyManager::Shutdown() {
    if (!initialized_.load()) return;

    // Admission and shutdown must share the same serialization point.
    // Refuse teardown before stopping the scheduler: a rejected shutdown
    // must leave a fully operational manager, not an initialized instance
    // with a dead scheduler thread.
    {
        std::lock_guard<std::mutex> lock(tensorsMutex_);
        size_t liveTensorLeases = 0;
        size_t inFlightOps = 0;
        for (auto& kv : tensors_) {
            auto& t = *kv.second;
            liveTensorLeases += t.leaseCount.load(std::memory_order_acquire);
            inFlightOps += t.inFlightOps.load(std::memory_order_acquire);
        }
        if (liveTensorLeases != 0 || inFlightOps != 0 || !rangeLeases_.empty() ||
            rangeAcquisitions_.load(std::memory_order_acquire) != 0) {
            fprintf(stderr,
                    "[ElasticResidencyManager] ERROR: refusing shutdown: tensor_leases=%zu "
                    "in_flight=%zu range_leases=%zu pending_acquisitions=%zu\n",
                    liveTensorLeases, inFlightOps, rangeLeases_.size(),
                    rangeAcquisitions_.load(std::memory_order_relaxed));
            return;
        }
        shutdownRequested_.store(true, std::memory_order_release);
    }
    queueCv_.notify_all();
    stateCv_.notify_all();  // unblock WaitHotReady on shutdown
    if (schedulerThread_.joinable()) schedulerThread_.join();
    // A passive manager can still accumulate speculative requests and an
    // active scheduler may leave pending work after a shutdown signal.
    // Neither is allowed to execute on a subsequent Initialize generation.
    {
        std::lock_guard<std::mutex> queueLock(queueMutex_);
        std::queue<TransferRequest> empty;
        requestQueue_.swap(empty);
    }

    std::lock_guard<std::mutex> lock(tensorsMutex_);
    // The scheduler is joined and new acquisitions have been disabled.
    for (auto& kv : tensors_) {
        auto& t = *kv.second;
        if (t.compressedData) {
#ifdef _WIN32
            VirtualFree(t.compressedData, 0, MEM_RELEASE);
#else
            free(t.compressedData);
#endif
            t.compressedData = nullptr;
        }
        if (t.stagedData) {
#ifdef _WIN32
            VirtualFree(t.stagedData, 0, MEM_RELEASE);
#else
            free(t.stagedData);
#endif
            t.stagedData = nullptr;
        }
        // The legacy ExecuteRamToVram path creates a host allocation via
        // VirtualAlloc/aligned_alloc. It is owned by this manager, not by a
        // Vulkan device backend; forgetting this pointer leaked host memory
        // on every clean shutdown with Hot staging still resident.
        if (t.gpuData) {
#ifdef _WIN32
            VirtualFree(t.gpuData, 0, MEM_RELEASE);
#else
            free(t.gpuData);
#endif
            t.gpuData = nullptr;
        }
        t.gpuBytes = 0;
    }

    tensors_.clear();
    warmCompressedUsed_ = 0;
    warmStagedUsed_ = 0;
    hotUsed_ = 0;
    tickDrivenWarmupAccepted_.store(false, std::memory_order_release);
    freetoken::Shutdown();
    initialized_.store(false, std::memory_order_release);

    printf("[ElasticResidencyManager] Shutdown complete\n");
}

// ============================================================================
// Tensor Registration
// ============================================================================
bool ElasticResidencyManager::RegisterTensor(
    const std::string& name,
    uint32_t layerIndex,
    uint32_t expertIndex,
    size_t fileOffset,
    size_t compressedBytes,
    TensorFormat nativeFormat,
    const void* sourceData,
    uint32_t shardId)
{
    std::lock_guard<std::mutex> lock(tensorsMutex_);
    if (!initialized_.load(std::memory_order_acquire) ||
        shutdownRequested_.load(std::memory_order_acquire)) {
        fprintf(stderr, "[ElasticResidencyManager] ERROR: not initialized or shutting down\n");
        return false;
    }
    // Tensor names are identities, not aliases. Re-registering the same
    // physical geometry is idempotent, but silently accepting a different
    // shard/range/format/source under that name routes reads to stale weights.
    if (name.empty() || compressedBytes == 0 ||
        fileOffset > std::numeric_limits<size_t>::max() - compressedBytes)
        return false;
    auto existing = tensors_.find(name);
    if (existing != tensors_.end()) {
        const auto& t = *existing->second;
        const bool identical =
            t.layerIndex == layerIndex &&
            t.expertIndex == expertIndex &&
            t.fileOffset == fileOffset &&
            t.shardId == shardId &&
            t.compressedBytes == compressedBytes &&
            t.nativeFormat == nativeFormat &&
            t.sourceData == sourceData;
        if (!identical) {
            fprintf(stderr,
                    "[ElasticResidencyManager] ERROR: conflicting registration for tensor '%s'\n",
                    name.c_str());
        }
        return identical;
    }

    auto tensor = std::make_shared<ElasticResidentTensor>();
    tensor->name = name;
    tensor->layerIndex = layerIndex;
    tensor->expertIndex = expertIndex;
    tensor->fileOffset = fileOffset;
    tensor->shardId = shardId;
    tensor->compressedBytes = compressedBytes;
    tensor->sourceData = sourceData;
    tensor->nativeFormat = nativeFormat;
    tensor->state.store(ResidencyState::Cold);
    tensor->generation.store(0);
    tensor->inFlightOps.store(0);
    tensor->lastUseSequence.store(0);
    tensor->predictedNextLayer.store(~0u);

    tensors_.emplace(name, tensor);
    return true;
}

void ElasticResidencyManager::SetPhysicalBackend(vwa::IPhysicalBackend* backend) {
    std::lock_guard<std::mutex> lock(tensorsMutex_);
    if (physicalBackend_ == backend) return;
    // Native range handles retain this raw backend until release. Replacing it
    // while either a handle or an unpublished physical read exists would turn
    // those leases into dangling backend pointers.
    if (!rangeLeases_.empty() ||
        rangeAcquisitions_.load(std::memory_order_acquire) != 0) {
        fprintf(stderr, "[ElasticResidencyManager] ERROR: backend change denied while range ownership is live\n");
        return;
    }
    physicalBackend_ = backend;
}

ElasticResidencyManager::AcquireStatus
ElasticResidencyManager::AcquireRange(const RangeRequest& request, RangeHandle& out) {
    out = {};
    if (!initialized_.load(std::memory_order_acquire) ||
        shutdownRequested_.load(std::memory_order_acquire))
        return AcquireStatus::Failed;
    if (request.byteLength == 0 || request.alignment == 0) return AcquireStatus::Failed;
    auto tensor = FindTensor(request.tensorName);
    if (!tensor || request.byteOffset > tensor->compressedBytes ||
        request.byteLength > tensor->compressedBytes - request.byteOffset)
        return tensor ? AcquireStatus::Failed : AcquireStatus::NotFound;

    // Validate the complete logical address before either host allocation or
    // native device reconstruction. Both the physical offset addition and
    // round-up to the allocation granularity can otherwise wrap.
    if (request.byteLength > static_cast<uint64_t>(std::numeric_limits<size_t>::max()) ||
        static_cast<uint64_t>(tensor->fileOffset) >
            std::numeric_limits<uint64_t>::max() - request.byteOffset)
        return AcquireStatus::Failed;
    const uint64_t absoluteOffset =
        static_cast<uint64_t>(tensor->fileOffset) + request.byteOffset;
    if (absoluteOffset > std::numeric_limits<uint64_t>::max() - request.byteLength)
        return AcquireStatus::Failed;
    const uint64_t rangeEnd = absoluteOffset + request.byteLength;
    const size_t alignment = request.alignment;
    if ((alignment & (alignment - 1)) != 0)
        return AcquireStatus::Failed;
    const size_t requestedBytes = static_cast<size_t>(request.byteLength);
    if (requestedBytes > std::numeric_limits<size_t>::max() - (alignment - 1))
        return AcquireStatus::Failed;

    // Claim an unpublished acquisition before touching the physical backend.
    // Shutdown and SetPhysicalBackend examine this count under the same mutex.
    vwa::IPhysicalBackend* backend = nullptr;
    {
        std::lock_guard<std::mutex> lock(tensorsMutex_);
        if (!initialized_.load(std::memory_order_acquire) ||
            shutdownRequested_.load(std::memory_order_acquire))
            return AcquireStatus::Failed;
        rangeAcquisitions_.fetch_add(1, std::memory_order_acq_rel);
        backend = physicalBackend_;
    }
    struct AcquisitionGuard {
        std::atomic<size_t>& count;
        ~AcquisitionGuard() { count.fetch_sub(1, std::memory_order_acq_rel); }
    } guard{rangeAcquisitions_};

    // BOT12 ER11/ER13: device-native acquisition BEFORE host allocation. A
    // device request never allocates host memory or reads back; it publishes a
    // device-backed handle from ReadDeviceSpans. Strict-native fails closed when
    // the backend lacks native acquisition (no silent host fallback).
    if (request.storageDomain == StorageDomain::Device) {
        if (!backend || !backend->HasNativeDeviceAcquisition())
            return AcquireStatus::Failed;
        std::vector<vwa::IPhysicalBackend::DeviceSpan> spans;
        // A provider may return the same owned lease in multiple spans.
        // Unwind every *distinct* native lease exactly once, including on an
        // exception or a partially completed physical read.
        const auto retireSpans = [&]() {
            for (size_t i = 0; i < spans.size(); ++i) {
                const int id = spans[i].lease;
                if (id < 0) continue;
                bool seen = false;
                for (size_t j = 0; j < i; ++j)
                    if (spans[j].lease == id) { seen = true; break; }
                if (!seen) backend->ReleaseDeviceLease(id);
            }
        };
        bool acquired = false;
        try {
            acquired = backend->ReadDeviceSpans(
                tensor->shardId, absoluteOffset, request.byteLength, spans);
        } catch (...) {
            retireSpans();
            return AcquireStatus::Failed;
        }
        if (!acquired || spans.empty()) {
            retireSpans();
            return AcquireStatus::Failed;
        }
        const uint64_t lease = nextRangeLease_.fetch_add(1, std::memory_order_relaxed);
        RangeLease owned;
        owned.bytes = static_cast<size_t>(request.byteLength);
        owned.storageDomain = StorageDomain::Device;
        owned.backend = backend;

        try {
            // Allocate only after entering the catch boundary, otherwise a
            // bad_alloc between backend acquisition and publication leaks VRAM.
            owned.deviceLeases.reserve(spans.size());
            out.leaseId = lease;
            out.cpuPtr = nullptr;
            out.storageDomain = StorageDomain::Device;
            out.deviceId = request.deviceId;
            out.byteOffset = request.byteOffset;
            out.byteLength = request.byteLength;
            out.deviceSpans.reserve(spans.size());
            uint64_t covered = absoluteOffset;
            for (size_t i = 0; i < spans.size(); ++i) {
                const auto& s = spans[i];
                if (s.lease < 0 || s.decodedBytes == 0 ||
                    s.logicalOffset > std::numeric_limits<uint64_t>::max() - s.decodedBytes)
                    throw std::runtime_error("invalid device span geometry");
                for (size_t j = 0; j < i; ++j) {
                    if (spans[j].lease == s.lease)
                        throw std::runtime_error("duplicate native device lease");
                }
                // A package span can include bytes outside the request
                // (whole decoded block). Its intersection with the request
                // must nevertheless extend coverage without gaps/overlap.
                const uint64_t spanEnd = s.logicalOffset + s.decodedBytes;
                const uint64_t begin = (std::max)(absoluteOffset, s.logicalOffset);
                const uint64_t end = (std::min)(rangeEnd, spanEnd);
                if (begin != covered || end <= begin)
                    throw std::runtime_error("device spans do not cover requested range");
                covered = end;
                DeviceSpanRef r;
                r.lease = s.lease;
                r.logicalOffset = s.logicalOffset;
                r.decodedBytes = s.decodedBytes;
                out.deviceSpans.push_back(r);
                owned.deviceLeases.push_back(s.lease);
            }
            if (covered != rangeEnd)
                throw std::runtime_error("device span coverage ends before range");
            std::lock_guard<std::mutex> lock(tensorsMutex_);
            if (!initialized_.load(std::memory_order_acquire) ||
                shutdownRequested_.load(std::memory_order_acquire))
                throw std::runtime_error("range acquisition cancelled by shutdown");
            if (!rangeLeases_.emplace(lease, std::move(owned)).second)
                throw std::runtime_error("duplicate device range lease");
        } catch (...) {
            retireSpans();
            out = {};
            return AcquireStatus::Failed;
        }

        out.ready = true;
        return AcquireStatus::Ready;
    }
    const size_t reserved = (requestedBytes + alignment - 1) /
                            alignment * alignment;
    if (reserved == 0 || !ReserveWarmCompressed(reserved)) {
        EvictLeastRecentlyUsed(reserved);
        if (reserved == 0 || !ReserveWarmCompressed(reserved)) return AcquireStatus::Failed;
    }
#ifdef _WIN32
    void* data = VirtualAlloc(nullptr, reserved, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
#else
    void* data = aligned_alloc(alignment, reserved);
#endif
    if (!data) { ReleaseWarmCompressed(reserved); return AcquireStatus::Failed; }

    bool ok = false;
    if (tensor->sourceData) {
        std::memcpy(data, static_cast<const uint8_t*>(tensor->sourceData) + request.byteOffset,
                    static_cast<size_t>(request.byteLength));
        ok = true;
    } else if (backend) {
        ok = backend->Read(tensor->shardId,
                                    absoluteOffset,
                                    request.byteLength, data);
    }
    if (!ok) {
#ifdef _WIN32
        VirtualFree(data, 0, MEM_RELEASE);
#else
        free(data);
#endif
        ReleaseWarmCompressed(reserved);
        return AcquireStatus::Failed;
    }
    const uint64_t lease = nextRangeLease_.fetch_add(1, std::memory_order_relaxed);
    bool published = false;
    try {
        std::lock_guard<std::mutex> lock(tensorsMutex_);
        if (initialized_.load(std::memory_order_acquire) &&
            !shutdownRequested_.load(std::memory_order_acquire)) {
            RangeLease owned;
            owned.data = data;
            owned.bytes = requestedBytes;
            owned.reserved = reserved;
            owned.storageDomain = StorageDomain::Host;
            published = rangeLeases_.emplace(lease, std::move(owned)).second;
        }
    } catch (...) {
        published = false;
    }
    if (!published) {
#ifdef _WIN32
        VirtualFree(data, 0, MEM_RELEASE);
#else
        free(data);
#endif
        ReleaseWarmCompressed(reserved);
        return AcquireStatus::Failed;
    }
    out.leaseId = lease;
    out.cpuPtr = data;
    out.byteOffset = request.byteOffset;
    out.byteLength = request.byteLength;
    out.ready = true;
    return AcquireStatus::Ready;
}

bool ElasticResidencyManager::ReleaseRange(uint64_t leaseId) {
    // Serialize range retirement under the registry mutex. Previously two
    // concurrent callers copied the same device lease list before either
    // erased it, enabling double-release of a native GPU lease.
    std::lock_guard<std::mutex> lock(tensorsMutex_);
    auto it = rangeLeases_.find(leaseId);
    if (it == rangeLeases_.end()) return false;
    RangeLease& lease = it->second;

    if (lease.storageDomain == StorageDomain::Device) {
        if (!lease.backend || lease.deviceLeases.empty()) return false;
        std::vector<int> failed;
        failed.reserve(lease.deviceLeases.size());
        for (int deviceLease : lease.deviceLeases) {
            if (!lease.backend->ReleaseDeviceLease(deviceLease))
                failed.push_back(deviceLease);
        }
        if (!failed.empty()) {
            // Only failed handles remain owned; no caller can concurrently
            // retry while this list is being updated.
            lease.deviceLeases = std::move(failed);
            return false;
        }
        rangeLeases_.erase(it);
        return true;
    }

    const void* data = lease.data;
    const size_t reserved = lease.reserved;
    rangeLeases_.erase(it);
#ifdef _WIN32
    VirtualFree(const_cast<void*>(data), 0, MEM_RELEASE);
#else
    free(const_cast<void*>(data));
#endif
    ReleaseWarmCompressed(reserved);
    telemetry_.cpuReleaseCount.fetch_add(1, std::memory_order_relaxed);
    return true;
}

bool ElasticResidencyManager::SetPlannedPlacement(const std::string& name,
                                                  int plannedGpu,
                                                  bool pinned) {
    // Slot values: -2 unset, -1 host, 0..7 maximum physical GPU slots.
    if (plannedGpu < -2 || plannedGpu >= 8) return false;
    std::lock_guard<std::mutex> lock(tensorsMutex_);
    if (!initialized_.load(std::memory_order_acquire) ||
        shutdownRequested_.load(std::memory_order_acquire)) return false;
    auto it = tensors_.find(name);
    if (it == tensors_.end() || !it->second) return false;
    auto& t = *it->second;
    if (t.leaseCount.load(std::memory_order_acquire) != 0 ||
        t.inFlightOps.load(std::memory_order_acquire) != 0)
        return false; // never relocate or re-pin an actively borrowed tensor
    t.plannedGpu = plannedGpu;
    t.policyPinned = pinned;
    return true;
}

std::vector<std::string> ElasticResidencyManager::ListTensorNames() const {
    std::lock_guard<std::mutex> lock(tensorsMutex_);
    std::vector<std::string> out;
    out.reserve(tensors_.size());
    for (const auto& kv : tensors_)
        out.push_back(kv.first);
    return out;
}

int ElasticResidencyManager::GetPlannedGpu(const std::string& name) const {
    // Planned placement is not atomic. Read under the same registry lock as
    // SetPlannedPlacement to prevent torn/stale policy observations.
    std::lock_guard<std::mutex> lock(tensorsMutex_);
    if (!initialized_.load(std::memory_order_acquire) ||
        shutdownRequested_.load(std::memory_order_acquire)) return -2;
    auto it = tensors_.find(name);
    if (it == tensors_.end() || !it->second) return -2;
    return it->second->plannedGpu;
}

// ============================================================================
// State Queries
// ============================================================================
ResidencyState ElasticResidencyManager::GetTensorState(const std::string& name) const {
    auto t = FindTensor(name);
    if (!t) return ResidencyState::Cold;
    return t->state.load();
}

bool ElasticResidencyManager::IsTensorReadyForCompute(const std::string& name) const {
    // A residency label alone is not an available tensor mapping. Check
    // actual storage while holding the lease/eviction ownership mutex.
    std::lock_guard<std::mutex> lock(tensorsMutex_);
    if (!initialized_.load(std::memory_order_acquire) ||
        shutdownRequested_.load(std::memory_order_acquire)) return false;
    auto it = tensors_.find(name);
    if (it == tensors_.end() || !it->second) return false;
    const auto& t = *it->second;
    switch (t.state.load(std::memory_order_acquire)) {
        case ResidencyState::Hot: return t.gpuData != nullptr && t.gpuBytes != 0;
        case ResidencyState::WarmStaged:
            return t.stagedData != nullptr && t.stagedAllocated != 0;
        case ResidencyState::WarmCompressed:
            return t.compressedData != nullptr && t.compressedAllocated != 0;
        default: return false;
    }
}

// ============================================================================
// Synchronous Acquire (CPU path)
// ============================================================================
const void* ElasticResidencyManager::AcquireForCpu(const std::string& name,
                                                    TensorFormat desiredFormat) {
    auto t = FindTensor(name);
    if (!t) {
        fprintf(stderr, "[ElasticResidencyManager] ERROR: tensor '%s' not found\n", name.c_str());
        return nullptr;
    }

    ResidencyState current = t->state.load();

    // Fast path: already in desired format
    if (desiredFormat == t->nativeFormat &&
        (current == ResidencyState::WarmCompressed || current == ResidencyState::Hot)) {
        t->lastUseSequence.fetch_add(1);
        return t->compressedData;
    }
    if (desiredFormat == t->stagedFormat && current == ResidencyState::WarmStaged) {
        t->lastUseSequence.fetch_add(1);
        return t->stagedData;
    }

    // Need to bring into RAM
    if (current == ResidencyState::Cold) {
        auto t0 = std::chrono::steady_clock::now();
        ExecuteNvmeToRam(*t);
        auto t1 = std::chrono::steady_clock::now();
        telemetry_.nvmeReadUs.fetch_add(
            std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count());
    }

    // Need staging?
    if (desiredFormat == TensorFormat::FP32 || desiredFormat == TensorFormat::FP16) {
        if (t->state.load() != ResidencyState::WarmStaged) {
            auto t0 = std::chrono::steady_clock::now();
            ExecuteDequantStage(*t);
            auto t1 = std::chrono::steady_clock::now();
            telemetry_.ramStageUs.fetch_add(
                std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count());
        }
        t->lastUseSequence.fetch_add(1);
        return t->stagedData;
    }

    // Return compressed for quantized CPU kernels
    t->lastUseSequence.fetch_add(1);
    return t->compressedData;
}

void ElasticResidencyManager::ReleaseFromCpu(const std::string& name) {
    // FindTensor takes tensorsMutex_; invoking it under an existing lock
    // deadlocks a non-recursive std::mutex. Resolve directly under this lock.
    std::lock_guard<std::mutex> lock(tensorsMutex_);
    auto it = tensors_.find(name);
    if (it == tensors_.end() || !it->second) return;
    auto t = it->second;

    // Staging may be borrowed by an active compute lease or an in-flight
    // dequant/transfer. Do not free it until both owners have retired.
    // A stale-generation pin is still treated conservatively: never reclaim
    // while any lease counter is nonzero.
    if (t->leaseCount.load(std::memory_order_acquire) != 0 ||
        t->inFlightOps.load(std::memory_order_acquire) != 0) {
        telemetry_.evictionLeaseSkips.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    // Release CPU-side staging buffer and reclaim RAM. The native quantized
    // compressedData is retained so the tensor can be re-staged without a
    // NVMe reload. State returns to WarmCompressed so the next AcquireForCpu
    // with a dequantized format re-stages rather than returning a dangling ptr.
    if (t->stagedData) {
#ifdef _WIN32
        VirtualFree(t->stagedData, 0, MEM_RELEASE);
#else
        free(t->stagedData);
#endif
        ReleaseWarmStaged(t->stagedAllocated);
        t->stagedData = nullptr;
        t->stagedBytes = 0;
        t->stagedAllocated = 0;
        t->stagedFormat = TensorFormat::Unknown;
        t->state.store(ResidencyState::WarmCompressed);
    }

    telemetry_.cpuReleaseCount.fetch_add(1, std::memory_order_relaxed);
}

// ============================================================================
// GhostCache Accounting Helpers
// ============================================================================
void ElasticResidencyManager::AccountGhostAccess(const std::string& name, uint32_t layerIndex) {
    if (!ghostCache_) return;
    // RecordHit returns true iff tensor was previously evicted (in ghost cache).
    // This is the single source of truth for hit/miss classification.
    bool wasGhostHit = ghostCache_->RecordHit(name, layerIndex);
    if (wasGhostHit) {
        telemetry_.ghostHits.fetch_add(1);
    } else {
        telemetry_.ghostMisses.fetch_add(1);
        // Establish ghost history so future reacquisitions become hits.
        ghostCache_->RecordEvict(name, layerIndex);
    }
}

// ============================================================================
// Cyclone Contract: AcquireTensor / ReleaseTensor
// ============================================================================
ElasticResidencyManager::AcquireStatus ElasticResidencyManager::AcquireTensor(
    const std::string& name,
    uint32_t priority,
    uint64_t deadlineTicks,
    ResidencyHandle& outHandle)
{
    auto t = FindTensor(name);
    if (!t) return AcquireStatus::NotFound;

    /* Vulkan owns compute: refuse host staging Acquire (cyclone OnTensorUsed). */
    if (config_.suppressHostVramMoves)
        return AcquireStatus::NotFound;

    ResidencyState current = t->state.load();
    // An urgent request with a nonzero GPU deadline explicitly requests
    // Hot residency. WarmCompressed/WarmStaged is not an equivalent result.
    const bool hotRequired = priority == 0 && deadlineTicks > 0;

    // Fast path: already Hot
    // G04 � hand-out is atomic (state re-check + pin + pointer capture) so a
    // concurrent eviction cannot reclaim the mapping in between.
    if (current == ResidencyState::Hot) {
        if (TakeLeaseAtomic(t, ResidencyState::Hot, outHandle))
            return AcquireStatus::Ready;
        current = t->state.load();  // lost the race; fall through to staging
    }

    // Fast path: WarmStaged (CPU-usable, can DMA)
    if (current == ResidencyState::WarmStaged && !hotRequired) {
        if (TakeLeaseAtomic(t, ResidencyState::WarmStaged, outHandle))
            return AcquireStatus::Ready;
        current = t->state.load();
    }

    // Fast path: WarmCompressed (CPU-usable quantized)
    if (current == ResidencyState::WarmCompressed && !hotRequired) {
        if (TakeLeaseAtomic(t, ResidencyState::WarmCompressed, outHandle))
            return AcquireStatus::Ready;
    }

    // Urgent path: priority == 0 means block until CPU-resident
    // For CPU inference, WarmCompressed (quantized) or WarmStaged (FP32) is sufficient.
    // Only push to VRAM if explicitly requested via deadlineTicks != 0.
    if (priority == 0) {
        auto start = std::chrono::steady_clock::now();

        // Stage synchronously: Cold ? WarmCompressed
        if (current == ResidencyState::Cold) {
            ExecuteNvmeToRam(*t);
            current = t->state.load();
            // Cold load: classify as ghost hit (reacquire after eviction)
            // or ghost miss (first observation).
            AccountGhostAccess(t->name, t->layerIndex);
        }

        // If GPU path requested (deadlineTicks > 0), continue to Hot
        bool needVram = (deadlineTicks > 0);
        if (needVram) {
            if (current == ResidencyState::WarmCompressed && !config_.useQuantizedGpuPath) {
                ExecuteDequantStage(*t);
                current = t->state.load();
            }
            if (current == ResidencyState::WarmStaged || current == ResidencyState::WarmCompressed) {
                // ExecuteRamToVram owns exact-size admission/rollback. A
                // separate ReserveHot(gpuBytes) here double-charged an
                // existing allocation or reserved zero for an uninitialized
                // tensor without ever releasing that pre-reservation.
                ExecuteRamToVram(*t);
                current = t->state.load();
            }
        }

        auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - start).count();
        telemetry_.gpuWaitUs.fetch_add(elapsed);

        // A caller that explicitly requested Hot cannot be handed a CPU-only
        // fallback with status Ready. Reserve/upload failure is reported as
        // Failed and the existing warm source remains resident for retry.
        if (hotRequired && current != ResidencyState::Hot)
            return AcquireStatus::Failed;

        // Return appropriate handle based on final state.
        // G04 � the same atomic hand-out as the fast paths: the staging steps
        // above may have been interleaved with an eviction, so the final state
        // is re-validated and pinned before any pointer leaves this function.
        if (current == ResidencyState::Hot) {
            if (TakeLeaseAtomic(t, ResidencyState::Hot, outHandle))
                return AcquireStatus::Ready;
            current = t->state.load();
        }
        if (current == ResidencyState::WarmStaged) {
            if (TakeLeaseAtomic(t, ResidencyState::WarmStaged, outHandle))
                return AcquireStatus::Ready;
            current = t->state.load();
        }
        if (current == ResidencyState::WarmCompressed) {
            if (TakeLeaseAtomic(t, ResidencyState::WarmCompressed, outHandle))
                return AcquireStatus::Ready;
        }
        return AcquireStatus::Failed;
    }

    // Non-urgent: BATCH_D one async movement (not Nvme+Dequant+Ram as three).
    EnqueueUnifiedAsyncMove(name, priority);

    outHandle.ready = false;
    outHandle.state = ResidencyState::Cold;
    return AcquireStatus::Pending;
}

void ElasticResidencyManager::ReleaseTensor(const std::string& name) {
    auto t = FindTensor(name);
    if (!t) return;

    // Decrement implicit refcount; if zero and under pressure, evict
    // For now, just update LRU. Eviction is lazy.
    (void)t;

    // Periodic decay of ghost cache scores (every 64 releases)
    static std::atomic<uint64_t> releaseCounter{0};
    uint64_t cnt = releaseCounter.fetch_add(1);
    if (ghostCache_ && (cnt & 63) == 0) {
        ghostCache_->Decay();
    }
}

// ============================================================================
// G04 � Generation leases (concurrent-safe residency)
// ============================================================================
//
// A lease binds a caller's handle to the residency mapping (generation) that
// was live when the handle was issued. Two distinct hazards are closed here:
//
//   1. Use-after-evict on the caller side: if the tensor was evicted and
//      re-mapped between acquire and release, the handle's generation no longer
//      matches the live mapping. Releasing such a handle would decrement pin
//      state belonging to a *different* mapping, letting a later eviction free
//      memory the caller is still reading. The release is refused instead and
//      counted, so a stale lease is evidence of a scheduling bug, never a
//      silent state corruption.
//
//   2. Evicting a pinned mapping: leases pin the current generation, so
//      EvictLeastRecentlyUsed skips tensors with live leases (see the eviction
//      gate). A tensor that cannot be evicted is not a deadlock: the caller
//      holds it for a bounded compute window and releases it.
//
// Generation rules (RAWRXD_G04_GEN_001):
//   * A new generation is assigned whenever a physical mapping is retired and
//     recreated � never recycled for the same tensor identity.
//   * Ordinary cache hits do NOT advance the generation, so a handle stays
//     valid for the whole of a normal reuse window.
//   * The counter is advanced by AdvanceGeneration(), which saturates at
//     UINT32_MAX rather than wrapping to 0. A wrap would silently revalidate a
//     handle that was issued long after the first mapping was retired, so the
//     saturation is the overflow guard.
//
// No PASS without the counter reconciliation: leaseCount must return to zero
// after every caller releases, and a rejected lease must never leave the
// counter elevated (which would pin the tensor forever and wedge residency).

// Advance a tensor's generation, saturating at UINT32_MAX so the counter can
// never wrap back to a value an older handle already used.
void ElasticResidencyManager::AdvanceGeneration(ElasticResidentTensor& t) {
    uint32_t g = t.generation.load();
    for (;;) {
        if (g == UINT32_MAX) {
            // Saturated: all leases on any earlier mapping are already stale,
            // so refusing to advance is safe and revalidation stays impossible.
            return;
        }
        if (t.generation.compare_exchange_weak(g, g + 1)) return;
    }
}

bool ElasticResidencyManager::ValidateLease(const std::string& name,
                                            uint32_t generation) const {
    // Validation must share the lock used by TakeLeaseAtomic and eviction.
    // Merely matching a generation with no outstanding pin is not valid.
    std::lock_guard<std::mutex> lock(tensorsMutex_);
    const auto it = tensors_.find(name);
    if (it == tensors_.end()) return false;
    const auto& t = *it->second;
    if (t.generation.load(std::memory_order_acquire) != generation ||
        t.leasedGeneration.load(std::memory_order_acquire) != generation ||
        t.leaseCount.load(std::memory_order_acquire) == 0)
        return false;
    switch (t.state.load(std::memory_order_acquire)) {
        case ResidencyState::Hot:
            return t.gpuData != nullptr && t.gpuBytes != 0;
        case ResidencyState::WarmStaged:
            return t.stagedData != nullptr && t.stagedAllocated != 0;
        case ResidencyState::WarmCompressed:
            return t.compressedData != nullptr && t.compressedAllocated != 0;
        default: return false;
    }
}

bool ElasticResidencyManager::IsLeasePinned(const std::string& name) const {
    std::lock_guard<std::mutex> lock(tensorsMutex_);
    const auto it = tensors_.find(name);
    if (it == tensors_.end()) return false;
    const auto& t = *it->second;
    return t.leaseCount.load(std::memory_order_acquire) != 0 &&
        t.leasedGeneration.load(std::memory_order_acquire) ==
            t.generation.load(std::memory_order_acquire);
}

bool ElasticResidencyManager::ReleaseTensorLease(const std::string& name,
                                                 uint32_t generation) {
    bool stale = false;
    {
        // Serialize generation comparison + pin decrement with acquisition and
        // eviction. Checking generation before entering the lock allowed a
        // newer lease to be released against a different mapping.
        std::lock_guard<std::mutex> lock(tensorsMutex_);
        auto it = tensors_.find(name);
        if (it == tensors_.end()) return false;
        auto& t = *it->second;
        if (t.generation.load(std::memory_order_acquire) == generation &&
            t.leasedGeneration.load(std::memory_order_acquire) == generation) {
            const uint32_t pins = t.leaseCount.load(std::memory_order_acquire);
            if (pins != 0) {
                t.leaseCount.fetch_sub(1, std::memory_order_acq_rel);
                return true;
            }
        }
        t.staleLeaseRejected.fetch_add(1, std::memory_order_relaxed);
        telemetry_.staleLeaseRejected.fetch_add(1, std::memory_order_relaxed);
        stale = true;
    }
    // Do not invoke user callback with tensorsMutex_ held: observers may call
    // the manager, and a reentrant callback would deadlock.
    if (stale && cbOnStaleLease_) cbOnStaleLease_();
    return false;
}

void ElasticResidencyManager::PrefetchForCpu(const std::string& name,
                                              uint32_t targetLayer) {
    auto t = FindTensor(name);
    if (!t) return;
    t->predictedNextLayer.store(targetLayer, std::memory_order_relaxed);
    const ResidencyState current = t->state.load(std::memory_order_acquire);
    if (current == ResidencyState::Hot || current == ResidencyState::WarmStaged ||
        current == ResidencyState::WarmCompressed ||
        current == ResidencyState::StreamingIn) {
        telemetry_.prefetchHit.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (current != ResidencyState::Cold) return;
    telemetry_.prefetchMiss.fetch_add(1, std::memory_order_relaxed);
    EnqueueRequest(TransferRequest::Type::NvmeToRam, name, targetLayer);
}

// ============================================================================
// Async Prefetch (GPU path)
// ============================================================================
void ElasticResidencyManager::PrefetchToGpu(const std::string& name, uint32_t targetLayer) {
    auto t = FindTensor(name);
    if (!t) return;

    t->predictedNextLayer.store(targetLayer);

    ResidencyState current = t->state.load();
    if (current == ResidencyState::Hot || current == ResidencyState::Uploading ||
        config_.suppressHostVramMoves) {
        telemetry_.prefetchHit.fetch_add(1);
        StreamTransfer_RecordRead(t->compressedBytes ? t->compressedBytes : t->stagedBytes,
                                  /*cacheHit=*/true);
        return;  // Already hot, on its way, or Vulkan owns VRAM
    }

    telemetry_.prefetchMiss.fetch_add(1);

    /* BATCH_D: single async path � Router/Expert priority rides on `targetLayer`.
     * RAWRXD_TICKLATCH_001: admitted only after warm-up has accepted a
     * tick-driven load; a pre-latch request is deferred and counted, never
     * staged. */
    EnqueueLatchGatedPrefetch(name, targetLayer);
}

// ============================================================================
// GPU Compute Binding
// ============================================================================
const void* ElasticResidencyManager::BindForGpuCompute(const std::string& name) {
    auto t = FindTensor(name);
    if (!t) return nullptr;

    ResidencyState current = t->state.load();

    // Fast path: already hot
    if (current == ResidencyState::Hot) {
        t->lastUseSequence.fetch_add(1);
        return t->gpuData;
    }

    // If uploading, block efficiently until transfer completes or fails
    if (current == ResidencyState::Uploading) {
        auto waitT0 = std::chrono::steady_clock::now();
        {
            std::unique_lock<std::mutex> lock(tensorsMutex_);
            stateCv_.wait(lock, [&t]() {
                ResidencyState s = t->state.load();
                return s == ResidencyState::Hot || s == ResidencyState::WarmStaged ||
                       s == ResidencyState::WarmCompressed || s == ResidencyState::Cold ||
                       s == ResidencyState::Failed;
            });
        }
        auto waitT1 = std::chrono::steady_clock::now();
        telemetry_.gpuWaitUs.fetch_add(
            std::chrono::duration_cast<std::chrono::microseconds>(waitT1 - waitT0).count());
        current = t->state.load();
    }

    if (current == ResidencyState::Hot) {
        t->lastUseSequence.fetch_add(1);
        return t->gpuData;
    }

    // Prefetch missed � synchronous fallback
    fprintf(stderr, "[ElasticResidencyManager] WARNING: prefetch missed for '%s', synchronous staging\n",
            name.c_str());
    telemetry_.prefetchMiss.fetch_add(1);

    auto fallbackT0 = std::chrono::steady_clock::now();
    if (current == ResidencyState::Cold) {
        ExecuteNvmeToRam(*t);
    }
    if (!config_.useQuantizedGpuPath && t->state.load() != ResidencyState::WarmStaged) {
        ExecuteDequantStage(*t);
    }
    ExecuteRamToVram(*t);
    auto fallbackT1 = std::chrono::steady_clock::now();
    telemetry_.cpuFallbackUs.fetch_add(
        std::chrono::duration_cast<std::chrono::microseconds>(fallbackT1 - fallbackT0).count());

    if (t->state.load() == ResidencyState::Hot) {
        t->lastUseSequence.fetch_add(1);
        return t->gpuData;
    }
    return nullptr;
}

void ElasticResidencyManager::UnbindFromGpuCompute(const std::string& name) {
    std::lock_guard<std::mutex> lock(tensorsMutex_);
    auto it = tensors_.find(name);
    if (it == tensors_.end()) return;
    auto& t = *it->second;

    // A Hot mapping may be in active use by a generation lease or compute
    // transfer. Never free the host-backed GPU staging pointer while pinned.
    // The policy pin is an explicit placement requirement, not an LRU hint.
    if (t.policyPinned ||
        t.leaseCount.load(std::memory_order_acquire) != 0 ||
        t.inFlightOps.load(std::memory_order_acquire) != 0) {
        telemetry_.evictionLeaseSkips.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    ResidencyState expected = ResidencyState::Hot;
    if (!t.state.compare_exchange_strong(expected, ResidencyState::WarmCompressed))
        return;
    stateCv_.notify_all();

    // Free GPU memory and release VRAM budget.
    if (t.gpuData) {
#ifdef _WIN32
        VirtualFree(t.gpuData, 0, MEM_RELEASE);
#else
        free(t.gpuData);
#endif
        t.gpuData = nullptr;
    }
    ReleaseHot(t.gpuBytes);
    t.gpuBytes = 0;

    // G04: advance generation so any leases on the old VRAM mapping go stale.
    AdvanceGeneration(t);
    t.leasedGeneration.store(t.generation.load());

    telemetry_.cpuReleaseCount.fetch_add(1, std::memory_order_relaxed);
}

// ============================================================================
// Predictive Scheduling (MoE)
// ============================================================================
void ElasticResidencyManager::SetExpertPredictor(std::shared_ptr<IExpertPredictor> predictor) {
    std::lock_guard<std::mutex> lock(predictorMutex_);
    expertPredictor_ = predictor;
}

void ElasticResidencyManager::PrefetchExperts(uint32_t layer,
                                              const uint32_t* expertIds,
                                              size_t expertCount) {
    if (!expertIds || expertCount == 0) return;
    /* B011 frame: router told us the working set � pay fetch only on miss.
     * Priority 0 = highest; UnifiedAsyncMove = one Cold?Hot path. */
    future::InitFromPhysicalPool();
    std::vector<std::string> toMove;
    {
        std::lock_guard<std::mutex> lock(tensorsMutex_);
        for (size_t i = 0; i < expertCount; ++i) {
            const uint32_t expertId = expertIds[i];
            future::Register(static_cast<uint16_t>(layer), /*op=*/2,
                             static_cast<uint8_t>(layer & 1u),
                             /*logicalBytes=*/1ull << 20,
                             static_cast<uint32_t>(layer + 1));
            for (auto& kv : tensors_) {
                auto& t = *kv.second;
                if (t.layerIndex != layer || t.expertIndex != expertId) continue;
                ResidencyState st = t.state.load();
                if (st == ResidencyState::Hot || st == ResidencyState::Uploading) {
                    telemetry_.prefetchHit.fetch_add(1);
                    future::NotePrefetchHit();
                    future::NoteConsumerHit();
                    continue;
                }
                telemetry_.prefetchMiss.fetch_add(1);
                future::NotePrefetchLate();
                future::NoteConsumerMiss();
                toMove.push_back(t.name);
            }
        }
    }
    for (const auto& name : toMove)
        EnqueueLatchGatedPrefetch(name, /*priority=*/0);
}

void ElasticResidencyManager::PredictLayerNeeds(uint32_t nextLayer,
                                                 const void* routerHiddenState,
                                                 size_t hiddenDim) {
    std::shared_ptr<IExpertPredictor> predictor;
    {
        std::lock_guard<std::mutex> lock(predictorMutex_);
        predictor = expertPredictor_;
    }
    if (!predictor || !routerHiddenState) {
        /* Dense / ownership handoff: raise priority for next layer tensors. */
        future::InitFromPhysicalPool();
        future::Register(static_cast<uint16_t>(nextLayer), /*op=*/3,
                         static_cast<uint8_t>(nextLayer & 1u),
                         1ull << 20, nextLayer + 1);
        if (config_.suppressHostVramMoves) {
            /* Vulkan DualStick: weights already device-resident; hit-only. */
            std::lock_guard<std::mutex> lock(tensorsMutex_);
            for (auto& kv : tensors_) {
                if (kv.second->layerIndex != nextLayer) continue;
                telemetry_.prefetchHit.fetch_add(1);
                future::NotePrefetchHit();
            }
            return;
        }
        std::vector<std::string> toMove;
        {
            std::lock_guard<std::mutex> lock(tensorsMutex_);
            for (auto& kv : tensors_) {
                auto& t = *kv.second;
                if (t.layerIndex != nextLayer) continue;
                ResidencyState st = t.state.load();
                if (st == ResidencyState::Hot || st == ResidencyState::Uploading) {
                    telemetry_.prefetchHit.fetch_add(1);
                    future::NotePrefetchHit();
                    continue;
                }
                telemetry_.prefetchMiss.fetch_add(1);
                future::NotePrefetchLate();
                toMove.push_back(t.name);
            }
        }
        for (const auto& name : toMove)
            EnqueueLatchGatedPrefetch(name, /*priority=*/0);
        return;
    }

    auto experts = predictor->PredictNextExperts(nextLayer, routerHiddenState, hiddenDim,
                                                   config_.moeHotExpertCount);
    if (!experts.empty())
        PrefetchExperts(nextLayer, experts.data(), experts.size());
}

// ============================================================================
// Eviction
// ============================================================================
void ElasticResidencyManager::EvictLeastRecentlyUsed(size_t bytesNeeded) {
    // G04 — the victim score is a SNAPSHOT taken once, under the lock, and the
    // sort compares only those immutable values.
    //
    // The previous implementation read `t->lastUseSequence` (a live atomic that
    // concurrent acquirers keep incrementing) and called the stateful GhostCache
    // lookup from INSIDE the comparator. Because that state changes between two
    // invocations of the comparator, the relation was not a strict weak
    // ordering: comp(a, b) and comp(b, a) could both be true at once. std::sort
    // is only defined for a strict weak ordering, and with a non-conforming one
    // std::_Insertion_sort_unchecked walks `*--_Prev` off the FRONT of the
    // range, reading one element before the buffer — an out-of-bounds read on
    // the candidate vector (AddressSanitizer: heap-buffer-overflow READ of size
    // 8, 8 bytes before the vector's allocation). Snapshotting removes the
    // dependence on mutable state entirely, which also means the comparator
    // takes no lock and cannot invert the lock order.
    struct EvictionCandidate {
        ElasticResidentTensor* tensor;
        uint64_t score;
    };

    std::vector<EvictionCandidate> candidates;
    size_t pinnedCount = 0;
    {
        std::lock_guard<std::mutex> lock(tensorsMutex_);
        for (auto& kv : tensors_) {
            auto& t = *kv.second;
            const ResidencyState s = t.state.load();
            if (s == ResidencyState::Hot || s == ResidencyState::WarmStaged ||
                s == ResidencyState::WarmCompressed) {
                // G04 — fence-safe eviction. A tensor with a live generation
                // lease is pinned by a caller reading it RIGHT NOW; a tensor
                // with an in-flight transfer owns a buffer that the transfer
                // thread is writing. Neither may be freed, and neither is
                // advertised as available capacity.
                const bool leasePinned =
                    (t.leasedGeneration.load() == t.generation.load()) &&
                    (t.leaseCount.load() > 0);
                const bool transferInFlight = (t.inFlightOps.load() > 0);
                // policyPinned holds resident layers across request windows.
                // Such layers are not LRU victims even with zero leases.
                if (t.policyPinned || leasePinned || transferInFlight) {
                    telemetry_.evictionLeaseSkips.fetch_add(1, std::memory_order_relaxed);
                    pinnedCount++;
                    continue;
                }

                uint64_t score = t.lastUseSequence.load();
                if (ghostCache_) {
                    // Higher ghost score = more likely to be reused = worse
                    // victim. Read on this pass only; the sorted order then
                    // reflects a single, self-consistent snapshot.
                    const uint32_t g = ghostCache_->GetReuseScore(t.name);
                    score += static_cast<uint64_t>(g) * 1000000ULL;
                }
                candidates.push_back({&t, score});
            }
        }
    }

    // Strict weak ordering over immutable snapshot scores.
    std::sort(candidates.begin(), candidates.end(),
              [](const EvictionCandidate& a, const EvictionCandidate& b) {
                  if (a.score != b.score) return a.score < b.score;
                  // Tie-break on a stable identity so the comparator is a total
                  // order even when two snapshots happen to be equal.
                  return a.tensor < b.tensor;
              });

    size_t freed = 0;
    {
        std::lock_guard<std::mutex> lock(tensorsMutex_);
        for (const auto& c : candidates) {
            if (freed >= bytesNeeded) break;
            ElasticResidentTensor* t = c.tensor;

            // G04 — re-validate the pin in the SAME critical section as the
            // free. The scan above and this loop are separate critical
            // sections, so a worker can legitimately acquire a lease on a
            // candidate in between. Freeing it would hand out a pointer to
            // reclaimed memory — the exact defect this gate exists to remove.
            const bool leasePinned =
                (t->leasedGeneration.load() == t->generation.load()) &&
                (t->leaseCount.load() > 0);
            const bool transferInFlight = (t->inFlightOps.load() > 0);
            if (t->policyPinned || leasePinned || transferInFlight) {
                telemetry_.evictionLeaseSkips.fetch_add(1, std::memory_order_relaxed);
                continue;
            }

            const ResidencyState s = t->state.load();
            if (s == ResidencyState::Hot) {
                const auto t0 = std::chrono::steady_clock::now();
                if (TryTransitionLocked(*t, ResidencyState::Hot, ResidencyState::Evicting)) {
                    EnqueueRequest(TransferRequest::Type::VramToRam, t->name, 100);
                    // VRAM is still committed until ExecuteVramToRam completes.
                    // Do not count these bytes as freed or admit a new GPU
                    // allocation against an asynchronous eviction request.
                    // Invalidate the old handle generation as soon as the
                    // mapping becomes inaccessible to new acquirers.
                    AdvanceGeneration(*t);
                    t->leasedGeneration.store(t->generation.load());
                    if (ghostCache_) ghostCache_->RecordEvict(t->name, t->layerIndex);
                }
                const auto t1 = std::chrono::steady_clock::now();
                telemetry_.vramEvictionUs.fetch_add(
                    std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count());
            } else if (s == ResidencyState::WarmStaged) {
                if (TryTransitionLocked(*t, ResidencyState::WarmStaged,
                                        ResidencyState::WarmCompressed)) {
                    freed += t->stagedAllocated;
                    ExecuteFreeStaged(*t);
                } else {
                    continue;
                }
                AdvanceGeneration(*t);
                t->leasedGeneration.store(t->generation.load());
                if (ghostCache_) ghostCache_->RecordEvict(t->name, t->layerIndex);
            } else if (s == ResidencyState::WarmCompressed) {
                if (TryTransitionLocked(*t, ResidencyState::WarmCompressed,
                                        ResidencyState::Cold)) {
                    // Budget admission reserves the page-aligned allocation
                    // (compressedAllocated), not the logical tensor length.
                    // Releasing compressedBytes leaked the alignment delta
                    // from warmCompressedUsed_ after every LRU eviction.
                    const size_t allocated = t->compressedAllocated;
                    if (t->compressedData) {
#ifdef _WIN32
                        VirtualFree(t->compressedData, 0, MEM_RELEASE);
#else
                        free(t->compressedData);
#endif
                        t->compressedData = nullptr;
                    }
                    t->compressedAllocated = 0;
                    if (allocated != 0) {
                        ReleaseWarmCompressed(allocated);
                        freed += allocated;
                    }
                } else {
                    continue;
                }
                // G04 — the mapping is gone. Advance the generation so every
                // lease handed out against the previous mapping becomes stale,
                // and re-anchor the pin counter so a late release from the old
                // generation is refused instead of corrupting the new one.
                AdvanceGeneration(*t);
                t->leasedGeneration.store(t->generation.load());
                if (ghostCache_) ghostCache_->RecordEvict(t->name, t->layerIndex);
            }
        }
    }

    // G04 / RAWRXD_EVICT_LIVELOCK_001 — the free still did not satisfy the
    // request and the only remaining residents are lease-pinned or mid-transfer.
    // This is recorded as a DEFERRED eviction, never retried in a loop and
    // never resolved by freeing a pinned mapping. Callers re-check their
    // reservation and fail closed, so a fully-pinned working set is reported as
    // a hard error instead of livelocking or silently freeing live data.
    if (freed < bytesNeeded && pinnedCount > 0) {
        telemetry_.evictionsDeferred.fetch_add(1, std::memory_order_relaxed);
        // The counter increments on EVERY deferred eviction so the evidence is
        // complete; the human-readable line is emitted once per process so a
        // long run cannot drown its own log in the same diagnostic.
        static std::atomic<bool> reported{false};
        if (!reported.exchange(true)) {
            fprintf(stderr,
                    "[ElasticResidencyManager] EVICTION DEFERRED: need=%zu freed=%zu, "
                    "but %zu resident tensor(s) are lease-pinned or have in-flight "
                    "transfers (skips=%llu). No pinned mapping will be freed - the "
                    "caller's reservation fails closed.\n",
                    bytesNeeded, freed, pinnedCount,
                    (unsigned long long)telemetry_.evictionLeaseSkips.load());
        }
    }
}

void ElasticResidencyManager::EvictAllHot() {
    // A non-recursive tensorsMutex_ is already held. The string-based
    // TryTransition calls FindTensor and reenters that mutex; use the
    // lock-aware variant and honor in-flight compute leases before evicting.
    std::vector<std::string> victims;
    {
        std::lock_guard<std::mutex> lock(tensorsMutex_);
        for (auto& kv : tensors_) {
            auto& t = *kv.second;
            if (t.state.load(std::memory_order_acquire) != ResidencyState::Hot)
                continue;
            if (t.policyPinned || t.leaseCount.load(std::memory_order_acquire) != 0 ||
                t.inFlightOps.load(std::memory_order_acquire) != 0) {
                telemetry_.evictionLeaseSkips.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            if (TryTransitionLocked(t, ResidencyState::Hot, ResidencyState::Evicting))
                victims.push_back(t.name);
        }
    }
    // Enqueue transfers outside tensorsMutex_: a completion path may need to
    // acquire it, and the scheduler's queue mutex has its own lock order.
    for (const auto& name : victims)
        EnqueueRequest(TransferRequest::Type::VramToRam, name, 100);
}

// ============================================================================
// Scheduler Thread
// ============================================================================
void ElasticResidencyManager::SchedulerThreadBody() {
    printf("[ElasticResidencyManager] Scheduler thread started\n");

    while (!shutdownRequested_.load()) {
        TransferRequest req;
        {
            std::unique_lock<std::mutex> lock(queueMutex_);
            queueCv_.wait(lock, [this] {
                return !requestQueue_.empty() || shutdownRequested_.load();
            });
            if (shutdownRequested_.load()) break;
            if (requestQueue_.empty()) continue;

            // Simple priority: lower priority value first, then FIFO
            req = requestQueue_.front();
            requestQueue_.pop();
        }

        auto t = FindTensor(req.tensorName);
        if (!t) continue;

        switch (req.type) {
            case TransferRequest::Type::NvmeToRam:
                ExecuteNvmeToRam(*t);
                break;
            case TransferRequest::Type::DequantStage:
                ExecuteDequantStage(*t);
                break;
            case TransferRequest::Type::RamToVram:
                ExecuteRamToVram(*t);
                break;
            case TransferRequest::Type::VramToRam:
                ExecuteVramToRam(*t);
                break;
            case TransferRequest::Type::FreeStaged:
                ExecuteFreeStaged(*t);
                break;
            case TransferRequest::Type::UnifiedAsyncMove:
                ExecuteUnifiedAsyncMove(*t);
                break;
        }

        // Notify any waiters that state may have changed
        stateCv_.notify_all();
    }

    printf("[ElasticResidencyManager] Scheduler thread exiting\n");
}

// ============================================================================
// State Transitions
// ============================================================================
bool ElasticResidencyManager::TryTransition(const std::string& name,
                                               ResidencyState expected,
                                               ResidencyState desired) {
    auto t = FindTensor(name);
    if (!t) return false;

    ResidencyState current = expected;
    if (!t->state.compare_exchange_strong(current, desired)) {
        telemetry_.stateRaceBlocked.fetch_add(1);
        return false;
    }
    stateCv_.notify_all();
    return true;
}

// G04 � lock-free CAS for callers that already hold tensorsMutex_. Kept
// deliberately parallel to TryTransition (same telemetry, same notification) so
// the locked and unlocked paths cannot drift apart in observable behaviour.
bool ElasticResidencyManager::TryTransitionLocked(ElasticResidentTensor& t,
                                                  ResidencyState expected,
                                                  ResidencyState desired) {
    ResidencyState current = expected;
    if (!t.state.compare_exchange_strong(current, desired)) {
        telemetry_.stateRaceBlocked.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    // stateCv_ is guarded by its own mutex acquisition inside wait_pred, not by
    // tensorsMutex_, so notifying here is legal while tensorsMutex_ is held by
    // this call's caller.
    stateCv_.notify_all();
    return true;
}

// G04 � atomic lease hand-out. Everything a caller needs from a handle (the
// buffer pointers, the residency state and the generation pin) is captured in
// one critical section, so an eviction cannot interleave between the check and
// the hand-out. This is the counterpart to the locked eviction free above; the
// pair is what makes the generation lease sound under real concurrency.
bool ElasticResidencyManager::TakeLeaseAtomic(
    const std::shared_ptr<ElasticResidentTensor>& t,
    ResidencyState expected,
    ResidencyHandle& outHandle)
{
    if (!t) return false;

    std::lock_guard<std::mutex> lock(tensorsMutex_);

    // Re-validate under the same mutex used for eviction/teardown. A state
    // label without the backing allocation is not a ready compute mapping.
    outHandle = {};
    if (!initialized_.load(std::memory_order_acquire) ||
        shutdownRequested_.load(std::memory_order_acquire) ||
        t->state.load(std::memory_order_acquire) != expected)
        return false;

    const void* cpu = nullptr;
    void* gpu = nullptr;
    switch (expected) {
        case ResidencyState::Hot:
            if (!t->gpuData || t->gpuBytes == 0) return false;
            cpu = t->compressedData;
            gpu = t->gpuData;
            break;
        case ResidencyState::WarmStaged:
            if (!t->stagedData || t->stagedAllocated == 0) return false;
            cpu = t->stagedData;
            break;
        case ResidencyState::WarmCompressed:
            if (!t->compressedData || t->compressedAllocated == 0) return false;
            cpu = t->compressedData;
            break;
        default:
            return false;
    }

    // A wrapped pin count would read as zero and admit eviction of a live
    // tensor. Serialize saturation checks with all other lease handouts.
    const uint32_t pins = t->leaseCount.load(std::memory_order_relaxed);
    if (pins == std::numeric_limits<uint32_t>::max())
        return false;
    const uint32_t leaseGen = t->generation.load(std::memory_order_acquire);
    outHandle.id = t->layerIndex;
    outHandle.state = expected;
    outHandle.generation = leaseGen;
    outHandle.cpuPtr = const_cast<void*>(cpu);
    outHandle.gpuPtr = gpu;
    outHandle.ready = true;

    // Pin the live mapping. Eviction's candidate scan observes this under the
    // same mutex, so a pinned tensor is never selected as a victim.
    t->leasedGeneration.store(leaseGen, std::memory_order_release);
    // Releases may decrement concurrently without taking tensorsMutex_:
    // fetch_add must not be replaced by a store based on an earlier snapshot.
    // No other acquire can increment under this lock, so pins < UINT32_MAX
    // above guarantees this addition cannot wrap.
    t->leaseCount.fetch_add(1, std::memory_order_acq_rel);
    t->lastUseSequence.fetch_add(1, std::memory_order_relaxed);
    telemetry_.leasePinsIssued.fetch_add(1, std::memory_order_relaxed);

    return true;
}

// ============================================================================
// Transfer Implementations
// ============================================================================
void ElasticResidencyManager::ExecuteNvmeToRam(ElasticResidentTensor& t) {
    // Mark in-flight
    t.inFlightOps.fetch_add(1);

    // Transition: Cold ? StreamingIn
    if (!TryTransition(t.name, ResidencyState::Cold, ResidencyState::StreamingIn)) {
        // Maybe already in progress
        t.inFlightOps.fetch_sub(1);
        return;
    }

    // Allocate aligned RAM for compressed data. The previous expression
    // wrapped for large tensor lengths and silently accepted non-power-of-two
    // page alignments, admitting a smaller allocation than the memcpy uses.
    const size_t page = config_.pageAlignment;
    if (page < alignof(void*) || (page & (page - 1)) != 0 ||
        t.compressedBytes == 0 ||
        t.compressedBytes > std::numeric_limits<size_t>::max() - (page - 1)) {
        fprintf(stderr,
                "[ElasticResidencyManager] ERROR: invalid compressed allocation geometry for '%s'\\n",
                t.name.c_str());
        t.state.store(ResidencyState::Failed, std::memory_order_release);
        t.inFlightOps.fetch_sub(1);
        stateCv_.notify_all();  // wake a concurrent Hot readiness waiter
        return;
    }
    const size_t allocSize =
        (t.compressedBytes + page - 1) & ~(page - 1);
    if (!ReserveWarmCompressed(allocSize)) {
        EvictLeastRecentlyUsed(allocSize);
        if (!ReserveWarmCompressed(allocSize)) {
            fprintf(stderr, "[ElasticResidencyManager] FATAL: cannot allocate %zu bytes for '%s'\n",
                    allocSize, t.name.c_str());
            t.state.store(ResidencyState::Cold);
            t.inFlightOps.fetch_sub(1);
            return;
        }
    }

#ifdef _WIN32
    t.compressedData = VirtualAlloc(nullptr, allocSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
#else
    t.compressedData = aligned_alloc(config_.pageAlignment, allocSize);
#endif
    t.compressedAllocated = allocSize;

    auto freeCompressedFail = [&]() {
#ifdef _WIN32
        if (t.compressedData) VirtualFree(t.compressedData, 0, MEM_RELEASE);
#else
        if (t.compressedData) free(t.compressedData);
#endif
        t.compressedData = nullptr;
        t.compressedAllocated = 0;
        ReleaseWarmCompressed(allocSize);
        t.state.store(ResidencyState::Failed, std::memory_order_release);
        t.inFlightOps.fetch_sub(1);
        stateCv_.notify_all();
    };

    // A failed allocation is never an admissible WarmCompressed resident.
    // Without this check the path advanced to WarmCompressed with null data
    // and opened the warm-up latch despite not having loaded any weights.
    if (!t.compressedData) {
        freeCompressedFail();
        return;
    }

    // Read from source (already-mapped GGUF data or resolved physical range).
    // LAW: zero-fill is forbidden (VWA_ELASTIC_ZERO_FILL=0).
    if (t.compressedData) {
        auto* ev = TraceBegin(0, t.layerIndex, t.expertIndex, t.compressedBytes, 0, 1); // COLD ? RAM
        if (ev) {
            TraceSetDestination(ev, 1, reinterpret_cast<uint64_t>(t.compressedData), 0, 0, 0, 0);
        }

        if (t.sourceData) {
            // Mapped backing only � not a second resolver.
            const IoTransferId xfer = NoteNvmeRequest(t.compressedBytes, false);
            memcpy(t.compressedData, t.sourceData, t.compressedBytes);
            NoteNvmeConsumed(xfer, t.compressedBytes);
        } else if (physicalBackend_) {
            // Resolve whole-tensor span from audited RMV facts, then exact read.
            const unsigned long bb = BlockBytesForFormat(t.nativeFormat);
            VwaMountedPhysical mounted{};
            unsigned long vs = VwaPopulateMountedPhysicalFromRmvFacts(
                static_cast<unsigned __int64>(t.fileOffset),
                static_cast<unsigned __int64>(t.compressedBytes),
                bb ? bb : 1ul, // opaque blob: treat as 1-byte blocks if unknown
                t.shardId,
                static_cast<unsigned __int64>(t.generation.load()),
                /*fileBacked=*/true,
                mounted);
            if (vs != VWA_OK) {
                fprintf(stderr,
                    "[ElasticResidencyManager] FATAL: VwaPopulate failed '%s' code=%lu\n",
                    t.name.c_str(), vs);
                freeCompressedFail();
                return;
            }
            VwaBlockRange ask{};
            ask.firstBlock = 0;
            ask.blockCount = mounted.tensorByteSize / mounted.blockBytes;
            if (ask.blockCount == 0 ||
                (mounted.tensorByteSize % mounted.blockBytes) != 0) {
                // Non-integral geometry: fall back to single opaque span via backend
                // at registered absolute offset (still no zero-fill).
                ask.blockCount = 0;
            }
            VwaPhysicalRange span{};
            if (ask.blockCount) {
                vs = VwaResolveBlocks(&mounted, &ask, &span);
                if (vs != VWA_OK ||
                    span.absoluteFileOffset !=
                        static_cast<unsigned __int64>(t.fileOffset) ||
                    span.byteCount !=
                        static_cast<unsigned __int64>(t.compressedBytes)) {
                    fprintf(stderr,
                        "[ElasticResidencyManager] FATAL: VwaResolveBlocks "
                        "mismatch '%s' code=%lu\n",
                        t.name.c_str(), vs);
                    freeCompressedFail();
                    return;
                }
            } else {
                span.absoluteFileOffset =
                    static_cast<unsigned __int64>(t.fileOffset);
                span.byteCount =
                    static_cast<unsigned __int64>(t.compressedBytes);
                span.shardId = t.shardId;
            }

            const IoTransferId xfer = NoteNvmeRequest(t.compressedBytes, true);
            if (!physicalBackend_->Read(t.shardId,
                                        span.absoluteFileOffset,
                                        span.byteCount,
                                        t.compressedData)) {
                fprintf(stderr,
                    "[ElasticResidencyManager] FATAL: physical Read failed '%s' "
                    "shard=%u off=%llu bytes=%llu\n",
                    t.name.c_str(), t.shardId,
                    (unsigned long long)span.absoluteFileOffset,
                    (unsigned long long)span.byteCount);
                freeCompressedFail();
                return;
            }
            NoteNvmeConsumed(xfer, t.compressedBytes);
        } else {
            fprintf(stderr,
                "[ElasticResidencyManager] FATAL: tensor '%s' has no sourceData "
                "and no physicalBackend (fileOffset=%zu bytes=%zu) � zero-fill forbidden\n",
                t.name.c_str(), t.fileOffset, t.compressedBytes);
            freeCompressedFail();
            return;
        }

        if (ev) {
            TraceComplete(ev, 0, 0, 1);
        }
    }

    // Transition: StreamingIn ? WarmCompressed
    t.state.store(ResidencyState::WarmCompressed);
    t.inFlightOps.fetch_sub(1);

    // RAWRXD_TICKLATCH_001 � the ONLY place the latch is set true: an NVMe?RAM
    // load has genuinely completed. Everything before this point is a scheduled
    // or failed transfer, which must not open the prefetch gate.
    tickDrivenWarmupAccepted_.store(true, std::memory_order_release);
}

void ElasticResidencyManager::ExecuteDequantStage(ElasticResidentTensor& t) {
    t.inFlightOps.fetch_add(1);

    // Never publish WarmStaged until the copy exists. Previously another
    // acquirer could pin WarmStaged while stagedData was still null, and
    // quantized GPU mode advertised a staged buffer it never allocated.
    if (!TryTransition(t.name, ResidencyState::WarmCompressed, ResidencyState::StreamingIn)) {
        t.inFlightOps.fetch_sub(1);
        return;
    }

    // Packed GPU kernels consume native compressed bytes directly. No staged
    // representation is fabricated in this mode.
    if (config_.useQuantizedGpuPath) {
        t.stagedData = nullptr;
        t.stagedBytes = 0;
        t.stagedAllocated = 0;
        t.stagedFormat = TensorFormat::Unknown;
        t.state.store(ResidencyState::WarmCompressed, std::memory_order_release);
        t.inFlightOps.fetch_sub(1);
        return;
    }

    // Host staging is an opaque compressed-byte copy for DMA, NOT a verified
    // FP32 dequantization. Validate geometry before reserving or mapping RAM.
    const size_t page = config_.pageAlignment;
    const size_t stagedBytes = t.compressedBytes;
    if (!t.compressedData || !stagedBytes ||
        page < alignof(void*) || (page & (page - 1)) != 0 ||
        stagedBytes > std::numeric_limits<size_t>::max() - (page - 1)) {
        t.state.store(t.compressedData ? ResidencyState::WarmCompressed
                                       : ResidencyState::Failed,
                      std::memory_order_release);
        t.inFlightOps.fetch_sub(1);
        return;
    }
    const size_t allocSize = (stagedBytes + page - 1) & ~(page - 1);
    if (!ReserveWarmStaged(allocSize)) {
        EvictLeastRecentlyUsed(allocSize);
        if (!ReserveWarmStaged(allocSize)) {
            fprintf(stderr, "[ElasticResidencyManager] FATAL: cannot stage %zu bytes for '%s'\n",
                    allocSize, t.name.c_str());
            t.state.store(ResidencyState::WarmCompressed, std::memory_order_release);
            t.inFlightOps.fetch_sub(1);
            return;
        }
    }
#ifdef _WIN32
    void* staged = VirtualAlloc(nullptr, allocSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
#else
    void* staged = aligned_alloc(page, allocSize);
#endif
    if (!staged) {
        // The reservation belongs to this failed allocation. Never publish
        // WarmStaged or strand its bytes in warmStagedUsed_.
        ReleaseWarmStaged(allocSize);
        t.stagedData = nullptr;
        t.stagedBytes = 0;
        t.stagedAllocated = 0;
        t.stagedFormat = TensorFormat::Unknown;
        t.state.store(ResidencyState::WarmCompressed, std::memory_order_release);
        t.inFlightOps.fetch_sub(1);
        return;
    }
    std::memcpy(staged, t.compressedData, stagedBytes);
    t.stagedData = staged;
    t.stagedBytes = stagedBytes;
    t.stagedAllocated = allocSize;
    t.stagedFormat = t.nativeFormat;
    t.state.store(ResidencyState::WarmStaged, std::memory_order_release);
    t.inFlightOps.fetch_sub(1);
}

void ElasticResidencyManager::ExecuteRamToVram(ElasticResidentTensor& t) {
    t.inFlightOps.fetch_add(1);

    ResidencyState srcState = t.state.load();
    if (srcState != ResidencyState::WarmStaged && srcState != ResidencyState::WarmCompressed) {
        t.inFlightOps.fetch_sub(1);
        return;
    }

    if (!TryTransition(t.name, srcState, ResidencyState::Uploading)) {
        t.inFlightOps.fetch_sub(1);
        return;
    }

    const void* src = nullptr;
    size_t uploadBytes = 0;
    if (config_.useQuantizedGpuPath || !t.stagedData) {
        src = t.compressedData;
        uploadBytes = t.compressedBytes;
    } else {
        src = t.stagedData;
        uploadBytes = t.stagedBytes;
    }
    if (!src || uploadBytes == 0) {
        t.state.store(srcState);
        t.inFlightOps.fetch_sub(1);
        return;
    }

    // This legacy path creates a HOST-backed staging copy, not a Vulkan
    // device allocation. Charge the exact aligned allocation, rather than
    // logical bytes, and fail before reservation on invalid geometry.
    const size_t page = config_.pageAlignment;
    if (page < alignof(void*) || (page & (page - 1)) != 0 ||
        uploadBytes > std::numeric_limits<size_t>::max() - (page - 1)) {
        t.state.store(srcState, std::memory_order_release);
        t.inFlightOps.fetch_sub(1);
        return;
    }
    const size_t reserved = (uploadBytes + page - 1) & ~(page - 1);
    if (!ReserveHot(reserved)) {
        EvictLeastRecentlyUsed(reserved);
        if (!ReserveHot(reserved)) {
            fprintf(stderr, "[ElasticResidencyManager] FATAL: cannot reserve VRAM for '%s'\n",
                    t.name.c_str());
            t.state.store(srcState, std::memory_order_release);
            t.inFlightOps.fetch_sub(1);
            return;
        }
    }

    // Host-side staging copy — NOT GPU DMA/vkCmdCopyBuffer. It must never
    // satisfy a native-device residency certification gate.
#ifdef _WIN32
    void* gpuStaging = VirtualAlloc(nullptr, reserved, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
#else
    void* gpuStaging = aligned_alloc(page, reserved);
#endif
    if (!gpuStaging) {
        g_vwaHotWithNullGpu.fetch_add(1, std::memory_order_relaxed);
        ReleaseHot(reserved);
        t.state.store(srcState, std::memory_order_release);
        t.inFlightOps.fetch_sub(1);
        return;
    }
    std::memcpy(gpuStaging, src, uploadBytes);
    t.gpuData = gpuStaging;
    t.gpuBytes = reserved;  // host staging allocation charge, not tensor length
    g_vwaHostStagingHot.fetch_add(1, std::memory_order_relaxed);
    t.state.store(ResidencyState::Hot, std::memory_order_release);
    t.inFlightOps.fetch_sub(1);
    stateCv_.notify_all();
}

void ElasticResidencyManager::ExecuteVramToRam(ElasticResidentTensor& t) {
    t.inFlightOps.fetch_add(1);

    if (!TryTransition(t.name, ResidencyState::Evicting, ResidencyState::WarmCompressed)) {
        t.inFlightOps.fetch_sub(1);
        return;
    }

    if (t.gpuData) {
#ifdef _WIN32
        VirtualFree(t.gpuData, 0, MEM_RELEASE);
#else
        free(t.gpuData);
#endif
        t.gpuData = nullptr;
    }
    ReleaseHot(t.gpuBytes);
    t.gpuBytes = 0;
    t.inFlightOps.fetch_sub(1);
}

void ElasticResidencyManager::ExecuteFreeStaged(ElasticResidentTensor& t) {
    if (t.stagedData) {
#ifdef _WIN32
        VirtualFree(t.stagedData, 0, MEM_RELEASE);
#else
        free(t.stagedData);
#endif
        ReleaseWarmStaged(t.stagedAllocated);
        t.stagedData = nullptr;
        t.stagedBytes = 0;
        t.stagedAllocated = 0;
    }
}

// ============================================================================
// Memory Accounting
// ============================================================================
bool ElasticResidencyManager::ReserveWarmCompressed(size_t bytes) {
    /* RAWRXD_RENT_PIN_001 � bounded admission; see ReserveHot. */
    constexpr int kMaxCasRetries = 64;
    size_t current = warmCompressedUsed_.load();
    for (int i = 0; i < kMaxCasRetries; ++i) {
        if (bytes > config_.maxWarmCompressedBytes || current > config_.maxWarmCompressedBytes - bytes) return false;
        if (warmCompressedUsed_.compare_exchange_weak(current, current + bytes)) {
            return true;
        }
    }
    return false;
}

bool ElasticResidencyManager::ReserveWarmStaged(size_t bytes) {
    /* RAWRXD_RENT_PIN_001 � bounded admission; see ReserveHot. */
    constexpr int kMaxCasRetries = 64;
    size_t current = warmStagedUsed_.load();
    for (int i = 0; i < kMaxCasRetries; ++i) {
        if (bytes > config_.maxWarmStagedBytes || current > config_.maxWarmStagedBytes - bytes) return false;
        if (warmStagedUsed_.compare_exchange_weak(current, current + bytes)) {
            return true;
        }
    }
    return false;
}
bool ElasticResidencyManager::ReserveHot(size_t bytes) {
    /* RAWRXD_RENT_PIN_001 � bounded admission. The retry loop exists only to
     * absorb a losing compare_exchange, which is a handful of iterations under
     * contention; it is NOT a wait on in-flight transfers and it never touches
     * memory. When the tier is full, the function returns false immediately so
     * the caller can fail closed or attempt pin-aware eviction, instead of
     * spinning until a concurrent frees a slot. */
    constexpr int kMaxCasRetries = 64;
    size_t current = hotUsed_.load();
    for (int i = 0; i < kMaxCasRetries; ++i) {
        if (bytes > config_.maxHotBytes || current > config_.maxHotBytes - bytes) return false;
        if (hotUsed_.compare_exchange_weak(current, current + bytes)) {
            return true;
        }
    }
    return false;
}

void ElasticResidencyManager::ReleaseWarmCompressed(size_t bytes) {
    // Saturate: unsigned fetch_sub underflow looks like "negative" used.
    size_t cur = warmCompressedUsed_.load();
    for (;;) {
        const size_t next = (bytes >= cur) ? 0u : (cur - bytes);
        if (warmCompressedUsed_.compare_exchange_weak(cur, next)) return;
    }
}
void ElasticResidencyManager::ReleaseWarmStaged(size_t bytes) {
    size_t cur = warmStagedUsed_.load();
    for (;;) {
        const size_t next = (bytes >= cur) ? 0u : (cur - bytes);
        if (warmStagedUsed_.compare_exchange_weak(cur, next)) return;
    }
}
void ElasticResidencyManager::ReleaseHot(size_t bytes) {
    size_t cur = hotUsed_.load();
    for (;;) {
        const size_t next = (bytes >= cur) ? 0u : (cur - bytes);
        if (hotUsed_.compare_exchange_weak(cur, next)) return;
    }
}

// ============================================================================
// Helpers
// ============================================================================
std::shared_ptr<ElasticResidentTensor> ElasticResidencyManager::FindTensor(const std::string& name) {
    std::lock_guard<std::mutex> lock(tensorsMutex_);
    auto it = tensors_.find(name);
    if (it != tensors_.end()) return it->second;
    return nullptr;
}

std::shared_ptr<const ElasticResidentTensor> ElasticResidencyManager::FindTensor(const std::string& name) const {
    std::lock_guard<std::mutex> lock(tensorsMutex_);
    auto it = tensors_.find(name);
    if (it != tensors_.end()) return it->second;
    return nullptr;
}

void ElasticResidencyManager::EnqueueRequest(TransferRequest::Type type,
                                              const std::string& name,
                                              uint32_t priority) {
    std::lock_guard<std::mutex> lock(queueMutex_);
    // Recheck under the queue lock to exclude producers racing Shutdown.
    // A late speculative request must never become a stale transfer when the
    // same manager is initialized with a different tensor registry later.
    if (!initialized_.load(std::memory_order_acquire) ||
        shutdownRequested_.load(std::memory_order_acquire))
        return;
    TransferRequest req;
    req.type = type;
    req.tensorName = name;
    req.priority = priority;
    req.enqueueTime = std::chrono::steady_clock::now();
    requestQueue_.push(req);
    queueCv_.notify_one();
}

void ElasticResidencyManager::EnqueueUnifiedAsyncMove(const std::string& name,
                                                       uint32_t priority) {
    EnqueueRequest(TransferRequest::Type::UnifiedAsyncMove, name, priority);
}

bool ElasticResidencyManager::EnqueueLatchGatedPrefetch(const std::string& name,
                                                        uint32_t priority) {
    /* RAWRXD_TICKLATCH_001 � prefetch enqueue is admitted only after the
     * warm-up sink has proven it accepts tick-driven loads (one completed
     * NVMe?RAM). Before the latch opens, the request is DEFERRED and counted;
     * it is never allowed to enter the staging path. */
    if (!tickDrivenWarmupAccepted_.load(std::memory_order_acquire)) {
        telemetry_.prefetchDeferredBeforeWarmup.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    telemetry_.prefetchRequests.fetch_add(1, std::memory_order_relaxed);
    EnqueueRequest(TransferRequest::Type::UnifiedAsyncMove, name, priority);
    return true;
}


void ElasticResidencyManager::ExecuteUnifiedAsyncMove(ElasticResidentTensor& t) {
    /* One scheduler hop: fuse Nvme?[Dequant]?RamToVram. VRAM size is not a
     * placement gate � readiness is what ownership transfer waits on. */
    ResidencyState st = t.state.load();
    if (st == ResidencyState::Hot || st == ResidencyState::Uploading) return;
    if (st == ResidencyState::Cold)
        ExecuteNvmeToRam(t);
    st = t.state.load();
    if (!config_.useQuantizedGpuPath && st == ResidencyState::WarmCompressed)
        ExecuteDequantStage(t);
    ExecuteRamToVram(t);
    /* PAST?FUTURE rebinding on the fixed FreeToken stick for this layer. */
    const uint32_t z = freetoken::PickZone(t.layerIndex & 1u);
    future::AdvanceOwnership(z, 0);
}

bool ElasticResidencyManager::WaitHotReady(const std::string& name,
                                           uint32_t timeoutMs) {
    auto t = FindTensor(name);
    if (!t) return false;
    const auto t0 = std::chrono::steady_clock::now();
    const auto deadline = t0 + std::chrono::milliseconds(timeoutMs);
    std::unique_lock<std::mutex> lock(tensorsMutex_);
    const auto terminal = [&]() {
        const auto state = t->state.load(std::memory_order_acquire);
        return state == ResidencyState::Hot ||
               state == ResidencyState::Failed ||
               shutdownRequested_.load(std::memory_order_acquire) ||
               !initialized_.load(std::memory_order_acquire);
    };
    // A failed load/upload cannot become Hot by waiting longer. Wake promptly
    // on terminal failure or shutdown instead of holding a full timeout.
    if (!terminal()) stateCv_.wait_until(lock, deadline, terminal);
    const auto state = t->state.load(std::memory_order_acquire);
    const bool ready =
        state == ResidencyState::Hot && t->gpuData != nullptr &&
        t->gpuBytes != 0 &&
        initialized_.load(std::memory_order_acquire) &&
        !shutdownRequested_.load(std::memory_order_acquire);
    lock.unlock();
    const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                        std::chrono::steady_clock::now() - t0).count();
    if (ns > 0) future::NoteStallNs(static_cast<uint64_t>(ns));
    return ready;
}

// ============================================================================
// Telemetry Output
// ============================================================================
double ElasticResidencyManager::PrefetchHitRatePct() const {
    const uint64_t h = telemetry_.prefetchHit.load();
    const uint64_t m = telemetry_.prefetchMiss.load();
    const uint64_t t = h + m;
    return t ? (100.0 * (double)h / (double)t) : 0.0;
}

void ElasticResidencyManager::PrintTelemetry() const {
    const double hitPct = PrefetchHitRatePct();
    printf("\n=== ElasticResidencyManager Telemetry ===\n");
    printf("NVMe read time:        %llu us\n", (unsigned long long)telemetry_.nvmeReadUs.load());
    printf("RAM stage time:        %llu us\n", (unsigned long long)telemetry_.ramStageUs.load());
    printf("RAM?VRAM upload time:  %llu us\n", (unsigned long long)telemetry_.ramToVramUs.load());
    printf("GPU wait time:         %llu us\n", (unsigned long long)telemetry_.gpuWaitUs.load());
    printf("GPU compute time:      %llu us\n", (unsigned long long)telemetry_.gpuComputeUs.load());
    printf("Prefetch hits:         %llu\n", (unsigned long long)telemetry_.prefetchHit.load());
    printf("Prefetch misses:       %llu\n", (unsigned long long)telemetry_.prefetchMiss.load());
    printf("Prefetch hit rate:     %.2f%%  (B011 ref ~%.2f%%)\n",
           hitPct, (double)BATCH_D_B011_HIT_RATE_REF_PCT);
    printf("VRAM eviction time:    %llu us\n", (unsigned long long)telemetry_.vramEvictionUs.load());
    printf("CPU fallback time:     %llu us\n", (unsigned long long)telemetry_.cpuFallbackUs.load());
    printf("State race blocks:     %llu\n", (unsigned long long)telemetry_.stateRaceBlocked.load());
    printf("Compute efficiency:    %.4f\n", telemetry_.ComputeEfficiency());
    /* G04 � concurrent-safe residency receipts. lease_pins_issued and
     * stale_lease_rejected must reconcile: every pin issued by AcquireTensor is
     * released exactly once, and any rejection is a detected stale lease rather
     * than a silent pin leak. eviction_lease_skips / evictions_deferred show the
     * fence-safe path refusing to free live mappings. */
    printf("G04 lease pins issued:  %llu\n", (unsigned long long)telemetry_.leasePinsIssued.load());
    printf("G04 stale leases rej:   %llu\n", (unsigned long long)telemetry_.staleLeaseRejected.load());
    printf("G04 evict lease skips:  %llu\n", (unsigned long long)telemetry_.evictionLeaseSkips.load());
    printf("G04 evictions deferred: %llu\n", (unsigned long long)telemetry_.evictionsDeferred.load());
    /* RAWRXD_TICKLATCH_001 � the warm-up gate. prefetch_deferred_before_warmup
     * must be zero once tickDrivenWarmupAccepted() is true, otherwise a prefetch
     * was admitted through the staging path without a completed NVMe?RAM. */
    printf("RAWRXD_TICKLATCH_001 warmup_accepted=%d prefetch_requests=%llu "
           "prefetch_deferred_before_warmup=%llu\n",
           TickDrivenWarmupAccepted() ? 1 : 0,
           (unsigned long long)telemetry_.prefetchRequests.load(),
           (unsigned long long)telemetry_.prefetchDeferredBeforeWarmup.load());
    printf("B011_FETCH_COST_FRAME  hit=%.2f%%  io_ref~%.1f%%  map_ref~%.1f%%  "
           "metric=fetch_not_fit\n",
           hitPct,
           (double)BATCH_D_B011_IO_REDUCTION_REF_PCT,
           (double)BATCH_D_B011_MAP_REDUCTION_REF_PCT);
    freetoken::EmitWitness(stdout);
    printf("Memory: warmCompressed=%zu/%zu MB, warmStaged=%zu/%zu MB, hot=%zu/%zu MB\n",
           warmCompressedUsed_.load() / (1024*1024), config_.maxWarmCompressedBytes / (1024*1024),
           warmStagedUsed_.load() / (1024*1024), config_.maxWarmStagedBytes / (1024*1024),
           hotUsed_.load() / (1024*1024), config_.maxHotBytes / (1024*1024));
    printf("==========================================\n\n");
}

} // namespace Deep2
