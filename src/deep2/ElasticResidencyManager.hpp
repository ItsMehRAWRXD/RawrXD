// ============================================================================
// ElasticResidencyManager.hpp
// VAL-051.7+ — Unified tensor residency with representation-aware staging
// and in-flight ownership state machine.
//
// Architecture:
//   Cold (NVMe/GGUF) → StreamingIn → WarmCompressed → WarmStaged →
//   Uploading → Hot (VRAM) → Evicting → (back to WarmCompressed or Cold)
//
// Key invariant: GPU_WAIT_US ≈ 0. All transfers are async and predictive.
// ============================================================================

#ifndef ELASTIC_RESIDENCY_MANAGER_HPP
#define ELASTIC_RESIDENCY_MANAGER_HPP

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <map>
#include <memory>
#include <mutex>
#include <atomic>
#include <condition_variable>
#include <functional>
#include <thread>
#include <queue>
#include <chrono>
#include "deep2/vwa/VwaPhysical.hpp"  // BOT12: IPhysicalBackend full type
#include "GhostCache.hpp"

namespace Deep2 {

namespace vwa { struct IPhysicalBackend; }

// ============================================================================
// Residency State Machine
// ============================================================================
enum class ResidencyState : uint8_t {
    Cold          = 0,   // On NVMe / GGUF only. Not in RAM.
    StreamingIn   = 1,   // Async IO in progress NVMe → RAM.
    WarmCompressed= 2,   // In RAM, native quantized format (Q4_0, Q4_K, etc).
    WarmStaged    = 3,   // In RAM, dequantized to FP16/FP32 for backend that needs it.
    Uploading     = 4,   // Async DMA in progress RAM → VRAM.
    Hot           = 5,   // In VRAM, ready for GPU compute.
    Evicting      = 6,   // Async DMA/completion in progress VRAM → RAM or free.
    Failed        = 7,   // Terminal error state (e.g., allocation failure, validation error).
};

// ============================================================================
// Tensor Representation Format
// ============================================================================
enum class TensorFormat : uint8_t {
    Unknown       = 0,
    Q4_0          = 1,   // GGML_TYPE_Q4_0
    Q4_1          = 2,   // GGML_TYPE_Q4_1
    Q4_K          = 3,   // GGML_TYPE_Q4_K
    Q5_0          = 4,   // GGML_TYPE_Q5_0
    Q5_1          = 5,   // GGML_TYPE_Q5_1
    Q5_K          = 6,   // GGML_TYPE_Q5_K
    Q6_K          = 7,   // GGML_TYPE_Q6_K
    Q8_0          = 8,   // GGML_TYPE_Q8_0
    Q2_K          = 9,   // GGML_TYPE_Q2_K
    Q3_K          = 10,  // GGML_TYPE_Q3_K
    FP16          = 11,  // Native FP16
    FP32          = 12,  // Native FP32
};

// ============================================================================
// Residency Configuration
// ============================================================================
struct ElasticResidencyConfig {
    // RAM budget for compressed weights (the "warm" tier)
    size_t maxWarmCompressedBytes = 4ULL * 1024 * 1024 * 1024;  // 4 GB default

    // RAM budget for staged (dequantized) weights. Ephemeral.
    size_t maxWarmStagedBytes = 512ULL * 1024 * 1024;         // 512 MB default

    // VRAM budget for hot weights (current + prefetch)
    size_t maxHotBytes = 2ULL * 1024 * 1024 * 1024;           // 2 GB default

    // Page alignment for mappings
    size_t pageAlignment = 4096;

    // NVMe read granularity
    size_t nvmeReadGranularity = 65536;

    // Number of layers to prefetch ahead
    uint32_t prefetchLookahead = 2;

    // Whether to keep staged buffers after upload (for CPU fallback)
    bool retainStagedAfterUpload = false;

    // Whether to use quantized GEMV directly on GPU (skip staging)
    bool useQuantizedGpuPath = false;

    /* Vulkan DualStick owns device weights — host VirtualAlloc "Hot" + cyclone
     * Acquire race final-norm/logits (C0000005). Keep manager for braid/BATCH_D
     * telemetry; suppress host→fake-VRAM moves and CPU Acquire side-effects. */
    bool suppressHostVramMoves = false;

    // Whether to use Ghost Cache for reuse prediction
    bool useGhostCache = true;

    // Ghost Cache capacity (number of tracked evicted tensors)
    size_t ghostCacheCapacity = 16384;

    // Expert-aware: number of experts to keep hot for MoE
    uint32_t moeHotExpertCount = 4;
};

// ============================================================================
// Telemetry Counters (expanded per user spec)
// ============================================================================
struct ResidencyTelemetry {
    std::atomic<uint64_t> nvmeReadUs{0};
    std::atomic<uint64_t> ramStageUs{0};
    std::atomic<uint64_t> ramToVramUs{0};
    std::atomic<uint64_t> gpuWaitUs{0};
    std::atomic<uint64_t> gpuComputeUs{0};
    std::atomic<uint64_t> prefetchHit{0};
    std::atomic<uint64_t> prefetchMiss{0};
    std::atomic<uint64_t> vramEvictionUs{0};
    std::atomic<uint64_t> cpuFallbackUs{0};
    std::atomic<uint64_t> cpuReleaseCount{0};   // tensors released from CPU staging
    std::atomic<uint64_t> stateRaceBlocked{0};  // times a transition was blocked
    std::atomic<uint64_t> ghostHits{0};          // tensor reloaded after eviction
    std::atomic<uint64_t> ghostMisses{0};       // tensor loaded without prior eviction record

    /* G04 — generation-lease evidence. Every rejected stale lease is counted
     * rather than silently absorbed, so a caller that outlived its mapping is
     * visible instead of corrupting pin state. */
    std::atomic<uint64_t> staleLeaseRejected{0};
    std::atomic<uint64_t> leasePinsIssued{0};
    std::atomic<uint64_t> evictionLeaseSkips{0}; // evictions deferred by a live lease
    std::atomic<uint64_t> evictionsDeferred{0};  // free requests unresolvable without freeing a pin

    /* RAWRXD_TICKLATCH_001 — prefetch is gated on the first accepted NVMe→RAM
     * completion, not on construction. Until then a prefetch request is DEFERRED
     * and counted, so the residency engine can never enter its staging path
     * before the warm-up sink has proven it accepts tick-driven loads. */
    std::atomic<uint64_t> prefetchRequests{0};
    std::atomic<uint64_t> prefetchDeferredBeforeWarmup{0};

    void Reset() {
        nvmeReadUs = 0; ramStageUs = 0; ramToVramUs = 0;
        gpuWaitUs = 0; gpuComputeUs = 0;
        prefetchHit = 0; prefetchMiss = 0;
        vramEvictionUs = 0; cpuFallbackUs = 0; cpuReleaseCount = 0; stateRaceBlocked = 0;
        ghostHits = 0; ghostMisses = 0;
        staleLeaseRejected = 0; leasePinsIssued = 0; evictionLeaseSkips = 0;
        evictionsDeferred = 0;
        prefetchRequests = 0;
        prefetchDeferredBeforeWarmup = 0;
    }

    void Initialize(int /*numLayers*/, int /*numExperts*/) {
        Reset();
    }

    void PrintReport() const {
        printf("--- Residency Telemetry Report ---\n");
        printf("  NVMe read us      : %llu\n", (unsigned long long)nvmeReadUs.load());
        printf("  RAM stage us      : %llu\n", (unsigned long long)ramStageUs.load());
        printf("  RAM->VRAM us      : %llu\n", (unsigned long long)ramToVramUs.load());
        printf("  GPU wait us       : %llu\n", (unsigned long long)gpuWaitUs.load());
        printf("  GPU compute us    : %llu\n", (unsigned long long)gpuComputeUs.load());
        printf("  Prefetch hits     : %llu\n", (unsigned long long)prefetchHit.load());
        printf("  Prefetch misses   : %llu\n", (unsigned long long)prefetchMiss.load());
        printf("  VRAM eviction us  : %llu\n", (unsigned long long)vramEvictionUs.load());
        printf("  CPU fallback us   : %llu\n", (unsigned long long)cpuFallbackUs.load());
        printf("  CPU releases      : %llu\n", (unsigned long long)cpuReleaseCount.load());
        printf("  State race blocked: %llu\n", (unsigned long long)stateRaceBlocked.load());
        printf("  Ghost hits        : %llu\n", (unsigned long long)ghostHits.load());
        printf("  Ghost misses      : %llu\n", (unsigned long long)ghostMisses.load());
        printf("  Efficiency        : %.4f\n", ComputeEfficiency());
        printf("----------------------------------\n");
    }

    double ComputeEfficiency() const {
        uint64_t compute = gpuComputeUs.load();
        uint64_t wait = gpuWaitUs.load();
        if (compute + wait == 0) return 0.0;
        return (double)compute / (double)(compute + wait);
    }
};

// ============================================================================
// Resident Tensor Entry (unified)
// ============================================================================
struct ElasticResidentTensor {
    std::string name;
    uint32_t layerIndex = 0;        // for dense transformers
    uint32_t expertIndex = ~0u;     // ~0u = dense, else MoE expert ID

    // Source location in GGUF
    size_t fileOffset = 0;
    uint32_t shardId = 0;
    size_t compressedBytes = 0;
    const void* sourceData = nullptr; // optional: already-mapped GGUF data pointer

    // RAM buffers (representation-aware)
    void* compressedData = nullptr;   // WarmCompressed: native quantized bytes
    size_t compressedAllocated = 0;

    void* stagedData = nullptr;       // WarmStaged: FP16/FP32 for CPU/GPU upload
    size_t stagedBytes = 0;
    size_t stagedAllocated = 0;

    // VRAM buffer
    void* gpuData = nullptr;          // Hot: device memory handle (opaque)
    size_t gpuBytes = 0;

    // State machine
    std::atomic<ResidencyState> state{ResidencyState::Cold};
    std::atomic<uint32_t> generation{0};      // incremented on every eviction
    std::atomic<uint64_t> lastUseSequence{0}; // LRU
    std::atomic<uint32_t> inFlightOps{0};   // refcount for async ops

    /* G04 — generation leases. Each live AcquireTensor handle holds one lease
     * against the generation it was issued for. leaseCount pins the CURRENT
     * mapping: eviction refuses to select a tensor with leases outstanding
     * (fence-safe: the reader still holds a valid pointer), and the counter is
     * carried with the generation so a stale generation's leases are never
     * mistaken for a pin on the new mapping. */
    std::atomic<uint32_t> leaseCount{0};
    std::atomic<uint32_t> leasedGeneration{0};  // generation the leases belong to
    std::atomic<uint64_t> staleLeaseRejected{0}; // G04 evidence: stale releases refused

    // Format tracking
    TensorFormat nativeFormat = TensorFormat::Unknown;
    TensorFormat stagedFormat = TensorFormat::Unknown;  // what stagedData holds

    // For predictive prefetch: predicted next use layer/token
    std::atomic<uint32_t> predictedNextLayer{~0u};

    // ExecutionPolicy placement (set at register / apply time)
    // -1 = host/stream/disk, 0/1 = GPU, -2 = unset
    int plannedGpu = -2;
    bool policyPinned = false;
};

// ============================================================================
// Transfer Request (internal scheduler queue)
// ============================================================================
struct TransferRequest {
    enum class Type : uint8_t {
        NvmeToRam,         // Cold → WarmCompressed (legacy step)
        DequantStage,      // WarmCompressed → WarmStaged (legacy step)
        RamToVram,         // → Hot (legacy step)
        VramToRam,         // Hot → WarmCompressed (eviction)
        FreeStaged,        // WarmStaged → WarmCompressed
        /* BATCH_D: one async movement — not three queue hops. */
        UnifiedAsyncMove,  // Cold→…→Hot single scheduler job
    };
    Type type;
    std::string tensorName;
    uint32_t priority = 0;  // lower = higher priority
    std::chrono::steady_clock::time_point enqueueTime;
};

// ============================================================================
// Expert Prediction Interface (for MoE)
// ============================================================================
class IExpertPredictor {
public:
    virtual ~IExpertPredictor() = default;
    // Given current layer and hidden state, return predicted top-K expert IDs
    virtual std::vector<uint32_t> PredictNextExperts(
        uint32_t currentLayer,
        const void* hiddenState,   // opaque: FP32 vector of hidden_dim
        size_t hiddenDim,
        uint32_t topK) = 0;
};

// ============================================================================
// ElasticResidencyManager
// ============================================================================
class ElasticResidencyManager {
public:
    enum class StorageDomain : uint8_t { Host, Device };
    struct RangeRequest {
        std::string tensorName;
        uint64_t byteOffset = 0;
        uint64_t byteLength = 0;
        uint32_t alignment = 4096;
        // BOT12 ER07/ER08: default Host preserves existing callers. Device
        // requests native reconstruction; deviceId is the requested physical GPU
        // (validated against the backend's placement, not blindly trusted).
        StorageDomain storageDomain = StorageDomain::Host;
        int deviceId = -1;
    };
    struct DeviceSpanRef {
        int lease = -1;
        uint64_t logicalOffset = 0;
        uint32_t decodedBytes = 0;
    };
    struct RangeHandle {
        uint64_t leaseId = 0;
        void* cpuPtr = nullptr;       // valid ONLY for StorageDomain::Host
        uint64_t byteOffset = 0;
        uint64_t byteLength = 0;
        bool ready = false;
        // BOT12 ER09: device-backed handle. cpuPtr is null for device handles;
        // validity is the device lease + spans, consumed by native GEMV.
        StorageDomain storageDomain = StorageDomain::Host;
        int deviceId = -1;
        std::vector<DeviceSpanRef> deviceSpans;
    };
    ElasticResidencyManager();
    ~ElasticResidencyManager();

    // Non-copyable, non-movable
    ElasticResidencyManager(const ElasticResidencyManager&) = delete;
    ElasticResidencyManager& operator=(const ElasticResidencyManager&) = delete;

    // ── Lifecycle ────────────────────────────────────────────────────
    bool Initialize(const ElasticResidencyConfig& config);
    void Shutdown();

    // ── Tensor Registration ──────────────────────────────────────────
    // Register a tensor that lives in the GGUF at fileOffset, compressedBytes.
    bool RegisterTensor(const std::string& name,
                        uint32_t layerIndex,
                        uint32_t expertIndex,
                        size_t fileOffset,
                        size_t compressedBytes,
                        TensorFormat nativeFormat,
                        const void* sourceData = nullptr,
                        uint32_t shardId = 0);

    // Pluggable NVMe/file/memory backend for Cold→RAM (VWA physical authority).
    void SetPhysicalBackend(vwa::IPhysicalBackend* backend);
    // BOT12 DL01: assemble [off,off+n) into one contiguous device lease via the
    // physical backend's native assembler (single call for fragmented spans).
    bool ReadDeviceAssembled(uint64_t off, uint64_t n, int& leaseOut) {
        return physicalBackend_ && physicalBackend_->ReadDevice(0, off, n, leaseOut);
    }
    // (IPhysicalBackend full definition via VwaPhysical.hpp include above.)

    // ExecutionPolicy: stamp planned device before promote/evict.
    bool SetPlannedPlacement(const std::string& name, int plannedGpu, bool pinned);
    std::vector<std::string> ListTensorNames() const;
    int GetPlannedGpu(const std::string& name) const;

    // ── State Queries ────────────────────────────────────────────────
    ResidencyState GetTensorState(const std::string& name) const;
    bool IsTensorReadyForCompute(const std::string& name) const;  // Hot or WarmStaged

    // ── Cyclone Contract: AcquireTensor / ReleaseTensor ───────────────
    // Narrow interface between Cyclone (temporal) and Elastic (spatial).
    // Cyclone asks: "I need this tensor by this deadline."
    // Elastic answers: handle + status.
    struct ResidencyHandle {
        uint64_t id = 0;
        void* cpuPtr = nullptr;      // valid if state >= WarmCompressed
        void* gpuPtr = nullptr;      // valid if state == Hot
        ResidencyState state = ResidencyState::Cold;
        bool ready = false;          // true if usable immediately
        uint32_t generation = 0;     // G04: lease generation for use-after-evict detection
    };

    enum class AcquireStatus : uint8_t {
        Ready = 0,       // Tensor is resident and ready
        Pending = 1,     // Async transfer scheduled
        DeadlineMiss = 2,// Transfer cannot complete by deadline
        NotFound = 3,    // Tensor not registered
        Failed = 4       // Allocation or transfer failure
    };

    // Cyclone calls this before compute. Non-blocking for speculative,
    // may block for urgent (priority == 0).
    AcquireStatus AcquireTensor(const std::string& name,
                                 uint32_t priority,       // 0 = urgent, 255 = speculative
                                 uint64_t deadlineTicks,    // compute distance
                                 ResidencyHandle& outHandle);

    // Cyclone calls this when tensor is no longer needed for current compute.
    // Elastic may evict based on pressure.
    void ReleaseTensor(const std::string& name);

    /* G04 — generation lease release. The handle carries the generation the
     * caller acquired; if the tensor was evicted and re-mapped in between, the
     * generation differs and the release is REJECTED as a stale lease rather
     * than decrementing pin state for a mapping the caller never held. This is
     * the use-after-evict guard for concurrent acquire/release. */
    bool ReleaseTensorLease(const std::string& name, uint32_t generation);

    /* G04 — lease validity probe for a caller that wants to keep using a handle
     * across a compute window. Returns false when the tensor was evicted (or
     * re-mapped) since the handle was issued. */
    bool ValidateLease(const std::string& name, uint32_t generation) const;

    /* G04 — fence-safe eviction admission. A tensor whose generation is pinned
     * by at least one live lease cannot be selected as an eviction victim, so
     * an eviction never frees a mapping a concurrent compute still reads. */
    bool IsLeasePinned(const std::string& name) const;

    // WHA range contract. Reads one quantization-aligned logical range into a
    // bounded staging allocation; no tensor-sized residency is created.
    AcquireStatus AcquireRange(const RangeRequest& request, RangeHandle& out);
    bool ReleaseRange(uint64_t leaseId);

    // ── Legacy API (kept for backward compatibility) ────────────────────
    const void* AcquireForCpu(const std::string& name, TensorFormat desiredFormat);
    void ReleaseFromCpu(const std::string& name);
    void PrefetchForCpu(const std::string& name, uint32_t targetLayer);
    void PrefetchToGpu(const std::string& name, uint32_t targetLayer);

    /* BATCH_D — single async Cold→Hot; readiness wait for ownership handoff. */
    void EnqueueUnifiedAsyncMove(const std::string& name, uint32_t priority);
    // Operational queue depth, including passive/no-scheduler mode. This is
    // useful to verify queued transfer work is drained on shutdown.
    size_t PendingTransferCount() const {
        std::lock_guard<std::mutex> lock(queueMutex_);
        return requestQueue_.size();
    }
    bool WaitHotReady(const std::string& name, uint32_t timeoutMs);
    const void* BindForGpuCompute(const std::string& name);
    void UnbindFromGpuCompute(const std::string& name);

    // ── Predictive Scheduling ──────────────────────────────────────
    // Set the expert predictor for MoE-aware prefetch.
    void SetExpertPredictor(std::shared_ptr<IExpertPredictor> predictor);

    // Notify scheduler of upcoming layer/expert needs.
    void PredictLayerNeeds(uint32_t nextLayer,
                           const void* routerHiddenState,
                           size_t hiddenDim);

    /* MoE router → expert IDs → UnifiedAsyncMove (B011 fetch-cost path). */
    void PrefetchExperts(uint32_t layer,
                         const uint32_t* expertIds,
                         size_t expertCount);

    /* Live hit rate: how often we avoid paying a non-resident fetch. */
    double PrefetchHitRatePct() const;

    // ── Eviction / Memory Pressure ───────────────────────────────────
    void EvictLeastRecentlyUsed(size_t bytesNeeded);
    void EvictAllHot();  // Emergency: free all VRAM

    // ── Telemetry ────────────────────────────────────────────────────
    const ResidencyTelemetry& GetTelemetry() const { return telemetry_; }
    void PrintTelemetry() const; /* emits B011_FETCH_COST_FRAME witness */

    // Live re-derive: raise/lower caps without re-init (never below used).
    void ApplyDynamicCaps(const ElasticResidencyConfig& caps);
    const ElasticResidencyConfig& GetConfig() const { return config_; }

    /* RAWRXD_TICKLATCH_001 — one-time latch: true once an NVMe→RAM load has
     * actually completed. Prefetch enqueue honours this latch. */
    bool TickDrivenWarmupAccepted() const {
        return tickDrivenWarmupAccepted_.load(std::memory_order_acquire);
    }

    // ── Internal: Scheduler Thread ───────────────────────────────────
    void SchedulerThreadBody();

private:
    // ── State Transition Guards ──────────────────────────────────────
    // Attempt atomic transition. Returns false if tensor is in a conflicting
    // in-flight state (e.g., trying to evict while uploading).
    bool TryTransition(const std::string& name,
                       ResidencyState expected,
                       ResidencyState desired);

    /* G04 — lock-free state CAS for callers that ALREADY hold tensorsMutex_.
     * The string-keyed TryTransition re-enters the mutex through FindTensor,
     * so it cannot be used from a critical section. Eviction needs exactly that
     * (see the fixed EvictLeastRecentlyUsed), and a re-entrant lock here would
     * be UB rather than a deadlock. */
    bool TryTransitionLocked(ElasticResidentTensor& t,
                             ResidencyState expected,
                             ResidencyState desired);

    /* G04 — retire the current physical mapping by advancing its generation.
     * Saturates at UINT32_MAX instead of wrapping to 0: a wrap would silently
     * revalidate a handle issued against the first mapping. Called only with
     * tensorsMutex_ held (from eviction), never from a transfer path. */
    void AdvanceGeneration(ElasticResidentTensor& t);

    /* G04 — atomic lease hand-out. Re-validates the tensor's residency state
     * and pins the mapping under tensorsMutex_, so an eviction running on
     * another thread can never free a buffer between the caller's state check
     * and the buffer pointer it goes on to read. Without this, AcquireTensor
     * hands out a pointer captured before an eviction reclaimed it — the exact
     * use-after-free the generation lease exists to make impossible.
     * Returns false when the mapping is no longer in the expected state. */
    bool TakeLeaseAtomic(const std::shared_ptr<ElasticResidentTensor>& t,
                         ResidencyState expected,
                         ResidencyHandle& outHandle);

    // ── Transfer Implementations ───────────────────────────────────
    void ExecuteNvmeToRam(ElasticResidentTensor& tensor);
    void ExecuteDequantStage(ElasticResidentTensor& tensor);
    void ExecuteRamToVram(ElasticResidentTensor& tensor);
    void ExecuteVramToRam(ElasticResidentTensor& tensor);
    void ExecuteFreeStaged(ElasticResidentTensor& tensor);
    void ExecuteUnifiedAsyncMove(ElasticResidentTensor& tensor);

    // ── Memory Accounting ────────────────────────────────────────────
    bool ReserveWarmCompressed(size_t bytes);
    bool ReserveWarmStaged(size_t bytes);
    bool ReserveHot(size_t bytes);
    void ReleaseWarmCompressed(size_t bytes);
    void ReleaseWarmStaged(size_t bytes);
    void ReleaseHot(size_t bytes);

    // ── Helpers ──────────────────────────────────────────────────────
    // Returns a shared_ptr to keep tensor alive while caller holds reference.
    std::shared_ptr<ElasticResidentTensor> FindTensor(const std::string& name);
    std::shared_ptr<const ElasticResidentTensor> FindTensor(const std::string& name) const;
    void EnqueueRequest(TransferRequest::Type type,
                        const std::string& name,
                        uint32_t priority);

    /* RAWRXD_TICKLATCH_001 — the single gate every prefetch goes through.
     * Returns true when the request was accepted (latch open) and false when it
     * was deferred. Deferral is counted and NEVER falls through to the staging
     * path: a caller that ignores the return value still gets no transfer,
     * because the enqueue simply does not happen. */
    bool EnqueueLatchGatedPrefetch(const std::string& name, uint32_t priority);

    // ── GhostCache Accounting ──────────────────────────────────────
    void AccountGhostAccess(const std::string& name, uint32_t layerIndex);

    // ── G04 stale-lease observer (optional) ──────────────────────────
    // Invoked when a generation lease is rejected as stale. No lock is held and
    // the manager remains usable, so an observer may only log/report.
    using StaleLeaseCallback = std::function<void()>;
    void SetStaleLeaseCallback(StaleLeaseCallback cb) { cbOnStaleLease_ = std::move(cb); }
    StaleLeaseCallback cbOnStaleLease_;

    // ── Members ──────────────────────────────────────────────────────
    ElasticResidencyConfig config_;
    std::atomic<bool> initialized_{false};
    std::atomic<bool> shutdownRequested_{false};
    vwa::IPhysicalBackend* physicalBackend_ = nullptr;

    std::map<std::string, std::shared_ptr<ElasticResidentTensor>> tensors_;
    mutable std::mutex tensorsMutex_;

    // Scheduler queue
    std::queue<TransferRequest> requestQueue_;
    mutable std::mutex queueMutex_;
    std::condition_variable queueCv_;
    std::thread schedulerThread_;

    // State-change notification for blocking waits (e.g. BindForGpuCompute)
    std::condition_variable stateCv_;

    // Memory budgets (tracked)
    std::atomic<size_t> warmCompressedUsed_{0};
    std::atomic<size_t> warmStagedUsed_{0};
    std::atomic<size_t> hotUsed_{0};

    // LRU sequence counter
    std::atomic<uint64_t> useSequence_{0};

    struct RangeLease {
        void* data = nullptr;
        size_t bytes = 0;
        size_t reserved = 0;
        StorageDomain storageDomain = StorageDomain::Host;
        vwa::IPhysicalBackend* backend = nullptr;
        std::vector<int> deviceLeases;
    };
    std::map<uint64_t, RangeLease> rangeLeases_;
    // Includes requests that have entered native/host physical acquisition
    // but have not published a RangeLease yet. Protects backend replacement
    // and shutdown against that publication window.
    std::atomic<size_t> rangeAcquisitions_{0};
    std::atomic<uint64_t> nextRangeLease_{1};

    // RAWRXD_TICKLATCH_001 — set true ONLY on the first ExecuteNvmeToRam
    // completion. This is read by caller threads and written by the scheduler
    // thread, so it must be atomic even though the transition is monotonic.
    std::atomic<bool> tickDrivenWarmupAccepted_{false};

    // Telemetry
    ResidencyTelemetry telemetry_;

    // Expert predictor (optional, for MoE)
    std::shared_ptr<IExpertPredictor> expertPredictor_;
    mutable std::mutex predictorMutex_;

    // Ghost Cache (reuse predictor)
    std::unique_ptr<GhostCache> ghostCache_;

    // File handle for NVMe reads (platform-specific)
    void* fileHandle_ = nullptr;  // Windows: HANDLE, Linux: int fd
};

} // namespace Deep2

#endif // ELASTIC_RESIDENCY_MANAGER_HPP
