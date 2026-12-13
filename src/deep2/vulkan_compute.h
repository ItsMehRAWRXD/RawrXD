#pragma once
// ============================================================================
// vulkan_compute.h — Batch 9 real Vulkan device/runtime surface
// No synthetic success returns. Unsupported operations fail closed.
// Requires only the Vulkan SDK already used by RawrXD.
// ============================================================================
#include <vulkan/vulkan.h>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>
#include "lavapath/GpuDeviceLostReset.hpp"
#include "ReapOneShotOwnership.hpp"
#include "ReapDownloadOwnership.hpp"
#include "MoEPlaceLiveCounters.hpp"
#include "gpu/vulkan_fence_guard.hpp"
#include "../reap/ReapMemoryBudget.hpp"

namespace Deep2 {

struct DescriptorKey {
    uint64_t a = 0, b = 0, c = 0, d = 0;
    bool operator==(const DescriptorKey& o) const noexcept {
        return a == o.a && b == o.b && c == o.c && d == o.d;
    }
};
struct DescriptorKeyHash {
    size_t operator()(const DescriptorKey& k) const noexcept {
        uint64_t x = k.a;
        x ^= k.b + 0x9E3779B97F4A7C15ull + (x << 6) + (x >> 2);
        x ^= k.c + 0x9E3779B97F4A7C15ull + (x << 6) + (x >> 2);
        x ^= k.d + 0x9E3779B97F4A7C15ull + (x << 6) + (x >> 2);
        return static_cast<size_t>(x);
    }
};

enum class GpuWorkKind : uint32_t {
    Unknown = 0,
    ModelCompute = 1,
    ModelTransfer = 2,
    CapabilityProbe = 3,
};

struct GpuWorkInterval {
    uint64_t epoch = 0;
    uint64_t hostSubmitNs = 0;
    uint64_t hostCompleteNs = 0;
    // The queue-submit API duration and subsequent fence wait are recorded
    // separately. Fence wait overlaps GPU execution; consumers must not sum
    // these fields with calibratedDurationNs() as disjoint wall time.
    uint64_t queueSubmitCallNs = 0;
    uint64_t fenceWaitWallNs = 0;
    uint64_t gpuStartNs = 0;
    uint64_t gpuEndNs = 0;
    uint64_t bytes = 0;
    uint32_t deviceOrdinal = 0;
    GpuWorkKind kind = GpuWorkKind::Unknown;
    bool calibrated = false;

    uint64_t calibratedDurationNs() const {
        return calibrated && gpuEndNs >= gpuStartNs ? gpuEndNs - gpuStartNs : 0;
    }
};

struct VulkanPhysicalInfo {
    uint32_t ordinal = 0;
    uint32_t vendorId = 0;
    uint32_t deviceId = 0;
    uint32_t apiVersion = 0;
    uint64_t deviceLocalBytes = 0;
    bool discrete = false;
    bool compute = false;
    std::string name;
    uint8_t deviceUUID[VK_UUID_SIZE] = {};
    uint64_t luid = 0;          // VkPhysicalDeviceIDProperties::deviceLUID (LE u64)
    bool luidValid = false;     // deviceLUIDValid != 0
};

struct GpuWeightView {
    const void* data = nullptr;
    size_t bytes = 0;
    int type = 0;
    uint32_t rows = 0;
    uint32_t cols = 0;
    uint64_t key = 0;

    bool valid() const noexcept {
        return data && bytes && rows && cols;
    }
};

class VulkanCompute {
public:
    struct DeviceBuf {
        VkBuffer buffer = VK_NULL_HANDLE;
        VkDeviceMemory memory = VK_NULL_HANDLE;
        VkDeviceSize size = 0;
        VkDeviceSize allocationSize = 0;
        VkDeviceSize offset = 0;          // byte offset within buffer for sub-buffer leases
        VkMemoryPropertyFlags memoryFlags = 0;
        uint64_t id = 0;
        RawrXD::Reap::ReapAllocationTicket budgetTicket{};
        explicit operator bool() const noexcept {
            return buffer != VK_NULL_HANDLE && memory != VK_NULL_HANDLE && size != 0;
        }
    };

    // Public ownership boundary for adapter wrappers.  The wrapper must not
    // reach through the backend's private destruction primitive or duplicate
    // Vulkan allocation bookkeeping.
    void ReleaseDeviceBuffer(DeviceBuf& b) noexcept { destroyBuffer(b); }

    /* D03-F NATIVE_MOE_TELEMETRY_001 — request-scoped RAII guard. Bumps the
     * MOE_GPU_SUBMISSIONS counter on construction (a submit is being issued)
     * and MOE_GPU_FENCE_WAITS on destruction only when endSubmitWait actually
     * blocked on a fence. Scoped so the fused-adapter forwards and the
     * canonical backend cannot both count the same submission. */
    struct MoeSubmitGuard {
        explicit MoeSubmitGuard() noexcept {
            Deep2::MoEPlaceLive().moe_gpu_submissions++;
        }
        ~MoeSubmitGuard() noexcept {
            if (waited) Deep2::MoEPlaceLive().moe_gpu_fence_waits++;
        }
        bool waited = false;
    };

    struct MaterialTicket {
        DeviceBuf staging{};
        DeviceBuf target{};
        VkCommandBuffer cmd = VK_NULL_HANDLE;
        VkFence fence = VK_NULL_HANDLE;
        VkQueryPool query = VK_NULL_HANDLE;
        uint64_t hostSubmitNs = 0;
        uint64_t epoch = 0;
        uint64_t bytes = 0;
        bool submitted = false;
        // DEEP2_RCU_RESIDENCY_HANDLES_001: promotion-generation guard so a
        // stale async ticket can never publish into a newer residency
        // generation.
        uint64_t generation = 0;
        // Set to true after a gated submit succeeds; cleared (with
        // g_gpuInFlight decrement) in the corresponding wait/cancel path.
        bool inFlight_ = false;
    };

    explicit VulkanCompute(uint32_t physicalOrdinal = 0);
    RawrXD::Reap::ReapMemoryBudgetSnapshot physicalBudgetSnapshot() const noexcept {
        return physicalBudget_.snapshot();
    }
    ~VulkanCompute();

    VulkanCompute(const VulkanCompute&) = delete;
    VulkanCompute& operator=(const VulkanCompute&) = delete;

    static std::vector<VulkanPhysicalInfo> EnumeratePhysicalDevices();
    // Explicit physical-device selection: resolves a Windows adapter LUID to
    // the deduplicated ordinal used by VulkanCompute(physicalOrdinal) and
    // initialize(). Returns false when no enumerated device reports that LUID.
    static bool ResolvePhysicalOrdinalByLuid(uint64_t luid, uint32_t& ordinalOut);
    // ========== Forward arena (Batch9 resident decode) ==========
    // kvLayers=0 sizes K/V caches for ALL model layers (legacy behavior).
    // kvLayers=N sizes them for only the N layers this slot executes in a
    // multi-GPU layer-split plan, reclaiming dead KV VRAM on split slots.
    // SetKvLayerBase maps absolute layer indices onto the sized region:
    // cache slot 0 corresponds to absolute layer `base`.
    bool EnsureForwardArena(
        uint32_t hidden, uint32_t intermediate,
        uint32_t heads, uint32_t kvHeads, uint32_t headDim,
        uint32_t maxSeq, uint32_t layers, uint32_t kvLayers = 0);
    // True once the production forward arena owns the persistent hidden,
    // normalized, residual and K/V buffers.  Legacy host-pointer adapters may
    // use a temporary arena before model execution starts, but they must never
    // resize this arena after the forward path has established its geometry:
    // doing so destroys K/V state that later layers still reference.
    bool ForwardArenaInitialized() const noexcept {
        return hidden_ != 0 && kvDim_ != 0 &&
               arenaK_.buffer != VK_NULL_HANDLE &&
               arenaV_.buffer != VK_NULL_HANDLE &&
               arenaK_.size != 0 && arenaV_.size != 0;
    }
    void SetKvLayerBase(uint32_t base) noexcept { kvLayerBase_ = base; }
    uint32_t KvLayerBase() const noexcept { return kvLayerBase_; }
    static size_t ForwardArenaReserveBytes(
        uint32_t hidden, uint32_t intermediate,
        uint32_t heads, uint32_t kvHeads, uint32_t headDim,
        uint32_t maxSeq, uint32_t layers, uint32_t kvLayers = 0);
    static size_t ForwardArenaReserveBytes(int deviceOrdinal);

    bool initialize();
    bool Initialize() { return initialize(); }
    void cleanup();
    // Step 2: Entropy dispatch/fallback telemetry
    uint64_t gpuEntropyDispatchCount() const noexcept {
        return gpuEntropyDispatches_.load(std::memory_order_acquire);
    }
    uint64_t cpuEntropyFallbackCount() const noexcept {
        return cpuEntropyFallbacks_.load(std::memory_order_acquire);
    }
    // Step 2: Separate telemetry counters for production diagnosis
    uint64_t gpuEntropySubmittedCount() const noexcept {
        return gpuEntropySubmitted_.load(std::memory_order_acquire);
    }
    uint64_t gpuEntropyCompletedCount() const noexcept {
        return gpuEntropyCompleted_.load(std::memory_order_acquire);
    }
    uint64_t gpuEntropyFailedCount() const noexcept {
        return gpuEntropyFailed_.load(std::memory_order_acquire);
    }
    uint64_t gpuEntropyRejectedCount() const noexcept {
        return gpuEntropyRejected_.load(std::memory_order_acquire);
    }
    uint64_t gpuEntropyTimedOutCount() const noexcept {
        return gpuEntropyTimedOut_.load(std::memory_order_acquire);
    }
    uint64_t gpuEntropyDeviceLossCount() const noexcept {
        return gpuEntropyDeviceLoss_.load(std::memory_order_acquire);
    }
    uint64_t entropyContextAcquiredCount() const noexcept {
        return entropyContextAcquired_.load(std::memory_order_acquire);
    }
    uint64_t entropyContextReleasedCount() const noexcept {
        return entropyContextReleased_.load(std::memory_order_acquire);
    }
    uint64_t entropyContextWaitTimeoutCount() const noexcept {
        return entropyContextWaitTimeouts_.load(std::memory_order_acquire);
    }
    void resetEntropyTelemetry() noexcept {
        gpuEntropyDispatches_.store(0, std::memory_order_release);
        cpuEntropyFallbacks_.store(0, std::memory_order_release);
        gpuEntropySubmitted_.store(0, std::memory_order_release);
        gpuEntropyCompleted_.store(0, std::memory_order_release);
        gpuEntropyFailed_.store(0, std::memory_order_release);
        gpuEntropyRejected_.store(0, std::memory_order_release);
        gpuEntropyTimedOut_.store(0, std::memory_order_release);
        gpuEntropyDeviceLoss_.store(0, std::memory_order_release);
        entropyContextAcquired_.store(0, std::memory_order_release);
        entropyContextReleased_.store(0, std::memory_order_release);
        entropyContextWaitTimeouts_.store(0, std::memory_order_release);
    }
    // Recovery may only recreate after the old device has actually been retired.
    bool CleanupComplete() const noexcept { return device_ == VK_NULL_HANDLE && instance_ == VK_NULL_HANDLE; }

    /* Device-lost / Win32 code-31: detect→mark; opt-in reset via
     * DEEP2_GPU_DEVICE_RESET=1 (teardown→recreate). Fail closed otherwise. */
    bool NoteVkResult(int vk, const char* stage);
    bool DeviceIsLost() const noexcept;
    uint64_t DeviceLostCount() const noexcept;
    int LastLostVk() const noexcept;
    const char* LastLostPhase() const noexcept;
    void InjectDeviceLostForTest(int code);
    bool RecoverDeviceIfOptIn();

    bool initialized() const noexcept { return initialized_; }
    bool computeReady() const noexcept { return opsPipeline_ != VK_NULL_HANDLE; }
    bool quantComputeReady() const noexcept { return qPipeline_ != VK_NULL_HANDLE; }
    // D03-E: true once the native argmax compute pipeline is bound. The A01-A18
    // dispatch fixtures require this; a false value means the argmax shader was
    // not found/built and the native path must not be reported as available.
    bool argmaxReady() const noexcept { return argmaxPipeline_ != VK_NULL_HANDLE; }
    const VulkanPhysicalInfo& physicalInfo() const noexcept { return info_; }
    uint64_t deviceLocalBytes() const noexcept { return info_.deviceLocalBytes; }

    void SetWorkEpoch(uint64_t epoch) noexcept { workEpoch_ = epoch; }
    uint64_t WorkEpoch() const noexcept { return workEpoch_; }

    bool RunComputeProbe(size_t elements, float scale, float bias,
                         std::vector<float>* out = nullptr);

    bool SubmitMaterialUploadAsync(const void* src, size_t bytes,
                                   uint64_t epoch, MaterialTicket& ticket);
    bool WaitMaterialUpload(MaterialTicket& ticket, GpuWorkInterval* interval = nullptr);

    // Useful cross-device overlap primitive: asynchronously upload a real model
    // weight, then adopt that exact device buffer into the normal GEMV cache.
    bool SubmitWeightPrimeAsync(const void* src, size_t bytes, int type,
                                uint64_t cacheKey, uint64_t epoch,
                                MaterialTicket& ticket);
    bool CommitWeightPrime(MaterialTicket& ticket, int type,
                           uint64_t cacheKey,
                           GpuWorkInterval* interval = nullptr);

    std::vector<GpuWorkInterval> RecentIntervals(uint64_t epoch) const;
    GpuWorkInterval LastInterval() const;
    bool calibratedTimestampsAvailable() const noexcept { return calibratedAvailable_; }

    // Flight recorder counter for GPU dispatches
    std::atomic<uint64_t> gpu_dispatch_count_{0};
    uint64_t get_dispatch_count() const noexcept { return gpu_dispatch_count_.load(std::memory_order_relaxed); }
    void reset_dispatch_count() noexcept { gpu_dispatch_count_.store(0, std::memory_order_relaxed); }
    void increment_dispatch_count(uint64_t n = 1) noexcept { gpu_dispatch_count_.fetch_add(n, std::memory_order_relaxed); }

    bool ApplyWeightWindowPolicy(size_t maxWeightBytes, size_t budgetBytes,
                                 uint32_t slotOverride, size_t arenaBytes);
    bool ReserveDecodeScratch();

    bool UploadHidden(const float* src, uint32_t count);
    bool DownloadHidden(float* dst, uint32_t count);
    bool CopyArenaHiddenTo(VulkanCompute& dst, uint32_t count);
    bool LastCrossDeviceCopyUsedHost() const noexcept { return lastCrossDeviceCopyUsedHost_; }

    bool UploadNormWeight(DeviceBuf& dst, const float* src, size_t count);

    bool BeginFusedLayer();
    bool EndFusedLayer();
    bool FusedRecording() const noexcept { return fused_; }
    bool FlushWeightComputes();
    void ResetWeightWindowLayerCursor() {}

    bool DispatchRmsNorm(DeviceBuf& input, DeviceBuf& weight, DeviceBuf& output,
                         uint32_t n, float eps);
    bool DispatchResidualAdd(DeviceBuf& a, DeviceBuf& b, DeviceBuf& out, uint32_t n);
    // Device-resident weighted accumulation: out = a + b * scale.  The
    // operation records into the active fused command buffer and does not
    // perform a host readback or submission of its own.
    bool DispatchScaledAdd(DeviceBuf& a, DeviceBuf& b, DeviceBuf& out,
                           float scale, uint32_t n);
    // G-stream: zero a device buffer (records vkCmdFillBuffer into the active
    // fused context). Used for device-side MoE weighted reduction.
    bool DispatchFillZero(DeviceBuf& out, uint32_t n);
    bool DispatchSwiGLU(DeviceBuf& gate, DeviceBuf& up, DeviceBuf& out, uint32_t n);
    bool DispatchReLUSquared(DeviceBuf& input, DeviceBuf& out, uint32_t n);
    bool DispatchSiLU(DeviceBuf& input, DeviceBuf& out, uint32_t n);
    bool DispatchGptOssActivation(DeviceBuf& gate, DeviceBuf& up,
                                  DeviceBuf& out, uint32_t n);
    bool DispatchRope(DeviceBuf& q, DeviceBuf& k,
                      uint32_t headDim, uint32_t heads, uint32_t kvHeads,
                      uint32_t pos, float theta,
                      uint32_t convention = 0, uint32_t rotaryDim = 0);
    bool AppendKV(DeviceBuf& k, DeviceBuf& v, uint32_t kvDim,
                  uint32_t pos, uint32_t layer);
    bool DispatchAttnDecode(DeviceBuf& q, DeviceBuf& kCache, DeviceBuf& vCache,
                            DeviceBuf& out, uint32_t headDim,
                            uint32_t heads, uint32_t kvHeads,
                            uint32_t seqLen, float scale, uint32_t layer);
    bool DispatchQwen35GatedAttention(DeviceBuf& qGate, DeviceBuf& kCache,
                                      DeviceBuf& vCache, DeviceBuf& qNorm,
                                      DeviceBuf& kNorm, DeviceBuf& out,
                                      uint32_t headDim, uint32_t heads,
                                      uint32_t kvHeads, uint32_t seqLen,
                                      uint32_t ropeDim, uint32_t qgStride,
                                      float theta, float scale, float eps);
    // Native SSM/Mamba-2 depthwise causal convolution (deep2_ssm_conv1d.spv).
    // Six storage buffers: x, weights, bias, committed history, output, staged
    // history.  Separate staged history keeps partial forwards transactional.
    bool DispatchSsmConv1D(DeviceBuf& x, DeviceBuf& weights, DeviceBuf& bias,
                           DeviceBuf& histIn, DeviceBuf& out, DeviceBuf& histOut,
                           uint32_t channels, uint32_t kernelWidth,
                           bool hasBias, bool applySiLU);

    bool DispatchAttnDecodeSplitKV(DeviceBuf& q, DeviceBuf& kCache, DeviceBuf& vCache,
                                   DeviceBuf& out, uint32_t headDim,
                                   uint32_t heads, uint32_t kvHeads,
                                   uint32_t seqLen, float scale, uint32_t layer);

    bool DispatchGemvDevice(const float* weights, uint64_t key,
                            DeviceBuf& input, DeviceBuf& output,
                            uint32_t rows, uint32_t cols);
    bool DispatchGemvQuant(int type, const void* weights, size_t weightBytes,
                           DeviceBuf& input, DeviceBuf& output,
                           uint32_t rows, uint32_t cols,
                           uint64_t cacheKey = 0);
    // PC125: default-off ordered-GEMV diagnostic. Binds the SAME production
    // weights and ArenaNormed activation used by the subgroup path, dispatches
    // deep2_qgemv_ordered.spv with identical geometry, and writes an
    // INDEPENDENT output buffer (never the production output). Returns the
    // ordered result through outHost when non-null. Has no effect on the
    // production dispatch unless explicitly invoked.
    bool DispatchGemvQuantOrderedDiagnostic(int type, const void* weights,
                                            size_t weightBytes, DeviceBuf& input,
                                            uint32_t rows, uint32_t cols,
                                            std::vector<float>* outHost = nullptr);
    // SHA-256 of the loaded ordered SPIR-V (empty until the pipeline loads).
    const std::string& gemvOrderedSha256() const noexcept { return qgemvOrderedSha256_; }
    bool gemvOrderedReady() const noexcept { return qgemvOrderedPipeline_ != VK_NULL_HANDLE; }
    // Accumulating packed GEMV for partial-row tiling. `accum`=0 overwrites the
    // output (first column tile); `accum`!=0 accumulates (subsequent tiles).
    // `colOffset` is the absolute, block-aligned column base for this chunk.
    bool DispatchGemvQuantAccum(int type, const void* weights, size_t weightBytes,
                                DeviceBuf& input, DeviceBuf& output,
                                uint32_t rows, uint32_t cols,
                                uint32_t accum, uint32_t colOffset,
                                uint64_t cacheKey = 0);
    // G07: zero-copy quantized GEMV consuming a device-resident weight buffer
    // (e.g. a REAPSELF device lease) directly -- no host round-trip or re-upload.
    bool DispatchGemvQuantFromDevice(int type, DeviceBuf& weights, size_t weightBytes,
                                     DeviceBuf& input, DeviceBuf& output,
                                     uint32_t rows, uint32_t cols);
    // G07: named lease registry so tensor resolution can find a reconstructed
    // device lease and dispatch against it directly.
    std::unordered_map<std::string, int> leaseByName_;
    mutable std::mutex leaseNameMu_;
    void RegisterLease(const std::string& name, int lease);
    // G-stream: drop a name->lease mapping and release the underlying lease.
    // Used for completion-driven per-tile reclamation after a tile's fence
    // signals. Never call while the GPU may still reference the buffer.
    void ReleaseLease(const std::string& name);
    // Named leases persist across token/layer completions, but never across
    // teardown of the Vulkan model owner that created them.
    void ClearNamedLeases();
    bool TryGemvFromLease(const std::string& name, int type,
                          DeviceBuf& input, DeviceBuf& output,
                          uint32_t rows, uint32_t cols);
    // G-stream: tiled (bounded rolling window) quantized GEMV. Dispatches
    // `tileRows` output rows starting at output row `rowStart`, consuming a
    // device-resident weight buffer that holds exactly those rows. Enables
    // reconstruction/compute overlap without full-tensor residency.
    bool DispatchGemvQuantTiled(int type, DeviceBuf& weights, size_t weightBytes,
                                DeviceBuf& input, DeviceBuf& output,
                                uint32_t rows, uint32_t cols,
                                uint32_t rowStart, uint32_t tileRows);
    bool TryGemvTiledFromLease(const std::string& name, int type,
                               DeviceBuf& input, DeviceBuf& output,
                               uint32_t rows, uint32_t cols,
                               uint32_t rowStart, uint32_t tileRows);
    // G-stream: device's minStorageBufferOffsetAlignment (cached). A tiled
    // dispatch's output byte offset (rowStart*sizeof(float)) must be a multiple
    // of this. Returns the spec-guaranteed minimum (256) if not yet queried.
    VkDeviceSize minStorageBufferOffsetAlignment();
    // G07: device-side contiguous assembly. Allocates a VRAM buffer of `bytes`
    // and device-to-device copies each lease segment into it at the correct
    // offset (partial-record aware). Returns a lease for the assembled buffer.
    struct SegCopy { int lease = -1; uint64_t dstOff = 0, srcOff = 0, len = 0; };
    int AssembleDeviceBuffer(uint64_t bytes, const std::vector<SegCopy>& segs);
    int UploadDeviceLease(const void* bytes, size_t size);

    // D10-B: native GPU entropy reconstruction (host readback for validation;
    // production keeps the decoded buffer device-resident).
    bool DispatchEntropyDecode(const uint8_t* enc, size_t encBytes,
                               uint8_t* dec, size_t decBytes);

    // Test-only explicit Q8_K dispatch (isolated harness). Never used by the
    // production forward path.
    bool DispatchGemvQ8KTest(const void* weights, size_t weightBytes,
                             DeviceBuf& input, DeviceBuf& output,
                             uint32_t rows, uint32_t cols);
    bool DispatchGemvQ8KDump(const void* weights, size_t weightBytes,
                             DeviceBuf& input, DeviceBuf& output,
                             uint32_t rows, uint32_t cols);

    bool PrefetchWeight(const void* weights, size_t bytes, uint32_t& slot);
    bool SubmitGemvPrefetch(uint32_t slot, DeviceBuf& input, DeviceBuf& output,
                            uint32_t rows, uint32_t cols,
                            size_t packedBytes = 0, int quantType = 0);
    bool WaitWeightCompute(uint32_t slot);
    bool WeightStreamActive() const noexcept { return weightBudgetBytes_ != 0; }
    bool WeightPrefetchActive() const noexcept;

    // Batch 10 generic device math surface used by row-split, MoE and MLA.
    bool EnsureScratch(unsigned index, size_t floatCount);
    DeviceBuf& Scratch(unsigned index);
    bool UploadVector(DeviceBuf& dst, const float* src, size_t count);
    bool DownloadVector(const DeviceBuf& src, float* dst, size_t count);
    bool CopyVector(DeviceBuf& src, DeviceBuf& dst, size_t count,
                    size_t srcFloatOffset = 0, size_t dstFloatOffset = 0);
    bool DispatchWeight(const GpuWeightView& weight,
                        DeviceBuf& input, DeviceBuf& output);

    bool RunExpertFFN(const GpuWeightView& gate,
                      const GpuWeightView& up,
                      const GpuWeightView& down,
                      const float* input, float* output,
                      uint32_t hidden, uint32_t intermediate,
                      uint64_t epoch,
                      bool reluSquared = false,
                      bool siluOnly = false);
    // Same expert graph, but returns the device-resident down-projection
    // buffer. The caller owns the subsequent accumulation/readback boundary.
    bool RunExpertFFNDevice(const GpuWeightView& gate,
                            const GpuWeightView& up,
                            const GpuWeightView& down,
                            const float* input, DeviceBuf*& output,
                            uint32_t hidden, uint32_t intermediate,
                            uint64_t epoch,
                            bool reluSquared = false,
                            bool siluOnly = false);

    // GPU MoE Router: computes logits = W * x, returns top-k expert indices and weights
    // routerWeights: [numExperts, hiddenDim] in row-major (GGUF ffn_gate_inp layout)
    // hiddenState: [hiddenDim]
    // Returns true on success, fills expertIds and weights with top-k results
    bool DispatchRouter(const GpuWeightView& routerWeights,
                        const float* hiddenState,
                        std::vector<int>& expertIds,
                        std::vector<float>& weights,
                        int topK);

    bool RunMLAAttentionHost(const float* q,
                             const float* k,
                             const float* v,
                             float* output,
                             uint32_t heads,
                             uint32_t keyLen,
                             uint32_t valueLen,
                             uint32_t layer,
                             uint32_t pos,
                             uint32_t layers,
                             uint32_t maxSeq,
                             float scale,
                             uint64_t epoch);
    void ResetMLACache();

    // MLA Attention Decode
    // Dispatches the MLA (Multi-head Latent Attention) decode kernel
    // q: query buffer (ArenaQ)
    // kb: key buffer (MlaKb)
    // vb: value buffer (MlaVb)
    // kpe: key positional encoding buffer (MlaKpe)
    // out: output buffer (ArenaAttn)
    // qkDim: Q/K dimension (qkNope + qkRope)
    // vDim: value dimension (vHeadDim)
    // nope: Q/K no-RoPE dimension
    // rope: RoPE dimension
    // nHeads: number of attention heads
    // pos: token position
    // theta: RoPE theta
    // scale: attention scale
    // ropeScale: RoPE scale factor
    // layer: layer index
    // Returns true on success
    bool DispatchAttnDecodeMLA(DeviceBuf& q, DeviceBuf& kb, DeviceBuf& vb,
                               DeviceBuf& kpe, DeviceBuf& out,
                               uint32_t qkDim, uint32_t vDim, uint32_t nope, uint32_t rope,
                               uint32_t nHeads, uint32_t pos, float theta,
                               float scale, float ropeScale, uint32_t layer);

    // Initialize MLA attention with model dimensions
    // nHeads: number of attention heads
    // qkDim: Q/K dimension (qkNope + qkRope)
    // vDim: value dimension (vHeadDim)
    // nope: Q/K no-RoPE dimension
    // rope: RoPE dimension
    // maxSeq: maximum sequence length
    // nLayers: number of layers
    // Returns true on success
    bool EnsureMlaAttn(uint32_t nHeads, uint32_t qkDim, uint32_t vDim,
                       uint32_t nope, uint32_t rope, uint32_t maxSeq,
                       uint32_t nLayers);

    DeviceBuf& ArenaHidden()   { return arenaHidden_; }
    DeviceBuf& ArenaAttnW()    { return arenaAttnW_; }
    DeviceBuf& ArenaFfnW()     { return arenaFfnW_; }
    DeviceBuf& ArenaNormed()   { return arenaNormed_; }
    DeviceBuf& ArenaQ()        { return arenaQ_; }
    DeviceBuf& ArenaK()        { return arenaK_; }
    DeviceBuf& ArenaV()        { return arenaV_; }
    DeviceBuf& ArenaAttn()     { return arenaAttn_; }
    DeviceBuf& ArenaResidual() { return arenaResidual_; }
    DeviceBuf& ArenaGate()     { return arenaGate_; }
    DeviceBuf& ArenaUp()       { return arenaUp_; }
    DeviceBuf& ArenaFFNAct()   { return arenaFFNAct_; }
    DeviceBuf& ArenaDown()     { return arenaDown_; }
    DeviceBuf& ArenaKCache()   { return arenaKCache_; }
    DeviceBuf& ArenaVCache()   { return arenaVCache_; }

    // V01: request-scoped device-state ownership. Allocate a zero-initialized
    // device-local buffer (recurrent SSM state / conv history) and release it.
    // Returns a DeviceBuf; !buf on failure. Honors the active fused context.
    DeviceBuf AllocDeviceBuffer(size_t bytes);
    void FreeDeviceBuffer(DeviceBuf& buf);

    // V02: native group-local gated RMSNorm (Nemotron-H Mamba-2).
    struct SsmNormPush { uint32_t D = 0; uint32_t G = 0; float eps = 0.0f; };
    static_assert(sizeof(SsmNormPush) == 12, "SsmNormPush must be 12 bytes");
    bool DispatchGroupedGatedRmsNorm(DeviceBuf& x, DeviceBuf& z, DeviceBuf& w,
                                     DeviceBuf& out, uint32_t D, uint32_t G, float eps);
    // V02-C: host-driven convenience for parity testing (uploads, dispatches,
    // downloads). Not used by the production device-resident path.
    bool DispatchGroupedGatedRmsNormHost(const float* x, const float* z, const float* w,
                                         float* out, uint32_t D, uint32_t G, float eps);

    // V03: native causal depthwise conv1d (Nemotron-H Mamba-2).
    struct SsmConvPush { uint32_t convCh = 0; uint32_t K = 0; };
    static_assert(sizeof(SsmConvPush) == 8, "SsmConvPush must be 8 bytes");
    bool DispatchSsmCausalConv(DeviceBuf& hist, DeviceBuf& cur, DeviceBuf& w, DeviceBuf& bias,
                               DeviceBuf& out, DeviceBuf& histOut, uint32_t convCh, uint32_t K);
    // V03-C: host-driven parity helper (manages a persistent history vector).
    bool DispatchSsmCausalConvHost(std::vector<float>& hist, const float* cur, const float* w,
                                   const float* bias, float* out, uint32_t convCh, uint32_t K);

    // V04: native selective recurrent scan (Nemotron-H Mamba-2).
    struct SsmScanPush { uint32_t D = 0; uint32_t N = 0; uint32_t heads = 0; uint32_t headDim = 0; uint32_t groups = 0; };
    static_assert(sizeof(SsmScanPush) == 20, "SsmScanPush must be 20 bytes");
    bool DispatchSsmSelectiveScan(DeviceBuf& st, DeviceBuf& x, DeviceBuf& b, DeviceBuf& c,
                                  DeviceBuf& dt, DeviceBuf& dtb, DeviceBuf& a, DeviceBuf& d,
                                  DeviceBuf& out, uint32_t D, uint32_t N, uint32_t heads,
                                  uint32_t headDim, uint32_t groups);
    bool DispatchSsmSelectiveScanHost(std::vector<float>& st, const float* x, const float* b,
                                      const float* c, const float* dt, const float* dtb,
                                      const float* a, const float* d, float* out,
                                      uint32_t D, uint32_t N, uint32_t heads, uint32_t headDim,
                                      uint32_t groups);

    // ===== Canonical GPU MoE top-k (device-resident routing) =====
    // Router GEMV + top-k run on the device; only the compact [k] record is
    // read back. Routing matches moe::Route exactly. hostBias may be null.
    bool DispatchMoeTopKDevice(DeviceBuf& logits, const float* hostBias,
                               uint32_t nExp, uint32_t topK, uint32_t scoring,
                               uint32_t nGroup, uint32_t topkGroup,
                               uint32_t normTopkProb, uint32_t retainedExperts,
                               float routedScalingFactor,
                               DeviceBuf& ids, DeviceBuf& weights,
                               uint32_t& outK);
    // Read the compact record (ids + weights + meta) after a top-k dispatch.
    bool DownloadMoeTopKRecord(DeviceBuf& ids, DeviceBuf& weights,
                               std::vector<int>& outIds,
                               std::vector<float>& outW,
                               uint32_t& actualK);

    // Large-output GEMV (e.g. vocab LM head, rows > shared residual arena).
    // Uses a dedicated output buffer sized to `rows` so the projection dispatches
    // natively instead of fail-closing; writes `rows` floats to `output`.
    bool DispatchGemvQuantLmHead(int type, const void* packed, size_t bytes,
                                 DeviceBuf& input, uint32_t rows, uint32_t cols,
                                 uint64_t cacheKey, float* output);
    // Device-resident LM-head projection.  The returned buffer remains owned
    // by VulkanCompute until the next call that needs to resize it or teardown;
    // callers recording fused work must retain their command-buffer ordering
    // and must not release it before the dependent consumer completes.
    bool DispatchGemvQuantLmHeadDevice(int type, const void* packed, size_t bytes,
                                       DeviceBuf& input, uint32_t rows, uint32_t cols,
                                       uint64_t cacheKey, DeviceBuf*& output);
    // Synchronous device-resident greedy consumer.  The vocabulary projection
    // and argmax remain on-device; only the selected token/value are returned.
    bool DispatchGemvQuantLmHeadArgmax(int type, const void* packed, size_t bytes,
                                       DeviceBuf& input, uint32_t rows, uint32_t cols,
                                       uint64_t cacheKey, uint32_t& token, float& value);
    // D03-F F05-D: device-resident numerical-summary greedy. Returns max value,
    // selected index, min value, nonfinite count and valid count (20-byte logical
    // summary). Full logits stay device-resident; no full-vocab host readback.
    bool DispatchGemvQuantLmHeadArgmaxSummary(int type, const void* packed, size_t bytes,
                                              DeviceBuf& input, uint32_t rows, uint32_t cols,
                                              uint64_t cacheKey, uint32_t& token, float& value,
                                              float& minv, uint32_t& nfc, uint32_t& vcc);
    // D03-F F05-G1: reusable device numerical-summary reduction over an EXISTING
    // device logits buffer. Shared by the production GEMV-summary wrapper and the
    // numerical fixtures so both exercise the identical reduction implementation.
    bool DispatchArgmaxSummary(DeviceBuf& logits, uint32_t rows,
                               uint32_t& token, float& value, float& minv,
                               uint32_t& nfc, uint32_t& vcc);
    // Large-input GEMV (cols > shared normed arena, e.g. attn_output cols=2*hidden).
    // Uses dedicated input + output buffers sized to actual geometry.
    bool DispatchGemvQuantLargeInput(int type, const void* packed, size_t bytes,
                                     const float* input, uint32_t rows, uint32_t cols,
                                     uint64_t cacheKey, float* output);

    uint64_t GemvSuccessCount() const noexcept { return gemvSuccess_; }
    uint64_t WeightUploadCount() const noexcept { return weightUploads_; }
    uint64_t WeightHitCount() const noexcept { return weightHits_; }

    // ========== Batch Q4K GEMV ==========
    bool DispatchGemvQ4KBatch(
        const void* weights, size_t weightBytes,
        DeviceBuf& inputBatch, DeviceBuf& outputBatch,
        uint32_t rows, uint32_t cols, uint32_t batch);
    struct QBatchPush {
        uint32_t type = 12;
        uint32_t rows = 0;
        uint32_t cols = 0;
        uint32_t weightBytes = 0;
        uint32_t batch = 1;
    };
    static_assert(sizeof(QBatchPush) == 20, "QBatchPush must be 20 bytes");
    static_assert(offsetof(QBatchPush, type) == 0, "type offset");
    static_assert(offsetof(QBatchPush, rows) == 4, "rows offset");
    static_assert(offsetof(QBatchPush, cols) == 8, "cols offset");
    static_assert(offsetof(QBatchPush, weightBytes) == 12, "weightBytes offset");
    static_assert(offsetof(QBatchPush, batch) == 16, "batch offset");
    VkPipeline qBatchPipeline_ = VK_NULL_HANDLE;
    VkPipelineLayout qBatchPipelineLayout_ = VK_NULL_HANDLE;

    bool RunWeightHostBatchQ4K(
        const GpuWeightView& weight,
        const float* inputBatch, float* outputBatch,
        uint32_t batch, uint64_t epoch);
    bool RunWeightBatchQ4KTop1(
        const GpuWeightView& weight,
        const float* inputBatch, uint32_t batch,
        uint32_t rowBase, uint32_t* outIndex, float* outValue,
        uint64_t epoch);

    // ========== Argmax ==========
    VkPipeline argmaxPipeline_ = VK_NULL_HANDLE;
    VkPipelineLayout argmaxPipelineLayout_ = VK_NULL_HANDLE;
    // D03-F F05-B: dedicated numerical-summary argmax (6-binding private layout;
    // never touches qSetLayout_). Produces max/min/index/nonfinite/valid.
    VkDescriptorSetLayout argmaxSummarySetLayout_ = VK_NULL_HANDLE;
    VkPipelineLayout argmaxSummaryPipelineLayout_ = VK_NULL_HANDLE;
    VkPipeline argmaxSummaryPipeline_ = VK_NULL_HANDLE;
    VkDescriptorPool argmaxSummaryDescriptorPool_ = VK_NULL_HANDLE;
    // V02: group-local gated RMSNorm pipeline (4-binding set layout).
    VkDescriptorSetLayout ssmNormSetLayout_ = VK_NULL_HANDLE;
    VkPipelineLayout ssmNormPipelineLayout_ = VK_NULL_HANDLE;
    VkPipeline ssmNormPipeline_ = VK_NULL_HANDLE;
    bool EnsureSsmNormPipeline();
    // V03: causal conv1d pipeline (6-binding set layout).
    VkDescriptorSetLayout ssmConvSetLayout_ = VK_NULL_HANDLE;
    VkPipelineLayout ssmConvPipelineLayout_ = VK_NULL_HANDLE;
    VkPipeline ssmConvPipeline_ = VK_NULL_HANDLE;
    bool EnsureSsmConvPipeline();
    // V04: selective scan pipeline (9-binding set layout).
    VkDescriptorSetLayout ssmScanSetLayout_ = VK_NULL_HANDLE;
    VkPipelineLayout ssmScanPipelineLayout_ = VK_NULL_HANDLE;
    VkPipeline ssmScanPipeline_ = VK_NULL_HANDLE;
    bool EnsureSsmScanPipeline();
    struct ArgmaxPush { uint32_t rows = 0, batch = 0; };
    static_assert(sizeof(ArgmaxPush) == 8, "ArgmaxPush must be 8 bytes");

    // D03-E native argmax production interface (deep2_argmax.spv).
    // Shader contract (authoritative):
    //   binding 0 = FP32 input logits (readonly)
    //   binding 1 = FP32 per-vector maximum (writeonly)
    //   binding 2 = UINT32 selected index (writeonly)
    //   push constants = { uint32 rows; uint32 batch; } (8 bytes)
    //   local_size = 256, dispatch(batch,1,1), one workgroup per vector,
    //   complete per-vocabulary reduction, lowest-index tie-break, NaN ignored.
    //
    // RecordArgmax records the descriptor bind, push constants and dispatch into
    // a CALLER-OWNED command buffer. It performs no submit and no host wait, so
    // a producer (e.g. the LM-head projection) and the argmax can be consolidated
    // into one submission with a single trailing dependency. The caller retains
    // ownership of `cmd` and of all three buffers until the submission completes.
    bool RecordArgmax(
        VkCommandBuffer cmd,
        DeviceBuf& input, DeviceBuf& outputValue, DeviceBuf& outputIndex,
        uint32_t rows, uint32_t batch = 1);

    // DispatchArgmax is the standalone synchronous form for fixtures and legacy
    // callers. When a fused layer is open it records into the fused command
    // buffer (the caller flushes); otherwise it submits and waits internally.
    bool DispatchArgmax(
        DeviceBuf& input, uint32_t rows,
        DeviceBuf& outputIndex, DeviceBuf& outputValue, uint32_t batch = 1);

    // ArgmaxDevice is the host-input verification helper: uploads `input`
    // (rows*batch floats), dispatches the native kernel, and downloads the
    // selected indices and maximum values. Used by fixtures and independent
    // verification; production device-resident consumers use RecordArgmax.
    bool ArgmaxDevice(
        const float* input, uint32_t rows,
        uint32_t* outputIndex, float* outputValue,
        uint32_t batch = 1, uint64_t epoch = 0);

    bool DispatchArgmaxBatch(
        DeviceBuf& logits, DeviceBuf& values, DeviceBuf& indices,
        uint32_t rows, uint32_t batch);

    // ========== Canonical GPU MoE top-k (deep2_moe_topk.spv) ==========
    // Device-resident top-k reproducing moe::Route (MoERoutingCore.hpp)
    // exactly. Consumes the router-logits DEVICE buffer and writes selected
    // expert ids + weights to DEVICE buffers; no host logits download is
    // required to obtain the routing decision. Architecture-specific behavior
    // is passed explicitly via MoeTopKPush (never hardcoded).
    VkDescriptorSetLayout moeTopkSetLayout_ = VK_NULL_HANDLE;
    VkPipelineLayout moeTopkPipelineLayout_ = VK_NULL_HANDLE;
    VkPipeline moeTopkPipeline_ = VK_NULL_HANDLE;
    // Persistent host-visible meta (actualK, groupLimited, nAllowed, 0) and a
    // reusable device buffer for the selection-only correction bias.
    DeviceBuf moeTopkMeta_;
    DeviceBuf moeTopkBias_;
    // Dedicated output buffer for vocab-sized projections (LM head).
    DeviceBuf lmHeadOut_;
    // Dedicated input buffer for projections wider than the normed arena.
    DeviceBuf largeGemvIn_;
    struct MoeTopKPush {
        uint32_t numExperts = 0;
        uint32_t topK = 0;
        uint32_t scoring = 0;          // 0 = softmax, 1 = sigmoid
        uint32_t nGroup = 1;           // <= 1 disables group-limited routing
        uint32_t topkGroup = 0;        // <= 0 or >= nGroup disables limiting
        uint32_t normTopkProb = 1;     // renormalize selected weights to sum 1
        uint32_t hasBias = 0;          // selection-only correction bias present
        uint32_t retainedExperts = 0;  // experts >= this are unroutable (0 = all)
        float    routedScalingFactor = 1.0f;
    };
    static_assert(sizeof(MoeTopKPush) == 36, "MoeTopKPush must be 36 bytes");
    bool EnsureMoeTopKPipeline();
    void DestroyMoeTopKPipeline() noexcept;
    VkDescriptorSet getMoeTopkDescriptor(DeviceBuf& logits, DeviceBuf& bias,
                                         DeviceBuf& ids, DeviceBuf& weights,
                                         DeviceBuf& meta);
    // Records (or submits, when not fused) the top-k dispatch. `outK` receives
    // min(topK, numExperts); the exact selected count after group/retained
    // masking is written to meta[0] by the shader and can be read back as part
    // of the compact routing record.
    bool DispatchMoeTopK(DeviceBuf& logits, DeviceBuf& bias,
                         DeviceBuf& ids, DeviceBuf& weights, DeviceBuf& meta,
                         const MoeTopKPush& push, uint32_t& outK);
    // Host-bias convenience: uploads the small [numExperts] selection bias to a
    // persistent device buffer, then dispatches. hostBias may be null (no bias).
    bool DispatchMoeTopKHostBias(DeviceBuf& logits, const float* hostBias,
                                 uint32_t nExp, const MoeTopKPush& push,
                                 DeviceBuf& ids, DeviceBuf& weights,
                                 uint32_t& outK);
    // Host-visible meta buffer (4 uints) written by the last top-k dispatch.
    DeviceBuf& MoeTopKMeta() { return moeTopkMeta_; }

    // ========== Spec ops host batch ==========
    bool RunSpecRmsNormHostBatch(
        const float* input, const float* weight, float* output,
        uint32_t width, uint32_t batch, float eps, uint64_t epoch);
    bool RunSpecSwiGLUHostBatch(
        const float* gate, const float* up, float* output,
        uint32_t width, uint32_t batch, uint64_t epoch);

    // ========== Spec ops device ==========
    VkPipeline specOpsPipeline_ = VK_NULL_HANDLE;
    VkPipelineLayout specOpsPipelineLayout_ = VK_NULL_HANDLE;
    struct SpecOpsPush {
        uint32_t op = 0, width = 0, batch = 0, reserved = 0;
        float eps = 0.0f;
    };
    bool dispatchSpecOps(
        DeviceBuf& a, DeviceBuf& b, DeviceBuf& c, DeviceBuf& d,
        const SpecOpsPush& p);

    // ========== Spec attention ==========
    bool RunSpecAttentionHostBatch(
        const float* q, const float* k, const float* v, float* output,
        uint32_t heads, uint32_t kvHeads, uint32_t headDim,
        uint32_t seqLen, uint32_t basePos, uint32_t batch, uint64_t epoch);
    VkPipeline specAttnPipeline_ = VK_NULL_HANDLE;
    VkPipelineLayout specAttnPipelineLayout_ = VK_NULL_HANDLE;
    struct SpecAttnPush {
        uint32_t headDim = 0, heads = 0, kvHeads = 0, seqLen = 0;
        uint32_t capacity = 0, basePos = 0, batch = 0;
        float scale = 1.0f;
    };
    static_assert(offsetof(SpecAttnPush, headDim)  == 0);
    static_assert(offsetof(SpecAttnPush, heads)    == 4);
    static_assert(offsetof(SpecAttnPush, kvHeads)  == 8);
    static_assert(offsetof(SpecAttnPush, seqLen)   == 12);
    static_assert(offsetof(SpecAttnPush, capacity) == 16);
    static_assert(offsetof(SpecAttnPush, basePos)  == 20);
    static_assert(offsetof(SpecAttnPush, batch)    == 24);
    static_assert(offsetof(SpecAttnPush, scale)    == 28);
    static_assert(sizeof(SpecAttnPush) == 32);

    // ========== CSPD Split-KV Attention (experimental, off by default) ==========
    bool createCspdReduceSetLayout();
    bool IsCspdEnabled() const { return cspdEnabled_; }
    bool cspdEnabled_ = false;
    VkPipeline cspdPartialPipeline_ = VK_NULL_HANDLE;
    VkPipelineLayout cspdPartialPipelineLayout_ = VK_NULL_HANDLE;
    VkPipeline cspdReducePipeline_ = VK_NULL_HANDLE;
    VkPipelineLayout cspdReducePipelineLayout_ = VK_NULL_HANDLE;
    VkDescriptorSetLayout cspdReduceSetLayout_ = VK_NULL_HANDLE;
    DeviceBuf cspdScratch_;
    uint64_t cspdDecodeNs_ = 0;

    // CSPD push constant structs
    struct CspdPartialPush {
        uint32_t headDim = 0, heads = 0, kvHeads = 0, seqLen = 0;
        uint32_t kvDim = 0, layerBase = 0, chunkTokens = 0, numChunks = 0;
        float scale = 0.0f;
    };
    static_assert(offsetof(CspdPartialPush, headDim) == 0);
    static_assert(offsetof(CspdPartialPush, heads) == 4);
    static_assert(offsetof(CspdPartialPush, kvHeads) == 8);
    static_assert(offsetof(CspdPartialPush, seqLen) == 12);
    static_assert(offsetof(CspdPartialPush, kvDim) == 16);
    static_assert(offsetof(CspdPartialPush, layerBase) == 20);
    static_assert(offsetof(CspdPartialPush, chunkTokens) == 24);
    static_assert(offsetof(CspdPartialPush, numChunks) == 28);
    static_assert(offsetof(CspdPartialPush, scale) == 32);
    static_assert(sizeof(CspdPartialPush) == 36);

    struct CspdReducePush {
        uint32_t headDim = 0, heads = 0, numChunks = 0, reserved = 0;
    };
    static_assert(offsetof(CspdReducePush, headDim) == 0);
    static_assert(offsetof(CspdReducePush, heads) == 4);
    static_assert(offsetof(CspdReducePush, numChunks) == 8);
    static_assert(sizeof(CspdReducePush) == 16);

    // ========== KV mirror ==========
    bool EnsureSpecKvMirror(uint32_t layers, uint32_t kvHeads,
                            uint32_t headDim, uint32_t maxSeq);
    bool UploadSpecKvRange(uint32_t layer, uint32_t start, uint32_t count,
                           const float* kTokenMajor, const float* vTokenMajor);
    bool RunSpecAttentionResident(
        uint32_t layer, const float* q, float* output,
        uint32_t heads, uint32_t kvHeads, uint32_t headDim,
        uint32_t seqLen, uint32_t basePos, uint32_t batch, uint64_t epoch);
    void ResetSpecKvMirror();
    std::vector<DeviceBuf> specKMirror_;
    std::vector<DeviceBuf> specVMirror_;
    uint32_t specKvLayers_ = 0, specKvHeads_ = 0, specKvHeadDim_ = 0;
    uint32_t specKvCapacity_ = 0;

    // ========== Weight group host batch ==========
    bool RunWeightGroupHostBatchQ4K(
        const GpuWeightView* weights, float* const* outputs, size_t weightCount,
        const float* inputBatch, uint32_t batch, uint64_t epoch);

    // ========== Spec batch arena ==========
    struct SpecBatchArena {
        DeviceBuf hidden{}, norm{}, q{}, k{}, v{}, attn{}, proj{};
        DeviceBuf gate{}, up{}, act{}, down{}, tmp{};
        uint32_t hiddenWidth = 0;
        uint32_t kvWidth = 0;
        uint32_t intermediate = 0;
        uint32_t batchCapacity = 0;
        bool valid() const noexcept {
            return hidden && norm && q && k && v && attn && proj && gate && up && act && down;
        }
    };
    bool EnsureSpecBatchArena(uint32_t hidden, uint32_t kvWidth,
                              uint32_t intermediate, uint32_t batch);
    SpecBatchArena& SpecArena() noexcept { return specArenas_[specArenaIndex_ & 1u]; }
    SpecBatchArena& InactiveSpecArena() noexcept { return specArenas_[(specArenaIndex_ ^ 1u) & 1u]; }
    void FlipSpecArena() noexcept { specArenaIndex_ ^= 1u; }
    uint64_t SpecArenaFlips() const noexcept { return specArenaFlips_; }
    void ResetSpecBatchArena();
    bool UploadSpecHidden(const float* src, uint32_t hidden, uint32_t batch);
    bool DownloadSpecHidden(float* dst, uint32_t hidden, uint32_t batch);
    SpecBatchArena specArenas_[2]{};
    uint32_t specArenaIndex_ = 0;
    uint64_t specArenaFlips_ = 0;

    bool SpecBatchRmsNorm(DeviceBuf& input, DeviceBuf& weight, DeviceBuf& output,
                          uint32_t width, uint32_t batch, float eps);
    bool SpecBatchSwiGLU(DeviceBuf& gate, DeviceBuf& up, DeviceBuf& output,
                         uint32_t width, uint32_t batch);
    bool SpecBatchResidual(DeviceBuf& a, DeviceBuf& b, DeviceBuf& output,
                            uint32_t width, uint32_t batch);

    // ========== Reduction / resident input ==========
    bool ReduceHostPartialInto(
        DeviceBuf& primary, const float* partial, uint32_t count);
    bool EnsureResidentBatchInput(uint32_t cols, uint32_t batch);
    bool UploadResidentBatchInput(const float* input, uint32_t cols,
                                  uint32_t batch, uint64_t epoch);
    DeviceBuf& ResidentBatchInput() noexcept { return residentBatchInput_; }
    void ResetResidentBatchInput();
    uint64_t ResidentBatchInputUploads() const noexcept {
        return residentBatchInputUploads_;
    }
    DeviceBuf residentBatchInput_{};
    uint32_t residentBatchCols_ = 0;
    uint32_t residentBatchCapacity_ = 0;
    uint64_t residentBatchInputUploads_ = 0;

    // ========== Weight pinning ==========
    bool PinWeightView(const GpuWeightView& view);
    void UnpinAllWeights();
    // Complete all synchronous work, then reclaim every unpinned streamed
    // weight allocation.  This is the block-boundary residency operation used
    // by the graph executor for models larger than device-local VRAM.
    // RAWRXD_STRATA_P1A: independent retention policy. When enabled, the
    // block-boundary trim keeps resident quant slices instead of flushing.
    void SetWeightCacheRetention(bool enabled) { weight_cache_retention_ = enabled; }
    bool WeightCacheRetention() const { return weight_cache_retention_; }
    bool TrimUnpinnedWeightCache(uint32_t completedBlock = UINT32_MAX);
    // MoE graph ownership barrier. While held, resident-object eviction is
    // refused so a fused expert graph cannot lose a published weight view.
    void BeginMoePinHold() noexcept { moePinHolds_.fetch_add(1, std::memory_order_acq_rel); }
    void EndMoePinHold() noexcept {
        uint32_t held = moePinHolds_.load(std::memory_order_acquire);
        while (held != 0 &&
               !moePinHolds_.compare_exchange_weak(
                   held, held - 1, std::memory_order_acq_rel,
                   std::memory_order_acquire)) {}
    }
    bool MoePinHoldActive() const noexcept {
        return moePinHolds_.load(std::memory_order_acquire) != 0;
    }
    uint64_t PinnedWeightBytes() const noexcept { return pinnedWeightBytes_; }
    uint64_t PinnedWeightEntries() const noexcept { return pinnedWeightEntries_; }

    // ===== B5.2 PEER_HANDOFF capability probe ==============================
    // CAUTION: device-extension + handle-type support does NOT prove that
    // memory exported by GPU A can be imported by GPU B. Vulkan restricts
    // Win32 external-memory import to the SAME underlying physical device
    // as the exporter; two discrete AMD GPUs are different physical devices.
    // The only native cross-physical-device mechanism is a
    // VkPhysicalDeviceGroup logical device with peer memory features.
    // Fails closed: peerHandoffSupported=1 ONLY when sameDeviceGroup=1 AND
    // peer COPY features are present.
    struct PeerHandoffCaps {
        bool     externalMemoryExtension = false;
        bool     win32 = false;
        bool     omtHandle = false;
        bool     d3d12Handle = false;
        bool     externalSemaphore = false;
        bool     externalMemoryApiSupported = false;
        // Device-group authority (B5.2a):
        bool     deviceGroupSupported = false;
        bool     sameDeviceGroup = false;
        uint32_t groupCount = 0;
        bool     subsetAllocation = false;
        bool     peerCopySrc = false;
        bool     peerCopyDst = false;
        bool     peerHandoffSupported = false;   // the honest verdict
        std::string commonHandleName;
        // B5_HOST_IMPORT_PROBE_001: VK_EXT_external_memory_host
        bool     externalMemoryHostSupported = false;
        uint64_t minImportedHostPointerAlignment = 0;
        uint32_t hostImportableMemoryTypeBits = 0;
        bool     hostImportable = false;   // dummy pointer query succeeded
    };
    const PeerHandoffCaps& PeerHandoffCapability() const;
    bool PeerHandoffSupported() const {
        return PeerHandoffCapability().peerHandoffSupported;
    }

    // B5_SHARED_HOST_IMPORT_001: same host allocation imported into both devices
    struct SharedHostImportResult {
        int32_t  hostPointerQueryResult = INT32_MIN; // vkGetMemoryHostPointerPropertiesEXT
        uint32_t memoryTypeBits = 0;
        int32_t  importMemoryResult = INT32_MIN;    // vkAllocateMemory with VkImportMemoryHostPointerInfoEXT
        int32_t  bindResult = INT32_MIN;              // vkBindBufferMemory
    };
    SharedHostImportResult TestSharedHostImport(size_t testBytes = 4096) const;
    DeviceBuf* ResolveResidentF32(const float* src, uint64_t key, size_t count);
    uint64_t weightUseClock_ = 0;
    uint64_t pinnedWeightBytes_ = 0;
    uint64_t pinnedWeightEntries_ = 0;
    std::atomic<uint32_t> moePinHolds_{0};
    uint32_t currentLayerLease_ = 0;
    uint64_t layerLeaseEpoch_ = 0;

    // ========== Resident group Q4K ==========
    bool RunWeightGroupResidentInputQ4K(
        const GpuWeightView* weights, float* const* outputs,
        size_t weightCount, uint32_t cols, uint32_t batch, uint64_t epoch);
    bool EnsureResidentGroupOutputs(const GpuWeightView* weights,
                                      size_t weightCount, uint32_t batch);
    DeviceBuf& ResidentGroupOutput(size_t index) noexcept {
        return residentGroupOutputs_[index];
    }
    void ResetResidentGroupOutputs();
    uint64_t ResidentGroupOutputReallocs() const noexcept {
        return residentGroupOutputReallocs_;
    }
    DeviceBuf residentGroupOutputs_[3]{};
    size_t residentGroupOutputFloats_[3]{};
    uint64_t residentGroupOutputReallocs_ = 0;
    bool RunWeightGroupResidentInputQ4KSingleReturn(
        const GpuWeightView* weights, float* contiguousOutput,
        size_t* outputOffsets, size_t weightCount,
        uint32_t cols, uint32_t batch, uint64_t epoch);

    // GDN state management: reset per-block GDN device state keyed by
    // GdnStateKey(owner, block). Called from Executor::ResetState() on
    // Bind()/session teardown to prevent stale GDN recurrent state from
    // leaking into a newly bound model.
    void ResetGdnState(uint64_t stateKey);

    // GDN dispatch: Qwen3.5/Qwen4Exp gated delta-net device kernel. The
    // recurrent state is retained by stateKey across token dispatches and is
    // discarded by ResetGdnState at executor/model-session boundaries.
    bool DispatchGdn(const float* mixed, size_t mixedSize,
                     const float* beta, size_t betaSize,
                     const float* alpha, size_t alphaSize,
                     const float* aLog, size_t aLogSize,
                     const float* dtBias, size_t dtBiasSize,
                     const float* norm, size_t normSize,
                     const float* z, size_t zSize,
                     uint32_t keyHeads, uint32_t valueHeads, uint32_t headDim,
                     float epsilon, float scale, bool gateSigmoid,
                     uint64_t stateKey, std::vector<float>& output);

    struct GdnPush {
        uint32_t tokens = 1;
        uint32_t keyHeads = 0;
        uint32_t valueHeads = 0;
        uint32_t headDim = 0;
        float epsilon = 0.0f;
        float scale = 1.0f;
        uint32_t gateSigmoid = 0;
        uint32_t reserved = 0;
    };
    static_assert(sizeof(GdnPush) == 32, "GDN push constants must match GLSL");

    // ========== Download ticket ==========
    struct DownloadTicket {
        DeviceBuf staging{};
        void* mapped = nullptr;
        VkCommandBuffer cmd = VK_NULL_HANDLE;
        VkFence fence = VK_NULL_HANDLE;
        VkQueryPool query = VK_NULL_HANDLE;
        size_t bytes = 0;
        bool active = false;
        // Caller fields are a receipt; the backend owns the actual handles.
        bool inFlight_ = false;
        uint64_t ownershipId = 0;
        uint64_t deviceGeneration = 0;
        bool counted_ = false;
    };
    bool SubmitDownloadAsync(
        DeviceBuf& src, size_t bytes, DownloadTicket& ticket);
    bool WaitDownloadAsync(
        DownloadTicket& ticket, void* dst, size_t bytes);
    void CancelDownloadTicket(DownloadTicket& ticket);

    // ========== Spec KV append / full output ==========
    bool AppendSpecKvFromDevice(
        uint32_t layer, uint32_t start, uint32_t count,
        DeviceBuf& kTokenMajor, DeviceBuf& vTokenMajor);
    uint64_t DirectSpecKvAppends() const noexcept {
        return directSpecKvAppends_;
    }
    uint64_t directSpecKvAppends_ = 0;

    bool EnsureResidentFullOutput(uint32_t rows, uint32_t batch);
    DeviceBuf& ResidentFullOutput() noexcept { return residentFullOutput_; }
    bool CopyDeviceSliceIntoFullOutput(
        DeviceBuf& src, uint32_t srcRows, uint32_t rowBegin,
        uint32_t fullRows, uint32_t batch);
    uint64_t ResidentFullOutputCopies() const noexcept {
        return residentFullOutputCopies_;
    }
    DeviceBuf residentFullOutput_{};
    uint32_t residentFullOutputRows_ = 0;
    uint32_t residentFullOutputBatch_ = 0;
    uint64_t residentFullOutputCopies_ = 0;

    bool ImportHostRowsIntoFullOutput(
        const float* rows, uint32_t rowCount, uint32_t rowBegin,
        uint32_t fullRows, uint32_t batch);
    uint64_t SecondaryImportBytes() const noexcept {
        return secondaryImportBytes_;
    }
    uint64_t secondaryImportBytes_ = 0;

    bool DownloadResidentFullOutput(
        float* dst, uint32_t rows, uint32_t batch);
    uint64_t FullOutputBoundaryBytes() const noexcept {
        return fullOutputBoundaryBytes_;
    }
    void ResetResidentFullOutput();
    uint64_t fullOutputBoundaryBytes_ = 0;

    // ========== Spec layer graph ==========
    bool BeginSpecLayerGraph(uint64_t epoch);
    bool EndSpecLayerGraph();
    bool SpecLayerGraphActive() const noexcept { return specLayerGraphActive_; }
    uint64_t SpecLayerGraphSubmits() const noexcept {
        return specLayerGraphSubmits_;
    }
    bool specLayerGraphActive_ = false;
    uint64_t specLayerGraphSubmits_ = 0;

    // ========== Batch 4/8 row ==========
    bool DispatchGemvQ4KBatch4Row(
        const void* weights, size_t weightBytes,
        DeviceBuf& inputBatch, DeviceBuf& outputBatch,
        uint32_t rows, uint32_t cols, uint32_t batch);
    VkPipeline qBatch4RowPipeline_ = VK_NULL_HANDLE;
    VkPipeline q4kQ8Pipeline_ = VK_NULL_HANDLE;
    // D10-B: dedicated native entropy-decode pipeline (Deep2-owned, isolated).
    VkDescriptorSetLayout entropySetLayout_ = VK_NULL_HANDLE;
    VkPipelineLayout entropyPipelineLayout_ = VK_NULL_HANDLE;
    VkPipeline entropyPipeline_ = VK_NULL_HANDLE;
    // D10-Batch: batched entropy-decode pipeline for parallel independent blocks.
    VkDescriptorSetLayout entropyBatchSetLayout_ = VK_NULL_HANDLE;
    VkPipelineLayout entropyBatchPipelineLayout_ = VK_NULL_HANDLE;
    VkPipeline entropyBatchPipeline_ = VK_NULL_HANDLE;
    // GPU timestamp queries for entropy shader profiling (R11).
    VkQueryPool entropyTimestampPool_ = VK_NULL_HANDLE;
    uint32_t entropyTimestampQueryCount_ = 0;
    bool EnsureEntropyDecodePipeline();
    void DestroyEntropyDecodePipeline() noexcept;
    bool EnsureEntropyBatchDecodePipeline();
    void DestroyEntropyBatchDecodePipeline() noexcept;
    VkPipeline q4kDumpPipeline_ = VK_NULL_HANDLE;
    VkPipelineLayout q4kQ8PipelineLayout_ = VK_NULL_HANDLE;
    VkPipelineLayout qBatch4RowPipelineLayout_ = VK_NULL_HANDLE;
    // Optional Q4_K tiled path. It is selected only by dispatchQuant for
    // four-or-more-row Q4_K work and falls back to qPipeline_ otherwise.
    VkPipeline qTiled4xPipeline_ = VK_NULL_HANDLE;
    VkPipelineLayout qTiled4xPipelineLayout_ = VK_NULL_HANDLE;
    uint64_t Q4KBatchWeightBytes() const noexcept {
        return q4kBatchWeightBytes_;
    }
    uint64_t Q4KBatchGpuNs() const noexcept { return q4kBatchGpuNs_; }
    uint64_t Q4KBatch4RowOps() const noexcept { return q4kBatch4RowOps_; }
    uint64_t q4kBatchWeightBytes_ = 0;
    uint64_t q4kBatchGpuNs_ = 0;
    uint64_t q4kBatch4RowOps_ = 0;

    enum class Q4KBatchTile : uint8_t { Four = 4, Eight = 8 };
    struct Q4KTileKey {
        uint32_t rows = 0, cols = 0, batch = 0;
        bool operator==(const Q4KTileKey& o) const noexcept {
            return rows == o.rows && cols == o.cols && batch == o.batch;
        }
    };
    struct Q4KTileKeyHash {
        size_t operator()(const Q4KTileKey& k) const noexcept {
            return ((size_t)k.rows << 32) ^ ((size_t)k.cols << 5) ^ k.batch;
        }
    };
    struct Q4KTileChoice {
        Q4KBatchTile tile = Q4KBatchTile::Four;
        uint64_t fourNs = 0, eightNs = 0;
    };
    bool DispatchGemvQ4KBatch8Row(
        const void* weights, size_t weightBytes,
        DeviceBuf& inputBatch, DeviceBuf& outputBatch,
        uint32_t rows, uint32_t cols, uint32_t batch);
    Q4KBatchTile SelectQ4KBatchTile(
        const void* weights, size_t weightBytes,
        DeviceBuf& inputBatch, DeviceBuf& scratchOutput,
        uint32_t rows, uint32_t cols, uint32_t batch);
    VkPipeline qBatch8RowPipeline_ = VK_NULL_HANDLE;
    VkPipelineLayout qBatch8RowPipelineLayout_ = VK_NULL_HANDLE;
    std::unordered_map<Q4KTileKey, Q4KTileChoice, Q4KTileKeyHash>
        q4kTileChoices_;
    uint64_t Q4KBatch8RowOps() const noexcept { return q4kBatch8RowOps_; }
    uint64_t Q4KAutotuneRuns() const noexcept { return q4kAutotuneRuns_; }
    uint64_t q4kBatch8RowOps_ = 0;
    uint64_t q4kAutotuneRuns_ = 0;

    // ========== Recorded Q4K ==========
    struct RecordedQ4KKey {
        VkBuffer weight = VK_NULL_HANDLE;
        VkBuffer input = VK_NULL_HANDLE;
        VkBuffer output = VK_NULL_HANDLE;
        uint32_t rows = 0, cols = 0, batch = 0, tile = 4;
        bool operator==(const RecordedQ4KKey& o) const noexcept {
            return weight == o.weight && input == o.input && output == o.output &&
                   rows == o.rows && cols == o.cols && batch == o.batch && tile == o.tile;
        }
    };
    struct RecordedQ4KKeyHash {
        size_t operator()(const RecordedQ4KKey& k) const noexcept {
            size_t h = (size_t)(uintptr_t)k.weight;
            h ^= (size_t)(uintptr_t)k.input >> 4;
            h ^= (size_t)(uintptr_t)k.output << 3;
            h ^= ((size_t)k.rows << 32) ^ ((size_t)k.cols << 7) ^ k.batch ^ k.tile;
            return h;
        }
    };
    struct RecordedQ4K {
        VkDescriptorSet set = VK_NULL_HANDLE;
        VkCommandBuffer cmd = VK_NULL_HANDLE;
        VkFence fence = VK_NULL_HANDLE;
    };
    bool SubmitRecordedResidentQ4K(
        const GpuWeightView& weight, DeviceBuf& input, DeviceBuf& output,
        uint32_t batch, uint64_t epoch);
    uint64_t RecordedQ4KSubmits() const noexcept {
        return recordedQ4KSubmits_;
    }
    uint64_t RecordedQ4KBuilds() const noexcept {
        return recordedQ4KBuilds_;
    }
    std::unordered_map<
        RecordedQ4KKey, RecordedQ4K, RecordedQ4KKeyHash> recordedQ4K_;
    uint64_t recordedQ4KSubmits_ = 0;
    uint64_t recordedQ4KBuilds_ = 0;
    void clearRecordedQ4K();

    // ========== Q4K Async ==========
    struct Q4KAsyncTicket {
        uint64_t submitNs = 0;
        uint64_t completeNs = 0;
        uint64_t weightBytes = 0;
        VkCommandBuffer cmd = VK_NULL_HANDLE;
        VkFence fence = VK_NULL_HANDLE;
        VkQueryPool query = VK_NULL_HANDLE;
        bool active = false;
        // Set to true after a gated submit succeeds; cleared (with
        // g_gpuInFlight decrement) in WaitQ4KResidentAsync / CancelQ4KAsync.
        bool inFlight_ = false;
    };
    bool BeginQ4KResidentAsync(
        const GpuWeightView& weight, DeviceBuf& input, DeviceBuf& output,
        uint32_t batch, uint64_t epoch, Q4KAsyncTicket& ticket);
    bool WaitQ4KResidentAsync(Q4KAsyncTicket& ticket, uint64_t* gpuNs = nullptr);
    void CancelQ4KAsync(Q4KAsyncTicket& ticket);
    uint64_t Q4KAsyncSubmits() const noexcept { return q4kAsyncSubmits_; }
    uint64_t Q4KAsyncWaitNs() const noexcept { return q4kAsyncWaitNs_; }
    uint64_t q4kAsyncSubmits_ = 0;
    uint64_t q4kAsyncWaitNs_ = 0;

    // ========== Download ring ==========
    struct TransferRingSlot {
        DeviceBuf staging{};
        void* mapped = nullptr;
        VkCommandBuffer cmd = VK_NULL_HANDLE;
        VkFence fence = VK_NULL_HANDLE;
        size_t capacity = 0;
        size_t bytes = 0;
        bool inFlight = false;
    };
    bool EnsureDownloadRing(size_t bytes);
    bool SubmitDownloadRing(DeviceBuf& src, size_t bytes, uint32_t& slotOut);
    bool WaitDownloadRing(uint32_t slot, void* dst, size_t bytes);
    void ResetDownloadRing();
    uint64_t DownloadRingSubmits() const noexcept {
        return downloadRingSubmits_;
    }
    uint64_t DownloadRingWaitNs() const noexcept {
        return downloadRingWaitNs_;
    }
    TransferRingSlot downloadRing_[3]{};
    uint32_t downloadRingHead_ = 0;
    uint64_t downloadRingSubmits_ = 0;
    uint64_t downloadRingWaitNs_ = 0;

    // ========== Transfer queue ==========
    bool HasDedicatedTransferQueue() const noexcept {
        return transferQueue_ != VK_NULL_HANDLE &&
               (transferQueue_ != queue_ ||
                transferQueueFamilyIndex_ != queueFamily_);
    }
    uint32_t ComputeQueueFamily() const noexcept { return queueFamily_; }
    uint32_t TransferQueueFamily() const noexcept {
        return transferQueueFamilyIndex_;
    }
    uint64_t TransferQueueSubmits() const noexcept {
        return transferQueueSubmits_;
    }
    uint64_t TransferRingOverlapNs() const noexcept {
        return transferRingOverlapNs_;
    }
    uint64_t transferRingOverlapNs_ = 0;

    // ========== Device / timeline ==========
    VkDevice DeviceHandle() const noexcept { return device_; }
    // LIFE-02: lifetime-safe, non-owning physical-device handle for admission
    // budget queries. Valid only while this VulkanCompute owns the device.
    VkPhysicalDevice PhysicalHandle() const noexcept { return physical_; }
    // LIFE-02A/06B: expose the existing compute queue + family (non-owning).
    VkQueue ComputeQueue() const noexcept { return queue_; }
    // LIFE-11B: synchronized runtime device-loss state (set on VK_ERROR_DEVICE_LOST).
    bool DeviceLost() const noexcept { return device_lost_.load(std::memory_order_acquire); }
    bool TimelineSemaphoreEnabled() const noexcept {
        return timelineEnabled_ && timelineSemaphore_ != VK_NULL_HANDLE;
    }
    uint64_t NextTimelineValue() noexcept { return ++timelineNextValue_; }
    // P0-A: current signaled value of the timeline semaphore (0 if disabled or
    // on query failure). Used to gate deferred resident destruction on GPU
    // completion. Conservative: a caller that cannot read the value keeps the
    // retired buffer (never destroys early).
    uint64_t TimelineSignaledValue() const;
    uint64_t TimelineSignals() const noexcept { return timelineSignals_; }
    uint64_t TimelineWaits() const noexcept { return timelineWaits_; }
    VkSemaphore TimelineSemaphore() const noexcept { return timelineSemaphore_; }
    bool WaitTimelineValue(uint64_t value, uint64_t timeoutNs = UINT64_MAX);
    bool timelineEnabled_ = false;
    VkSemaphore timelineSemaphore_ = VK_NULL_HANDLE;
    uint64_t timelineNextValue_ = 0;
    uint64_t timelineSignals_ = 0;
    uint64_t timelineWaits_ = 0;

    struct TimelineTicket {
        uint64_t computeDone = 0;
        uint64_t transferDone = 0;
        uint32_t ringSlot = UINT32_MAX;
        size_t bytes = 0;
        bool active = false;
        // Count of gated submits still in flight (compute + transfer).
        // Cleared (with g_gpuInFlight decrements) in WaitTimelineDownload.
        uint32_t inFlight_ = 0;
    };
    bool SubmitQ4KThenDownloadTimeline(
        const GpuWeightView& weight, DeviceBuf& input, DeviceBuf& output,
        uint32_t batch, uint64_t epoch, TimelineTicket& ticket);
    bool WaitTimelineDownload(
        TimelineTicket& ticket, void* dst, size_t bytes);
    uint64_t TimelineComputeTransferChains() const noexcept {
        return timelineComputeTransferChains_;
    }
    uint64_t timelineComputeTransferChains_ = 0;

    // ========== Async command ring ==========
    struct AsyncCmdSlot {
        VkCommandBuffer cmd = VK_NULL_HANDLE;
        VkFence fence = VK_NULL_HANDLE;
        VkQueryPool query = VK_NULL_HANDLE;
        bool used = false;
        bool inFlight = false;
    };
    bool EnsureAsyncCmdRing();
    void ResetAsyncCmdRing();
    uint64_t AsyncCmdRingReuses() const noexcept { return asyncCmdRingReuses_; }
    AsyncCmdSlot asyncCmdRing_[4]{};
    uint32_t asyncCmdRingHead_ = 0;
    uint64_t asyncCmdRingReuses_ = 0;

    // ========== Recorded group Q4K ==========
    struct RecordedGroupKey {
        VkBuffer weight[3]{VK_NULL_HANDLE, VK_NULL_HANDLE, VK_NULL_HANDLE};
        VkBuffer output[3]{VK_NULL_HANDLE, VK_NULL_HANDLE, VK_NULL_HANDLE};
        uint32_t rows[3]{};
        uint32_t cols = 0, batch = 0, count = 0;
        VkBuffer input = VK_NULL_HANDLE;
        bool operator==(const RecordedGroupKey& o) const noexcept {
            if (input != o.input || cols != o.cols || batch != o.batch || count != o.count)
                return false;
            for (uint32_t i = 0; i < count; ++i)
                if (weight[i] != o.weight[i] || output[i] != o.output[i] ||
                    rows[i] != o.rows[i]) return false;
            return true;
        }
    };
    struct RecordedGroupKeyHash {
        size_t operator()(const RecordedGroupKey& k) const noexcept {
            size_t h = (size_t)(uintptr_t)k.input;
            h ^= ((size_t)k.cols << 17) ^ ((size_t)k.batch << 3) ^ k.count;
            for (uint32_t i = 0; i < k.count; ++i) {
                h ^= (size_t)(uintptr_t)k.weight[i] >> 4;
                h ^= (size_t)(uintptr_t)k.output[i] << 5;
                h ^= (size_t)k.rows[i] << (i + 7);
            }
            return h;
        }
    };
    struct RecordedGroup {
        VkDescriptorSet set[3]{VK_NULL_HANDLE, VK_NULL_HANDLE, VK_NULL_HANDLE};
        VkCommandBuffer cmd = VK_NULL_HANDLE;
        VkFence fence = VK_NULL_HANDLE;
    };
    bool SubmitRecordedResidentGroupQ4K(
        const GpuWeightView* weights, size_t weightCount,
        uint32_t cols, uint32_t batch, uint64_t epoch);
    uint64_t RecordedGroupBuilds() const noexcept {
        return recordedGroupBuilds_;
    }
    uint64_t RecordedGroupSubmits() const noexcept {
        return recordedGroupSubmits_;
    }
    uint64_t RecordedGroupAsyncSubmits() const noexcept {
        return recordedGroupAsyncSubmits_;
    }
    uint64_t RecordedGroupSyncWaits() const noexcept {
        return recordedGroupSyncWaits_;
    }
    uint64_t RecordedGroupLastSignal() const noexcept {
        return recordedGroupLastSignal_;
    }
    std::unordered_map<
        RecordedGroupKey, RecordedGroup, RecordedGroupKeyHash> recordedGroups_;
    uint64_t recordedGroupBuilds_ = 0;
    uint64_t recordedGroupSubmits_ = 0;
    uint64_t recordedGroupAsyncSubmits_ = 0;
    uint64_t recordedGroupSyncWaits_ = 0;
    uint64_t recordedGroupLastSignal_ = 0;
    void clearRecordedGroups();

    // ========== Dense-row GPU timing authority (DEEP2_DENSE_ROW_GPU_TIMING_AUTHORITY_001)
    // Timestamp-derived GPU compute ns for the dual-row dense lane
    // (RunWeightHostRoundTrip / RunWeightGroupHostRoundTrip). Accumulated
    // from the already-finalized EndFusedLayer interval AFTER the existing
    // fence — no new synchronization point. Separate authority from the
    // Q4K-batch counters: never overloaded.
    uint64_t DenseRowGpuNs() const noexcept { return denseRowGpuNs_; }
    uint64_t DenseRowTimedOps() const noexcept { return denseRowTimedOps_; }
    uint64_t DenseRowSingleGpuNs() const noexcept { return denseRowSingleGpuNs_; }
    uint64_t DenseRowGroupGpuNs() const noexcept { return denseRowGroupGpuNs_; }
    void RecordDenseRowGpuInterval(const GpuWorkInterval& wi, bool isGroup) noexcept {
        const uint64_t gpuNs = wi.calibratedDurationNs();
        denseRowGpuNs_ += gpuNs;
        ++denseRowTimedOps_;
        if (isGroup) denseRowGroupGpuNs_ += gpuNs;
        else         denseRowSingleGpuNs_ += gpuNs;
    }
    // Read the interval EndFusedLayer finalized on this thread. Valid only
    // immediately after a successful EndFusedLayer under the same apiMu_
    // guard; BeginFusedLayer invalidates it.
    const GpuWorkInterval& LastFusedInterval() const noexcept {
        return lastFusedInterval_;
    }
    bool LastFusedIntervalValid() const noexcept {
        return lastFusedIntervalValid_;
    }
    // Last interval finalized by EndFusedLayer, for callers that need the
    // GPU-side duration of the fused submission they just waited on.
    // Valid only immediately after a successful EndFusedLayer on the same
    // thread (guarded by apiMu_).
    GpuWorkInterval lastFusedInterval_{};
    bool lastFusedIntervalValid_ = false;
    uint64_t denseRowGpuNs_ = 0;
    uint64_t denseRowTimedOps_ = 0;
    uint64_t denseRowSingleGpuNs_ = 0;
    uint64_t denseRowGroupGpuNs_ = 0;

    // ========== Q4K execution-path parity harness ==========
    // DEEP2_RESIDENT_Q4K_KERNEL_PARITY_001: both the dual-row lane and
    // the resident lane execute Q4_K GEMVs through dispatchQuant() on the
    // SAME qPipeline_ (deep2_qgemv.comp, one 256-lane workgroup per row).
    // This harness lane-tags every quant dispatch and samples GPU
    // timestamp pairs around dispatches (mid-command-buffer), collected
    // post-fence — no new synchronization. Emits per-lane ns/row so the
    // receipt can compute RESIDENT_Q4K_SLOWDOWN = resident/dual ns/row.
    //   lane: 0=untagged, 1=dual-row, 2=resident-range
    static constexpr uint32_t kQ4kLaneDual = 1;
    static constexpr uint32_t kQ4kLaneResident = 2;
    void SetQ4kLaneTag(uint32_t lane) noexcept { q4kLane_ = lane; }
    // Reset all parity/ops sampled statistics. The gate calls this between
    // warmup and measurement so warmup-phase samples (taken while ~18GB of
    // weight admission transfers contend with compute) cannot contaminate
    // the measured receipt.
    void ResetQ4kParityStats() noexcept {
        for (uint32_t l = 0; l < 3; ++l) {
            q4kDispatchCount_[l] = 0;
            q4kRows_[l] = 0;
            q4kSampledNs_[l] = 0;
            q4kSampledCount_[l] = 0;
            q4kSampledRows_[l] = 0;
            q4kPipelineSeen_[l] = VK_NULL_HANDLE;
            for (uint32_t op = 0; op < 8; ++op) {
                opsSampledNs_[l][op] = 0;
                opsSampledCount_[l][op] = 0;
                opsSampledUnits_[l][op] = 0;
            }
            for (uint32_t t = 0; t < 9; ++t) {
                transitionKernelNs_[l][t] = 0;
                transitionKernelCount_[l][t] = 0;
                transitionBarrierNs_[l][t] = 0;
            }
        }
        prevPipelineType_ = kPipelineNone;
    }
    uint64_t Q4kParityDispatchCount(uint32_t lane) const noexcept {
        return lane < 3 ? q4kDispatchCount_[lane] : 0;
    }
    uint64_t Q4kParityRows(uint32_t lane) const noexcept {
        return lane < 3 ? q4kRows_[lane] : 0;
    }
    uint64_t Q4kParitySampledNs(uint32_t lane) const noexcept {
        return lane < 3 ? q4kSampledNs_[lane] : 0;
    }
    uint64_t Q4kParitySampledCount(uint32_t lane) const noexcept {
        return lane < 3 ? q4kSampledCount_[lane] : 0;
    }
    uint64_t Q4kParitySampledRows(uint32_t lane) const noexcept {
        return lane < 3 ? q4kSampledRows_[lane] : 0;
    }
    // Pipeline-handle identity per lane: proves both lanes bind the same
    // compute pipeline (Q4K_SHADER_MATCH / Q4K_LAYOUT_MATCH authority).
    VkPipeline Q4kParityPipeline(uint32_t lane) const noexcept {
        return lane < 3 ? q4kPipelineSeen_[lane] : VK_NULL_HANDLE;
    }
    // DEEP2_RESIDENT_OPS_BREAKDOWN_001: sampled ops-pipeline GPU ns by
    // op kind (0=probe,1=gemv_f32,2=rmsnorm,3=residual,4=swiglu,5=rope,
    // 6=attn,7=mla_attn) and lane (0=untagged,1=dual-row,2=resident).
    uint64_t OpsSampledNs(uint32_t lane, uint32_t opKind) const noexcept {
        return (lane<3 && opKind<8) ? opsSampledNs_[lane][opKind] : 0;
    }
    uint64_t OpsSampledCount(uint32_t lane, uint32_t opKind) const noexcept {
        return (lane<3 && opKind<8) ? opsSampledCount_[lane][opKind] : 0;
    }
    uint64_t OpsSampledUnits(uint32_t lane, uint32_t opKind) const noexcept {
        return (lane<3 && opKind<8) ? opsSampledUnits_[lane][opKind] : 0;
    }
    // DEEP2_RESIDENT_RANGE_GAP_AUTHORITY_001: per-transition sampled
    // kernel ns / barrier ns / dispatch count.
    // Transition index = prevPipeline*3 + currPipeline (0=None,1=Quant,2=Ops).
    uint64_t TransitionKernelNs(uint32_t lane, uint32_t transition) const noexcept {
        return (lane<3 && transition<9) ? transitionKernelNs_[lane][transition] : 0;
    }
    uint64_t TransitionKernelCount(uint32_t lane, uint32_t transition) const noexcept {
        return (lane<3 && transition<9) ? transitionKernelCount_[lane][transition] : 0;
    }
    uint64_t TransitionBarrierNs(uint32_t lane, uint32_t transition) const noexcept {
        return (lane<3 && transition<9) ? transitionBarrierNs_[lane][transition] : 0;
    }

    // ========== Spec accept ==========
    struct SpecAcceptResult {
        uint32_t accepted = 0;
        uint32_t replacement = UINT32_MAX;
        uint32_t bonus = UINT32_MAX;
    };
    bool RunSpecAcceptPrefix(
        const uint32_t* target, const uint32_t* proposal,
        uint32_t count, SpecAcceptResult& result);
    bool RunSpecAcceptPrefixResident(
        DeviceBuf& targetIds, DeviceBuf& proposalIds,
        uint32_t count, SpecAcceptResult& result);
    uint64_t SpecAcceptGpuOps() const noexcept { return specAcceptGpuOps_; }
    uint64_t SpecAcceptResidentOps() const noexcept { return specAcceptResidentOps_; }
    uint64_t SpecAcceptInputUploadBytes() const noexcept {
        return specAcceptInputUploadBytes_;
    }
    VkPipeline specAcceptPipeline_ = VK_NULL_HANDLE;
    VkPipelineLayout specAcceptPipelineLayout_ = VK_NULL_HANDLE;
    uint64_t specAcceptGpuOps_ = 0;
    uint64_t specAcceptResidentOps_ = 0;
    uint64_t specAcceptInputUploadBytes_ = 0;

    // ========== Verified hidden ==========
    bool CaptureVerifiedHidden(
        DeviceBuf& hiddenBatch, uint32_t tokenIndex,
        uint32_t hiddenWidth, uint32_t batch);
    bool RestoreVerifiedHiddenToArena(uint32_t hiddenWidth);
    bool DownloadVerifiedHidden(float* dst, uint32_t hiddenWidth);
    uint64_t VerifiedHiddenHandoffs() const noexcept {
        return verifiedHiddenHandoffs_;
    }
    DeviceBuf verifiedHidden_{};
    uint32_t verifiedHiddenWidth_ = 0;
    uint64_t verifiedHiddenHandoffs_ = 0;

    struct HiddenCopyTicket {
        uint64_t signalValue = 0;
        VkCommandBuffer cmd = VK_NULL_HANDLE;
        VkFence fence = VK_NULL_HANDLE;
        bool active = false;
        // Set to true after a gated submit succeeds; cleared (with
        // g_gpuInFlight decrement) in WaitHiddenCopy.
        bool inFlight_ = false;
    };
    bool CaptureVerifiedHiddenTimeline(
        DeviceBuf& hiddenBatch, uint32_t tokenIndex,
        uint32_t hiddenWidth, uint32_t batch,
        uint64_t waitValue, HiddenCopyTicket& ticket);
    bool RestoreVerifiedHiddenTimeline(
        uint32_t hiddenWidth, uint64_t waitValue,
        HiddenCopyTicket& ticket);
    bool WaitHiddenCopy(HiddenCopyTicket& ticket);
    uint64_t HiddenTimelineSubmits() const noexcept {
        return hiddenTimelineSubmits_;
    }
    void ResetVerifiedHidden();
    uint64_t QueueSubmitCount() const noexcept { return queueSubmitCount_; }
    uint64_t hiddenTimelineSubmits_ = 0;

    // ========== Layer timeline ==========
    struct LayerTimelineState {
        uint64_t qkvDone = 0;
        uint64_t attnDone = 0;
        uint64_t gateUpDone = 0;
        uint64_t layerDone = 0;
    };
    bool SubmitTimelineCommand(
        VkCommandBuffer cmd, VkQueue q,
        uint64_t waitValue, uint64_t signalValue,
        VkPipelineStageFlags waitStage);
    uint64_t LayerTimelineChains() const noexcept {
        return layerTimelineChains_;
    }
    uint64_t layerTimelineChains_ = 0;

    // ========== Round-trip helpers ==========
    bool RunWeightGroupHostRoundTrip(
        const GpuWeightView* weights, float* const* outputs,
        size_t count, const float* input,
        uint32_t inputCount, uint64_t epoch);
    bool RunWeightHostRoundTrip(
        const GpuWeightView& weight,
        const float* input, float* output,
        uint64_t epoch);

    // DEEP2_HOT_COLD_CONTRACT_001: lightweight resident-hot bypass.
    // Assumes weight buffer is already resident (caller pinned it).
    // No cache admission, no eviction, no GGUF lookup, no cold-state checks.
    bool RunWeightResidentHot(
        const GpuWeightView& weight, DeviceBuf* residentWeight,
        const float* input, float* output,
        uint64_t epoch);
    bool RunWeightGroupResidentHot(
        const GpuWeightView* weights, DeviceBuf* const* residentWeights,
        float* const* outputs, size_t count,
        const float* input, uint32_t inputCount,
        uint64_t epoch);

    // DEEP2_LAYER_RESIDENCY_LEASE_001: amortize PinWeightView across a layer.
    // Call Begin before the layer's first GEMV, End after the last.
    bool BeginLayerResidencyLease(uint32_t layerIndex);
    bool EndLayerResidencyLease(uint32_t layerIndex);

    // ====================================================================
    // DEEP2_DIRECT_RESIDENT_DISPATCH_001
    // Once residency is resolved, dispatch binds the resident DeviceBuf
    // directly. The resident path can never re-enter ensureWeight* /
    // weightCache_ (certified by RESIDENT_LOOKUP_VIOLATIONS == 0).
    // ====================================================================
    bool DispatchWeightResident(
        const GpuWeightView& weight,
        DeviceBuf& residentWeight,
        DeviceBuf& input, DeviceBuf& output);
    bool DispatchGemvF32Resident(
        DeviceBuf& residentWeight, DeviceBuf& input, DeviceBuf& output,
        uint32_t rows, uint32_t cols);
    // Row-range dispatch into a (partially) promoted whole-tensor target
    // buffer. Must run between BeginFusedLayer()/EndFusedLayer().
    bool DispatchQuantRowsResident(
        const GpuWeightView& meta, DeviceBuf& target,
        uint32_t rowBase, uint32_t rowCount,
        DeviceBuf& input, DeviceBuf& output);

    // Certification guard: while active, any ensureWeight* entry counts a
    // resident-lookup violation (the hot path must never do cache work).
    struct ResidentDispatchGuard {
        VulkanCompute* self;
        explicit ResidentDispatchGuard(VulkanCompute* s) : self(s) {
            ++self->residentDispatchDepth_;
        }
        ~ResidentDispatchGuard() { --self->residentDispatchDepth_; }
    };
    uint64_t ResidentDirectDispatches() const noexcept {
        return residentDirectDispatches_;
    }
    uint64_t ResidentLookupViolations() const noexcept {
        return residentLookupViolations_;
    }

    // ====================================================================
    // DEEP2_RCU_RESIDENCY_HANDLES_001
    // Lock-free published residency keyed by GpuWeightView.key.
    //
    // TRAP-1 LOCKDOWN: published views are pointers to HEAP-STABLE
    // ResidentWeight objects owned by this runtime (residentObjects_),
    // NEVER into weightCache_ (unordered_map storage moves on
    // erase/rehash). Eviction removes the pointer first, then waits for
    // in-flight readers (residentReaderCount_) before destroying the
    // buffer — lifetime is tied to reader grace, not the CPU caller.
    //
    // view pointer semantics:
    //   nullptr        -> cold (no residency knowledge yet)
    //   Promoting()    -> promotion owned by another caller
    //   Failed()       -> promotion failed; stay CPU-only
    //   real ResidentWeight* -> immutable published view
    // Readers perform one atomic acquire load: zero map lookups, zero
    // mutex, zero cache admission. weightCache_ is NOT the publication
    // authority for these objects.
    // ====================================================================
    struct ResidentHotHandle;
    struct ResidentWeight {
        DeviceBuf buffer{};
        uint64_t key = 0;
        uint64_t generation = 0;
        size_t bytes = 0;
        int type = 0;
        uint32_t rows = 0;
        uint32_t cols = 0;
        // P0-A: timeline value outstanding when this resident was retired. The
        // buffer may be destroyed only after the timeline reaches this value
        // (all referencing GPU submissions complete) AND CPU readers released.
        // 0 means "no outstanding GPU reference" (synchronous path / no timeline).
        uint64_t retireTimeline = 0;
        // Back-reference for LRU eviction (the handle itself never
        // moves: unordered_map nodes are pointer-stable and are NEVER
        // erased, not even across cleanup()/initialize() — the map dies
        // only with the VulkanCompute object).
        ResidentHotHandle* handle = nullptr;
    };
    struct ResidentHotHandle {
        std::atomic<ResidentWeight*> view{nullptr};
        static ResidentWeight* Promoting() noexcept {
            return reinterpret_cast<ResidentWeight*>(uintptr_t(1));
        }
        static ResidentWeight* Failed() noexcept {
            return reinterpret_cast<ResidentWeight*>(uintptr_t(2));
        }
    };
    ResidentHotHandle* GetHotHandle(uint64_t weightKey);
    // Returns the published object or nullptr (never a sentinel).
    // Bumps the reader count; caller MUST call ReleaseHotView() after
    // the last use of the buffer.
    ResidentWeight* AcquireHotView(ResidentHotHandle* handle);
    void ReleaseHotView() noexcept;
    // Promotion ownership chain: TryBeginHotPromotion takes the
    // Promoting() sentinel (null→Promoting CAS); PublishHotView completes
    // it (Promoting→view CAS) and FailHotView abandons it
    // (Promoting→Failed CAS). A caller that did not win TryBeginHotPromotion
    // can never publish — duplicate/stale promotion is structurally
    // impossible.
    bool TryBeginHotPromotion(ResidentHotHandle* handle);
    // CAS-based publication: takes ownership ONLY when the view is in
    // the Promoting() state. Returns false when ownership was not taken —
    // the caller must then destroy the buffer itself.
    bool PublishHotView(ResidentHotHandle* handle, ResidentWeight* view);
    void FailHotView(ResidentHotHandle* handle);

    // TRAP-5 LOCKDOWN: single authoritative packed-row stride shared by
    // CPU row GEMV, GPU ranged upload, resident range dispatch and
    // cold-race accounting. Returns 0 for unsupported shapes.
    static size_t QuantPackedRowBytes(int type, uint32_t cols) noexcept;

    // ====================================================================
    // DEEP2_COLD_ROW_RACE_001 — heterogeneous compute-on-miss.
    // Cold Q4_K miss: CPU AVX tail rows race progressively-promoted GPU
    // head rows toward the middle (disjoint final-output row spans, no
    // merge buffer); the whole tensor finishes promotion afterwards and
    // publishes an RCU hot view for the next invocation.
    // ====================================================================
    bool RunWeightColdRowRace(
        const GpuWeightView& weight,
        const float* input, float* output,
        uint64_t epoch);
    // Full policy chain: RCU hot view -> direct resident dispatch,
    // else cold-row race (compute-on-miss + promotion-behind-execution).
    // Key-based entry is the COLD/compatibility path: it resolves the
    // stable handle (map + apiMu_) on every call.
    bool RunWeightAutoHot(
        const GpuWeightView& weight,
        const float* input, float* output,
        uint64_t epoch);
    // Steady-state entry: caller resolved the pointer-stable handle ONCE
    // at layer/model preparation. Zero unordered_map, zero apiMu_, zero
    // cache admission, zero allocation on this path.
    bool RunWeightAutoHot(
        ResidentHotHandle* handle,
        const GpuWeightView& weight,
        const float* input, float* output,
        uint64_t epoch);
    // CPU-only Q4_K GEMV straight from immutable GGUF bytes.
    bool RunCpuQuantRowsFull(
        const GpuWeightView& weight,
        const float* input, float* output);

    // Non-blocking promotion completion -> cache commit + RCU publish.
    bool PollMaterialUpload(MaterialTicket& t);
    bool PublishCompletedPrime(
        MaterialTicket& t, int type, uint64_t cacheKey,
        uint64_t hotWeightKey = 0, GpuWorkInterval* interval = nullptr);
    // Range upload into a preallocated whole-tensor promotion target.
    bool SubmitMaterialRangeAsync(
        DeviceBuf& target, VkDeviceSize targetOffset,
        const void* src, size_t bytes, uint64_t epoch,
        MaterialTicket& t);

    // ====================================================================
    // DEEP2_HOT_LANE_CONTEXT_001 — thread-confined lock-free hot lane.
    // PrepareHotLane allocates every lane resource under apiMu_; after
    // that RunWeightResidentHotDirect executes with ZERO apiMu_
    // acquisition. The lane is owner-thread confined (one dual-row
    // worker per VulkanCompute instance). Owner violations fall back to
    // the locked compatibility API.
    // ====================================================================
    struct HotLaneContext {
        std::atomic<uint32_t> ownerThreadId{0}; // 0 = unowned/claimable
        uint32_t gpuOrdinal = 0;
        uint64_t epoch = 0;
        uint32_t q4kLaneTag = 0;
        uint64_t generation = 0;

        DeviceBuf input{};
        DeviceBuf output{};
        DeviceBuf groupOutput[3]{};

        DeviceBuf upStaging{};
        DeviceBuf downStaging{};
        void* upMapped = nullptr;
        void* downMapped = nullptr;
        size_t upCapacity = 0;
        size_t downCapacity = 0;

        VkCommandBuffer cmd = VK_NULL_HANDLE;
        VkFence fence = VK_NULL_HANDLE;
        VkQueryPool query = VK_NULL_HANDLE;
        // Per-submit ranged descriptor sets (quant path): pushed during
        // recording, ALL freed together after the fence wait (a group
        // submit binds up to 3; lastSet only tracked one and leaked the
        // rest). F32 uses CACHED ops descriptors and pushes nothing.
        VkDescriptorSet pendingSets[4] = {};
        uint32_t pendingSetCount = 0;

        uint64_t residentDispatches = 0;
        uint64_t submits = 0;
        // Most recent measured GPU interval (calibrated) — feeds the
        // async split controller pure compute time instead of host
        // envelopes (which include fence waits and dilute the signal).
        uint64_t lastLaneGpuNs = 0;
        bool initialized = false;
    };
    HotLaneContext hotLane_{};
    HotLaneContext& hotLane() noexcept { return hotLane_; }
    bool PrepareHotLane(size_t maxInputFloats,
                        size_t maxOutputFloats,
                        size_t maxGroupOutputFloats);
    void ResetHotLane();
    // DEEP2_HOT_LANE_CONTEXT_001: claim the lane for the CALLING thread
    // (CAS unowned->me; idempotent when already owned by this thread).
    // Ownership model: exactly ONE worker thread claims each device's
    // lane (the dual-row executor pairs worker 0 with GPU0 and worker 1
    // with GPU1, so claims are single-writer). A failed claim (owned by
    // another thread) routes RunWeightAutoHot to the locked API.
    bool ClaimHotLaneForCurrentThread() noexcept;
    // Zero-lock resident execution. Returns false when the lane is not
    // prepared or the calling thread is not the owner (caller falls back
    // to the locked API).
    bool RunWeightResidentHotDirect(
        HotLaneContext& lane,
        const GpuWeightView& meta,
        DeviceBuf& residentWeight,
        const float* input, float* output,
        uint64_t epoch);
    // DEEP2_SUBMIT_AMORTIZATION_001: grouped lane dispatch — one input
    // upload, one lane submit, ONE fence wait for all 2-3 members
    // (restores the fused-group property on the lock-free path; the
    // per-member wiring cost 3 submits + 3 waits per QKV group).
    bool RunWeightGroupResidentHotDirect(
        HotLaneContext& lane,
        const GpuWeightView* metas,
        ResidentWeight* const* views, size_t count,
        const float* input, uint32_t inputCount,
        float* const* outputs, uint64_t epoch);
    // Group policy chain: acquire ALL member RCU views; if every member
    // is hot and the lane is owned -> single-submit group dispatch;
    // otherwise per-member fallback (cold members take the race path).
    bool RunWeightGroupAutoHot(
        ResidentHotHandle* const* handles,
        const GpuWeightView* metas, size_t count,
        const float* input, uint32_t inputCount,
        float* const* outputs, uint64_t epoch);
    bool DispatchWeightResidentLane(
        HotLaneContext& lane,
        const GpuWeightView& meta,
        DeviceBuf& residentWeight,
        DeviceBuf& input, DeviceBuf& output);
    uint64_t LaneOwnerViolations() const noexcept {
        return laneOwnerViolations_;
    }

    struct HotResidencyStats {
        uint64_t residentDirectDispatches = 0;
        uint64_t residentLookupViolations = 0;
        uint64_t rcuHotAcquires = 0;
        uint64_t rcuPublishes = 0;
        uint64_t rcuStaleRejects = 0;
        uint64_t coldRaceCalls = 0;
        uint64_t coldRaceCpuOnlyCalls = 0;
        uint64_t coldRaceGpuRows = 0;
        uint64_t coldRaceCpuRows = 0;
        uint64_t coldRaceDuplicateRows = 0;
        uint64_t coldRaceUncomputedRows = 0;
        uint64_t coldRaceRangeSubmits = 0;
        uint64_t coldRaceRangeBytes = 0;
        uint64_t coldRacePromotionsCompleted = 0;
        uint64_t laneOwnerViolations = 0;
        uint64_t laneResidentDispatches = 0;
        uint64_t laneSubmits = 0;
        // DEEP2_HOT_RESIDENCY_RUNTIME_001 certification fields:
        uint64_t rcuEvictions = 0;          // LRU pointer-removal retirements
        uint64_t rangedSetAllocs = 0;       // getQuantDescriptorRange allocations
        uint64_t rangedSetFrees = 0;        // fence-confirmed vkFreeDescriptorSets
        uint64_t residentObjectsLive = 0;   // heap-stable ResidentWeight count
        uint64_t residentBytesLive = 0;     // residentObjectBytes_
    };
    HotResidencyStats HotResidencyStatsReport() const noexcept;

    // DEEP2_HOT_RESIDENCY_RUNTIME_001: shrink the resident budget so the
    // eviction/re-promotion stress gate can force LRU retirement on a
    // live device (production budget stays untouched by default).
    void SetResidentBudgetForCertification(size_t budgetBytes) noexcept {
        std::lock_guard<std::recursive_mutex> lock(apiMu_);
        weightBudgetBytes_ = budgetBytes;
    }

    public:
        // Public wrapper for test access - delegates to private createBuffer
        bool createBufferPublic(VkDeviceSize bytes, VkBufferUsageFlags usage,
                                VkMemoryPropertyFlags required,
                                DeviceBuf& out);

private:
    struct WeightCacheEntry {
        DeviceBuf buffer{};
        size_t bytes = 0;
        int type = 0;
        uint64_t lastUse = 0;
        bool pinned = false;
        uint64_t failedResidentEpoch = 0; // DEEP2_NEGATIVE_RESIDENCY_CACHE_001
    };
    struct PrefetchEntry {
        DeviceBuf buffer{};
        size_t bytes = 0;
        int type = 0;
        bool valid = false;
    };

    struct OpsPush {
        uint32_t op = 0;
        uint32_t n = 0;
        uint32_t p0 = 0;
        uint32_t p1 = 0;
        uint32_t p2 = 0;
        uint32_t p3 = 0;
        uint32_t p4 = 0;
        uint32_t p5 = 0;
        float f0 = 0.0f;
        float f1 = 0.0f;
    };
    struct QPush {
        uint32_t type = 0;
        uint32_t rows = 0;
        uint32_t cols = 0;
        uint32_t weightBytes = 0;
        uint32_t strictOrder = 0;
    };

    // Matches deep2_qgemv_accum.comp push_constant (7 uints, 28 bytes).
    struct QAccumPush {
        uint32_t type = 0;
        uint32_t rows = 0;
        uint32_t cols = 0;
        uint32_t weightBytes = 0;
        uint32_t strictOrder = 0;
        uint32_t accum = 0;
        uint32_t colOffset = 0;
    };
    static_assert(sizeof(QAccumPush) == 28, "QAccumPush must be 28 bytes");
    static_assert(offsetof(QAccumPush, type) == 0, "QAccumPush.type offset");
    static_assert(offsetof(QAccumPush, rows) == 4, "QAccumPush.rows offset");
    static_assert(offsetof(QAccumPush, cols) == 8, "QAccumPush.cols offset");
    static_assert(offsetof(QAccumPush, weightBytes) == 12, "QAccumPush.weightBytes offset");
    static_assert(offsetof(QAccumPush, strictOrder) == 16, "QAccumPush.strictOrder offset");
    static_assert(offsetof(QAccumPush, accum) == 20, "QAccumPush.accum offset");
    static_assert(offsetof(QAccumPush, colOffset) == 24, "QAccumPush.colOffset offset");

    bool createInstance();
    bool selectPhysical();
    bool createDevice();
    bool createCommandPool();
    bool createDescriptorSystems();
    bool createPipelines();
    bool createPipelineFromFile(const std::string& file,
                                VkDescriptorSetLayout layout,
                                uint32_t pushBytes,
                                VkPipelineLayout& pipelineLayout,
                                VkPipeline& pipeline,
                                std::string* sha256Out = nullptr);
    bool ensureQwen35GatedPipeline();
    bool ensureSsmConv1DPipeline();

    bool createBuffer(VkDeviceSize bytes, VkBufferUsageFlags usage,
                      VkMemoryPropertyFlags required,
                      DeviceBuf& out);
    // Reuse exact-size device-local scratch allocations between dispatches.
    // This is part of the private buffer ownership contract; keep the
    // declaration adjacent to createBuffer so the implementation cannot
    // drift into a free helper with inaccessible DeviceBuf state.
    bool getScratchBuffer(VkDeviceSize bytes, VkBufferUsageFlags usage,
                          VkMemoryPropertyFlags required,
                          DeviceBuf& out);
    void destroyBuffer(DeviceBuf& b);
    bool uploadToBuffer(DeviceBuf& dst, const void* src, size_t bytes);
    bool downloadFromBuffer(const DeviceBuf& src, void* dst, size_t bytes);
    // P0-06B: completion-backed readback with a DEDICATED host-visible staging
    // (never the shared downloadStaging_). On confirmed completion the staging
    // is unmapped+destroyed; on timeout/device-lost it is RETAINED (leak-safe)
    // for terminal teardown. Returns false on failure (dst not written).
    bool DownloadBufIsolated(const DeviceBuf& src, void* dst, size_t bytes);

    // D03-F Sprint 04 (B02): consolidated readback. Copies `count` separate
    // device buffers into ONE host-visible staging allocation at the given
    // byte offsets, records all copies into a single command buffer, and waits
    // on a SINGLE fence. Replaces N isolated DownloadBufIsolated calls (N buffer
    // allocs + N submissions + N fence waits) with 1 alloc + 1 submit + 1 wait.
    // `dst` must hold `totalBytes`. On confirmed completion the staging is
    // unmapped+destroyed; on ambiguous completion it is RETAINED (leak-safe).
    // Returns false on failure (dst not written).
    bool DownloadBufsConsolidated(const DeviceBuf* srcs, const size_t* srcBytes,
                                  const VkDeviceSize* dstOffsets, uint32_t count,
                                  void* dst, size_t totalBytes);

    bool beginCommand(VkCommandBuffer& cmd, VkQueryPool& query, bool timestamped);
    bool endSubmitWait(VkCommandBuffer cmd, VkQueryPool query,
                       GpuWorkKind kind, uint64_t bytes, uint64_t epoch,
                       GpuWorkInterval* interval = nullptr,
uint64_t timeoutNs = rawrxd::gpu::kDefaultBoundedFenceTimeoutNs);
    // Gate-protected submit helper: increments g_gpuInFlight before
    // vkQueueSubmit and decrements it on submit failure. Caller manages
    // the gate lock; on success the caller must decrement in_flight via
    // the ticket's inFlight_ flag in the corresponding wait/cancel path.
    VkResult gatedSubmit(VkQueue queue, const VkSubmitInfo* si, VkFence fence);
    bool recordCopy(VkCommandBuffer cmd, const DeviceBuf& src, DeviceBuf& dst,
                    VkDeviceSize bytes, VkDeviceSize srcOffset = 0,
                    VkDeviceSize dstOffset = 0);
    void recordComputeBarrier(VkCommandBuffer cmd);

    bool dispatchOps(DeviceBuf& a, DeviceBuf& b, DeviceBuf& c, DeviceBuf& d,
                     const OpsPush& push, uint32_t groupsX,
                     GpuWorkKind kind = GpuWorkKind::ModelCompute);
    bool dispatchQuant(DeviceBuf& weights, DeviceBuf& input, DeviceBuf& output,
                       const QPush& push);
    bool dispatchQuantNvfp4(DeviceBuf& weights, DeviceBuf& input, DeviceBuf& output,
                            const QPush& push);

    bool ensureWeightF32(const float* weights, uint64_t key,
                         size_t bytes, DeviceBuf*& out);
    bool ensureWeightQuant(int type, const void* weights, size_t bytes,
                           DeviceBuf*& out, uint64_t cacheKey = 0);
    void clearWeightCache();

    // B5.2 probe state
    mutable PeerHandoffCaps peerHandoffCaps_{};
    mutable bool peerHandoffCapsProbed_ = false;

    uint32_t findMemoryType(uint32_t bits, VkMemoryPropertyFlags required) const;
    static uint64_t nowNs();
    bool finalizeInterval(VkQueryPool query, uint64_t hostSubmitNs,
                          uint64_t hostCompleteNs, uint64_t epoch,
                          uint64_t bytes, GpuWorkKind kind,
                          GpuWorkInterval& out);
    bool calibrateTick(uint64_t deviceTick, uint64_t& hostNs) const;
    void recordInterval(const GpuWorkInterval& interval);
    std::string shaderPath(const char* file) const;

    uint32_t requestedOrdinal_ = 0;
    VulkanPhysicalInfo info_{};
    bool initialized_ = false;
    int lastLostVk_ = 0;
    const char* lastLostPhase_ = "none";
    uint64_t deviceLostCount_ = 0;
    // Current logical-device health (RAWRXD_GUARD_5). Set on any
    // VK_ERROR_DEVICE_LOST result and cleared only by explicit recreation.
    std::atomic<bool> device_lost_{false};
    GpuLost::Seq lostSeq_{};
    struct OneShotHandles {
        VkCommandBuffer cmd = VK_NULL_HANDLE;
        VkQueryPool query = VK_NULL_HANDLE;
        VkFence fence = VK_NULL_HANDLE;
    };
    Submit::OneShotOwner<OneShotHandles> oneShot_;
    std::atomic<bool> cleanupBlocked_{false};
    bool OneShotBlocked() const noexcept {
        return oneShot_.Active() || cleanupBlocked_.load(std::memory_order_acquire);
    }
    void releaseOneShot(const OneShotHandles& handles) noexcept;
    bool resetDownloadRing(bool teardownAuthorized);
    bool resetAsyncCmdRing(bool teardownAuthorized);
    Submit::DownloadOwnership<DownloadTicket> downloadOwners_;
    void releaseDownloadTicket(DownloadTicket& owner) noexcept;
    uint64_t nextBufferId_ = 1;
    uint64_t workEpoch_ = 0;

    VkInstance instance_ = VK_NULL_HANDLE;
    VkPhysicalDevice physical_ = VK_NULL_HANDLE;
    VkDevice device_ = VK_NULL_HANDLE;
    VkDeviceSize minStorageBufferOffsetAlignment_ = 0;   // G-stream cached query
    VkQueue queue_ = VK_NULL_HANDLE;
    uint32_t queueFamily_ = UINT32_MAX;
    uint32_t transferQueueFamilyIndex_ = UINT32_MAX;
    uint32_t transferQueueIndex_ = 0;
    VkQueue transferQueue_ = VK_NULL_HANDLE;
    VkCommandPool transferCommandPool_ = VK_NULL_HANDLE;
    uint64_t transferQueueSubmits_ = 0;
    bool discoverTransferQueue(
        VkPhysicalDevice physical,
        uint32_t computeFamily,
        uint32_t& transferFamily,
        uint32_t& transferQueueIndex) const;
    bool createTransferCommandPool();
    uint32_t timestampValidBits_ = 0;
    float timestampPeriodNs_ = 0.0f;

    VkCommandPool commandPool_ = VK_NULL_HANDLE;
    VkDescriptorPool descriptorPool_ = VK_NULL_HANDLE;
    VkDescriptorSetLayout opsSetLayout_ = VK_NULL_HANDLE;
    VkDescriptorSetLayout qSetLayout_ = VK_NULL_HANDLE;
    VkPipelineLayout opsPipelineLayout_ = VK_NULL_HANDLE;
    VkPipelineLayout qPipelineLayout_ = VK_NULL_HANDLE;
    VkPipelineLayout qNvfp4PipelineLayout_ = VK_NULL_HANDLE;
    VkDescriptorSetLayout gdnSetLayout_ = VK_NULL_HANDLE;
    VkPipelineLayout gdnPipelineLayout_ = VK_NULL_HANDLE;
    VkPipeline opsPipeline_ = VK_NULL_HANDLE;
    VkPipeline qPipeline_ = VK_NULL_HANDLE;
    // Accumulating packed-GEMV pipeline (deep2_qgemv_accum.spv) for partial-row
    // tiling; shares qSetLayout_ with the non-accum qPipeline_.
    VkPipeline qgemvAccumPipeline_ = VK_NULL_HANDLE;
    VkPipelineLayout qgemvAccumPipelineLayout_ = VK_NULL_HANDLE;
    // PC125: native ordered GEMV diagnostic pipeline (deep2_qgemv_ordered.spv).
    // Strict-order FP32 reference; shares qSetLayout_ and the 20-byte QPush
    // contract with qPipeline_. Default-off; production dispatch is unchanged.
    VkPipeline qgemvOrderedPipeline_ = VK_NULL_HANDLE;
    VkPipelineLayout qgemvOrderedPipelineLayout_ = VK_NULL_HANDLE;
    // Independent diagnostic output storage (never aliases production arenas).
    DeviceBuf qgemvOrderedOutBuf_{};
    // SHA-256 of the actual SPIR-V byte buffer handed to vkCreateShaderModule.
    std::string qgemvOrderedSha256_;
    VkPipeline qNvfp4Pipeline_ = VK_NULL_HANDLE;
    VkPipeline q40Pipeline_ = VK_NULL_HANDLE;
    VkPipeline gdnPipeline_ = VK_NULL_HANDLE;

        // MLA attention pipeline
        VkPipeline mlaPipeline_ = VK_NULL_HANDLE;
        VkPipelineLayout mlaPipelineLayout_ = VK_NULL_HANDLE;
        VkDescriptorSetLayout mlaSetLayout_ = VK_NULL_HANDLE;
        VkDescriptorSet mlaDescriptorSet_ = VK_NULL_HANDLE;
        VkPipeline qwen35GatedPipeline_ = VK_NULL_HANDLE;
        VkPipelineLayout qwen35GatedPipelineLayout_ = VK_NULL_HANDLE;
        VkDescriptorSetLayout qwen35GatedSetLayout_ = VK_NULL_HANDLE;
        VkDescriptorSet qwen35GatedDescriptorSet_ = VK_NULL_HANDLE;
        VkPipeline ssmConv1DPipeline_ = VK_NULL_HANDLE;
        VkPipelineLayout ssmConv1DPipelineLayout_ = VK_NULL_HANDLE;
        VkDescriptorSetLayout ssmConv1DSetLayout_ = VK_NULL_HANDLE;
        VkDescriptorSet ssmConv1DDescriptorSet_ = VK_NULL_HANDLE;
        // Serializes the synchronous SSM conv dispatch (descriptor update ->
        // record -> submit -> GPU completion) so concurrent agents cannot
        // overwrite in-flight bindings.  The backend is synchronous, so the
        // lock is held through endSubmitWait (GPU completion).
        std::mutex ssmConv1DMutex_;
        // 2D.2: request-local convolution history owner.  Holds committed and
        // staged GPU buffers plus geometry.  Non-copyable (owns Vulkan memory);
        // destruction goes through VulkanCompute::FreeSsmConvHistory so the
        // device lifetime is respected and there is no double free.
        struct SsmConvHistory {
            DeviceBuf committed;
            DeviceBuf staged;
            uint32_t channels = 0;
            uint32_t kernelWidth = 0;
            uint64_t allocatedBytes = 0;
            bool initialized = false;
            SsmConvHistory() = default;
            SsmConvHistory(const SsmConvHistory&) = delete;
            SsmConvHistory& operator=(const SsmConvHistory&) = delete;
        };
        void FreeSsmConvHistory(SsmConvHistory& h);
        // 2D.3: checked allocation + zero-init of committed/staged history.
        // Preserves existing valid history if reallocation fails.
        bool AllocateSsmConvHistory(uint32_t channels, uint32_t kernelWidth,
                                    SsmConvHistory& h);
        // 2D.4: request-local (backend-instance) history, one per SSM layer.
        // Lazily allocated on first use; released at request teardown.
        std::map<uint32_t, SsmConvHistory> ssmConvHistories_;
        bool EnsureSsmConvHistory(uint32_t layer, uint32_t channels,
                                  uint32_t kernelWidth);
        void FreeAllSsmConvHistories();
        // 2D.5: full-token transaction.  Only layers staged during the current
        // token participate in the swap; committed state is preserved on any
        // unsuccessful exit.
        std::vector<uint32_t> stagedSsmLayers_;
        void StageSsmConv(uint32_t layer);
        void CommitSsmConvToken();
        void DiscardSsmConvToken();

    bool calibratedAvailable_ = false;
    VkTimeDomainEXT hostTimeDomain_ = VK_TIME_DOMAIN_DEVICE_EXT;
    PFN_vkGetCalibratedTimestampsEXT fpGetCalibrated_ = nullptr;

    bool fused_ = false;
    VkCommandBuffer fusedCmd_ = VK_NULL_HANDLE;
    VkQueryPool fusedQuery_ = VK_NULL_HANDLE;
    uint64_t fusedHostSubmitNs_ = 0;

    // D10-G (G02/G03): bounded pool of INDEPENDENT entropy dispatch contexts.
    // Parallel block reconstruction leases one context per in-flight decode; a
    // context exclusively owns its encoded/decoded device buffers, command pool
    // and descriptor pool for the whole submit+wait, so no mutable dispatch
    // state is shared between workers. This replaces both the shared
    // Scratch(0/1) ownership (which raced) and any global dispatch lock (which
    // convoyed). The pool is bounded to apply backpressure rather than
    // unbounded allocation.
    struct EntropyContext {
        DeviceBuf enc, dec, status; // 0=incomplete, 1=success, 2=decode error
        VkCommandPool cmdPool = VK_NULL_HANDLE;
        VkDescriptorPool descPool = VK_NULL_HANDLE;
        size_t encWords = 0, decWords = 0;
        bool busy = false;
        // G04 async completion ticket state. A leased context becomes inFlight
        // from submit until Complete/Cancel. The reconstructed result stays
        // DEVICE-RESIDENT in ctx.dec (G06); no raw host destination pointer is
        // retained, so cancellation cannot dangle a caller buffer (G11).
        VkFence fence = VK_NULL_HANDLE;
        VkCommandBuffer cmd = VK_NULL_HANDLE;
        uint64_t generation = 0;
        bool inFlight = false;
        bool cancelled = false;
        size_t encBytes = 0;   // encoded input length held in ctx.enc
        size_t decBytes = 0;   // reconstructed length held in ctx.dec
    };
    std::vector<EntropyContext> entropyContexts_;
    mutable std::mutex entropyCtxMu_;
    mutable std::condition_variable entropyCtxCv_;
    bool entropyContextsReady_ = false;
    size_t entropyContextTarget_ = 4;
    // G12: unified memory budget across the entropy subsystem.
    struct EntropyBudget {
        size_t poolBytes = 0;        // context enc+dec device buffers
        size_t stagingBytes = 0;     // upload/download staging
        size_t persistentBytes = 0;  // retained decoded blocks (G10)
        size_t outstandingBytes = 0; // in-flight reconstruction bytes
        size_t budgetBytes = 0;      // adaptive ceiling
    } entropyBudget_;
    bool EnsureEntropyContextsLocked();          // caller holds entropyCtxMu_
    int  AcquireEntropyContext();                // index, or -1 on device failure
    void ReleaseEntropyContext(int idx);
    // G04/G06/G11: async submission reconstructs device-resident into ctx.dec.
public:
    int  SubmitEntropyAsync(const uint8_t* enc, size_t encBytes, size_t decBytes);
    bool CompleteEntropyTicket(int ticket, uint8_t* hostDst, uint64_t timeoutNs);
    void CancelEntropyTicket(int ticket);

    // R12: Batched parallel-block entropy decode submission.
    // Single vkCmdDispatch(cmd, numBlocks, 1, 1) across all independent blocks.
    struct alignas(16) EntropyBlockDescGPU {
        uint32_t srcWordBase;       // first enc[] word index of compressed payload
        uint32_t encodedBytes;      // compressed payload length in bytes
        uint32_t dstWordBase;       // first dec[] word index for decoded output
        uint32_t decodedBytes;      // reconstructed symbol count in bytes
        uint32_t statusIndex;       // index into decodeStatus[] for this block
        uint32_t reserved[2];       // alignment padding
        uint32_t stridePad;         // explicit padding: 8th uint32_t forces 32-byte stride, matches GLSL std430 array stride
    };
    static_assert(sizeof(EntropyBlockDescGPU) == 32, "EntropyBlockDescGPU std430 size mismatch");
    static_assert(offsetof(EntropyBlockDescGPU, srcWordBase) == 0, "srcWordBase offset mismatch");
    static_assert(offsetof(EntropyBlockDescGPU, encodedBytes) == 4, "encodedBytes offset mismatch");
    static_assert(offsetof(EntropyBlockDescGPU, dstWordBase) == 8, "dstWordBase offset mismatch");
    static_assert(offsetof(EntropyBlockDescGPU, decodedBytes) == 12, "decodedBytes offset mismatch");
    static_assert(offsetof(EntropyBlockDescGPU, statusIndex) == 16, "statusIndex offset mismatch");
    static_assert(offsetof(EntropyBlockDescGPU, reserved) == 20, "reserved offset mismatch");
    static_assert(offsetof(EntropyBlockDescGPU, stridePad) == 28, "stridePad offset mismatch");

    struct BatchDecodeTimingResult {
        bool     success          = false;
        uint32_t blocksDispatched = 0;
        double   gpuElapsedMs     = 0.0;
        double   effectiveGBps    = 0.0;
        uint32_t blocksOk         = 0;
        uint32_t blocksFailed     = 0;
    };

    BatchDecodeTimingResult SubmitEntropyBatchAsync(
        VkBuffer srcBitstreamBuf, VkDeviceSize srcBitstreamBytes,
        VkBuffer dstOutputBuf, VkDeviceSize dstOutputBytes,
        VkBuffer statusBuf, VkDeviceSize statusBytes,
        const std::vector<EntropyBlockDescGPU>& blockDescs);

    // G12: unified budget snapshot + adaptive ceiling.
    EntropyBudget EntropyBudgetSnapshot() const;
    void SetEntropyBudgetBytes(size_t bytes);
    size_t EntropyPoolBytes() const;
    // G06/G11: transferable device-buffer leases. A reconstructed result can be
    // moved out of a context into an independently refcounted lease that
    // survives ticket completion and context reuse, so downstream kernels hold
    // a stable device buffer. Shared consumers retain the lease; the buffer is
    // destroyed only when the refcount reaches zero.
    struct DeviceLease {
        DeviceBuf buf;
        uint64_t refcount = 0;
        uint64_t generation = 0;
    };
    std::vector<DeviceLease> deviceLeases_;
    mutable std::mutex leaseMu_;
    int  AcquireDeviceLease(DeviceBuf&& buf);   // moves buf into a lease; id or -1
    bool RetainDeviceLease(int id);             // refcount++ (shared consumer)
    void ReleaseDeviceLease(int id);            // refcount--; destroy at 0
    // Test-facing readback of a live device lease. Validates the id against
    // deviceLeases_ (live buffer, refcount>0, bytes<=buffer size), pins the
    // lease for the duration of the copy, then reads through DownloadVector
    // (byte tail via the same downloadFromBuffer primitive).
    bool readDeviceLease(int leaseId, void* dst, size_t bytes);
    // C491/C492: lookup and retain are atomic relative to named replacement.
    bool RetainNamedDeviceLease(const std::string& name, int& lease, DeviceBuf& buffer);
    // C494: uncertain standalone submissions retain ownership until device idle.
    std::vector<int> uncertainGemvLeases_;
    // G07: device-resident contiguous assembly ownership.
    // Fused layers record the device-to-device copies into the shared fused
    // command buffer; the source leases are retained (refcount++) until
    // EndFusedLayer's fence signals, then released. If the fused fence times
    // out the retained leases are parked in deferredFusedLeases_ and released
    // by BeginFusedLayer once the prior fused fence is confirmed signalled.
    std::vector<int> fusedAssemblyRetainedLeases_;
    std::vector<int> deferredFusedLeases_;
    bool fusedFencePending_ = false; // command buffer reuse requires confirmed fence completion
    // Non-fused assembly whose fence has not signalled yet (timeout / device
    // lost). The destination buffer and the retained source leases are kept
    // alive — never destroyed under the GPU — until a later
    // DrainPendingAssemblyReclaim() observes a signalled (or lost) fence.
    struct PendingAssemblyReclaim {
        DeviceBuf dst;
        std::vector<int> retained;
        VkFence fence = VK_NULL_HANDLE;
        VkResult result = VK_SUCCESS;
        VkCommandBuffer command = VK_NULL_HANDLE;
    };
    std::vector<PendingAssemblyReclaim> pendingAssemblyReclaim_;
    mutable std::mutex assemblyReclaimMu_;
    // G-stream: tile descriptors retained after a timeout/device-loss dispatch;
    // freed by DrainPendingAssemblyReclaim once the device has quiesced.
    std::vector<VkDescriptorSet> pendingTileDescriptorFrees_;
    // V01-C: device buffers whose free was requested while a fused command
    // buffer still references them; drained once the fused fence signals.
    std::vector<DeviceBuf> pendingDeviceBufferFrees_;
    // 091-B: bounded per-device free-buffer pool (reused by UploadDeviceLease).
    std::vector<DeviceBuf> devicePool_;
    size_t devicePoolBytes_ = 0;
    // 091-C: persistent mapped staging arena with bump suballocation. Reset
    // (stagingUsed_=0) only after the fused fence signals in EndFusedLayer.
    DeviceBuf stagingArena_{};
    size_t stagingUsed_ = 0;
    size_t stagingCap_ = 0;
    void DrainPendingAssemblyReclaim();         // reclaim signalled fences
    // G06: complete a ticket by transferring the device-resident result into a
    // lease (survives context reuse). Returns lease id, or -1 on failure.
    int  CompleteEntropyTicketToLease(int ticket, uint64_t timeoutNs);
    // G05: adaptive batch sizing. The reconstruction scheduler grows/shrinks the
    // number of independent blocks submitted per GPU round based on observed
    // completion latency and budget pressure.
    size_t entropyBatchTarget_ = 4;
    size_t EntropyBatchTarget() const { return entropyBatchTarget_; }
    void SetEntropyBatchTarget(size_t n) { entropyBatchTarget_ = (n == 0) ? 1 : n; }
    // G09: canonical block identity + concurrent acquisition deduplication.
    // Multiple consumers requesting the same immutable block share one in-flight
    // reconstruction ticket and one device-resident lease.
    struct BlockKey {
        uint64_t hash = 0;
        uint32_t decBytes = 0;
        bool operator==(const BlockKey& o) const { return hash == o.hash && decBytes == o.decBytes; }
    };
    struct BlockKeyHash {
        size_t operator()(const BlockKey& k) const {
            return static_cast<size_t>(k.hash ^ (static_cast<uint64_t>(k.decBytes) * 0x9E3779B97F4A7C15ull));
        }
    };
    struct InFlightBlock {
        int ticket = -1;        // shared async entropy ticket
        uint64_t waiters = 0;   // consumers sharing this reconstruction
        bool completed = false; // GPU work done, lease available
        bool cancelled = false; // request-scoped cancellation (G11)
        int lease = -1;         // device-resident lease after completion (G06)
    };
    std::unordered_map<BlockKey, InFlightBlock, BlockKeyHash> blockDedup_;
    mutable std::mutex dedupMu_;
    // Returns a shared ticket for the canonical block, submitting once.
    int  SubmitBlockShared(const BlockKey& key, const uint8_t* enc, size_t encBytes);
    // Each waiter completes (downloads) and the last reclaims the shared lease.
    bool CompleteBlockShared(const BlockKey& key, uint8_t* hostDst, uint64_t timeoutNs);
    void CancelBlockShared(const BlockKey& key);
    // G05: REAL adaptive batch submission. Submits up to the (adaptive) batch
    // target independent blocks concurrently -- one per leased context -- then
    // completes them into device-resident leases, and adapts the target from the
    // measured throughput. The batch is capped at the context-pool size so the
    // submit phase can never block waiting for a context that the complete phase
    // has not yet freed.
    struct BlockReq { BlockKey key; const uint8_t* enc; size_t encBytes; };
    struct BatchOut { size_t index = 0; int lease = -1; bool ok = false; };
    std::vector<BatchOut> SubmitBlockBatch(const std::vector<BlockReq>& reqs);
    struct EntropyBlockInput { const uint8_t* encoded = nullptr; size_t encodedBytes = 0; size_t decodedBytes = 0; };
    std::vector<int> SubmitEntropyLeaseBatch(const std::vector<EntropyBlockInput>& blocks);
    // G08: predictive prefetch — submits real asynchronous reconstruction
    // workloads (via dedup) for predicted blocks and retains device leases.
    std::vector<int> PrefetchBlocks(const std::vector<BlockReq>& reqs);

    uint32_t hidden_ = 0, intermediate_ = 0, heads_ = 0;
    uint32_t kvHeads_ = 0, headDim_ = 0, maxSeq_ = 0, layers_ = 0;
    uint32_t kvDim_ = 0;
    uint32_t kvArenaLayers_ = 0; // K/V arena sizing (layer-split slots)
    uint32_t kvLayerBase_ = 0;  // first absolute layer mapped to cache slot 0

    DeviceBuf arenaHidden_{}, arenaAttnW_{}, arenaFfnW_{}, arenaNormed_{};
    DeviceBuf arenaQ_{}, arenaK_{}, arenaV_{}, arenaAttn_{}, arenaResidual_{};
    DeviceBuf arenaGate_{}, arenaUp_{}, arenaFFNAct_{}, arenaDown_{};
    DeviceBuf arenaKCache_{}, arenaVCache_{};

    size_t weightBudgetBytes_ = 0;
    size_t weightCacheBytes_ = 0;
    bool weight_cache_retention_ = false;
    // Total Vulkan allocations owned by this compute instance, including
    // arenas and scratch buffers outside the quantized-weight cache.
    size_t liveDeviceBytes_ = 0;
    uint64_t liveDeviceAllocations_ = 0;
    mutable RawrXD::Reap::ReapMemoryBudget physicalBudget_{
        RawrXD::Reap::kDefaultReapRuntimeBudgetBytes};
    size_t scratchReservedBytes_ = 0;
    bool memoryBudgetAvailable_ = false;
    size_t deviceLocalHeapHeadroom() const;
    bool checkLiveHeapAdmission(size_t bytes) const;
    std::unordered_map<uint64_t, WeightCacheEntry> weightCache_;
    std::vector<PrefetchEntry> prefetch_;

    // ===== DEEP2_DIRECT_RESIDENT_DISPATCH_001 ============================
    uint32_t residentDispatchDepth_ = 0;
    uint64_t residentDirectDispatches_ = 0;
    uint64_t residentLookupViolations_ = 0;

    // ===== DEEP2_RCU_RESIDENCY_HANDLES_001 ===============================
    // Heap-stable ownership. hotHandles_ nodes are pointer-stable
    // (unordered_map) and LIVE FOR THE LIFETIME OF THE VULKANCOMPUTE
    // OBJECT: ReclaimAllResidents() invalidates views but never erases
    // nodes, so caller-cached ResidentHotHandle* values remain valid
    // across cleanup()/initialize() (resolve-once contract).
    std::unordered_map<uint64_t, ResidentHotHandle> hotHandles_;
    std::vector<std::unique_ptr<ResidentWeight>> residentObjects_; // LRU order
    size_t residentObjectBytes_ = 0;
    // P0-A: bytes detached into retireQueue_ but not yet destroyed. Counted in
    // the unified weight budget so deferred destruction cannot let live +
    // pending-retirement memory exceed weightBudgetBytes_.
    size_t pendingRetireBytes_ = 0;
    // P0-A: outstanding allocation reservations (bytes reserved but not yet
    // committed to weightCache_/residentObjects_). Counted in the strict budget
    // (W+R+P+A+I<=B) so concurrent in-flight allocations cannot over-commit.
    std::atomic<size_t> allocReservedBytes_{0};
    std::atomic<uint32_t> residentReaderCount_{0};
    uint64_t rcuHotAcquires_ = 0;
    uint64_t rcuPublishes_ = 0;
    uint64_t rcuStaleRejects_ = 0;
    uint64_t rcuEvictions_ = 0;
    uint64_t rangedSetAllocs_ = 0;
    uint64_t rangedSetFrees_ = 0;

    // ===== DEEP2_COLD_ROW_RACE_001 =======================================
    uint64_t coldRaceCalls_ = 0;
    uint64_t coldRaceCpuOnlyCalls_ = 0;
    uint64_t coldRaceGpuRows_ = 0;
    uint64_t coldRaceCpuRows_ = 0;
    uint64_t coldRaceDuplicateRows_ = 0;
    uint64_t coldRaceUncomputedRows_ = 0;
    uint64_t coldRaceRangeSubmits_ = 0;
    uint64_t coldRaceRangeBytes_ = 0;
    uint64_t coldRacePromotionsCompleted_ = 0;

    // ===== DEEP2_HOT_LANE_CONTEXT_001 ====================================
    uint64_t laneOwnerViolations_ = 0;
    uint64_t deviceGeneration_ = 0;

    // RCU retirement (liveness architecture): eviction DETACHES victims
    // under apiMu_ (pointer removal + LRU vector pop) but never spins on
    // the reader count while holding the mutex. The grace spin + buffer
    // destroy happen here, WITHOUT apiMu_ — a hot-path reader may hold
    // the RCU count across a locked fallback, so this discipline keeps
    // the whole system deadlock-free.
    void ProcessRetireQueue();
    // Same discipline for callers already holding apiMu_ that need
    // synchronous reclamation (cleanup; device idle).
    void ProcessRetireQueueLocked();
    std::vector<std::unique_ptr<ResidentWeight>> retireQueue_;
    // LRU eviction of published ResidentWeight objects to satisfy the
    // weight budget. Removes the hot pointer BEFORE retiring.
    bool EvictResidentObjectsFor(size_t incomingBytes);
    // P0-A coordinated-admission primitives (strict physical accounting
    // W+R+P [+A]+I <= B). Caller integration (out-of-lock drain-and-retry)
    // is the remaining step; these are the authoritative budget predicates.
    size_t PhysicalCommittedBytes() const noexcept;
    bool StrictAdmissionFits(size_t incomingBytes) const noexcept;
    void DrainRetireOutsideLock();  // MUST be called WITHOUT apiMu_ held
    // cleanup()-only: device is idle; drop everything without grace spin.
    void ReclaimAllResidents();

    static uint32_t hotLaneCurrentThreadId() noexcept;
    // Direct ownership transfer of a completed promotion target into a
    // heap-stable ResidentWeight + RCU publish (caller holds apiMu_).
    bool PublishResidentTarget(
        DeviceBuf& target, int type, uint64_t hotWeightKey);
    // recordQuantRowsResident: ranged quant dispatch into any command
    // buffer (cold-race lane owns its own cmd; the fused API passes
    // fusedCmd_). setOut: when non-null the caller captures the
    // never-cached ranged descriptor set to free after its fence; when
    // null the set is queued on pendingDescriptorFrees_ and drained by
    // EndFusedLayer() after the fused fence (endurance fix — ranged
    // descriptors must never accumulate).
    bool recordQuantRowsResident(
        VkCommandBuffer cmd, const GpuWeightView& meta, DeviceBuf& target,
        uint32_t rowBase, uint32_t rowCount,
        DeviceBuf& input, DeviceBuf& output,
        VkDescriptorSet* setOut = nullptr);

    // Ranged descriptor sets awaiting a fence-confirmed free.
    std::vector<VkDescriptorSet> pendingDescriptorFrees_;
    void drainPendingDescriptorFrees(); // apiMu_ held

    std::vector<DeviceBuf> scratch_;

    DeviceBuf mlaKCache_{};
    DeviceBuf mlaVCache_{};
    // Replacement caches remain owned even if the migration wait fails.
    DeviceBuf mlaPendingK_{}, mlaPendingV_{};
    uint32_t mlaCacheHeads_ = 0;
    uint32_t mlaCacheKeyLen_ = 0;
    uint32_t mlaCacheValueLen_ = 0;
    uint32_t mlaCacheLayers_ = 0;
    uint32_t mlaCacheCapacity_ = 0;
    uint32_t mlaCacheMaxSeq_ = 0;

    // Stateful Qwen GDN device buffers. Entries are keyed by the executor
    // owner/block identity supplied by RuntimeGraphExecutor. A state buffer
    // is never reused across a geometry change or an explicit reset.
    std::unordered_map<uint64_t, DeviceBuf> gdnStates_;
    // Single dispatch (apiMu_ serialized). Persistent ownership prevents
    // stack-local handles being lost when a submission cannot be reclaimed.
    DeviceBuf gdnOperands_[8]{};
    DeviceBuf gdnPendingState_{};
    VkDescriptorSet gdnPendingSet_ = VK_NULL_HANDLE;

    // Reusable DEVICE_LOCAL scratch buffers keyed by exact byte size.
    //
    // GDN stateful dispatch previously created and destroyed eight buffers per
    // call. With one call per token per layer, a prefill produced thousands of
    // vkAllocateMemory/vkFreeMemory cycles on DEVICE_LOCAL memory, which both
    // fragmented VRAM and exhausted it (VK_ERROR_OUT_OF_DEVICE_MEMORY, rc=-2)
    // on large models. These entries are long-lived and reused in place, so the
    // steady state performs no device allocation at all. Each dispatch submits
    // and waits before returning (endSubmitWait), so reuse is race-free.
    std::unordered_map<VkDeviceSize, DeviceBuf> scratchBuffers_;

    uint64_t gemvSuccess_ = 0;
    uint64_t weightUploads_ = 0;
    uint64_t weightHits_ = 0;
    bool lastCrossDeviceCopyUsedHost_ = false;

    mutable std::recursive_mutex apiMu_;
    mutable std::mutex intervalMu_;
    std::deque<GpuWorkInterval> intervals_;

    bool evictWeightCacheUntil(size_t incomingBytes);
    bool ensureMappedStaging(bool upload, size_t bytes,
                             DeviceBuf*& buffer, void*& mapped);
    VkDescriptorSet getOpsDescriptor(DeviceBuf& a, DeviceBuf& b,
                                     DeviceBuf& c, DeviceBuf& d);
    VkDescriptorSet getQuantDescriptor(DeviceBuf& weights,
                                       DeviceBuf& input, DeviceBuf& output);
    // A2-05B: transient (non-cached) quant descriptor + free for one-shot
    // weight buffers; never inserted into quantDescriptorCache_.
    VkDescriptorSet getQuantDescriptorTransient(DeviceBuf& weights,
                                                DeviceBuf& input, DeviceBuf& output);
    void freeQuantDescriptor(VkDescriptorSet set);
    // DEEP2_COLD_ROW_RACE_001: storage descriptor binding a byte RANGE of
    // a (partially promoted) weight buffer so the shader's row indexing
    // starts at rowBase instead of the buffer start. Keyed by buffer ids
    // + weight byte offset.
    VkDescriptorSet getQuantDescriptorRange(
        DeviceBuf& w, VkDeviceSize wOffset, VkDeviceSize wRange,
        DeviceBuf& in, DeviceBuf& out);
    // G-stream: like getQuantDescriptor, but binds the OUTPUT buffer at a byte
    // offset (rowStart*sizeof(float)) so a tiled dispatch writes its tileRows
    // rows to the correct slice of the arena. Not cached (freed after fence).
    VkDescriptorSet getQuantDescriptorOut(
        DeviceBuf& w, DeviceBuf& in, DeviceBuf& out,
        VkDeviceSize outOffset, VkDeviceSize outRange);
    bool ensureReusableFusedSubmitObjects();
    bool uploadToBufferRange(DeviceBuf& dst, const void* src, size_t bytes,
                             VkDeviceSize dstOffset);

    uint64_t queueSubmitCount_ = 0;

    // Entropy dispatch telemetry (Step 2: zero-fallback verification)
    std::atomic<uint64_t> gpuEntropyDispatches_{0};
    std::atomic<uint64_t> cpuEntropyFallbacks_{0};

    // Separate telemetry counters for production diagnosis (Step 2)
    std::atomic<uint64_t> gpuEntropySubmitted_{0};
    std::atomic<uint64_t> gpuEntropyCompleted_{0};
    std::atomic<uint64_t> gpuEntropyFailed_{0};
    std::atomic<uint64_t> gpuEntropyRejected_{0};
    std::atomic<uint64_t> gpuEntropyTimedOut_{0};
    std::atomic<uint64_t> gpuEntropyDeviceLoss_{0};
    std::atomic<uint64_t> entropyContextAcquired_{0};
    std::atomic<uint64_t> entropyContextReleased_{0};
    std::atomic<uint64_t> entropyContextWaitTimeouts_{0};

    VkCommandBuffer reusableFusedCmd_ = VK_NULL_HANDLE;
    VkQueryPool reusableFusedQuery_ = VK_NULL_HANDLE;
    VkFence reusableFusedFence_ = VK_NULL_HANDLE;

    // ---- Q4K parity harness state (see public accessors above) ----
    struct Q4kParitySample {
        uint32_t rows;
        uint32_t cols;
        uint32_t lane;
        uint32_t prevPipeline; // 0=None,1=Quant,2=Ops
    };
    bool ensureQ4kParityPool();
    void accumulateQ4kParitySamples() noexcept;
    VkQueryPool q4kParityQuery_ = VK_NULL_HANDLE;
    std::vector<Q4kParitySample> q4kParityMeta_;
    uint32_t q4kParityNext_ = 0;        // next sample slot this fused layer
    uint32_t q4kParityCapacity_ = 256;   // sample slots (2 queries each)
    uint64_t q4kParitySeq_ = 0;
    uint64_t q4kParitySampleEvery_ = 4;  // 1-in-N sampling; 0 disables
    uint32_t q4kLane_ = 0;
    uint64_t q4kDispatchCount_[3] = {};
    uint64_t q4kRows_[3] = {};
    uint64_t q4kSampledNs_[3] = {};
    uint64_t q4kSampledCount_[3] = {};
    uint64_t q4kSampledRows_[3] = {};
    VkPipeline q4kPipelineSeen_[3] = {};

    uint64_t opsSampledNs_[3][8] = {};
    uint64_t opsSampledCount_[3][8] = {};
    uint64_t opsSampledUnits_[3][8] = {};

    // DEEP2_RESIDENT_RANGE_GAP_AUTHORITY_001: transition-class kernel
    // and barrier timing.  prevPipelineType_ tracks the pipeline bound
    // at the previous dispatch so recordComputeBarrier can tag the gap.
    static constexpr uint32_t kPipelineNone = 0;
    static constexpr uint32_t kPipelineQuant = 1;
    static constexpr uint32_t kPipelineOps = 2;
    uint32_t prevPipelineType_ = kPipelineNone;
    uint64_t transitionKernelNs_[3][9] = {};
    uint64_t transitionKernelCount_[3][9] = {};
    uint64_t transitionBarrierNs_[3][9] = {};

    DeviceBuf uploadStaging_{};
    DeviceBuf downloadStaging_{};
    void* uploadMapped_ = nullptr;
    void* downloadMapped_ = nullptr;
    size_t uploadStagingBytes_ = 0;
    size_t downloadStagingBytes_ = 0;

    std::unordered_map<DescriptorKey, VkDescriptorSet, DescriptorKeyHash>
        opsDescriptorCache_;
    std::unordered_map<DescriptorKey, VkDescriptorSet, DescriptorKeyHash>
        quantDescriptorCache_;
};

} // namespace Deep2

// RAWRXD_DEEP2_SPEC_FUSED_LMHEAD_001: accessor for the primary
// Deep2::VulkanCompute instance. Keep the declaration in the same namespace
// as the definition so consumers cannot accidentally bind a different ABI.
namespace Deep2 {
VulkanCompute& GetDeep2VulkanCompute();
}

// NOTE: there is deliberately NO "namespace CPUInference { using VulkanCompute
// = Deep2::VulkanCompute; }" alias here.
//
// An earlier version declared that alias, which collides with the engine's
// actual backend contract. Deep2Engine.cpp calls:
//   DispatchGEMV / DispatchGEMVQuant / GemvSuccess / GemvWeightHits /
//   GemvWeightUploads / InitializeSolo / SetPinResidentBudget
// on a CPUInference::VulkanCompute. Deep2::VulkanCompute declares none of
// those seven (it exposes differently-named DeviceBuf-based variants such as
// DispatchGemvQuant). Aliasing the names therefore made a Deep2 build either
// fail to compile or, worse, bind the engine to a class with a different
// method set - an ABI mismatch.
//
// The authoritative engine-facing contract is include/vulkan_compute_cpu_ns.hpp,
// which declares exactly the surface the engine uses. CPUInference::VulkanCompute
// is a SEPARATE class there and is realised as an adapter over this
// Deep2::VulkanCompute implementation, so the 6872-line device/kernel/shader
// code below is reused rather than duplicated.
