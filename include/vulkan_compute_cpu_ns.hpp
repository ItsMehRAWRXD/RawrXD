// ============================================================================
// vulkan_compute_cpu_ns.hpp — AUTHORITATIVE CPUInference::VulkanCompute contract
// ----------------------------------------------------------------------------
// ROOT CAUSE OF THE C2888 / "forward-declared but never defined" FAMILY:
//
//   The production Deep2 engine types its GPU backend as
//   CPUInference::VulkanCompute (Deep2Engine.h:436/437/720/721,
//   getVulkanComputeSlot(), vulkanDevices_).
//
//   That class was only ever FORWARD-DECARED:
//       src/deep2/K2GpuStreamCopy.hpp:8
//       src/deep2/MoEWeightProxy.hpp:17
//       src/deep2/NUGemv.hpp:7
//       src/deep2/NULiveConsumer.hpp:7
//       src/deep2/lavapath/DualStickStreamWindow.hpp:59
//       src/agentic_iterative_reasoning.h:9
//       src/gguf_loader_fixed.h:11
//       ... (namespace CPUInference { class VulkanCompute; })
//
//   No complete declaration ever existed, yet ~30 translation units define
//   its members (src/vulkan_fwd_*.cpp, src/vulkan_weight_*.cpp,
//   src/deep2/K2MLA_*.cpp, src/deep2/K2NativeMoEFfn_*.cpp, ...) and the engine
//   + every deep2_*_cert.cpp call them.
//
//   NOTE: the global ::VulkanCompute in THIS header's parent
//   (include/vulkan_compute.h) is a DIFFERENT C++ class with a different and
//   smaller method set (Initialize/DispatchMatMul/KV-cache/CPU scalar execs).
//   It is NOT interchangeable and must NOT be used to satisfy this contract.
//
// This header is the single authoritative declaration. Every declaration and
// out-of-class definition in the tree must match it exactly.
// ============================================================================

#pragma once

#include "vulkan_compute.h"    // Vk* types, VulkanDeviceInfo, ::VulkanCompute (device level)
// The GPU compute implementation that CPUInference::VulkanCompute adapts.
// Path-qualified so it cannot collide with the device-level vulkan_compute.h
// included on the line above -- an unqualified "vulkan_compute.h" here would
// bind to whichever comes first on the include path, which is the exact class
// identity bug this whole integration exists to remove.
#include "deep2/vulkan_compute.h"

#include <cstdint>
#include <cstddef>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace CPUInference {

class VulkanCompute {
public:
    // ---- Forward-arena device buffer ---------------------------------------
    // A device-local (or device-visible host) allocation used by the fused
    // forward arena, the pin cache and the MLA Q/KB/VB/KPE/OUT paths.
    struct DeviceBuf {
        VkBuffer       buffer = VK_NULL_HANDLE;
        VkDeviceMemory memory = VK_NULL_HANDLE;
        size_t         bytes  = 0;
    };

    VulkanCompute();
    ~VulkanCompute();

    // Check if Vulkan backend is initialized
    bool initialized() const noexcept { return initialized_; }

    // LIFE-02/06: non-owning access to the real Deep2::VulkanCompute backend that
    // owns the VkPhysicalDevice/VkDevice/VkQueue. Valid only while this wrapper
    // (and its backend_) is alive.
    Deep2::VulkanCompute* Backend() const noexcept { return backend_.get(); }

    // A-2: dedicated device-buffer ownership. Allocates a PRIVATE buffer that
    // does not alias the shared forward arena. ReleaseBuf destroys the
    // underlying allocation exactly once and invalidates the handle.
    DeviceBuf AllocBuf(size_t bytes) {
        if (!backend_ || bytes == 0) return DeviceBuf{};
        Deep2::VulkanCompute::DeviceBuf b = backend_->AllocDeviceBuffer(bytes);
        if (!b.buffer) return DeviceBuf{};
        return DeviceBuf{b.buffer, b.memory, static_cast<size_t>(b.size)};
    }
    void ReleaseBuf(DeviceBuf& b) {
        if (!backend_ || !b.buffer) { b = DeviceBuf{}; return; }
        Deep2::VulkanCompute::DeviceBuf bb{};
        bb.buffer = b.buffer;
        bb.memory = b.memory;
        bb.size = static_cast<VkDeviceSize>(b.bytes);
        backend_->ReleaseDeviceBuffer(bb);
        b = DeviceBuf{};  // invalidate -> no double destruction
    }

    // A2-02: move-only RAII ownership for a dedicated device buffer. Releases
    // on normal return, early return and exceptions. Non-copyable; a moved-from
    // handle is invalidated so destruction happens exactly once.
    class OwnedBuf {
    public:
        OwnedBuf() = default;
        OwnedBuf(const OwnedBuf&) = delete;
        OwnedBuf& operator=(const OwnedBuf&) = delete;
        OwnedBuf(OwnedBuf&& o) noexcept : owner_(o.owner_), buf_(o.buf_) {
            o.owner_ = nullptr; o.buf_ = DeviceBuf{};
        }
        OwnedBuf& operator=(OwnedBuf&& o) noexcept {
            if (this != &o) { reset(); owner_ = o.owner_; buf_ = o.buf_;
                o.owner_ = nullptr; o.buf_ = DeviceBuf{}; }
            return *this;
        }
        ~OwnedBuf() { reset(); }
        const DeviceBuf& get() const noexcept { return buf_; }
        DeviceBuf& get() noexcept { return buf_; }
        bool valid() const noexcept { return owner_ != nullptr && buf_.buffer != VK_NULL_HANDLE; }
        void reset() noexcept {
            if (owner_ && buf_.buffer) owner_->ReleaseBuf(buf_);
            buf_ = DeviceBuf{}; owner_ = nullptr;
        }
    private:
        OwnedBuf(VulkanCompute* owner, DeviceBuf b) : owner_(owner), buf_(b) {}
        VulkanCompute* owner_ = nullptr;
        DeviceBuf buf_{};
        friend class VulkanCompute;
    };

    // Allocate a dedicated buffer and wrap it in move-only RAII ownership.
    OwnedBuf MakeOwnedBuf(size_t bytes) {
        DeviceBuf b = AllocBuf(bytes);
        if (!b.buffer) return OwnedBuf{};
        return OwnedBuf{this, b};
    }

    VulkanCompute(const VulkanCompute&)            = delete;
    VulkanCompute& operator=(const VulkanCompute&) = delete;
    VulkanCompute(VulkanCompute&&)                 = delete;
    VulkanCompute& operator=(VulkanCompute&&)      = delete;

    // ---- Device lifecycle ---------------------------------------------------
    // Select one physical device by name substring ("Radeon RX 7800 XT", ...).
    // Returns false when no matching device or initialization fails; the engine
    // then treats the slot as absent and its host path takes over.
    bool InitializeSolo(const char* needle);

    // ---- GEMV dispatch -----------------------------------------------------
    // F32 window: output[r] = dot(weights[r][0..cols), input[0..cols).
    bool DispatchGEMV(const float* weights, const float* input, float* output,
                      uint32_t rows, uint32_t cols, uint64_t cacheKey);

    // Host-parameterized packed dispatch (identical math to DispatchGEMVPacked
    // but staging through the host activation buffers).
    bool DispatchGEMVPacked(const void* packed, size_t bytes,
                            const float* input, float* output,
                            uint32_t rows, uint32_t cols, uint64_t cacheKey);

    // Q6_K logits path: dedicated buffer; never truncated by the weight window.
    bool DispatchGEMVQ6kPacked(const void* packed, size_t bytes,
                              const float* input, float* output,
                              uint32_t rows, uint32_t cols);

    // Generic packed-quant dispatch. `type` is the GGML type enum value.
    // cacheKey identifies the caller's weight window so a dequantized copy can
    // stay resident across calls; pass 0 for a one-shot dispatch.
    bool DispatchGEMVQuant(int ggmlType, const void* packed, size_t bytes,
                           const float* input, float* output,
                           uint32_t rows, uint32_t cols, uint64_t cacheKey);
    bool DispatchGEMVQuantLmHeadArgmax(int ggmlType, const void* packed,
                                       size_t bytes, const float* input,
                                       uint32_t rows, uint32_t cols,
                                       uint64_t cacheKey, uint32_t& token,
                                       float& value);
    // D03-F F05-E1: numerical-summary greedy (max/index/min/nonfinite/valid).
    bool DispatchGEMVQuantLmHeadArgmaxSummary(int ggmlType, const void* packed,
                                              size_t bytes, const float* input,
                                              uint32_t rows, uint32_t cols,
                                              uint64_t cacheKey, uint32_t& token,
                                              float& value, float& minv,
                                              uint32_t& nfc, uint32_t& vcc);

    // Fused decode kernels.
    bool DispatchGEMVFusedQ4KT(const void* packed, size_t bytes,
                               const float* input, float* output,
                               uint32_t rows, uint32_t cols, uint64_t cacheKey);
    bool DispatchGEMVFusedQ8Kva(const void* packed, size_t bytes,
                               const float* input, float* output,
                               uint32_t rows, uint32_t cols, uint64_t cacheKey);

    // ---- Forward arena / fused batch ---------------------------------------
    bool EnsureForwardArena(uint32_t hidden, uint32_t inter, uint32_t nHeads,
                            uint32_t qCols, uint32_t kvDim, uint32_t maxSeq,
                            uint32_t nLayers);
    void ReleaseForwardArena();
    DeviceBuf& ArenaHidden();
    DeviceBuf& ArenaResidual();
    DeviceBuf& ArenaNormed();
    DeviceBuf& ArenaQ();
    DeviceBuf& ArenaK();
    DeviceBuf& ArenaV();
    DeviceBuf& ArenaAttn();
    DeviceBuf& ArenaAttnW();
    DeviceBuf& ArenaGate();
    DeviceBuf& ArenaUp();
    DeviceBuf& ArenaDown();
    DeviceBuf& ArenaFFNAct();
    DeviceBuf& ArenaFfnW();
    DeviceBuf& ArenaKCache();
    DeviceBuf& ArenaVCache();

    // ---- Host <-> device transfer -------------------------------------------
    bool UploadHidden(const float* host, uint32_t n);
    bool DownloadHidden(float* host, uint32_t n);
    bool UploadBuf(DeviceBuf& b, const float* host, uint32_t n);
    bool DownloadBuf(DeviceBuf& b, float* host, uint32_t n);
    bool UploadNormWeight(DeviceBuf& dst, const float* src, uint32_t n);
    // Resolve a dequantized F32 weight through the backend's resident cache.
    // Unlike UploadNormWeight this performs at most one transfer per logical
    // weight and returns the stable device-local buffer for fused dispatch.
    bool ResolveResidentF32(DeviceBuf& dst, const float* src,
                            uint64_t key, uint32_t n);
    bool CopyArenaHiddenTo(VulkanCompute& dst, uint32_t n);
    bool EnsureHostIo(size_t actIn, size_t actOut);

    // ---- Fused layer lifecycle ---------------------------------------------
    bool BeginFusedLayer();
    bool EndFusedLayer();
    bool FlushFusedRestart();
    bool FusedBarrier();

    // ---- Fused kernel dispatch ---------------------------------------------
    bool DispatchRmsNorm(DeviceBuf& in, DeviceBuf& w, DeviceBuf& out,
                         uint32_t n, float epsilon);
    bool ExecuteRMSNorm(float* data, uint32_t size, float epsilon);
    bool ExecuteSiLU(float* data, uint32_t size);
    bool DispatchResidualAdd(DeviceBuf& a, DeviceBuf& b, DeviceBuf& out,
                             uint32_t n);
    bool DispatchFillZero(DeviceBuf& out, uint32_t n);
    bool DispatchScaledAdd(DeviceBuf& accum, DeviceBuf& src, float scale,
                           uint32_t n);
    bool CopyVector(DeviceBuf& src, DeviceBuf& dst, uint32_t n);
     bool DispatchRope(DeviceBuf& q, DeviceBuf& k, uint32_t headDim,
                       uint32_t nHeads, uint32_t nope, uint32_t rope, float theta,
                       uint32_t convention = 0, uint32_t rotaryDim = 0);
    bool DispatchSwiGLU(DeviceBuf& gate, DeviceBuf& up, DeviceBuf& out,
                        uint32_t n);
    bool DispatchAttnDecode(DeviceBuf& q, DeviceBuf& kCache, DeviceBuf& vCache,
                            DeviceBuf& out, uint32_t seqLen, uint32_t headDim,
                            uint32_t nHeads, uint32_t kvHeads, float scale,
                            uint32_t layer);
    // CSPD experimental path (off by default; enable with DEEP2_CSPD=1).
    bool IsCspdEnabled() const;
    bool DispatchAttnDecodeSplitKV(DeviceBuf& q, DeviceBuf& kCache, DeviceBuf& vCache,
                                   DeviceBuf& out, uint32_t headDim,
                                   uint32_t nHeads, uint32_t kvHeads,
                                   uint32_t seqLen, float scale, uint32_t layer);
    bool AppendKV(DeviceBuf& kTok, DeviceBuf& vTok, uint32_t kvDim,
                  uint32_t pos, uint32_t nHeads);

    // ---- Fused command pool -------------------------------------------------
    bool EnsureFusedPool();
    void ReleaseFusedPool();
    bool SubmitFusedPool(VkCommandBuffer cmd, uint32_t idx);
    bool EnsureFusedAuxDs();
    VkDescriptorSet NextGemvDs();
    VkDescriptorSet NextSwigluDs();
    VkDescriptorSet NextSaxpyDs();
    bool RecordCompute(VkPipeline pipe, VkPipelineLayout layout,
                       VkDescriptorSet ds, const void* pc, uint32_t groupX,
                       uint32_t groupY);
    bool RecordCopy(VkBuffer src, VkBuffer dst, VkDeviceSize srcOff,
                    VkDeviceSize dstOff, VkDeviceSize size);
    bool SubmitOne(VkCommandBuffer cmd);
    bool CopyDeviceToDevice(VkBuffer src, VkBuffer dst, size_t size);
    bool DownloadDeviceLocal(VkBuffer src, void* dst, size_t size);

    // ---- Pipeline creation --------------------------------------------------
    bool CreateGemvPipe(const char* spvName, VkPipeline& pipe);
    bool SelectPackedPipe(int ggmlType, VkPipeline& pipe, uint64_t*& ops);
    bool EnsureQ2kPipeline();
    bool EnsureQ3kPipeline();
    bool EnsureQ4kPipeline();
    bool EnsureQ4kFusedPipeline();
    bool EnsureQ4kOprojPipeline();
    bool EnsureQ4kKvaPipeline();
    bool EnsureQ4kQkvSxPipeline(uint32_t rows, VkPipeline& out);
    bool EnsureQ5kPipeline();
    bool EnsureQ6kPipeline();
    bool EnsureQ8Pipeline();
    bool EnsureQ8KvaPipeline();
    bool EnsureQ8KvaSxPipeline(uint32_t rows, VkPipeline& out);
    bool ClimbQ8KvaOnce(VkBuffer wbuf, size_t bytes, size_t inB, size_t outB,
                        uint32_t rows, uint32_t cols, uint32_t nBlk,
                        uint32_t colsX, uint8_t mode, float* out,
                        uint64_t key, uint32_t& ops, uint64_t& done);
    bool ClimbQkvSharedXOnce(VkBuffer wbuf, size_t bytes, size_t inB,
                             size_t outB, uint32_t rows, uint32_t cols,
                             uint8_t mode, float* out, uint64_t key,
                             VkPipeline& pipe, uint32_t& ops, uint64_t& done);
    bool LoadComputePipeline(const char* spvName, uint32_t nBind,
                             uint32_t pcBytes, VkPipeline& pipe,
                             VkPipelineLayout& layout,
                             VkDescriptorSetLayout& dsLayout,
                             VkDescriptorPool& pool, VkDescriptorSet& ds);
    bool TuneFromDevice();

    // ---- GEMV device staging ------------------------------------------------
    bool EnsureGemvActDevice(size_t inBytes, size_t outBytes);
    DeviceBuf& GemvActIn();
    DeviceBuf& GemvActOut();
    VkBuffer   GemvHostInBuffer();
    VkBuffer   GemvHostOutBuffer();
    bool GemvHostWriteIn(const float* src, size_t bytes);
    bool GemvHostReadOut(float* dst, size_t bytes);
    void GemvReuseInputNext();
    void GemvFuseResidualNext(const float* residual);
    uint64_t GemvInputReuseHits() const;

    bool BindGemvStorage(VkBuffer wbuf, size_t wbytes, VkBuffer inb,
                         size_t inBytes, VkBuffer outb, size_t outBytes,
                         VkPipeline pipe, uint32_t nBlk, uint32_t rows,
                         uint32_t cols);
    bool BindGemvStoragePc(VkBuffer wbuf, size_t wbytes, VkBuffer inb,
                           size_t inBytes, VkBuffer outb, size_t outBytes,
                           VkPipeline pipe, const uint32_t* pc, uint32_t nBlk,
                           uint32_t rows);

    // Device-resident GEMV (arena operands).
    bool DispatchGemvDevice(const float* weights, uint64_t cacheKey,
                            DeviceBuf& in, DeviceBuf& out, uint32_t rows,
                            uint32_t cols);
    bool DispatchGemvPacked(const void* packed, size_t bytes, DeviceBuf& in,
                            DeviceBuf& out, uint32_t rows, uint32_t cols,
                            uint64_t cacheKey);
    bool DispatchGemvQuant(int ggmlType, const void* packed, size_t bytes,
                           DeviceBuf& in, DeviceBuf& out, uint32_t rows,
                           uint32_t cols, uint64_t cacheKey);
    // Accumulating packed GEMV (partial-row tiling). accum=0 overwrites the
    // (persistent) output; accum!=0 accumulates. colOffset is block-aligned.
    bool DispatchGEMVQuantAccum(int ggmlType, const void* packed, size_t bytes,
                                DeviceBuf& in, DeviceBuf& out, uint32_t rows,
                                uint32_t cols, uint32_t accum, uint32_t colOffset,
                                uint64_t cacheKey = 0);
    bool DispatchGemvQ6kPacked(const void* packed, size_t bytes, DeviceBuf& in,
                               DeviceBuf& out, uint32_t rows, uint32_t cols);
    // G07: zero-copy forwarder — dispatch against a device-resident reconstructed
    // lease looked up by tensor name (no host round-trip). Returns false only when
    // no lease is registered; a registered-but-failed GPU op also returns false
    // (caller must not re-dispatch after a partial/device-lost execution).
    bool TryGemvFromLease(const std::string& name, int ggmlType, DeviceBuf& in,
                          DeviceBuf& out, uint32_t rows, uint32_t cols);

    // G-stream: tiled variant — dispatch `tileRows` rows to output row `rowStart`.
    bool TryGemvTiledFromLease(const std::string& name, int ggmlType, DeviceBuf& in,
                               DeviceBuf& out, uint32_t rows, uint32_t cols,
                               uint32_t rowStart, uint32_t tileRows);

    // G-stream: release a named lease (completion-driven per-tile reclamation).
    void ReleaseLease(const std::string& name);

    // ---- Weight pin residency ----------------------------------------------
    bool EnsurePinnedPackedWeight(const void* packed, size_t bytes,
                                  uint32_t rows, uint32_t cols, VkBuffer& buf,
                                  uint64_t key);
    // Typed admission used by K2/MLA and MoE. The legacy entry point cannot
    // safely infer a quantization code from an opaque byte range.
    bool EnsurePinnedPackedWeightType(int ggmlType, const void* packed,
                                      size_t bytes, uint32_t rows,
                                      uint32_t cols, VkBuffer& buf,
                                      uint64_t key);
    bool EnsurePinnedF32(const float* data, uint32_t n, VkBuffer& buf,
                         uint64_t key);
    bool HasPinnedGemvWeight(uint64_t key, size_t bytes, uint32_t rows,
                             uint32_t cols) const;
    bool TouchPinnedGemvWeight(uint64_t key, size_t bytes, uint32_t rows,
                               uint32_t cols);
    void ReleaseWeightWindow();
    void ClearPinnedGemvWeights();
    void ResetWeightWindowLayerCursor();
    size_t WeightBudgetBytes() const;
    size_t WeightPinBudgetFloor() const;
    void SetPinResidentBudget(size_t bytes);
    void SetPinResidentBudgetAt(size_t bytes, const char* site);
    // MoE fused-graph ownership barrier. This is a real residency contract:
    // while held, the backend refuses resident-object eviction.
    void BeginMoePinHold();
    void EndMoePinHold();
    const char* PinBudgetOwnerSite() const;
    uint64_t PinBudgetShrinkBlocked() const;
    uint64_t WeightPinCacheCount() const;
    uint64_t WeightPinResidentBytes() const;
    uint64_t WeightPinClock() const;

    bool EnsureWeightWindow(size_t bytes, uint32_t nLayers, size_t maxBytes);
    bool ApplyWeightWindowPolicy(size_t hotBytes, size_t warmBytes,
                                 uint32_t nLayers, size_t maxResident);
    bool PrefetchWeight(const void* packed, size_t bytes, uint32_t& slot);
    bool WaitWeightUpload(uint32_t slot);
    bool WaitWeightCompute(uint32_t slot);
    bool FlushWeightComputes();
    bool SubmitGemvPrefetch(uint32_t slot, DeviceBuf& in, DeviceBuf& out,
                            uint32_t rows, uint32_t cols, size_t bytes,
                            int ggmlType);
    bool StreamWeightToSlot(const void* packed, size_t bytes, VkBuffer& buf);
    bool WantWeightStream();
    bool WeightPrefetchActive();
    bool WeightStreamActive();
    size_t DeviceLocalHeapBytes() const;

    // ---- Per-lane residency accounting (DualStick quota) --------------------
    uint64_t MoeReservedBytes() const;
    uint64_t MoeResidentBytes() const;
    uint64_t MlaResidentBytes() const;
    uint64_t MlaQuotaBytes() const;
    uint64_t GeneralResidentBytes() const;
    uint64_t GeneralQuotaBytes() const;

    // ---- Diagnostics telemetry ---------------------------------------------
    uint64_t GemvSuccess() const;
    // RAWRXD_GUARD_5: device-loss health + deterministic injection.
    bool DeviceIsLost() const;
    void InjectDeviceLostForTest(int code);
    // Actual vkQueueSubmit count from the backend. Distinct from GemvSuccess()
    // (successful GEMV dispatches) and from the H11 dispatch account.
    uint64_t QueueSubmitCount() const;
    uint64_t GemvWeightHits() const;
    uint64_t GemvWeightUploads() const;
    uint64_t WeightContentHits() const;
    uint64_t WeightPinEvicts() const;
    uint64_t WeightPinRejects() const;
    uint64_t LastD2hVk() const;
    const char* LastD2hPhase() const;

    // ---- MLA Q / KV buffers -------------------------------------------------
    bool EnsureMlaAttn(uint32_t nHeads, uint32_t qkDim, uint32_t vDim,
                       uint32_t nope, uint32_t rope, uint32_t maxSeq,
                       uint32_t nLayers);
    bool EnsureMlaQBytes(size_t need);
    bool DispatchAttnDecodeMLA(DeviceBuf& q, DeviceBuf& kb, DeviceBuf& vb,
                               DeviceBuf& kpe, DeviceBuf& out, uint32_t qkDim,
                               uint32_t vDim, uint32_t nope, uint32_t rope,
                               uint32_t nHeads, uint32_t pos, float theta,
                               float scale, float ropeScale, uint32_t layer);
    DeviceBuf& MlaQ();
    DeviceBuf& MlaKb();
    DeviceBuf& MlaVb();
    DeviceBuf& MlaKpe();
    DeviceBuf& MlaAttnOut();

    // ---- Device info --------------------------------------------------------
    const VulkanDeviceInfo& GetDeviceInfo() const;

    // ---- MoE Router and Expert FFN -------------------------------------------
    // Use the backend's GpuWeightView type for API compatibility
    using GpuWeightView = Deep2::GpuWeightView;

    // Router: logits = routerWeights * hiddenState, then softmax + top-k on host
    // Returns true on success, fills expertIds and weights with top-k results
    bool DispatchRouter(const GpuWeightView& routerWeights,
                        const float* hiddenState,
                        std::vector<int>& expertIds,
                        std::vector<float>& weights,
                        int topK);
    // Device-resident router input. The activation remains in the active
    // forward arena; only the compact router logits are read back for the
    // existing routing policy.
    bool DispatchRouterDevice(const GpuWeightView& routerWeights,
                              DeviceBuf& hiddenDevice,
                              std::vector<int>& expertIds,
                              std::vector<float>& weights,
                              int topK);

    // Canonical GPU top-k routing (device-resident). Router GEMV + top-k run
    // entirely on the device; only the compact [k] routing record (ids +
    // weights + meta) is read back -- the full router-logits tensor is never
    // downloaded. Routing math matches moe::Route exactly (softmax/sigmoid,
    // selection-only correction bias, group-limited routing, retained-expert
    // mask, top-k normalization, routed scaling). `bias` may be null.
    bool DispatchRouterTopKDevice(const GpuWeightView& routerWeights,
                                  DeviceBuf& hiddenDevice,
                                  int scoring, int nGroup, int topkGroup,
                                  bool normTopkProb, int retainedExperts,
                                  float routedScalingFactor,
                                  const float* bias, size_t biasLen,
                                  std::vector<int>& expertIds,
                                  std::vector<float>& weights,
                                  int topK);

    // Expert FFN: gate/up SwiGLU -> down projection on GPU
    // Returns true on successful GPU dispatch and download
    bool RunExpertFFN(const GpuWeightView& gate,
                      const GpuWeightView& up,
                      const GpuWeightView& down,
                      const float* input, float* output,
                      uint32_t hidden, uint32_t intermediate,
                      uint64_t epoch,
                      bool reluSquared = false,
                      bool siluOnly = false);
    bool RunExpertFFNDevice(const GpuWeightView& gate,
                            const GpuWeightView& up,
                            const GpuWeightView& down,
                            DeviceBuf& input,
                            DeviceBuf& output,
                            uint32_t hidden,
                            uint32_t intermediate,
                            bool reluSquared = false,
                            bool siluOnly = false);

private:
    // Host-side preparation of a quantized weight into a resident F32 window.
    // Returns nullptr when the layout is unsupported or the pin budget rejects
    // the entry — callers then return false so the engine uses its host path.
    const float* DequantPacked(int ggmlType, const void* packed, size_t bytes,
                               uint32_t rows, uint32_t cols, uint64_t cacheKey);

    // ---- Real backend -------------------------------------------------------
    // The genuine GPU compute implementation created by InitializeSolo().
    //
    // This is Deep2::VulkanCompute (src/deep2/vulkan_compute.h), NOT the
    // device-level ::VulkanCompute from include/vulkan_compute.h. That other
    // class's ExecuteMatMul is documented CPU fallback ("Naive CPU fallback
    // (O(m*k*n)) for benchmarking correctness") and its only real kernel is
    // ExecuteQuantDot, so a GEMV built on it performs no device work and
    // reports gpu_calls=0 -- which is exactly the "zero GPU calls /
    // PARITY_VERDICT=NOT_RUN" symptom in the parity probe. The Deep2
    // implementation ships the deep2_qgemv* / deep2_argmax / deep2_spec_* shader
    // family and the quantised dispatch, so it is the one that actually runs.
    std::unique_ptr<Deep2::VulkanCompute> backend_;
    bool initialized_ = false;
    VulkanDeviceInfo device_info_{};

    // ---- Pinned F32 weight windows (dequantized, resident) -------------------
    // Keyed by the caller's cacheKey (usually derived from the source pointer,
    // rows and cols) so the same logical weight resolves to one resident copy.
    std::unordered_map<uint64_t, std::vector<float>> pinned_f32_;
    size_t pin_budget_ = 0;
    std::string pin_site_;
    size_t resident_bytes_ = 0;
    uint64_t pin_evicts_ = 0;
    uint64_t pin_rejects_ = 0;
    uint64_t pin_shrink_blocked_ = 0;
    uint64_t content_hits_ = 0;
    uint64_t pin_clock_ = 0;
    struct PackedPinRecord {
        size_t bytes = 0;
        uint32_t rows = 0;
        uint32_t cols = 0;
        int ggml_type = 0;
    };
    std::unordered_map<uint64_t, PackedPinRecord> pinned_packed_;

    // ---- GEMV accounting (real counters) ------------------------------------
    uint64_t gemv_success_ = 0;
    uint64_t gemv_weight_hits_ = 0;
    uint64_t gemv_weight_uploads_ = 0;
    uint64_t gemv_in_reuse_hits_ = 0;
    bool     gemv_reuse_in_next_ = false;
    const float* gemv_residual_ = nullptr;

    // ---- Transfer diagnostics -------------------------------------------------
    uint64_t last_d2h_vk_ = 0;
    const char* last_d2h_phase_ = "unknown";
    bool     fwd_arena_ready_ = false;

    // ---- GEMV staging mirrors (ENGINE_RECOVERY) -------------------------------
    // GemvActIn()/GemvActOut() must return DeviceBuf&, but the device buffers
    // they alias live inside Deep2::VulkanCompute (whose DeviceBuf is a
    // different nested type). These two members hold the translated mirror so
    // the returned reference is stable and refers to this instance. They are
    // populated by EnsureGemvActDevice().
    DeviceBuf gemv_act_in_{};
    DeviceBuf gemv_act_out_{};
};

} // namespace CPUInference
