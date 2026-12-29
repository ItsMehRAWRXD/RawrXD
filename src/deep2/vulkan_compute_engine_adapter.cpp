// ============================================================================
// CPUInference::VulkanCompute -- the engine-facing GPU compute backend.
//
// This is an ADAPTER over Deep2::VulkanCompute, not a second implementation.
//
// Deep2Engine.h types its GPU slots as CPUInference::VulkanCompute, a class
// that was forward-declared in five headers and never completed, so every
// Deep2 translation unit that touched vulkanDevices_ failed with "use of
// undefined type" (C2027) and no Deep2 link can succeed without these members
// defined.
//
// The actual device, memory, pipeline, shader and quant-kernel work already
// exists and is implemented in Deep2::VulkanCompute
// (src/deep2/vulkan_compute.{h,cpp}, ~6900 lines, with the deep2_* shader
// family). Reimplementing it here would duplicate ~6900 lines and immediately
// drift, so this adapter forwards:
//
//   CPUInference::VulkanCompute   Deep2::VulkanCompute
//   ----------------------------  -------------------------------------------
//   InitializeSolo(needle)        initialize()  (+ device hint via env)
//   DispatchGEMV(...)             DispatchGemvDevice(...) via staged buffers
//   DispatchGEMVQuant(...)        DispatchGemvQuant(...)  via staged buffers
//   GemvSuccess()                 GemvSuccessCount()
//   GemvWeightUploads()           WeightUploadCount()
//   GemvWeightHits()              WeightHitCount()
//   SetPinResidentBudget(b)       ApplyWeightWindowPolicy(b, b, 0, b)
//   GetDeviceInfo()               physicalInfo(), translated to VulkanDeviceInfo
//
// Host-pointer vs DeviceBuf: the engine passes raw host pointers while the
// implementation is device-locality oriented, so the activation is staged
// through the arena buffers (UploadVector/DownloadVector). The packed weight
// pointer is forwarded unconverted, which is how the quant path consumes it.
//
// Failure semantics (per the contract in include/vulkan_compute_cpu_ns.hpp):
// every entry point returns false when no matching device exists, and
// Deep2Engine then takes its own host path. A false return here is a real
// dispatch outcome -- the documented hand-off signal -- not a stub. The
// counters are read from the implementation so they reflect kernel work that
// actually ran, never an incremented-on-call estimate.
// ============================================================================

#include "vulkan_compute_cpu_ns.hpp"
#include "vulkan_compute.h"

#include <cstdio>
#include <cstdlib>
#include <cctype>
#include <cmath>
#include <cstring>
#include <algorithm>
#include <string>
#include <vector>

namespace {

// Translate the implementation's device descriptor into the contract's
// VulkanDeviceInfo. They are different structs -- VulkanPhysicalInfo carries
// name/local-bytes/UUID, while the contract wants VkPhysicalDeviceProperties
// and VkPhysicalDeviceMemoryProperties -- so this is a real translation rather
// than a reinterpret_cast, which would also have silently produced a struct
// whose `supports_compute`/`device_name` fields meant something else.
void RefreshDeviceInfo(Deep2::VulkanCompute* impl, VulkanDeviceInfo& out) {
    out = VulkanDeviceInfo{};
    if (impl == nullptr) return;
    const Deep2::VulkanPhysicalInfo& p = impl->physicalInfo();

    out.device_name = p.name;
    out.vendor_id = p.vendorId;
    out.device_id = p.deviceId;
    out.supports_compute = p.compute;
    out.compute_queue_family = 0;

    out.properties = VkPhysicalDeviceProperties{};
    out.properties.vendorID = p.vendorId;
    out.properties.deviceID = p.deviceId;
    out.properties.apiVersion = p.apiVersion;
    out.properties.deviceType =
        p.discrete ? VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU
                   : VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU;

    out.memory_props = VkPhysicalDeviceMemoryProperties{};
}

// Publish the engine's device-name hint where the implementation's own
// selection path reads it. MSVC uses _putenv_s; keep the portable form too.
void SetDeviceHint(const std::string& value) {
    if (value.empty()) return;
#if defined(_MSC_VER)
    _putenv_s("RAWRXD_DEEP2_DEVICE", value.c_str());
#else
    setenv("RAWRXD_DEEP2_DEVICE", value.c_str(), 1);
#endif
}

bool ContainsInsensitive(const std::string& haystack,
                         const std::string& needle) {
    if (needle.empty()) return true;
    if (haystack.size() < needle.size()) return false;
    for (size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
        bool match = true;
        for (size_t j = 0; j < needle.size(); ++j) {
            const unsigned char a = static_cast<unsigned char>(haystack[i + j]);
            const unsigned char b = static_cast<unsigned char>(needle[j]);
            if (std::tolower(a) != std::tolower(b)) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

} // namespace

namespace CPUInference {

VulkanCompute::VulkanCompute()
    : backend_(new Deep2::VulkanCompute()),
      initialized_(false),
      pin_budget_(0),
      gemv_success_(0),
      gemv_weight_uploads_(0),
      gemv_weight_hits_(0) {}

VulkanCompute::~VulkanCompute() {
    backend_.reset();
}

bool VulkanCompute::InitializeSolo(const char* needle) {
    if (backend_ == nullptr) return false;

    uint32_t ordinal = 0;
    if (needle != nullptr && needle[0] != '\0') {
        const std::string hint(needle);
        SetDeviceHint(hint);

        // Deep2::VulkanCompute selects by physical ordinal.  The old adapter
        // only exported the name hint, so every slot silently opened ordinal
        // zero even when the layer plan requested another GPU.  Resolve the
        // plan's actual name against the same deduplicated Vulkan inventory
        // used by the backend, then construct the backend with that ordinal.
        const std::vector<Deep2::VulkanPhysicalInfo> devices =
            Deep2::VulkanCompute::EnumeratePhysicalDevices();
        bool found = false;
        for (uint32_t i = 0; i < devices.size(); ++i) {
            if (ContainsInsensitive(devices[i].name, hint)) {
                ordinal = i;
                found = true;
                break;
            }
        }
        if (!found) {
            initialized_ = false;
            return false;
        }
    }

    backend_.reset(new Deep2::VulkanCompute(ordinal));
    if (!backend_->initialize()) {
        // No matching device (or init failure). Leave the engine's host path in
        // charge -- this is the documented hand-off, and it is why the engine
        // tolerates an absent slot rather than treating it as an error.
        initialized_ = false;
        return false;
    }

    initialized_ = true;
    RefreshDeviceInfo(backend_.get(), device_info_);
    return true;
}

bool VulkanCompute::DispatchGEMV(const float* weights, const float* input,
                                 float* output, uint32_t rows, uint32_t cols,
                                 uint64_t cacheKey) {
    if (backend_ == nullptr) return false;
    // A caller that skipped InitializeSolo() can still reach a working device: initialise on
    // first dispatch rather than forcing every caller through the explicit init path.
    // If this fails there is genuinely no device, and the engine takes its host path.
    if (backend_ != nullptr && !initialized_) {
        if (backend_->initialize()) {
            initialized_ = true;
            RefreshDeviceInfo(backend_.get(), device_info_);
        }
    }
    if (weights == nullptr || input == nullptr || output == nullptr) return false;
    if (rows == 0 || cols == 0) return false;

    // Stage the host activation into the arena input buffer, dispatch, then
    // stage the result back out.
    Deep2::VulkanCompute::DeviceBuf& in = backend_->ArenaNormed();
    Deep2::VulkanCompute::DeviceBuf& out = backend_->ArenaResidual();

    if (in.size < static_cast<size_t>(cols) * sizeof(float) ||
        out.size < static_cast<size_t>(rows) * sizeof(float)) {
        // This is a compatibility API used by older host-pointer callers.
        // Once the production forward arena exists, resizing it here would
        // free/recreate the persistent K/V buffers and invalidate the active
        // token.  Fail closed so the caller can take its documented host path.
        if (backend_->ForwardArenaInitialized()) return false;
        // (hidden, intermediate, heads, kvHeads, headDim, maxSeq, layers, kvLayers)
        // GEMV output width is the matrix row count, not the activation
        // width.  Large projection tensors (for example Nemotron's
        // 17504x3136 SSM input) therefore need an arena sized for the
        // larger of rows and cols.  Growing only to cols makes Vulkan
        // reject an otherwise valid dispatch before vkCmdDispatch, which
        // was incorrectly reported as a generic GPU fallback.
        const uint32_t arenaWidth = rows > cols ? rows : cols;
        if (!backend_->EnsureForwardArena(arenaWidth, arenaWidth, 1, 1, 1, 1, 1)) return false;
    }

    if (!backend_->UploadVector(in, input, cols)) return false;
    if (!backend_->DispatchGemvDevice(weights, cacheKey, in, out, rows, cols)) {
        return false;
    }
    if (!backend_->DownloadVector(out, output, rows)) return false;

    // Read the implementation's counters; they reflect kernels that ran.
    gemv_success_ = static_cast<uint64_t>(backend_->GemvSuccessCount());
    gemv_weight_uploads_ = static_cast<uint64_t>(backend_->WeightUploadCount());
    gemv_weight_hits_ = static_cast<uint64_t>(backend_->WeightHitCount());
    return true;
}

bool VulkanCompute::DispatchGEMVQuant(int ggmlType, const void* packed,
                                      size_t bytes, const float* input,
                                      float* output, uint32_t rows,
                                      uint32_t cols, uint64_t cacheKey) {
    if (backend_ == nullptr) return false;
    // A caller that skipped InitializeSolo() can still reach a working device: initialise on
    // first dispatch rather than forcing every caller through the explicit init path.
    // If this fails there is genuinely no device, and the engine takes its host path.
    if (backend_ != nullptr && !initialized_) {
        if (backend_->initialize()) {
            initialized_ = true;
            RefreshDeviceInfo(backend_.get(), device_info_);
        }
    }
    if (packed == nullptr || input == nullptr || output == nullptr) return false;
    if (rows == 0 || cols == 0) return false;

    Deep2::VulkanCompute::DeviceBuf& in = backend_->ArenaNormed();
    Deep2::VulkanCompute::DeviceBuf& out = backend_->ArenaResidual();

    if (in.size < static_cast<size_t>(cols) * sizeof(float) ||
        out.size < static_cast<size_t>(rows) * sizeof(float)) {
        if (!backend_->ForwardArenaInitialized()) {
            const uint32_t arenaWidth = rows > cols ? rows : cols;
            if (!backend_->EnsureForwardArena(arenaWidth, arenaWidth, 1, 1, 1, 1, 1)) return false;
        } else if (in.size < static_cast<size_t>(cols) * sizeof(float)) {
            // Live arena whose input width it cannot hold (e.g. attn_output
            // cols=2*hidden): dispatch through a dedicated large-input buffer
            // sized to the actual geometry instead of failing.
            if (!backend_->DispatchGemvQuantLargeInput(ggmlType, packed, bytes,
                                                       input, rows, cols, cacheKey, output))
                return false;
            gemv_success_ = static_cast<uint64_t>(backend_->GemvSuccessCount());
            gemv_weight_uploads_ = static_cast<uint64_t>(backend_->WeightUploadCount());
            gemv_weight_hits_ = static_cast<uint64_t>(backend_->WeightHitCount());
            return true;
        }
        // else: live arena, output too small (e.g. vocab LM head, rows > arena).
        // Fall through to the dedicated large-output path below.
    }

    if (!backend_->UploadVector(in, input, cols)) return false;
    // One-shot Q8 arithmetic isolation: prove the activation upload is
    // identical before attributing a mismatch to the shader or reduction.
    // This is deliberately opt-in and never adds a readback to production.
    if (ggmlType == 8) {
        static bool s_q8InputChecked = false;
        const char* e = std::getenv("RAWRXD_GPU_Q8_INPUT_READBACK");
        if (!s_q8InputChecked && e && e[0] == '1' && e[1] == '\0') {
            s_q8InputChecked = true;
            std::vector<float> back(cols, 0.0f);
            const bool ok = backend_->DownloadVector(in, back.data(), cols);
            size_t mismatch = 0;
            float maxAbs = 0.0f;
            for (uint32_t i = 0; i < cols; ++i) {
                const float d = std::fabs(back[i] - input[i]);
                maxAbs = std::max(maxAbs, d);
                if (d != 0.0f) ++mismatch;
            }
            std::fprintf(stderr,
                         "[GPU_Q8_INPUT_READBACK] dl=%d cols=%u mismatch=%zu maxAbs=%.9g input0=%.9g gpu0=%.9g\n",
                         ok ? 1 : 0, cols, mismatch, maxAbs,
                         cols ? input[0] : 0.0f, cols ? back[0] : 0.0f);
            std::fflush(stderr);
        }
    }
    // Diagnostic (RAWRXD_LMHEAD_INPUT_CHECK=1): compare the GPU-resident input
    // vector (ArenaNormed) against the host post-norm vector, at the lm_head.
    // Distinguishes a broken upload/staging/sync from GEMV arithmetic.
    {
        static const bool s_diag = [] {
            const char* e = std::getenv("RAWRXD_LMHEAD_INPUT_CHECK");
            return e && e[0] == '1' && e[1] == '\0';
        }();
        if (s_diag && rows > 65535u) {
            std::vector<float> hostback(static_cast<size_t>(cols), 0.0f);
            if (backend_->DownloadVector(in, hostback.data(), cols)) {
                size_t mismatch = 0;
                float maxabs = 0.0f;
                for (uint32_t i = 0; i < cols; ++i) {
                    const float d = std::fabs(hostback[i] - input[i]);
                    if (d > maxabs) maxabs = d;
                    if (hostback[i] != input[i]) ++mismatch;
                }
                std::fprintf(stderr,
                    "[LMHEAD_INPUT_CHECK] cols=%u mismatch=%zu maxabs=%.6g "
                    "host0..2=%.4e %.4e %.4e gpu0..2=%.4e %.4e %.4e\n",
                    cols, mismatch, maxabs,
                    input[0], input[1], input[2],
                    hostback[0], hostback[1], hostback[2]);
                std::fflush(stderr);
            }
        }
    }
    // Preserve the engine's stable tensor identity through the backend.  A
    // shard-residency pointer may be recycled after eviction; caching by that
    // pointer alone can reuse a different tensor's packed weights.
    // A projection wider than the live residual arena (vocab LM head) uses a
    // dedicated output buffer so it dispatches natively instead of failing.
    if (out.size < static_cast<size_t>(rows) * sizeof(float)) {
        if (!backend_->DispatchGemvQuantLmHead(ggmlType, packed, bytes, in,
                                               rows, cols, cacheKey, output))
            return false;
        gemv_success_ = static_cast<uint64_t>(backend_->GemvSuccessCount());
        gemv_weight_uploads_ = static_cast<uint64_t>(backend_->WeightUploadCount());
        gemv_weight_hits_ = static_cast<uint64_t>(backend_->WeightHitCount());
        return true;
    }
    if (!backend_->DispatchGemvQuant(ggmlType, packed, bytes, in, out, rows, cols, cacheKey)) {
        return false;
    }
    if (!backend_->DownloadVector(out, output, rows)) return false;

    gemv_success_ = static_cast<uint64_t>(backend_->GemvSuccessCount());
    gemv_weight_uploads_ = static_cast<uint64_t>(backend_->WeightUploadCount());
    gemv_weight_hits_ = static_cast<uint64_t>(backend_->WeightHitCount());
    return true;
}

bool VulkanCompute::DispatchGEMVQuantAccum(
    int ggmlType, const void* packed, size_t bytes, DeviceBuf& in,
    DeviceBuf& out, uint32_t rows, uint32_t cols, uint32_t accum,
    uint32_t colOffset, uint64_t cacheKey) {
    if (!backend_ || !packed || !in.buffer || !out.buffer ||
        rows == 0 || cols == 0) return false;
    Deep2::VulkanCompute::DeviceBuf backendIn{
        in.buffer, in.memory, in.bytes, 0, 0};
    Deep2::VulkanCompute::DeviceBuf backendOut{
        out.buffer, out.memory, out.bytes, 0, 0};
    const bool ok = backend_->DispatchGemvQuantAccum(
        ggmlType, packed, bytes, backendIn, backendOut, rows, cols,
        accum, colOffset, cacheKey);
    if (ok) {
        gemv_success_ = static_cast<uint64_t>(backend_->GemvSuccessCount());
        gemv_weight_uploads_ = static_cast<uint64_t>(backend_->WeightUploadCount());
        gemv_weight_hits_ = static_cast<uint64_t>(backend_->WeightHitCount());
    }
    return ok;
}

bool VulkanCompute::DispatchGEMVQuantLmHeadArgmax(
    int ggmlType, const void* packed, size_t bytes, const float* input,
    uint32_t rows, uint32_t cols, uint64_t cacheKey, uint32_t& token,
    float& value) {
    token = 0;
    value = -FLT_MAX;
    if (!backend_ || !packed || !input || rows == 0 || cols == 0) return false;
    if (!initialized_ && backend_->initialize()) {
        initialized_ = true;
        RefreshDeviceInfo(backend_.get(), device_info_);
    }
    if (!initialized_) return false;
    auto& in = backend_->ArenaNormed();
    const size_t inBytes = static_cast<size_t>(cols) * sizeof(float);
    if (in.size < inBytes) {
        if (backend_->ForwardArenaInitialized()) return false;
        const uint32_t width = rows > cols ? rows : cols;
        if (!backend_->EnsureForwardArena(width, width, 1, 1, 1, 1, 1)) return false;
    }
    if (!backend_->UploadVector(in, input, cols)) return false;
    if (!backend_->DispatchGemvQuantLmHeadArgmax(ggmlType, packed, bytes, in,
                                                  rows, cols, cacheKey,
                                                  token, value))
        return false;
    gemv_success_ = static_cast<uint64_t>(backend_->GemvSuccessCount());
    gemv_weight_uploads_ = static_cast<uint64_t>(backend_->WeightUploadCount());
    gemv_weight_hits_ = static_cast<uint64_t>(backend_->WeightHitCount());
    return true;
}

// D03-F F05-E1: forward to the backend numerical-summary dispatch.
bool VulkanCompute::DispatchGEMVQuantLmHeadArgmaxSummary(
    int ggmlType, const void* packed, size_t bytes, const float* input,
    uint32_t rows, uint32_t cols, uint64_t cacheKey, uint32_t& token,
    float& value, float& minv, uint32_t& nfc, uint32_t& vcc) {
    token = 0xFFFFFFFFu;
    value = -FLT_MAX;
    minv = FLT_MAX;
    nfc = 0u;
    vcc = 0u;
    if (!backend_ || !packed || !input || rows == 0 || cols == 0) return false;
    if (!initialized_ && backend_->initialize()) {
        initialized_ = true;
        RefreshDeviceInfo(backend_.get(), device_info_);
    }
    if (!initialized_) return false;
    auto& in = backend_->ArenaNormed();
    const size_t inBytes = static_cast<size_t>(cols) * sizeof(float);
    if (in.size < inBytes) {
        if (backend_->ForwardArenaInitialized()) return false;
        const uint32_t width = rows > cols ? rows : cols;
        if (!backend_->EnsureForwardArena(width, width, 1, 1, 1, 1, 1)) return false;
    }
    if (!backend_->UploadVector(in, input, cols)) return false;
    return backend_->DispatchGemvQuantLmHeadArgmaxSummary(
        ggmlType, packed, bytes, in, rows, cols, cacheKey, token, value, minv, nfc, vcc);
}

uint64_t VulkanCompute::GemvSuccess() const {
    if (gemv_success_ != 0) return gemv_success_;
    return backend_ != nullptr ? static_cast<uint64_t>(backend_->GemvSuccessCount()) : 0;
}

uint64_t VulkanCompute::GemvWeightUploads() const {
    if (gemv_weight_uploads_ != 0) return gemv_weight_uploads_;
    return backend_ != nullptr ? static_cast<uint64_t>(backend_->WeightUploadCount()) : 0;
}

uint64_t VulkanCompute::QueueSubmitCount() const {
    return backend_ != nullptr ? static_cast<uint64_t>(backend_->QueueSubmitCount()) : 0;
}

// RAWRXD_GUARD_5: device-loss health + deterministic injection forwarding.
bool VulkanCompute::DeviceIsLost() const {
    return backend_ != nullptr && backend_->DeviceIsLost();
}

void VulkanCompute::InjectDeviceLostForTest(int code) {
    if (backend_ != nullptr) backend_->InjectDeviceLostForTest(code);
}

uint64_t VulkanCompute::GemvWeightHits() const {
    if (gemv_weight_hits_ != 0) return gemv_weight_hits_;
    return backend_ != nullptr ? static_cast<uint64_t>(backend_->WeightHitCount()) : 0;
}

const VulkanDeviceInfo& VulkanCompute::GetDeviceInfo() const {
    // Valid-but-empty before InitializeSolo() so a pre-init caller still gets
    // a well-formed reference rather than a dangling one.
    return device_info_;
}

void VulkanCompute::SetPinResidentBudget(size_t bytes) {
    pin_budget_ = bytes;
    if (backend_ == nullptr) return;
    // Apply the budget through the weight-window policy so it actually
    // constrains resident pinning rather than becoming a stored-but-unused
    // number. (maxWeightBytes, budgetBytes, slotOverride, arenaBytes)
    backend_->ApplyWeightWindowPolicy(bytes, bytes, 0, bytes);
}

void VulkanCompute::BeginMoePinHold() {
    if (backend_ != nullptr) backend_->BeginMoePinHold();
}

void VulkanCompute::EndMoePinHold() {
    if (backend_ != nullptr) backend_->EndMoePinHold();
}

void VulkanCompute::ClearPinnedGemvWeights() {
    if (backend_ != nullptr) backend_->UnpinAllWeights();
    pinned_packed_.clear();
    pinned_f32_.clear();
    resident_bytes_ = 0;
}

bool VulkanCompute::DispatchRouter(const GpuWeightView& routerWeights,
                                   const float* hiddenState,
                                   std::vector<int>& expertIds,
                                   std::vector<float>& weights,
                                   int topK)
{
    if (std::getenv("DEEP2_GPU_FORWARD_TRACE")) {
        std::fprintf(stderr, "[MOE_ROUTER_ADAPTER] init=%d backend=%d valid=%d type=%d rows=%u cols=%u bytes=%zu\n",
                     initialized_ ? 1 : 0, backend_ ? 1 : 0,
                     routerWeights.valid() ? 1 : 0, routerWeights.type,
                     routerWeights.rows, routerWeights.cols, routerWeights.bytes);
        std::fflush(stderr);
    }
    if (!initialized_ || backend_ == nullptr || !routerWeights.valid()) {
        return false;
    }
    return backend_->DispatchRouter(routerWeights, hiddenState, expertIds, weights, topK);
}

bool VulkanCompute::RunExpertFFN(const GpuWeightView& gate,
                                 const GpuWeightView& up,
                                 const GpuWeightView& down,
                                 const float* input, float* output,
                                 uint32_t hidden, uint32_t intermediate,
                                 uint64_t epoch,
                                 bool reluSquared,
                                 bool siluOnly)
{
    if (!initialized_ || backend_ == nullptr ||
        !gate.valid() || !up.valid() || !down.valid()) {
        return false;
    }
    return backend_->RunExpertFFN(gate, up, down, input, output, hidden,
                                  intermediate, epoch, reluSquared, siluOnly);
}

bool VulkanCompute::DispatchAttnDecodeMLA(DeviceBuf& q, DeviceBuf& kb, DeviceBuf& vb,
                                         DeviceBuf& kpe, DeviceBuf& out,
                                         uint32_t qkDim, uint32_t vDim, uint32_t nope, uint32_t rope,
                                         uint32_t nHeads, uint32_t pos, float theta,
                                         float scale, float ropeScale, uint32_t layer)
{
    if (!initialized_ || backend_ == nullptr) {
        return false;
    }
    // Convert adapter DeviceBuf to backend DeviceBuf
    Deep2::VulkanCompute::DeviceBuf b_q{q.buffer, q.memory, q.bytes, 0, 0};
    Deep2::VulkanCompute::DeviceBuf b_kb{kb.buffer, kb.memory, kb.bytes, 0, 0};
    Deep2::VulkanCompute::DeviceBuf b_vb{vb.buffer, vb.memory, vb.bytes, 0, 0};
    Deep2::VulkanCompute::DeviceBuf b_kpe{kpe.buffer, kpe.memory, kpe.bytes, 0, 0};
    Deep2::VulkanCompute::DeviceBuf b_out{out.buffer, out.memory, out.bytes, 0, 0};
    
    return backend_->DispatchAttnDecodeMLA(b_q, b_kb, b_vb, b_kpe, b_out,
                                           qkDim, vDim, nope, rope,
                                           nHeads, pos, theta,
                                           scale, ropeScale, layer);
}

bool VulkanCompute::EnsureMlaAttn(uint32_t nHeads, uint32_t qkDim, uint32_t vDim,
                                 uint32_t nope, uint32_t rope, uint32_t maxSeq,
                                 uint32_t nLayers)
{
    if (!initialized_ || backend_ == nullptr) {
        return false;
    }
    return backend_->EnsureMlaAttn(nHeads, qkDim, vDim, nope, rope, maxSeq, nLayers);
}

} // namespace CPUInference
