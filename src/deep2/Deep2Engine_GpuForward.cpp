// Deep2Engine_GpuForward.cpp
//
// Canonical resident forward path for the CPUInference::VulkanCompute
// adapter.  This file intentionally does not import the historical ~dev
// implementation: that implementation targets a different Vulkan ABI and
// different arena/cache contracts.  The path below uses only the interfaces
// owned by the canonical F: tree and returns false when the model topology or
// quantization is not supported by the active device kernels.  The caller may
// then use the existing, independently implemented host path.

#include "Deep2Engine.h"
#include "Deep2GpuForward.hpp"
#include "Deep2MultiGpuLayerPlan.hpp"
#include "GpuTransferCounters.hpp"
#include "QuantKernelRegistry.hpp"
#include "generic_vulkan_matmul.hpp"
#include "MoEWeightsLoader.hpp"
#include "ReapPhysicalBank.hpp"
#include "layer_snapshot.hpp"
#include "vwa/PackagePhysicalBackend.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <string>
#include <unordered_map>
#include <vector>

namespace Deep2 {
namespace {

using Gpu = CPUInference::VulkanCompute;
using DeviceBuf = Gpu::DeviceBuf;

// NCRO hot-path logging gate. This is evaluated at the top of every
// forwardGpuContiguousRange() call (i.e. once per generated token) and on every
// reject path, so it must not perform an OS query per call. The environment is
// process-lifetime immutable, so the getenv() result is cached in a function-local
// static (thread-safe one-time init, C++11 magic statics): after the first call
// the gate is a single atomic-guard load with NO getenv / allocation / syscall.
// This mirrors the other cached env reads in this file (s_probeLayer0, unfused,
// s_snapLayers) and removes the last per-token getenv from the GPU forward path.
bool gpuForwardTraceEnabled() noexcept {
    static const bool enabled = [] {
        const char* value = std::getenv("DEEP2_GPU_FORWARD_TRACE");
        return value && value[0] == '1';
    }();
    return enabled;
}

void gpuForwardTrace(const char* message) noexcept {
    if (gpuForwardTraceEnabled()) {
        // 084: monotonic millisecond timestamp so the per-stage markers yield an
        // actual wall-clock breakdown (the inter-stage delta is the real cost).
        static const auto t0 = std::chrono::steady_clock::now();
        const long long ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0).count();
        std::fprintf(stderr, "[GPU_FORWARD_TRACE][t=%lldms] %s\n", ms, message);
        std::fflush(stderr);
    }
}

uint64_t weightKey(const WeightTensor& wt) noexcept {
    uint64_t h = 14695981039346656037ull;
    for (unsigned char c : wt.name) {
        h ^= c;
        h *= 1099511628211ull;
    }
    h ^= static_cast<uint64_t>(wt.rows) +
         (static_cast<uint64_t>(wt.cols) << 21) +
         (static_cast<uint64_t>(static_cast<uint32_t>(wt.type)) << 42);
    // Provider-backed and tiled tensors reuse bounded staging addresses. The
    // logical byte location and extent are therefore part of identity; the
    // host pointer alone is not stable and can alias tile 0 for every later
    // tile, causing a stale Vulkan weight buffer to be reused.
    h ^= wt.fileOffset + (wt.sizeBytes * 0x9e3779b97f4a7c15ull);
    // Provider-backed tensors are reconstructed into recycled bounded
    // staging buffers. Including that transient pointer defeats the backend's
    // immutable weight cache on every decode step. Named logical tensors have
    // stable identity above; retain pointer identity only for anonymous
    // resident buffers that have no other source identity.
    if (wt.name.empty() && !wt.hasLogicalBacking())
        h ^= static_cast<uint64_t>(reinterpret_cast<uintptr_t>(wt.data));
    return h ? h : 1ull;
}

bool gpuPackedType(int type) noexcept {
    // These are the quantization IDs accepted by the canonical device
    // adapter's resident DispatchGemvQuant implementation.
    //
    // Keep this set in lockstep with VulkanCompute::SelectPackedPipe
    // (src/vulkan_fwd_quant_pipe.cpp). The validator was previously missing
    // Q3_K (11) and Q5_K (13) even though SelectPackedPipe has had
    // gemv_q3k.spv and gemv_q5k.spv pipelines for both: every layer using
    // them was rejected before dispatch, silently forcing the whole model
    // onto the host reference path (measured 0.16 tok/s on an R9700 for a
    // 1B model, with every DEEP2_GPU_FORWARD_* counter left at zero).
    //
    // Q4_0 (2) is supported. The linked quant path is NOT SelectPackedPipe
    // (src/vulkan_fwd_quant_pipe.cpp produces no object file in any build);
    // type 2 is decoded by src/deep2/shaders/deep2_qgemv.comp via
    // Deep2::VulkanCompute::dispatchQuant, reached through
    // DispatchGemvQuant's type gate in src/deep2/vulkan_compute.cpp.
    return type == static_cast<int>(GGMLType::GGML_TYPE_Q8_0) ||
           type == static_cast<int>(GGMLType::GGML_TYPE_Q5_0) ||
           type == static_cast<int>(GGMLType::GGML_TYPE_Q5_1) ||
           type == static_cast<int>(GGMLType::GGML_TYPE_Q2_K) ||
           type == static_cast<int>(GGMLType::GGML_TYPE_Q3_K) ||
           type == static_cast<int>(GGMLType::GGML_TYPE_Q4_K) ||
           type == static_cast<int>(GGMLType::GGML_TYPE_Q5_K) ||
           type == static_cast<int>(GGMLType::GGML_TYPE_Q6_K) ||
           type == static_cast<int>(GGMLType::GGML_TYPE_Q4_0);
}

bool usableWeight(const WeightTensor& wt) noexcept {
    return (wt.data != nullptr || wt.hasLogicalBacking()) && wt.rows != 0 && wt.cols != 0 &&
           wt.sizeBytes != 0 && wt.rows <= UINT32_MAX && wt.cols <= UINT32_MAX;
}

const WeightTensor& mixerNormWeight(const LayerWeights& lw) noexcept {
    return lw.ffnNorm.hasLogicalBacking() ? lw.ffnNorm : lw.attnPostNorm;
}

const float* ensureF32(
    const WeightTensor& wt,
    std::unordered_map<std::string, std::vector<float>>& cache) {
    if (!usableWeight(wt)) return nullptr;
    if (wt.type == static_cast<int>(GGMLType::GGML_TYPE_F32))
        return static_cast<const float*>(wt.data);

    std::string key = wt.name;
    if (key.empty())
        key = "@" + std::to_string(reinterpret_cast<uintptr_t>(wt.data));

    auto cached = cache.find(key);
    if (cached != cache.end()) return cached->second.data();

    auto dequant = QuantKernelRegistry::Instance().GetDequant(wt.type);
    if (!dequant) return nullptr;
    if (wt.rows > std::numeric_limits<size_t>::max() / wt.cols)
        return nullptr;
    const size_t elements = wt.rows * wt.cols;
    if (elements > std::numeric_limits<size_t>::max() / sizeof(float))
        return nullptr;

    std::vector<float> decoded(elements);
    dequant(static_cast<const uint8_t*>(wt.data), decoded.data(), elements);
    auto inserted = cache.emplace(std::move(key), std::move(decoded));
    return inserted.first->second.data();
}

bool denseLayerReady(const LayerWeights& lw) noexcept {
    const WeightTensor& wo = lw.wo.hasLogicalBacking() ? lw.wo : lw.attnO;
    return usableWeight(lw.attnNorm) && usableWeight(lw.wq) &&
           usableWeight(lw.wk) && usableWeight(lw.wv) && usableWeight(wo) &&
           usableWeight(mixerNormWeight(lw)) && usableWeight(lw.wGate) &&
           usableWeight(lw.wUp) && usableWeight(lw.wDown);
}

// MLA layers are identified from the loaded tensors, not from a propagated
// flag: the raw GGUF load path does not set LayerWeights::useMLA, so relying on
// it rejects every MLA layer as "missing weights". MLA has no separate wk/wv
// projections; K and V are produced from attnKV_a_mqa (kv_lora_rank + k_pe)
// followed by the fused attnK_b (K_nope for every head, then V for every head).
bool layerIsMla(const LayerWeights& lw) noexcept {
    return usableWeight(lw.attnKV_a_mqa) &&
           usableWeight(lw.attnK_b) &&
           !usableWeight(lw.wk) && !usableWeight(lw.wv);
}

bool mlaLayerReady(const LayerWeights& lw, bool isMoe) noexcept {
    // The output projection may be stored in lw.wo (raw load) or lw.attnO
    // (mapped load); denseLayerReady resolves the same alias.
    const WeightTensor& wo = lw.wo.hasLogicalBacking() ? lw.wo : lw.attnO;
    // MoE layers carry no dense FFN tensors; their experts live in the proxy.
    const bool ffnReady = isMoe ? true
        : (usableWeight(lw.wGate) && usableWeight(lw.wUp) && usableWeight(lw.wDown));
    // Direct-Q MLA stores the full Q in wq; low-rank (compressed) MLA uses
    // attn_q_a -> norm -> attn_q_b and has no wq.  Accept whichever is present.
    const bool queryReady = usableWeight(lw.wq) ||
        (usableWeight(lw.attnQ_a) && usableWeight(lw.attnQ_b));
    return usableWeight(lw.attnNorm) && queryReady &&
           usableWeight(wo) &&
           usableWeight(mixerNormWeight(lw)) && ffnReady;
}

// The pure-MoE Vulkan graph is the production path when a Vulkan device is
// selected.  It records bounded router/expert submissions and remains
// transactionally rejectable: an explicit `RAWRXD_WHA_VULKAN_MOE=0` keeps the
// CPU WHA path for driver quarantine or controlled comparison.  This avoids
// making native MoE an accidental opt-in feature after its package-only path
// has been validated on the target device.
bool pureMoeVulkanOptIn() noexcept {
    static const bool enabled = [] {
        const char* v = std::getenv("RAWRXD_WHA_VULKAN_MOE");
        return !(v && v[0] == '0' && v[1] == '\0');
    }();
    return enabled;
}

bool supportedDenseWeight(const WeightTensor& wt) noexcept {
    if (!usableWeight(wt)) return false;
    if (wt.type == static_cast<int>(GGMLType::GGML_TYPE_F32) ||
        wt.type == static_cast<int>(GGMLType::GGML_TYPE_F16) ||
        wt.type == static_cast<int>(GGMLType::GGML_TYPE_BF16))
        return true;
    return gpuPackedType(wt.type);
}

// Z03-B recording policy.
//
// The BF16/MXFP4 host-mediated MatVec in the gemv lambda reads a DEVICE arena
// activation (e.g. ArenaNormed produced by DispatchRmsNorm) back to the host.
// That readback is only correct once the producer dispatch has been SUBMITTED
// and COMPLETED.  Inside a caller-owned fused command buffer the producer is
// still unsubmitted, so a separate readback command buffer cannot make it
// execute -- the read returns a stale/zero arena (Z03-B, the external-recording
// twin of Z03).  The recording policy is therefore derived from the ACTUAL
// selected projection implementation, not from the model architecture or the
// package extension: a layer whose projections resolve to the host-mediated
// BF16/MXFP4 path requires an owned completion boundary; a layer whose
// projections are entirely native device-resident keeps the existing fusion.
enum class LayerRecordingPolicy {
    NativeFused,
    OwnedHostConsumerBoundaries
};

bool weightHostMediated(const WeightTensor& wt) noexcept {
    if (!usableWeight(wt)) return false;
    return wt.type == static_cast<int>(GGMLType::GGML_TYPE_BF16) ||
           wt.type == static_cast<int>(GGMLType::GGML_TYPE_MXFP4);
}

// A layer requires an owned host-consumer boundary when ANY of its projections
// that flow through the gemv lambda resolves to the host-mediated BF16/MXFP4
// MatVec.  This mirrors exactly the types the gemv lambda diverts to the host
// (see the BF16/MXFP4 branch in forwardLayerGpuResident); a BF16 tensor that
// gains a native device-resident implementation would drop out of this set.
bool layerRequiresHostConsumerBoundary(const LayerWeights& lw) noexcept {
    const WeightTensor& wo = lw.wo.hasLogicalBacking() ? lw.wo : lw.attnO;
    return weightHostMediated(lw.wq) || weightHostMediated(lw.wk) ||
           weightHostMediated(lw.wv) || weightHostMediated(wo) ||
           weightHostMediated(lw.wGate) || weightHostMediated(lw.wUp) ||
           weightHostMediated(lw.wDown);
}

LayerRecordingPolicy selectRecordingPolicy(bool requiresHostConsumerBoundary) noexcept {
    return requiresHostConsumerBoundary
        ? LayerRecordingPolicy::OwnedHostConsumerBoundaries
        : LayerRecordingPolicy::NativeFused;
}

uint64_t configuredWeightBudget(const Gpu& gpu) noexcept {
    uint64_t budget = gpu.DeviceLocalHeapBytes();
    if (budget >= (1ull << 30))
        budget = (budget / 10ull) * 8ull;
    else
        budget = 512ull << 20;

    if (const char* env = std::getenv("DEEP2_WEIGHT_BUDGET_MIB")) {
        char* end = nullptr;
        const unsigned long long mib = std::strtoull(env, &end, 10);
        if (end != env && *end == '\0' && mib != 0 &&
            mib <= (std::numeric_limits<uint64_t>::max() >> 20))
            budget = static_cast<uint64_t>(mib) << 20;
    }
    return budget;
}

size_t weightBytes(const WeightTensor& wt) noexcept {
    if (!usableWeight(wt)) return 0;
    if (wt.type == static_cast<int>(GGMLType::GGML_TYPE_F32))
        return wt.rows * wt.cols * sizeof(float);
    return wt.sizeBytes;
}

} // namespace

bool Deep2Engine::ensureGpuForwardArena(unsigned slot) {
    Gpu* gpu = getVulkanComputeSlot(slot);
    if (!gpu || !vulkanInitialized_ || !vulkanEnabled_) return false;

    const uint32_t hidden = static_cast<uint32_t>(modelWeights.hiddenDim);
    const uint32_t heads = static_cast<uint32_t>(modelWeights.numHeads);
    const uint32_t kvHeads = static_cast<uint32_t>(
        modelWeights.numKVHeads ? modelWeights.numKVHeads : modelWeights.numHeads);
    const uint32_t headDim = static_cast<uint32_t>(modelWeights.headDim);
    const uint32_t kvDim = kvHeads * headDim;
    const uint32_t layers = static_cast<uint32_t>(modelWeights.numLayers);
    if (!hidden || !heads || !kvHeads || !headDim || !layers) return false;

    uint64_t intermediate = std::max<uint64_t>(modelWeights.intermediateDim,
                                                modelWeights.moeIntermediateDim);
    if (!intermediate) intermediate = static_cast<uint64_t>(hidden) * 4ull;
    if (intermediate > UINT32_MAX ||
        // CPUInference::VulkanCompute's compatibility signature is
        // (hidden, inter, heads, qCols, kvDim).  Its adapter maps qCols to
        // backend headDim and kvDim to backend kvHeads; pass those semantic
        // values explicitly rather than the final flattened KV width.
        !gpu->EnsureForwardArena(hidden, static_cast<uint32_t>(intermediate),
                                 heads, headDim, kvHeads,
                                 static_cast<uint32_t>(config.maxSeqLen ?
                                     config.maxSeqLen : 128), layers))
        return false;

    size_t largest = 0;
    for (const LayerWeights& lw : modelWeights.layers) {
        largest = std::max(largest, weightBytes(lw.wq));
        largest = std::max(largest, weightBytes(lw.wk));
        largest = std::max(largest, weightBytes(lw.wv));
        largest = std::max(largest, weightBytes(lw.wo.hasLogicalBacking() ? lw.wo : lw.attnO));
        largest = std::max(largest, weightBytes(lw.wGate));
        largest = std::max(largest, weightBytes(lw.wUp));
        largest = std::max(largest, weightBytes(lw.wDown));
    }
    if (largest == 0) return false;

    const uint64_t budget64 = configuredWeightBudget(*gpu);
    if (budget64 > std::numeric_limits<size_t>::max()) return false;
    const size_t budget = static_cast<size_t>(budget64);
    // The adapter uses hotBytes/warmBytes as policy inputs and maxResident as
    // the hard admission ceiling.  No weight is considered resident merely
    // because this policy call succeeds; dispatch still validates each view.
    return gpu->ApplyWeightWindowPolicy(largest,
                                        std::min(largest, budget),
                                        layers, budget);
}

bool Deep2Engine::forwardLayerGpuResident(
    uint32_t layer, unsigned slot, bool uploadEntry, bool downloadExit,
    bool ownRecording) {
    (void)uploadEntry;
    (void)downloadExit;
    // Each early return reports a distinct step so a failure names the exact
    // call that rejected the layer instead of only the outer "device forward
    // failed" verdict.
    auto reject = [&](const char* step) -> bool {
        gpuForwardTrace(step);
        return false;
    };
    if (!vulkanInitialized_ || !vulkanEnabled_ ||
        layer >= modelWeights.layers.size())
        return reject("reject: layer gate (vulkan unavailable or layer out of range)");

    Gpu* gpu = getVulkanComputeSlot(slot);
    if (!gpu) return reject("reject: no gpu slot");
    // G07 defect 7: this slot is the actual consumer of any device-resident
    // tensor acquired below; the package assembler must target it. Explicit
    // request-scoped ownership (RAII) — restored on scope exit.
    const RequestDeviceScope devScope(slot);
    // Arena ownership belongs to the enclosing contiguous range (or the
    // multi-GPU slot owner), which calls ensureGpuForwardArena() once before
    // entering this layer loop. Re-entering arena initialization here can
    // invalidate the persistent hidden/KV buffers between adjacent layers and
    // turn a valid completed layer into an all-zero next-layer input.
    const LayerWeights& lw = modelWeights.layers[layer];
    const WeightTensor& wo = lw.wo.hasLogicalBacking() ? lw.wo : lw.attnO;
    auto stageLogical = [&](const WeightTensor& wt, std::vector<uint8_t>& storage) -> const void* {
        if (wt.data) return wt.data;
        if (!wt.deferredRom || !elasticResidency_ || wt.name.empty()) return nullptr;
        ElasticResidencyManager::RangeRequest req{};
        req.tensorName = wt.name;
        req.byteOffset = 0;
        req.byteLength = wt.sizeBytes;
        req.alignment = 4096;
        ElasticResidencyManager::RangeHandle lease{};
        const auto status = elasticResidency_->AcquireRange(req, lease);
        if (status != ElasticResidencyManager::AcquireStatus::Ready ||
            !lease.ready || !lease.cpuPtr) return nullptr;
        storage.resize(wt.sizeBytes);
        std::memcpy(storage.data(), lease.cpuPtr, wt.sizeBytes);
        if (gpuForwardTraceEnabled() && wt.name.find("blk.5.attn_") != std::string::npos) {
            uint32_t digest = 2166136261u;
            const size_t sample = (std::min)(wt.sizeBytes, static_cast<size_t>(256));
            for (size_t i = 0; i < sample; ++i) {
                digest ^= storage[i];
                digest *= 16777619u;
            }
            std::fprintf(stderr, "[GPU_WEIGHT_STAGE] name=%s type=%d bytes=%zu digest=%08x first=%02x %02x %02x %02x\n",
                         wt.name.c_str(), wt.type, wt.sizeBytes, digest,
                         sample > 0 ? storage[0] : 0, sample > 1 ? storage[1] : 0,
                         sample > 2 ? storage[2] : 0, sample > 3 ? storage[3] : 0);
            std::fflush(stderr);
        }
        elasticResidency_->ReleaseRange(lease.leaseId);
        return storage.data();
    };
    // BOT12 DL01: device-native staging. Acquires StorageDomain::Device, then
    // directly binds a single covering span or assembles fragmented spans into
    // one contiguous device lease, registering it by weight name so the existing
    // TryGemvFromLease consumers resolve it. No host memcpy / storage. Returns
    // the device lease (>=0) or -1 (strict-native fail closed).
    // MC17: stageLogicalDevice removed — the gemv lambda below (TryGemvFromLease
    // -> ReadDeviceSpans/ReadDevice -> RegisterLease) already implements the
    // native device acquisition/assembly/registration/GEMV path.

    // Nemotron-H SSM layers are a real fourth topology.  They do not expose
    // attention projections, so they must not enter the attention readiness
    // checks below.  The SSM core uses the canonical ggml Vulkan conv/scan
    // operators while retaining the existing Deep2 range-backed projections
    // and recurrent state ownership.
    const bool ssmOnlyLayer = lw.hasSSM && !usableWeight(lw.wq) &&
        lw.ssmIn.hasLogicalBacking() && lw.ssmOut.hasLogicalBacking() &&
        lw.ssmA.hasLogicalBacking() && lw.ssmD.hasLogicalBacking() &&
        lw.ssmConv1d.hasLogicalBacking() &&
        lw.ssmConv1dBias.hasLogicalBacking() &&
        lw.ssmDtBias.hasLogicalBacking() && lw.ssmNorm.hasLogicalBacking();
    if (ssmOnlyLayer) {
        const uint32_t hidden = static_cast<uint32_t>(modelWeights.hiddenDim);
        if (!ownRecording && !gpuForwardTraceEnabled()) {
            // The caller owns the fused recording in this mode; no special
            // action is required here.
        }
        std::vector<float> input(hidden, 0.0f), normed(hidden, 0.0f),
            ssmOutput(hidden, 0.0f);
        if (!gpu->DownloadBuf(gpu->ArenaHidden(), input.data(), hidden))
            return reject("reject: SSM input download failed");
        // RMSNormW is range-aware and therefore remains valid for a logical
        // deferred operand; this avoids manufacturing a permanent host
        // pointer merely to enter the GPU SSM lane.
        // Nemotron-H SSM-only blocks normalize the mixer input with the
        // dedicated ffn_norm, exactly as the canonical CPU forward path does.
        // attn_norm is only the fallback for older bindings that do not carry
        // a separate mixer norm.  Using attn_norm unconditionally changes the
        // recurrent input after the first token and breaks CPU/GPU decode
        // parity even when the initial token happens to match.
        const WeightTensor& ssmMixerNorm = lw.ffnNorm.hasLogicalBacking()
            ? lw.ffnNorm : lw.attnNorm;
        RMSNormW(ssmMixerNorm, input.data(), normed.data(), hidden,
                 modelWeights.normEps);
        if (gpuForwardTraceEnabled()) {
            double in2 = 0.0, norm2 = 0.0;
            for (uint32_t i = 0; i < hidden; ++i) {
                in2 += static_cast<double>(input[i]) * input[i];
                norm2 += static_cast<double>(normed[i]) * normed[i];
            }
            std::fprintf(stderr,
                "[GPU_SSM_INPUT] layer=0 in_l2=%.9e norm_l2=%.9e first=%.9e %.9e %.9e %.9e\n",
                std::sqrt(in2), std::sqrt(norm2), normed[0], normed[1], normed[2], normed[3]);
            std::fflush(stderr);
        }
        // computeSSM retains the production range leases and recurrent state;
        // with RAWRXD_WHA_VULKAN_SSM=1 its conv and selective scan stages are
        // dispatched through GenericVulkan rather than a host substitute.
        computeSSM(layer, normed.data(), ssmOutput.data());
        if (ownRecording && !gpu->BeginFusedLayer())
            return reject("reject: SSM output BeginFusedLayer failed");
        if (!gpu->UploadBuf(gpu->ArenaDown(), ssmOutput.data(), hidden) ||
            !gpu->DispatchResidualAdd(gpu->ArenaHidden(), gpu->ArenaDown(),
                                      gpu->ArenaHidden(), hidden)) {
            if (ownRecording) (void)gpu->EndFusedLayer();
            return reject("reject: SSM residual dispatch failed");
        }
        if (ownRecording && !gpu->EndFusedLayer())
            return reject("reject: SSM residual submit failed");
        if (gpuForwardTraceEnabled()) {
            {
                std::vector<float> boundary(hidden, 0.0f);
                const bool downloaded = gpu->DownloadHidden(boundary.data(), hidden);
                double sumsq = 0.0;
                size_t bad = 0;
                if (downloaded) {
                    for (float v : boundary) {
                        if (!std::isfinite(v)) ++bad;
                        else sumsq += static_cast<double>(v) * static_cast<double>(v);
                    }
                }
                std::fprintf(stderr,
                    "[GPU_SSM_BOUNDARY] layer=%u dl=%d bad=%zu norm=%.9e first=%.9e %.9e %.9e %.9e\n",
                    layer, downloaded ? 1 : 0, bad, std::sqrt(sumsq),
                    boundary[0], boundary[1], boundary[2], boundary[3]);
                std::fflush(stderr);
            }
        }
        ++gpuFwd_.rmsNormOps;
        ++gpuFwd_.ffnNormOps;
        ++gpuFwd_.ffnActOps;
        ++gpuFwd_.ffnResidualOps;
        ++gpuFwd_.forwardLayers;
        GpuTransfer_RecordFwdLayerExec(1);
        if (gpuForwardTraceEnabled()) {
            std::fprintf(stderr, "[GPU_FORWARD_TRACE] SSM layer=%u conv/scan Vulkan path completed\n", layer);
            std::fflush(stderr);
        }
        return true;
    }

    // Nemotron-H also contains pure MoE mixer layers.  These have a router,
    // shared/routed experts and a pre-block norm, but deliberately no Q/K/V or
    // attention output tensors.  Run the same native router and expert kernels
    // used by the attention+MoE path instead of rejecting the whole token.
    const bool pureMoeLayer = modelWeights.isMoE && !usableWeight(lw.wq) &&
        usableWeight(lw.moeRouter) &&
        (lw.ffnNorm.hasLogicalBacking() || lw.attnNorm.hasLogicalBacking());
    if (pureMoeLayer) {
        // Do not let an unenabled pure-MoE graph enter the partial GPU
        // transaction.  The previous readiness pass classified this topology
        // as attention-only, executed preceding layers, then disabled Vulkan
        // after the first pure-MoE layer rejected it.  That was both wasteful
        // and unsafe on a device that had already accepted submissions.
        if (!pureMoeVulkanOptIn())
            return reject("reject: pure MoE Vulkan graph not enabled");
        // Router/expert helpers return host-visible results and therefore need
        // a completed submission before the next operand is acquired.  Do not
        // place this graph inside the caller's all-layer fused command buffer;
        // each helper below owns a bounded submit/wait interval instead.
        if (!ownRecording)
            return reject("reject: pure MoE requires bounded submissions");
        const uint32_t hidden = static_cast<uint32_t>(modelWeights.hiddenDim);
        const uint32_t topK = static_cast<uint32_t>(modelWeights.numExpertsPerToken);
        const uint32_t expertDim = static_cast<uint32_t>(moeConfig_.expertDim);
        if (!hidden || !topK || !expertDim) return reject("reject: pure MoE zero geometry");
        auto pureMoeFail = [&](const char* why) -> bool {
            return reject(why);
        };
        std::vector<float> input(hidden), normed(hidden), ffn(hidden, 0.0f);
        const char* deviceMoeEnv = std::getenv("RAWRXD_DEVICE_MOE");
        const bool deviceMoe = deviceMoeEnv && deviceMoeEnv[0] == '1' &&
                               deviceMoeEnv[1] == '\0';
        DeviceBuf* deviceMoeAccum = nullptr;
        if (deviceMoe) {
            deviceMoeAccum = &gpu->ArenaDown();
            if (!gpu->DispatchFillZero(*deviceMoeAccum, hidden))
                return pureMoeFail("reject: device MoE accumulator clear failed");
        }
        // Use the backend-owned hidden download for the host-visible router
        // boundary.  The generic DownloadBuf path can be rejected while a
        // slot has just drained a fused command buffer (notably in the
        // dual-GPU split); DownloadHidden uses the same completed arena but
        // the adapter's completion-aware transfer contract.
        if (!gpu->DownloadHidden(input.data(), hidden))
            return pureMoeFail("reject: pure MoE input download failed");
        // Pure mixer/MoE blocks enter computeMoEFFN after the dedicated mixer
        // norm (ffn_norm).  Attention-only blocks use attn_norm instead.  The
        // old GPU-only branch always used attn_norm, so it fed a different
        // vector to the router than the canonical CPU path and selected a
        // different expert set even when the hidden input was identical.
        const WeightTensor& mixerNorm = lw.ffnNorm.hasLogicalBacking()
            ? lw.ffnNorm : lw.attnNorm;
        RMSNormW(mixerNorm, input.data(), normed.data(), hidden,
                 modelWeights.normEps);
        if (deviceMoe && !gpu->UploadBuf(gpu->ArenaNormed(), normed.data(), hidden))
            return pureMoeFail("reject: device MoE norm upload failed");
        if (gpuForwardTraceEnabled()) {
            double inputSumsq = 0.0;
            double normedSumsq = 0.0;
            size_t inputBad = 0;
            size_t normedBad = 0;
            for (uint32_t i = 0; i < hidden; ++i) {
                if (!std::isfinite(input[i])) ++inputBad;
                else inputSumsq += static_cast<double>(input[i]) * input[i];
                if (!std::isfinite(normed[i])) ++normedBad;
                else normedSumsq += static_cast<double>(normed[i]) * normed[i];
            }
            std::fprintf(stderr,
                "[GPU_PURE_MOE_INPUT] layer=%u input_bad=%zu input_norm=%.9e "
                "normed_bad=%zu normed_norm=%.9e first=%.9e %.9e %.9e %.9e\n",
                layer, inputBad, std::sqrt(inputSumsq), normedBad,
                std::sqrt(normedSumsq), normed[0], normed[1], normed[2], normed[3]);
            std::fflush(stderr);
        }

        std::vector<uint8_t> routerStorage;
        const void* routerBytes = stageLogical(lw.moeRouter, routerStorage);
        if (!routerBytes) return pureMoeFail("reject: pure MoE router range unavailable");
        WeightTensor routerResident = lw.moeRouter;
        routerResident.data = const_cast<void*>(routerBytes);
        routerResident.deferredRom = false;
        const float* routerF32 = ensureF32(routerResident, vulkanWeightF32_);
        if (!routerF32) return pureMoeFail("reject: pure MoE router dequant failed");
        Gpu::GpuWeightView routerView{routerF32,
            lw.moeRouter.rows * sizeof(float), static_cast<int>(GGMLType::GGML_TYPE_F32),
            static_cast<uint32_t>(lw.moeRouter.rows), hidden,
            weightKey(lw.moeRouter)};
        std::vector<int> expertIds(topK, -1);
        std::vector<float> expertWeights(topK, 0.0f);
        if (!gpu->DispatchRouter(routerView, normed.data(), expertIds,
                                 expertWeights, static_cast<int>(topK)))
            return pureMoeFail("reject: pure MoE router dispatch failed");

        // DispatchRouter is retained as a real GPU router submission and as a
        // transport/diagnostic check, but its device-side selection is not the
        // model's routing contract.  The production CPU router owns scoring
        // (sigmoid vs softmax), correction bias, group limits, tie breaking
        // and final weight normalization.  Use that same contract here so
        // native Vulkan expert execution cannot silently diverge from CPU.
        if (layer >= moeRouters_.size() || !moeRouters_[layer])
            return pureMoeFail("reject: pure MoE canonical router unavailable");
        const TokenRoute canonicalRoute = moeRouters_[layer]->Route(normed.data());
        if (canonicalRoute.topExperts.size() != topK)
            return pureMoeFail("reject: pure MoE canonical top-k mismatch");
        if (gpuForwardTraceEnabled() && layer == 1) {
            std::fprintf(stderr, "[GPU_PURE_MOE_DEVICE_ROUTE] layer=1 ids=");
            for (uint32_t i = 0; i < topK; ++i) {
                if (i) std::fputc(',', stderr);
                std::fprintf(stderr, "%d", expertIds[i]);
            }
            std::fprintf(stderr, " weights=");
            for (uint32_t i = 0; i < topK; ++i) {
                if (i) std::fputc(',', stderr);
                std::fprintf(stderr, "%.9g", expertWeights[i]);
            }
            std::fputc('\n', stderr);
        }
        for (uint32_t i = 0; i < topK; ++i) {
            expertIds[i] = canonicalRoute.topExperts[i].expertId;
            expertWeights[i] = canonicalRoute.topExperts[i].weight;
        }

        if (gpuForwardTraceEnabled() && layer == 1) {
            std::fprintf(stderr, "[GPU_PURE_MOE_ROUTE] layer=1 ids=");
            for (uint32_t i = 0; i < topK; ++i) {
                if (i) std::fputc(',', stderr);
                std::fprintf(stderr, "%d", expertIds[i]);
            }
            std::fprintf(stderr, " weights=");
            for (uint32_t i = 0; i < topK; ++i) {
                if (i) std::fputc(',', stderr);
                std::fprintf(stderr, "%.9g", expertWeights[i]);
            }
            std::fputc('\n', stderr);
            std::fflush(stderr);
        }

        // Keep the package/runtime receipt tied to the route actually used by
        // this native pure-MoE graph.  The hybrid attention+MoE branch records
        // these counters below, but the pure branch previously omitted them,
        // making a successful GPU route appear as ROUTE_OK=0 even though every
        // expert acquisition completed.  This is observational only: routing
        // and admission remain owned by the canonical router/provider path.
        ReapPhysicalNoteTopK(static_cast<uint32_t>(expertIds.size()), topK);
        for (const int expertId : expertIds) {
            if (expertId >= 0)
                ReapPhysicalNoteRoute(static_cast<uint32_t>(expertId),
                                      ReapPhysicalExpertAllowed(static_cast<uint32_t>(expertId)));
        }

        auto runExpert = [&](const Gpu::GpuWeightView& gate,
                             const Gpu::GpuWeightView& up,
                             const Gpu::GpuWeightView& down,
                             float scale,
                             bool reluSquared,
                             bool siluOnly,
                             int traceExpert) -> bool {
            if (deviceMoe) {
                if (!deviceMoeAccum)
                    return false;
                if (!gpu->RunExpertFFNDevice(gate, up, down,
                                             gpu->ArenaNormed(), gpu->ArenaFFNAct(),
                                             hidden, up.rows, reluSquared, siluOnly)) {
                    std::fprintf(stderr, "[GPU_DEVICE_MOE_FAIL] expert_ffn layer=%u expert=%d\n",
                                 layer, traceExpert);
                    std::fflush(stderr);
                    return false;
                }
                if (!gpu->DispatchScaledAdd(*deviceMoeAccum, gpu->ArenaFFNAct(),
                                            scale, hidden)) {
                    std::fprintf(stderr, "[GPU_DEVICE_MOE_FAIL] scaled_add layer=%u expert=%d scale=%.9g\n",
                                 layer, traceExpert, scale);
                    std::fflush(stderr);
                    return false;
                }
                return true;
            }
            std::vector<float> expertOutput(hidden, 0.0f);
            if (!gpu->RunExpertFFN(gate, up, down, normed.data(),
                                   expertOutput.data(), hidden, up.rows,
                                   workEpoch_, reluSquared, siluOnly)) return false;
            if (gpuForwardTraceEnabled() && layer == 1) {
                double ss = 0.0;
                for (float v : expertOutput) ss += static_cast<double>(v) * v;
                std::fprintf(stderr,
                    "[GPU_PURE_MOE_EXPERT] layer=1 id=%d scale=%.9g mode=%s l2=%.9e first=%.9e %.9e %.9e %.9e\n",
                    traceExpert, scale,
                    reluSquared ? "relu2" : (siluOnly ? "silu" : "swiglu"),
                    std::sqrt(ss), expertOutput[0], expertOutput[1],
                    expertOutput[2], expertOutput[3]);
                std::fflush(stderr);
            }
            for (uint32_t j = 0; j < hidden; ++j) ffn[j] += expertOutput[j] * scale;
            // D03-F: this is the CPU weighted accumulation the native path
            // eliminates. Count each host-side expert reduction.
            Deep2::MoEPlaceLive().moe_host_accumulations++;
            return true;
        };

        // Shared expert: support both gated three-projection and the
        // Nemotron two-projection up->SiLU->down layout by aliasing gate to up.
        if (lw.moeSharedUp.hasLogicalBacking() && lw.moeSharedDown.hasLogicalBacking()) {
            std::vector<uint8_t> sg, su, sd;
            const void* gp = stageLogical(lw.moeSharedGate, sg);
            const void* up = stageLogical(lw.moeSharedUp, su);
            const void* dn = stageLogical(lw.moeSharedDown, sd);
            if (!up || !dn) return pureMoeFail("reject: pure MoE shared range unavailable");
            const uint32_t sharedDim = static_cast<uint32_t>(lw.moeSharedUp.rows);
            Gpu::GpuWeightView uv{up, lw.moeSharedUp.sizeBytes, lw.moeSharedUp.type,
                                  sharedDim, hidden, weightKey(lw.moeSharedUp)};
            Gpu::GpuWeightView gv = gp
                ? Gpu::GpuWeightView{gp, lw.moeSharedGate.sizeBytes, lw.moeSharedGate.type,
                                     sharedDim, hidden, weightKey(lw.moeSharedGate)}
                : uv;
            Gpu::GpuWeightView dv{dn, lw.moeSharedDown.sizeBytes, lw.moeSharedDown.type,
                                  hidden, sharedDim, weightKey(lw.moeSharedDown)};
            if (!runExpert(gv, uv, dv, 1.0f, false, !gp, -1))
                return pureMoeFail("reject: pure MoE shared dispatch failed");
        }

        for (uint32_t k = 0; k < topK; ++k) {
            const int expertId = expertIds[k];
            if (expertId < 0) return pureMoeFail("reject: pure MoE invalid route");
            const WeightTensor* gateWt = nullptr;
            const WeightTensor* upWt = nullptr;
            const WeightTensor* downWt = nullptr;
            WeightTensor gateProxy, upProxy, downProxy;
            MoEWeightHandle handle{};
            if (static_cast<size_t>(expertId) < lw.moeUp.size() &&
                static_cast<size_t>(expertId) < lw.moeDown.size()) {
                gateWt = static_cast<size_t>(expertId) < lw.moeGate.size()
                    ? &lw.moeGate[expertId] : nullptr;
                upWt = &lw.moeUp[expertId];
                downWt = &lw.moeDown[expertId];
            } else if (moeWeightProxy_ && moeWeightProxy_->IsAttached() && moeWeightsLoader_) {
                handle = moeWeightProxy_->Acquire(static_cast<int>(layer), expertId);
                if (!handle.valid || !handle.upWeights || !handle.downWeights)
                    return pureMoeFail("reject: pure MoE proxy acquisition failed");
                for (const auto& info : moeWeightsLoader_->GetExpertProjections()) {
                    if (info.layerIdx != static_cast<int>(layer) || info.expertIdx != -1) continue;
                    if (info.proj == ExpertProjection::Gate && handle.gateWeights) {
                        gateProxy.data = const_cast<void*>(handle.gateWeights);
                        gateProxy.type = static_cast<int>(info.type);
                        gateProxy.rows = expertDim; gateProxy.cols = hidden;
                        gateProxy.sizeBytes = info.bytesPerExpert; gateProxy.name = "proxy.gate";
                        gateWt = &gateProxy;
                    } else if (info.proj == ExpertProjection::Up) {
                        upProxy.data = const_cast<void*>(handle.upWeights);
                        upProxy.type = static_cast<int>(info.type);
                        upProxy.rows = expertDim; upProxy.cols = hidden;
                        upProxy.sizeBytes = info.bytesPerExpert; upProxy.name = "proxy.up";
                        upWt = &upProxy;
                    } else if (info.proj == ExpertProjection::Down) {
                        downProxy.data = const_cast<void*>(handle.downWeights);
                        downProxy.type = static_cast<int>(info.type);
                        downProxy.rows = hidden; downProxy.cols = expertDim;
                        downProxy.sizeBytes = info.bytesPerExpert; downProxy.name = "proxy.down";
                        downWt = &downProxy;
                    }
                }
            }
            if (!upWt || !downWt) return pureMoeFail("reject: pure MoE expert mapping failed");
            std::vector<uint8_t> sg, su, sd;
            const void* gp = gateWt ? stageLogical(*gateWt, sg) : nullptr;
            const void* up = stageLogical(*upWt, su);
            const void* dn = stageLogical(*downWt, sd);
            if (!up || !dn) return pureMoeFail("reject: pure MoE expert range unavailable");
            Gpu::GpuWeightView uv{up, upWt->sizeBytes, upWt->type,
                                  static_cast<uint32_t>(upWt->rows), hidden,
                                  weightKey(*upWt)};
            Gpu::GpuWeightView gv = gp
                ? Gpu::GpuWeightView{gp, gateWt->sizeBytes, gateWt->type,
                                     static_cast<uint32_t>(gateWt->rows), hidden,
                                     weightKey(*gateWt)} : uv;
            Gpu::GpuWeightView dv{dn, downWt->sizeBytes, downWt->type,
                                  hidden, static_cast<uint32_t>(downWt->cols),
                                  weightKey(*downWt)};
            if (!runExpert(gv, uv, dv, expertWeights[k], gateWt == nullptr, false,
                           expertId))
                return pureMoeFail("reject: pure MoE expert dispatch failed");
        }
        if (gpuForwardTraceEnabled()) {
            double ffnSumsq = 0.0;
            size_t ffnBad = 0;
            for (float v : ffn) {
                if (!std::isfinite(v)) ++ffnBad;
                else ffnSumsq += static_cast<double>(v) * static_cast<double>(v);
            }
            std::fprintf(stderr,
                "[GPU_PURE_MOE_OUTPUT] layer=%u bad=%zu norm=%.9e first=%.9e %.9e %.9e %.9e %.9e %.9e\n",
                layer, ffnBad, std::sqrt(ffnSumsq), ffn[0], ffn[1], ffn[2],
                ffn[3], ffn[4], ffn[5]);
            std::fflush(stderr);
        }
        if (deviceMoe) {
            if (!deviceMoeAccum ||
                !gpu->DispatchResidualAdd(gpu->ArenaHidden(), *deviceMoeAccum,
                                          gpu->ArenaHidden(), hidden))
                return pureMoeFail("reject: device MoE residual dispatch failed");
        } else if (!gpu->UploadBuf(gpu->ArenaDown(), ffn.data(), hidden) ||
                   !gpu->DispatchResidualAdd(gpu->ArenaHidden(), gpu->ArenaDown(),
                                             gpu->ArenaHidden(), hidden))
            return pureMoeFail("reject: pure MoE residual dispatch failed");
        if (gpuForwardTraceEnabled()) {
            std::vector<float> residual(hidden, 0.0f);
            const bool downloaded = gpu->DownloadHidden(residual.data(), hidden);
            double residualSumsq = 0.0;
            size_t residualBad = 0;
            if (downloaded) {
                for (float v : residual) {
                    if (!std::isfinite(v)) ++residualBad;
                    else residualSumsq += static_cast<double>(v) * static_cast<double>(v);
                }
            }
            std::fprintf(stderr,
                "[GPU_PURE_MOE_RESIDUAL] layer=%u dl=%d bad=%zu norm=%.9e first=%.9e %.9e %.9e %.9e %.9e %.9e\n",
                layer, downloaded ? 1 : 0, residualBad, std::sqrt(residualSumsq),
                residual[0], residual[1], residual[2], residual[3], residual[4], residual[5]);
            std::fflush(stderr);
        }
        ++gpuFwd_.routerOps;
        ++gpuFwd_.expertOps;
        ++gpuFwd_.ffnResidualOps;
        ++gpuFwd_.forwardLayers;
        GpuTransfer_RecordFwdLayerExec(1);
        return true;
    }
    
    // Check if layer is ready for GPU execution
    // MLA layers need different weights than dense layers
    bool layerReady = false;
    const bool attentionOnlyLayer = !lw.hasSSM && lw.moeGate.empty() &&
        !usableWeight(lw.wGate) && !usableWeight(lw.wUp) &&
        !usableWeight(lw.wDown) && !usableWeight(lw.moeRouter);
    
    if (layerIsMla(lw)) {
        // MLA layer detected from the loaded tensors (attnKV_a_mqa + attnK_b,
        // no wk/wv). LayerWeights::useMLA is not set by the raw load path, so
        // relying on it here silently took the dense branch and rejected.
        const bool ffnReady = modelWeights.isMoE
            ? true
            : (usableWeight(lw.wGate) && usableWeight(lw.wUp) && usableWeight(lw.wDown));
        // Output projection aliases lw.wo on the raw load path and lw.attnO on
        // the mapped path; resolve the alias before testing readiness.
        const WeightTensor& woReady = lw.wo.hasLogicalBacking() ? lw.wo : lw.attnO;
        // Architecture-aware query validation: direct-Q MLA keeps the full Q in
        // wq; low-rank (compressed) MLA uses attn_q_a -> norm -> attn_q_b and has
        // NO wq.  Require whichever the model actually provides.
        const bool queryReady = usableWeight(lw.wq) ||
            (usableWeight(lw.attnQ_a) && usableWeight(lw.attnQ_b));
        layerReady = usableWeight(lw.attnNorm) &&
                     queryReady &&
                     usableWeight(woReady) &&
                     usableWeight(lw.attnKV_a_mqa) &&
                     usableWeight(lw.attnK_b) &&
                     usableWeight(mixerNormWeight(lw)) &&
                     ffnReady;
    } else if (attentionOnlyLayer) {
        // Attention-only blocks have no mixer norm or FFN operands.  They
        // still need the complete Q/K/V/O attention set, and are completed by
        // the attention residual branch below.  The previous code sent them
        // through denseLayerReady(), which incorrectly required a nonexistent
        // FFN norm and rejected valid Nemotron attention layers.
        layerReady = usableWeight(lw.attnNorm) &&
                     usableWeight(lw.wq) && usableWeight(lw.wk) &&
                     usableWeight(lw.wv) && usableWeight(wo);
    } else {
        // Standard-attention MoE layers carry their FFN projections in the
        // per-expert banks, not in the dense wGate/wUp/wDown fields.
        if (!lw.moeGate.empty() ||
            (usableWeight(lw.moeRouter) && moeWeightProxy_ && moeWeightProxy_->IsAttached())) {
            layerReady = usableWeight(lw.attnNorm) &&
                         usableWeight(lw.wq) && usableWeight(lw.wk) &&
                         usableWeight(lw.wv) && usableWeight(wo) &&
                         usableWeight(mixerNormWeight(lw)) &&
                         usableWeight(lw.moeRouter) &&
                         ((!lw.moeGate.empty() &&
                           lw.moeGate.size() == lw.moeUp.size() &&
                           lw.moeGate.size() == lw.moeDown.size()) ||
                          usableWeight(lw.moeRouter));
        } else {
            // Dense layer: check for standard weights.
            layerReady = denseLayerReady(lw);
        }
    }
    
    if (!layerReady) {
        if (gpuForwardTraceEnabled()) {
            std::fprintf(stderr,
                "[GPU_FORWARD_TRACE] layer=%u not-ready mla=%d moeGate=%zu "
                "router=%d proxy=%d attnNorm=%d q=%d k=%d v=%d wo=%d mixerNorm=%d "
                "wqShape=%zu/%zu wkShape=%zu/%zu wvShape=%zu/%zu\n",
                layer, layerIsMla(lw) ? 1 : 0, lw.moeGate.size(),
                usableWeight(lw.moeRouter) ? 1 : 0,
                (moeWeightProxy_ && moeWeightProxy_->IsAttached()) ? 1 : 0,
                usableWeight(lw.attnNorm) ? 1 : 0, usableWeight(lw.wq) ? 1 : 0,
                usableWeight(lw.wk) ? 1 : 0, usableWeight(lw.wv) ? 1 : 0,
                usableWeight(wo) ? 1 : 0,
                usableWeight(mixerNormWeight(lw)) ? 1 : 0,
                lw.wq.rows, lw.wq.cols, lw.wk.rows, lw.wk.cols,
                lw.wv.rows, lw.wv.cols);
            std::fflush(stderr);
        }
        return reject("reject: layer not ready");
    }
    if (!modelWeights.isMoE) {
        if (!supportedDenseWeight(lw.wGate)) return reject("reject: unsupported wGate type");
        if (!supportedDenseWeight(lw.wUp)) return reject("reject: unsupported wUp type");
        if (!supportedDenseWeight(lw.wDown)) return reject("reject: unsupported wDown type");
    }

    const uint32_t hidden = static_cast<uint32_t>(modelWeights.hiddenDim);
    const uint32_t heads = static_cast<uint32_t>(modelWeights.numHeads);
    const uint32_t kvHeads = static_cast<uint32_t>(
        modelWeights.numKVHeads ? modelWeights.numKVHeads : modelWeights.numHeads);
    const uint32_t headDim = static_cast<uint32_t>(modelWeights.headDim);
    const uint32_t kvDim = kvHeads * headDim;
    // MoE layers have no dense wGate, so derive the FFN width from the MoE
    // configuration rather than from a missing dense tensor.
    const uint32_t intermediate =
        (modelWeights.isMoE && (lw.wGate.rows == 0))
            ? static_cast<uint32_t>(moeConfig_.expertDim)
            : static_cast<uint32_t>(lw.wGate.rows);
    if (!hidden || !heads || !kvHeads || !headDim || !kvDim || !intermediate)
        return reject("reject: zero geometry");
    
    // Geometry checks — layout-aware. This model uses the UNCOMPRESSED-Q MLA
    // layout (qLoraRank == 0): Q is projected directly by wq, there is no
    // attnQ_a/attnQ_b, and K/V come from attnKV_a_mqa (kv_lora + k_pe) plus the
    // fused attnK_b. Requiring wk/wv/attnQ_b here rejected a valid layout.
    if (layerIsMla(lw)) {
        const bool hasQLora = usableWeight(lw.attnQ_b);
        if (!hasQLora) {
            // Direct-Q: the full Q projection lives in wq.
            if (lw.wq.rows != static_cast<size_t>(heads * headDim))
                return reject("reject: wq.rows mismatch (direct-Q MLA)");
        } else {
            // Compressed-Q (Q LoRA): q_a -> norm -> q_b.  attn_q_b outputs
            // heads*(qk_nope+qk_rope), which is model-specific (not heads*headDim),
            // so require presence rather than a hardcoded width.
            if (!usableWeight(lw.attnQ_a) || !usableWeight(lw.attnQ_b))
                return reject("reject: attnQ_a/attnQ_b absent");
        }
        // KV latent + positional key originate from attnKV_a_mqa; its exact
        // width is model-specific, so require presence rather than 512.
        if (lw.attnKV_a_mqa.rows == 0 || lw.attnKV_a_mqa.cols != hidden)
            return reject("reject: attnKV_a_mqa shape mismatch");
        if (!usableWeight(lw.attnK_b))
            return reject("reject: attnK_b absent");
        const WeightTensor& woMla = lw.wo.hasLogicalBacking() ? lw.wo : lw.attnO;
        // attn_output maps heads*value_dim -> hidden; input width is model-specific.
        if (woMla.rows != hidden || woMla.cols == 0)
            return reject("reject: attnO shape mismatch");
    } else {
        // Dense layer geometry checks
        if (lw.wq.rows != static_cast<size_t>(heads * headDim))
            return reject("reject: wq.rows mismatch");
        if (lw.wk.rows != static_cast<size_t>(kvDim))
            return reject("reject: wk.rows mismatch");
        if (lw.wv.rows != static_cast<size_t>(kvDim))
            return reject("reject: wv.rows mismatch");
        const WeightTensor& wo_check = lw.wo.hasLogicalBacking() ? lw.wo : lw.attnO;
        if (wo_check.rows != hidden ||
            (wo_check.cols != hidden &&
             wo_check.cols != static_cast<size_t>(heads * headDim)))
            return reject("reject: wo shape mismatch");
    }
    if (!attentionOnlyLayer && lw.moeGate.empty() && !usableWeight(lw.moeRouter) &&
        (lw.wDown.rows != hidden || lw.wDown.cols != intermediate))
        return reject("reject: wDown shape mismatch");

    std::vector<uint8_t> attnNormStorage, ffnNormStorage;
    WeightTensor attnNormResident = lw.attnNorm;
    const WeightTensor& mixerNorm = mixerNormWeight(lw);
    WeightTensor ffnNormResident = mixerNorm;
    attnNormResident.data = const_cast<void*>(stageLogical(lw.attnNorm, attnNormStorage));
    ffnNormResident.data = const_cast<void*>(stageLogical(mixerNorm, ffnNormStorage));
    const float* attnNorm = ensureF32(attnNormResident, vulkanWeightF32_);
    if (!attnNorm) return reject("reject: ensureF32 attnNorm failed");
    const float* ffnNorm = nullptr;
    if (!attentionOnlyLayer) {
        ffnNorm = ensureF32(ffnNormResident, vulkanWeightF32_);
        if (!ffnNorm) return reject("reject: ensureF32 ffnNorm failed");
    }

    // Norm vectors are immutable model weights.  UploadNormWeight used to
    // stage them into the scratch arena and wait for a transfer on every
    // layer and token (two queue submissions per layer).  Resolve through the
    // backend resident F32 cache instead: the first use uploads once, while
    // subsequent fused forwards reuse the device-local buffer without a
    // transfer fence.  Do this before BeginFusedLayer because a cache miss may
    // submit its one-time upload command.
    DeviceBuf attnNormDevice{};
    DeviceBuf ffnNormDevice{};
    if (!gpu->ResolveResidentF32(attnNormDevice, attnNorm,
                                 weightKey(lw.attnNorm), hidden))
        return reject("reject: resolve resident attnNorm failed");
    if (!attentionOnlyLayer &&
        !gpu->ResolveResidentF32(ffnNormDevice, ffnNorm,
                                 weightKey(mixerNorm), hidden))
        return reject("reject: resolve resident ffnNorm failed");

    // S08: Q/K/V biases must be resident BEFORE BeginFusedLayer.  A mid-fuse
    // UploadBuf into ArenaAttnW/Gate/Up races the fused QGEMV (which only
    // writes ArenaQ/K/V at EndFusedLayer) and effectively skips bias — the
    // measured first-token regression to the no-bias CPU id (64787).
    DeviceBuf bqDev{}, bkDev{}, bvDev{};
    const bool haveBq =
        lw.bq.data &&
        lw.bq.sizeBytes >= lw.wq.rows * sizeof(float) &&
        lw.bq.type == static_cast<int>(GGMLType::GGML_TYPE_F32);
    const bool haveBk =
        lw.bk.data &&
        lw.bk.sizeBytes >= static_cast<size_t>(kvDim) * sizeof(float) &&
        lw.bk.type == static_cast<int>(GGMLType::GGML_TYPE_F32);
    const bool haveBv =
        lw.bv.data &&
        lw.bv.sizeBytes >= static_cast<size_t>(kvDim) * sizeof(float) &&
        lw.bv.type == static_cast<int>(GGMLType::GGML_TYPE_F32);
    if (haveBq &&
        !gpu->ResolveResidentF32(bqDev, static_cast<const float*>(lw.bq.data),
                                 weightKey(lw.bq),
                                 static_cast<uint32_t>(lw.wq.rows)))
        return reject("reject: resolve resident bq failed");
    if (haveBk &&
        !gpu->ResolveResidentF32(bkDev, static_cast<const float*>(lw.bk.data),
                                 weightKey(lw.bk), kvDim))
        return reject("reject: resolve resident bk failed");
    if (haveBv &&
        !gpu->ResolveResidentF32(bvDev, static_cast<const float*>(lw.bv.data),
                                 weightKey(lw.bv), kvDim))
        return reject("reject: resolve resident bv failed");

    auto& counters = gpuFwd_;
    if (ownRecording && !gpu->BeginFusedLayer()) {
        gpuForwardTrace("reject: BeginFusedLayer failed");
        return false;
    }
    auto fail = [&]() -> bool {
        // The fused dispatch helpers return a bare bool, so without this the
        // failing stage is invisible. Report how many ops completed first:
        // rmsNormOps / qkvOps / ffnNormOps / ffnActOps / ffnResidualOps
        // identify the stage that failed.
        if (gpuForwardTraceEnabled()) {
            std::fprintf(stderr,
                "[GPU_FORWARD_TRACE] reject: fused dispatch failed after "
                "rms=%llu qkv=%llu ffnNorm=%llu ffnAct=%llu ffnRes=%llu\n",
                (unsigned long long)counters.rmsNormOps,
                (unsigned long long)counters.qkvOps,
                (unsigned long long)counters.ffnNormOps,
                (unsigned long long)counters.ffnActOps,
                (unsigned long long)counters.ffnResidualOps);
            std::fflush(stderr);
        }
        if (ownRecording) (void)gpu->EndFusedLayer();
        return false;
    };

    if (!gpu->DispatchRmsNorm(gpu->ArenaHidden(), attnNormDevice,
                              gpu->ArenaNormed(), hidden, modelWeights.normEps))
        return fail();
    ++counters.rmsNormOps;

    auto gemv = [&](const WeightTensor& wt, DeviceBuf& input,
                    DeviceBuf& output, uint32_t rows, uint32_t cols) -> bool {
        if (!supportedDenseWeight(wt)) {
            if (gpuForwardTraceEnabled()) {
                std::fprintf(stderr,
                    "[GPU_FORWARD_TRACE] gemv rejected before dispatch name=%s "
                    "supported=%d type=%d rows=%u cols=%u bytes=%zu\n",
                    wt.name.c_str(), supportedDenseWeight(wt) ? 1 : 0,
                    wt.type, rows, cols, wt.sizeBytes);
                std::fflush(stderr);
            }
            return false;
        }
        // G07: DEVICE-RESIDENT ACQUISITION BEFORE HOST STAGING.
        // A deferred-ROM tensor is reconstructed directly on the consuming GPU
        // and dispatched zero-copy (ReadDeviceSpans / ReadDevice), avoiding the
        // host materialization (AcquireRange + memcpy) in stageLogical().
        if (gpuPackedType(wt.type) && wt.deferredRom && !wt.name.empty() &&
            physicalBackendOwner_) {
            auto* pkg = dynamic_cast<Deep2::vwa::PackagePhysicalBackend*>(
                physicalBackendOwner_.get());
            auto* backend = gpu->Backend();
            if (pkg && backend) {
                if (gpuForwardTraceEnabled()) {
                    char stage[192];
                    std::snprintf(stage, sizeof(stage),
                                  "stage=deferred_gemv_begin name=%s offset=%llu bytes=%zu",
                                  wt.name.c_str(),
                                  static_cast<unsigned long long>(wt.fileOffset), wt.sizeBytes);
                    gpuForwardTrace(stage);
                }
                // G08/G12: Beaconism request-scoped admission + backpressure.
                // admit() returns a retained reservation (refcount>=1); the
                // request drops it in CompleteBeaconismBids() after the fence.
                Deep2::Beaconism::BlockId bid{0, wt.fileOffset};
                Deep2::Beaconism::Reservation beaconReservation;
                const int adm = beaconism_
                    ? (beaconReservation = beaconism_->admitLease(
                           bid, wt.sizeBytes, static_cast<int>(slot)),
                       beaconReservation.valid() ? beaconReservation.device : -2)
                    : 0;
                if (gpuForwardTraceEnabled()) {
                    char stage[96];
                    std::snprintf(stage, sizeof(stage), "stage=beaconism_admit_result rc=%d", adm);
                    gpuForwardTrace(stage);
                }
                if (adm == -2) {
                    // Backpressure: no RAM/VRAM budget -> host fallback.
                    if (gpuForwardTraceEnabled()) {
                        std::fprintf(stderr,
                            "[GPU_BEACONISM] backpressure name=%s bytes=%zu\n",
                            wt.name.c_str(), wt.sizeBytes);
                        std::fflush(stderr);
                    }
                } else {
                    // G08: automatic predictive prefetch — model weights are
                    // laid out sequentially in the package, so warm the next
                    // tensor's records while this one is consumed. Single-flight
                    // + budget-aware inside PackageReader::Prefetch.
                    const char* disablePrefetch = std::getenv("RAWRXD_DISABLE_PREDICTIVE_PREFETCH");
                    const bool memoryless = pkg->reader().isMemoryless();
                    const bool prefetchDisabled = memoryless || (disablePrefetch && disablePrefetch[0] == '1' && disablePrefetch[1] == '\0');
                    if (prefetchDisabled) {
                        gpuForwardTrace("stage=deferred_prefetch_suppressed");
                    } else {
                        gpuForwardTrace("stage=deferred_prefetch_begin");
                        const bool prefetchOk = pkg->Prefetch(wt.fileOffset + wt.sizeBytes, wt.sizeBytes);
                        gpuForwardTrace(prefetchOk ? "stage=deferred_prefetch_complete"
                                                   : "stage=deferred_prefetch_failed");
                    }
                    auto markPending = [&]() {
                        if (!beaconism_ || !beaconReservation.valid()) return;
                        if (!beaconism_->beginPending(beaconReservation)) {
                            gpuForwardTrace("stage=beaconism_completion_ticket_rejected");
                            return; // token remains outstanding: fail safe
                        }
                        try {
                            std::lock_guard<std::mutex> lock(pendingBeaconismMutex_);
                            pendingBeaconismReservations_.push_back(std::move(beaconReservation));
                        } catch (...) {
                            // Keep the pending token and its admission alive rather
                            // than risk releasing storage before the GPU completion.
                            gpuForwardTrace("stage=beaconism_completion_ticket_allocation_failed");
                        }
                    };
                    // Universal tiled streaming (opt-in): reconstruct + dispatch
                    // one bounded tile of rows at a time for ANY shader-supported
                    // quantized format, prefetching the next tile to overlap
                    // reconstruction with computation.
                    static const bool s_tileStream = [] {
                        const char* e = std::getenv("RAWRXD_GPU_STREAM_TILE");
                        return e && e[0] == '1' && e[1] == '\0';
                    }();
                    const uint32_t tileRowBytes =
                        (s_tileStream && gpuPackedType(wt.type) && rows > 64)
                        ? static_cast<uint32_t>(
                              Deep2::VulkanCompute::QuantPackedRowBytes(wt.type, cols))
                        : 0u;
                    if (tileRowBytes != 0u) {
                        const uint32_t rowBytes = tileRowBytes;
                        // Align tile rows so rowStart*4 is a multiple of the
                        // device minStorageBufferOffsetAlignment.
                        const uint64_t align =
                            backend->minStorageBufferOffsetAlignment();
                        const uint32_t alignFloats = align
                            ? static_cast<uint32_t>(align / sizeof(float)) : 1u;
                        uint32_t tileRows = 64u;
                        if (alignFloats > 1u)
                            tileRows = ((tileRows + alignFloats - 1u) /
                                        alignFloats) * alignFloats;
                        if (tileRows == 0u) tileRows = alignFloats;
                        bool allOk = true;
                        for (uint32_t r0 = 0; r0 < rows && allOk; r0 += tileRows) {
                            const uint32_t tr = (std::min)(tileRows, rows - r0);
                            int lease = -1;
                            if (!pkg->ReadDevice(wt.fileOffset +
                                                     static_cast<uint64_t>(r0) * rowBytes,
                                                 static_cast<uint64_t>(tr) * rowBytes,
                                                 lease) || lease < 0) {
                                // Reconstruction failure is a hard execution
                                // failure (not "unsupported"): fail the gemv.
                                return false;
                            }
                            const std::string tname =
                                wt.name + "#" + std::to_string(r0);
                            backend->RegisterLease(tname, lease);
                            // Overlap: warm the next tile's records.
                            pkg->Prefetch(wt.fileOffset +
                                              static_cast<uint64_t>(r0 + tr) * rowBytes,
                                          static_cast<uint64_t>(tr) * rowBytes);
                            if (!gpu->TryGemvTiledFromLease(tname, wt.type, input,
                                                             output, rows, cols,
                                                             r0, tr)) {
                                // A submitted tile that fails (timeout / device
                                // loss) is a hard failure — do NOT silently fall
                                // back to host and double-submit. Retire the
                                // tile lease at the next completion boundary
                                // (never under the GPU).
                                pendingTileLeaseFrees_.push_back(tname);
                                return false;
                            }
                            // Completion-driven reclamation: the tile's fence
                            // signalled inside the dispatch, so its lease is no
                            // longer referenced by the GPU.
                            gpu->ReleaseLease(tname);
                        }
                        if (allOk) {
                            markPending();
                            ++counters.opSubmits;
                            return true;
                        }
                    }
                    // Cache hit: a lease already registered for this tensor name.
                    gpuForwardTrace("stage=deferred_lease_lookup_begin");
                    if (gpu->TryGemvFromLease(wt.name, wt.type, input, output,
                                              rows, cols)) {
                        gpuForwardTrace("stage=deferred_lease_lookup_complete");
                        markPending();
                        ++counters.opSubmits;
                        return true;
                    }
                    // Segmented fast path: exactly one device span that exactly
                    // matches the tensor is consumed directly (no assembly, no
                    // duplicate VRAM allocation).
                    std::vector<Deep2::vwa::PackagePhysicalBackend::DeviceSpan> spans;
                    gpuForwardTrace("stage=read_device_spans_begin");
                    const bool spansOk = pkg->ReadDeviceSpans(wt.fileOffset, wt.sizeBytes, spans);
                    if (gpuForwardTraceEnabled()) {
                        char stage[96];
                        std::snprintf(stage, sizeof(stage), "stage=read_device_spans_result ok=%d count=%zu",
                                      spansOk ? 1 : 0, spans.size());
                        gpuForwardTrace(stage);
                    }
                    if (spansOk &&
                        spans.size() == 1 && spans[0].lease >= 0 &&
                        spans[0].logicalOffset == wt.fileOffset &&
                        spans[0].decodedBytes == wt.sizeBytes) {
                        backend->RegisterLease(wt.name, spans[0].lease);
                        gpuForwardTrace("stage=span_lease_gemv_begin");
                        if (gpu->TryGemvFromLease(wt.name, wt.type, input, output,
                                                  rows, cols)) {
                            if (memoryless) pendingTileLeaseFrees_.push_back(wt.name);
                            gpuForwardTrace("stage=span_lease_gemv_complete");
                            markPending();
                            ++counters.opSubmits;
                            return true;
                        }
                    }
                    // The exact-span path transferred ownership to the named
                    // lease registry. Never pass that same lease to assembly.
                    if (spansOk && spans.size() == 1 &&
                        spans[0].lease >= 0 &&
                        spans[0].logicalOffset == wt.fileOffset &&
                        spans[0].decodedBytes == wt.sizeBytes) {
                        pendingTileLeaseFrees_.push_back(wt.name);
                        markPending();
                        return false;
                    }
                    // Contiguous path: assemble the whole tensor range into one
                    // device lease (correctly handles multi-record / offset spans).
                    int lease = -1;
                    gpuForwardTrace("stage=assemble_device_spans_begin");
                    const bool readDeviceOk = pkg->AssembleDeviceSpans(
                        wt.fileOffset, wt.sizeBytes, spans, lease);
                    if (gpuForwardTraceEnabled()) {
                        char stage[96];
                        std::snprintf(stage, sizeof(stage), "stage=assemble_device_spans_result ok=%d lease=%d",
                                      readDeviceOk ? 1 : 0, lease);
                        gpuForwardTrace(stage);
                    }
                    if (readDeviceOk &&
                        lease >= 0) {
                        backend->RegisterLease(wt.name, lease);
                        gpuForwardTrace("stage=assembled_lease_gemv_begin");
                        if (gpu->TryGemvFromLease(wt.name, wt.type, input, output,
                                                  rows, cols)) {
                            if (memoryless) pendingTileLeaseFrees_.push_back(wt.name);
                            gpuForwardTrace("stage=assembled_lease_gemv_complete");
                            markPending();
                            ++counters.opSubmits;
                            return true;
                        }
                    }
                    if (readDeviceOk && lease >= 0) {
                        // Registered output may still be referenced by submitted work.
                        pendingTileLeaseFrees_.push_back(wt.name);
                        markPending();
                        return false;
                    }
                    // Failed assembly leaves the source spans caller-owned.
                    for (const auto& span : spans)
                        pkg->reader().releaseDeviceLease(span.lease);
                    // No device path succeeded: drop the unused reservation.
                    if (beaconism_ && beaconReservation.valid())
                        beaconism_->releaseLease(beaconReservation);
                }
            }
        }
        // Host staging fallback (original path).
        std::vector<uint8_t> staged;
        const void* packedBytes = stageLogical(wt, staged);
        if (!packedBytes) {
            if (gpuForwardTraceEnabled()) {
                std::fprintf(stderr,
                    "[GPU_FORWARD_TRACE] gemv rejected before dispatch name=%s "
                    "ptr=%p type=%d rows=%u cols=%u bytes=%zu\n",
                    wt.name.c_str(), packedBytes, wt.type, rows, cols, wt.sizeBytes);
                std::fflush(stderr);
            }
            return false;
        }
        WeightTensor resident = wt;
        resident.data = const_cast<void*>(packedBytes);
        resident.deferredRom = false;
        // GPT-OSS MXFP4 and dense BF16 use the canonical GGML Vulkan backend
        // until the Deep2 hand-written kernels have validated specializations.
        if (wt.type == static_cast<int>(GGMLType::GGML_TYPE_MXFP4) ||
            wt.type == static_cast<int>(GGMLType::GGML_TYPE_BF16)) {
            // Z03 fix: the BF16/MXFP4 host MatVec reads `input` (a device arena
            // buffer, e.g. ArenaNormed produced by DispatchRmsNorm) back to the
            // host.  When this gemv is recorded inside the layer's own per-layer
            // fused command buffer, the producer compute dispatch is not yet
            // visible to the copy, so the readback returns a stale zero arena
            // (root cause Z03: ArenaQ/ArenaDown all-zero, layer is a no-op).
            // Flush the recording at this completion boundary so the copy sees
            // the authoritative completed device data.  This is the same split
            // already used by the layer diagnostic; it adds no global
            // synchronization and the BF16 path is already a host round-trip.
            // Z03-B fail-closed: a host-mediated BF16/MXFP4 projection may only
            // run when this layer owns its recording (ownRecording).  The
            // recording-policy selector forces an owned boundary for every layer
            // whose projections resolve to this host path, so reaching here with
            // a caller-owned recording is an unsupported ownership transition:
            // the producer (e.g. DispatchRmsNorm -> ArenaNormed) would still be
            // unsubmitted and the readback below would silently consume a
            // stale/zero arena.  Fail explicitly instead of returning zero data.
            if (!ownRecording) {
                gpuForwardTrace(
                    "reject: Z03-B host-mediated projection without owned recording");
                return false;
            }
            if (ownRecording) {
                if (!gpu->EndFusedLayer() || !gpu->BeginFusedLayer()) return false;
            }
            std::vector<float> inputHost(cols);
            std::vector<float> outputHost(rows);
            if (!gpu->DownloadBuf(input, inputHost.data(), cols)) return false;
            const bool ok = RawrXD::Deep2::GenericVulkan::MatVec(
                static_cast<int32_t>(gpu->Backend()->physicalInfo().ordinal),
                static_cast<ggml_type>(wt.type),
                packedBytes, wt.sizeBytes, rows, cols,
                inputHost.data(), outputHost.data());
            if (!ok || !gpu->UploadBuf(output, outputHost.data(), rows))
                return false;
            // RAWRXD_FWD_DUMP: bounded, env-gated capture of the BF16/MXFP4 MatVec
            // I/O for independent CPU-reference comparison (first divergent op hunt).
            static const bool s_fwdDump = std::getenv("RAWRXD_FWD_DUMP") != nullptr;
            if (s_fwdDump) {
                const char* tag = std::getenv("RAWRXD_FWD_DUMP_TAG");
                std::string path = std::string("fwd_dump_") + (tag ? tag : "x") + "_" +
                                   wt.name + ".bin";
                std::ofstream o(path, std::ios::binary);
                if (o) {
                    uint64_t dims[4] = {rows, cols, wt.sizeBytes, wt.type};
                    o.write((const char*)dims, sizeof(dims));
                    o.write((const char*)inputHost.data(), (std::streamsize)(cols * sizeof(float)));
                    o.write((const char*)outputHost.data(), (std::streamsize)(rows * sizeof(float)));
                }
            }
            // NOTE (batch 078): the previous RAWRXD_ACT_CAPTURE block was removed. It
            // instrumented this host-side BF16 MatVec fallback, which is NOT the live
            // physical-streaming path (that uses device-resident fused dispatch:
            // DispatchRmsNorm -> ArenaNormed, then gemv(wq/wk/wv) -> ArenaQ/K/V). The
            // host buffers here are zero on the fused path, producing invalid all-zero
            // captures (root cause Z03). Authoritative capture must snapshot the device
            // Arena buffers at the operation boundary (before arena reuse) and read back
            // after completion -- not this disconnected host mirror.
            ++counters.opSubmits;
            return true;
        }
        const bool packed = gpuPackedType(wt.type);
        bool ok = false;
        if (packed) {
            if (gpuForwardTraceEnabled() && (wt.name.find("attn_k") != std::string::npos ||
                                             wt.name.find("attn_v") != std::string::npos)) {
                std::fprintf(stderr,
                    "[GPU_ATTN_GEMV_ARENA] name=%s type=%d rows=%u cols=%u "
                    "in_bytes=%llu out_bytes=%llu k_bytes=%llu v_bytes=%llu\n",
                    wt.name.c_str(), wt.type, rows, cols,
                    static_cast<unsigned long long>(input.bytes),
                    static_cast<unsigned long long>(output.bytes),
                    static_cast<unsigned long long>(gpu->ArenaK().bytes),
                    static_cast<unsigned long long>(gpu->ArenaV().bytes));
                std::fflush(stderr);
            }
            // G07: prefer a device-resident reconstructed lease (zero-copy).
            // If no lease is registered, fall through to the host-upload path;
            // if the device is lost, DispatchGemvQuant refuses (lostSeq_.lost).
                    ok = gpu->TryGemvFromLease(wt.name, wt.type, input, output, rows, cols);
            if (!ok)
                ok = gpu->DispatchGemvQuant(wt.type, packedBytes, wt.sizeBytes,
                                            input, output, rows, cols,
                                            weightKey(wt));
            if (!ok && gpuForwardTraceEnabled()) {
                std::fprintf(stderr,
                    "[GPU_FORWARD_TRACE] gemv quant dispatch failed name=%s "
                    "type=%d rows=%u cols=%u bytes=%zu\n",
                    wt.name.c_str(), wt.type, rows, cols, wt.sizeBytes);
                std::fflush(stderr);
            }
            if (ok) {
                if (wt.type == static_cast<int>(GGMLType::GGML_TYPE_Q4_K))
                    ++counters.q4kPackedOps;
                else if (wt.type == static_cast<int>(GGMLType::GGML_TYPE_Q6_K))
                    ++counters.q6kPackedOps;
                else if (wt.type == static_cast<int>(GGMLType::GGML_TYPE_Q2_K))
                    ++counters.q2kPackedOps;
            }
        } else {
            const float* f32 = ensureF32(resident, vulkanWeightF32_);
            if (!f32) return false;
            ok = gpu->DispatchGemvDevice(f32, weightKey(wt), input, output,
                                         rows, cols);
            if (ok && wt.type != static_cast<int>(GGMLType::GGML_TYPE_F32))
                ++counters.cpuF32Expands;
        }
        if (ok) ++counters.opSubmits;
        return ok;
    };

    const uint32_t pos = static_cast<uint32_t>(kvCache ? kvCache->currentLength() : 0);
    if (!gemv(lw.wq, gpu->ArenaNormed(), gpu->ArenaQ(),
              static_cast<uint32_t>(lw.wq.rows), hidden) ||
        !gemv(lw.wk, gpu->ArenaNormed(), gpu->ArenaK(), kvDim, hidden) ||
        !gemv(lw.wv, gpu->ArenaNormed(), gpu->ArenaV(), kvDim, hidden))
        return fail();
    counters.qkvOps += 3;

    if (layer == 5 && gpuForwardTraceEnabled()) {
        // The normal layer path records all operations between BeginFusedLayer
        // and EndFusedLayer.  A host read in that window would inspect stale
        // arena contents, so split only this opt-in diagnostic layer at the
        // same completion boundary used by production ownership.
        if (ownRecording) {
            if (!gpu->EndFusedLayer() || !gpu->BeginFusedLayer())
                return fail();
        }
        auto trace = [&](const char* tag, DeviceBuf& buf, uint32_t n) {
            std::vector<float> host(n, 0.0f);
            const bool ok = gpu->DownloadBuf(buf, host.data(), n);
            double ss = 0.0;
            for (float v : host)
                if (std::isfinite(v)) ss += static_cast<double>(v) * v;
            std::fprintf(stderr,
                "[GPU_ATTN_STAGE] layer=5 stage=%s dl=%d n=%u l2=%.9e first=%.9e %.9e %.9e %.9e %.9e %.9e\n",
                tag, ok ? 1 : 0, n, std::sqrt(ss), n > 0 ? host[0] : 0.0f,
                n > 1 ? host[1] : 0.0f, n > 2 ? host[2] : 0.0f,
                n > 3 ? host[3] : 0.0f, n > 4 ? host[4] : 0.0f,
                n > 5 ? host[5] : 0.0f);
        };
        trace("Q", gpu->ArenaQ(), static_cast<uint32_t>(lw.wq.rows));
        trace("K", gpu->ArenaK(), kvDim);
        trace("V", gpu->ArenaV(), kvDim);
        std::fflush(stderr);
    }

    // S08: record Q/K/V bias adds into the fused command buffer only.
    // Bias buffers were resolved resident above; do not UploadBuf here.
    {
        static bool s_biasDiag = false;
        if (!s_biasDiag && (haveBq || haveBk || haveBv)) {
            s_biasDiag = true;
            std::fprintf(stderr,
                         "[S08_BIAS_DIAG] bq=%d bk=%d bv=%d resident=1 fused_add=1\n",
                         haveBq ? 1 : 0, haveBk ? 1 : 0, haveBv ? 1 : 0);
            std::fflush(stderr);
        }
        if (haveBq &&
            !gpu->DispatchResidualAdd(gpu->ArenaQ(), bqDev, gpu->ArenaQ(),
                                      static_cast<uint32_t>(lw.wq.rows)))
            return fail();
        if (haveBk &&
            !gpu->DispatchResidualAdd(gpu->ArenaK(), bkDev, gpu->ArenaK(), kvDim))
            return fail();
        if (haveBv &&
            !gpu->DispatchResidualAdd(gpu->ArenaV(), bvDev, gpu->ArenaV(), kvDim))
            return fail();
    }

// The active adapter preserves the historical parameter names
    // (nHeads,nope,rope), but forwards them to the backend as
    // (heads,kvHeads,pos).  Standard MHA/GQA therefore supplies kvHeads and
    // the actual token position here.  MLA remains outside this dense lane.
    // RoPE convention must match the CPU applyRoPE selection (Deep2Engine.cpp):
    // NEOX (minimax/qwen/gemma) pairs (i, i+headDim/2); IMROPE (qwen35) rotates
    // only the temporal section; default interleaved (llama) pairs (2i,2i+1).
    // Partial RoPE uses ropeDimensionCount (< headDim).
    // RoPE convention must match CPU applyRoPE (Deep2Engine.cpp): NEOX
    // (minimax/qwen/gemma) pairs (i,i+headDim/2); IMROPE (qwen35) rotates the
    // temporal section; default interleaved (llama) pairs (2i,2i+1). Partial
    // RoPE uses ropeDimensionCount (< headDim).
    uint32_t ropeConvention = 0u;   // 0=interleaved, 1=NEOX, 2=IMROPE
    {
        std::string archLower = modelWeights.architecture;
        for (char& c : archLower)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (archLower == "qwen35" || archLower == "qwen35moe")
            ropeConvention = 2u;
        else if (archLower.find("minimax") != std::string::npos ||
                 archLower.find("qwen") != std::string::npos ||
                 archLower.find("gemma") != std::string::npos)
            ropeConvention = 1u;
    }
    const uint32_t ropeRotaryDim = modelWeights.ropeDimensionCount;
    if (!gpu->DispatchRope(gpu->ArenaQ(), gpu->ArenaK(), headDim, heads,
                           kvHeads, pos, modelWeights.ropeTheta,
                           ropeConvention, ropeRotaryDim))
    {
        gpuForwardTrace("layer fail: DispatchRope");
        return fail();
    }
    ++counters.ropeOps;

    // The adapter's final argument is the cache layer selector even though
    // its historical parameter name is nHeads.  Pass the actual layer so
    // each layer owns a disjoint K/V region.
    if (!gpu->AppendKV(gpu->ArenaK(), gpu->ArenaV(), kvDim, pos, layer)) {
        gpuForwardTrace("layer fail: AppendKV");
        return fail();
    }
    gpuForwardTrace("stage ok: AppendKV");

    // Attention: MLA or standard MHA/GQA
    bool attnOk = false;
    if (modelWeights.useMLA && lw.useMLA) {
        // MLA attention path
        // MLA uses different Q/K/V projections and a different attention kernel
        // MLA Q path: q_a -> norm -> q_b
        // MLA KV path: kv_a_mqa -> norm -> k_b / v_b
        
        // Ensure MLA attention is set up with correct dimensions
        // From logs: qLoraRank=0 kvLoraRank=512 qkNope=128 qkRope=64 vHeadDim=128 headDim=192
        const uint32_t qkNope = 128;
        const uint32_t qkRope = 64;
        const uint32_t qkDim = qkNope + qkRope; // 192
        const uint32_t vDim = 128; // vHeadDim
        const uint32_t nope = qkNope;
        const uint32_t rope = qkRope;
        const uint32_t nHeads = heads;
        
        if (!gpu->EnsureMlaAttn(nHeads, qkDim, vDim, nope, rope, 
                                 config.maxSeqLen, modelWeights.numLayers)) {
            gpuForwardTrace("layer fail: EnsureMlaAttn");
            return fail();
        }
        
        // Upload K_b and V_b weights and K_pe to GPU
        // K_pe is embedded in attnKV_a_mqa tensor (last 64 elements)
        if (lw.attnK_b.data && lw.attnV_b.data) {
            if (!gpu->UploadBuf(gpu->MlaKb(), 
                               static_cast<const float*>(lw.attnK_b.data), nHeads * nope) ||
                !gpu->UploadBuf(gpu->MlaVb(), 
                               static_cast<const float*>(lw.attnV_b.data), nHeads * 128)) {
                gpuForwardTrace("layer fail: MLA KV upload");
            } else {
                const float scale = 1.0f / std::sqrt(static_cast<float>(192));
                const float ropeScale = 1.0f;
                
                attnOk = gpu->DispatchAttnDecodeMLA(
                    gpu->ArenaQ(), gpu->MlaKb(), gpu->MlaVb(), gpu->MlaKpe(),
                    gpu->ArenaAttn(), 192, 128, 128, 64, nHeads, pos + 1,
                    modelWeights.ropeTheta, scale, 1.0f, layer);
                if (attnOk) {
                    ++counters.attnScoreOps;
                    ++counters.softmaxOps;
                    ++counters.attnValueOps;
                }
            }
        }
    }
    
    if (!attnOk) {
        // Standard MHA/GQA attention path
        // The adapter retains the historical parameter name `kvDim`, but its
        // implementation forwards this value as the backend's KV-head count.
        // Pass kvHeads here; the flattened width was already used by AppendKV.
        // CSPD experimental path: try split-KV attention first when enabled via
        // DEEP2_CSPD=1, falling back to the canonical OP_ATTN kernel on failure.
        if (gpu->IsCspdEnabled()) {
            attnOk = gpu->DispatchAttnDecodeSplitKV(
                gpu->ArenaQ(), gpu->ArenaKCache(), gpu->ArenaVCache(),
                gpu->ArenaAttn(), headDim, heads, kvHeads, pos + 1,
                1.0f / std::sqrt(static_cast<float>(headDim)), layer);
            if (!attnOk) {
                gpuForwardTrace("CSPD fallback: DispatchAttnDecodeSplitKV");
            }
        }
        if (!attnOk) {
            attnOk = gpu->DispatchAttnDecode(
                gpu->ArenaQ(), gpu->ArenaKCache(), gpu->ArenaVCache(),
                gpu->ArenaAttn(), pos + 1, headDim, heads, kvHeads,
                1.0f / std::sqrt(static_cast<float>(headDim)), layer);
            if (!attnOk) gpuForwardTrace("layer fail: DispatchAttnDecode");
        }
    }
    if (!attnOk) {
        gpuForwardTrace("layer fail: DispatchAttnDecode");
        return fail();
    }
    gpuForwardTrace("stage ok: attention");
    if (layer == 5 && gpuForwardTraceEnabled()) {
        if (ownRecording) {
            if (!gpu->EndFusedLayer() || !gpu->BeginFusedLayer())
                return fail();
        }
        const uint32_t attnWidth = static_cast<uint32_t>(wo.cols ? wo.cols : hidden);
        std::vector<float> host(attnWidth, 0.0f);
        const bool ok = gpu->DownloadBuf(gpu->ArenaAttn(), host.data(), attnWidth);
        double ss = 0.0;
        for (float v : host)
            if (std::isfinite(v)) ss += static_cast<double>(v) * v;
        std::fprintf(stderr,
            "[GPU_ATTN_STAGE] layer=5 stage=PRE_O dl=%d n=%u l2=%.9e first=%.9e %.9e %.9e %.9e %.9e %.9e\n",
            ok ? 1 : 0, attnWidth, std::sqrt(ss), host[0], host[1], host[2],
            host[3], host[4], host[5]);
        std::fflush(stderr);
    }
    ++counters.attnScoreOps;
    ++counters.softmaxOps;
    ++counters.attnValueOps;

    // Attention-only blocks have no FFN stage.  Publish their residual
    // directly to ArenaHidden; routing through ArenaResidual would require an
    // additional device copy at the layer boundary and left the next layer
    // consuming the stale pre-attention hidden state.
    auto& attentionResidual = attentionOnlyLayer
        ? gpu->ArenaHidden() : gpu->ArenaResidual();
    if (gpuForwardTraceEnabled()) {
        char stage[160];
        std::snprintf(stage, sizeof(stage),
                      "stage=output_gemv_begin layer=%u type=%d rows=%zu cols=%zu source=%s",
                      layer, static_cast<int>(wo.type), wo.rows, wo.cols,
                      wo.deferredRom ? "deferred" : (wo.data ? "resident" : "missing"));
        gpuForwardTrace(stage);
    }
    if (!gemv(wo, gpu->ArenaAttn(), gpu->ArenaDown(),
              static_cast<uint32_t>(wo.rows), static_cast<uint32_t>(wo.cols))) {
        gpuForwardTrace("stage=output_gemv_failed");
        return fail();
    }
    gpuForwardTrace("stage=output_gemv_complete");
    gpuForwardTrace("stage=attention_residual_begin");
    if (!gpu->DispatchResidualAdd(gpu->ArenaHidden(), gpu->ArenaDown(),
                                  attentionResidual, hidden)) {
        gpuForwardTrace("stage=attention_residual_failed");
        return fail();
    }
    gpuForwardTrace("stage=attention_residual_complete");
    ++counters.oProjOps;
    ++counters.residualOps;
    if (layer == 5 && gpuForwardTraceEnabled()) {
        if (ownRecording) {
            if (!gpu->EndFusedLayer() || !gpu->BeginFusedLayer())
                return fail();
        }
        std::vector<float> host(hidden, 0.0f);
        const bool ok = gpu->DownloadHidden(host.data(), hidden);
        double ss = 0.0;
        for (float v : host)
            if (std::isfinite(v)) ss += static_cast<double>(v) * v;
        std::fprintf(stderr,
            "[GPU_ATTN_STAGE] layer=5 stage=POST_O dl=%d n=%u l2=%.9e first=%.9e %.9e %.9e %.9e %.9e %.9e\n",
            ok ? 1 : 0, hidden, std::sqrt(ss), host[0], host[1], host[2],
            host[3], host[4], host[5]);
        std::fflush(stderr);
    }

    // Attention-only blocks terminate after the output projection residual;
    // there is no mixer norm or FFN operand to dispatch.
    const bool attentionOnly = !lw.hasSSM && lw.moeGate.empty() &&
        !usableWeight(lw.wGate) && !usableWeight(lw.wUp) &&
        !usableWeight(lw.wDown) && !usableWeight(lw.moeRouter);
    if (attentionOnly) {
        if (ownRecording && !gpu->EndFusedLayer()) return false;
        ++counters.forwardLayers;
        ++counters.residualOps;
        GpuTransfer_RecordFwdLayerExec(1);
        return true;
    }

    // FFN: Dense or MoE
    bool ffnOk = false;
    if (modelWeights.isMoE &&
        (!lw.moeGate.empty() ||
         (usableWeight(lw.moeRouter) && moeWeightProxy_ && moeWeightProxy_->IsAttached()))) {
        gpuForwardTrace("stage=moe_branch_selected");
        // Build router weight view
        std::vector<uint8_t> routerStorage;
        const void* routerData = stageLogical(lw.moeRouter, routerStorage);
        if (!routerData) {
            gpuForwardTrace("layer fail: deferred router range unavailable");
            return fail();
        }
        // Router tensors in Nemotron-H are quantized.  The device top-k
        // contract consumes an F32 router matrix, so dequantize only this
        // bounded router operand after acquiring its logical range; never
        // pass the deferred packed bytes as an F32 pointer.
        WeightTensor routerResident = lw.moeRouter;
        routerResident.data = const_cast<void*>(routerData);
        routerResident.deferredRom = false;
        const float* routerF32 = ensureF32(routerResident, vulkanWeightF32_);
        if (!routerF32) {
            gpuForwardTrace("layer fail: deferred router dequantization unavailable");
            return fail();
        }
        Gpu::GpuWeightView routerView;
        routerView.data = routerF32;
        routerView.rows = static_cast<uint32_t>(lw.moeRouter.rows);
        routerView.cols = hidden;
        routerView.type = static_cast<int>(GGMLType::GGML_TYPE_F32);
        routerView.bytes = static_cast<size_t>(lw.moeRouter.rows) *
                           static_cast<size_t>(hidden) * sizeof(float);
        routerView.key = weightKey(lw.moeRouter);
        
        // Dispatch GPU router: logits = routerWeights * normedHidden
        const uint32_t topK = static_cast<uint32_t>(modelWeights.numExpertsPerToken);
        std::vector<int> expertIds(topK, -1);
        std::vector<float> expertWeights(topK, 0.0f);
        // G-stream: canonical GPU top-k. Router GEMV + top-k run device-resident;
        // only the compact [k] record is read back (no router-logits download).
        const std::vector<float>* biasPtr = nullptr;
        if (layer < moeRouters_.size() && moeRouters_[layer])
            biasPtr = &moeRouters_[layer]->CorrectionBias();
        const bool hasBias = (biasPtr && !biasPtr->empty());
        gpuForwardTrace("stage=router_begin");
        if (!gpu->DispatchRouterTopKDevice(routerView, gpu->ArenaNormed(),
                                           moeConfig_.scoringFunc,
                                           moeConfig_.nGroup, moeConfig_.topkGroup,
                                           moeConfig_.normTopkProb,
                                           0, moeConfig_.routedScalingFactor,
                                           hasBias ? biasPtr->data() : nullptr,
                                           hasBias ? biasPtr->size() : 0,
                                           expertIds, expertWeights,
                                           static_cast<int>(topK))) {
            gpuForwardTrace("stage=router_failed");
            return fail();
        }
        gpuForwardTrace("stage=router_complete");
        // Record the routing decision at the production GPU call site.  The
        // physical-bank counters are intentionally observational: they do not
        // alter selection or admission, and inactive banks count all routes
        // as allowed through ReapPhysicalExpertAllowed().
        ReapPhysicalNoteTopK(static_cast<uint32_t>(expertIds.size()), topK);
        for (const int expertId : expertIds) {
            if (expertId >= 0)
                ReapPhysicalNoteRoute(static_cast<uint32_t>(expertId),
                                      ReapPhysicalExpertAllowed(static_cast<uint32_t>(expertId)));
        }
        ++counters.routerOps;

        // G-stream: expert inputs and the reduction remain device-resident.
        bool deviceAccumReady = false;
        
        // Shared expert (if present)
        if (lw.moeSharedDown.data && lw.moeSharedDown.sizeBytes > 0) {
            Gpu::GpuWeightView gateView, upView, downView;
            gateView.data = lw.moeSharedGate.data;
            gateView.rows = static_cast<uint32_t>(lw.moeSharedGate.rows);
            gateView.cols = hidden;
            gateView.type = lw.moeSharedGate.type;
            gateView.bytes = lw.moeSharedGate.sizeBytes;
            gateView.key = weightKey(lw.moeSharedGate);
            
            upView.data = lw.moeSharedUp.data;
            upView.rows = static_cast<uint32_t>(lw.moeSharedUp.rows);
            upView.cols = hidden;
            upView.type = lw.moeSharedUp.type;
            upView.bytes = lw.moeSharedUp.sizeBytes;
            upView.key = weightKey(lw.moeSharedUp);
            
            downView.data = lw.moeSharedDown.data;
            downView.rows = hidden;
            downView.cols = static_cast<uint32_t>(lw.moeSharedDown.cols);
            downView.type = lw.moeSharedDown.type;
            downView.bytes = lw.moeSharedDown.sizeBytes;
            downView.key = weightKey(lw.moeSharedDown);
            
            // G-stream item 1: device-resident shared expert. Consume ArenaNormed
            // directly (no host input download); record gate/up/SwiGLU/down into
            // the active fused command buffer; download only the final FFN output.
            Gpu::DeviceBuf sharedOut = gpu->ArenaGate();
            if (!gpu->RunExpertFFNDevice(gateView, upView, downView,
                                         gpu->ArenaNormed(), sharedOut,
                                         hidden, static_cast<uint32_t>(lw.moeSharedDown.cols),
                                         false, lw.moeSharedGate.data == nullptr)) {
                return fail();
            }
            if (!gpu->CopyVector(sharedOut, gpu->ArenaDown(), hidden)) return fail();
            deviceAccumReady = true;
            ++counters.expertOps;
            ++counters.ffnActOps;
        }
        
        // Routed experts
        for (uint32_t i = 0; i < static_cast<uint32_t>(expertIds.size()); ++i) {
            int expertId = expertIds[i];
            float weight = expertWeights[i];
            if (expertId < 0) continue;
            // The router core applies the model's routed scaling after
            // top-k normalization.  Keep that semantic on the device
            // reduction path as well; the first routed expert must not bypass
            // the multiplier merely because it initializes ArenaDown.
            weight *= moeConfig_.routedScalingFactor;

            WeightTensor gateViewWt;
            WeightTensor upViewWt;
            WeightTensor downViewWt;
            const WeightTensor* gateWt = nullptr;
            const WeightTensor* upWt = nullptr;
            const WeightTensor* downWt = nullptr;
            const bool directExpertResident =
                static_cast<size_t>(expertId) < lw.moeUp.size() &&
                static_cast<size_t>(expertId) < lw.moeDown.size() &&
                usableWeight(lw.moeUp[expertId]) &&
                usableWeight(lw.moeDown[expertId]) &&
                (lw.moeGate.empty() ||
                 (static_cast<size_t>(expertId) < lw.moeGate.size() &&
                  usableWeight(lw.moeGate[expertId])));
            if (directExpertResident) {
                gateWt = lw.moeGate.empty() ? nullptr : &lw.moeGate[expertId];
                upWt = &lw.moeUp[expertId];
                downWt = &lw.moeDown[expertId];
            } else if (moeWeightProxy_ && moeWeightProxy_->IsAttached()) {
                const MoEWeightHandle handle =
                    moeWeightProxy_->Acquire(static_cast<int>(layer), expertId);
                if (!handle.valid) continue;
                size_t gateBytes = 0, upBytes = 0, downBytes = 0;
                const ExpertProjectionInfo* gateInfo = nullptr;
                const ExpertProjectionInfo* upInfo = nullptr;
                const ExpertProjectionInfo* downInfo = nullptr;
                if (moeWeightsLoader_) {
                    for (const auto& info : moeWeightsLoader_->GetExpertProjections()) {
                        if (info.layerIdx != static_cast<int>(layer) || info.expertIdx != -1)
                            continue;
                        if (info.proj == ExpertProjection::Gate) { gateInfo = &info; gateBytes = info.bytesPerExpert; }
                        if (info.proj == ExpertProjection::Up) { upInfo = &info; upBytes = info.bytesPerExpert; }
                        if (info.proj == ExpertProjection::Down) { downInfo = &info; downBytes = info.bytesPerExpert; }
                    }
                }
                // A deferred ModelGenie layer may retain only logical expert
                // descriptors while the proxy owns the packed slices.  Use
                // those descriptors for geometry when the loader projection
                // table is not attached to this engine instance.
                if (!upInfo && expertId < static_cast<int>(lw.moeUp.size())) {
                    upBytes = lw.moeUp[expertId].sizeBytes;
                }
                if (!downInfo && expertId < static_cast<int>(lw.moeDown.size())) {
                    downBytes = lw.moeDown[expertId].sizeBytes;
                }
                if (!gateInfo && expertId < static_cast<int>(lw.moeGate.size())) {
                    gateBytes = lw.moeGate[expertId].sizeBytes;
                }
                if (!upBytes || !downBytes || !handle.upWeights || !handle.downWeights)
                    continue;
                const auto makeView = [&](WeightTensor& dst, const void* data,
                                          const ExpertProjectionInfo* info,
                                          size_t rows, size_t cols,
                                          const char* suffix) {
                    if (!data || !info) return false;
                    dst.data = const_cast<void*>(data);
                    dst.type = static_cast<int>(info->type);
                    dst.rows = rows;
                    dst.cols = cols;
                    dst.sizeBytes = info->bytesPerExpert;
                    dst.name = "blk." + std::to_string(layer) + "." + suffix +
                               ".expert." + std::to_string(expertId);
                    dst.mapped = true;
                    return true;
                };
                if (gateInfo && handle.gateWeights &&
                    !makeView(gateViewWt, handle.gateWeights, gateInfo,
                              moeConfig_.expertDim, hidden, "ffn_gate_exps"))
                    continue;
                if (!gateInfo && gateBytes && handle.gateWeights) {
                    gateViewWt.data = const_cast<void*>(handle.gateWeights);
                    gateViewWt.type = handle.gateQuantType;
                    gateViewWt.rows = moeConfig_.expertDim;
                    gateViewWt.cols = hidden;
                    gateViewWt.sizeBytes = gateBytes;
                    gateViewWt.mapped = true;
                    gateWt = &gateViewWt;
                }
                if (!upInfo) {
                    upViewWt.data = const_cast<void*>(handle.upWeights);
                    upViewWt.type = handle.upQuantType;
                    upViewWt.rows = moeConfig_.expertDim;
                    upViewWt.cols = hidden;
                    upViewWt.sizeBytes = upBytes;
                    upViewWt.mapped = true;
                }
                if (!downInfo) {
                    downViewWt.data = const_cast<void*>(handle.downWeights);
                    downViewWt.type = handle.downQuantType;
                    downViewWt.rows = hidden;
                    downViewWt.cols = moeConfig_.expertDim;
                    downViewWt.sizeBytes = downBytes;
                    downViewWt.mapped = true;
                }
                if ((upInfo && !makeView(upViewWt, handle.upWeights, upInfo,
                              moeConfig_.expertDim, hidden, "ffn_up_exps")) ||
                    (downInfo && !makeView(downViewWt, handle.downWeights, downInfo,
                              hidden, moeConfig_.expertDim, "ffn_down_exps")))
                    continue;
                gateWt = gateInfo ? &gateViewWt : nullptr;
                upWt = &upViewWt;
                downWt = &downViewWt;
            }
            
            if (!upWt || !downWt || !upWt->data || !downWt->data) continue;
            
            Gpu::GpuWeightView gateView, upView, downView;
            gateView.data = gateWt ? gateWt->data : upWt->data;
            gateView.rows = static_cast<uint32_t>(gateWt ? gateWt->rows : upWt->rows);
            gateView.cols = hidden;
            gateView.type = gateWt ? gateWt->type : upWt->type;
            gateView.bytes = gateWt ? gateWt->sizeBytes : upWt->sizeBytes;
            gateView.key = weightKey(gateWt ? *gateWt : *upWt);
            
            upView.data = upWt->data;
            upView.rows = static_cast<uint32_t>(upWt->rows);
            upView.cols = hidden;
            upView.type = upWt->type;
            upView.bytes = upWt->sizeBytes;
            upView.key = weightKey(*upWt);
            
            downView.data = downWt->data;
            downView.rows = hidden;
            downView.cols = static_cast<uint32_t>(upWt->rows);
            downView.type = downWt->type;
            downView.bytes = downWt->sizeBytes;
            downView.key = weightKey(*downWt);
            
            // G-stream item 1: device-resident routed expert. Consume ArenaNormed
            // directly; record gate/up/SwiGLU/down into the fused command buffer;
            // download only this expert's final FFN output for host reduction.
            Gpu::DeviceBuf expertOut = gpu->ArenaGate();
            if (!gpu->RunExpertFFNDevice(gateView, upView, downView,
                                         gpu->ArenaNormed(), expertOut,
                                         hidden, static_cast<uint32_t>(upWt->rows),
                                         false, false)) {
                gpuForwardTrace("layer fail: routed expert FFN device dispatch");
                return fail();
            }
            if (!deviceAccumReady) {
                if (!gpu->DispatchFillZero(gpu->ArenaDown(), hidden) ||
                    !gpu->DispatchScaledAdd(gpu->ArenaDown(), expertOut,
                                            weight, hidden)) {
                    gpuForwardTrace("layer fail: first routed expert accumulation");
                    return fail();
                }
                deviceAccumReady = true;
            } else if (!gpu->DispatchScaledAdd(gpu->ArenaDown(), expertOut,
                                               weight, hidden)) {
                gpuForwardTrace("layer fail: routed expert accumulation");
                return fail();
            }
            ++counters.expertOps;
            ++counters.ffnActOps;
        }
        if (!deviceAccumReady) {
            gpuForwardTrace("layer fail: no usable shared or routed expert weights");
            return fail();
        }
        
        // Add FFN output to residual
        if (!gpu->DispatchResidualAdd(gpu->ArenaResidual(), gpu->ArenaDown(),
                                      gpu->ArenaHidden(), hidden)) {
            gpuForwardTrace("layer fail: FFN residual");
            return fail();
        }
        ffnOk = true;
        ++counters.ffnResidualOps;
    } else {
        gpuForwardTrace("stage=dense_ffn_selected");
        gpuForwardTrace("stage=ffn_norm_begin");
        if (!gpu->DispatchRmsNorm(gpu->ArenaResidual(), ffnNormDevice,
                                  gpu->ArenaNormed(), hidden, modelWeights.normEps)) {
            gpuForwardTrace("stage=ffn_norm_failed");
            return fail();
        }
        gpuForwardTrace("stage=ffn_norm_complete");
        auto traceFfnWeight = [](const char* stage, const WeightTensor& wt) {
            if (!gpuForwardTraceEnabled()) return;
            char msg[192];
            std::snprintf(msg, sizeof(msg),
                          "stage=%s type=%d rows=%zu cols=%zu bytes=%zu source=%s",
                          stage, static_cast<int>(wt.type), wt.rows, wt.cols, wt.sizeBytes,
                          wt.deferredRom ? "deferred" : (wt.data ? "resident" : "missing"));
            gpuForwardTrace(msg);
        };
        traceFfnWeight("ffn_gate_gemv_weight", lw.wGate);
        gpuForwardTrace("stage=ffn_gate_gemv_begin");
        if (!gemv(lw.wGate, gpu->ArenaNormed(), gpu->ArenaGate(), intermediate, hidden)) {
            gpuForwardTrace("stage=ffn_gate_gemv_failed");
            return fail();
        }
        gpuForwardTrace("stage=ffn_gate_gemv_complete");
        traceFfnWeight("ffn_up_gemv_weight", lw.wUp);
        gpuForwardTrace("stage=ffn_up_gemv_begin");
        if (!gemv(lw.wUp, gpu->ArenaNormed(), gpu->ArenaUp(), intermediate, hidden)) {
            gpuForwardTrace("stage=ffn_up_gemv_failed");
            return fail();
        }
        gpuForwardTrace("stage=ffn_up_gemv_complete");
        gpuForwardTrace("stage=ffn_swiglu_begin");
        if (!gpu->DispatchSwiGLU(gpu->ArenaGate(), gpu->ArenaUp(),
                                 gpu->ArenaFFNAct(), intermediate)) {
            gpuForwardTrace("stage=ffn_swiglu_failed");
            return fail();
        }
        gpuForwardTrace("stage=ffn_swiglu_complete");
        traceFfnWeight("ffn_down_gemv_weight", lw.wDown);
        gpuForwardTrace("stage=ffn_down_gemv_begin");
        if (!gemv(lw.wDown, gpu->ArenaFFNAct(), gpu->ArenaDown(), hidden, intermediate)) {
            gpuForwardTrace("stage=ffn_down_gemv_failed");
            return fail();
        }
        gpuForwardTrace("stage=ffn_down_gemv_complete");
        gpuForwardTrace("stage=ffn_residual_begin");
        if (!gpu->DispatchResidualAdd(gpu->ArenaResidual(), gpu->ArenaDown(),
                                      gpu->ArenaHidden(), hidden)) {
            gpuForwardTrace("stage=ffn_residual_failed");
            return fail();
        }
        gpuForwardTrace("stage=ffn_residual_complete");
        ffnOk = true;
        ++counters.ffnNormOps;
        ++counters.ffnActOps;
        ++counters.ffnResidualOps;
    }
    
    if (!ffnOk) return fail();

    if (ownRecording && !gpu->EndFusedLayer()) return false;
    ++counters.forwardLayers;
    if (slot < 8) ++counters.forwardSlot[slot];
    GpuTransfer_RecordFwdLayerExec(1);
    if (multiGpuLayerPlan_.active) {
        Deep2MultiGpu_MarkLayerExecuted(multiGpuLayerPlan_, layer);
        // Per-LUID execution instrumentation.  Reached only after EndFusedLayer()
        // (GPU sync) succeeded and never on CPU fallback, so these are completed
        // GPU operations attributed to the slot that owns the layer.
        if (slot < 8) {
            multiGpuLayerPlan_.slotLayersCompleted[slot]++;
            multiGpuLayerPlan_.slotDispatchesSubmitted[slot]++;
            multiGpuLayerPlan_.slotDispatchesCompleted[slot]++;
            multiGpuLayerPlan_.slotWeightBytesActual[slot] =
                multiGpuLayerPlan_.vramBytes[slot];
        }
    }
    return true;
}

bool Deep2Engine::forwardGpuContiguousRange(
    unsigned slot, uint32_t lo, uint32_t hi,
    const float* hostIn, float* hostOut) {
    if (gpuForwardTraceEnabled()) {
        std::fprintf(stderr,
            "[GPU_FORWARD_TRACE] contiguousRange slot=%u lo=%u hi=%u "
            "layers=%zu numLayers=%zu hostIn=%p hostOut=%p\n",
            slot, lo, hi, modelWeights.layers.size(),
            modelWeights.numLayers, static_cast<const void*>(hostIn),
            static_cast<void*>(hostOut));
        std::fflush(stderr);
    }
    gpuForwardTrace("stage=package_forward_entry");
    if (!hostIn || !hostOut) { gpuForwardTrace("reject: contiguousRange null host buffer"); return false; }
    if (lo > hi) { gpuForwardTrace("reject: contiguousRange lo > hi"); return false; }
    if (hi >= modelWeights.layers.size()) { gpuForwardTrace("reject: contiguousRange hi out of range"); return false; }
    // Diagnostic: RAWRXD_GPU_PROBE_LAYER0=1 restricts this range to layer 0 only,
    // so the (safe, post-submit) end-of-range readback reflects layer-0's
    // ArenaNormed/ArenaQ/ArenaHidden. Combined with the P0 post-upload probe,
    // this yields P0/P1/P2/P3 without any mid-layer readback (which previously
    // caused a device loss / TDR).
    {
        static const bool s_probeLayer0 = [] {
            const char* e = std::getenv("RAWRXD_GPU_PROBE_LAYER0");
            return e && e[0] == '1' && e[1] == '\0';
        }();
        if (s_probeLayer0) {
            if (lo != 0) lo = 0;
            if (hi != 0) hi = 0;
            std::fprintf(stderr, "[P0-P3 PROBE] layer0-only mode active\n");
            std::fflush(stderr);
        }
        // Optional bounded prefix probe used to bisect a device-resident
        // forward without changing the normal production range.  This is
        // deliberately an upper-bound probe, not a second execution path:
        // every selected layer still uses the same range leases, kernels and
        // completion fences as the full token.
        if (const char* e = std::getenv("RAWRXD_GPU_PROBE_UPTO")) {
            char* end = nullptr;
            errno = 0;
            const unsigned long requested = std::strtoul(e, &end, 10);
            if (errno == 0 && end != e && *end == '\0') {
                const uint32_t probeHi = requested > std::numeric_limits<uint32_t>::max()
                    ? std::numeric_limits<uint32_t>::max()
                    : static_cast<uint32_t>(requested);
                hi = std::min(hi, probeHi);
                std::fprintf(stderr, "[GPU_PREFIX_PROBE] lo=%u hi=%u\n", lo, hi);
                std::fflush(stderr);
            }
        }
    }
    Gpu* gpu = getVulkanComputeSlot(slot);
    if (!gpu) { gpuForwardTrace("reject: contiguousRange no gpu slot"); return false; }
    if (!ensureGpuForwardArena(slot)) { gpuForwardTrace("reject: contiguousRange arena"); return false; }
    gpuForwardTrace("stage=gpu_arena_ready");
    if (!gpu->UploadHidden(hostIn, static_cast<uint32_t>(modelWeights.hiddenDim))) {
        gpuForwardTrace("reject: contiguousRange UploadHidden");
        return false;
    }
    gpuForwardTrace("stage=first_gpu_upload_complete");
    // P0 probe (safe: UploadHidden is synchronous via endSubmitWait; no layer is
    // in flight). Confirms whether the uploaded GPU input hidden is finite BEFORE
    // any compute. If P0 is finite but the end-of-range ArenaHidden is NaN, the
    // first divergence is inside the layer compute, not the upload.
    {
        static bool s_p0 = false;
        const char* p0Env = std::getenv("RAWRXD_GPU_P0_PROBE");
        const bool p0Enabled = p0Env && p0Env[0] == '1' && p0Env[1] == '\0';
        if (p0Enabled && !s_p0) {
            s_p0 = true;
            auto countNonfinite = [](const std::vector<float>& v) -> int {
                int c = 0; for (float x : v) if (!std::isfinite(x)) ++c; return c;
            };
            auto firstNonfinite = [](const std::vector<float>& v) -> unsigned long long {
                for (size_t i = 0; i < v.size(); ++i)
                    if (!std::isfinite(v[i])) return static_cast<unsigned long long>(i);
                return ~0ull;
            };
            std::vector<float> h0(modelWeights.hiddenDim, 0.0f);
            const bool ok = gpu->DownloadBuf(gpu->ArenaHidden(), h0.data(),
                                             static_cast<uint32_t>(modelWeights.hiddenDim));
            std::fprintf(stderr,
                "[P0_POST_UPLOAD] dl=%d nonfinite=%d first=%llu h0..5=%.3e %.3e %.3e %.3e %.3e %.3e\n",
                ok ? 1 : 0, countNonfinite(h0), firstNonfinite(h0),
                h0[0], h0[1], h0[2], h0[3], h0[4], h0[5]);
            std::fflush(stderr);
        }
    }
    ++gpuFwd_.hostSyncBoundaries;
    // Record the complete token's layer graph into one command buffer.  The
    // old path opened/submitted/waited a fused command buffer for every layer,
    // turning one token into N queue fences.  The device-resident operands and
    // per-dispatch barriers already provide ordering within a recording, so a
    // single terminal fence is both safe and substantially cheaper.
    //
    // RAWRXD_GPU_UNFUSED=1 restores the pre-batching behaviour (one command
    // buffer per layer, each with its own fence).  It exists as a correctness
    // bisect for the fused recording: if a fused token diverges from the same
    // token recorded layer-by-layer, the missing/incorrect barrier is in the
    // fused path rather than in the layer kernels.
    // Package-backed execution uses the fused recording path by default: its
    // bounded provider leases are already completion-owned by the command
    // buffer, and per-layer fences otherwise serialize every deferred FFN
    // acquisition.  RAWRXD_GPU_FUSED=0 remains an explicit bisect switch.
    const char* fusedEnv = std::getenv("RAWRXD_GPU_FUSED");
    const bool forceUnfused = fusedEnv && fusedEnv[0] == '0' && fusedEnv[1] == '\0';
    const bool forceFused = fusedEnv && fusedEnv[0] == '1' && fusedEnv[1] == '\0';
    const bool packageBacked =
        dynamic_cast<Deep2::vwa::PackagePhysicalBackend*>(physicalBackendOwner_.get()) != nullptr;

    // ── Canonical GPU capture hook (RAWRXD_SNAPSHOT_LAYERS=1) ────────────────
    // Reuses the shared rawrxd::deep2::snap writer (layer_snapshot.hpp); it does
    // not introduce a second serialization path. The capture is bound to the
    // FIRST processed token position (BOS at position zero) and records the
    // ACTUAL execution phase, so a BOS processed during prefill is captured
    // instead of being silently skipped by a decode-only gate. When capture is
    // active the range is forced to the unfused (per-layer fenced) recording so
    // every DownloadBuf below is a COMPLETED, authoritative device readback of
    // ArenaHidden taken BEFORE the next layer can overwrite it — never a stale
    // or zero-initialized host mirror.
    static const bool s_snapLayers = [] {
        const char* e = std::getenv("RAWRXD_SNAPSHOT_LAYERS");
        return e && e[0] == '1' && e[1] == '\0';
    }();
    const uint32_t capturePosition =
        static_cast<uint32_t>(kvCache ? kvCache->currentLength() : 0);
    const bool captureRequested = s_snapLayers;
    const bool captureActive = captureRequested && capturePosition == 0 && hi >= lo;
    const char* capturePhase = m_inDecode ? "decode" : "prefill";
    bool unfused = !forceFused && !(packageBacked && !forceUnfused);
    if (captureActive) unfused = true;  // authoritative per-layer completion
    // Z03-B: a caller-owned fused recording cannot host a BF16/MXFP4 host
    // MatVec, because that readback consumes a device arena whose producer
    // dispatch is still unsubmitted in the same recording.  Select the recording
    // policy from the ACTUAL projection implementations in this range: if any
    // layer resolves to the host-mediated path, the range takes owned per-layer
    // completion boundaries (never terminating a caller buffer without an
    // ownership contract -- the range simply owns its own recording).  Fully
    // native ranges keep the existing single fused recording.
    bool rangeRequiresHostBoundary = false;
    for (uint32_t l = lo; l <= hi; ++l) {
        if (layerRequiresHostConsumerBoundary(modelWeights.layers[l])) {
            rangeRequiresHostBoundary = true;
            break;
        }
    }
    if (selectRecordingPolicy(rangeRequiresHostBoundary) ==
        LayerRecordingPolicy::OwnedHostConsumerBoundaries) {
        if (!unfused && gpuForwardTraceEnabled()) {
            std::fprintf(stderr,
                "[Z03B_RECORDING_POLICY] range lo=%u hi=%u host_consumer=1 -> owned boundaries\n",
                lo, hi);
            std::fflush(stderr);
        }
        unfused = true;
    }
    if (!unfused) {
        if (!gpu->BeginFusedLayer()) {
            gpuForwardTrace("reject: contiguousRange BeginFusedLayer");
            return false;
        }
    }
    std::vector<float> layerSnaps;
    int captureRecorded = 0, captureCompleted = 0, capturePublished = 0, captureFailed = 0;
    if (captureRequested) {
        std::fprintf(stderr,
            "[CAPTURE_REQUESTED] snap=1 pos=%u phase=%s lo=%u hi=%u active=%d\n",
            capturePosition, capturePhase, lo, hi, captureActive ? 1 : 0);
        std::fflush(stderr);
    }
    if (captureActive) {
        layerSnaps.assign(static_cast<size_t>(hi - lo + 1) * modelWeights.hiddenDim, 0.0f);
        // Capture the authoritative initial device activation (BOS embedding)
        // BEFORE layer 0 mutates ArenaHidden.  UploadHidden is synchronous, so
        // this readback is the exact input the first layer consumes.
        {
            std::vector<float> emb(modelWeights.hiddenDim, 0.0f);
            const bool ok = gpu->DownloadBuf(gpu->ArenaHidden(), emb.data(),
                static_cast<uint32_t>(modelWeights.hiddenDim));
            if (ok) {
                if (FILE* fp = std::fopen("__gpu_embed.bin", "wb")) {
                    std::fwrite(emb.data(), sizeof(float), emb.size(), fp);
                    std::fclose(fp);
                }
            }
            std::fprintf(stderr, "[CAPTURE_EMBED] pos=%u dl=%d floats=%zu\n",
                capturePosition, ok ? 1 : 0, emb.size());
            std::fflush(stderr);
        }
        std::fprintf(stderr,
            "[CAPTURE_HOOK_REACHED] pos=%u phase=%s layers=%u hidden=%zu\n",
            capturePosition, capturePhase, hi - lo + 1, modelWeights.hiddenDim);
        std::fflush(stderr);
    }
    for (uint32_t layer = lo; layer <= hi; ++layer) {
        if (gpuForwardTraceEnabled()) {
            char stage[96];
            std::snprintf(stage, sizeof(stage), "stage=layer_begin layer=%u", layer);
            gpuForwardTrace(stage);
        }
        if (!forwardLayerGpuResident(layer, slot, false, false, unfused)) {
            if (!unfused) (void)gpu->EndFusedLayer();
            return false;
        }
        if (captureActive) {
            // Per-layer fenced forward has completed: this is an authoritative
            // device readback, copied out before the next layer reuses the arena.
            float* dst = layerSnaps.data() +
                static_cast<size_t>(layer - lo) * modelWeights.hiddenDim;
            const bool ok = gpu->DownloadBuf(gpu->ArenaHidden(), dst,
                static_cast<uint32_t>(modelWeights.hiddenDim));
            if (ok) { ++captureRecorded; ++captureCompleted; }
            else    { ++captureFailed; }
            std::fprintf(stderr,
                "[CAPTURE_RECORDED] pos=%u layer=%u op=residual dl=%d\n",
                capturePosition, layer, ok ? 1 : 0);
            std::fflush(stderr);
            // Layer-0 operation-boundary snapshots.  After the per-layer fence
            // every arena buffer still holds its last-written value from this
            // layer, so these are completed device readbacks (no hot-path sync).
            // Hidden-sized buffers only (avoid over-reading K/V/intermediate).
            if (layer == 0) {
                auto dumpHidden = [&](const char* name, Gpu::DeviceBuf buf) {
                    std::vector<float> t(modelWeights.hiddenDim, 0.0f);
                    const bool dok = gpu->DownloadBuf(buf, t.data(),
                        static_cast<uint32_t>(modelWeights.hiddenDim));
                    if (dok) {
                        if (FILE* fp = std::fopen(name, "wb")) {
                            std::fwrite(t.data(), sizeof(float), t.size(), fp);
                            std::fclose(fp);
                        }
                    }
                    std::fprintf(stderr,
                        "[CAPTURE_OP] layer=0 buf=%s dl=%d\n", name, dok ? 1 : 0);
                    std::fflush(stderr);
                };
                dumpHidden("__gpu_resid.bin", gpu->ArenaResidual());
                dumpHidden("__gpu_normed.bin", gpu->ArenaNormed());
                dumpHidden("__gpu_ffndown.bin", gpu->ArenaDown());
                dumpHidden("__gpu_q.bin", gpu->ArenaQ());
            }
        }
    }
    if (captureActive) {
        const std::string modelTag = modelWeights.architecture.empty()
            ? std::string("deep2") : modelWeights.architecture;
        for (uint32_t layer = lo; layer <= hi; ++layer) {
            const float* src = layerSnaps.data() +
                static_cast<size_t>(layer - lo) * modelWeights.hiddenDim;
            // Unambiguous per-record identity: model, layer, operation, phase,
            // and token position are all bound into the record header.
            char modelIdent[64];
            std::snprintf(modelIdent, sizeof(modelIdent),
                "%s|layer=%u|op=residual|phase=%s|pos=%u",
                modelTag.c_str(), layer, capturePhase, capturePosition);
            char path[96];
            std::snprintf(path, sizeof(path),
                "__gpu_snap_pos%u_%s_layer%03u.bin",
                capturePosition, capturePhase, layer);
            const bool pub = rawrxd::deep2::snap::Write(
                path, modelIdent, capturePosition, src, 1,
                static_cast<uint32_t>(modelWeights.hiddenDim));
            if (pub) {
                ++capturePublished;
                std::fprintf(stderr,
                    "[CAPTURE_COMPLETED] pos=%u layer=%u payload_floats=%zu\n",
                    capturePosition, layer,
                    static_cast<size_t>(modelWeights.hiddenDim));
                std::fprintf(stderr,
                    "[CAPTURE_PUBLISHED] pos=%u layer=%u path=%s\n",
                    capturePosition, layer, path);
            } else {
                ++captureFailed;
                std::fprintf(stderr,
                    "[CAPTURE_PUBLISHED] pos=%u layer=%u path=%s pub=0\n",
                    capturePosition, layer, path);
            }
            std::fflush(stderr);
        }
        const int expected = static_cast<int>(hi - lo + 1);
        const bool capturePass = captureFailed == 0 &&
            captureRecorded == expected && capturePublished == expected;
        std::fprintf(stderr,
            "[CAPTURE_STATUS] pos=%u phase=%s recorded=%d completed=%d "
            "published=%d expected=%d failed=%d status=%s\n",
            capturePosition, capturePhase, captureRecorded, captureCompleted,
            capturePublished, expected, captureFailed,
            capturePass ? "PASS" : "FAIL");
        std::fflush(stderr);
    }
    if (!unfused && !gpu->EndFusedLayer()) {
        gpuForwardTrace("reject: contiguousRange EndFusedLayer");
        return false;
    }
    // G12: the token's GPU work has been submitted and fenced — the Beaconism
    // reservations acquired during this token are now complete. Drop the
    // request references (completion-driven reclamation; cached tensors stay
    // resident until budget pressure).
    CompleteBeaconismBids();
    if (!gpu->DownloadHidden(hostOut, static_cast<uint32_t>(modelWeights.hiddenDim))) {
        gpuForwardTrace("reject: contiguousRange DownloadHidden");
        return false;
    }
    if (gpuForwardTraceEnabled()) {
        double ss = 0.0;
        bool finite = true;
        for (uint32_t i = 0; i < static_cast<uint32_t>(modelWeights.hiddenDim); ++i) {
            const float v = hostOut[i];
            finite = finite && std::isfinite(v);
            if (std::isfinite(v)) ss += static_cast<double>(v) * static_cast<double>(v);
        }
        std::fprintf(stderr,
            "[GPU_FORWARD_OUTPUT] lo=%u hi=%u finite=%d norm=%.9e first=%.9e %.9e %.9e %.9e %.9e %.9e\n",
            lo, hi, finite ? 1 : 0, std::sqrt(ss),
            hostOut[0], hostOut[1], hostOut[2], hostOut[3], hostOut[4], hostOut[5]);
        std::fflush(stderr);
    }
    // S08 diagnostic: download the last layer's Q (valid post-submit checkpoint).
    {
        static bool s_lastQ = false;
        if (!s_lastQ)
        {
            s_lastQ = true;
            std::vector<float> qh(modelWeights.hiddenDim);
            bool qd = gpu->DownloadBuf(gpu->ArenaQ(), qh.data(),
                                       static_cast<uint32_t>(modelWeights.hiddenDim));
            std::fprintf(stderr, "[S08_LAST_Q] dl=%d q0..5=%.6e %.6e %.6e %.6e %.6e %.6e\n",
                         qd ? 1 : 0, qh[0], qh[1], qh[2], qh[3], qh[4], qh[5]);
            // First-nonfinite localization: was the Q2_K GEMV *input* finite?
            // ArenaHidden = uploaded hidden; ArenaNormed = RMSNorm output (GEMV
            // input). If normed is finite but Q is NaN -> the Q2_K GEMV (weights/
            // descriptor) is the culprit. If normed is NaN -> RMSNorm/input path.
            auto firstNonfinite = [](const std::vector<float>& v) -> unsigned long long {
                for (size_t i = 0; i < v.size(); ++i)
                    if (!std::isfinite(v[i])) return static_cast<unsigned long long>(i);
                return ~0ull;
            };
            auto countNonfinite = [](const std::vector<float>& v) -> int {
                int c = 0; for (float x : v) if (!std::isfinite(x)) ++c; return c;
            };
            std::vector<float> nh(modelWeights.hiddenDim, 0.0f);
            const bool nd = gpu->DownloadBuf(gpu->ArenaNormed(), nh.data(),
                                             static_cast<uint32_t>(modelWeights.hiddenDim));
            std::vector<float> hh(modelWeights.hiddenDim, 0.0f);
            const bool hd = gpu->DownloadBuf(gpu->ArenaHidden(), hh.data(),
                                             static_cast<uint32_t>(modelWeights.hiddenDim));
            std::fprintf(stderr,
                "[S08_INPUT_CHECK] normed_dl=%d normed_nonfinite=%d normed_first=%llu "
                "hidden_dl=%d hidden_nonfinite=%d hidden_first=%llu\n",
                nd ? 1 : 0, countNonfinite(nh), firstNonfinite(nh),
                hd ? 1 : 0, countNonfinite(hh), firstNonfinite(hh));
            std::fprintf(stderr, "[S08_OUTPUT_CHECK] q_nonfinite=%d q_first=%llu total=%zu\n",
                countNonfinite(qh), firstNonfinite(qh), qh.size());
            // Which rows stayed finite? Contiguous -> bounds/offset bug;
            // scattered -> broad shader/decode or descriptor fault.
            {
                std::fprintf(stderr, "[S08_FINITE_ROWS] idx:");
                int printed = 0;
                for (size_t i = 0; i < qh.size() && printed < 120; ++i)
                    if (std::isfinite(qh[i])) { std::fprintf(stderr, " %zu", i); ++printed; }
                std::fprintf(stderr, "\n");
                std::fflush(stderr);
            }
            std::fflush(stderr);
        }
    }
    // Decode-step layer-0 probe (fires once, on the first decode call). With
    // RAWRXD_GPU_PROBE_LAYER0=1 the range is layer 0 only, so these arenas hold
    // layer-0's decode output. A garbage ArenaAttn localizes the decode defect
    // to the attention; a sane ArenaAttn points to a later layer.
    {
        static bool s_decodeProbeDone = false;
        if (!s_decodeProbeDone && m_inDecode)
        {
            s_decodeProbeDone = true;
            const uint32_t dpos = kvCache ? static_cast<uint32_t>(kvCache->currentLength()) : 0u;
            auto firstNonfinite = [](const std::vector<float>& v) -> unsigned long long {
                for (size_t i = 0; i < v.size(); ++i)
                    if (!std::isfinite(v[i])) return static_cast<unsigned long long>(i);
                return ~0ull;
            };
            auto countNonfinite = [](const std::vector<float>& v) -> int {
                int c = 0; for (float x : v) if (!std::isfinite(x)) ++c; return c;
            };
            std::vector<float> attn(modelWeights.hiddenDim, 0.0f);
            const bool aok = gpu->DownloadBuf(gpu->ArenaAttn(), attn.data(),
                                              static_cast<uint32_t>(modelWeights.hiddenDim));
            std::vector<float> hid(modelWeights.hiddenDim, 0.0f);
            const bool hok = gpu->DownloadBuf(gpu->ArenaHidden(), hid.data(),
                                              static_cast<uint32_t>(modelWeights.hiddenDim));
            std::fprintf(stderr,
                "[DECODE_PROBE] pos=%u attn_dl=%d attn_nf=%d attn_first=%llu attn0..2=%.3e %.3e %.3e "
                "hid_dl=%d hid_nf=%d hid_first=%llu hid0..2=%.3e %.3e %.3e\n",
                dpos, aok ? 1 : 0, countNonfinite(attn), firstNonfinite(attn),
                (double)attn[0], (double)attn[1], (double)attn[2],
                hok ? 1 : 0, countNonfinite(hid), firstNonfinite(hid),
                (double)hid[0], (double)hid[1], (double)hid[2]);
            // Q2_K frozen comparison at a VALID post-submit sync point (ArenaQ is
            // written and the range fence has completed). Compares the GPU Q2_K
            // GEMV output to a CPU scalar reference on the same ArenaNormed + wq.
            {
                static bool s_q2kDone = false;
                const char* e = std::getenv("RAWRXD_Q2K_FROZEN");
                if (!s_q2kDone && e && e[0] == '1' && e[1] == '\0' &&
                    hi < modelWeights.layers.size()) {
                    s_q2kDone = true;
                    const auto& wq = modelWeights.layers[hi].wq;
                    if (wq.type == 10 && wq.data && wq.cols > 0 && wq.rows > 0) {
                        auto f16f = [](uint16_t h) -> float {
                            uint32_t sign = (uint32_t)(h & 0x8000u) << 16;
                            uint32_t exp = (h >> 10) & 0x1Fu, mant = h & 0x3FFu, bits;
                            if (exp == 0) { if (mant == 0) bits = sign; else { exp = 127-14; while ((mant & 0x400u)==0){mant<<=1;exp--;} mant &= 0x3FFu; bits = sign|(exp<<23)|(mant<<13); } }
                            else if (exp == 31) bits = sign | 0x7F800000u | (mant << 13);
                            else bits = sign | ((exp - 15 + 127) << 23) | (mant << 13);
                            float r; std::memcpy(&r, &bits, 4); return r;
                        };
                        const uint32_t rows = wq.rows, cols = wq.cols;
                        std::vector<float> inHost(cols, 0.0f), gpuOut(rows, 0.0f), cpuOut(rows, 0.0f);
                        gpu->DownloadBuf(gpu->ArenaNormed(), inHost.data(), cols);
                        bool ok = gpu->DownloadBuf(gpu->ArenaQ(), gpuOut.data(), rows);
                        const uint8_t* wb = (const uint8_t*)wq.data;
                        const uint32_t bpr = (cols + 255u) / 256u;
                        for (uint32_t r = 0; r < rows; ++r) {
                            const uint8_t* rowp = wb + (size_t)r * bpr * 84u;
                            float sum = 0.0f;
                            for (uint32_t j = 0; j < cols; ++j) {
                                uint32_t blk = j/256u, id = j%256u;
                                const uint8_t* b = rowp + blk*84u;
                                float d = f16f((uint16_t)(b[80]|(b[81]<<8)));
                                float dm = f16f((uint16_t)(b[82]|(b[83]<<8)));
                                uint32_t chunk=id/128u, within=id%128u;
                                uint32_t subB=within/32u, grp=(within%32u)/16u, pos=within%16u;
                                uint8_t ps = b[chunk*8u + subB*2u + grp];
                                float dl = d*float(ps & 15u), ml = dm*float(ps>>4u);
                                uint32_t qs = chunk*32u + grp*16u + pos, sh = subB*2u;
                                uint32_t q = (b[16u + qs] >> sh) & 3u;
                                sum += (dl*float(q) - ml) * inHost[j];
                            }
                            cpuOut[r] = sum;
                        }
                        double dot=0, na=0, nb2=0, maxabs=0; size_t bad=0, firstBad=(size_t)-1;
                        for (uint32_t r=0;r<rows;++r) {
                            if (!std::isfinite(gpuOut[r])||!std::isfinite(cpuOut[r])) { if(firstBad==(size_t)-1)firstBad=r; ++bad; continue; }
                            dot+=(double)gpuOut[r]*cpuOut[r]; na+=(double)gpuOut[r]*gpuOut[r]; nb2+=(double)cpuOut[r]*cpuOut[r];
                            double dd=std::fabs((double)gpuOut[r]-cpuOut[r]); if(dd>maxabs)maxabs=dd;
                        }
                        double cos=(na>0&&nb2>0)?dot/(std::sqrt(na)*std::sqrt(nb2)):0.0;
                        std::fprintf(stderr, "[Q2K_POSTSUBMIT] layer=%u dl=%d rows=%u cols=%u cos=%.6f maxabs=%.6g nonfinite=%zu first=%lld gpu0=%.4e cpu0=%.4e\n",
                            hi, ok?1:0, rows, cols, cos, maxabs, bad, (long long)firstBad, gpuOut[0], cpuOut[0]);
                        std::fflush(stderr);
                    }
                }
            }
            // Full-tensor dumps for CPU-vs-GPU parity (RAWRXD_DUMP_ATTN=1).
            // With RAWRXD_GPU_PROBE_LAYER0=1 these hold LAYER-0 decode tensors.
            {
                const char* dmp = std::getenv("RAWRXD_DUMP_ATTN");
                if (dmp && dmp[0] == '1') {
                    std::vector<float> nrm(modelWeights.hiddenDim, 0.0f);
                    gpu->DownloadBuf(gpu->ArenaNormed(), nrm.data(),
                                     static_cast<uint32_t>(modelWeights.hiddenDim));
                    auto wr = [](const char* p, const std::vector<float>& v) {
                        if (FILE* f = std::fopen(p, "wb")) {
                            std::fwrite(v.data(), sizeof(float), v.size(), f);
                            std::fclose(f);
                        }
                    };
                    wr("__gpu_normed.bin", nrm);
                    wr("__gpu_attn.bin", attn);
                    wr("__gpu_hid.bin", hid);
                    std::fprintf(stderr, "[GPU_DUMP] normed+attn+hid written hidden=%zu\n",
                                 modelWeights.hiddenDim);
                }
            }
            std::fflush(stderr);
        }
    }
    ++gpuFwd_.hostSyncBoundaries;
    return true;
}

bool Deep2Engine::forwardGpuMultiMap(const float* hostIn, float* hostOut) {
    if (!multiGpuLayerPlan_.active || multiGpuLayerPlan_.hybrid ||
        multiGpuLayerPlan_.gpuSlotCount == 0 ||
        multiGpuLayerPlan_.plannedCount != multiGpuLayerPlan_.gpuSlotCount)
        return false;
    const uint32_t hidden = static_cast<uint32_t>(modelWeights.hiddenDim);
    if (!hidden || !hostIn || !hostOut) return false;

    for (unsigned slot = 0; slot < multiGpuLayerPlan_.gpuSlotCount; ++slot) {
        if (!getVulkanComputeSlot(slot) || !ensureGpuForwardArena(slot))
            return false;
    }
    Gpu* first = getVulkanComputeSlot(0);
    if (!first || !first->UploadHidden(hostIn, hidden)) return false;
    ++gpuFwd_.hostSyncBoundaries;

    for (unsigned slot = 0; slot < multiGpuLayerPlan_.gpuSlotCount; ++slot) {
        const uint32_t lo = multiGpuLayerPlan_.rangeLo[slot];
        const uint32_t hi = multiGpuLayerPlan_.rangeHi[slot];
        if (lo > hi || hi >= modelWeights.layers.size()) return false;
        Gpu* current = getVulkanComputeSlot(slot);
        if (!current) return false;
        // Keep the multi-GPU lane on the same completion-safe submission
        // policy as forwardGpuContiguousRange.  A slot-wide fused command
        // buffer is especially dangerous here: SSM and attention layers reuse
        // the slot arenas, and pure-MoE layers intentionally cross the GPU /
        // host boundary to route and acquire expert ranges.  The per-layer
        // fence is the ownership boundary that makes CopyArenaHiddenTo and
        // host downloads valid.  Fused recording remains an explicit opt-in
        // for controlled bisects, never the production default.
        const char* fusedEnv = std::getenv("RAWRXD_GPU_FUSED");
        const bool forceUnfused = fusedEnv && fusedEnv[0] == '0' && fusedEnv[1] == '\0';
        const bool forceFused = fusedEnv && fusedEnv[0] == '1' && fusedEnv[1] == '\0';
        const bool packageBacked =
            dynamic_cast<Deep2::vwa::PackagePhysicalBackend*>(physicalBackendOwner_.get()) != nullptr;
        const bool fusedOptIn = forceFused || (packageBacked && !forceUnfused);
        // Z03-B: evaluate the recording policy INDEPENDENTLY for this slot's
        // assigned layer range.  A slot whose projections resolve to the
        // host-mediated BF16/MXFP4 path requires owned per-layer completion
        // boundaries; a native-only slot keeps the slot-wide fused recording
        // even when another slot requires host-consumer boundaries.  This does
        // not mutate the shared fusedOptIn state, so a later native slot is
        // never spuriously unfused.
        bool slotRequiresHostBoundary = false;
        for (uint32_t l = lo; l <= hi; ++l) {
            if (layerRequiresHostConsumerBoundary(modelWeights.layers[l])) {
                slotRequiresHostBoundary = true;
                break;
            }
        }
        const LayerRecordingPolicy slotPolicy =
            selectRecordingPolicy(slotRequiresHostBoundary);
        const bool slotFused =
            fusedOptIn && slotPolicy == LayerRecordingPolicy::NativeFused;
        if (fusedOptIn && !slotFused && gpuForwardTraceEnabled()) {
            std::fprintf(stderr,
                "[Z03B_RECORDING_POLICY] slot=%u lo=%u hi=%u host_consumer=1 -> owned boundaries\n",
                slot, lo, hi);
            std::fflush(stderr);
        }
        bool recording = false;
        auto beginLayerRecording = [&]() -> bool {
            if (recording) return true;
            if (!current->BeginFusedLayer()) return false;
            recording = true;
            return true;
        };
        auto endLayerRecording = [&]() -> bool {
            if (!recording) return true;
            if (!current->EndFusedLayer()) return false;
            recording = false;
            return true;
        };
        if (slotFused && !beginLayerRecording()) return false;
        for (uint32_t layer = lo; layer <= hi; ++layer) {
            const LayerWeights& lw = modelWeights.layers[layer];
            const bool pureMoeLayer = modelWeights.isMoE && !usableWeight(lw.wq) &&
                usableWeight(lw.moeRouter) && lw.attnNorm.hasLogicalBacking();
            if (pureMoeLayer && pureMoeVulkanOptIn()) {
                // Pure-MoE routing downloads the router result and acquires
                // expert ranges between dispatches. It cannot live inside the
                // slot-wide command buffer. Drain the preceding layers,
                // execute this layer with its own bounded submissions, then
                // resume the slot recording for the following layers.
                if (!endLayerRecording() ||
                    !forwardLayerGpuResident(layer, slot, false, false, true))
                    return false;
                if (slotFused && layer != hi && !beginLayerRecording()) return false;
                continue;
            }
            // Owned boundary when the slot is not fused (either the global
            // policy is unfused, or this slot requires host-consumer
            // boundaries); otherwise the layer joins the slot recording.
            if (!forwardLayerGpuResident(layer, slot, false, false, !slotFused)) {
                (void)endLayerRecording();
                return false;
            }
        }
        if (!endLayerRecording()) return false;
        if (slot + 1 < multiGpuLayerPlan_.gpuSlotCount) {
            Gpu* next = getVulkanComputeSlot(slot + 1);
            if (!next || !current->CopyArenaHiddenTo(*next, hidden)) return false;
            ++gpuFwd_.ownershipTransfers;
        }
    }

    Gpu* last = getVulkanComputeSlot(multiGpuLayerPlan_.gpuSlotCount - 1);
    if (!last || !last->DownloadHidden(hostOut, hidden)) return false;
    ++gpuFwd_.hostSyncBoundaries;
    return true;
}

    // ---- Increment 1: native Vulkan SSM operand binding + input projection ----
    bool Deep2Engine::ssmLayerReady(const LayerWeights &lw) const {
        // A Mamba-2/SSM layer is complete only when the fused input projection,
        // causal conv, gated norm, diagonal state and output projection are all
        // present.  This is an operand-readiness check, not a numerical claim.
        // The native recurrence consumes these vectors even when the GEMV and
        // convolution tensors are available.  Reject incomplete SSM layers
        // before dispatching any GPU work; no synthetic zero tensors.
        return lw.hasSSM && usableWeight(lw.ssmIn) && usableWeight(lw.ssmOut) &&
               usableWeight(lw.ssmConv1d) && usableWeight(lw.ssmConv1dBias) &&
               usableWeight(lw.ssmNorm) && usableWeight(lw.ssmA) &&
               usableWeight(lw.ssmD) && usableWeight(lw.ssmDtBias);
    }

    bool Deep2Engine::forwardLayerGpuSSM(size_t layerIdx, float *hidden) {
        if (layerIdx >= modelWeights.layers.size()) { gpuForwardTrace("ssm: bad layer index"); return false; }
        const LayerWeights &lw = modelWeights.layers[layerIdx];
        if (!ssmLayerReady(lw)) { gpuForwardTrace("ssm: operands incomplete"); return false; }
        if (!hidden || !vulkanEnabled_ || !vulkanInitialized_ || vulkanDevices_.empty()) {
            gpuForwardTrace("ssm: Vulkan not ready"); return false;
        }
        // Fused input projection: hidden -> [z | x | dt] via the existing real
        // Vulkan GEMV dispatch (the same per-op path used by attention/FFN).
        if (!lw.ssmIn.rows ||
            lw.ssmIn.rows > UINT32_MAX ||
            !config.hiddenDim ||
            config.hiddenDim > UINT32_MAX ||
            lw.ssmIn.cols != config.hiddenDim ||
            lw.ssmOut.rows != config.hiddenDim ||
            !lw.ssmOut.cols) {
            gpuForwardTrace("ssm: invalid projection geometry");
            return false;
        }
        const uint32_t projRows = static_cast<uint32_t>(lw.ssmIn.rows);
        static thread_local std::vector<float> proj;
        try {
            proj.resize(projRows);
        } catch (const std::bad_alloc&) {
            gpuForwardTrace("ssm: projection allocation failed");
            return false;
        }
        if (!tryVulkanGEMV(lw.ssmIn, hidden, proj.data(), projRows)) {
            gpuForwardTrace("ssm: input projection dispatch failed"); return false;
        }
        ++gpuFwd_.opSubmits;
        for (const float value : proj) {
            if (!std::isfinite(value)) {
                gpuForwardTrace("ssm: nonfinite GPU projection");
                return false;
            }
        }
        // Convolution, selective state update, gated RMSNorm and output
        // projection are implemented in increments 2-5.  The full layer is not
        // yet complete, so return false without publishing a partial result.
        gpuForwardTrace("ssm: input projection dispatched; conv/scan pending");
        return false;
    }

    bool Deep2Engine::tryGpuTokenForward(float* hidden) {
    if (!hidden) { gpuForwardTrace("reject: null hidden"); return false; }
    if (!modelWeights.loaded) { gpuForwardTrace("reject: model not loaded"); return false; }
    if (!vulkanEnabled_) { gpuForwardTrace("reject: Vulkan disabled"); return false; }
    if (!vulkanInitialized_) { gpuForwardTrace("reject: Vulkan not initialized"); return false; }
    if (vulkanDevices_.empty()) { gpuForwardTrace("reject: no Vulkan slots"); return false; }
    if (modelWeights.numLayers == 0) { gpuForwardTrace("reject: no layers"); return false; }
    if (modelWeights.useMLA) { gpuForwardTrace("info: MLA topology - GPU path will attempt"); }
    if (modelWeights.layers.size() < modelWeights.numLayers)
    {
        gpuForwardTrace("reject: incomplete layer vector");
        return false;
    }
    for (size_t i = 0; i < modelWeights.numLayers; ++i) {
        // Readiness is derived from the loaded tensors. MLA layers carry no
        // wk/wv projections, so a dense-only check rejects them as incomplete.
        const LayerWeights& lw = modelWeights.layers[i];
        const bool isMla = layerIsMla(lw);
        const bool isSsmOnly = lw.hasSSM && !usableWeight(lw.wq) &&
            lw.ssmIn.hasLogicalBacking() && lw.ssmOut.hasLogicalBacking() &&
            lw.ssmA.hasLogicalBacking() && lw.ssmD.hasLogicalBacking() &&
            lw.ssmConv1d.hasLogicalBacking() &&
            lw.ssmConv1dBias.hasLogicalBacking() &&
            lw.ssmDtBias.hasLogicalBacking() && lw.ssmNorm.hasLogicalBacking();
        const bool isMoeOnly = modelWeights.isMoE && !usableWeight(lw.wq) &&
            usableWeight(lw.moeRouter) && lw.attnNorm.hasLogicalBacking();
        const bool isStandardMoe =
            !isMla &&
            (!lw.moeGate.empty() || usableWeight(lw.moeRouter));
        const bool isAttentionOnly = lw.moeGate.empty() &&
            !usableWeight(lw.wGate) && !usableWeight(lw.wUp) &&
            !usableWeight(lw.wDown);
        const bool ready = isSsmOnly || isMoeOnly || isAttentionOnly
            ? true
            : (isMla
                ? mlaLayerReady(lw, modelWeights.isMoE)
            : (isStandardMoe
                ? (usableWeight(lw.attnNorm) && usableWeight(lw.wq) &&
                   usableWeight(lw.wk) && usableWeight(lw.wv) &&
                   usableWeight(lw.wo.hasLogicalBacking() ? lw.wo : lw.attnO) &&
                   usableWeight(mixerNormWeight(lw)) && usableWeight(lw.moeRouter) &&
                   ((!lw.moeGate.empty() &&
                     lw.moeGate.size() == lw.moeUp.size() &&
                     lw.moeGate.size() == lw.moeDown.size()) ||
                    (moeWeightProxy_ && moeWeightProxy_->IsAttached())))
                : denseLayerReady(lw)));
        if (isMoeOnly && !pureMoeVulkanOptIn()) {
            if (gpuForwardTraceEnabled()) {
                std::fprintf(stderr,
                    "[GPU_FORWARD_TRACE] reject: pure MoE Vulkan disabled by "
                    "RAWRXD_WHA_VULKAN_MOE=0\n");
                std::fflush(stderr);
            }
            return false;
        }
        if (!ready) {
            if (gpuForwardTraceEnabled()) {
                std::fprintf(stderr,
                    "[GPU_FORWARD_TRACE] reject: layer=%zu missing weights "
                    "mla=%d attnNorm=%d wq=%d wk=%d wv=%d wo=%d ffnNorm=%d gate=%d up=%d down=%d "
                    "attnKV_a_mqa=%d attnK_b=%d router=%d proxy=%d expertBanks=%zu/%zu/%zu\n",
                    i, isMla ? 1 : 0,
                    usableWeight(lw.attnNorm), usableWeight(lw.wq),
                    usableWeight(lw.wk), usableWeight(lw.wv),
                    usableWeight(lw.wo.hasLogicalBacking() ? lw.wo : lw.attnO),
                    usableWeight(mixerNormWeight(lw)), usableWeight(lw.wGate),
                    usableWeight(lw.wUp), usableWeight(lw.wDown),
                    usableWeight(lw.attnKV_a_mqa), usableWeight(lw.attnK_b),
                    usableWeight(lw.moeRouter),
                    (moeWeightProxy_ && moeWeightProxy_->IsAttached()) ? 1 : 0,
                    lw.moeGate.size(), lw.moeUp.size(), lw.moeDown.size());
                std::fflush(stderr);
            }
            return false;
        }
        const WeightTensor& wo = lw.wo.hasLogicalBacking() ? lw.wo : lw.attnO;
        // SSM-only layers have no attention output or dense FFN projection;
        // their complete logical tensor set was validated above.
        const bool ffnTypesOk = isStandardMoe || modelWeights.isMoE
            ? true
            : (supportedDenseWeight(lw.wGate) && supportedDenseWeight(lw.wUp) &&
               supportedDenseWeight(lw.wDown));
        const bool queryTypeOk = supportedDenseWeight(lw.wq) ||
            (supportedDenseWeight(lw.attnQ_a) && supportedDenseWeight(lw.attnQ_b));
        if (!isSsmOnly && !isMoeOnly && !isAttentionOnly && (!queryTypeOk ||
            !supportedDenseWeight(wo) ||
            !ffnTypesOk))
        {
            if (gpuForwardTraceEnabled()) {
                std::fprintf(stderr,
                    "[GPU_FORWARD_TRACE] reject: layer=%zu unsupported type "
                    "q=%d wo=%d gate=%d up=%d down=%d mla=%d moeOnly=%d attnOnly=%d\n",
                    i, lw.wq.type, wo.type,
                    lw.wGate.type, lw.wUp.type, lw.wDown.type,
                    isMla ? 1 : 0, isMoeOnly ? 1 : 0,
                    isAttentionOnly ? 1 : 0);
                std::fflush(stderr);
            }
            return false;
        }
        // MLA layers are no longer rejected here: the backend now provides a
        // real DispatchAttnDecodeMLA (pipeline bind + vkCmdDispatch) and
        // EnsureMlaAttn. forwardLayerGpuResident handles MLA per layer. If the
        // MLA kernel fails at runtime the per-layer trace reports it.
    }

    // Treat one complete token forward as a transaction.  Dispatch helpers
    // report submission success before the final fence is known, so counters
    // accumulated by a partially executed token cannot be published as a
    // successful resident-GPU witness.
    const GpuForwardCounters countersBefore = gpuFwd_;
    const uint64_t before = gpuFwd_.forwardLayers;
    bool ok = false;
    // Diagnostic capture (RAWRXD_SNAPSHOT_LAYERS=1) is defined only on the
    // single-range path (forwardGpuContiguousRange), where the per-layer fenced
    // readback is authoritative.  When capture is requested, pin execution to
    // that path instead of the multi-GPU map so the canonical hook is actually
    // reached.  This never changes normal production routing: it applies only
    // when the operator has explicitly enabled diagnostics.
    static const bool s_capturePinned = [] {
        const char* e = std::getenv("RAWRXD_SNAPSHOT_LAYERS");
        return e && e[0] == '1' && e[1] == '\0';
    }();
    if (multiGpuLayerPlan_.active && multiGpuLayerPlan_.gpuSlotCount > 1 &&
        !s_capturePinned)
        ok = forwardGpuMultiMap(hidden, hidden);
    else
        ok = forwardGpuContiguousRange(
            0, 0, static_cast<uint32_t>(modelWeights.numLayers - 1), hidden, hidden);
    if (!ok) {
        gpuFwd_ = countersBefore;
        ++gpuFwd_.forwardFallbacks;
        // A failed queue submission may leave the device in a lost state.
        // Do not retry the same device for the remainder of this generation;
        // the caller will use the explicit host reference path instead.
        gpuFwdCommitted_ = false;
        vulkanEnabled_ = false;
        gpuForwardTrace("reject: device forward failed; Vulkan lane disabled");
        std::fprintf(stderr, "[Deep2] GPU forward fault: Vulkan lane disabled for the "
                             "remainder of this request (falling back to host reference)\n");
        std::fflush(stderr);
        return false;
    }

    // Fail-closed output validation (invariant: a prefill position must not
    // advance to sampling unless its forward actually completed successfully).
    // A GPU dispatch can report submission success while producing a zero or
    // non-finite hidden state (e.g. bad weight residency or a kernel fault).
    // Such a result is NOT a completed forward: it would otherwise be mistaken
    // for success and silently emit empty/garbage tokens. Validate the
    // materialized host hidden state and, if invalid, treat the dispatch as
    // failed so the caller uses the explicit host reference path.
    {
        double sumsq = 0.0;
        bool finite = true;
        const size_t hd = static_cast<size_t>(config.hiddenDim);
        for (size_t i = 0; i < hd; ++i) {
            const float v = hidden[i];
            if (!std::isfinite(v)) { finite = false; break; }
            sumsq += static_cast<double>(v) * static_cast<double>(v);
        }
        const double norm = std::sqrt(sumsq);
        if (!finite || !(norm > 1.0e-12)) {
            gpuFwd_ = countersBefore;
            ++gpuFwd_.forwardFallbacks;
            gpuFwdCommitted_ = false;
            vulkanEnabled_ = false;
            gpuForwardTrace("reject: GPU forward produced invalid hidden state (norm/NaN)");
            std::fprintf(stderr, "[Deep2] GPU forward produced invalid hidden state "
                                 "(norm/NaN): Vulkan lane disabled (host fallback)\n");
            std::fflush(stderr);
            return false;
        }
    }

    gpuFwd_.gpuLayersLastToken = gpuFwd_.forwardLayers - before;
    ++gpuFwd_.liveDecodeResidentTokens;
    ++gpuFwd_.liveDecodeTokens;
    gpuFwdCommitted_ = true;
    return true;
}

} // namespace Deep2
