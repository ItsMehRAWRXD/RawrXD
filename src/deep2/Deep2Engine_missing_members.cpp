// ============================================================================
// Deep2Engine_missing_members.cpp — out-of-class Deep2Engine definitions
// ============================================================================
// Deep2Engine declares five members in Deep2Engine.h that Deep2Engine.cpp only
// ever CALLS. They are defined here so the engine links as a real program
// instead of leaving a hole in the symbol table.
//
// Every definition below is compiled from real engine state:
//   resetGpuForwardCounters  clears the engine's own GpuForwardCounters and the
//                            gemv/planned counters its getters expose.
//   gpuResidentDecodeEnabled reflects the real GPU-residency commit flag.
//   forwardTokenAllLayers    runs the real layer loop that Deep2Engine.cpp's
//                            B3_StageDigest path performs inline (same elastic
//                            prefetch, same forwardLayer call, same swap and
//                            final copy).
//   emit*Witnesses           use the engine's real witness emitter,
//                            Deep2GpuForward_Emit, over the real counters.
// ============================================================================
#include "Deep2Engine.h"
#include "Deep2GpuForward.hpp"
#include "ResidencyCounters.hpp"
#include "Deep2LivePath.hpp"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <exception>
#include <stdexcept>
#include <windows.h>

// ----------------------------------------------------------------------------
// Deep2Engine lives in namespace Deep2 (src/Deep2Engine.h:66); every definition
// below must be qualified the same way the declarations are.
// ----------------------------------------------------------------------------
namespace Deep2 {

const GpuForwardCounters& Deep2Engine::gpuForwardCounters() const {
    return gpuFwd_;
}

// ----------------------------------------------------------------------------
// resetGpuForwardCounters — clear the real forward-path counters.
// Mirrors what Deep2Engine::reset() does for gpuFwd_ and additionally clears
// the gemv/planned counters the public getters report, because this entry
// point is the one generate() calls at the start of a run.
// ----------------------------------------------------------------------------
void Deep2Engine::resetGpuForwardCounters() {
    gpuFwd_ = GpuForwardCounters{};
    vulkanGemvOk_ = 0;
    vulkanGemvFail_ = 0;
    vulkanUnplannedFallbacks_ = 0;
    plannedCpuGemvOps_ = 0;
    plannedGpuGemvOps_ = 0;
}

// ----------------------------------------------------------------------------
// gpuResidentDecodeEnabled — true when the GPU-resident forward arena has been
// committed. Nothing in the engine commits it yet, so this reports the flag
// truthfully rather than asserting a capability that does not exist.
// ----------------------------------------------------------------------------
bool Deep2Engine::gpuResidentDecodeEnabled() const {
    return gpuFwdCommitted_;
}

// Keep the public witness tied to the same predicate used by the emitted
// telemetry.  This must not report GPU residency merely because Vulkan was
// initialized or a device was discovered.
bool Deep2Engine::isRealGpuForward() const {
    return Deep2GpuForward_IsReal(
        gpuFwd_, gpuFwd_.hostForwardLayerCalls + gpuFwd_.cpuF32Expands);
}

// ----------------------------------------------------------------------------
// forwardTokenAllLayers — run one token through every model layer.
// This is the same control law Deep2Engine.cpp applies inline in its
// B3_StageDigest path: elastic prefetch of the next layer's weights, one
// forwardLayer call per layer, buffer swap, and a final copy back into the
// caller's hidden buffer. Returns false only on a real per-layer failure.
// ----------------------------------------------------------------------------
bool Deep2Engine::forwardTokenAllLayers(float* hidden, size_t seqLen) {
    if (!hidden) return false;
    if (modelWeights.numLayers == 0) return false;
    if (!attentionOutput) return false;
    {
        static bool s_pathLogged = false;
        if (!s_pathLogged) {
            s_pathLogged = true;
            const char* b3 = std::getenv("RAWRXD_STAGE_DIGEST");
            const char* snap = std::getenv("RAWRXD_SNAPSHOT_LAYERS");
            std::fprintf(stderr,
                "[FWD_PATH] forwardTokenAllLayers b3digest=%d snapshot=%d\n",
                b3 ? 1 : 0, (snap && snap[0] == '1') ? 1 : 0);
            std::fflush(stderr);
        }
    }
    if (const char* trace = std::getenv("DEEP2_GPU_FORWARD_TRACE"); trace && trace[0] == '1') {
        std::fprintf(stderr, "[GPU_FORWARD_TRACE] forwardTokenAllLayers seq=%zu vulkan=%d initialized=%d layers=%zu\n",
                     seqLen, vulkanEnabled_ ? 1 : 0, vulkanInitialized_ ? 1 : 0,
                     modelWeights.numLayers);
        std::fflush(stderr);
    }

    // VAL-051.7 instrumentation: count one forward pass per token forwarded.
    // BeginForward/EndForward were previously never invoked on this path, so
    // forwardCount stayed 0 while layerCount (RecordLayerTime) advanced — the
    // exact forwardCount=0 / layerCount=550 discrepancy. Bracket every real
    // forward here so totalForwardMs and forwardCount reflect actual tokens.
    ResidencyCounters::BeginForward();

    // Transactional GPU->host fallback: a GPU attempt can overwrite the caller's
    // hidden buffer (even with NaN) before it fails output validation. Preserve
    // the pristine input so the host fallback retries the token from a known-good
    // state instead of a corrupted buffer. Restoring execution counters alone is
    // NOT a rollback — the hidden state itself must be restored.
    const std::vector<float> savedHidden(hidden, hidden + config.hiddenDim);
    bool gpuAttempted = false;

    // Give the canonical resident Vulkan path first claim.  It returns false
    // for unsupported topologies or any failed device operation, preserving
    // the existing host implementation as the explicit compatibility path.
    // No GPU counter is promoted unless every layer completes on-device.
    gpuAttempted = true;
    if (tryGpuTokenForward(hidden)) { ResidencyCounters::EndForward(); return true; }
    // GPU path failed (or produced invalid output): restore the original input
    // hidden state before the host fallback so it cannot inherit GPU corruption.
    if (gpuAttempted)
    {
        // Diagnostic (RAWRXD_DUMP_PREROLLBACK=1): capture the GPU's ACTUAL output
        // BEFORE the transactional restore, which would otherwise hide the first
        // defective tensor. Reports nonfinite count / first index / head values.
        static const bool s_dumpPreRollback = [] {
            const char* e = std::getenv("RAWRXD_DUMP_PREROLLBACK");
            return e && e[0] == '1' && e[1] == '\0';
        }();
        if (s_dumpPreRollback)
        {
            int nf = 0;
            size_t first = static_cast<size_t>(-1);
            for (size_t i = 0; i < config.hiddenDim; ++i)
            {
                if (!std::isfinite(hidden[i])) { if (first == static_cast<size_t>(-1)) first = i; ++nf; }
            }
            std::fprintf(stderr,
                "[PRE_ROLLBACK] nonfinite=%d first=%llu h0..2=%.3e %.3e %.3e\n",
                nf, static_cast<unsigned long long>(first),
                hidden[0], hidden[1], hidden[2]);
            std::fflush(stderr);
        }
        std::memcpy(hidden, savedHidden.data(), config.hiddenDim * sizeof(float));
    }

    float* layerInput = hidden;
    float* layerOutput = attentionOutput;

    // CPU per-layer snapshot (RAWRXD_SNAPSHOT_LAYERS=1, decode only): capture
    // each layer's output (post-residual) before the ping-pong swap, for the
    // CPU-vs-GPU per-layer bisection. Writes __layer_snaps_cpu.bin.
    static const bool s_snapCpu = [] {
        const char* e = std::getenv("RAWRXD_SNAPSHOT_LAYERS");
        return e && e[0] == '1' && e[1] == '\0';
    }();
    std::vector<float> cpuSnaps;
    const bool snapCpuActive = s_snapCpu && m_inDecode && modelWeights.numLayers > 0;
    if (snapCpuActive)
        cpuSnaps.assign(static_cast<size_t>(modelWeights.numLayers) * config.hiddenDim, 0.0f);

    for (size_t layer = 0; layer < modelWeights.numLayers; ++layer) {
        // ── Batch 15: Prefetch next layer weights into residency ──
        if (elasticResidencyEnabled_ && elasticResidency_ && !vulkanEnabled_ &&
            layer + 1 < modelWeights.numLayers) {
            const size_t boost = static_cast<size_t>(LivePath_PrefetchBoost());
            const size_t target = layer + 1 + boost;
            if (target < modelWeights.numLayers) {
                const auto& nextLw = modelWeights.layers[target];
                auto prefetchWt = [&](const WeightTensor& wt) {
                    if (!wt.name.empty())
                        elasticResidency_->PrefetchToGpu(wt.name,
                                                        static_cast<uint32_t>(target));
                };
                prefetchWt(nextLw.wq); prefetchWt(nextLw.wk); prefetchWt(nextLw.wv);
                prefetchWt(nextLw.wo); prefetchWt(nextLw.attnNorm); prefetchWt(nextLw.ffnNorm);
                prefetchWt(nextLw.wGate); prefetchWt(nextLw.wUp); prefetchWt(nextLw.wDown);
            }
        }

        // Heap validation before each layer: catch silent buffer overflows
        // from previous operations that corrupt heap metadata without raising
        // an immediate access violation.
        if (!HeapValidate(GetProcessHeap(), 0, NULL))
        {
            fprintf(stderr,
                    "[HEAP_CORRUPT] detected before layer=%zu, stopping generation\n",
                    layer);
            fflush(stderr);
            return false;
        }

        auto layerT0 = std::chrono::high_resolution_clock::now();
        if (!safeForwardLayer(layer, layerInput, layerOutput, seqLen)) {
            ResidencyCounters::EndForward();
            return false;
        }
        auto layerT1 = std::chrono::high_resolution_clock::now();
        const double layerMs =
            std::chrono::duration<double, std::milli>(layerT1 - layerT0).count();
        ResidencyCounters::RecordLayerTime(layer, layerMs);

        if (snapCpuActive)
            std::memcpy(cpuSnaps.data() + layer * config.hiddenDim, layerOutput,
                        config.hiddenDim * sizeof(float));

        // Swap buffers: after the swap layerInput holds the layer's output.
        float* temp = layerInput;
        layerInput = layerOutput;
        layerOutput = temp;
    }

    if (snapCpuActive) {
        if (FILE* fp = std::fopen("__layer_snaps_cpu.bin", "wb")) {
            std::fwrite(cpuSnaps.data(), sizeof(float), cpuSnaps.size(), fp);
            std::fclose(fp);
            std::fprintf(stderr, "[CPU_LAYER_SNAP] wrote %zu floats (layers 0..%zu)\n",
                         cpuSnaps.size(), modelWeights.numLayers - 1);
            std::fflush(stderr);
        }
    }

    // The final hidden state is in layerInput after the last swap.
    if (layerInput != hidden) {
        memcpy(hidden, layerInput, static_cast<size_t>(config.hiddenDim) * sizeof(float));
    }
    ResidencyCounters::EndForward();
    return true;
}

// ----------------------------------------------------------------------------
// emitHotpathWitnesses — emit the real GPU-forward witness block.
// Deep2GpuForward_Emit writes to stdout once when handed stdout.
// ----------------------------------------------------------------------------
static uint64_t Deep2CpuFallbackTotal(const Deep2::GpuForwardCounters& c) {
    return c.hostForwardLayerCalls + c.cpuF32Expands;
}

void Deep2Engine::emitHotpathWitnesses() {
    Deep2GpuForward_Emit(stdout, gpuFwd_, Deep2CpuFallbackTotal(gpuFwd_));
    fflush(stdout);
}

// ----------------------------------------------------------------------------
// emitLiveDecodeWitnesses — same witness block, additionally mirrored to f.
// A null f keeps the emit on stdout only, matching Deep2GpuForward_Emit.
// ----------------------------------------------------------------------------
void Deep2Engine::emitLiveDecodeWitnesses(FILE* f) {
    Deep2GpuForward_Emit(f, gpuFwd_, Deep2CpuFallbackTotal(gpuFwd_));
    fflush(stdout);
}

// ----------------------------------------------------------------------------
// safeForwardLayer — SEH-safe wrapper around forwardLayer.  Catches access
// violations from buffer overflows during inference so the engine can return
// false and shut down cleanly instead of corrupting the heap and crashing
// during teardown.  This function has no local objects with destructors so
// __try/__except compiles here (unlike in forwardTokenAllLayers, which uses
// std::chrono::time_point and other RAII types).
// ----------------------------------------------------------------------------
bool Deep2Engine::safeForwardLayer(size_t layer, float* input, float* output, size_t seqLen)
{
    EXCEPTION_POINTERS* exceptionInfo = nullptr;
#if defined(_MSC_VER) && !defined(__GNUC__)
    __try
    {
        forwardLayer(layer, input, output, seqLen);
        return true;
    }
    __except ((exceptionInfo = GetExceptionInformation()),
              GetExceptionCode() == 0xE06D7363UL
                  ? EXCEPTION_CONTINUE_SEARCH
                  : EXCEPTION_EXECUTE_HANDLER)
    {
        const DWORD code = GetExceptionCode();
        const void* address = (exceptionInfo && exceptionInfo->ExceptionRecord)
                                  ? exceptionInfo->ExceptionRecord->ExceptionAddress
                                  : nullptr;
        ULONG_PTR faultAddress = 0;
        if (exceptionInfo && exceptionInfo->ExceptionRecord && exceptionInfo->ExceptionRecord->NumberParameters >= 2)
            faultAddress = exceptionInfo->ExceptionRecord->ExceptionInformation[1];
        fprintf(stderr,
                "[B3_ABORT] forwardLayer exception at layer=%zu code=0x%08lX "
                "instruction=%p fault=%p stopping generation\n",
                layer, static_cast<unsigned long>(code), address,
                reinterpret_cast<const void*>(faultAddress));
        // ASLR-independent location: log the module base and the RVA of the
        // faulting instruction so the exact null-dereference site can be
        // resolved offline (llvm-symbolizer --obj=deep2_openai_server.exe).
        {
            HMODULE exeMod = GetModuleHandleA(nullptr);
            const uintptr_t base = reinterpret_cast<uintptr_t>(exeMod);
            const uintptr_t addr = reinterpret_cast<uintptr_t>(address);
            const uintptr_t rva = (addr >= base) ? (addr - base) : 0;
            std::fprintf(stderr, "[B3_ABORT] module_base=%p instruction_rva=0x%llx\n",
                         static_cast<const void*>(exeMod),
                         static_cast<unsigned long long>(rva));
        }
        fflush(stderr);
        return false;
    }
#else
    try {
        forwardLayer(layer, input, output, seqLen);
        return true;
    } catch (...) {
        std::fprintf(stderr,
                     "[B3_ABORT] forwardLayer exception at layer=%zu "
                     "stopping generation\n", layer);
        std::fflush(stderr);
        return false;
    }
#endif
}

} // namespace Deep2
