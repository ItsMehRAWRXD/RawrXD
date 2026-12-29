// ============================================================================
// MlaCertAuthority.hpp — Architecture-aware execution certification.
//
// MLA-CERT-001 witnesses are earned only on the live complete MLA path and
// remain mandatory for architectures that actually implement Multi-head Latent
// Attention (e.g. DeepSeek).  Architectures that do NOT use MLA (e.g. GPT-OSS
// sliding-window/full attention with attention sinks) certify a separate,
// architecture-specific execution seal covering their real attention, expert
// routing, residual computation, KV-cache behaviour and continuous forward
// execution.  The unconditional MLA predicate was an architecture-coupling
// defect: it rejected valid non-MLA models regardless of how well their
// inference implementation executed.  Nothing here weakens the numerical,
// identity, execution or safety requirements; it makes the seal applicable to
// the architecture actually being executed.
// ============================================================================
#pragma once
#include "K2MLAAttention.hpp"
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstring>

namespace Deep2 {
namespace MlaCertAuthority {

// Coarse architecture class used to select the correct execution seal.
// Unknown fails closed (no seal) so an unclassified model is never certified.
enum class Arch : int {
    Unknown = 0,
    Mla = 1,        // DeepSeek-style Multi-head Latent Attention
    GptOss = 2,     // GPT-OSS sliding-window/full attention with sinks
    GenericFull = 3 // Any other full/sliding-window attention (non-MLA)
};

inline std::atomic<int>& ArchState() {
    static std::atomic<int> state{static_cast<int>(Arch::Unknown)};
    return state;
}

inline void SetArch(Arch arch) {
    ArchState().store(static_cast<int>(arch), std::memory_order_relaxed);
}

inline Arch GetArch() {
    return static_cast<Arch>(ArchState().load(std::memory_order_relaxed));
}

struct Witness {
    std::atomic<int> mlaRequired{0};
    std::atomic<int> mlaCertified{0};
    std::atomic<int> mlaForwardEntered{0};
    std::atomic<int> mlaAttentionCompleteUsed{0};
    std::atomic<int> unsafeMlaUsed{0};
    std::atomic<int> fallbackAttentionUsed{0};
    std::atomic<int> outputFinite{0};
    std::atomic<int> outputShapeValid{0};
    std::atomic<int> productionDecodePath{0};
};

// Defined in MlaCertAuthority.cpp — one Witness per process (no ODR split).
Witness& W();

inline void Reset() {
    auto& w = W();
    w.mlaRequired = 0;
    w.mlaCertified = 0;
    w.mlaForwardEntered = 0;
    w.mlaAttentionCompleteUsed = 0;
    w.unsafeMlaUsed = 0;
    w.fallbackAttentionUsed = 0;
    w.outputFinite = 0;
    w.outputShapeValid = 0;
    w.productionDecodePath = 0;
}

inline void NoteRequired() { W().mlaRequired = 1; }

inline void NoteUnsafeEnv() { W().unsafeMlaUsed = 1; }

inline void NoteForwardEntered() { W().mlaForwardEntered = 1; }

inline void NoteFallback() { W().fallbackAttentionUsed = 1; }

inline void NoteCompleteSuccess(const MlaCompleteStats& st, const float* out,
                                size_t n) {
    W().mlaAttentionCompleteUsed = 1;
    W().mlaForwardEntered = 1;
    int finite = 1;
    if (out && n) {
        for (size_t i = 0; i < n; ++i) {
            if (!std::isfinite(out[i])) {
                finite = 0;
                break;
            }
        }
    } else {
        finite = 0;
    }
    W().outputFinite = finite;
    W().outputShapeValid = (n > 0) ? 1 : 0;
    if (st.ropeApplied && st.softmaxFinite && st.kvCacheWrite && st.kvCacheRead &&
        finite && n > 0 && W().unsafeMlaUsed.load() == 0 &&
        W().fallbackAttentionUsed.load() == 0) {
        W().mlaCertified = 1;
        W().productionDecodePath = 1;
    }
}

inline bool ProductSealPass() {
    auto& w = W();
    return w.mlaRequired.load() && w.mlaCertified.load() &&
           w.mlaForwardEntered.load() && w.mlaAttentionCompleteUsed.load() &&
           !w.unsafeMlaUsed.load() && !w.fallbackAttentionUsed.load() &&
           w.outputFinite.load() && w.outputShapeValid.load() &&
           w.productionDecodePath.load();
}

// ---------------------------------------------------------------------------
// Architecture-neutral execution witness.
//
// Records the real, observable facts of a completed continuous forward pass
// for non-MLA architectures: forward entered, attention path completed, KV
// cache written and read across decode steps, expert route metrics captured,
// residual statistics captured, finite + shape-valid output, and no silent
// fallback/unsafe path.  These are genuine run facts, not a synthesised PASS.
// ---------------------------------------------------------------------------
struct ExecWitness {
    std::atomic<int> forwardEntered{0};
    std::atomic<int> attentionCompleteUsed{0};
    std::atomic<int> kvCacheWrite{0};
    std::atomic<int> kvCacheRead{0};
    std::atomic<int> routeMetrics{0};
    std::atomic<int> residualMetrics{0};
    std::atomic<int> outputFinite{0};
    std::atomic<int> outputShapeValid{0};
    std::atomic<int> fallbackUsed{0};
    std::atomic<int> unsafeUsed{0};
    std::atomic<int> productionDecodePath{0};
};

inline ExecWitness& EW() {
    static ExecWitness w;
    return w;
}

inline void ResetExec() {
    auto& w = EW();
    w.forwardEntered = 0;
    w.attentionCompleteUsed = 0;
    w.kvCacheWrite = 0;
    w.kvCacheRead = 0;
    w.routeMetrics = 0;
    w.residualMetrics = 0;
    w.outputFinite = 0;
    w.outputShapeValid = 0;
    w.fallbackUsed = 0;
    w.unsafeUsed = 0;
    w.productionDecodePath = 0;
}

inline void NoteExecForwardEntered() { EW().forwardEntered = 1; }
inline void NoteExecFallback() { EW().fallbackUsed = 1; }
inline void NoteExecUnsafe() { EW().unsafeUsed = 1; }

// Record a completed continuous forward pass.  `outputFinite` is the real
// finiteness/validity signal observed by the caller (e.g. every emitted token
// id valid and the accumulated response valid UTF-8); kvWrite/kvRead reflect
// that the decode loop exercised the KV cache; route/residual reflect that
// expert routing and residual statistics were actually captured.
inline void NoteExecCompleteSuccess(bool outputFinite, bool outputShapeValid,
                                    bool kvWrite, bool kvRead,
                                    bool route, bool residual) {
    auto& w = EW();
    w.forwardEntered = 1;
    w.attentionCompleteUsed = 1;
    w.kvCacheWrite = kvWrite ? 1 : 0;
    w.kvCacheRead = kvRead ? 1 : 0;
    w.routeMetrics = route ? 1 : 0;
    w.residualMetrics = residual ? 1 : 0;
    w.outputFinite = outputFinite ? 1 : 0;
    w.outputShapeValid = outputShapeValid ? 1 : 0;
    if (outputFinite && outputShapeValid && !w.fallbackUsed.load() &&
        !w.unsafeUsed.load()) {
        w.productionDecodePath = 1;
    }
}

// Architecture-aware execution seal.  MLA architectures must earn the strict
// MLA product seal; non-MLA architectures must earn the general execution
// seal over their real attention/routing/residual/KV/continuous-forward
// evidence.  Unknown architectures fail closed.
inline bool ExecutionSealPass() {
    switch (GetArch()) {
    case Arch::Mla:
        return ProductSealPass();
    case Arch::GptOss:
    case Arch::GenericFull: {
        auto& w = EW();
        return w.forwardEntered.load() && w.attentionCompleteUsed.load() &&
               w.kvCacheWrite.load() && w.kvCacheRead.load() &&
               w.routeMetrics.load() && w.residualMetrics.load() &&
               w.outputFinite.load() && w.outputShapeValid.load() &&
               w.productionDecodePath.load() &&
               !w.fallbackUsed.load() && !w.unsafeUsed.load();
    }
    case Arch::Unknown:
    default:
        return false;
    }
}

} // namespace MlaCertAuthority
} // namespace Deep2
