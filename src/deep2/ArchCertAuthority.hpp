// ============================================================================
// ArchCertAuthority.hpp — architecture-aware REAP certification authority
// ----------------------------------------------------------------------------
// Replaces the unconditional MLA product seal with model-derived, architecture-
// specific certification. Applicability is derived from the authoritative GGUF
// general.architecture metadata and the validated runtime geometry.
//
//   MLA            -> real MLA forward-pass seal (MlaCertAuthority)
//   GQA / MHA / SW -> real attention forward-pass seal (this authority)
//   HYBRID         -> all applicable attention + recurrent-state seals
//   UNSUPPORTED    -> fail closed (never PASS)
//
// NOT_APPLICABLE is never treated as PASS: an unsupported architecture always
// returns false. A supported non-MLA architecture must earn its own real
// forward-pass witness; it does not inherit the MLA seal.
// ============================================================================
#pragma once
#include "MlaCertAuthority.hpp"
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cmath>
#include <string_view>
#include <string>

namespace Deep2 {
namespace ArchCert {

enum class ArchClass : std::uint8_t {
    MLA = 1,
    GQA = 2,
    MHA = 3,
    SLIDING_WINDOW = 4,
    HYBRID = 5,
    UNSUPPORTED = 0
};

inline const char* ClassName(ArchClass c) {
    switch (c) {
        case ArchClass::MLA: return "MLA";
        case ArchClass::GQA: return "GQA";
        case ArchClass::MHA: return "MHA";
        case ArchClass::SLIDING_WINDOW: return "SLIDING_WINDOW";
        case ArchClass::HYBRID: return "HYBRID";
        default: return "UNSUPPORTED";
    }
}

// Derive the certification class from the authoritative GGUF architecture key.
// The string is matched case-insensitively. Unknown architectures fail closed.
inline ArchClass Classify(const std::string& architecture) {
    // general.architecture is not untrusted prose. Substring matching
    // incorrectly classified "not-llama" and "fake-deepseek" as supported.
    std::string a;
    a.reserve(architecture.size());
    for (unsigned char c : architecture) {
        if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '-' || c == '.'))
            return ArchClass::UNSUPPORTED;
        a.push_back(static_cast<char>(c));
    }
    if (a.empty()) return ArchClass::UNSUPPORTED;
    const auto family = [&](std::string_view prefix) {
        if (a.compare(0, prefix.size(), prefix.data(), prefix.size()) != 0)
            return false;
        if (a.size() == prefix.size()) return true;
        const char c = a[prefix.size()];
        return c == '-' || c == '_' || c == '.' ||
               (c >= '0' && c <= '9');
    };
    if (family("minimax") || family("mamba") || family("gdn") ||
        family("hybrid") || family("qwen35") || family("qwen3.5"))
        return ArchClass::HYBRID;
    if (family("mla") || family("deepseek") || family("kimi"))
        return ArchClass::MLA;
    if (family("sliding") || family("swa"))
        return ArchClass::SLIDING_WINDOW;
    if (family("gqa") || family("grouped")) return ArchClass::GQA;
    if (family("mha") || family("multihead") || family("llama") ||
        family("qwen") || family("gemma") || family("phi") ||
        family("gpt")) return ArchClass::MHA;
    return ArchClass::UNSUPPORTED;
}

struct Witness {
    std::atomic<int> forwardEntered{0};
    std::atomic<int> attentionComplete{0};
    std::atomic<int> recurrentComplete{0};
    std::atomic<int> outputFinite{0};
    std::atomic<int> outputShapeValid{0};
    std::atomic<int> productionDecodePath{0};
    std::atomic<int> unsafeUsed{0};
    std::atomic<int> fallbackUsed{0};
};

// One process-wide witness (defined in ArchCertAuthority.cpp).
Witness& W();

inline void Reset() {
    auto& w = W();
    w.forwardEntered = 0;
    w.attentionComplete = 0;
    w.recurrentComplete = 0;
    w.outputFinite = 0;
    w.outputShapeValid = 0;
    w.productionDecodePath = 0;
    w.unsafeUsed = 0;
    w.fallbackUsed = 0;
}

inline void NoteForwardEntered() {
    auto& w = W();
    // A new forward pass must not inherit a preceding pass's successful
    // attention, tensor-shape or recurrent-state evidence. Preserve the
    // sticky unsafe/fallback flags until an explicit request Reset().
    w.attentionComplete = 0;
    w.recurrentComplete = 0;
    w.outputFinite = 0;
    w.outputShapeValid = 0;
    w.productionDecodePath = 0;
    w.forwardEntered = 1;
}
inline void NoteUnsafe() { W().unsafeUsed = 1; }
inline void NoteFallback() { W().fallbackUsed = 1; }
inline void NoteRecurrentStateComplete() {
    auto& w = W();
    // An isolated recurrent callback before forward entry, or after an
    // explicit fallback/unsafe path, is not independent production evidence.
    if (w.forwardEntered.load(std::memory_order_acquire) &&
        !w.fallbackUsed.load(std::memory_order_acquire) &&
        !w.unsafeUsed.load(std::memory_order_acquire))
        w.recurrentComplete = 1;
}

// Called only after a real attention forward pass produced a finite output
// buffer of length n on the production decode path (no unsafe/fallback path).
inline void NoteAttentionComplete(const float* out, std::size_t n) {
    auto& w = W();
    // An attention-complete hook issued before a production forward entry
    // cannot be promoted to proof later by calling NoteForwardEntered.
    if (!w.forwardEntered.load(std::memory_order_acquire)) {
        w.attentionComplete = 0;
        w.outputFinite = 0;
        w.outputShapeValid = 0;
        w.productionDecodePath = 0;
        return;
    }
    w.attentionComplete = 1;
    int finite = 1;
    if (out && n) {
        for (std::size_t i = 0; i < n; ++i) {
            if (!std::isfinite(out[i])) { finite = 0; break; }
        }
    } else {
        finite = 0;
    }
    // Any nonfinite or missing attention result poisons this request's
    // certification until Reset(). A later good layer must not mask an
    // earlier invalid layer's logits.
    if (!finite) w.unsafeUsed = 1;
    w.outputFinite = finite;
    w.outputShapeValid = (out && n > 0) ? 1 : 0;
    w.productionDecodePath = (finite && out && n > 0 &&
        w.unsafeUsed.load() == 0 && w.fallbackUsed.load() == 0) ? 1 : 0;
}

// Architecture-aware product seal. Never returns true for UNSUPPORTED, and
// never treats NOT_APPLICABLE as PASS.
inline bool ProductSealPass(ArchClass cls) {
    if (cls == ArchClass::MLA)
        return MlaCertAuthority::ProductSealPass();
    // A corrupted/unknown enum value is never a supported family.
    // The previous default allowed static_cast<ArchClass>(255) to inherit
    // a valid attention witness.
    switch (cls) {
        case ArchClass::GQA:
        case ArchClass::MHA:
        case ArchClass::SLIDING_WINDOW:
        case ArchClass::HYBRID: break;
        default: return false;
    }
    auto& w = W();
    return w.forwardEntered.load() && w.attentionComplete.load() &&
           w.outputFinite.load() && w.outputShapeValid.load() &&
           w.productionDecodePath.load() && !w.unsafeUsed.load() &&
           !w.fallbackUsed.load() &&
           (cls != ArchClass::HYBRID || w.recurrentComplete.load());
}

} // namespace ArchCert
} // namespace Deep2