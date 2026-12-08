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
#include <string>
#include <string_view>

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
    // general.architecture is a structured key, not arbitrary prose.
    // Match only known family prefixes at actual component boundaries.
    std::string a;
    a.reserve(architecture.size());
    for (unsigned char c : architecture) {
        if (c >= 'A' && c <= 'Z')
            c = static_cast<unsigned char>(c - 'A' + 'a');
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_' || c == '.'))
            return ArchClass::UNSUPPORTED;
        a.push_back(static_cast<char>(c));
    }
    if (a.empty()) return ArchClass::UNSUPPORTED;
    const auto family = [&](std::string_view prefix) {
        if (a.compare(0, prefix.size(), prefix.data(), prefix.size()) != 0)
            return false;
        if (a.size() == prefix.size()) return true;
        const char next = a[prefix.size()];
        return next == '-' || next == '_' || next == '.' ||
               (next >= '0' && next <= '9');
    };
    if (family("minimax") || family("mamba") ||
        family("nemotron_h") || family("nemotron-h") ||
        family("qwen35") || family("qwen3_5") || family("qwen3.5") ||
        family("gdn") || family("hybrid"))
        return ArchClass::HYBRID;
    if (family("mla") || family("deepseek") || family("kimi"))
        return ArchClass::MLA;
    if (family("sliding") || family("swa") || family("gpt-oss") ||
        family("gpt_oss") || family("gptoss"))
        return ArchClass::SLIDING_WINDOW;
    if (family("gqa") || family("grouped")) return ArchClass::GQA;
    if (family("mha") || family("multihead") || family("llama") ||
        family("qwen") || family("gemma") || family("phi") ||
        family("gpt"))
        return ArchClass::MHA;
    return ArchClass::UNSUPPORTED;
}

struct Witness {
    std::atomic<int> forwardEntered{0};
    std::atomic<int> attentionComplete{0};
    // Hybrid models must complete an independent recurrent-state path.
    std::atomic<int> recurrentStateComplete{0};
    std::atomic<int> outputFinite{0};
    std::atomic<int> outputShapeValid{0};
    std::atomic<int> productionDecodePath{0};
    std::atomic<int> unsafeUsed{0};
    std::atomic<int> fallbackUsed{0};
};

// Per-thread witness (defined in ArchCertAuthority.cpp); do not infer a
// cross-thread or cross-request certificate without explicit handoff.
Witness& W();

inline void Reset() {
    auto& w = W();
    w.forwardEntered = 0;
    w.attentionComplete = 0;
    w.recurrentStateComplete = 0;
    w.outputFinite = 0;
    w.outputShapeValid = 0;
    w.productionDecodePath = 0;
    w.unsafeUsed = 0;
    w.fallbackUsed = 0;
}

inline void NoteForwardEntered() {
    auto& w = W();
    // Each actual forward must earn a fresh completion witness. Unsafe and
    // fallback observations remain sticky until an explicit request Reset().
    w.attentionComplete = 0;
    w.recurrentStateComplete = 0;
    w.outputFinite = 0;
    w.outputShapeValid = 0;
    w.productionDecodePath = 0;
    w.forwardEntered = 1;
}
inline void NoteUnsafe() { W().unsafeUsed = 1; }
inline void NoteFallback() { W().fallbackUsed = 1; }

// Called only after a real attention forward pass produced a finite output
// buffer of length n on the production decode path (no unsafe/fallback path).
inline void NoteAttentionComplete(const float* out, std::size_t n) {
    auto& w = W();
    w.attentionComplete = 1;
    w.forwardEntered = 1;
    int finite = 1;
    if (out && n) {
        for (std::size_t i = 0; i < n; ++i) {
            if (!std::isfinite(out[i])) { finite = 0; break; }
        }
    } else {
        finite = 0;
    }
    // A later good layer cannot erase a prior nonfinite failure in this pass.
    if (!finite) w.unsafeUsed = 1;
    w.outputFinite = finite;
    w.outputShapeValid = (out && n > 0) ? 1 : 0;
    w.productionDecodePath = (finite && out && n > 0 &&
        w.unsafeUsed.load() == 0 && w.fallbackUsed.load() == 0) ? 1 : 0;
}

// Called only from a real recurrent-state kernel after its output exists.
// This witness does not replace SSM kernel parity or full hybrid certification.
inline bool NoteRecurrentStateComplete(const float* state, std::size_t n) {
    bool valid = state != nullptr && n > 0;
    if (valid) for (std::size_t i = 0; i < n; ++i)
        if (!std::isfinite(state[i])) { valid = false; break; }
    // A failed recurrent kernel is a hard failure for this inference pass.
    // A later valid callback may not rescue an earlier null, truncated or
    // nonfinite SSM state. Reset() is the only way to start a new certificate.
    auto& w = W();
    if (!valid) {
        w.unsafeUsed = 1;
        // Revoke the path flag as well as the product seal immediately.
        // A previously completed attention layer is not proof that the
        // complete hybrid forward remains on a valid production path.
        w.productionDecodePath = 0;
    }
    w.recurrentStateComplete = valid ? 1 : 0;
    return valid;
}

// Architecture-aware product seal. Never returns true for UNSUPPORTED, and
// never treats NOT_APPLICABLE as PASS.
inline bool ProductSealPass(ArchClass cls) {
    switch (cls) {
        case ArchClass::MLA: return MlaCertAuthority::ProductSealPass();
        case ArchClass::GQA:
        case ArchClass::MHA:
        case ArchClass::SLIDING_WINDOW:
        case ArchClass::HYBRID: break;
        default: return false; // unknown enum values never inherit a valid witness
    }
    auto& w = W();
    return w.forwardEntered.load() && w.attentionComplete.load() &&
           (cls != ArchClass::HYBRID || w.recurrentStateComplete.load()) &&
           w.outputFinite.load() && w.outputShapeValid.load() &&
           w.productionDecodePath.load() && !w.unsafeUsed.load() &&
           !w.fallbackUsed.load();
}

} // namespace ArchCert
} // namespace Deep2