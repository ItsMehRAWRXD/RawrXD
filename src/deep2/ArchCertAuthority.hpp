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
    std::string a;
    a.reserve(architecture.size());
    for (char c : architecture)
        a.push_back(static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c));
    if (a.empty()) return ArchClass::UNSUPPORTED;
    // Hybrid / recurrent-state first (minimax, mamba, qwen35 gdn).
    if (a.find("minimax") != std::string::npos ||
        a.find("mamba") != std::string::npos ||
        a.find("nemotron_h") != std::string::npos ||
        a.find("nemotron-h") != std::string::npos ||
        a.find("qwen35") != std::string::npos ||
        a.find("qwen3_5") != std::string::npos ||
        a.find("gdn") != std::string::npos ||
        a.find("hybrid") != std::string::npos)
        return ArchClass::HYBRID;
    if (a.find("mla") != std::string::npos ||
        a.find("deepseek") != std::string::npos ||
        a.find("kimi") != std::string::npos)
        return ArchClass::MLA;
    if (a.find("sliding") != std::string::npos ||
        a.find("gpt-oss") != std::string::npos ||
        a.find("gpt_oss") != std::string::npos ||
        a.find("gptoss") != std::string::npos ||
        a.find("swa") != std::string::npos)
        return ArchClass::SLIDING_WINDOW;
    if (a.find("gqa") != std::string::npos ||
        a.find("grouped") != std::string::npos)
        return ArchClass::GQA;
    if (a.find("mha") != std::string::npos ||
        a.find("multihead") != std::string::npos ||
        a.find("llama") != std::string::npos ||
        a.find("qwen") != std::string::npos ||
        a.find("gemma") != std::string::npos ||
        a.find("phi") != std::string::npos ||
        a.find("gpt") != std::string::npos)
        return ArchClass::MHA;
    return ArchClass::UNSUPPORTED;
}

struct Witness {
    std::atomic<int> forwardEntered{0};
    std::atomic<int> attentionComplete{0};
    // Hybrid architectures require an independent recurrent-state forward witness.
    std::atomic<int> recurrentStateComplete{0};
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
    w.recurrentStateComplete = 0;
    w.outputFinite = 0;
    w.outputShapeValid = 0;
    w.productionDecodePath = 0;
    w.unsafeUsed = 0;
    w.fallbackUsed = 0;
}

inline void NoteForwardEntered() { W().forwardEntered = 1; }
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
    w.outputFinite = finite;
    w.outputShapeValid = (out && n > 0) ? 1 : 0;
    w.productionDecodePath = (finite && out && n > 0 &&
        w.unsafeUsed.load() == 0 && w.fallbackUsed.load() == 0) ? 1 : 0;
}

// Only the actual recurrent-state kernel path may call this after producing
// its output. Attention-only execution cannot certify a hybrid model.
inline bool NoteRecurrentStateComplete(const float* state, std::size_t n) {
    bool valid = state != nullptr && n > 0;
    if (valid) {
        for (std::size_t i = 0; i < n; ++i) {
            if (!std::isfinite(state[i])) { valid = false; break; }
        }
    }
    W().recurrentStateComplete = valid ? 1 : 0;
    return valid;
}

// Architecture-aware product seal. Never returns true for UNSUPPORTED, and
// never treats NOT_APPLICABLE as PASS.
inline bool ProductSealPass(ArchClass cls) {
    // Only registered architecture classes may acquire a release seal.
    // Casting arbitrary metadata integers to ArchClass must not grant a pass.
    switch (cls) {
        case ArchClass::MLA:
            return MlaCertAuthority::ProductSealPass();
        case ArchClass::GQA:
        case ArchClass::MHA:
        case ArchClass::SLIDING_WINDOW:
        case ArchClass::HYBRID:
            break;
        default:
            return false;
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