#pragma once
// ============================================================================
// ReapDensePlanner.hpp — Dense tensor-role classification + static sensitivity
// + profile-driven target-precision selection for PHYSICAL quantization.
//
// Scope (v1): dense (non-MoE) models. Expert reduction is NOT applied here
// (see ReapMixedPrecisionPlanner for MoE experts). This planner only decides a
// per-tensor TARGET TYPE; the actual encoding is performed by the encoder
// registry (canEncode) and the transformed writer.
//
// Design: fail-closed. Unknown roles default to PROTECTED (preserve). Only
// encoder-supported conversions are ever selected. Static sensitivity is a
// documented role-based ESTIMATE, never represented as measured importance.
// ============================================================================
#include <cstdint>
#include <cctype>
#include <string>

namespace Deep2 { namespace ReapQuant {

// GGML tensor type codes (subset; matches GGUFLoader typeGeometry).
constexpr uint32_t kTypeF32 = 0, kTypeF16 = 1, kTypeQ8_0 = 8, kTypeQ2_K = 10,
                   kTypeQ3_K = 11, kTypeQ4_K = 12, kTypeQ5_K = 13, kTypeQ6_K = 14,
                   kTypeBF16 = 30;

enum class TensorRole : uint8_t {
    EMBEDDING, LM_HEAD, ATTENTION_Q, ATTENTION_K, ATTENTION_V, ATTENTION_QKV,
    ATTENTION_OUTPUT, FFN_GATE, FFN_UP, FFN_DOWN, NORMALIZATION,
    SSM_STATE, SSM_CONVOLUTION, SSM_PROJECTION, ROUTER, SHARED_EXPERT,
    ROUTED_EXPERT, UNKNOWN
};

enum class Sensitivity : uint8_t { PROTECTED = 0, HIGH = 1, MODERATE = 2, LOW = 3 };

enum class QuantProfile : uint8_t { PRESERVE = 0, BALANCED = 1, ULTRA = 2, MINIMUM = 3 };

inline const char* TensorRoleName(TensorRole r) noexcept {
    switch (r) {
    case TensorRole::EMBEDDING: return "EMBEDDING";
    case TensorRole::LM_HEAD: return "LM_HEAD";
    case TensorRole::ATTENTION_Q: return "ATTENTION_Q";
    case TensorRole::ATTENTION_K: return "ATTENTION_K";
    case TensorRole::ATTENTION_V: return "ATTENTION_V";
    case TensorRole::ATTENTION_QKV: return "ATTENTION_QKV";
    case TensorRole::ATTENTION_OUTPUT: return "ATTENTION_OUTPUT";
    case TensorRole::FFN_GATE: return "FFN_GATE";
    case TensorRole::FFN_UP: return "FFN_UP";
    case TensorRole::FFN_DOWN: return "FFN_DOWN";
    case TensorRole::NORMALIZATION: return "NORMALIZATION";
    case TensorRole::SSM_STATE: return "SSM_STATE";
    case TensorRole::SSM_CONVOLUTION: return "SSM_CONVOLUTION";
    case TensorRole::SSM_PROJECTION: return "SSM_PROJECTION";
    case TensorRole::ROUTER: return "ROUTER";
    case TensorRole::SHARED_EXPERT: return "SHARED_EXPERT";
    case TensorRole::ROUTED_EXPERT: return "ROUTED_EXPERT";
    default: return "UNKNOWN";
    }
}

// Classify a tensor role from its GGUF name. Architecture-agnostic name
// contracts first; unknown -> UNKNOWN (caller preserves).
inline TensorRole classifyTensorRole(const std::string& name) {
    std::string n;
    n.reserve(name.size());
    for (char c : name) n.push_back(char(std::tolower(static_cast<unsigned char>(c))));
    auto has = [&](const char* s) { return n.find(s) != std::string::npos; };
    if (has("token_embd") || has("embed_tokens") || has("embedding")) return TensorRole::EMBEDDING;
    if (has("output.weight") || has("lm_head")) return TensorRole::LM_HEAD;
    if (has("norm")) return TensorRole::NORMALIZATION;
    if (has("qkv")) return TensorRole::ATTENTION_QKV;
    if (has("attn_q") || has(".q_proj") || has("query")) return TensorRole::ATTENTION_Q;
    if (has("attn_k") || has(".k_proj") || has("key")) return TensorRole::ATTENTION_K;
    if (has("attn_v") || has(".v_proj") || has("value")) return TensorRole::ATTENTION_V;
    if (has("attn_output") || has("attn_out") || has("o_proj") || has("out_proj")) return TensorRole::ATTENTION_OUTPUT;
    if (has("ssm") && has("conv")) return TensorRole::SSM_CONVOLUTION;
    if (has("ssm") && has("proj")) return TensorRole::SSM_PROJECTION;
    if (has("ssm")) return TensorRole::SSM_STATE;
    if (has("shared_expert")) return TensorRole::SHARED_EXPERT;
    if (has("ffn_gate")) return TensorRole::FFN_GATE;
    if (has("ffn_up")) return TensorRole::FFN_UP;
    if (has("ffn_down")) return TensorRole::FFN_DOWN;
    if (has("router") || has("gate.weight")) return TensorRole::ROUTER;
    if (has("expert")) return TensorRole::ROUTED_EXPERT;
    return TensorRole::UNKNOWN;
}

// Documented conservative static sensitivity (role-based ESTIMATE, not measured).
inline Sensitivity staticSensitivity(TensorRole r) noexcept {
    switch (r) {
    case TensorRole::NORMALIZATION:
    case TensorRole::ROUTER:
    case TensorRole::SSM_STATE:
    case TensorRole::SSM_CONVOLUTION:
    case TensorRole::SSM_PROJECTION:
        return Sensitivity::PROTECTED;
    case TensorRole::EMBEDDING:
    case TensorRole::LM_HEAD:
    case TensorRole::ATTENTION_Q:
    case TensorRole::ATTENTION_K:
    case TensorRole::ATTENTION_V:
    case TensorRole::ATTENTION_QKV:
        return Sensitivity::HIGH;
    case TensorRole::ATTENTION_OUTPUT:
    case TensorRole::FFN_GATE:
    case TensorRole::FFN_UP:
        return Sensitivity::MODERATE;
    case TensorRole::FFN_DOWN:
    case TensorRole::SHARED_EXPERT:
    case TensorRole::ROUTED_EXPERT:
        return Sensitivity::LOW;
    default:
        return Sensitivity::PROTECTED; // UNKNOWN -> preserve
    }
}

// Encoder capability registry.
// Authoritative general conversion capability source: ReapGeneralEncoder.hpp
// (isDecodableSrc / isEncodableDst). The matrix below MIRRORS that source —
// keep the two in lockstep (verified 24/24 by reap_general_encoder_test).
//   Sources: F32, F16, BF16, Q4_K   Targets: Q8_0, Q6_K, Q5_K, Q4_K, Q3_K, Q2_K
// Distinguish encoder support from decoder support; do not claim more.
inline bool isGeneralSrc(uint32_t t) noexcept {
    return t == kTypeF32 || t == kTypeF16 || t == kTypeBF16 || t == kTypeQ4_K;
}
inline bool isGeneralDst(uint32_t t) noexcept {
    return t == kTypeQ8_0 || t == kTypeQ6_K || t == kTypeQ5_K ||
           t == kTypeQ4_K || t == kTypeQ3_K || t == kTypeQ2_K;
}
inline bool canEncode(uint32_t srcType, uint32_t dstType) noexcept {
    if (srcType == dstType) return true;                       // COPY_EXACT
    if (srcType == kTypeQ4_K && dstType == kTypeQ2_K) return true; // specialized
    return isGeneralSrc(srcType) && isGeneralDst(dstType);     // general registry
}

// Conversion class for authorization / reporting.
enum class ConvClass : uint8_t { COPY_EXACT, FIRST_GENERATION, LOSSY_REQUANT, PRECISION_EXPANSION, UNSUPPORTED };
inline ConvClass classifyConv(uint32_t srcType, uint32_t dstType) noexcept {
    if (srcType == dstType) return ConvClass::COPY_EXACT;
    if (!canEncode(srcType, dstType)) return ConvClass::UNSUPPORTED;
    // Precision expansion: quantized -> higher-bitrate (does NOT restore info).
    if ((srcType == kTypeQ4_K) && (dstType == kTypeQ8_0 || dstType == kTypeQ6_K || dstType == kTypeQ5_K))
        return ConvClass::PRECISION_EXPANSION;
    // First-generation: high-precision source (F32/F16/BF16) -> quantized.
    if (srcType == kTypeF32 || srcType == kTypeF16 || srcType == kTypeBF16)
        return ConvClass::FIRST_GENERATION;
    // Otherwise quantized->quantized lossy requantization.
    return ConvClass::LOSSY_REQUANT;
}

// Select the target type for one tensor under a profile. Fail-closed: if the
// chosen reduction is not encoder-supported, keep the source type.
inline uint32_t selectTargetType(uint32_t srcType, TensorRole role, QuantProfile profile) noexcept {
    if (profile == QuantProfile::PRESERVE) return srcType;
    const Sensitivity s = staticSensitivity(role);
    uint32_t desired = srcType;
    if (srcType == kTypeQ4_K) {
        // Existing specialized path: Q4_K -> Q2_K for non-protected roles.
        switch (profile) {
        case QuantProfile::BALANCED:
            if (s == Sensitivity::LOW || s == Sensitivity::MODERATE) desired = kTypeQ2_K;
            break;
        case QuantProfile::ULTRA:
        case QuantProfile::MINIMUM:
            if (s != Sensitivity::PROTECTED) desired = kTypeQ2_K;
            break;
        default: break;
        }
    } else if (srcType == kTypeF32 || srcType == kTypeF16 || srcType == kTypeBF16) {
        // First-generation quantization from high-precision sources.
        switch (profile) {
        case QuantProfile::BALANCED:
            if (s == Sensitivity::LOW) desired = kTypeQ5_K;
            else if (s == Sensitivity::MODERATE) desired = kTypeQ4_K;
            break;
        case QuantProfile::ULTRA:
            if (s == Sensitivity::LOW) desired = kTypeQ3_K;
            else if (s == Sensitivity::MODERATE) desired = kTypeQ4_K;
            else if (s == Sensitivity::HIGH) desired = kTypeQ5_K;
            break;
        case QuantProfile::MINIMUM:
            if (s != Sensitivity::PROTECTED) desired = kTypeQ2_K;
            break;
        default: break;
        }
    }
    return canEncode(srcType, desired) ? desired : srcType;
}

}} // namespace Deep2::ReapQuant