// K2MLAAttention.cpp — Gate 12 RoPE + softmax + KV attention
#include "K2MLAAttention.hpp"
#include "K2KVCache.hpp"
#include <algorithm>
#include <cmath>
#include <cstring>
#include <vector>

namespace Deep2 {
namespace {

// K2-GEN-002: DeepSeek2/K2 RoPE = "normal" (consecutive pairs x[2i],x[2i+1]),
// not NeoX halves, with YaRN frequency correction (GGUF rope.scaling.type=yarn,
// factor, original_context_length=4096, beta_fast=32, beta_slow=1, ext=1).
// Matches ggml rope_yarn/ggml_rope_yarn_corr_dims; the YaRN magnitude mscale is
// cancelled in RoPE (llama.cpp deepseek2 attn_factor) and applied to kq_scale.
constexpr float kK2YarnOrigCtx = 4096.0f;
constexpr float kK2YarnBetaFast = 32.0f;
constexpr float kK2YarnBetaSlow = 1.0f;

float yarnCorrDim(float nDims, float nRot, float base) {
    return nDims * logf(kK2YarnOrigCtx / (nRot * 2.0f * 3.14159265358979f)) /
           (2.0f * logf(base));
}

void ropeYarnNormInplace(float* x, size_t dim, uint32_t pos,
                         float theta, float factor) {
    if (dim < 2 || (dim & 1u)) return;
    const bool yarn = factor > 1.0f;
    const float freqScale = yarn ? 1.0f / factor : 1.0f;
    float low = floorf(yarnCorrDim((float)dim, kK2YarnBetaFast, theta));
    float high = ceilf(yarnCorrDim((float)dim, kK2YarnBetaSlow, theta));
    low = (std::max)(0.0f, low);
    high = (std::min)((float)dim - 1.0f, high);
    for (size_t i = 0; i < dim / 2; ++i) {
        const float extrap = static_cast<float>(pos) *
            powf(theta, -2.0f * static_cast<float>(i) / static_cast<float>(dim));
        float angle = extrap;
        if (yarn) {
            const float interp = freqScale * extrap;
            const float y = ((float)i - low) / (std::max)(0.001f, high - low);
            const float mix = 1.0f - (std::min)(1.0f, (std::max)(0.0f, y));
            angle = interp * (1.0f - mix) + extrap * mix;
        }
        const float c = cosf(angle);
        const float s = sinf(angle);
        const float x0 = x[2 * i];
        const float x1 = x[2 * i + 1];
        x[2 * i] = x0 * c - x1 * s;
        x[2 * i + 1] = x0 * s + x1 * c;
    }
}

bool softmaxInplaceFinite(float* x, size_t n) {
    if (!x || n == 0) return false;
    float mx = x[0];
    for (size_t i = 1; i < n; ++i) if (x[i] > mx) mx = x[i];
    double sum = 0.0;
    for (size_t i = 0; i < n; ++i) {
        x[i] = expf(x[i] - mx);
        sum += static_cast<double>(x[i]);
    }
    if (!(sum > 0.0) || !std::isfinite(sum)) return false;
    const float inv = static_cast<float>(1.0 / sum);
    for (size_t i = 0; i < n; ++i) {
        x[i] *= inv;
        if (!std::isfinite(x[i])) return false;
    }
    return true;
}

} // namespace

bool MlaAttentionComplete(
    const float* q_b, const float* k_b, const float* v_b, float* k_pe,
    float* attnOut,
    size_t numHeads, size_t qkNopeHeadDim, size_t qkRopeHeadDim,
    size_t vHeadDim, size_t qHeadDim,
    uint32_t position, float ropeTheta, float ropeScale,
    rawrxd::deep2::K2KVCache* kvCache, uint32_t layerIdx,
    MlaCompleteStats* stats, std::string& error) {
    if (!q_b || !k_b || !v_b || !k_pe || !attnOut || !kvCache) {
        error = "MlaAttentionComplete: null argument";
        return false;
    }
    if (numHeads == 0 || qkNopeHeadDim == 0 || qkRopeHeadDim == 0 || vHeadDim == 0) {
        error = "MlaAttentionComplete: zero dimension";
        return false;
    }
    if (qHeadDim < qkNopeHeadDim + qkRopeHeadDim) {
        error = "MlaAttentionComplete: q head too small for nope+rope";
        return false;
    }

    const size_t qkDim = qkNopeHeadDim + qkRopeHeadDim;
    const size_t kPack = numHeads * qkDim;
    const size_t vPack = numHeads * vHeadDim;
    const size_t kvDim = (std::max)(kPack, vPack);
    if (kvCache->kvDim() != kvDim || layerIdx >= kvCache->numLayers()) {
        error = "MlaAttentionComplete: KV cache geometry mismatch";
        return false;
    }
    if (!kvCache->CanAppend()) {
        error = "MlaAttentionComplete: KV cache full";
        return false;
    }

    ropeYarnNormInplace(k_pe, qkRopeHeadDim, position, ropeTheta, ropeScale);

    std::vector<float> qFull(numHeads * qkDim);
    std::vector<float> kCur(kvDim, 0.0f);
    std::vector<float> vCur(kvDim, 0.0f);

    for (size_t h = 0; h < numHeads; ++h) {
        const float* qh = q_b + h * qHeadDim;
        float* qd = qFull.data() + h * qkDim;
        memcpy(qd, qh, qkNopeHeadDim * sizeof(float));
        memcpy(qd + qkNopeHeadDim, qh + qkNopeHeadDim, qkRopeHeadDim * sizeof(float));
        ropeYarnNormInplace(qd + qkNopeHeadDim, qkRopeHeadDim, position, ropeTheta, ropeScale);

        float* kh = kCur.data() + h * qkDim;
        memcpy(kh, k_b + h * qkNopeHeadDim, qkNopeHeadDim * sizeof(float));
        memcpy(kh + qkNopeHeadDim, k_pe, qkRopeHeadDim * sizeof(float));
        memcpy(vCur.data() + h * vHeadDim, v_b + h * vHeadDim, vHeadDim * sizeof(float));
    }

    try {
        kvCache->Write(layerIdx, kCur.data(), vCur.data());
    } catch (const std::exception& ex) {
        error = std::string("MlaAttentionComplete: KV write: ") + ex.what();
        return false;
    }

    const size_t seqLen = kvCache->currentLength() + 1;
    // K2-GEN-002: YaRN softmax scale = mscale^2 / sqrt(qkDim),
    // mscale = 1 + 0.1 * mscale_all_dim(=1) * ln(factor)  (llama.cpp kq_scale).
    const float yarnM = (ropeScale > 1.0f) ? (1.0f + 0.1f * logf(ropeScale)) : 1.0f;
    const float scale = yarnM * yarnM / sqrtf(static_cast<float>(qkDim));
    std::vector<float> scores(seqLen);
    memset(attnOut, 0, vPack * sizeof(float));

    for (size_t h = 0; h < numHeads; ++h) {
        const float* qh = qFull.data() + h * qkDim;
        for (size_t t = 0; t < seqLen; ++t) {
            const float* kh = kvCache->Key(layerIdx, t) + h * qkDim;
            double dot = 0.0;
            for (size_t d = 0; d < qkDim; ++d)
                dot += static_cast<double>(qh[d]) * static_cast<double>(kh[d]);
            scores[t] = static_cast<float>(dot) * scale;
        }
        if (!softmaxInplaceFinite(scores.data(), seqLen)) {
            error = "MlaAttentionComplete: softmax non-finite";
            return false;
        }
        float* oh = attnOut + h * vHeadDim;
        for (size_t t = 0; t < seqLen; ++t) {
            const float* vh = kvCache->Value(layerIdx, t) + h * vHeadDim;
            const float a = scores[t];
            for (size_t d = 0; d < vHeadDim; ++d) oh[d] += a * vh[d];
        }
    }

    if (stats) {
        stats->ropeApplied = true;
        stats->softmaxFinite = true;
        stats->kvCacheWrite = true;
        stats->kvCacheRead = true;
        stats->kvLength = static_cast<uint32_t>(seqLen);
    }
    return true;
}

} // namespace Deep2
