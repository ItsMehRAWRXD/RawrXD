#pragma once
// The Llama reference.
//
// This is the independent answer for a llama-family model: a forward pass
// written from the model's own layout, sharing no code with the executor
// beyond the tensor reader. The key and the value cache is held in the same
// half precision the executor's ring holds it in, because a reference that
// kept them in f32 would differ from the executor for a reason that has
// nothing to do with whether the executor is right.
//
// It is recovered from the copy of the oracle tool that was saved before the
// oracle's implementation was split into the certification gate's own
// translation unit. It is not part of the gates' public interface, but it
// lives in a header because the oracle tool and the gate both need it, and
// two copies of a reference would drift apart.

#include "TensorROM.hpp"
#include "quant_kernels.hpp"
#include "core/HostKvRing.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <sstream>
#include <iostream>
#include <map>
#include <string>
#include <vector>

namespace deep2 {
namespace cert {

static void llamaRefRmsNorm(float* x, const float* w, uint32_t dim, float eps) {
    float mean = 0.0f;
    for (uint32_t i = 0; i < dim; ++i) mean += x[i] * x[i];
    mean /= (float)dim;
    float scale = 1.0f / std::sqrtf(mean + eps);
    for (uint32_t i = 0; i < dim; ++i) x[i] *= scale * w[i];
}

struct LlamaReference {
    struct LayerW {
        std::vector<float> attnNormW, ffnNormW;
        std::vector<float> qW, kW, vW, attnOutW;
        std::vector<float> gateW, upW, downW;
    };

    const TensorROM* rom = nullptr;
    uint32_t hidden = 0, layers = 0, heads = 0, kvHeads = 0, headDim = 0;
    uint32_t intermediate = 0, vocab = 0, kvWidth = 0;
    uint32_t ropeDim = 0;
    double theta = 10000.0;
    float eps = 1e-5f;
    bool outputTied = false;
    std::vector<float> tokenEmbdW, outputNormW, outputW;

    // The checkpoints of the first layer, and the key and value ring the
    // forward pass wrote, so the executor can be compared against the
    // reference stage by stage and not only at the logits.
    //
    // The capture is on by default for the parity gate and off for the
    // ordinary oracle run, where nothing is compared against anything.
    bool captureStages = false;
    std::map<std::string, std::vector<float>> checkpoints;
    deep2::HostKvRing ring;

    // Record one stage of the first layer.
    void capture(const char* name, const float* data, size_t n) {
        if (!captureStages || !data || n == 0) return;
        checkpoints[name].assign(data, data + n);
    }

    // Read one tensor and expand it to f32.
    bool readF32(const std::string& name, std::vector<float>& out) const {
        const TensorEntry* e = rom->findTensor(name);
        if (!e) {
            std::cerr << "[LLAMA-ORACLE] missing tensor: " << name << "\n";
            return false;
        }
        const uint64_t size = e->byteSize();
        std::vector<uint8_t> raw(size);
        if (!rom->readTensor(*e, raw.data())) {
            std::cerr << "[LLAMA-ORACLE] readTensor failed: " << name << "\n";
            return false;
        }
        TensorView view{ e->type, raw.data(), size, e->dims, true };
        DequantizedTensor dq;
        if (!dequantizeTensor(view, dq)) {
            std::cerr << "[LLAMA-ORACLE] dequant failed: " << name << "\n";
            return false;
        }
        out = std::move(dq.data);
        return true;
    }

    bool loadRom(const TensorROM& r) {
        rom = &r;
        const auto& g = rom->geometry();
        if (g.arch != ModelArch::Llama) {
            std::cerr << "[LLAMA-ORACLE] the model is not a llama-family model\n";
            return false;
        }
        hidden = static_cast<uint32_t>(g.hiddenDim);
        layers = static_cast<uint32_t>(g.numLayers);
        heads = static_cast<uint32_t>(g.numHeads);
        kvHeads = static_cast<uint32_t>(g.numKVHeads ? g.numKVHeads : g.numHeads);
        intermediate = static_cast<uint32_t>(g.intermediateDim);
        vocab = static_cast<uint32_t>(g.vocabSize);
        theta = g.ropeTheta;

        if (hidden == 0 || layers == 0 || heads == 0 || kvHeads == 0 || heads % kvHeads != 0) {
            std::cerr << "[LLAMA-ORACLE] the head geometry is not usable: " << heads << " heads, "
                      << kvHeads << " kv heads\n";
            return false;
        }
        headDim = hidden / heads;
        kvWidth = kvHeads * headDim;
        ropeDim = headDim;

        // The rotary dimension count and the norm epsilon are model values.
        // The rotary dimension is the number of elements of a head the rotary
        // touches, and it is less than the head for some models.
        if (const std::string* s = rom->findKv("llama.rope.dimension_count")) {
            const long v = std::strtol(s->c_str(), nullptr, 10);
            if (v > 0 && (v % 2) == 0 && v <= static_cast<long>(headDim)) {
                ropeDim = static_cast<uint32_t>(v);
            }
        }
        if (const std::string* s = rom->findKv("llama.attention.layer_norm_rms_epsilon")) {
            eps = static_cast<float>(std::strtod(s->c_str(), nullptr));
        }
        if (!readF32("token_embd.weight", tokenEmbdW)) return false;
        if (!readF32("output_norm.weight", outputNormW)) return false;

        // The output projection is sometimes tied to the token embedding.
        // A model that has no output.weight computes its logits from the
        // embedding matrix, and reading the projection that is not there is
        // the difference between a model that runs and one that does not.
        if (rom->hasTensor("output.weight")) {
            if (!readF32("output.weight", outputW)) return false;
            outputTied = false;
        } else {
            outputW = tokenEmbdW;
            outputTied = true;
        }

        std::cerr << "[LLAMA-ORACLE] hidden=" << hidden << " layers=" << layers
                  << " heads=" << heads << " kvHeads=" << kvHeads << " headDim=" << headDim
                  << " kvWidth=" << kvWidth << " ropeDim=" << ropeDim
                  << " theta=" << theta << " eps=" << eps
                  << " intermediate=" << intermediate << " vocab=" << vocab
                  << (outputTied ? " output=tied-to-embedding" : "") << "\n";
        return true;
    }

    // The rotary, with the elements of a pair half a head apart.
    //
    // This is the pairing the llama family uses. The Phi-3 path pairs the
    // elements next to each other, and using the wrong pairing produces a
    // model that generates fluent nonsense.
    void rope(float* v, size_t headDim_, uint32_t position) const {
        const size_t nRot = ropeDim;
        if (nRot < 2) return;
        const size_t half = nRot / 2;
        for (size_t i = 0; i < half; ++i) {
            const double frequency = 1.0 / std::pow(theta, (2.0 * i) / static_cast<double>(nRot));
            const double angle = static_cast<double>(position) * frequency;
            const float s = static_cast<float>(std::sin(angle));
            const float c = static_cast<float>(std::cos(angle));
            const float v0 = v[i];
            const float v1 = v[i + half];
            v[i] = v0 * c - v1 * s;
            v[i + half] = v0 * s + v1 * c;
        }
    }

    // The attention over the cache, with the query heads grouped onto the
    // key and value heads.
    void groupedAttention(float* out, const float* q, const deep2::HostKvRing& ring,
                          uint32_t layer, uint32_t startLogical, uint32_t count) const {
        std::memset(out, 0, static_cast<size_t>(heads) * headDim * sizeof(float));
        if (count == 0) return;

        const uint32_t groupSize = heads / kvHeads;
        const float scale = 1.0f / std::sqrt(static_cast<float>(headDim));
        std::vector<float> scores(count);

        for (uint32_t h = 0; h < heads; ++h) {
            // The key head this query head reads.
            const uint32_t kvHead = h / groupSize;
            const float* qh = q + static_cast<size_t>(h) * headDim;

            float maxScore = -std::numeric_limits<float>::infinity();
            for (uint32_t t = 0; t < count; ++t) {
                const uint16_t* kh = ring.keyRow(layer, startLogical + t);
                if (!kh) return;
                kh += static_cast<size_t>(kvHead) * headDim;
                float dot = 0.0f;
                for (uint32_t d = 0; d < headDim; ++d) {
                    dot += qh[d] * deep2::KvHalfToFloat(kh[d]);
                }
                scores[t] = dot * scale;
                maxScore = (std::max)(maxScore, scores[t]);
            }

            float expSum = 0.0f;
            for (uint32_t t = 0; t < count; ++t) {
                scores[t] = std::exp(scores[t] - maxScore);
                expSum += scores[t];
            }
            if (expSum <= 0.0f) continue;
            const float invExpSum = 1.0f / expSum;

            float* headOut = out + static_cast<size_t>(h) * headDim;
            for (uint32_t t = 0; t < count; ++t) {
                const uint16_t* vh = ring.valueRow(layer, startLogical + t);
                if (!vh) return;
                vh += static_cast<size_t>(kvHead) * headDim;
                const float weight = scores[t] * invExpSum;
                for (uint32_t d = 0; d < headDim; ++d) {
                    headOut[d] += weight * deep2::KvHalfToFloat(vh[d]);
                }
            }
        }
    }

    // The logits for the last token of `tokens`.
    //
    // The layer weights are read from the ROM one layer at a time and
    // released before the next one is read, so the peak memory is one layer
    // rather than the whole model.
    std::vector<float> forward(const std::vector<uint32_t>& tokens) {
        const uint32_t seq = static_cast<uint32_t>(tokens.size());
        if (seq == 0) return {};

        // The ring holds the positions this pass produces. It is a member so
        // that the parity gate can read the keys and the values back and
        // compare them with the executor's own ring.
        ring.reset(layers, seq, kvWidth);

        std::vector<float> h(seq * hidden, 0.0f);
        for (uint32_t t = 0; t < seq; ++t) {
            std::memcpy(&h[t * hidden], &tokenEmbdW[tokens[t] * hidden], hidden * sizeof(float));
        }
        // The embedding of the last position is the first stage the two
        // paths are compared at.
        if (captureStages && seq > 0) {
            capture("0.embedding", &h[(seq - 1) * hidden], hidden);
        }

        std::vector<float> normIn(hidden), q(heads * headDim), k(kvHeads * headDim),
            v(kvHeads * headDim), attnOut(hidden), proj(hidden), gate(intermediate),
            up(intermediate), down(hidden);

        for (uint32_t l = 0; l < layers; ++l) {
            LayerW lw;
            {
                std::ostringstream os;
                os << "blk." << l << ".";
                const std::string p = os.str();
                if (!readF32(p + "attn_norm.weight", lw.attnNormW)) return {};
                if (!readF32(p + "attn_q.weight", lw.qW)) return {};
                if (!readF32(p + "attn_k.weight", lw.kW)) return {};
                if (!readF32(p + "attn_v.weight", lw.vW)) return {};
                if (!readF32(p + "attn_output.weight", lw.attnOutW)) return {};
                if (!readF32(p + "ffn_norm.weight", lw.ffnNormW)) return {};
                if (!readF32(p + "ffn_gate.weight", lw.gateW)) return {};
                if (!readF32(p + "ffn_up.weight", lw.upW)) return {};
                if (!readF32(p + "ffn_down.weight", lw.downW)) return {};
            }

            for (uint32_t t = 0; t < seq; ++t) {
                float* ht = &h[t * hidden];

                // The last position of the first layer is the one that is
                // compared stage by stage, because it is the position whose
                // logits the model is asked about.
                const bool traced = (l == 0) && (t + 1 == seq);

                // Attention branch.
                std::memcpy(normIn.data(), ht, hidden * sizeof(float));
                llamaRefRmsNorm(normIn.data(), lw.attnNormW.data(), hidden, eps);
                if (traced) capture("1.attn_norm_out", normIn.data(), hidden);

                gemvFloat(lw.qW.data(), normIn.data(), q.data(), heads * headDim, hidden);
                gemvFloat(lw.kW.data(), normIn.data(), k.data(), kvHeads * headDim, hidden);
                gemvFloat(lw.vW.data(), normIn.data(), v.data(), kvHeads * headDim, hidden);
                if (traced) {
                    capture("2.q", q.data(), heads * headDim);
                    capture("3.k", k.data(), kvHeads * headDim);
                    capture("4.v", v.data(), kvHeads * headDim);
                }

                for (uint32_t hIdx = 0; hIdx < heads; ++hIdx) {
                    rope(q.data() + hIdx * headDim, headDim, t);
                }
                for (uint32_t hIdx = 0; hIdx < kvHeads; ++hIdx) {
                    rope(k.data() + hIdx * headDim, headDim, t);
                }
                if (traced) {
                    capture("5.q_rope", q.data(), heads * headDim);
                    capture("6.k_rope", k.data(), kvHeads * headDim);
                }

                // The cache holds the key and the value for this position, in
                // the key and value width.
                ring.append(l, t, k.data(), v.data());

                const uint32_t count = t + 1;
                groupedAttention(attnOut.data(), q.data(), ring, l, 0, count);
                if (traced) capture("7.attention", attnOut.data(), hidden);

                gemvFloat(lw.attnOutW.data(), attnOut.data(), proj.data(), hidden, hidden);
                if (traced) capture("8.attn_proj", proj.data(), hidden);
                for (uint32_t i = 0; i < hidden; ++i) ht[i] += proj[i];

                // Feed-forward branch: the gate and the up projection are
                // separate, and the activation is silu(gate) * up.
                std::memcpy(normIn.data(), ht, hidden * sizeof(float));
                llamaRefRmsNorm(normIn.data(), lw.ffnNormW.data(), hidden, eps);
                if (traced) capture("9.ffn_norm_out", normIn.data(), hidden);

                gemvFloat(lw.gateW.data(), normIn.data(), gate.data(), intermediate, hidden);
                gemvFloat(lw.upW.data(), normIn.data(), up.data(), intermediate, hidden);
                if (traced) {
                    capture("10.ffn_gate", gate.data(), intermediate);
                    capture("11.ffn_up", up.data(), intermediate);
                }
                for (uint32_t i = 0; i < intermediate; ++i) {
                    const float g = gate[i];
                    up[i] = (g / (1.0f + std::expf(-g))) * up[i];
                }
                if (traced) capture("12.ffn_swiglu", up.data(), intermediate);
                gemvFloat(lw.downW.data(), up.data(), down.data(), hidden, intermediate);
                if (traced) capture("13.ffn_down", down.data(), hidden);
                for (uint32_t i = 0; i < hidden; ++i) ht[i] += down[i];
                if (traced) capture("14.residual", ht, hidden);
            }
        }

        // Final norm and the output projection on the last position.
        float* last = &h[(seq - 1) * hidden];
        llamaRefRmsNorm(last, outputNormW.data(), hidden, eps);
        std::vector<float> logits(vocab);
        gemvFloat(outputW.data(), last, logits.data(), vocab, hidden);
        return logits;
    }
};

} // namespace cert
} // namespace deep2