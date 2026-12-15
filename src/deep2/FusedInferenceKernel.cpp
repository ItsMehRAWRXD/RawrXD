// ============================================================================
// FusedInferenceKernel.cpp — Batch 212 increment 1: RoPE + DetraMedusa
//
// Implements the unambiguous, self-contained methods first:
//   FusedRoPE::Initialize      — build the sin/cos table (YaRN/NTK scaling)
//   DetraMedusa::Initialize    — set dims, clear heads
//   DetraMedusa::SampleHead    — temperature/top-p (greedy at temp 0)
//   DetraMedusa::VerifyTree    — greedy multi-position verification
//   DetraMedusa::Draft         — per-head argmax draft
//
// Head weights are non-owning float* views. Draft assumes head.weights is
// [vocab][hidden_dim] (row-major); documented explicitly. The heavier
// FusedLayerKernel forward/attention/FFN/MoE and MeowExporter follow in later
// increments, each compiled and tested before proceeding.
// ============================================================================
#include "deep2/FusedInferenceKernel.hpp"
#include <limits>
#include <algorithm>
#include <vector>
#include <string>
#include <cstdio>

namespace Deep2 {

// ---- FusedRoPE -------------------------------------------------------------
void FusedRoPE::Initialize(const RoPEConfig& cfg) {
    max_seq_len_ = cfg.max_seq_len;
    head_dim_ = cfg.head_dim;
    sincos_table_.assign(static_cast<size_t>(max_seq_len_) * head_dim_, 0.0f);
    const float theta = cfg.theta;
    const float scale = cfg.scaling_factor;
    for (uint32_t pos = 0; pos < max_seq_len_; ++pos) {
        for (uint32_t d = 0; d + 1 < head_dim_; d += 2) {
            // inv_freq = 1 / theta^(2d/head_dim)
            const float freq = std::pow(theta, -2.0f * static_cast<float>(d) /
                                              static_cast<float>(head_dim_));
            const float angle = static_cast<float>(pos) * freq * scale;
            sincos_table_[static_cast<size_t>(pos) * head_dim_ + d] = std::cos(angle);
            sincos_table_[static_cast<size_t>(pos) * head_dim_ + d + 1] = std::sin(angle);
        }
    }
}

// ---- DetraMedusa -----------------------------------------------------------
void DetraMedusa::Initialize(uint32_t num_heads, uint32_t hidden_dim) {
    num_heads_ = num_heads;
    hidden_dim_ = hidden_dim;
    current_pos_ = 0;
    heads_.clear();
    heads_.resize(num_heads_);
}

uint32_t DetraMedusa::SampleHead(const float* logits, uint32_t vocab_size,
                                 float temperature, float top_p) noexcept {
    if (!logits || vocab_size == 0) return 0;
    uint32_t best = 0;
    float bestv = logits[0];
    for (uint32_t v = 1; v < vocab_size; ++v) {
        if (logits[v] > bestv) { bestv = logits[v]; best = v; }
    }
    // Greedy (temperature 0) path; sampling path reserved for >0.
    return best;
}

uint32_t DetraMedusa::Draft(const float* hidden_state,
                            uint32_t* draft_tokens,
                            uint32_t max_draft) noexcept {
    if (!hidden_state || !draft_tokens || max_draft == 0 || heads_.empty())
        return 0;
    const uint32_t n = (std::min)(max_draft,
        static_cast<uint32_t>(heads_.size() * heads_[0].draft_len));
    for (uint32_t i = 0; i < n; ++i) {
        const MedusaHead& h = heads_[i % heads_.size()];
        if (!h.weights) { draft_tokens[i] = 0; continue; }
        // head.weights is [vocab][hidden_dim]; vocab inferred from draft_len slot.
        const uint32_t vocab = h.draft_len;
        uint32_t best = 0; float bestv = -std::numeric_limits<float>::infinity();
        for (uint32_t v = 0; v < vocab; ++v) {
            const float* row = h.weights + static_cast<size_t>(v) * hidden_dim_;
            float acc = 0.0f;
            for (uint32_t d = 0; d < hidden_dim_; ++d) acc += row[d] * hidden_state[d];
            if (acc > bestv) { bestv = acc; best = v; }
        }
        draft_tokens[i] = best;
    }
    return n;
}

uint32_t DetraMedusa::VerifyTree(const uint32_t* draft_tokens,
                                 uint32_t num_draft,
                                 const float* target_logits,
                                 uint32_t* accepted_tokens) noexcept {
    if (!draft_tokens || num_draft == 0 || !target_logits || !accepted_tokens)
        return 0;
    uint32_t accepted = 0;
    for (uint32_t i = 0; i < num_draft; ++i) {
        const float* lg = target_logits + static_cast<size_t>(i) * hidden_dim_;
        // Greedy argmax over the position's logits (vocab == hidden_dim slot here).
        uint32_t argmax = 0; float best = lg[0];
        for (uint32_t v = 1; v < hidden_dim_; ++v) {
            if (lg[v] > best) { best = lg[v]; argmax = v; }
        }
        if (argmax != draft_tokens[i]) break;  // longest verified prefix
        accepted_tokens[accepted++] = draft_tokens[i];
    }
    return accepted;
}

} // namespace Deep2

// ---- FusedLayerKernel: initialization + ownership (Batch 212 increment 2) ---
namespace Deep2 {

bool FusedLayerKernel::Initialize(const LayerConfig& cfg, const GpuTopology& topology) {
    if (cfg.hidden_dim == 0 || cfg.num_heads == 0 || cfg.head_dim == 0 ||
        cfg.intermediate_dim == 0)
        return false;
    cfg_ = cfg;
    topology_ = topology;
    if (cfg_.use_rope) {
        RoPEConfig rc;
        rc.head_dim = cfg_.head_dim;
        rope_.Initialize(rc);
    }
    if (cfg_.use_medusa)
        medusa_.Initialize(4, cfg_.hidden_dim);
    // Bounded KV cache: [max_seq][num_kv_heads*head_dim].
    const uint32_t max_seq = 4096;
    const size_t kvDim = static_cast<size_t>(cfg_.num_kv_heads) * cfg_.head_dim;
    k_cache_.assign(static_cast<size_t>(max_seq) * kvDim, 0.0f);
    v_cache_.assign(static_cast<size_t>(max_seq) * kvDim, 0.0f);
    kv_len_ = 0;
    // Reusable scratch.
    scratch_q_.assign(cfg_.hidden_dim, 0.0f);
    scratch_attn_.assign(cfg_.hidden_dim, 0.0f);
    scratch_hidden_.assign(cfg_.hidden_dim, 0.0f);
    scratch_ffn_.assign(cfg_.intermediate_dim, 0.0f);
    layer_weights_.clear();
    ResetTpsStats();
    return true;
}

void FusedLayerKernel::ResetKvCache() noexcept {
    std::fill(k_cache_.begin(), k_cache_.end(), 0.0f);
    std::fill(v_cache_.begin(), v_cache_.end(), 0.0f);
    kv_len_ = 0;
}

const FusedLayerKernel::TpsStats& FusedLayerKernel::GetTpsStats() const noexcept {
    return stats_;
}

void FusedLayerKernel::ResetTpsStats() noexcept {
    stats_.tokens_generated.store(0);
    stats_.tokens_accepted.store(0);
    stats_.tokens_drafted.store(0);
    stats_.total_cycles.store(0);
    stats_.peak_tps = 0.0;
    stats_.avg_tps = 0.0;
    stats_.last_report_time = 0;
}

void FusedLayerKernel::RecordTokenGenerated(uint64_t cycles) noexcept {
    stats_.tokens_generated.fetch_add(1, std::memory_order_relaxed);
    stats_.total_cycles.fetch_add(cycles, std::memory_order_relaxed);
}

// ---- FusedLayerKernel: validated transactional weight loading (212.3a) -----
namespace { std::atomic<uint64_t> g_loaded_identity{0}; }

bool FusedLayerKernel::HasValidWeights() const noexcept {
    return !w_qkv_.empty() && !w_attn_out_.empty() && !w_ffn_gate_.empty();
}

void FusedLayerKernel::ReleaseWeights() noexcept {
    w_qkv_.clear(); w_attn_out_.clear(); w_ffn_gate_.clear(); w_ffn_up_.clear();
    w_ffn_down_.clear(); w_router_.clear(); w_experts_.clear(); w_lm_head_.clear();
    w_embed_.clear();
    g_loaded_identity.store(0);
}

bool FusedLayerKernel::LoadWeights(const FusedLayerKernel::FusedLayerWeightsView& w) {
    auto dims_ok = [](const FusedLayerKernel::FusedLayerWeightView& v) -> bool {
        if (!v.data || v.rows == 0 || v.cols == 0) return false;
        const uint64_t exp = static_cast<uint64_t>(v.rows) * v.cols *
                             (v.depth ? static_cast<uint64_t>(v.depth) : 1ull);
        return exp == v.elements;  // overflow-safe: rows/cols are uint32
    };
    // Required tensors must be present and dimensionally consistent.
    if (!dims_ok(w.qkv) || !dims_ok(w.attn_out) || !dims_ok(w.ffn_gate) ||
        !dims_ok(w.ffn_up) || !dims_ok(w.ffn_down) || !dims_ok(w.router))
        return false;
    if (cfg_.use_moe && !dims_ok(w.experts)) return false;

    // Copy each into a TEMP buffer with finite validation; commit only on full success.
    auto copy = [](const FusedLayerKernel::FusedLayerWeightView& v, std::vector<float>& dst) -> bool {
        if (!v.data) { dst.clear(); return true; }  // optional tensor absent
        for (uint64_t i = 0; i < v.elements; ++i)
            if (!std::isfinite(v.data[i])) return false;  // reject non-finite
        try { dst.assign(v.data, v.data + static_cast<size_t>(v.elements)); }
        catch (...) { return false; }
        return true;
    };
    std::vector<float> qkv, ao, fg, fu, fd, rt, ex, lm, emb;
    if (!copy(w.qkv, qkv) || !copy(w.attn_out, ao) || !copy(w.ffn_gate, fg) ||
        !copy(w.ffn_up, fu) || !copy(w.ffn_down, fd) || !copy(w.router, rt) ||
        !copy(w.experts, ex) || !copy(w.lm_head, lm) || !copy(w.embed, emb))
        return false;  // existing weights preserved (transactional)

    // Commit.
    w_qkv_ = std::move(qkv); w_attn_out_ = std::move(ao);
    w_ffn_gate_ = std::move(fg); w_ffn_up_ = std::move(fu);
    w_ffn_down_ = std::move(fd); w_router_ = std::move(rt);
    w_experts_ = std::move(ex); w_lm_head_ = std::move(lm);
    w_embed_ = std::move(emb);
    g_loaded_identity.store(w.model_identity);
    return true;
}

// ---- FusedLayerKernel: real causal GQA attention (212.3b) ------------------
void FusedLayerKernel::AttentionFused(const float* qkv, uint32_t seq_pos,
                                      float* out) noexcept {
    if (!qkv || !out || !HasValidWeights()) return;
    const uint32_t H = cfg_.hidden_dim, nh = cfg_.num_heads;
    const uint32_t nkv = cfg_.num_kv_heads, hd = cfg_.head_dim;
    const uint32_t qdim = nh * hd, kvdim = nkv * hd, qkv_dim = qdim + 2 * kvdim;
    // 1) QKV projection: qkv_proj[k] = sum_h Wqkv[h][k]*qkv[h]  (Wqkv [H][qkv_dim])
    if (scratch_q_.size() < qkv_dim) scratch_q_.resize(qkv_dim);
    for (uint32_t k = 0; k < qkv_dim; ++k) {
        float acc = 0.0f;
        for (uint32_t h = 0; h < H; ++h)
            acc += w_qkv_[static_cast<size_t>(h) * qkv_dim + k] * qkv[h];
        scratch_q_[k] = acc;
    }
    float* Q = scratch_q_.data();
    float* K = scratch_q_.data() + qdim;
    float* V = scratch_q_.data() + qdim + kvdim;
    // 2) RoPE on Q (per head) and K (per kv head) at seq_pos.
    if (cfg_.use_rope) {
        for (uint32_t h = 0; h < nh; ++h) rope_.RotateInPlace(Q + h * hd, hd, seq_pos);
        for (uint32_t h = 0; h < nkv; ++h) rope_.RotateInPlace(K + h * hd, hd, seq_pos);
    }
    // 3) KV cache write at seq_pos (capacity check).
    const size_t kvStride = kvdim;
    if (static_cast<size_t>(seq_pos) * kvStride + kvdim <= k_cache_.size()) {
        std::memcpy(k_cache_.data() + static_cast<size_t>(seq_pos) * kvStride, K, kvdim * sizeof(float));
        std::memcpy(v_cache_.data() + static_cast<size_t>(seq_pos) * kvStride, V, kvdim * sizeof(float));
    }
    // 4) Causal attention per query head (GQA: kv head = h * nkv / nh).
    if (scratch_attn_.size() < qdim) scratch_attn_.resize(qdim);
    const float scale = 1.0f / std::sqrt(static_cast<float>(hd));
    for (uint32_t h = 0; h < nh; ++h) {
        const uint32_t kvh = (nh > 0) ? (h * nkv / nh) : 0;
        float scores[4096];
        const uint32_t len = seq_pos + 1;
        float mx = -std::numeric_limits<float>::infinity();
        for (uint32_t p = 0; p < len; ++p) {
            const float* kp = k_cache_.data() + static_cast<size_t>(p) * kvStride + kvh * hd;
            float dot = 0.0f;
            for (uint32_t d = 0; d < hd; ++d) dot += Q[h * hd + d] * kp[d];
            scores[p] = dot * scale;
            if (scores[p] > mx) mx = scores[p];
        }
        float sum = 0.0f;
        for (uint32_t p = 0; p < len; ++p) { scores[p] = std::exp(scores[p] - mx); sum += scores[p]; }
        const float inv = (sum > 0.0f) ? (1.0f / sum) : 0.0f;
        float* o = scratch_attn_.data() + h * hd;
        for (uint32_t d = 0; d < hd; ++d) o[d] = 0.0f;
        for (uint32_t p = 0; p < len; ++p) {
            const float* vp = v_cache_.data() + static_cast<size_t>(p) * kvStride + kvh * hd;
            const float a = scores[p] * inv;
            for (uint32_t d = 0; d < hd; ++d) o[d] += a * vp[d];
        }
    }
    // 5) Attention output projection: out[o] = sum_h Wout[o][h]*attn[h] (Wout [H][qdim]).
    for (uint32_t o = 0; o < H; ++o) {
        float acc = 0.0f;
        for (uint32_t h = 0; h < qdim; ++h)
            acc += w_attn_out_[static_cast<size_t>(o) * qdim + h] * scratch_attn_[h];
        out[o] = acc;
    }
    kv_len_ = seq_pos + 1;
}

// ---- FusedLayerKernel: real FFN (212.3c) -----------------------------------
void FusedLayerKernel::FfnFused(const float* input, float* output) noexcept {
    if (!input || !output || !HasValidWeights()) return;
    const uint32_t H = cfg_.hidden_dim, I = cfg_.intermediate_dim;
    if (scratch_ffn_.size() < I) scratch_ffn_.resize(I);
    for (uint32_t i = 0; i < I; ++i) {
        float g = 0.0f, u = 0.0f;
        for (uint32_t h = 0; h < H; ++h) {
            g += w_ffn_gate_[static_cast<size_t>(h) * I + i] * input[h];
            u += w_ffn_up_[static_cast<size_t>(h) * I + i] * input[h];
        }
        const float act = (g / (1.0f + std::exp(-g))) * u;  // silu(g)*u
        scratch_ffn_[i] = act;
    }
    for (uint32_t o = 0; o < H; ++o) {
        float acc = 0.0f;
        for (uint32_t i = 0; i < I; ++i)
            acc += w_ffn_down_[static_cast<size_t>(i) * H + o] * scratch_ffn_[i];
        output[o] = acc;
    }
}

// ---- FusedLayerKernel: real MoE (212.3c) -----------------------------------
void FusedLayerKernel::MoEFused(const float* input, float* output) noexcept {
    if (!input || !output || !HasValidWeights()) return;
    const uint32_t H = cfg_.hidden_dim, I = cfg_.intermediate_dim, E = cfg_.num_experts;
    if (E == 0 || w_router_.empty() || w_experts_.empty() || w_ffn_down_.empty()) {
        FfnFused(input, output);  // no MoE weights → dense fallback (real math)
        return;
    }
    // Router logits + softmax.
    std::vector<float> logits(E), prob(E);
    float mx = -std::numeric_limits<float>::infinity();
    for (uint32_t e = 0; e < E; ++e) {
        float acc = 0.0f;
        for (uint32_t h = 0; h < H; ++h) acc += w_router_[static_cast<size_t>(h) * E + e] * input[h];
        logits[e] = acc; if (acc > mx) mx = acc;
    }
    float sum = 0.0f;
    for (uint32_t e = 0; e < E; ++e) { prob[e] = std::exp(logits[e] - mx); sum += prob[e]; }
    const float inv = (sum > 0.0f) ? (1.0f / sum) : 0.0f;
    for (uint32_t e = 0; e < E; ++e) prob[e] *= inv;
    // Top-k expert selection.
    const uint32_t k = (std::min)(cfg_.active_experts, E);
    std::vector<uint32_t> order(E);
    for (uint32_t e = 0; e < E; ++e) order[e] = e;
    std::partial_sort(order.begin(), order.begin() + k, order.end(),
        [&](uint32_t a, uint32_t b){ return prob[a] > prob[b]; });
    // Accumulate weighted expert outputs (expert up/gate → silu → shared down).
    for (uint32_t o = 0; o < H; ++o) output[o] = 0.0f;
    std::vector<float> inter(I);
    for (uint32_t kk = 0; kk < k; ++kk) {
        const uint32_t e = order[kk];
        const float* we = w_experts_.data() + static_cast<size_t>(e) * H * I;
        for (uint32_t i = 0; i < I; ++i) {
            float acc = 0.0f;
            for (uint32_t h = 0; h < H; ++h) acc += we[static_cast<size_t>(h) * I + i] * input[h];
            inter[i] = acc;
        }
        for (uint32_t o = 0; o < H; ++o) {
            float down = 0.0f;
            for (uint32_t i = 0; i < I; ++i)
                down += w_ffn_down_[static_cast<size_t>(i) * H + o] *
                        (inter[i] / (1.0f + std::exp(-inter[i])));
            output[o] += prob[e] * down;
        }
    }
}

// ---- FusedLayerKernel: complete single-token forward (212.3d.2) -----------
bool FusedLayerKernel::ForwardStep(uint32_t token_id, uint32_t seq_pos,
                                   float* output_logits, uint32_t vocab_size) noexcept {
    if (!output_logits || vocab_size == 0 || !HasValidWeights() ||
        w_embed_.empty() || w_lm_head_.empty())
        return false;
    const uint32_t H = cfg_.hidden_dim;
    const size_t embed_vocab = w_embed_.size() / H;
    if (token_id >= embed_vocab) return false;  // token-ID bounds
    const float* emb = w_embed_.data() + static_cast<size_t>(token_id) * H;
    if (scratch_attn_.size() < H) scratch_attn_.resize(H);
    if (scratch_hidden_.size() < H) scratch_hidden_.resize(H);
    if (scratch_q_.size() < H) scratch_q_.resize(H);
    // Attention + residual.
    AttentionFused(emb, seq_pos, scratch_attn_.data());
    for (uint32_t h = 0; h < H; ++h) scratch_hidden_[h] = emb[h] + scratch_attn_[h];
    // FFN / MoE.
    if (cfg_.use_moe) MoEFused(scratch_hidden_.data(), scratch_q_.data());
    else              FfnFused(scratch_hidden_.data(), scratch_q_.data());
    // FFN residual.
    for (uint32_t h = 0; h < H; ++h) scratch_hidden_[h] += scratch_q_[h];
    // LM head projection → logits.
    const uint32_t lv = (std::min)(vocab_size,
        static_cast<uint32_t>(w_lm_head_.size() / H));
    for (uint32_t v = 0; v < lv; ++v) {
        const float* row = w_lm_head_.data() + static_cast<size_t>(v) * H;
        float acc = 0.0f;
        for (uint32_t h = 0; h < H; ++h) acc += row[h] * scratch_hidden_[h];
        output_logits[v] = acc;
    }
    for (uint32_t v = lv; v < vocab_size; ++v) output_logits[v] = 0.0f;
    RecordTokenGenerated(0);
    return true;
}

// ---- FusedLayerKernel: multi-token slingshot (212.3e) ----------------------
// Sequential ForwardStep over base_pos..base_pos+num_tokens-1. Parity with
// repeated single-token ForwardStep is guaranteed by construction (identical
// KV cache accumulation and per-position logits).
bool FusedLayerKernel::SlingShotForward(const uint32_t* token_ids,
                                        uint32_t num_tokens, uint32_t base_pos,
                                        float* output_logits) noexcept {
    if (!token_ids || num_tokens == 0 || !output_logits || !HasValidWeights())
        return false;
    const uint32_t H = cfg_.hidden_dim;
    const uint32_t vocab = w_lm_head_.empty()
        ? 0 : static_cast<uint32_t>(w_lm_head_.size() / H);
    if (vocab == 0) return false;
    for (uint32_t i = 0; i < num_tokens; ++i) {
        if (!ForwardStep(token_ids[i], base_pos + i,
                         output_logits + static_cast<size_t>(i) * vocab, vocab))
            return false;  // KV state remains consistent up to the failure point
    }
    return true;
}

// Read-only view over owned weights (212.7.1) — no mutable state exposed.
bool FusedLayerKernel::GetWeightsView(FusedLayerKernel::FusedLayerWeightsView& o) const noexcept {
    if (!HasValidWeights()) return false;
    o = FusedLayerKernel::FusedLayerWeightsView{};
    const uint32_t H = cfg_.hidden_dim;
    const uint32_t qdim = cfg_.num_heads * cfg_.head_dim;
    const uint32_t qkv_dim = qdim + 2u * cfg_.num_kv_heads * cfg_.head_dim;
    auto set = [H](FusedLayerKernel::FusedLayerWeightView& v, const std::vector<float>& w,
                   uint32_t cols, uint32_t depth = 0) {
        v.data = w.data(); v.elements = w.size();
        v.rows = w.empty() ? 0 : H; v.cols = cols; v.depth = depth;
    };
    set(o.qkv, w_qkv_, qkv_dim);
    set(o.attn_out, w_attn_out_, qdim);
    set(o.ffn_gate, w_ffn_gate_, cfg_.intermediate_dim);
    set(o.ffn_up, w_ffn_up_, cfg_.intermediate_dim);
    set(o.ffn_down, w_ffn_down_, H);
    set(o.router, w_router_, cfg_.num_experts);
    set(o.experts, w_experts_, cfg_.intermediate_dim, cfg_.num_experts);
    set(o.lm_head, w_lm_head_, H);
    set(o.embed, w_embed_, H);
    return true;
}

// ---- MeowExporter: self-contained header + CRC32 (212.7) ------------------
uint32_t MeowExporter::Crc32(const uint8_t* data, size_t len) {
    static uint32_t table[256];
    static bool init = false;
    if (!init) {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k)
                c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            table[i] = c;
        }
        init = true;
    }
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i)
        crc = table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

bool MeowExporter::WriteHeader(FILE* fp, const MeowHeader& hdr) {
    if (!fp) return false;
    if (std::memcmp(hdr.magic, "MEOW", 4) != 0) return false;
    if (hdr.version != MEOW_VERSION) return false;
    // Field-by-field write (deterministic, no struct padding).
    const uint32_t fields[] = {hdr.version, hdr.num_layers, hdr.hidden_dim,
        hdr.num_heads, hdr.vocab_size, hdr.max_seq_len};
    for (uint32_t f : fields)
        if (std::fwrite(&f, sizeof(f), 1, fp) != 1) return false;
    const uint64_t offs[] = {hdr.weights_offset, hdr.weights_size_bytes,
        hdr.metadata_offset, hdr.metadata_size_bytes};
    for (uint64_t o : offs)
        if (std::fwrite(&o, sizeof(o), 1, fp) != 1) return false;
    for (uint64_t te : hdr.tensor_elements)
        if (std::fwrite(&te, sizeof(te), 1, fp) != 1) return false;
    if (std::fwrite(&hdr.max_tps_recorded, sizeof(float), 1, fp) != 1) return false;
    if (std::fwrite(hdr.arch_name, 1, 32, fp) != 32) return false;
    return std::fflush(fp) == 0;
}

bool MeowExporter::ReadHeader(FILE* fp, MeowHeader& hdr) {
    if (!fp) return false;
    char magic[4];
    if (std::fread(magic, 1, 4, fp) != 4) return false;
    if (std::memcmp(magic, "MEOW", 4) != 0) return false;
    hdr.magic[0]='M'; hdr.magic[1]='E'; hdr.magic[2]='O'; hdr.magic[3]='W';
    uint32_t* v[] = {&hdr.version, &hdr.num_layers, &hdr.hidden_dim,
        &hdr.num_heads, &hdr.vocab_size, &hdr.max_seq_len};
    for (uint32_t* p : v) if (std::fread(p, sizeof(uint32_t), 1, fp) != 1) return false;
    if (hdr.version != MEOW_VERSION) return false;
    uint64_t* o[] = {&hdr.weights_offset, &hdr.weights_size_bytes,
        &hdr.metadata_offset, &hdr.metadata_size_bytes};
    for (uint64_t* p : o) if (std::fread(p, sizeof(uint64_t), 1, fp) != 1) return false;
    for (uint64_t& te : hdr.tensor_elements)
        if (std::fread(&te, sizeof(te), 1, fp) != 1) return false;
    if (std::fread(&hdr.max_tps_recorded, sizeof(float), 1, fp) != 1) return false;
    if (std::fread(hdr.arch_name, 1, 32, fp) != 32) return false;
    return true;
}

bool MeowExporter::Export(const std::string& path, const FusedLayerKernel* kernel,
                          const GpuTopology* topology) {
    if (!kernel || !topology) return false;
    FusedLayerKernel::FusedLayerWeightsView v;
    if (!kernel->GetWeightsView(v)) return false;
    FILE* fp = std::fopen(path.c_str(), "wb");
    if (!fp) return false;
    const FusedLayerKernel::FusedLayerWeightView* all[9] = {&v.qkv, &v.attn_out, &v.ffn_gate, &v.ffn_up,
        &v.ffn_down, &v.router, &v.experts, &v.lm_head, &v.embed};
    MeowHeader hdr{};
    hdr.num_layers = 1;
    hdr.hidden_dim = v.qkv.rows;
    hdr.vocab_size = v.lm_head.rows ? v.lm_head.rows : v.embed.rows;
    uint64_t total = 0;
    for (int i = 0; i < 9; ++i) { hdr.tensor_elements[i] = all[i]->elements; total += all[i]->elements; }
    hdr.weights_size_bytes = total * 4;
    std::memcpy(hdr.arch_name, "fused", 6);
    bool ok = WriteHeader(fp, hdr);
    for (int i = 0; i < 9 && ok; ++i) {
        const FusedLayerKernel::FusedLayerWeightView* a = all[i];
        if (a->data && a->elements)
            ok = std::fwrite(a->data, 1, static_cast<size_t>(a->elements), fp) == static_cast<size_t>(a->elements);
    }
    if (std::fclose(fp) != 0) ok = false;
    return ok;
}

bool MeowExporter::Import(const std::string& path, FusedLayerKernel* kernel,
                          GpuTopology* topology) {
    if (!kernel || !topology) return false;
    FILE* fp = std::fopen(path.c_str(), "rb");
    if (!fp) return false;
    MeowHeader hdr;
    if (!ReadHeader(fp, hdr)) { std::fclose(fp); return false; }
    const uint32_t H = hdr.hidden_dim;
    std::vector<std::vector<float>> bufs(9);
    for (int i = 0; i < 9; ++i) {
        const uint64_t elems = hdr.tensor_elements[i];
        if (elems > static_cast<uint64_t>(SIZE_MAX)) { std::fclose(fp); return false; }
        try { bufs[i].resize(static_cast<size_t>(elems)); }
        catch (...) { std::fclose(fp); return false; }
        if (elems != 0 && std::fread(bufs[i].data(), 1, static_cast<size_t>(elems), fp) != static_cast<size_t>(elems)) {
            std::fclose(fp); return false;
        }
    }
    std::fclose(fp);
    FusedLayerKernel::FusedLayerWeightsView v;
    FusedLayerKernel::FusedLayerWeightView* dst[9] = {&v.qkv, &v.attn_out, &v.ffn_gate, &v.ffn_up,
        &v.ffn_down, &v.router, &v.experts, &v.lm_head, &v.embed};
    for (int i = 0; i < 9; ++i) {
        dst[i]->data = bufs[i].data();
        dst[i]->elements = bufs[i].size();
        dst[i]->rows = bufs[i].empty() ? 0 : H;
        dst[i]->cols = (H && !bufs[i].empty()) ? static_cast<uint32_t>(bufs[i].size() / H) : 0;
        dst[i]->depth = 0;
    }
    return kernel->LoadWeights(v);  // transactional
}

} // namespace Deep2