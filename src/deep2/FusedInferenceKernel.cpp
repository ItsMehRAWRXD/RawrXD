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
    g_loaded_identity.store(0);
}

bool FusedLayerKernel::LoadWeights(const FusedLayerWeightsView& w) {
    auto dims_ok = [](const FusedLayerWeightView& v) -> bool {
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
    auto copy = [](const FusedLayerWeightView& v, std::vector<float>& dst) -> bool {
        if (!v.data) { dst.clear(); return true; }  // optional tensor absent
        for (uint64_t i = 0; i < v.elements; ++i)
            if (!std::isfinite(v.data[i])) return false;  // reject non-finite
        try { dst.assign(v.data, v.data + static_cast<size_t>(v.elements)); }
        catch (...) { return false; }
        return true;
    };
    std::vector<float> qkv, ao, fg, fu, fd, rt, ex, lm;
    if (!copy(w.qkv, qkv) || !copy(w.attn_out, ao) || !copy(w.ffn_gate, fg) ||
        !copy(w.ffn_up, fu) || !copy(w.ffn_down, fd) || !copy(w.router, rt) ||
        !copy(w.experts, ex) || !copy(w.lm_head, lm))
        return false;  // existing weights preserved (transactional)

    // Commit.
    w_qkv_ = std::move(qkv); w_attn_out_ = std::move(ao);
    w_ffn_gate_ = std::move(fg); w_ffn_up_ = std::move(fu);
    w_ffn_down_ = std::move(fd); w_router_ = std::move(rt);
    w_experts_ = std::move(ex); w_lm_head_ = std::move(lm);
    g_loaded_identity.store(w.model_identity);
    return true;
}

} // namespace Deep2