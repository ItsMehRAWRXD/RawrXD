// ============================================================================
// FusedInferenceKernel.hpp — Multi-GPU, RoPE, Medusa, VRAM Hotpatch, TPS Max
// Decoded from: xDim*() countMulti dim*() _layer-----'gNop 'gNop unPing-
//   floatBuffers*hidden slingshotseqPos+RoPE; reunInt gpuBool(VRAMgpu())
//   hotVRAM / bytesHotpatch (gpu0;gpu1) ... detraMedusa ... wasdSpit(mAX*TPS)
// ============================================================================
#pragma once

#include <cstdint>
#include <cstddef>
#include <cmath>
#include <array>
#include <atomic>
#include <chrono>
#include <vector>
#include <string>
#include <cstdio>
#include <stdexcept>
#include <limits>
#include <immintrin.h>

#ifdef _WIN32
#include <windows.h>
#endif

namespace Deep2 {

// ---------------------------------------------------------------------------
// GPU Topology — dual-GPU VRAM hotpatch descriptor
// ---------------------------------------------------------------------------
struct GpuDevice {
    uint32_t device_id;
    uint64_t vram_total_bytes;
    uint64_t vram_free_bytes;
    void*    context;           // Vulkan device or CUDA handle
    bool     active;
    float    temperature_c;     // NVMe-style thermal telemetry
};

struct GpuTopology {
    static constexpr uint32_t MAX_GPUS = 2;
    std::array<GpuDevice, MAX_GPUS> devices{};
    uint32_t count = 0;

    inline bool HasMultiGpu() const noexcept { return count > 1; }

    // Hotpatch: rebalance VRAM across GPUs based on layer weights
    bool HotpatchVram(const std::array<uint64_t, MAX_GPUS>& layer_bytes);
};

// ---------------------------------------------------------------------------
// RoPE (Rotary Position Embedding) — fused into attention, not separate pass
// ---------------------------------------------------------------------------
struct RoPEConfig {
    uint32_t max_seq_len = 32768;
    uint32_t head_dim = 128;
    float    theta = 10000.0f;
    float    scaling_factor = 1.0f;  // YaRN / NTK-aware
};

class FusedRoPE {
public:
    void Initialize(const RoPEConfig& cfg) {
        if (!cfg.max_seq_len || !cfg.head_dim || (cfg.head_dim & 1u) ||
            !std::isfinite(cfg.theta) || cfg.theta <= 0 ||
            !std::isfinite(cfg.scaling_factor) || cfg.scaling_factor <= 0)
            throw std::invalid_argument("Invalid RoPE configuration");
        if (cfg.max_seq_len > std::vector<float>().max_size() / cfg.head_dim)
            throw std::length_error("RoPE table overflow");
        std::vector<float> table(static_cast<size_t>(cfg.max_seq_len) * cfg.head_dim);
        for (uint32_t pos=0; pos<cfg.max_seq_len; ++pos) {
            for (uint32_t d=0; d<cfg.head_dim; d+=2) {
                const double phase = (double(pos)/cfg.scaling_factor) *
                    std::pow(double(cfg.theta), -double(d)/cfg.head_dim);
                const size_t i=static_cast<size_t>(pos)*cfg.head_dim+d;
                table[i]=static_cast<float>(std::cos(phase));
                table[i+1]=static_cast<float>(std::sin(phase));
            }
        }
        sincos_table_.swap(table);
        max_seq_len_=cfg.max_seq_len;
        head_dim_=cfg.head_dim;
    }

    // In-place rotate Q/K by position — no extra buffer, fused into attention
    // qk: [num_heads, head_dim] — modified in place
    // seq_pos: absolute position in sequence
    inline void RotateInPlace(float* qk, uint32_t head_dim,
                                        uint32_t seq_pos) const noexcept {
        // Precomputed sin/cos pairs for each position
        if (!qk || !max_seq_len_ || head_dim != head_dim_ || seq_pos >= max_seq_len_) return;
        const float* sincos = sincos_table_.data() + static_cast<size_t>(seq_pos) * head_dim;

        for (uint32_t d = 0; d < head_dim; d += 2) {
            float x0 = qk[d];
            float x1 = qk[d + 1];
            float cos_t = sincos[d];
            float sin_t = sincos[d + 1];
            qk[d]     = x0 * cos_t - x1 * sin_t;
            qk[d + 1] = x0 * sin_t + x1 * cos_t;
        }
    }

private:
    uint32_t max_seq_len_ = 0;
    uint32_t head_dim_ = 0;
    std::vector<float> sincos_table_;  // [max_seq_len, head_dim]
};

// ---------------------------------------------------------------------------
// Medusa Speculative Decoder — multi-head draft, tree attention verify
// ---------------------------------------------------------------------------
struct MedusaHead {
    static constexpr uint32_t MAX_DRAFT_TOKENS = 4;
    float* weights;           // [draft_len, hidden_dim] for each head
    uint32_t draft_len;
    uint32_t head_id;
};

class DetraMedusa {
public:
    void Initialize(uint32_t num_heads, uint32_t hidden_dim);

    // Generate draft tokens from current hidden state
    // Returns: number of draft tokens accepted (0 = all rejected)
    uint32_t Draft(const float* hidden_state,
                   uint32_t* draft_tokens,
                   uint32_t max_draft) noexcept;

    // Tree attention: verify all draft tokens in parallel
    // Returns: number of accepted tokens + their positions
    uint32_t VerifyTree(const uint32_t* draft_tokens,
                        uint32_t num_draft,
                        const float* target_logits,
                        uint32_t* accepted_tokens) noexcept;

    // Advance position counter after accept/reject
    inline void AdvancePos(uint32_t accepted) noexcept {
        current_pos_ += accepted;
    }

    inline uint32_t CurrentPos() const noexcept { return current_pos_; }

private:
    uint32_t num_heads_ = 0;
    uint32_t hidden_dim_ = 0;
    uint32_t current_pos_ = 0;
    std::vector<MedusaHead> heads_;

    // Temperature-scaled top-p sampling for draft heads
    uint32_t SampleHead(const float* logits, uint32_t vocab_size,
                        float temperature, float top_p) noexcept;
};

// ---------------------------------------------------------------------------
// Fused Layer Kernel — gNop (gate no-op) fused with slingshot seqPos
// ---------------------------------------------------------------------------
struct LayerConfig {
    uint32_t hidden_dim;
    uint32_t num_heads;
    uint32_t num_kv_heads;     // GQA
    uint32_t head_dim;
    uint32_t intermediate_dim; // FFN expansion
    uint32_t num_experts;      // MoE
    uint32_t active_experts;   // top-k
    bool     use_rope;
    bool     use_medusa;
    bool     use_gqa;
    bool     use_moe;
};

class FusedLayerKernel {
public:
    // Validated weight descriptor (Batch 212.3a). FP32, row-major.
    struct FusedLayerWeightView {
        const float* data = nullptr;
        uint64_t     elements = 0;   // rows*cols (3D: r0*r1*r2)
        uint32_t     rows = 0;
        uint32_t     cols = 0;
        uint32_t     depth = 0;      // 0 = 2D, >0 = 3D (rows*cols*depth)
    };
    struct FusedLayerWeightsView {
        FusedLayerWeightView qkv;        // [hidden, qkv_dim]
        FusedLayerWeightView attn_out;   // [hidden, hidden]
        FusedLayerWeightView ffn_gate;   // [hidden, intermediate]
        FusedLayerWeightView ffn_up;     // [hidden, intermediate]
        FusedLayerWeightView ffn_down;   // [intermediate, hidden]
        FusedLayerWeightView router;     // [hidden, num_experts]
        FusedLayerWeightView experts;    // [num_experts, hidden, intermediate]
        FusedLayerWeightView lm_head;    // [vocab, hidden] (optional)
        FusedLayerWeightView embed;      // [vocab, hidden] input token embeddings
        uint64_t model_identity = 0;
    };

    // Transactional weight loading with full validation (212.3a).
    bool LoadWeights(const FusedLayerWeightsView& weights);
    bool HasValidWeights() const noexcept;
    void ReleaseWeights() noexcept;
    // Read-only view over owned weights (no mutable state exposed). For 212.7.1.
    bool GetWeightsView(FusedLayerWeightsView& out) const noexcept;

    bool Initialize(const LayerConfig& cfg, const GpuTopology& topology);

    // Single forward step: embed -> RoPE -> attention -> FFN/MoE -> logits
    // All fused into one kernel dispatch where possible
    bool ForwardStep(uint32_t token_id,
                     uint32_t seq_pos,
                     float* output_logits,
                     uint32_t vocab_size) noexcept;

    // Multi-GPU slingshot: alternate GPUs per layer to maximize bandwidth
    bool SlingShotForward(const uint32_t* token_ids,
                          uint32_t num_tokens,
                          uint32_t base_pos,
                          float* output_logits) noexcept;

    // TPS telemetry
    struct TpsStats {
        std::atomic<uint64_t> tokens_generated{0};
        std::atomic<uint64_t> tokens_accepted{0};   // Medusa accept count
        std::atomic<uint64_t> tokens_drafted{0};
        std::atomic<uint64_t> total_cycles{0};
        double peak_tps = 0.0;
        double avg_tps = 0.0;
        uint64_t last_report_time = 0;
    };

    const TpsStats& GetTpsStats() const noexcept;
    void ResetTpsStats() noexcept;

    // VRAM hotpatch: move weights between GPU0/GPU1 mid-inference
    bool HotpatchWeights(uint32_t layer_id, uint32_t target_gpu);

private:
    LayerConfig cfg_;
    GpuTopology topology_;
    FusedRoPE   rope_;
    DetraMedusa medusa_;
    TpsStats    stats_;

    // Layer weights split across GPUs
    struct LayerWeights {
        void* qkv_gpu0;        // [hidden_dim, qkv_dim]
        void* qkv_gpu1;
        void* ffn_up_gpu0;     // [hidden_dim, intermediate_dim]
        void* ffn_down_gpu1;   // [intermediate_dim, hidden_dim]
        void* expert_gate;     // [num_experts] — stays on GPU0
        
        // Attention bias projections (Q/K/V/O)
        void* bq;  // Query bias
        void* bk;  // Key bias
        void* bv;  // Value bias
        void* bo;  // Output bias
        
        uint32_t current_gpu;
    };
    std::vector<LayerWeights> layer_weights_;

    // Host-side weights backing the fused kernels. The GPU pointers above are
    // residency descriptors; the math runs against these host copies so the
    // kernels perform real computation rather than copying their input.
    std::vector<float> w_qkv_;        // [hidden_dim][qkv_dim]
    std::vector<float> w_attn_out_;  // [hidden_dim][hidden_dim]
    std::vector<float> w_ffn_gate_;  // [hidden_dim][intermediate_dim]
    std::vector<float> w_ffn_up_;    // [hidden_dim][intermediate_dim]
    std::vector<float> w_ffn_down_;  // [intermediate_dim][hidden_dim]
    std::vector<float> w_router_;    // [hidden_dim][num_experts]
    std::vector<float> w_experts_;   // [num_experts][hidden_dim][intermediate_dim]
    std::vector<float> w_lm_head_;   // [vocab_size][hidden_dim], lazily built
    std::vector<float> w_embed_;     // [vocab_size][hidden_dim] input embeddings

    // KV cache: [seq][kv_head][head_dim]
    std::vector<float> k_cache_;
    std::vector<float> v_cache_;
    uint32_t kv_len_ = 0;

    // Scratch buffers reused across steps.
    std::vector<float> scratch_q_;
    std::vector<float> scratch_attn_;
    std::vector<float> scratch_hidden_;
    std::vector<float> scratch_ffn_;   // [intermediate_dim]

    void ResetKvCache() noexcept;

    // Internal fused kernels
    void AttentionFused(const float* qkv, uint32_t seq_pos,
                        float* out) noexcept;
    void FfnFused(const float* input, float* output) noexcept;
    void MoEFused(const float* input, float* output) noexcept;

    // TPS measurement
    void RecordTokenGenerated(uint64_t cycles) noexcept;
};

// ---------------------------------------------------------------------------
// Model Export — "model.meow" format (compact binary checkpoint)
// ---------------------------------------------------------------------------
struct MeowHeader {
    char     magic[4] = {'M', 'E', 'O', 'W'};
    uint32_t version = 1;
    uint32_t num_layers;
    uint32_t hidden_dim;
    uint32_t num_heads;
    uint32_t vocab_size;
    uint32_t max_seq_len;
    uint64_t weights_offset;
    uint64_t weights_size_bytes;
    uint64_t metadata_offset;
    uint64_t metadata_size_bytes;
    uint64_t tensor_elements[9];  // qkv,attn_out,gate,up,down,router,experts,lm_head,embed
    float    max_tps_recorded;
    char     arch_name[32];
};

class MeowExporter {
public:
    bool Export(const std::string& path,
                const FusedLayerKernel* kernel,
                const GpuTopology* topology);

    bool Import(const std::string& path,
                FusedLayerKernel* kernel,
                GpuTopology* topology);

private:
    static constexpr uint32_t MEOW_VERSION = 1;

    bool WriteHeader(FILE* fp, const MeowHeader& hdr);
    bool ReadHeader(FILE* fp, MeowHeader& hdr);
    uint32_t Crc32(const uint8_t* data, size_t len);
};

// ---------------------------------------------------------------------------
// wasdSpit — TPS output formatter
// ---------------------------------------------------------------------------
inline void wasdSpit(const FusedLayerKernel::TpsStats& stats) {
    printf("[wasdSpit] Tokens: %llu | Accepted: %llu | Drafted: %llu | Peak TPS: %.2f | Avg TPS: %.2f\n",
           stats.tokens_generated.load(),
           stats.tokens_accepted.load(),
           stats.tokens_drafted.load(),
           stats.peak_tps,
           stats.avg_tps);
}

} // namespace Deep2
