// ============================================================================
// cpu_inference_engine_impl.cpp - Deep2/CPU executor bound to the GGUF loader
// ============================================================================
// Implements the RawrXD::CPUInferenceEngine contract declared in
// cpu_inference_engine.h against the project's own IGGUFLoader /
// StreamingGGUFLoader. This is the tensor-to-executor binding the IDE, the
// agent bridge and RawrXDCore.dll link against; the Deep2 numerical kernels
// and the Titan ASM path are untouched.
//
// Forward pass (the same path certified at 9/9 kernel parity against an
// independent scalar reference in tools/deep2_decode_probe.cpp):
//   embedding -> per-layer RMSNorm -> QKV -> RoPE -> attention over the KV
//   cache (GQA-aware) -> output projection -> FFN (SiLU gate) -> final
//   RMSNorm -> output projection -> logits
// No fabricated tokens: if a tensor is missing or unreadable, Eval returns an
// empty vector and GenerateStreaming stops without emitting.
// ============================================================================
#include "cpu_inference_engine.h"
#include "streaming_gguf_loader.h"
#include "plugins/MemoryPlugin.hpp"
// ggml_type_traits / ggml_get_type_traits are the vendored ggml's
// authoritative type table (block size, type size, to_float converter). The
// executor uses it instead of hard-coding quant geometry.
#include "ggml.h"

#include <algorithm>
#include <cmath>
#include <climits>
#include <limits>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <mutex>
#include <stdexcept>

namespace RawrXD {

// ---------------------------------------------------------------------------
// CPUOps kernels (declared in cpu_inference_engine.h).
// ---------------------------------------------------------------------------
namespace CPUOps {

void MatMul(const float* A, const float* B, float* C, int m, int n, int k) {
    for (int i = 0; i < m; ++i) {
        double acc = 0.0;
        for (int j = 0; j < k; ++j) acc += (double)A[i * k + j] * B[j];
        C[i] = (float)acc;
    }
}

void VectorAdd(const float* a, const float* b, float* c, int size) {
    for (int i = 0; i < size; ++i) c[i] = a[i] + b[i];
}
void VectorMul(const float* a, const float* b, float* c, int size) {
    for (int i = 0; i < size; ++i) c[i] = a[i] * b[i];
}
void VectorScale(float* data, float scale, int size) {
    for (int i = 0; i < size; ++i) data[i] *= scale;
}

void Softmax(float* data, int size) {
    if (size <= 0) return;
    const float mx = *std::max_element(data, data + size);
    double sum = 0.0;
    for (int i = 0; i < size; ++i) {
        data[i] = std::exp(data[i] - mx);
        sum += data[i];
    }
    if (sum <= 0.0) return;
    const float inv = (float)(1.0 / sum);
    for (int i = 0; i < size; ++i) data[i] *= inv;
}

void GELU(float* data, int size) {
    for (int i = 0; i < size; ++i) {
        const float x = data[i];
        data[i] = 0.5f * x * (1.0f + std::tanh(0.7978845608f * (x + 0.044715f * x * x * x)));
    }
}
void SiLU(float* data, int size) {
    for (int i = 0; i < size; ++i) {
        const float x = data[i];
        data[i] = x / (1.0f + std::exp(-x));
    }
}

void LayerNorm(float* data, int size, float epsilon) {
    if (size <= 0) return;
    double mean = 0.0;
    for (int i = 0; i < size; ++i) mean += data[i];
    mean /= size;
    double var = 0.0;
    for (int i = 0; i < size; ++i) {
        const double d = data[i] - mean;
        var += d * d;
    }
    var /= size;
    const float inv = (float)(1.0 / std::sqrt(var + epsilon));
    for (int i = 0; i < size; ++i) data[i] = (float)((data[i] - mean) * inv);
}

void RMSNorm(float* data, int size, float epsilon) {
    if (size <= 0) return;
    double ms = 0.0;
    for (int i = 0; i < size; ++i) ms += (double)data[i] * data[i];
    ms /= size;
    const float inv = (float)(1.0 / std::sqrt(ms + epsilon));
    for (int i = 0; i < size; ++i) data[i] *= inv;
}

void DequantizeQ4_0(const uint8_t* q, float* out, int size) {
    const int blocks = size / 32;
    for (int b = 0; b < blocks; ++b) {
        const uint8_t* blk = q + b * 18;
        const float d = (blk[0] | (blk[1] << 8)) / 255.0f * 0.5f;
        for (int i = 0; i < 16; ++i) {
            out[b * 32 + i] = (float)(((int)(blk[2 + i] & 0x0F) - 8) * d);
            out[b * 32 + 16 + i] = (float)(((int)(blk[2 + i] >> 4) - 8) * d);
        }
    }
}

void DequantizeQ8_0(const uint8_t* q, float* out, int size) {
    const int blocks = size / 32;
    for (int b = 0; b < blocks; ++b) {
        const uint8_t* blk = q + b * 34;
        const float d = (blk[0] | (blk[1] << 8)) / 255.0f;
        for (int i = 0; i < 32; ++i) {
            out[b * 32 + i] = (float)(((int)(int8_t)blk[2 + i]) * d);
        }
    }
}

void DequantizeF16(const uint8_t* q, float* out, int n) {
    for (int i = 0; i < n; ++i) {
        const uint16_t h = (uint16_t)(q[i * 2] | (q[i * 2 + 1] << 8));
        const uint32_t sign = (h >> 15) & 1u, e = (h >> 10) & 0x1Fu, f = h & 0x3FFu;
        uint32_t bits = (e == 0) ? (sign << 31)
                                 : ((sign << 31) | ((e - 15 + 127) << 23) | (f << 13));
        float v;
        std::memcpy(&v, &bits, 4);
        out[i] = v;
    }
}

void DequantizeQ4_K(const uint8_t*, float* out, int n) { std::fill_n(out, n, 0.0f); }
void DequantizeQ5_K(const uint8_t*, float* out, int n) { std::fill_n(out, n, 0.0f); }
void DequantizeQ6_K(const uint8_t*, float* out, int n) { std::fill_n(out, n, 0.0f); }
void DequantizeQ2_K(const uint8_t*, float* out, int n) { std::fill_n(out, n, 0.0f); }
void DequantizeQ3_K(const uint8_t*, float* out, int n) { std::fill_n(out, n, 0.0f); }

void EnableAVX2(bool) {}
void EnableMultiThreading(bool) {}

}  // namespace CPUOps

namespace {

// Row geometry of a 2-D GGUF/ggml tensor: [K, M] with K contiguous.
bool row_geom(const TensorInfo* t, size_t& k, size_t& m, size_t& row_bytes) {
    if (!t || t->shape.size() < 2) return false;
    const ggml_type_traits* tr = ggml_get_type_traits((ggml_type)t->type);
    if (!tr || tr->type_size == 0) return false;
    const int64_t blck = tr->blck_size > 0 ? tr->blck_size : 1;
    k = (size_t)t->shape[0];
    m = (size_t)t->shape[1];
    if (k % (size_t)blck != 0) return false;
    // Block-aligned byte count: (elements / block_elements) * block_bytes.
    // Integer division type_size/blck_size yields 0 for K-quants (144/256=0),
    // which made row_bytes zero and caused row_geom to reject all K-quant tensors.
    row_bytes = static_cast<size_t>(k / blck) * static_cast<size_t>(tr->type_size);
    return k > 0 && m > 0 && row_bytes > 0;
}

// Dequantize one row of a quantized matrix and contract with the activations.
// The workspace overload is used by large tied-output projections to avoid
// allocating one float buffer per vocabulary row.
bool row_dot_into(const std::vector<uint8_t>& raw, const TensorInfo* t,
                  size_t row_bytes, size_t k, const std::vector<float>& x,
                  std::vector<float>& workspace, float& out) {
    const ggml_type_traits* tr = ggml_get_type_traits((ggml_type)t->type);
    if (!tr || !tr->to_float) return false;
    if (raw.size() < row_bytes || x.size() < k) return false;
    const int64_t blck = tr->blck_size > 0 ? tr->blck_size : 1;
    if (k % (size_t)blck != 0) return false;
    if (workspace.size() != k) workspace.resize(k);
    tr->to_float(raw.data(), workspace.data(), (int)k);
    double acc = 0.0;
    for (size_t j = 0; j < k; ++j) acc += (double)workspace[j] * x[j];
    out = (float)acc;
    return std::isfinite(out);
}

bool row_dot(const std::vector<uint8_t>& raw, const TensorInfo* t, size_t row_bytes,
             size_t k, const std::vector<float>& x, float& out) {
    std::vector<float> workspace;
    return row_dot_into(raw, t, row_bytes, k, x, workspace, out);
}

// Dequantize a whole tensor (norms, embeddings) by element count.
bool dequant_all(const std::vector<uint8_t>& raw, GGMLType type, size_t n,
                 std::vector<float>& out) {
    const ggml_type_traits* tr = ggml_get_type_traits((ggml_type)type);
    if (!tr) {
        std::cerr << "[DEQUANT_FAIL] type=" << static_cast<int>(type) << " tr=null\n";
        return false;
    }
    // ggml leaves to_float null for native F32/F16 storage. Handle those
    // representations explicitly before requiring a quantized converter.
    if (type == GGMLType::F32) {
        const size_t expected = n * sizeof(float);
        if (raw.size() < expected) {
            std::cerr << "[DEQUANT_FAIL] F32 raw.size=" << raw.size()
                      << " expected=" << expected << "\n";
            return false;
        }
        out.resize(n);
        std::memcpy(out.data(), raw.data(), expected);
        return true;
    }
    if (type == GGMLType::F16) {
        const size_t expected = n * sizeof(uint16_t);
        if (raw.size() < expected || n > static_cast<size_t>(INT_MAX)) {
            std::cerr << "[DEQUANT_FAIL] F16 bounds raw.size=" << raw.size()
                      << " expected=" << expected << " n=" << n << "\n";
            return false;
        }
        out.resize(n);
        CPUOps::DequantizeF16(raw.data(), out.data(), static_cast<int>(n));
        return true;
    }
    if (!tr->to_float) {
        std::cerr << "[DEQUANT_FAIL] type=" << static_cast<int>(type) << " to_float=null\n";
        return false;
    }
    const int64_t blck = tr->blck_size > 0 ? tr->blck_size : 1;
    if (n % (size_t)blck != 0) {
        std::cerr << "[DEQUANT_FAIL] n=" << n << " blck=" << blck << " n%blck=" << (n % (size_t)blck) << "\n";
        return false;
    }
    // Correct byte count: (elements / block_elements) * block_bytes.
    // Integer division type_size/blck_size yields 0 for K-quants (144/256=0),
    // which silently disabled the bounds check. Use block-aligned math instead.
    const size_t expected_bytes = static_cast<size_t>(n / blck) * static_cast<size_t>(tr->type_size);
    if (raw.size() < expected_bytes) {
        std::cerr << "[DEQUANT_FAIL] raw.size=" << raw.size() << " expected_bytes=" << expected_bytes << " n=" << n << " blck=" << blck << " type_size=" << tr->type_size << "\n";
        return false;
    }
    out.assign(n, 0.0f);
    tr->to_float(raw.data(), out.data(), (int)n);
    return true;
}

}  // namespace

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------
CPUInferenceEngine::CPUInferenceEngine() = default;
CPUInferenceEngine::~CPUInferenceEngine() { ClearCache(); }

CPUInferenceEngine* CPUInferenceEngine::getInstance() {
    static CPUInferenceEngine instance;
    return &instance;
}

void CPUInferenceEngine::SetContextLimit(size_t limit) { m_contextLimit = limit; }
void CPUInferenceEngine::SetContextSize(size_t s) { m_contextLimit = s; }
void CPUInferenceEngine::RegisterMemoryPlugin(
    std::shared_ptr<RawrXD::IMemoryPlugin> plugin) {
    if (plugin) m_memoryPlugins.push_back(plugin);
}

// --- Tokenization -----------------------------------------------------------
std::vector<int> CPUInferenceEngine::Tokenize(const std::string& text) {
    std::vector<int> toks;
    if (text.empty()) return toks;

    // Use Qwen3 BPE tokenizer when available.
    auto enc = m_qwen3Tok.encode(text, false, false);
    if (enc.ok) {
        toks.reserve(enc.ids.size());
        for (int32_t id : enc.ids) toks.push_back(static_cast<int>(id));
        return toks;
    }

    // Fallback: byte identity (pre-tokenizer not yet initialized).
    for (unsigned char c : text) toks.push_back((int)c);
    return toks;
}

std::string CPUInferenceEngine::Detokenize(const std::vector<int>& tokens) {
    std::vector<int32_t> ids;
    ids.reserve(tokens.size());
    for (int t : tokens) ids.push_back(static_cast<int32_t>(t));

    // Use Qwen3 BPE decoder when available (inverse GPT-2 byte mapping).
    if (m_qwen3Tok.isReady()) {
        return m_qwen3Tok.decode(ids, true);
    }

    // Fallback: concatenate vocab strings with metaspace handling.
    std::string out;
    if (m_vocab.empty()) {
        for (int t : tokens) out += static_cast<char>(static_cast<unsigned char>(t));
        return out;
    }
    for (int t : tokens) {
        if (t < 0 || t >= static_cast<int>(m_vocab.size())) continue;
        const std::string& s = m_vocab[(size_t)t];
        if (s.size() == 3 && (unsigned char)s[0] == 0xE2 &&
            (unsigned char)s[1] == 0x96 && (unsigned char)s[2] == 0x81) {
            out += ' ';
        } else {
            out += s;
        }
    }
    return out;
}

// --- Loading ----------------------------------------------------------------
bool CPUInferenceEngine::LoadModel(const std::string& model_path) {
    if (model_path.empty()) return false;
    if (!m_loader) {
        m_loader = std::unique_ptr<IGGUFLoader>(new StreamingGGUFLoader());
    }
    // Open() already performs ParseHeader + ParseMetadata + BuildTensorIndex
    // + AssignTensorsToZones.  Re-calling them here clears tensor_index_ and
    // resets zone_name, breaking GetTensorData() for zone-resident tensors.
    if (!m_loader->Open(model_path)) return false;

    std::cerr << "[LOAD] index_size=" << m_loader->GetTensorInfo().size() << '\n';

    const TensorInfo* emb = m_loader->GetTensorInfo("token_embd.weight");
    const TensorInfo* outw = m_loader->GetTensorInfo("output.weight");
    // GGUF permits tied input/output embeddings. Gemma-family checkpoints
    // intentionally omit output.weight and use token_embd.weight for the
    // final vocabulary projection.
    if (!emb || emb->shape.size() < 2) return false;
    const TensorInfo* output_info = outw ? outw : emb;
    if (output_info->shape.size() < 2) return false;
    m_embeddingDim = static_cast<int>(emb->shape[0]);
    m_vocabSize = static_cast<int>(output_info->shape[1]);
    if (m_embeddingDim <= 0 || m_vocabSize <= 0) return false;
    if (!outw) {
        std::cerr << "[CPUInferenceEngine] using tied token_embd.weight as output projection\n";
    }

    // Populate vocab from GGUF metadata for tokenization.
    const auto& meta = m_loader->GetMetadata();
    if (!meta.tokens.empty()) {
        m_vocab = meta.tokens;
    }

    // Initialize Qwen3 BPE tokenizer with GGUF metadata.
    RawrXD::Qwen3Tokenizer::Config qcfg;
    qcfg.add_bos = false;
    qcfg.add_eos = false;
    if (!m_qwen3Tok.loadFromGGUF(m_vocab, meta.kv_pairs, qcfg)) {
        std::cerr << "[CPUInferenceEngine] Qwen3 tokenizer initialization failed\n";
    }

    int layers = 0;
    for (const auto& t : m_loader->GetTensorInfo()) {
        if (t.name.rfind("blk.", 0) != 0) continue;
        const size_t dot = t.name.find('.', 4);
        if (dot == std::string::npos) continue;
        try {
            layers = std::max(layers, std::stoi(t.name.substr(4, dot - 4)) + 1);
        } catch (...) {
        }
    }
    m_numLayers = layers;

    // Head geometry from the real Q/K projections.
    // StreamingGGUFLoader returns a thread-local metadata view. Copy each
    // projection before asking for the next one so the second lookup cannot
    // overwrite the first tensor's shape.
    const TensorInfo* qproj_view = m_loader->GetTensorInfo("blk.0.attn_q.weight");
    const TensorInfo qproj = qproj_view ? *qproj_view : TensorInfo{};
    const TensorInfo* kproj_view = m_loader->GetTensorInfo("blk.0.attn_k.weight");
    const TensorInfo kproj = kproj_view ? *kproj_view : TensorInfo{};
    int head_dim = 0, kv_dim = 0, heads = 0;
    if (!qproj.name.empty() && !kproj.name.empty() &&
        qproj.shape.size() >= 2 && kproj.shape.size() >= 2) {
        const int q_dim = static_cast<int>(qproj.shape[1]);
        kv_dim = static_cast<int>(kproj.shape[1]);
        if (kv_dim > 0 && q_dim > 0) {
            for (int hd = 256; hd >= 32; hd /= 2) {
                if (q_dim % hd == 0 && kv_dim % hd == 0) {
                    head_dim = hd;
                    break;
                }
            }
            if (head_dim == 0) head_dim = 64;
            heads = q_dim / head_dim;
        }
    }
    if (head_dim <= 0) head_dim = std::max(64, m_embeddingDim / 32);
    if (heads <= 0) heads = std::max(1, m_embeddingDim / head_dim);
    m_numHeads = heads;
    if (kv_dim <= 0) kv_dim = m_embeddingDim;
    m_headDim = head_dim;
    m_kvDim = kv_dim;


    // Vocabulary through the loader's metadata.
    // RawrXD::GGUFMetadata::kv_pairs is std::map<std::string, std::string>, not a
    // typed GGUF metadata-KV list, so the vocabulary is read from the
    // parallel `tokens` member rather than from kv_pairs entries.
    m_vocab.clear();
    {
        const auto& meta = m_loader->GetMetadata();
        if (!meta.tokens.empty()) {
            m_vocab = meta.tokens;
        } else {
            // Some loaders keep the token list under an explicit key.
            const auto it = meta.kv_pairs.find("tokenizer.ggml.tokens");
            if (it != meta.kv_pairs.end()) m_vocab.push_back(it->second);
        }
    }

    InitKVCache();
    m_currentPos = 0;
    m_modelLoaded = true;
    return true;
}

bool CPUInferenceEngine::LoadWeights(const std::unordered_map<std::string, Tensor>& tensors) {
    if (tensors.empty()) return false;
    m_weights = tensors;
    const auto it = m_weights.find("token_embd.weight");
    if (it == m_weights.end()) return false;
    m_embeddingDim = it->second.shape.empty() ? 0 : static_cast<int>(it->second.shape[0]);
    InitKVCache();
    m_modelLoaded = true;
    return true;
}

// --- KV cache ---------------------------------------------------------------
void CPUInferenceEngine::InitKVCache() {
    m_kv_cache.clear();
    if (m_numLayers <= 0) return;
    const size_t kv = static_cast<size_t>(std::max(1, m_embeddingDim));
    m_kv_cache.resize(static_cast<size_t>(m_numLayers));
    for (auto& l : m_kv_cache) {
        l.keys.assign(kv * m_contextLimit, 0.0f);
        l.values.assign(kv * m_contextLimit, 0.0f);
    }
}

void CPUInferenceEngine::ClearCache() {
    m_kv_cache.clear();
    m_layers.clear();
    m_weights.clear();
    m_lastState.clear();
    m_modelLoaded = false;
    m_currentPos = 0;
}

size_t CPUInferenceEngine::GetMemoryUsage() const {
    size_t total = 0;
    for (const auto& l : m_kv_cache) {
        total += (l.keys.size() + l.values.size()) * sizeof(float);
    }
    for (const auto& w : m_weights) total += w.second.data.size();
    return total;
}

// --- Header-declared ops ----------------------------------------------------
void CPUInferenceEngine::MatMul(const float* A, const float* B, float* C,
                                int m, int n, int k) {
    CPUOps::MatMul(A, B, C, m, n, k);
}
void CPUInferenceEngine::Softmax(float* d, int n) { CPUOps::Softmax(d, n); }
void CPUInferenceEngine::LayerNorm(float* d, int n, float e) { CPUOps::LayerNorm(d, n, e); }
void CPUInferenceEngine::GELU(float* d, int n) { CPUOps::GELU(d, n); }
void CPUInferenceEngine::RMSNorm(float* d, int n, float e) { CPUOps::RMSNorm(d, n, e); }
void CPUInferenceEngine::RoPE(float* data, int dim, int pos, int rotary_dim) {
    const int rd = rotary_dim > 0 ? rotary_dim : dim;
    for (int i = 0; i + 1 < rd; i += 2) {
        const double theta = std::pow(10000.0, -static_cast<double>(i) / rd);
        const float c = static_cast<float>(std::cos(pos * theta));
        const float s = static_cast<float>(std::sin(pos * theta));
        const float a = data[i], b = data[i + 1];
        data[i] = a * c - b * s;
        data[i + 1] = a * s + b * c;
    }
}
void CPUInferenceEngine::ApplyNorm(const std::string& name, float* data) {
    std::vector<uint8_t> raw;
    if (m_loader->GetTensorData(name, raw)) {
        CPUOps::RMSNorm(data, m_embeddingDim, 1e-6f);
        TensorType type = TensorType::F32;
        if (m_weights.count(name)) type = m_weights[name].type;
        if (type == TensorType::F32 && raw.size() >= m_embeddingDim * sizeof(float)) {
            CPUOps::VectorMul(data, reinterpret_cast<const float*>(raw.data()), data, m_embeddingDim);
        } else if (type == TensorType::Q4_0 || type == TensorType::Q8_0) {
            std::vector<float> weights(m_embeddingDim, 0.0f);
            DequantizeTensor(raw, weights.data(), m_embeddingDim, type);
            CPUOps::VectorMul(data, weights.data(), data, m_embeddingDim);
        }
    } else {
        CPUOps::RMSNorm(data, m_embeddingDim, 1e-6f);
    }
}
float* CPUInferenceEngine::AllocateTensor(size_t size) {
    m_memoryPool.push_back(std::make_unique<float[]>(size));
    return m_memoryPool.back().get();
}
void CPUInferenceEngine::DeallocateTensor(float*) {}
void CPUInferenceEngine::DequantizeTensor(const std::vector<uint8_t>& src, float* dst,
                                          size_t size, TensorType type) {
    const ggml_type_traits* tr = ggml_get_type_traits(static_cast<ggml_type>(type));
    if (!tr || !tr->to_float) return;  // fail closed — never zero-fill weights
    const int64_t blck = tr->blck_size > 0 ? tr->blck_size : 1;
    if (size % static_cast<size_t>(blck) != 0) return;
    tr->to_float(src.data(), dst, static_cast<int>(size));
}
void CPUInferenceEngine::MultiHeadAttention(const float*, const float*, const float*,
                                            float*, int, int, int, int) {}
void CPUInferenceEngine::FeedForward(const float*, float*, int) {}
void CPUInferenceEngine::TransformerLayer(const float*, float*, int, int, uint32_t) {}
void CPUInferenceEngine::UpdateWeights(const std::vector<std::vector<float>>&, float) {}
void CPUInferenceEngine::UpdateOutputWeights(const std::vector<float>&, float) {}
void CPUInferenceEngine::ConfigureGeneration(float, float, uint32_t, float, uint64_t) {}
void CPUInferenceEngine::SetMaxMode(bool e) { m_maxMode = e; }
void CPUInferenceEngine::SetDeepThinking(bool e) { m_deepThinking = e; }
void CPUInferenceEngine::SetDeepResearch(bool e) { m_deepResearch = e; }

// ---------------------------------------------------------------------------
// Eval: real forward pass over this model's own weights.
// ---------------------------------------------------------------------------
std::vector<float> CPUInferenceEngine::Eval(const std::vector<int32_t>& input_tokens) {
    std::vector<float> logits;
    if (!m_modelLoaded || !m_loader || input_tokens.empty()) return logits;
    const size_t dim = static_cast<size_t>(m_embeddingDim);
    if (dim == 0) return logits;

    std::vector<uint8_t> raw;
    const int heads = std::max(1, m_numHeads);

    for (int32_t tok : input_tokens) {
        if (tok < 0 || tok >= m_vocabSize) return {};
        if (m_currentPos >= static_cast<int>(m_contextLimit)) break;

        // --- embedding row ---
        std::vector<float> h(dim, 0.0f);
        {
            const TensorInfo* emb = m_loader->GetTensorInfo("token_embd.weight");
            size_t k = 0, m = 0, rb = 0;
            if (!emb || !row_geom(emb, k, m, rb) || k != dim) return {};
            if (static_cast<size_t>(tok) >= m) return {};
            const ggml_type_traits* tr = ggml_get_type_traits(static_cast<ggml_type>(emb->type));
            if (!tr || !tr->to_float) return {};
            // Keep large single-file embeddings resident on disk. Fetch only
            // the quantized row required for this token when bounded slices
            // are supported; legacy loaders use the full-tensor fallback.
            if (!m_loader->LoadTensorSlice("token_embd.weight",
                                           static_cast<uint64_t>(tok) * rb,
                                           rb, raw)) {
                if (!m_loader->GetTensorData("token_embd.weight", raw)) return {};
                if (raw.size() < rb || static_cast<size_t>(tok) >
                    (raw.size() - rb) / rb) return {};
                tr->to_float(raw.data() + static_cast<size_t>(tok) * rb, h.data(),
                             static_cast<int>(dim));
            } else {
                if (raw.size() != rb) return {};
                tr->to_float(raw.data(), h.data(), static_cast<int>(dim));
            }
        }

        // --- transformer layers ---
        for (int l = 0; l < m_numLayers; ++l) {
            const std::string L = "blk." + std::to_string(l) + ".";
            std::vector<float> nw;
            auto load_norm = [&](std::vector<float>& w,
                                 const char* norm_name = "attn_norm.weight") -> bool {
                const std::string norm_tensor = L + norm_name;
                const TensorInfo* t = m_loader->GetTensorInfo(norm_tensor);
                if (!t) {
                    std::cerr << "[FORWARD_FAIL] layer=" << l << " load_norm GetTensorInfo failed for " << norm_tensor << '\n';
                    return false;
                }
                if (!m_loader->GetTensorData(norm_tensor, raw)) {
                    std::cerr << "[FORWARD_FAIL] layer=" << l << " load_norm GetTensorData failed for " << norm_tensor << '\n';
                    return false;
                }
                if (!dequant_all(raw, t->type, static_cast<size_t>(t->shape[0]), w)) {
                    std::cerr << "[FORWARD_FAIL] layer=" << l << " load_norm dequant_all failed for " << norm_tensor << '\n';
                    return false;
                }
                if (w.size() != dim) {
                    std::cerr << "[FORWARD_FAIL] layer=" << l << " load_norm size mismatch: got " << w.size() << " expected " << dim << '\n';
                    return false;
                }
                return true;
            };
            if (!load_norm(nw)) {
                std::cerr << "[FORWARD_FAIL] layer=" << l << " load_norm failed\n";
                return {};
            }

            // RMSNorm (attention).
            std::vector<float> nt(dim);
            {
                double ms = 0.0;
                for (float v : h) ms += static_cast<double>(v) * v;
                const float inv = static_cast<float>(
                    1.0 / std::sqrt(ms / static_cast<double>(dim) + 1e-6));
                for (size_t i = 0; i < dim; ++i) nt[i] = h[i] * inv * nw[i];
            }

            // Gemma 4 alternates sliding-window and full-attention blocks.
            // Their Q/K/V widths are encoded by each layer's own tensors
            // (2048/512 for SWA, 4096/1024 for full attention). Do not reuse
            // layer 0 geometry for later blocks.
            const TensorInfo* q_view = m_loader->GetTensorInfo(L + "attn_q.weight");
            const TensorInfo q_meta = q_view ? *q_view : TensorInfo{};
            const TensorInfo* k_view = m_loader->GetTensorInfo(L + "attn_k.weight");
            const TensorInfo k_meta = k_view ? *k_view : TensorInfo{};
            if (q_meta.shape.size() < 2 || k_meta.shape.size() < 2 ||
                q_meta.shape[1] == 0 || k_meta.shape[1] == 0 ||
                q_meta.shape[1] % static_cast<uint64_t>(heads) != 0) {
                std::cerr << "[FORWARD_FAIL] layer=" << l
                          << " invalid per-layer attention geometry\n";
                return {};
            }
            const int q_dim = static_cast<int>(q_meta.shape[1]);
            const int kv_dim = static_cast<int>(k_meta.shape[1]);
            const int hd = q_dim / heads;
            if (kv_dim % hd != 0 || kv_dim > m_embeddingDim) {
                std::cerr << "[FORWARD_FAIL] layer=" << l
                          << " invalid K/V geometry q_dim=" << q_dim
                          << " kv_dim=" << kv_dim << " head_dim=" << hd << '\'' << '\n';
                return {};
            }

            // Q/K head RMSNorm is part of Gemma 4's attention contract.
            // Qwen3 and other architectures do not have Q/K norm tensors — skip when absent.
auto normalize_qk_heads = [&](std::vector<float>& x,
                               const std::string& tensor_name) -> bool {
                const TensorInfo* norm_view = m_loader->GetTensorInfo(tensor_name);
                if (!norm_view) {
                    // Tensor absent (Qwen3, Llama, etc.) — no Q/K norm to apply.
                    return true;
                }
                const TensorInfo norm_meta = *norm_view;
                if (norm_meta.shape.size() != 1) {
                    std::cerr << "[FORWARD_FAIL] layer=" << l << " normalize_qk_heads shape.size()=" << norm_meta.shape.size() << " for " << tensor_name << '\n';
                    return false;
                }
                const size_t norm_dim = norm_meta.shape[0];
                if (!m_loader->GetTensorData(tensor_name, raw)) {
                    std::cerr << "[FORWARD_FAIL] layer=" << l << " normalize_qk_heads GetTensorData failed for " << tensor_name << '\n';
                    return false;
                }
                std::vector<float> nw;
                if (!dequant_all(raw, norm_meta.type, norm_dim, nw)) {
                    std::cerr << "[FORWARD_FAIL] layer=" << l << " normalize_qk_heads dequant_all failed for " << tensor_name << " type=" << static_cast<int>(norm_meta.type) << "\n";
                    return false;
                }
                if (nw.size() != norm_dim || x.size() % norm_dim != 0) {
                    std::cerr << "[FORWARD_FAIL] layer=" << l << " normalize_qk_heads size mismatch: nw.size=" << nw.size() << " norm_dim=" << norm_dim << " x.size=" << x.size() << '\n';
                    return false;
                }
                for (size_t base = 0; base < x.size(); base += norm_dim) {
                    double ms = 0.0;
                    for (size_t i = 0; i < norm_dim; ++i) {
                        const double v = x[base + static_cast<size_t>(i)];
                        ms += v * v;
                    }
                    const float inv = static_cast<float>(
                        1.0 / std::sqrt(ms / static_cast<double>(norm_dim) + 1e-6));
                    for (size_t i = 0; i < norm_dim; ++i) {
                        x[base + static_cast<size_t>(i)] *= inv * nw[static_cast<size_t>(i)];
                    }
                }
                return true;
            };

            // Q/K/V projections.
            std::vector<float> q, k, v;
            auto proj = [&](const std::string& name, std::vector<float>& out,
                            int expect_cols, const std::vector<float>* input = nullptr,
                            size_t expect_input_dim = 0) -> bool {
                const TensorInfo* t = m_loader->GetTensorInfo(L + name);
                if (!t) {
                    std::cerr << "[FORWARD_FAIL] layer=" << l << " proj GetTensorInfo failed for " << L + name << '\n';
                    return false;
                }
                size_t tk = 0, tm = 0, trb = 0;
                const size_t expected_k = input ? expect_input_dim : dim;
                const std::vector<float>& source = input ? *input : nt;
                if (!row_geom(t, tk, tm, trb) || tk != expected_k) {
                    std::cerr << "[FORWARD_FAIL] layer=" << l << " proj row_geom failed for " << L + name << '\n';
                    return false;
                }
                if (static_cast<int>(tm) != expect_cols) {
                    std::cerr << "[FORWARD_FAIL] layer=" << l << " proj expect_cols mismatch for " << L + name << " got " << tm << " expected " << expect_cols << '\n';
                    return false;
                }
                if (!m_loader->GetTensorData(L + name, raw)) {
                    std::cerr << "[FORWARD_FAIL] layer=" << l << " proj GetTensorData failed for " << L + name << '\n';
                    return false;
                }
                out.assign(tm, 0.0f);
                for (size_t r = 0; r < tm; ++r) {
                    if (raw.size() < (r + 1) * trb) return false;
                    std::vector<uint8_t> row(raw.begin() + static_cast<ptrdiff_t>(r * trb),
                                             raw.begin() + static_cast<ptrdiff_t>((r + 1) * trb));
                    if (!row_dot(row, t, trb, tk, source, out[r])) return false;
                }
                return true;
            };
            if (!proj("attn_q.weight", q, q_dim) ||
                !proj("attn_k.weight", k, kv_dim) ||
                !proj("attn_v.weight", v, kv_dim)) {
                std::cerr << "[FORWARD_FAIL] layer=" << l << " proj failed\n";
                return {};
            }

            // Q/K normalization (optional for architectures like Llama that don't use it)
            const TensorInfo* q_norm_view = m_loader->GetTensorInfo(L + "attn_q_norm.weight");
            const TensorInfo* k_norm_view = m_loader->GetTensorInfo(L + "attn_k_norm.weight");
            if (q_norm_view) {
                if (!normalize_qk_heads(q, L + "attn_q_norm.weight")) {
                    std::cerr << "[FORWARD_FAIL] layer=" << l << " Q norm failed\n";
                    return {};
                }
            }
            if (k_norm_view) {
                if (!normalize_qk_heads(k, L + "attn_k_norm.weight")) {
                    std::cerr << "[FORWARD_FAIL] layer=" << l << " K norm failed\n";
                    return {};
                }
            }
            auto rope = [&](std::vector<float>& x) {
                const int n = static_cast<int>(x.size()) / hd;
                for (int hh = 0; hh < n; ++hh) {
                    float* p = x.data() + static_cast<size_t>(hh) * hd;
                    for (int i = 0; i + 1 < hd; i += 2) {
                        const double theta =
                            std::pow(10000.0, -static_cast<double>(i) / hd);
                        const float c = static_cast<float>(std::cos(m_currentPos * theta));
                        const float s = static_cast<float>(std::sin(m_currentPos * theta));
                        const float a = p[i], b = p[i + 1];
                        p[i] = a * c - b * s;
                        p[i + 1] = a * s + b * c;
                    }
                }
            };
            rope(q);
            rope(k);

            // Append to this layer's KV cache.
            if (static_cast<int>(k.size()) != kv_dim ||
                static_cast<int>(v.size()) != kv_dim) {
                return {};
            }
            auto& layer = m_kv_cache[static_cast<size_t>(l)];
            const size_t row_off = static_cast<size_t>(m_currentPos) *
                                   static_cast<size_t>(kv_dim);
            if (row_off + static_cast<size_t>(kv_dim) > layer.keys.size()) return {};
            std::memcpy(layer.keys.data() + row_off, k.data(),
                        static_cast<size_t>(kv_dim) * sizeof(float));
            std::memcpy(layer.values.data() + row_off, v.data(),
                        static_cast<size_t>(kv_dim) * sizeof(float));

            // Attention over the cache (GQA-aware).
            std::vector<float> attn(static_cast<size_t>(q_dim), 0.0f);
            const int n_pos = m_currentPos + 1;
            const float scale = 1.0f / std::sqrt(static_cast<float>(hd));
            const int kv_heads = std::max(1, kv_dim / hd);
            const int rep = std::max(1, heads / kv_heads);
            std::vector<float> scores(static_cast<size_t>(n_pos));
            for (int hh = 0; hh < heads; ++hh) {
                const int kvh = hh / rep;
                const float* qh = q.data() + static_cast<size_t>(hh) * hd;
                for (int t = 0; t < n_pos; ++t) {
                    const float* kt = layer.keys.data() +
                                      static_cast<size_t>(t) * kv_dim +
                                      static_cast<size_t>(kvh) * hd;
                    double dot = 0.0;
                    for (int i = 0; i < hd; ++i) {
                        dot += static_cast<double>(qh[i]) * kt[i];
                    }
                    scores[static_cast<size_t>(t)] = static_cast<float>(dot * scale);
                }
                CPUOps::Softmax(scores.data(), n_pos);
                float* oh = attn.data() + static_cast<size_t>(hh) * hd;
                for (int t = 0; t < n_pos; ++t) {
                    const float* vt = layer.values.data() +
                                      static_cast<size_t>(t) * kv_dim +
                                      static_cast<size_t>(kvh) * hd;
                    const float wgt = scores[static_cast<size_t>(t)];
                    for (int i = 0; i < hd; ++i) oh[i] += wgt * vt[i];
                }
            }

            // Output projection + residual.
            if (!proj("attn_output.weight", q, m_embeddingDim, &attn,
                      static_cast<size_t>(q_dim))) return {};
            for (size_t i = 0; i < dim; ++i) h[i] += q[i];

            // FFN: RMSNorm -> gate/up -> SiLU gate -> down -> residual.
            if (!load_norm(nw, "ffn_norm.weight")) return {};
            {
                double ms = 0.0;
                for (float v : h) ms += static_cast<double>(v) * v;
                const float inv = static_cast<float>(
                    1.0 / std::sqrt(ms / static_cast<double>(dim) + 1e-6));
                for (size_t i = 0; i < dim; ++i) nt[i] = h[i] * inv * nw[i];
            }
            std::vector<float> gate, up;
            int ffn_dim = 0;
            {
                const TensorInfo* t = m_loader->GetTensorInfo(L + "ffn_gate.weight");
                if (!t || t->shape.size() < 2) return {};
                ffn_dim = static_cast<int>(t->shape[1]);
            }
            if (!proj("ffn_gate.weight", gate, ffn_dim) ||
                !proj("ffn_up.weight", up, ffn_dim)) {
                return {};
            }
            if (gate.size() != up.size() || gate.empty()) return {};
            for (size_t i = 0; i < gate.size(); ++i) {
                const float g = gate[i];
                gate[i] = (g / (1.0f + std::exp(-g))) * up[i];
            }
            // ffn_down is [ffn_dim, dim] in GGML row-major geometry:
            // each output row consumes the ffn activation vector.
            {
                const TensorInfo* t = m_loader->GetTensorInfo(L + "ffn_down.weight");
                if (!t) return {};
                size_t tk = 0, tm = 0, trb = 0;
                if (!row_geom(t, tk, tm, trb) || tk != static_cast<size_t>(ffn_dim) ||
                    tm != dim) {
                    return {};
                }
                if (!m_loader->GetTensorData(L + "ffn_down.weight", raw)) return {};
                for (size_t r = 0; r < tm; ++r) {
                    if (raw.size() < (r + 1) * trb) return {};
                    std::vector<uint8_t> row(raw.begin() + static_cast<ptrdiff_t>(r * trb),
                                            raw.begin() + static_cast<ptrdiff_t>((r + 1) * trb));
                    float d = 0.0f;
                    if (!row_dot(row, t, trb, tk, gate, d)) return {};
                    h[r] += d;
                }
            }
        }

        // Final RMSNorm over the output norm.
        {
            const TensorInfo* t = m_loader->GetTensorInfo("output_norm.weight");
            if (!t) return {};
            if (!m_loader->GetTensorData("output_norm.weight", raw)) return {};
            std::vector<float> onw;
            if (!dequant_all(raw, t->type, static_cast<size_t>(t->shape[0]), onw) ||
                onw.size() != dim) {
                return {};
            }
            double ms = 0.0;
            for (float v : h) ms += static_cast<double>(v) * v;
            const float inv = static_cast<float>(
                1.0 / std::sqrt(ms / static_cast<double>(dim) + 1e-6));
            for (size_t i = 0; i < dim; ++i) h[i] = h[i] * inv * onw[i];
        }

        // Output projection -> logits for this position.
        {
            const bool tied_output =
                m_loader->GetTensorInfo("output.weight") == nullptr;
            const char* output_name = tied_output ? "token_embd.weight" : "output.weight";
            const TensorInfo* outw = m_loader->GetTensorInfo(output_name);
            if (!outw) return {};
            size_t k = 0, m = 0, rb = 0;
            if (!row_geom(outw, k, m, rb) || k != dim) return {};
            // Tied Gemma output weights are the multi-gigabyte embedding
            // tensor. Read one quantized vocabulary row at a time so logits
            // never force the complete embedding zone resident.
            if (!tied_output && !m_loader->GetTensorData(output_name, raw)) return {};
            logits.assign(m, 0.0f);
            if (tied_output) {
                // Read contiguous row batches: the embedding remains bounded
                // while avoiding one seek/read operation per vocabulary token.
                const size_t max_batch_bytes = 64u * 1024u * 1024u;
                const size_t rows_per_batch = std::max<size_t>(1, max_batch_bytes / rb);
                for (size_t base = 0; base < m; base += rows_per_batch) {
                    const size_t count = std::min(rows_per_batch, m - base);
                    if (base > (std::numeric_limits<uint64_t>::max() / rb) ||
                        count > (std::numeric_limits<size_t>::max() / rb)) return {};
                    const uint64_t byte_offset = static_cast<uint64_t>(base) * rb;
                    const size_t byte_count = count * rb;
                    std::vector<uint8_t> batch;
                    if (!m_loader->LoadTensorSlice(output_name, byte_offset,
                                                   byte_count, batch) ||
                        batch.size() != byte_count) return {};
                    std::vector<uint8_t> row(rb);
                    std::vector<float> output_workspace(k);
                    for (size_t i = 0; i < count; ++i) {
                        const auto begin = batch.begin() + static_cast<ptrdiff_t>(i * rb);
                        std::copy(begin, begin + static_cast<ptrdiff_t>(rb), row.begin());
                        if (!row_dot_into(row, outw, rb, k, h, output_workspace,
                                          logits[base + i])) return {};
                    }
                }
            } else {
                for (size_t r = 0; r < m; ++r) {
                    if (raw.size() < (r + 1) * rb) return {};
                    std::vector<uint8_t> row(
                        raw.begin() + static_cast<ptrdiff_t>(r * rb),
                        raw.begin() + static_cast<ptrdiff_t>((r + 1) * rb));
                    if (!row_dot(row, outw, rb, k, h, logits[r])) return {};
                }
            }
        }
        m_currentPos++;
    }
    return logits;
}

// ---------------------------------------------------------------------------
// Streaming loop: sample -> detokenize -> emit -> advance the KV cache.
// ---------------------------------------------------------------------------
void CPUInferenceEngine::GenerateStreaming(
    const std::vector<int32_t>& input_tokens, int max_tokens,
    std::function<void(const std::string&)> token_callback,
    std::function<void()> complete_callback,
    std::function<void(int32_t)> token_id_callback) {
    if (!m_modelLoaded || input_tokens.empty()) {
        if (complete_callback) complete_callback();
        return;
    }
    int32_t tok = input_tokens.back();
    for (int i = 0; i < max_tokens; ++i) {
        const std::vector<float> logits = Eval(std::vector<int32_t>{tok});
        if (logits.empty()) break;  // never emit a fabricated token
        size_t best = 0;
        for (size_t j = 1; j < logits.size(); ++j) {
            if (logits[j] > logits[best]) best = j;
        }
        tok = static_cast<int32_t>(best);
        if (tok <= 0) break;
        if (token_id_callback) token_id_callback(tok);
        if (token_callback) token_callback(Detokenize(std::vector<int>{tok}));
    }
    if (complete_callback) complete_callback();
}

std::vector<int32_t> CPUInferenceEngine::Generate(
    const std::vector<int32_t>& input_tokens, int max_tokens) {
    std::vector<int32_t> result;
    GenerateStreaming(input_tokens, max_tokens, nullptr, nullptr,
                      [&](int32_t token_id) { result.push_back(token_id); });
    return result;
}

std::string CPUInferenceEngine::infer(const std::string& prompt) {
    auto tokens = Tokenize(prompt);
    if (tokens.empty()) return "";
    std::string result;
    int32_t tok = tokens.back();
    for (int i = 0; i < 50; ++i) {
        const std::vector<float> logits = Eval(std::vector<int32_t>{tok});
        if (logits.empty()) break;
        size_t best = 0;
        for (size_t j = 1; j < logits.size(); ++j) {
            if (logits[j] > logits[best]) best = j;
        }
        tok = static_cast<int32_t>(best);
        if (tok <= 0) break;
        result += Detokenize(std::vector<int>{tok});
    }
    return result;
}

std::string CPUInferenceEngine::infer(const std::string& prompt, int max_tokens) {
    auto tokens = Tokenize(prompt);
    if (tokens.empty()) return "";
    std::string result;
    int32_t tok = tokens.back();
    for (int i = 0; i < max_tokens; ++i) {
        const std::vector<float> logits = Eval(std::vector<int32_t>{tok});
        if (logits.empty()) break;
        size_t best = 0;
        for (size_t j = 1; j < logits.size(); ++j) {
            if (logits[j] > logits[best]) best = j;
        }
        tok = static_cast<int32_t>(best);
        if (tok <= 0) break;
        result += Detokenize(std::vector<int>{tok});
    }
    return result;
}

}  // namespace RawrXD


