#pragma once

// cpu_inference_engine.h
//
// Declares the RawrXD::CPUInferenceEngine class and supporting types.
// Previously missing; the .cpp existed but the header did not, which broke
// compilation of Win32IDE.cpp (which #includes this header).
//
// Qt-free, no third-party dependencies beyond the C++ standard library and
// existing RawrXD headers (gguf_loader.h, streaming_gguf_loader.h).

#ifndef CPU_INFERENCE_ENGINE_H
#define CPU_INFERENCE_ENGINE_H

#include <cstdint>
#include <cstddef>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>
#include <functional>

#include "gguf_loader.h"
#include "streaming_gguf_loader.h"
#include "TensorView.hpp"

namespace RawrXD {

// Re-export deep2::TensorType in the RawrXD namespace so existing code that
// references TensorType::Q4_0 etc. without a namespace qualifier compiles.
using deep2::TensorType;

// Minimal tensor descriptor used by CPUInferenceEngine.
struct Tensor {
    std::string name;
    TensorType type = TensorType::F32;
    std::vector<uint8_t> data;
    std::vector<int64_t> shape;

    static std::size_t GetElementSize(TensorType type) {
        switch (type) {
            case TensorType::F32: return 4;
            case TensorType::F16: return 2;
            case TensorType::Q8_0: return 1;
            case TensorType::Q4_0:
            case TensorType::Q4_1: return 1;  // stored as nibbles, 2 per byte
            default: return 1;
        }
    }
};

// Titan assembly engine function pointer types (loaded from RawrXD_Interconnect.dll
// or linked statically under RAWRXD_STATIC_ASM).
typedef void (*FTitan_Initialize)(void** context);
typedef bool (*FTitan_LoadModel)(void* context, const char* model_path);
typedef void (*FTitan_RunInferenceStep)(void* context, const float* input, float* output);

class CPUInferenceEngine {
public:
    CPUInferenceEngine();
    ~CPUInferenceEngine();

    // Model loading
    bool LoadModel(const std::string& model_path);
    bool loadModel(const std::string& path);
    bool LoadWeights(const std::unordered_map<std::string, Tensor>& weights);
    bool isModelLoaded() const { return m_modelLoaded; }

    // Memory
    size_t GetMemoryUsage() const;
    void ClearCache();
    void InitKVCache();

    // Forward pass primitives
    void FeedForward(const float* input, float* output, int layer_idx);
    void MultiHeadAttention(const float* query, const float* key, const float* value,
                            float* output, int seq_len, int embed_dim, int num_heads, int layer_idx);
    void TransformerLayer(const float* input, float* output, int layer_idx, int seq_len);

    // Generation
    void GenerateStreaming(
        const std::vector<int32_t>& input_tokens,
        int max_tokens,
        std::function<void(const std::string&)> token_callback,
        std::function<void()> complete_callback,
        std::function<void(int32_t)> token_id_callback);

    std::vector<int32_t> Generate(const std::vector<int32_t>& input_tokens, int max_tokens);
    std::string Detokenize(const std::vector<int32_t>& tokens);
    std::vector<float> Eval(const std::vector<int32_t>& input_tokens);

    // Training / weight updates
    void UpdateWeights(const std::vector<std::vector<float>>& layer_gradients, float learning_rate);
    void UpdateOutputWeights(const std::vector<float>& gradients, float learning_rate);

    // Inference convenience
    std::string infer(const std::string& prompt);
    std::string infer(const std::string& prompt, int max_tokens);

    // Tokenization
    std::vector<int32_t> Tokenize(const std::string& text);

private:
    std::unique_ptr<StreamingGGUFLoader> m_loader;

    // Model metadata
    int m_numLayers = 0;
    int m_numHeads = 0;
    int m_embeddingDim = 0;
    int m_vocabSize = 0;
    int m_threadCount = 0;
    int m_maxSeqLen = 2048;
    bool m_modelLoaded = false;
    size_t m_totalMemoryAllocated = 0;

    // Vocabulary
    std::vector<std::string> m_vocab;

    // Weights
    std::unordered_map<std::string, Tensor> m_weights;

    // KV cache
    struct KVLayer {
        std::vector<float> keys;
        std::vector<float> values;
    };
    std::vector<KVLayer> m_kv_cache;
    size_t m_currentPos = 0;

    // Last state (for training backprop)
    std::vector<float> m_lastState;

    // Mutable output weights (for training)
    Tensor m_outputWeights;

    // Titan assembly engine
    void* m_pTitanContext = nullptr;
    void* m_hTitanDLL = nullptr;
    FTitan_Initialize fnTitan_Initialize = nullptr;
    FTitan_LoadModel fnTitan_LoadModel = nullptr;
    FTitan_RunInferenceStep fnTitan_RunInferenceStep = nullptr;

    // Layers (for UpdateWeights)
    struct LayerWeights {
        Tensor feed_forward1;
    };
    std::vector<LayerWeights> m_layers;
};

} // namespace RawrXD

#endif // CPU_INFERENCE_ENGINE_H
