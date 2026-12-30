#pragma once
// Clean-room DeepSeek V3 / Kimi K2 forward pass. Every weight is read in
// place from a FabricSpaceAcquire lease and released after use.
#include "GgufModel.hpp"
#include "Tokenizer.hpp"

#include <atomic>
#include <condition_variable>
#include <functional>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace fabric_infer {

class ThreadPool {
public:
    explicit ThreadPool(unsigned threads);
    ~ThreadPool();
    void run(size_t count, const std::function<void(size_t, size_t)>& fn);
private:
    void worker();
    void drain();
    std::vector<std::thread> threads_;
    std::mutex mu_;
    std::condition_variable cv_, done_;
    const std::function<void(size_t, size_t)>* fn_ = nullptr;
    size_t count_ = 0, chunk_ = 1;
    std::atomic<size_t> next_{0};
    uint64_t gen_ = 0;
    unsigned active_ = 0;
    bool stop_ = false;
};

struct RuntimeOptions {
    unsigned threads = 2;
    uint32_t maxContext = 512;
    // Upper bound on one leased mapping window, including alignment slack.
    uint64_t windowBytes = 64ull << 20;
    // 0 evaluates every layer; otherwise stops after this many layers and
    // produces no logits.
    uint32_t layerLimit = 0;
    // -1: official model configuration, 0: follow GGUF metadata only.
    int groupRouting = -1;
    std::string traceDir;
    // Use the C++ reference for model loading, tokenization, RoPE, attention,
    // activation and routing. Implies cppLoop.
    bool referenceOps = false;
    // Run the C++ layer loop instead of the MASM runtime, for comparison.
    bool cppLoop = false;
    GgufModel::ShardMapper shardMapper = nullptr;
    // Called after each layer; returning false aborts the forward pass.
    std::function<bool(uint32_t layer, uint32_t layers)> onLayer;
};

struct RuntimeStats {
    uint64_t weightBytes = 0;
    uint64_t leases = 0;
    uint64_t peakPinnedBytes = 0;
    double leaseSeconds = 0;
    double faultSeconds = 0;
    uint64_t peakActivationBytes = 0;
    // Layers executed by the MASM runtime.
    uint64_t masmLayers = 0;
    uint64_t releases = 0;
    uint64_t workerChunks = 0;
    uint32_t activeLeases = 0;
};

class DeepseekRuntime {
public:
    DeepseekRuntime() = default;
    ~DeepseekRuntime();
    DeepseekRuntime(const DeepseekRuntime&) = delete;
    DeepseekRuntime& operator=(const DeepseekRuntime&) = delete;
    bool load(const std::string& path, const RuntimeOptions& opt, std::string& error);
    // Evaluates tokens at consecutive positions and returns logits of the last.
    bool forward(const std::vector<int32_t>& tokens, std::vector<float>& logits, std::string& error);
    void reset();
    void setThreads(unsigned threads);
    void setLayerCallback(std::function<bool(uint32_t, uint32_t)> fn) { opt_.onLayer = std::move(fn); }
    void setTraceDir(std::string dir) { opt_.traceDir = std::move(dir); }
    uint32_t maxContext() const { return opt_.maxContext; }

    const GgufModel& model() const { return model_; }
    const Tokenizer& tokenizer() const { return tok_; }
    const RuntimeStats& stats() const { return stats_; }
    uint32_t position() const { return pos_; }
    uint64_t kvBytes() const;
    // "MASM" when the MASM runtime executes, "CPP" for the C++ loop.
    const char* backend() const { return native_ ? "MASM" : "CPP"; }
    std::string describe() const;
    // Configuration and bindings in the MASM runtime's layout, for comparison.
    struct Snapshot {
        uint32_t ints[20];
        float floats[11];
        bool yarn;
        uint64_t windowBytes, chunkBytes;
        const std::vector<float>* ropeFreq;
        std::vector<const Tensor*> tensors;
    };
    Snapshot snapshot() const;

private:
    struct Layer {
        const Tensor *attnNorm, *qa, *qaNorm, *qb, *kva, *kvaNorm, *kb, *vb, *kvb, *wo, *ffnNorm;
        const Tensor *gate, *up, *down, *router, *bias;
        const Tensor *gateExps, *upExps, *downExps, *gateSh, *upSh, *downSh;
    };
    const Tensor* need(const std::string& name, std::initializer_list<uint64_t> dims);
    bool matmul(const Tensor& t, uint64_t row0, uint64_t rows, const float* x, size_t nTok, float* y);
    bool matmulGather(const Tensor& t, uint64_t row0, uint64_t rows, const std::vector<const float*>& xs,
                      const std::vector<float*>& ys);
    bool vectorF32(const Tensor& t, std::vector<float>& out);
    bool norm(const Tensor& w, const float* x, float* y, size_t n, size_t nTok);
    bool swiglu(const Tensor& g, const Tensor& u, const Tensor& d, uint64_t expert, uint64_t inter,
                const std::vector<const float*>& xs, std::vector<float>& out);
    bool attention(uint32_t il, const float* x, size_t nTok, float* out);
    bool ffn(uint32_t il, const float* x, size_t nTok, float* out);
    void rope(float* v, uint32_t pos) const;
    void trace(const std::string& name, const void* data, size_t bytes);
    bool loadNative(std::string& error);
    bool forwardNative(const std::vector<int32_t>& tokens, std::vector<float>& logits, std::string& error);
    void syncNative();
    static int nativeLayer(void* ctx, uint32_t layer, uint32_t layers);
    static void nativeTrace(void* ctx, uint32_t kind, uint32_t layer, const void* data, uint64_t bytes);

    GgufModel model_;
    void* native_ = nullptr;
    int threadError_ = 0;
    Tokenizer tok_;
    RuntimeOptions opt_;
    std::unique_ptr<ThreadPool> pool_;
    std::vector<Layer> layers_;
    const Tensor *embd_ = nullptr, *outNorm_ = nullptr, *output_ = nullptr;
    std::vector<std::vector<float>> kv_;
    std::vector<float> ropeFreq_;
    std::string err_;
    RuntimeStats stats_;
    uint32_t pos_ = 0;
    uint32_t nLayer_ = 0, nEmbd_ = 0, nHead_ = 0, nFf_ = 0, nFfExp_ = 0, nExpert_ = 0, nUsed_ = 0;
    uint32_t nDense_ = 0, nShared_ = 0, qLora_ = 0, kvLora_ = 0, nope_ = 0, rot_ = 0, vDim_ = 0, vocab_ = 0;
    uint32_t nGroup_ = 1, nGroupUsed_ = 1;
    float eps_ = 0, kqScale_ = 0, routeScale_ = 1, ropeMul_ = 1;
    bool routeNorm_ = false;
    uint32_t nHeadKv_ = 0;
    bool yarn_ = false;
    float ropeBase_ = 0, ropeFactor_ = 0, ropeOrig_ = 0, ropeLogMul_ = 0, ropeLo_ = 0, ropeHi_ = 0, mscale_ = 1;
    uint64_t chunkBytes_ = 0;
};

}  // namespace fabric_infer
