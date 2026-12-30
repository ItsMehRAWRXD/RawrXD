#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include <functional>
#include <memory>
#include <atomic>
#include <mutex>
#include <thread>
#include <condition_variable>
#include "agent_esp.hpp"
#include "Deep2Engine.h"
#include "cpu_inference_engine.h"
#include "../core/x1111_hotpatch.hpp"

// Forward declarations
class Win32IDE;
namespace Deep2 { class Deep2Engine; }

// Deep2 Bridge response types
enum class Deep2ResponseType {
    TOKEN,
    TOOL_CALL,
    ANSWER,
    DEEP2_ERROR,
    COMPLETE
};

struct Deep2Response {
    Deep2ResponseType type;
    std::string content;
    std::string toolName;
    std::string toolArgs;
    bool finished = false;
    bool error = false;
    std::string errorMessage;
};

// Deep2 Inference Bridge for Win32IDE
// Connects IDE directly to Deep2Engine for GPU-accelerated inference
class Deep2Bridge {
public:
    Deep2Bridge(Win32IDE* ide);
    ~Deep2Bridge();

    // Core operations
    bool Initialize(const std::string& modelPath = "");
    bool IsInitialized() const { return m_initialized; }
    bool IsModelLoaded() const;

    // Execute inference with streaming callback
    // callback(token, isComplete) - return false to cancel
    bool GenerateStream(const std::string& prompt,
                        std::function<bool(const std::string& token, bool isComplete)> callback,
                        int maxTokens = 2048,
                        float temperature = 0.7f,
                        float topP = 0.9f,
                        int topK = 40,
                        bool chat = false);

    // Streams on the bridge worker and blocks until it finishes. Returns true
    // only when the engine completed the request and produced tokens.
    // `chat` formats the prompt in the model's chat layout when it has one.
    // `finish` receives stop, length, cancelled or error for this request.
    bool GenerateStreamBlocking(const std::string& prompt,
                                std::function<bool(const std::string& token)> onToken,
                                int maxTokens, std::string& response, std::string& error,
                                bool background = false, bool chat = false,
                                std::string* finish = nullptr);

    std::string LastFinishReason() const;
    // Advances while the engine processes prompt or output tokens.
    static uint64_t ProgressSteps();

    // Low-priority work such as autocomplete. A foreground request cancels it.
    bool BeginBackground();
    void EndBackground() { m_background.store(false); }
    void CancelBackground();

    // Last load or generation failure; empty after a successful operation.
    std::string LastError() const;
    bool IsGenerating() const { return m_generating.load(); }
    std::string GetFabricStatus() const;

    // Synchronous generation (blocking)
    std::string GenerateSync(const std::string& prompt, int maxTokens = 512, bool chat = false);

    // Tokenizer bridge for native Strata text execution. Delegates to the
    // loaded engine vocab; returns empty until a model is loaded. Lets the
    // StrataChatSession path tokenize text without a new dependency.
    std::vector<int> Tokenize(const std::string& text);
    std::string Detokenize(const std::vector<int>& tokens);

    // Control
    void Cancel();
    void Stop();

    // Model management
    bool LoadModel(const std::string& modelPath);
    void UnloadModel();
    // Replaces the resident model. A failed load restores the previous one.
    bool HotSwapModel(const std::string& modelPath, std::string& error);
    bool PatchTensorBytes(const std::string& tensorName, uint64_t offset,
                          const void* bytes, size_t size, std::string& error);
    bool ReadTensorBytes(const std::string& tensorName, uint64_t offset, size_t size,
                         std::vector<unsigned char>& out, std::string& error);
    // Absolute file offset and byte size of a tensor in the resident GGUF.
    bool LocateTensor(const std::string& tensorName, uint64_t& fileOffset, uint64_t& size, std::string& error);
    std::string DefaultPatchTensor();
    bool UndoTensorPatches(std::string& error);
    size_t ActiveTensorPatches();
    std::string TensorPatchMode();
    // X1111 field-level patches: "tensor,op[=value][,offset:length]".
    bool ApplyX1111Patch(const std::string& spec, rawrxd::x1111::PatchRecord& applied, std::string& error);
    // Reverses one patch. `how` says whether the field inverse or saved bytes were used.
    bool ReverseX1111Patch(uint32_t id, std::string& how, std::string& error);
    std::vector<rawrxd::x1111::PatchRecord> ListX1111Patches();
    // "tensor[,offset:length]". Checks a lossless round trip without writing.
    bool VerifyX1111(const std::string& spec, rawrxd::x1111::VerifyReport& report, std::string& error);
    // Writes a new GGUF carrying every active patch. An empty path picks one beside the model.
    bool SaveX1111Patches(std::string& path, std::string& error);
    std::string DefaultX1111Spec();
    // Generates and also returns the logits of the first generated token.
    bool GenerateWithLogits(const std::string& prompt, int maxTokens, std::string& response,
                            std::vector<float>& logits, std::string& error);
    unsigned LoadGeneration() const { return m_loadGeneration.load(); }
    std::string GetCurrentModel() const { return m_modelPath; }
    std::string GetModelInfo() const;

    // Configuration
    void SetGenerationConfig(int maxTokens, float temperature, float topP, int topK);
    
    // Output callback
    using OutputCallback = std::function<void(const std::string&, const std::string&)>;
    void SetOutputCallback(OutputCallback callback);
    
    // ESP Telemetry
    void SetESPBus(rawrxd::esp::Bus* bus, uint64_t requestId);
    
    // Status
    std::string GetStatus() const;
    double GetTokensPerSecond() const;
    size_t GetContextLength() const;

private:
    // Generation worker thread
    void GenerationWorker(const std::string& prompt, int maxTokens);
    
    // Token callback from Deep2Engine
    bool OnTokenCallback(int32_t tokenId, const std::string& token);
    
    // Completion callback
    void OnGenerationComplete(bool cancelled = false);

    Win32IDE* m_ide = nullptr;
    Deep2::Deep2Engine* m_engine = nullptr;
    RawrXD::CPUInferenceEngine* m_cpuEngine = nullptr;
    
    std::atomic<bool> m_initialized{false};
    std::atomic<bool> m_generating{false};
    std::atomic<bool> m_cancelRequested{false};
    std::atomic<bool> m_stopRequested{false};
    
    std::string m_modelPath;
    // One long-lived thread runs every request, so the engine built on it is
    // reused. joinable()/join() refer to the most recent request.
    class GenerationThread {
    public:
        GenerationThread() = default;
        ~GenerationThread();
        void start(std::function<void()> job);
        bool joinable() const;
        std::thread::id get_id() const;
        void join();
    private:
        void run();
        mutable std::mutex m_mutex;
        std::condition_variable m_wake;
        std::condition_variable m_idle;
        std::function<void()> m_job;
        std::thread m_thread;
        bool m_busy = false;
        bool m_pending = false;
        bool m_quit = false;
    };
    GenerationThread m_generationThread;
    std::mutex m_callbackMutex;
    // Vulkan device/context ownership follows the thread that created it. The
    // engine is created on the UI thread during Initialize, so a worker-thread
    // generation must rebuild it there or the forward produces zeroed state.
    mutable std::recursive_mutex m_engineMutex;
    std::mutex m_requestMutex;
    // Serializes blocking callers so each one reads its own outcome.
    std::recursive_mutex m_blockingMutex;
    std::atomic<bool> m_background{false};
    std::atomic<bool> m_backgroundCancelled{false};
    bool startStream(const std::string& prompt, std::function<bool(const std::string&, bool)> callback,
                     int maxTokens, float temperature, float topP, int topK, bool background = false,
                     bool chat = false);
    std::string generateSyncHere(const std::string& prompt, int maxTokens, bool chat);
    mutable std::mutex m_errorMutex;
    std::string m_lastError;
    std::string m_finishReason;
    void setFinishReason(const std::string& reason);
    void setLastError(const std::string& error);
    std::thread::id m_engineThreadId{};
    bool ensureEngineOnCurrentThread();

    struct TensorPatch {
        std::string tensor;
        uint64_t offset = 0;
        uint64_t fileOffset = 0;
        std::vector<unsigned char> original;
        std::vector<unsigned char> patched;
        rawrxd::x1111::PatchRecord x1111;  // id 0 for raw byte patches
    };
    uint32_t m_nextX1111Id = 1;
    std::vector<float>* m_logitCapture = nullptr;
    bool commitTensorPatch(TensorPatch&& patch, std::string& error);
    std::vector<TensorPatch> m_tensorPatches;
    std::string m_patchBackingPath;  // private copy used when weights are cached off the mapping
    std::atomic<unsigned> m_loadGeneration{0};
    std::string m_streamPrefix;
    std::vector<std::string> m_streamStops;
    float m_streamTemperature = 0.7f;
    int m_streamTopK = 40;
    bool rebuildEngine(const std::string& path);
    bool quiesceBackground(std::string& error);
    bool weightsAreCached() const;
    bool applyTensorPatchesToBacking(const std::vector<TensorPatch>& patches, std::string& error);
    void discardPatchBacking();
    
    std::function<bool(const std::string&, bool)> m_tokenCallback;
    OutputCallback m_outputCallback;
    
    // Generation config
    int m_maxTokens = 2048;
    float m_temperature = 0.7f;
    float m_topP = 0.9f;
    int m_topK = 40;
    
    // Streaming state
    std::string m_accumulatedResponse;
    bool m_generationComplete = false;
    
    // Performance tracking
    std::chrono::high_resolution_clock::time_point m_generationStartTime;
    size_t m_tokenCount = 0;
    double m_tokensPerSecond = 0.0;
    
    // ESP Telemetry
    rawrxd::esp::Bus* m_espBus = nullptr;
    uint64_t m_espRequestId = 0;
};