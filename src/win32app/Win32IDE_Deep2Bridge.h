#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include <functional>
#include <memory>
#include <atomic>
#include <mutex>
#include <thread>
#include "agent_esp.hpp"
#include "Deep2Engine.h"
#include "cpu_inference_engine.h"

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
                        int topK = 40);

    // Streams on the bridge worker and blocks until it finishes. Returns true
    // only when the engine completed the request and produced tokens.
    bool GenerateStreamBlocking(const std::string& prompt,
                                std::function<bool(const std::string& token)> onToken,
                                int maxTokens, std::string& response, std::string& error,
                                bool background = false);

    // Low-priority work such as autocomplete. A foreground request cancels it.
    bool BeginBackground();
    void EndBackground() { m_background.store(false); }
    void CancelBackground();

    // Last load or generation failure; empty after a successful operation.
    std::string LastError() const;
    bool IsGenerating() const { return m_generating.load(); }
    std::string GetFabricStatus() const;

    // Synchronous generation (blocking)
    std::string GenerateSync(const std::string& prompt, int maxTokens = 512);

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
    std::thread m_generationThread;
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
                     int maxTokens, float temperature, float topP, int topK);
    mutable std::mutex m_errorMutex;
    std::string m_lastError;
    void setLastError(const std::string& error);
    std::thread::id m_engineThreadId{};
    bool ensureEngineOnCurrentThread();
    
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