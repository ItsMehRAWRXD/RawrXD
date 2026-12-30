// Win32IDE_Deep2Bridge.cpp - Deep2 Engine Bridge for Win32 IDE
// Connects IDE to Deep2 inference - uses real Deep2Engine when available
// CPU fallback available when Deep2Engine is not linked

#include "Win32IDE_Deep2Bridge.h"
#include "Win32IDE.h"
#include "IDELogger.h"
#include <sstream>
#include <chrono>

#ifdef HAVE_DEEP2_ENGINE
#include "Deep2Engine.h"
#include "QuantKernelRegistry.hpp"
#include <cstdlib>
#include "deep2_snap.hpp"
#include "snap_process_guard.hpp"
#include "Deep2FabricBridge.hpp"

namespace {
bool fabricRequested() {
    const char* v = std::getenv("RAWRXD_FABRIC_BUDGET_MB");
    return v && *v;
}

bool vulkanRequested() {
    // The Fabric runtime executes on leased host views; a Vulkan device would
    // only add residency outside the Fabric budget.
    if (fabricRequested()) return false;
    const char* disableVulkan = std::getenv("RAWRXD_BRIDGE_DISABLE_VULKAN");
    return !(disableVulkan && disableVulkan[0] == '1');
}

bool generationSucceeded(Deep2::Deep2Engine::GenerationStopReason reason) {
    using R = Deep2::Deep2Engine::GenerationStopReason;
    return reason == R::COMPLETED || reason == R::EOS || reason == R::BUDGET_EXHAUSTED || reason == R::NONE;
}
}  // namespace
#endif

void Deep2Bridge::setLastError(const std::string& error)
{
    std::lock_guard<std::mutex> lock(m_errorMutex);
    m_lastError = error;
}

std::string Deep2Bridge::LastError() const
{
    std::lock_guard<std::mutex> lock(m_errorMutex);
    return m_lastError;
}

std::string Deep2Bridge::GetFabricStatus() const
{
#ifdef HAVE_DEEP2_ENGINE
    if (!Deep2::fabric::Enabled()) return fabricRequested() ? "fabric=requested_inactive" : "fabric=off";
    const Deep2::fabric::Stats fs = Deep2::fabric::Snapshot();
    std::ostringstream oss;
    oss << "fabric=on shards=" << fs.shards << " budget=" << fs.viewBudget
        << " peak_view=" << fs.peakViewBytes << " view=" << fs.viewBytes
        << " pins=" << fs.pins << " acquires=" << fs.acquires
        << " evictions=" << fs.evictions << " read=" << fs.readBytes
        << " lease_rejects=" << fs.leaseRejects
        << " whole_shard_views=" << fs.wholeShardViews;
    return oss.str();
#else
    return "fabric=unavailable";
#endif
}

Deep2Bridge::Deep2Bridge(Win32IDE* ide)
     : m_ide(ide)
 #ifdef HAVE_DEEP2_ENGINE
     , m_engine(nullptr)
 #else
     , m_cpuEngine(nullptr)
 #endif
     , m_tokenCount(0)
     , m_tokensPerSecond(0.0)
 {
 #if HAVE_DEEP2_ENGINE
     LOG_INFO("Deep2Bridge constructed (Deep2Engine mode)");
 #else
     LOG_INFO("Deep2Bridge constructed (CPU fallback mode)");
 #endif
 }

Deep2Bridge::~Deep2Bridge()
{
    Stop();
#ifdef HAVE_DEEP2_ENGINE
    if (m_engine) {
        delete m_engine;
        m_engine = nullptr;
    }
#else
    if (m_cpuEngine) {
        delete m_cpuEngine;
        m_cpuEngine = nullptr;
    }
#endif
    LOG_INFO("Deep2Bridge destroyed");
}

bool Deep2Bridge::Initialize(const std::string& modelPath)
{
    std::lock_guard<std::recursive_mutex> initLock(m_engineMutex);
    if (m_initialized.load()) {
        LOG_WARNING("Deep2Bridge already initialized");
        return true;
    }

    LOG_INFO("Initializing Deep2 Bridge...");
    // Opt-in only: honor DEEP2_GPU_DEVICE_RESET if already set; never default ON.
    {
        const char* gpuReset = std::getenv("DEEP2_GPU_DEVICE_RESET");
        const bool enabled = gpuReset && gpuReset[0] == '1';
        LOG_INFO(std::string("DEEP2_GPU_DEVICE_RESET=") + (enabled ? "1 (opt-in device-lost teardown/recreate/retry)" : "0 (default; mark-only on code31/VK_ERROR_DEVICE_LOST)"));
    }

    try {
#ifdef HAVE_DEEP2_ENGINE
        if (!Deep2::fabric::EnableFromEnvironment()) {
            setLastError("Invalid Fabric budget (RAWRXD_FABRIC_BUDGET_MB)");
            LOG_ERROR(LastError());
            return false;
        }
        m_engine = new Deep2::Deep2Engine();
        
        // Configure engine
        Deep2::EngineConfig config;
        config.maxSeqLen = 8192;
        config.useThreadPool = true;
        config.pinThreads = true;
        config.useKVCache = true;
        config.weightQuant = Deep2::EngineConfig::QuantType::Q4_K_M;
        config.kvCacheQuant = Deep2::EngineConfig::QuantType::FP16;
        
        if (!m_engine->initialize(config)) {
            LOG_ERROR("Deep2Engine initialization failed");
            setLastError("Deep2Engine initialization failed");
            delete m_engine;
            m_engine = nullptr;
            return false;
        }
        
        // Enable Vulkan GPU by default.  The opt-out is diagnostic only so
        // lifecycle failures can be separated from bridge/callback failures;
        // production behavior remains GPU-first unless explicitly disabled.
        const bool useVulkan = vulkanRequested();
        m_engine->enableVulkan(useVulkan);
        LOG_INFO(std::string("Deep2Bridge Vulkan=") + (useVulkan ? "enabled" : "disabled (diagnostic)"));
        
        // Enable batched prefill for performance
        m_engine->enableBatchedPrefill(true);
        
        // Load model if path provided
        if (!modelPath.empty()) {
            if (!m_engine->loadModel(modelPath)) {
                setLastError("Deep2 could not load model: " + modelPath);
                LOG_ERROR(LastError());
                delete m_engine;
                m_engine = nullptr;
                if (Deep2::fabric::Enabled()) Deep2::fabric::Trim();
                return false;
            }
            m_modelPath = modelPath;
            LOG_INFO("Model loaded into Deep2Engine: " + modelPath);
        }
        
        m_engineThreadId = std::this_thread::get_id();
        setLastError("");
        m_initialized.store(true);
        LOG_INFO("Deep2Bridge initialized (Deep2Engine mode)");
        
        if (m_espBus) {
            m_espBus->publish(rawrxd::esp::Kind::ModelLoad, m_modelPath.empty() ? "none" : m_modelPath, m_espRequestId);
        }
        
        return true;
#else
        m_cpuEngine = new RawrXD::CPUInferenceEngine();
        
        // Load model if path provided
        if (!modelPath.empty()) {
            if (!m_cpuEngine->LoadModel(modelPath)) {
                LOG_WARNING("Failed to load model into CPU engine: " + modelPath);
                // Don't fail - allow lazy loading
            } else {
                m_modelPath = modelPath;
                LOG_INFO("Model loaded into CPU fallback: " + modelPath);
            }
        }

        m_initialized.store(true);
        LOG_INFO("Deep2Bridge initialized (CPU fallback mode)");
        
        if (m_espBus) {
            m_espBus->publish(rawrxd::esp::Kind::ModelLoad, m_modelPath.empty() ? "none" : m_modelPath, m_espRequestId);
        }
        
        return true;
#endif
    }
    catch (const std::exception& e) {
        setLastError("Deep2Bridge initialization failed: " + std::string(e.what()));
        LOG_ERROR("Deep2Bridge initialization failed: " + std::string(e.what()));
        return false;
    }
    catch (...) {
        LOG_ERROR("Deep2Bridge initialization failed with unknown exception");
        return false;
    }
}

bool Deep2Bridge::LoadModel(const std::string& modelPath)
{
    const auto loadStart = std::chrono::steady_clock::now();
    auto loadMs = [&]() -> long long {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - loadStart).count();
    };
    std::fprintf(stderr, "[GUI_LOAD] stage=entry path=%s\n", modelPath.c_str());
    std::lock_guard<std::recursive_mutex> loadLock(m_engineMutex);
    if (!m_initialized.load()) {
        std::fprintf(stderr, "[GUI_LOAD] stage=initialize_required elapsed_ms=%lld\n", loadMs());
        return Initialize(modelPath);
    }

    std::fprintf(stderr, "[GUI_LOAD] stage=initialized engine=%d elapsed_ms=%lld\n",
                 m_engine ? 1 : 0, loadMs());
    LOG_INFO("Loading model: " + modelPath);

    if (m_espBus) {
        m_espBus->publish(rawrxd::esp::Kind::ModelLoad, modelPath, m_espRequestId);
    }

#ifdef HAVE_DEEP2_ENGINE
    std::fprintf(stderr, "[GUI_LOAD] stage=engine_load_begin elapsed_ms=%lld\n", loadMs());
    bool loaded = false;
    {
        std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
        if (m_generating.load()) {
            setLastError("Cannot load a model while generation is running");
        } else if (m_engine) {
            loaded = m_engine->loadModel(modelPath);
            if (!loaded) {
                m_engine->unloadModel();
                if (Deep2::fabric::Enabled()) Deep2::fabric::Trim();
                m_modelPath.clear();
            }
        }
    }
    std::fprintf(stderr, "[GUI_LOAD] stage=engine_load_end result=%d elapsed_ms=%lld\n",
                 loaded ? 1 : 0, loadMs());
    if (loaded) {
        m_modelPath = modelPath;
        setLastError("");
        LOG_INFO("Model loaded successfully: " + modelPath);
        std::fprintf(stderr, "[GUI_LOAD] stage=complete result=1 elapsed_ms=%lld\n", loadMs());
        return true;
    }
#else
    std::fprintf(stderr, "[GUI_LOAD] stage=cpu_load_begin elapsed_ms=%lld\n", loadMs());
    const bool loaded = m_cpuEngine && m_cpuEngine->LoadModel(modelPath);
    std::fprintf(stderr, "[GUI_LOAD] stage=cpu_load_end result=%d elapsed_ms=%lld\n",
                 loaded ? 1 : 0, loadMs());
    if (loaded) {
        m_modelPath = modelPath;
        LOG_INFO("Model loaded successfully: " + modelPath);
        std::fprintf(stderr, "[GUI_LOAD] stage=complete result=1 elapsed_ms=%lld\n", loadMs());
        return true;
    }
#endif

    std::fprintf(stderr, "[GUI_LOAD] stage=complete result=0 elapsed_ms=%lld\n", loadMs());
    LOG_ERROR("Failed to load model: " + modelPath);
    if (LastError().empty() || !m_generating.load()) setLastError("Deep2 could not load model: " + modelPath);
    if (m_espBus) {
        m_espBus->publish(rawrxd::esp::Kind::Error, "Model load failed: " + modelPath, m_espRequestId);
    }
    return false;
}

void Deep2Bridge::UnloadModel()
{
#ifdef HAVE_DEEP2_ENGINE
    if (m_generating.load()) Stop();
    std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
    if (m_engine) {
        m_engine->unloadModel();
        if (Deep2::fabric::Enabled()) Deep2::fabric::Trim();
        m_modelPath.clear();
        LOG_INFO("Model unloaded");
    }
#else
    if (m_cpuEngine) {
        m_cpuEngine->ClearCache();
        m_modelPath.clear();
        LOG_INFO("Model unloaded");
    }
#endif
}

bool Deep2Bridge::ensureEngineOnCurrentThread()
{
#ifdef HAVE_DEEP2_ENGINE
    const std::thread::id self = std::this_thread::get_id();
    std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
    if (m_engine && m_engineThreadId == self) return true;
    // Without a Vulkan device there is no thread-affine state to rebuild.
    if (m_engine && !m_engine->isVulkanInitialized()) {
        m_engineThreadId = self;
        return true;
    }
    if (m_engine) {
        // Belongs to another thread: its Vulkan device, command pools and
        // queue were created there and cannot be driven from here.
        if (m_modelPath.empty() && m_engine->isModelLoaded()) {
            // Never rebuild into an empty engine: a model-less forward returns a
            // zeroed hidden state and surfaces as FORWARD_FAULT.
            std::fprintf(stderr,
                         "[BRIDGE_ENGINE_REBUILD] refused=1 reason=no_model_path\n");
            std::fflush(stderr);
            return false;
        }
        delete m_engine;
        m_engine = nullptr;
    }
    m_engine = new Deep2::Deep2Engine();
    Deep2::EngineConfig config;
    config.maxSeqLen = 8192;
    config.useThreadPool = true;
    config.pinThreads = true;
    config.useKVCache = true;
    config.weightQuant = Deep2::EngineConfig::QuantType::Q4_K_M;
    config.kvCacheQuant = Deep2::EngineConfig::QuantType::FP16;
    if (!m_engine->initialize(config)) {
        LOG_ERROR("Deep2Bridge: engine re-init failed on generation thread");
        delete m_engine;
        m_engine = nullptr;
        return false;
    }
    const bool useVulkan = vulkanRequested();
    m_engine->enableVulkan(useVulkan);
    m_engine->enableBatchedPrefill(true);
    if (!m_modelPath.empty() && !m_engine->loadModel(m_modelPath)) {
        LOG_ERROR("Deep2Bridge: model reload failed on generation thread: " + m_modelPath);
        delete m_engine;
        m_engine = nullptr;
        return false;
    }
    m_engineThreadId = self;
    std::fprintf(stderr, "[BRIDGE_ENGINE_REBUILD] thread_rebuilt=1 model=%s\n", m_modelPath.c_str());
    std::fflush(stderr);
    LOG_INFO("Deep2Bridge: engine rebuilt on generation thread");
    return true;
#else
    return m_cpuEngine != nullptr;
#endif
}

bool Deep2Bridge::GenerateStream(const std::string& prompt,
                                 std::function<bool(const std::string& token, bool isComplete)> callback,
                                 int maxTokens,
                                 float temperature,
                                 float topP,
                                 int topK)
{
    CancelBackground();
    std::unique_lock<std::recursive_mutex> owner(m_blockingMutex, std::try_to_lock);
    if (!owner.owns_lock()) return false;
    return startStream(prompt, std::move(callback), maxTokens, temperature, topP, topK);
}

bool Deep2Bridge::BeginBackground()
{
    bool idle = false;
    if (!m_background.compare_exchange_strong(idle, true)) return false;
    m_backgroundCancelled.store(false);
    return true;
}

void Deep2Bridge::CancelBackground()
{
    if (!m_background.load()) return;
    m_backgroundCancelled.store(true);
    if (m_generating.load()) Cancel();
}

bool Deep2Bridge::startStream(const std::string& prompt,
                              std::function<bool(const std::string& token, bool isComplete)> callback,
                              int maxTokens,
                              float temperature,
                              float topP,
                              int topK)
{
    if (!m_initialized.load()) {
        LOG_ERROR("Deep2Bridge not initialized");
        return false;
    }

#ifdef HAVE_DEEP2_ENGINE
    if (!m_engine) {
        LOG_ERROR("Deep2Engine not available");
        return false;
    }
#else
    if (!m_cpuEngine) {
        LOG_ERROR("CPU engine not available");
        return false;
    }
#endif

    std::lock_guard<std::mutex> requestLock(m_requestMutex);
    std::lock_guard<std::recursive_mutex> engineLock(m_engineMutex);
    if (m_generating.load()) {
        LOG_WARNING("Generation already in progress");
        return false;
    }

    // A completed worker remains joinable until its owner joins it.  Reusing
    // the std::thread slot without joining would call std::terminate() on the
    // second request, which surfaced as intermittent 0xC0000409 exits during
    // repeated lifecycle tests.
    if (m_generationThread.joinable()) {
        if (m_generationThread.get_id() == std::this_thread::get_id()) {
            LOG_ERROR("Cannot relaunch generation from its own worker callback");
            return false;
        }
        m_generationThread.join();
    }

    m_maxTokens = maxTokens;
    m_temperature = temperature;
    m_topP = topP;
    m_topK = topK;

    m_tokenCallback = callback;
    m_accumulatedResponse.clear();
    m_generationComplete = false;
    m_cancelRequested.store(false);
    m_stopRequested.store(false);
    setLastError("");
    m_generating.store(true);
    m_tokenCount = 0;
    m_tokensPerSecond = 0.0;
    m_generationStartTime = std::chrono::high_resolution_clock::now();


    if (m_espBus) {
        m_espBus->publish(rawrxd::esp::Kind::PrefillStart, "prompt_len=" + std::to_string(prompt.size()), m_espRequestId);
    }

    // Use engine for generation
    m_generationThread = std::thread([this, prompt, maxTokens]() {
        // RAWRXD_GUARD_5 self-test: simulate VK_ERROR_DEVICE_LOST so containment
        // can be verified deterministically (no hardware reset required).
        if (const char* sl = std::getenv("RAWRXD_DEEP2_SELFTEST_LOSS");
            sl && sl[0] == '1' && m_engine) {
            if (auto* vc = m_engine->getVulkanCompute()) {
                vc->InjectDeviceLostForTest(-4);
                std::fprintf(stderr,
                             "[SELFTEST_LOSS] injected VK_ERROR_DEVICE_LOST lost=%d\n",
                             vc->DeviceIsLost() ? 1 : 0);
                std::fflush(stderr);
            } else {
                std::fprintf(stderr, "[SELFTEST_LOSS] no vulkan device available\n");
                std::fflush(stderr);
            }
        }
        // Vulkan resources are thread-affine: rebuild the engine here when the
        // request arrives on a different thread than the one that created it.
        if (!ensureEngineOnCurrentThread()) {
            setLastError("Deep2 engine could not be prepared for generation");
            OnGenerationComplete(true);
            return;
        }
        {
            // Post-rebuild state: the probe path logs GPU Devices: 2 and works,
            // so a zero here would explain a zeroed prefill hidden state.
            std::fprintf(stderr,
                         "[ENGINE_CONFIG_DIFF] vk_init=%d devices=%u model_loaded=%d "
                         "prompt_len=%zu\n",
                         m_engine->isVulkanInitialized() ? 1 : 0,
                         m_engine->vulkanDeviceCount(),
                         m_engine->isModelLoaded() ? 1 : 0,
                         prompt.size());
            std::fflush(stderr);
        }
        if (m_cancelRequested.load()) {
            setLastError("cancelled");
            OnGenerationComplete(true);
            return;
        }
        GenerationWorker(prompt, maxTokens);
    });

    return true;
}

void Deep2Bridge::GenerationWorker(const std::string& prompt, int maxTokens)
{
    try {
#ifdef HAVE_DEEP2_ENGINE
        if (!m_engine) {
            throw std::runtime_error("Deep2Engine not available");
        }

        if (m_espBus) {
            m_espBus->publish(rawrxd::esp::Kind::PrefillEnd, "tokens=0", m_espRequestId);
        }


        // Configure generation parameters
        Deep2::GenerationOptions options;
        options.maxTokens = static_cast<uint32_t>(maxTokens);
        options.temperature = m_temperature;
        options.topP = m_topP;
        options.topK = static_cast<uint32_t>(m_topK);
        options.repeatPenalty = 1.1f;
        options.minP = 0.0f;
        options.seed = 0;
        LOG_INFO("Deep2Bridge generation: configure begin");
        m_engine->configureGeneration(options);
        LOG_INFO("Deep2Bridge generation: configure complete");
        
        std::string fullResponse;
        
         // Use streaming generation
         LOG_INFO("Deep2Bridge generation: engine stream begin");
         auto result = m_engine->generateStream(
             prompt,
             options,
             [this, &fullResponse](int32_t tokenId, const std::string& token) {
                 fullResponse += token;
                 m_accumulatedResponse += token;
                 
                 // Update token count for performance tracking
                 m_tokenCount++;
                 
                 if (m_espBus) {
                     m_espBus->publish(rawrxd::esp::Kind::TokenGenerated, token, m_espRequestId, 0, tokenId);
                 }
                 
                 std::lock_guard<std::mutex> lock(m_callbackMutex);
                 if (m_tokenCallback) {
                     bool continueGen = m_tokenCallback(token, false);
                     if (!continueGen) {
                         m_cancelRequested.store(true);
                         m_engine->requestCancel();
                     }
                 }
                 return !m_cancelRequested.load();
             }
         );
        
        LOG_INFO("Deep2Bridge generation: engine stream returned");
        {
            std::fprintf(stderr,
                         "[BRIDGE_STREAM_RESULT] completed=%d tokens=%u prompt_tokens=%u chars=%zu "
                         "stop_reason=%d\n",
                         result.completed ? 1 : 0, result.generatedTokens, result.promptTokens,
                         fullResponse.size(), (int)m_engine->generationStopReason());
            std::fflush(stderr);
        }
        {
            // Request-scoped witness for the GUI chat path (streaming, not
            // GenerateSync), so a chat run can be tied to real GPU work.
            const auto& b21 = Deep2::QuantKernelRegistry::Instance().GetBatch21Counters();
            const auto* vc = m_engine->getVulkanCompute();
            std::fprintf(stderr,
                         "[BRIDGE_STREAM] gemv_ok=%llu fallbacks=%llu submissions=%llu "
                         "queue_submits=%llu chars=%zu\n",
                         (unsigned long long)m_engine->vulkanGemvSuccessCount(),
                         (unsigned long long)m_engine->vulkanGemvFallbackCount(),
                         (unsigned long long)b21.vulkanComputeSubmissions.load(),
                         (unsigned long long)(vc ? vc->QueueSubmitCount() : 0),
                         fullResponse.size());
            std::fflush(stderr);
        }
        const auto reason = m_engine->generationStopReason();
        if (m_cancelRequested.load() || result.cancelled ||
            reason == Deep2::Deep2Engine::GenerationStopReason::CANCELLED) {
            setLastError("cancelled");
        } else if (!generationSucceeded(reason)) {
            setLastError(std::string("Deep2 generation failed: ") +
                         Deep2::Deep2Engine::GenerationStopReasonName(reason));
        } else if (fullResponse.empty()) {
            setLastError("Deep2 generation produced no tokens");
        }
        std::fprintf(stderr, "[BRIDGE_FABRIC] %s\n", GetFabricStatus().c_str());
        std::fflush(stderr);
        OnGenerationComplete(m_cancelRequested.load() || !LastError().empty());
#else
        if (!m_cpuEngine) {
            throw std::runtime_error("CPU engine not available");
        }


        if (m_espBus) {
            m_espBus->publish(rawrxd::esp::Kind::PrefillEnd, "tokens=0", m_espRequestId);
        }

        // Configure generation parameters
        m_cpuEngine->ConfigureGeneration(m_temperature, m_topP, static_cast<uint32_t>(m_topK), 1.1f, 0);
        
        std::string fullResponse;
        
         // Use streaming generation
         m_cpuEngine->GenerateStreaming(
             m_cpuEngine->Tokenize(prompt),
             maxTokens,
             [this, &fullResponse](const std::string& token) {
                 fullResponse += token;
                 m_accumulatedResponse += token;
                 
                 // Update token count for performance tracking
                 m_tokenCount++;
                 
                 if (m_espBus) {
                     m_espBus->publish(rawrxd::esp::Kind::TokenGenerated, token, m_espRequestId);
                 }
                 
                 std::lock_guard<std::mutex> lock(m_callbackMutex);
                 if (m_tokenCallback) {
                     bool continueGen = m_tokenCallback(token, false);
                     if (!continueGen) {
                         m_cancelRequested.store(true);
                     }
                 }
             },
             [this]() {
                 // Completion callback
                 OnGenerationComplete(m_cancelRequested.load());
             },
             [this](int32_t tokenId) {
                 // Token ID callback - can be used for more detailed telemetry
                 if (m_espBus) {
                     m_espBus->publish(rawrxd::esp::Kind::TokenGenerated, "id=" + std::to_string(tokenId), m_espRequestId, 0, tokenId);
                 }
             }
         );
#endif
    }
    catch (const std::exception& e) {
        LOG_ERROR("Generation worker exception: " + std::string(e.what()));
        setLastError("Deep2 generation exception: " + std::string(e.what()));
        OnGenerationComplete(true);
    }
    catch (...) {
        LOG_ERROR("Generation worker unknown exception");
        setLastError("Deep2 generation exception");
        OnGenerationComplete(true);
    }
}

bool Deep2Bridge::OnTokenCallback(int32_t tokenId, const std::string& token)
{
    if (m_cancelRequested.load() || m_stopRequested.load()) {
        return false;
    }
    return true;
}

bool Deep2Bridge::GenerateStreamBlocking(const std::string& prompt,
                                         std::function<bool(const std::string& token)> onToken,
                                         int maxTokens, std::string& response, std::string& error,
                                         bool background)
{
    response.clear();
    error.clear();
    if (!background) CancelBackground();
    std::lock_guard<std::recursive_mutex> owner(m_blockingMutex);
    if (background && m_backgroundCancelled.load()) {
        error = "cancelled";
        return false;
    }
    if (!IsModelLoaded()) {
        error = "Deep2 model is not loaded";
        return false;
    }
    const char* greedy = std::getenv("RAWRXD_GREEDY");
    const bool useGreedy = greedy && *greedy && greedy[0] != '0';
    const bool started = startStream(prompt, [&](const std::string& token, bool done) {
        if (done) return true;
        response += token;
        if (background && m_backgroundCancelled.load()) return false;
        return onToken ? onToken(token) : true;
    }, maxTokens, useGreedy ? 0.0f : m_temperature, m_topP, useGreedy ? 1 : m_topK);
    if (!started) {
        error = "Deep2 generation could not start";
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(m_requestMutex);
        if (m_generationThread.joinable()) m_generationThread.join();
    }
    {
        std::lock_guard<std::mutex> lock(m_callbackMutex);
        m_tokenCallback = {};
    }
    error = LastError();
    if (error.empty() && response.empty()) error = "Deep2 generation produced no tokens";
    return error.empty();
}

void Deep2Bridge::OnGenerationComplete(bool cancelled)
{
    m_generationComplete = true;

    // Calculate tokens per second if we generated any tokens
    if (m_tokenCount > 0) {
        auto endTime = std::chrono::high_resolution_clock::now();
        auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(endTime - m_generationStartTime);
        if (duration.count() > 0) {
            m_tokensPerSecond = (m_tokenCount * 1000.0) / duration.count();
        }
    }

    if (m_espBus) {
        if (cancelled) {
            m_espBus->publish(rawrxd::esp::Kind::SnapStop, "cancelled", m_espRequestId);
        } else {
            m_espBus->publish(rawrxd::esp::Kind::Finished, m_accumulatedResponse, m_espRequestId);
        }
    }

    {
        std::lock_guard<std::mutex> lock(m_callbackMutex);
        if (m_tokenCallback) {
            m_tokenCallback("", true);
        }
    }
    m_generating.store(false);
}

std::vector<int> Deep2Bridge::Tokenize(const std::string& text)
{
    // Delegate to the loaded engine vocab (same tokenizer the Deep2 path uses).
    // Empty until a model is loaded -- callers must handle that explicitly.
#ifdef HAVE_DEEP2_ENGINE
    return m_engine && m_engine->isModelLoaded() ? m_engine->tokenize(text) : std::vector<int>{};
#else
    if (!m_cpuEngine) return {};
    return m_cpuEngine->Tokenize(text);
#endif
}

std::string Deep2Bridge::Detokenize(const std::vector<int>& tokens)
{
#ifdef HAVE_DEEP2_ENGINE
    return m_engine && m_engine->isModelLoaded() && !tokens.empty() ? m_engine->detokenize(tokens) : std::string{};
#else
    if (!m_cpuEngine || tokens.empty()) return {};
    return m_cpuEngine->Detokenize(tokens);
#endif
}

std::string Deep2Bridge::GenerateSync(const std::string& prompt, int maxTokens)
{
    if (!m_initialized.load()) {
        return "Error: Deep2Bridge not initialized";
    }

    try {
#ifdef HAVE_DEEP2_ENGINE
        if (!m_engine) {
            return "Error: Deep2Engine not available";
        }
        CancelBackground();
        std::lock_guard<std::recursive_mutex> owner(m_blockingMutex);
        std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
        if (m_generating.load()) {
            return "Error: Deep2 generation already in progress";
        }
        if (!m_engine) return "Error: Deep2Engine not available";
        if (!m_engine->isModelLoaded()) {
            return "Error: Deep2 model is not loaded";
        }
        
        Deep2::GenerationOptions options;
        options.maxTokens = static_cast<uint32_t>(maxTokens);
        options.temperature = m_temperature;
        options.topP = m_topP;
        options.topK = static_cast<uint32_t>(m_topK);
        options.repeatPenalty = 1.1f;
        options.minP = 0.0f;
        options.seed = 0;
        
        m_engine->configureGeneration(options);
        // RAWRXD_GUARD_5 self-test: inject VK_ERROR_DEVICE_LOST before generation
        // so containment is exercised on the same path the GUI uses.
        if (const char* sl = std::getenv("RAWRXD_DEEP2_SELFTEST_LOSS"); sl && sl[0] == '1') {
            if (auto* vc = m_engine->getVulkanCompute()) {
                vc->InjectDeviceLostForTest(-4);
                std::fprintf(stderr, "[SELFTEST_LOSS] injected lost=%d\n",
                             vc->DeviceIsLost() ? 1 : 0);
            } else {
                std::fprintf(stderr, "[SELFTEST_LOSS] no vulkan device\n");
            }
            std::fflush(stderr);
        }
        const std::string generated = m_engine->generateText(prompt, maxTokens);
        // Attribute counters at the call site that generated, so a zero read in
        // GetModelInfo() can be told apart from a reset or a second instance.
        std::fprintf(stderr,
                     "[BRIDGE_GEN] gpu_dispatches=%llu gpu_fallbacks=%llu submissions=%llu "
                     "quant_kernels=%llu chars=%zu\n",
                     (unsigned long long)m_engine->vulkanGemvSuccessCount(),
                     (unsigned long long)m_engine->vulkanGemvFallbackCount(),
                     (unsigned long long)Deep2::QuantKernelRegistry::Instance()
                         .GetBatch21Counters()
                         .vulkanComputeSubmissions.load(),
                     (unsigned long long)Deep2::QuantKernelRegistry::Instance()
                         .GetBatch21Counters()
                         .kernelInvocations.load(),
                     generated.size());
        std::fflush(stderr);
        // Fail closed: a lost device must surface as an error, never as a silent
        // CPU result. The CPU engine may still answer, but that is a different
        // execution path than the one the caller selected.
        if (auto* vc = m_engine->getVulkanCompute(); vc && vc->DeviceIsLost()) {
            std::fprintf(stderr,
                         "[BRIDGE_DEVICE_LOST] refusing to return a CPU fallback result\n");
            std::fflush(stderr);
            return std::string(
                "Error: Deep2 GPU device lost (VK_ERROR_DEVICE_LOST). "
                "The request failed; no CPU fallback was used.");
        }
        const auto reason = m_engine->generationStopReason();
        if (!generationSucceeded(reason)) {
            return std::string("Error: Deep2 generation failed: ") +
                   Deep2::Deep2Engine::GenerationStopReasonName(reason);
        }
        if (generated.empty()) return "Error: Deep2 generation produced no tokens";
        return generated;
#else
        if (!m_cpuEngine) {
            return "Error: CPU engine not available";
        }
        
        // Configure and use the sync inference
        m_cpuEngine->ConfigureGeneration(m_temperature, m_topP, static_cast<uint32_t>(m_topK), 1.1f, 0);
        return m_cpuEngine->infer(prompt);
#endif
    }
    catch (const std::exception& e) {
        return "Error: " + std::string(e.what());
    }
}

void Deep2Bridge::Cancel()
{
    m_cancelRequested.store(true);
#ifdef HAVE_DEEP2_ENGINE
    // Forward immediately so a long prefill stops at the next layer boundary.
    std::unique_lock<std::recursive_mutex> lock(m_engineMutex, std::try_to_lock);
    if (lock.owns_lock() && m_engine && m_generating.load()) m_engine->requestCancel();
#endif
    LOG_INFO("Deep2Bridge: Cancellation requested");
}

void Deep2Bridge::Stop()
{
    m_stopRequested.store(true);
    if (m_generating.load()) Cancel();
    m_cancelRequested.store(true);
    std::lock_guard<std::mutex> lock(m_requestMutex);
    if (m_generationThread.joinable()) {
        m_generationThread.join();
    }
    m_generating.store(false);
    LOG_INFO("Deep2Bridge: Stopped");
}

std::string Deep2Bridge::GetModelInfo() const
{
#ifdef HAVE_DEEP2_ENGINE
    if (!m_engine) {
        return "No model loaded (Deep2Engine mode)";
    }

    std::ostringstream oss;
    oss << "Model: " << m_modelPath << "\n";
    oss << "Metadata: " << m_engine->describeModel() << "\n";
    // Vulkan initialization is not proof that generation used the resident
    // GPU forward path.  Report the execution capability conservatively so
    // the IDE cannot present a CPU compatibility forward as GPU inference.
    const bool gpuForward = m_engine->isRealGpuForward();
    const bool vulkanReady = m_engine->isVulkanInitialized();
    oss << "Backend: Deep2Engine ("
        << (gpuForward ? "GPU forward active" :
            (vulkanReady ? "Vulkan initialized; CPU forward" : "CPU forward"))
        << ")\n";
    oss << "Vulkan Enabled: " << (m_engine->isVulkanEnabled() ? 1 : 0) << "\n";
    oss << "Fabric: " << GetFabricStatus() << "\n";
    oss << "Context: " << m_engine->getConfig().maxSeqLen << "\n";
    oss << "Vocab Size: " << m_engine->getConfig().vocabSize << "\n";
    oss << "Layers: " << m_engine->getConfig().numLayers << "\n";
    oss << "Heads: " << m_engine->getConfig().numHeads << "\n";
    oss << "Hidden Dim: " << m_engine->getConfig().hiddenDim << "\n";
    if (m_engine->isVulkanInitialized()) {
        // One logical event: a successful tryVulkanGEMV dispatch. The engine's
        // vulkanGemvOk_ and QuantKernelRegistry::vulkanComputeSubmissions are both
        // incremented at that same site (Deep2Engine.cpp:14330 / :14345), so they
        // are reported as a single fact rather than two corroborating counters.
        const auto gemv = m_engine->vulkanGemvSuccessCount();
        oss << "GPU GEMV Dispatches: " << gemv << "\n";
        oss << "CPU GEMV Fallbacks: " << m_engine->vulkanGemvFallbackCount() << "\n";
        oss << "GPU Weight Bytes: " << m_engine->vulkanGpuWeightBytes() << "\n";
        // The H11 dispatch account is NOT wired on this path: noteCmdDispatch /
        // noteQueueSubmit / noteGpuSyncNs have no call sites, so these are always
        // zero and must not be read as submission counts. Kept visible (explicitly
        // marked) so a zero here is not mistaken for an idle GPU.
        const auto& da = m_engine->dispatchAccount();
        oss << "H11 Dispatch Account: UNWIRED (cmd=" << da.cmdDispatchCount
            << " submit=" << da.queueSubmitCount << " fence=" << da.fenceWaitCount
            << " rows=" << da.matrixRowsDelta << ")\n";
        const auto& fwd = m_engine->gpuForwardCounters();
        oss << "GPU Forward Real: " << (m_engine->isRealGpuForward() ? 1 : 0) << "\n";
        oss << "GPU Forward Q4K Ops: " << fwd.q4kPackedOps << "\n";
        oss << "GPU Forward Q6K Ops: " << fwd.q6kPackedOps << "\n";
        oss << "GPU Forward Fallbacks: " << fwd.forwardFallbacks << "\n";
        oss << "GPU Devices: " << m_engine->vulkanDeviceCount() << "\n";
        // Vulkan can be initialised (devices open) yet disabled, which makes
        // LinearW skip the GPU branch entirely; report it next to the counters
        // so a zero-dispatch generation is diagnosable.
        oss << "GPU Enabled: " << (m_engine->isVulkanEnabled() ? 1 : 0) << "\n";
        const auto& fit = m_engine->modelFitPlan();
        oss << "GPU Fit Accepted: " << (m_engine->modelFitAccepted() ? 1 : 0) << "\n";
        oss << "GPU Fit Lane: " << rawrxd::FitLaneName(fit.lane) << "\n";
        oss << "GPU Fit Reject: " << fit.rejectReason << "\n";
        // A planned CPU slot makes LinearW skip the GPU branch without counting a
        // fallback, which is the remaining explanation for zero dispatches.
        const auto& plan = m_engine->multiGpuLayerPlan();
        oss << "GPU Plan Active: " << (plan.active ? 1 : 0) << "\n";
        oss << "GPU Plan Hybrid: " << (plan.hybrid ? 1 : 0) << "\n";
        oss << "GPU Plan Slots: " << plan.gpuSlotCount << "/" << plan.openedCount << "\n";
        oss << "GPU Plan Layer0 Slot: " << (int)plan.layerDevice[0]
            << " Cpu=" << (int)plan.isCpuSlot[0] << "\n";
        oss << "GPU Plan Layers Executed: " << plan.layersExecuted << "\n";
        // Deep2Engine's GEMV counters only cover tryVulkanGEMV. The batched
        // prefill / quant-kernel path records process-wide Vulkan submissions,
        // which is the counter that actually moves when the GPU is used.
        const auto& b21 = Deep2::QuantKernelRegistry::Instance().GetBatch21Counters();
        oss << "GPU Vulkan Submissions: " << b21.vulkanComputeSubmissions.load() << "\n";
        oss << "GPU Vulkan Failures: " << b21.vulkanComputeFailures.load() << "\n";
        // Actual vkQueueSubmit calls from the Vulkan backend (independent of the
        // GEMV success count: batching and non-GEMV work change the ratio).
        if (const auto* vc = m_engine->getVulkanCompute()) {
            oss << "GPU Queue Submits (actual): " << vc->QueueSubmitCount() << "\n";
        }
        oss << "Quant Kernel Invocations: " << b21.kernelInvocations.load() << "\n";
        oss << "Quant Scalar Fallbacks: " << b21.scalarFallbacks.load() << "\n";
        // Real backend counters. `getVulkanCompute()` returns the CPUInference
        // VulkanCompute wrapper, which does not expose gemvSuccess_/weights; the
        // deep2 backend counters (vulkan_compute.h) are not reachable from the
        // bridge without a new Deep2Engine accessor. The H11 dispatch account
        // above is not wired on this path (noteCmdDispatch/noteQueueSubmit have
        // no callers), so it must not be read as a submission count.
    }
    return oss.str();
#else
    if (!m_cpuEngine) {
        return "No model loaded (CPU fallback mode)";
    }

    std::ostringstream oss;
    oss << "Model: " << m_modelPath << "\n";
    oss << "Backend: CPU fallback\n";
    oss << "Context: " << m_cpuEngine->GetContextLimit() << "\n";
    oss << "Vocab Size: " << m_cpuEngine->GetVocabSize() << "\n";
    oss << "Layers: " << m_cpuEngine->GetNumLayers() << "\n";
    oss << "Heads: " << m_cpuEngine->GetNumHeads() << "\n";
    return oss.str();
#endif
}

void Deep2Bridge::SetGenerationConfig(int maxTokens, float temperature, float topP, int topK)
{
    m_maxTokens = maxTokens;
    m_temperature = temperature;
    m_topP = topP;
    m_topK = topK;
}

void Deep2Bridge::SetESPBus(rawrxd::esp::Bus* bus, uint64_t requestId)
{
    m_espBus = bus;
    m_espRequestId = requestId;
}

void Deep2Bridge::SetOutputCallback(OutputCallback callback)
{
    m_outputCallback = callback;
}

std::string Deep2Bridge::GetStatus() const
{
    std::ostringstream oss;
#ifdef HAVE_DEEP2_ENGINE
    oss << "Deep2Bridge (Deep2Engine): ";
#else
    oss << "Deep2Bridge (CPU fallback): ";
#endif
    if (!m_initialized.load()) {
        oss << "Not Initialized";
    }
#ifdef HAVE_DEEP2_ENGINE
    else if (!m_engine) {
        oss << "Initialized, No Engine";
    } else if (!m_engine->isModelLoaded()) {
        oss << "Initialized, No Model";
    } else if (m_generating.load()) {
        oss << "Generating...";
    } else {
        oss << "Ready (Model: " << (m_modelPath.empty() ? "none" : m_modelPath) << ")";
    }
#else
    else if (!m_cpuEngine) {
        oss << "Initialized, No Engine";
    } else if (m_generating.load()) {
        oss << "Generating...";
    } else {
        oss << "Ready (Model: " << (m_modelPath.empty() ? "none" : m_modelPath) << ")";
    }
#endif
    return oss.str();
}

double Deep2Bridge::GetTokensPerSecond() const
{
    return m_tokensPerSecond;
}

size_t Deep2Bridge::GetContextLength() const
{
    #ifdef HAVE_DEEP2_ENGINE
        if (m_engine) {
            return m_engine->getConfig().maxSeqLen;
        }
    #else
        if (m_cpuEngine) {
            return m_cpuEngine->GetContextLimit();
        }
    #endif
    return 8192; // default fallback
}

bool Deep2Bridge::IsModelLoaded() const
{
#ifdef HAVE_DEEP2_ENGINE
    std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
    return m_engine && m_engine->isModelLoaded();
#else
    return m_cpuEngine && m_cpuEngine->IsModelLoaded();
#endif
}
