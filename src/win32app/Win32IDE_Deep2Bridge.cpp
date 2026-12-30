// Win32IDE_Deep2Bridge.cpp - Deep2 Engine Bridge for Win32 IDE
// Connects IDE to Deep2 inference - uses real Deep2Engine when available
// CPU fallback available when Deep2Engine is not linked

#include "Win32IDE_Deep2Bridge.h"
#include "Win32IDE.h"
#include "IDELogger.h"
#include "../core/native_hotpatch.hpp"
#include <sstream>
#include <chrono>

#ifdef HAVE_DEEP2_ENGINE
#include "Deep2Engine.h"
#include "QuantKernelRegistry.hpp"
#include <cstdlib>
#include "deep2_snap.hpp"
#include "snap_process_guard.hpp"
#include "Deep2FabricBridge.hpp"
#include "Deep2Progress.hpp"
#include "Deep2ChatFormat.h"
#include <algorithm>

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

// The engine reports COMPLETED both for a finished reply and an exhausted budget.
const char* finishReason(Deep2::Deep2Engine::GenerationStopReason reason, bool cancelled, bool turnEnded,
                         uint64_t generated, int maxTokens)
{
    using R = Deep2::Deep2Engine::GenerationStopReason;
    const auto& progress = Deep2::progress::state();
    if (cancelled) return "cancelled";
    if (turnEnded || reason == R::EOS) return "stop";
    if (reason == R::NO_CONTEXT_LEFT && generated > 0) return "length";
    if (!generationSucceeded(reason) || generated == 0) return "error";
    if (progress.endedByModel.load()) return "stop";
    uint64_t budget = progress.budget.load();
    if (budget == 0 || (maxTokens > 0 && budget > static_cast<uint64_t>(maxTokens))) budget = static_cast<uint64_t>(maxTokens);
    return reason == R::BUDGET_EXHAUSTED || (budget > 0 && generated >= budget) ? "length" : "stop";
}

bool contextFilled(Deep2::Deep2Engine::GenerationStopReason reason, uint64_t generated)
{
    return reason == Deep2::Deep2Engine::GenerationStopReason::NO_CONTEXT_LEFT && generated > 0;
}

rawrxd::chat::Format readChatFormat(Deep2::Deep2Engine* engine, const std::string& modelPath)
{
    namespace chat = rawrxd::chat;
    chat::ModelChatInfo info;
    const auto& meta = engine->getModelMetadata();
    info.architecture = meta.architecture;
    info.tmpl = meta.chatTemplate;
    const size_t slash = modelPath.find_last_of("\\/");
    info.name = meta.name + " " + (slash == std::string::npos ? modelPath : modelPath.substr(slash + 1));
    Deep2::GGUFLoader loader;
    int bosId = -1;
    if (loader.load(modelPath, true)) {
        info.name += " " + loader.getMetaString("general.finetune", "");
        if (info.architecture.empty()) info.architecture = loader.getMetaString("general.architecture", "");
        if (meta.name.empty()) info.name += " " + loader.getMetaString("general.name", "");
        if (info.tmpl.empty()) info.tmpl = loader.getMetaString("tokenizer.chat_template", "");
        std::vector<std::string> vocab;
        loader.getMetaStringArray("tokenizer.ggml.tokens", vocab);
        auto token = [&](const char* key) {
            const int64_t id = loader.getMetaInt(key, -1);
            if (id < 0) return std::string();
            if (static_cast<size_t>(id) < vocab.size()) return vocab[static_cast<size_t>(id)];
            return engine->detokenize({static_cast<int>(id)});
        };
        bosId = static_cast<int>(loader.getMetaInt("tokenizer.ggml.bos_token_id", -1));
        info.bos = token("tokenizer.ggml.bos_token_id");
        info.eos = token("tokenizer.ggml.eos_token_id");
        const bool sentencePiece = loader.getMetaString("tokenizer.ggml.model", "") == "llama";
        info.addBos = loader.getMetaInt("tokenizer.ggml.add_bos_token", sentencePiece ? 1 : 0) != 0;
    }
    chat::Format format = chat::detect(info);
    if (format.layout == chat::Layout::Raw) return format;
    // Some tokenizers prepend the start token themselves.
    const std::vector<int> probe = engine->tokenize("a");
    const bool autoBos = bosId >= 0 && probe.size() > 1 && probe.front() == bosId;
    auto whole = [&](const std::string& s) { return engine->tokenize(s).size() == (autoBos ? 2u : 1u); };
    // A control token the tokenizer would split cannot delimit turns.
    if (!format.opener.empty() && !whole(format.opener)) return chat::Format{};
    if (autoBos || (!format.bos.empty() && !whole(format.bos))) format.bos.clear();
    return format;
}

// Applies the model's chat layout and the server system prompt. Base models
// and unrecognized layouts keep the prompt as written.
std::string preparePrompt(Deep2::Deep2Engine* engine, const std::string& modelPath, const std::string& prompt,
                          bool chatRequest, std::vector<std::string>& stops)
{
    namespace chat = rawrxd::chat;
    stops.clear();
    NativeHotpatch& hotpatch = NativeHotpatch::instance();
    const std::string system = hotpatch.systemPrompt();
    const std::string plain = hotpatch.rewritePrompt(prompt);
    if ((!chatRequest && system.empty()) || !engine || !engine->isModelLoaded()) return plain;
    const char* mode = std::getenv("RAWRXD_CHAT_TEMPLATE");
    if (mode && std::string(mode) == "off") return plain;

    static std::mutex cacheMutex;
    static std::string cachedPath;
    static chat::Format cached;
    chat::Format format;
    {
        std::lock_guard<std::mutex> lock(cacheMutex);
        if (cachedPath != modelPath) {
            cached = readChatFormat(engine, modelPath);
            cachedPath = modelPath;
        }
        format = cached;
    }
    auto turns = chat::normalize(NativeHotpatch::chatTurns(prompt));
    if (format.layout == chat::Layout::Raw || turns.empty() || turns.back().first != "user" ||
        (!format.opener.empty() && prompt.find(format.opener) != std::string::npos) ||
        (format.layout == chat::Layout::Zephyr && prompt.find(chat::ctl("assistant")) != std::string::npos)) {
        std::fprintf(stderr, "[CHAT_TEMPLATE] layout=raw\n");
        std::fflush(stderr);
        return plain;
    }

    // Keep the newest turns that leave room in the context for a reply.
    const size_t context = engine->getConfig().maxSeqLen;
    const size_t limit = context > 0 ? context - (std::min<size_t>)(context / 4, 1024) : 0;
    std::string formatted = chat::render(format, system, turns);
    size_t dropped = 0;
    while (limit > 0 && turns.size() > 1 && engine->tokenize(formatted).size() > limit) {
        const size_t n = (std::min<size_t>)(2, turns.size() - 1);
        turns.erase(turns.begin(), turns.begin() + n);
        dropped += n;
        formatted = chat::render(format, system, turns);
    }
    stops = format.stops;
    std::fprintf(stderr, "[CHAT_TEMPLATE] layout=%s turns=%zu dropped=%zu system_override=%d\n",
                 format.name.c_str(), turns.size(), dropped, system.empty() ? 0 : 1);
    std::fflush(stderr);
    return formatted;
}
}  // namespace
#endif

Deep2Bridge::GenerationThread::~GenerationThread()
{
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_quit = true;
    }
    m_wake.notify_all();
    if (m_thread.joinable()) m_thread.join();
}

void Deep2Bridge::GenerationThread::start(std::function<void()> job)
{
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_thread.joinable()) m_thread = std::thread([this]() { run(); });
        m_job = std::move(job);
        m_busy = true;
        m_pending = true;
    }
    m_wake.notify_all();
}

bool Deep2Bridge::GenerationThread::joinable() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_pending;
}

std::thread::id Deep2Bridge::GenerationThread::get_id() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_thread.get_id();
}

void Deep2Bridge::GenerationThread::join()
{
    std::unique_lock<std::mutex> lock(m_mutex);
    m_idle.wait(lock, [this]() { return !m_busy; });
    m_pending = false;
}

void Deep2Bridge::GenerationThread::run()
{
    std::unique_lock<std::mutex> lock(m_mutex);
    for (;;) {
        m_wake.wait(lock, [this]() { return m_quit || m_busy; });
        if (!m_busy) return;
        std::function<void()> job = std::move(m_job);
        m_job = {};
        lock.unlock();
        job();
        job = {};
        lock.lock();
        m_busy = false;
        m_idle.notify_all();
    }
}

void Deep2Bridge::setFinishReason(const std::string& reason)
{
    std::lock_guard<std::mutex> lock(m_errorMutex);
    m_finishReason = reason;
}

std::string Deep2Bridge::LastFinishReason() const
{
    std::lock_guard<std::mutex> lock(m_errorMutex);
    return m_finishReason;
}

uint64_t Deep2Bridge::ProgressSteps()
{
#ifdef HAVE_DEEP2_ENGINE
    return Deep2::progress::steps();
#else
    return 0;
#endif
}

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
    discardPatchBacking();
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
            ++m_loadGeneration;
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
        } else if (m_engine || !m_modelPath.empty()) {
            // A resident model is replaced by a fresh engine so no cached
            // weights, KV state or geometry carry over from the old one.
            if (!m_engine || m_engine->isModelLoaded()) {
                loaded = rebuildEngine(modelPath);
            } else {
                loaded = m_engine->loadModel(modelPath);
                if (!loaded) m_engine->unloadModel();
            }
            m_tensorPatches.clear();
            discardPatchBacking();
            if (!loaded) {
                if (Deep2::fabric::Enabled()) Deep2::fabric::Trim();
                m_modelPath.clear();
            }
        }
    }
    std::fprintf(stderr, "[GUI_LOAD] stage=engine_load_end result=%d elapsed_ms=%lld\n",
                 loaded ? 1 : 0, loadMs());
    if (loaded) {
        m_modelPath = modelPath;
        ++m_loadGeneration;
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
        LOG_INFO("Model unloaded");
    }
    m_modelPath.clear();
    m_tensorPatches.clear();
    discardPatchBacking();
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
    if (!m_modelPath.empty() &&
        !m_engine->loadModel(m_patchBackingPath.empty() ? m_modelPath : m_patchBackingPath)) {
        LOG_ERROR("Deep2Bridge: model reload failed on generation thread: " + m_modelPath);
        delete m_engine;
        m_engine = nullptr;
        return false;
    }
    if (m_patchBackingPath.empty()) {
        for (const auto& patch : m_tensorPatches) {
            const Deep2::TensorInfo* tensor = m_engine->findLoadedTensor(patch.tensor);
            if (!tensor || !tensor->data ||
                !m_engine->patchMappedMemory(static_cast<uint8_t*>(tensor->data) + patch.offset,
                                             patch.patched.data(), patch.patched.size())) {
                LOG_ERROR("Deep2Bridge: could not reapply hotpatch for " + patch.tensor);
                delete m_engine;
                m_engine = nullptr;
                return false;
            }
        }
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
                                 int topK,
                                 bool chat)
{
    CancelBackground();
    std::unique_lock<std::recursive_mutex> owner(m_blockingMutex, std::try_to_lock);
    if (!owner.owns_lock()) return false;
    if (!startStream(prompt, std::move(callback), maxTokens, temperature, topP, topK, false, chat)) return false;
    m_temperature = temperature;
    m_topK = topK;
    return true;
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
                              int topK,
                              bool background,
                              bool chat)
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

    // Server overrides apply to foreground requests only.
    NativeHotpatch& hotpatch = NativeHotpatch::instance();
    m_streamStops.clear();
#ifdef HAVE_DEEP2_ENGINE
    const std::string patchedPrompt = background ? prompt : preparePrompt(m_engine, m_modelPath, prompt, chat, m_streamStops);
#else
    (void)chat;
    const std::string patchedPrompt = background ? prompt : hotpatch.rewritePrompt(prompt);
#endif
    m_streamTemperature = background ? temperature : hotpatch.effectiveTemperature(temperature);
    m_streamTopK = !background && hotpatch.hasTemperatureOverride() && m_streamTemperature > 0.0f && topK <= 1 ? 40 : topK;
    m_streamPrefix = background ? std::string() : hotpatch.responsePrefix();
    if (!background && (!hotpatch.systemPrompt().empty() || hotpatch.hasTemperatureOverride() || !m_streamPrefix.empty())) {
        std::fprintf(stderr, "[HOTPATCH_SERVER] route=stream prompt_in=%zu prompt_out=%zu temperature=%.3f prefix=%zu\n",
                     prompt.size(), patchedPrompt.size(), m_streamTemperature, m_streamPrefix.size());
        std::fflush(stderr);
    }

    m_maxTokens = maxTokens;
    m_topP = topP;
    setFinishReason("");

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
        m_espBus->publish(rawrxd::esp::Kind::PrefillStart, "prompt_len=" + std::to_string(patchedPrompt.size()), m_espRequestId);
    }

    // Use engine for generation
    m_generationThread.start([this, prompt = patchedPrompt, maxTokens]() {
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
            setFinishReason("error");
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
            setFinishReason("cancelled");
            std::fprintf(stderr, "[BRIDGE_STREAM_RESULT] completed=0 tokens=0 max_tokens=%d finish_reason=cancelled\n", maxTokens);
            std::fflush(stderr);
            setLastError("cancelled");
            OnGenerationComplete(true);
            return;
        }
#ifdef HAVE_DEEP2_ENGINE
        if (m_logitCapture) {
            m_engine->SetReferenceObserver([](const Deep2::Deep2Engine::ReferenceObservation& obs, void* user) {
                auto* out = static_cast<std::vector<float>*>(user);
                if (out->empty() && obs.logits) out->assign(obs.logits, obs.logits + obs.logits_count);
                return true;
            }, m_logitCapture);
        }
#endif
        GenerationWorker(prompt, maxTokens);
#ifdef HAVE_DEEP2_ENGINE
        if (m_logitCapture && m_engine) m_engine->SetReferenceObserver(nullptr, nullptr);
#endif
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
        options.temperature = m_streamTemperature;
        options.topP = m_topP;
        options.topK = static_cast<uint32_t>(m_streamTopK);
        options.repeatPenalty = 1.1f;
        options.minP = 0.0f;
        options.seed = 0;
        LOG_INFO("Deep2Bridge generation: configure begin");
        m_engine->configureGeneration(options);
        LOG_INFO("Deep2Bridge generation: configure complete");
        
        std::string fullResponse;
        rawrxd::chat::ReplyFilter filter(m_streamStops);
        Deep2::progress::begin(static_cast<uint64_t>((std::max)(maxTokens, 0)));
        
         // Use streaming generation
         LOG_INFO("Deep2Bridge generation: engine stream begin");
         auto deliver = [this, &fullResponse](int32_t tokenId, const std::string& rawToken) {
                 std::string prefixed;
                 if (!m_streamPrefix.empty() && !rawToken.empty()) {
                     prefixed = m_streamPrefix + rawToken;
                     m_streamPrefix.clear();
                 }
                 const std::string& token = prefixed.empty() ? rawToken : prefixed;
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
         };
         auto result = m_engine->generateStream(
             prompt,
             options,
             [this, &filter, &deliver](int32_t tokenId, const std::string& engineToken) {
                 if (!filter.active()) return deliver(tokenId, engineToken);
                 const std::string text = filter.push(engineToken);
                 if (!text.empty() && !deliver(tokenId, text)) return false;
                 return !m_cancelRequested.load() && !filter.ended();
             }
         );
        const bool turnEnded = filter.ended();
        if (filter.active() && !m_cancelRequested.load()) {
            const std::string rest = filter.flush();
            if (!rest.empty()) deliver(-1, rest);
        }
        
        LOG_INFO("Deep2Bridge generation: engine stream returned");
        {
            const auto stop = m_engine->generationStopReason();
            const bool cancelled = m_cancelRequested.load() ||
                (!turnEnded && (result.cancelled || stop == Deep2::Deep2Engine::GenerationStopReason::CANCELLED));
            const char* finish = finishReason(stop, cancelled, turnEnded, result.generatedTokens, maxTokens);
            if (!cancelled && fullResponse.empty()) finish = "error";
            setFinishReason(finish);
            std::fprintf(stderr,
                         "[BRIDGE_STREAM_RESULT] completed=%d tokens=%u prompt_tokens=%u chars=%zu "
                         "stop_reason=%d max_tokens=%d finish_reason=%s\n",
                         result.completed ? 1 : 0, static_cast<unsigned>(result.generatedTokens),
                         static_cast<unsigned>(result.promptTokens),
                         fullResponse.size(), (int)stop, maxTokens, finish);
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
        const bool endedCleanly = (turnEnded || contextFilled(reason, result.generatedTokens)) && !m_cancelRequested.load();
        if (!endedCleanly && (m_cancelRequested.load() || result.cancelled ||
            reason == Deep2::Deep2Engine::GenerationStopReason::CANCELLED)) {
            setLastError("cancelled");
        } else if (!endedCleanly && !generationSucceeded(reason)) {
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
             [this, maxTokens]() {
                 // Completion callback
                 setFinishReason(m_cancelRequested.load() ? "cancelled" : m_tokenCount == 0 ? "error"
                                 : m_tokenCount >= static_cast<size_t>(maxTokens) ? "length" : "stop");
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
        setFinishReason("error");
        OnGenerationComplete(true);
    }
    catch (...) {
        LOG_ERROR("Generation worker unknown exception");
        setFinishReason("error");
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
                                         bool background, bool chat, std::string* finish)
{
    response.clear();
    error.clear();
    if (finish) *finish = "error";
    if (!background) CancelBackground();
    std::lock_guard<std::recursive_mutex> owner(m_blockingMutex);
    if (background && m_backgroundCancelled.load()) {
        error = "cancelled";
        if (finish) *finish = "cancelled";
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
    }, maxTokens, useGreedy ? 0.0f : m_temperature, m_topP, useGreedy ? 1 : m_topK, background, chat);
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
    if (finish) {
        *finish = LastFinishReason();
        if (!error.empty() && *finish != "cancelled") *finish = error == "cancelled" ? "cancelled" : "error";
    }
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

std::string Deep2Bridge::GenerateSync(const std::string& prompt, int maxTokens, bool chat)
{
    setFinishReason("error");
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
        setFinishReason("error");
        {
            std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
            if (m_generating.load()) {
                return "Error: Deep2 generation already in progress";
            }
            if (!m_engine) return "Error: Deep2Engine not available";
            if (!m_engine->isModelLoaded()) {
                return "Error: Deep2 model is not loaded";
            }
            // An engine this thread owns runs here, unless the caller needs
            // cancellation to reach it while it works.
            if (!chat && (m_engineThreadId == std::this_thread::get_id() || !m_engine->isVulkanInitialized())) {
                m_cancelRequested.store(false);
                return generateSyncHere(prompt, maxTokens, chat);
            }
        }
        std::string result;
        {
            std::lock_guard<std::mutex> requestLock(m_requestMutex);
            if (m_generationThread.joinable()) m_generationThread.join();
            if (m_generating.load()) return "Error: Deep2 generation already in progress";
            m_cancelRequested.store(false);
            m_generating.store(true);
            m_generationThread.start([&]() {
                try {
                    if (!ensureEngineOnCurrentThread()) {
                        result = "Error: Deep2 engine could not be prepared for generation";
                    } else if (m_cancelRequested.load()) {
                        setFinishReason("cancelled");
                        std::fprintf(stderr, "[BRIDGE_SYNC_RESULT] tokens=0 max_tokens=%d finish_reason=cancelled\n", maxTokens);
                        std::fflush(stderr);
                        result = "Error: Deep2 generation failed: CANCELLED";
                    } else {
                        result = generateSyncHere(prompt, maxTokens, chat);
                    }
                } catch (const std::exception& e) {
                    result = "Error: " + std::string(e.what());
                } catch (...) {
                    result = "Error: Deep2 generation exception";
                }
                m_generating.store(false);
            });
        }
        std::lock_guard<std::mutex> requestLock(m_requestMutex);
        if (m_generationThread.joinable()) m_generationThread.join();
        return result;
#else
        (void)chat;
        if (!m_cpuEngine) {
            return "Error: CPU engine not available";
        }
        
        // Configure and use the sync inference
        m_cpuEngine->ConfigureGeneration(m_temperature, m_topP, static_cast<uint32_t>(m_topK), 1.1f, 0);
        std::string out = m_cpuEngine->infer(prompt);
        setFinishReason(out.empty() ? "error" : "stop");
        return out;
#endif
    }
    catch (const std::exception& e) {
        return "Error: " + std::string(e.what());
    }
}

#ifdef HAVE_DEEP2_ENGINE
std::string Deep2Bridge::generateSyncHere(const std::string& prompt, int maxTokens, bool chat)
{
    {
        std::vector<std::string> stops;
        NativeHotpatch& hotpatch = NativeHotpatch::instance();
        const std::string patchedPrompt = preparePrompt(m_engine, m_modelPath, prompt, chat, stops);
        const bool overridden = hotpatch.hasTemperatureOverride();
        const char* greedy = std::getenv("RAWRXD_GREEDY");
        const bool useGreedy = greedy && *greedy && greedy[0] != '0';
        Deep2::GenerationOptions options;
        options.maxTokens = static_cast<uint32_t>(maxTokens);
        options.temperature = hotpatch.effectiveTemperature(useGreedy ? 0.0f : m_temperature);
        if (!hotpatch.systemPrompt().empty() || overridden || !hotpatch.responsePrefix().empty()) {
            std::fprintf(stderr, "[HOTPATCH_SERVER] route=sync prompt_in=%zu prompt_out=%zu temperature=%.3f\n",
                         prompt.size(), patchedPrompt.size(), options.temperature);
            std::fflush(stderr);
        }
        options.topP = m_topP;
        options.topK = static_cast<uint32_t>(useGreedy && !overridden ? 1 : overridden && m_topK <= 1 ? 40 : m_topK);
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
        std::string generated;
        bool turnEnded = false;
        bool engineCancelled = false;
        uint64_t generatedTokens = 0;
        Deep2::progress::begin(static_cast<uint64_t>((std::max)(maxTokens, 0)));
        if (!stops.empty() || overridden) {
            // generateText() reapplies default sampling, which would drop the override.
            rawrxd::chat::ReplyFilter filter(stops);
            const auto result = m_engine->generateStream(patchedPrompt, options, [&](int32_t, const std::string& token) {
                generated += filter.push(token);
                return !filter.ended() && !m_cancelRequested.load();
            });
            generated += filter.flush();
            turnEnded = filter.ended();
            engineCancelled = result.cancelled;
            generatedTokens = result.generatedTokens;
        } else {
            generated = m_engine->generateText(patchedPrompt, maxTokens);
            generatedTokens = m_engine->lastGeneratedTextTokens();
        }
        const auto reason = m_engine->generationStopReason();
        const bool cancelled = m_cancelRequested.load() ||
            (!turnEnded && (engineCancelled || reason == Deep2::Deep2Engine::GenerationStopReason::CANCELLED));
        auto* device = m_engine->getVulkanCompute();
        const bool lost = device && device->DeviceIsLost();
        const char* finish = lost ? "error" : finishReason(reason, cancelled, turnEnded, generatedTokens, maxTokens);
        if (!cancelled && generated.empty()) finish = "error";
        setFinishReason(finish);
        std::fprintf(stderr, "[BRIDGE_SYNC_RESULT] tokens=%llu max_tokens=%d finish_reason=%s\n",
                     static_cast<unsigned long long>(generatedTokens), maxTokens, finish);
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
        if (cancelled) {
            return std::string("Error: Deep2 generation failed: ") +
                   Deep2::Deep2Engine::GenerationStopReasonName(Deep2::Deep2Engine::GenerationStopReason::CANCELLED);
        }
        if (!turnEnded && !contextFilled(reason, generatedTokens) && !generationSucceeded(reason)) {
            return std::string("Error: Deep2 generation failed: ") +
                   Deep2::Deep2Engine::GenerationStopReasonName(reason);
        }
        if (generated.empty()) return "Error: Deep2 generation produced no tokens";
        return hotpatch.rewriteResponse(generated);
    }
}
#endif

void Deep2Bridge::Cancel()
{
    const bool repeated = m_cancelRequested.exchange(true);
#ifdef HAVE_DEEP2_ENGINE
    // Forward immediately so a long prefill stops at the next layer boundary.
    std::unique_lock<std::recursive_mutex> lock(m_engineMutex, std::try_to_lock);
    if (lock.owns_lock() && m_engine && m_generating.load()) m_engine->requestCancel();
#endif
    if (!repeated) LOG_INFO("Deep2Bridge: Cancellation requested");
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

#ifdef HAVE_DEEP2_ENGINE
namespace {
const Deep2::TensorInfo* locateTensor(Deep2::Deep2Engine* engine, const std::string& name,
                                      uint64_t offset, size_t size, std::string& error)
{
    if (!engine || !engine->isModelLoaded()) {
        error = "No Deep2 model is loaded";
        return nullptr;
    }
    const Deep2::TensorInfo* tensor = engine->findLoadedTensor(name);
    if (!tensor) {
        error = "Unknown tensor: " + name;
        return nullptr;
    }
    if (size == 0 || offset > tensor->size || size > tensor->size - offset) {
        error = "Range is outside tensor " + name + " (" + std::to_string(tensor->size) + " bytes)";
        return nullptr;
    }
    return tensor;
}

bool writeLive(Deep2::Deep2Engine* engine, const Deep2::TensorInfo& tensor, uint64_t offset,
               const void* bytes, size_t size)
{
    if (!tensor.data) return false;
    auto* address = static_cast<uint8_t*>(tensor.data) + static_cast<size_t>(offset);
    return engine->patchMappedMemory(address, bytes, size) && std::memcmp(address, bytes, size) == 0;
}
}  // namespace
#endif

bool Deep2Bridge::rebuildEngine(const std::string& path)
{
#ifdef HAVE_DEEP2_ENGINE
    if (m_engine) {
        m_engine->unloadModel();
        delete m_engine;
        m_engine = nullptr;
    }
    if (Deep2::fabric::Enabled()) Deep2::fabric::Trim();
    auto engine = std::make_unique<Deep2::Deep2Engine>();
    Deep2::EngineConfig config;
    config.maxSeqLen = 8192;
    config.useThreadPool = true;
    config.pinThreads = true;
    config.useKVCache = true;
    config.weightQuant = Deep2::EngineConfig::QuantType::Q4_K_M;
    config.kvCacheQuant = Deep2::EngineConfig::QuantType::FP16;
    if (!engine->initialize(config)) return false;
    engine->enableVulkan(vulkanRequested());
    engine->enableBatchedPrefill(true);
    m_engine = engine.release();
    m_engineThreadId = std::this_thread::get_id();
    if (!m_engine->loadModel(path)) {
        m_engine->unloadModel();
        return false;
    }
    std::fprintf(stderr, "[HOTPATCH_ENGINE] rebuilt=1 model=%s\n", path.c_str());
    std::fflush(stderr);
    return true;
#else
    (void)path;
    return false;
#endif
}

bool Deep2Bridge::quiesceBackground(std::string& error)
{
    if (m_background.load()) {
        CancelBackground();
        for (int i = 0; i < 100 && m_generating.load(); ++i) Sleep(50);
    }
    if (m_generating.load()) {
        error = "Generation is running; stop it and try again";
        return false;
    }
    return true;
}

bool Deep2Bridge::HotSwapModel(const std::string& modelPath, std::string& error)
{
    error.clear();
    uint64_t size = 0;
    const PatchResult inspected = NativeHotpatch::inspectModelFile(modelPath, size);
    if (!inspected.success) {
        error = inspected.detail;
        return false;
    }
    if (!quiesceBackground(error)) return false;
    std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
    const std::string previous = IsModelLoaded() ? m_modelPath : std::string();
    const std::vector<TensorPatch> previousPatches = m_tensorPatches;
    const bool previousBacking = !m_patchBackingPath.empty();
    if (LoadModel(modelPath) && IsModelLoaded()) return true;
    error = LastError().empty() ? "Deep2 could not load model: " + modelPath : LastError();
#ifdef HAVE_DEEP2_ENGINE
    if (!previous.empty()) {
        bool restored = LoadModel(previous);
        if (restored && !previousPatches.empty()) {
            std::string ignored;
            if (previousBacking) {
                restored = applyTensorPatchesToBacking(previousPatches, ignored);
            } else {
                for (const auto& patch : previousPatches) {
                    const Deep2::TensorInfo* tensor = m_engine->findLoadedTensor(patch.tensor);
                    restored = restored && tensor &&
                               writeLive(m_engine, *tensor, patch.offset, patch.patched.data(), patch.patched.size());
                }
            }
            if (restored) m_tensorPatches = previousPatches;
        }
        error += restored ? "; previous model restored" : "; previous model could not be restored";
    }
#else
    (void)previousPatches;
    (void)previousBacking;
#endif
    return false;
}

void Deep2Bridge::discardPatchBacking()
{
    if (m_patchBackingPath.empty()) return;
    DeleteFileA(m_patchBackingPath.c_str());
    DeleteFileA((m_patchBackingPath + "_flight.jsonl").c_str());
    m_patchBackingPath.clear();
}

bool Deep2Bridge::weightsAreCached() const
{
#ifdef HAVE_DEEP2_ENGINE
    if (!m_engine) return false;
    if (m_engine->isVulkanInitialized() || m_engine->vulkanGpuWeightBytes() > 0) return true;
    const auto& weights = m_engine->getModelWeights();
    if (weights.tokenEmbed.deferredRom || weights.lmHead.deferredRom || weights.finalNorm.deferredRom) return true;
    if (!weights.layers.empty()) {
        const auto& layer = weights.layers.front();
        if (layer.wq.deferredRom || layer.wqkv.deferredRom || layer.attnNorm.deferredRom) return true;
    }
#endif
    return false;
}

bool Deep2Bridge::applyTensorPatchesToBacking(const std::vector<TensorPatch>& patches, std::string& error)
{
#ifdef HAVE_DEEP2_ENGINE
    std::string backing;
    if (!patches.empty()) {
        std::vector<HotpatchFileEdit> edits;
        for (const auto& patch : patches) edits.push_back({patch.fileOffset + patch.offset, patch.patched});
        backing = m_modelPath + ".session-" + std::to_string(GetCurrentProcessId()) + "-" +
                  std::to_string(GetTickCount64()) + ".gguf";
        const PatchResult wrote = NativeHotpatch::instance().writePatchedCopy(m_modelPath, backing, edits, false);
        if (!wrote.success) {
            error = wrote.detail;
            return false;
        }
    }
    if (rebuildEngine(backing.empty() ? m_modelPath : backing)) {
        discardPatchBacking();
        m_patchBackingPath = backing;
        return true;
    }
    error = "Deep2 could not reload the patched weights";
    if (!backing.empty()) DeleteFileA(backing.c_str());
    if (!rebuildEngine(m_patchBackingPath.empty() ? m_modelPath : m_patchBackingPath)) {
        m_modelPath.clear();
        m_tensorPatches.clear();
        discardPatchBacking();
    }
    return false;
#else
    (void)patches;
    error = "Deep2 engine is not linked";
    return false;
#endif
}

bool Deep2Bridge::LocateTensor(const std::string& tensorName, uint64_t& fileOffset, uint64_t& size,
                               std::string& error)
{
#ifdef HAVE_DEEP2_ENGINE
    std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
    const Deep2::TensorInfo* tensor = locateTensor(m_engine, tensorName, 0, 1, error);
    if (!tensor) return false;
    if (tensor->shardId != 0 || tensor->dataOffset < 24) {
        error = "Tensor " + tensorName + " has no single-file offset";
        return false;
    }
    fileOffset = tensor->dataOffset;
    size = tensor->size;
    return true;
#else
    (void)tensorName; (void)fileOffset; (void)size;
    error = "Deep2 engine is not linked";
    return false;
#endif
}

std::string Deep2Bridge::DefaultPatchTensor()
{
#ifdef HAVE_DEEP2_ENGINE
    std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
    if (!m_engine || !m_engine->isModelLoaded()) return {};
    const Deep2::TensorInfo* tensor = m_engine->findLoadedTensor("token_embd.weight");
    if (!tensor) tensor = m_engine->firstLoadedTensor();
    return tensor ? tensor->name : std::string();
#else
    return {};
#endif
}

bool Deep2Bridge::ReadTensorBytes(const std::string& tensorName, uint64_t offset, size_t size,
                                  std::vector<unsigned char>& out, std::string& error)
{
    out.clear();
#ifdef HAVE_DEEP2_ENGINE
    std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
    const Deep2::TensorInfo* tensor = locateTensor(m_engine, tensorName, offset, size, error);
    if (!tensor) return false;
    out.resize(size);
    if (tensor->data && m_patchBackingPath.empty()) {
        std::memcpy(out.data(), static_cast<const uint8_t*>(tensor->data) + offset, size);
        return true;
    }
    const PatchResult read = NativeHotpatch::readFileBytes(
        m_patchBackingPath.empty() ? m_modelPath : m_patchBackingPath, tensor->dataOffset + offset, out.data(), size);
    if (!read.success) error = read.detail;
    return read.success;
#else
    (void)tensorName; (void)offset; (void)size;
    error = "Deep2 engine is not linked";
    return false;
#endif
}

bool Deep2Bridge::PatchTensorBytes(const std::string& tensorName, uint64_t offset,
                                   const void* bytes, size_t size, std::string& error)
{
#ifdef HAVE_DEEP2_ENGINE
    error.clear();
    if (!bytes || size == 0) {
        error = "Patch is empty";
        return false;
    }
    if (!quiesceBackground(error)) return false;
    std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
    if (m_generating.load()) {
        error = "Cannot hotpatch while generation is running";
        return false;
    }
    const Deep2::TensorInfo* tensor = locateTensor(m_engine, tensorName, offset, size, error);
    if (!tensor) return false;
    if (Deep2::fabric::Enabled() || tensor->shardId != 0) {
        error = "Memory hotpatch is unavailable for Fabric-backed or multi-shard models";
        return false;
    }
    TensorPatch patch;
    patch.tensor = tensorName;
    patch.offset = offset;
    patch.fileOffset = tensor->dataOffset;
    patch.patched.assign(static_cast<const uint8_t*>(bytes), static_cast<const uint8_t*>(bytes) + size);
    if (!ReadTensorBytes(tensorName, offset, size, patch.original, error)) return false;
    return commitTensorPatch(std::move(patch), error);
#else
    (void)tensorName;
    (void)offset;
    (void)bytes;
    (void)size;
    error = "Deep2 engine is not linked";
    return false;
#endif
}

bool Deep2Bridge::commitTensorPatch(TensorPatch&& patch, std::string& error)
{
#ifdef HAVE_DEEP2_ENGINE
    const std::string tensorName = patch.tensor;
    const uint64_t offset = patch.offset;
    const void* bytes = patch.patched.data();
    const size_t size = patch.patched.size();
    const Deep2::TensorInfo* tensor = locateTensor(m_engine, tensorName, offset, size, error);
    if (!tensor) return false;
    // On the CPU path, elastic residency computes from its own copies of the
    // weights. Only the final norm is known to be read from the mapping.
    const bool residencyCopy = m_engine->isElasticResidencyEnabled() && m_engine->getElasticResidencyManager() &&
                               tensor->data != m_engine->getModelWeights().finalNorm.data;
    if (!tensor->data || !m_patchBackingPath.empty() || weightsAreCached() || residencyCopy) {
        // GPU-resident or file-streamed weights ignore writes to the host
        // mapping, so reload from a private copy that carries the patch.
        std::vector<TensorPatch> next = m_tensorPatches;
        next.push_back(patch);
        if (!applyTensorPatchesToBacking(next, error)) return false;
    } else {
        if (!writeLive(m_engine, *tensor, offset, bytes, size)) {
            error = "Live memory patch failed for " + tensorName;
            return false;
        }
        m_engine->resetInferenceState();
    }
    m_tensorPatches.push_back(std::move(patch));
    NativeHotpatch::instance().recordMemoryPatch();
    return true;
#else
    (void)patch;
    error = "Deep2 engine is not linked";
    return false;
#endif
}

bool Deep2Bridge::UndoTensorPatches(std::string& error)
{
#ifdef HAVE_DEEP2_ENGINE
    error.clear();
    if (!quiesceBackground(error)) return false;
    std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
    if (m_tensorPatches.empty()) {
        error = "No memory patches are active";
        return false;
    }
    if (!m_engine || !m_engine->isModelLoaded()) {
        error = "No Deep2 model is loaded";
        return false;
    }
    if (!m_patchBackingPath.empty()) {
        if (!applyTensorPatchesToBacking({}, error)) return false;
    } else {
        for (auto it = m_tensorPatches.rbegin(); it != m_tensorPatches.rend(); ++it) {
            const Deep2::TensorInfo* tensor = m_engine->findLoadedTensor(it->tensor);
            if (!tensor || !writeLive(m_engine, *tensor, it->offset, it->original.data(), it->original.size())) {
                error = "Could not restore " + it->tensor + "; reload the model";
                return false;
            }
        }
        m_engine->resetInferenceState();
    }
    m_tensorPatches.clear();
    return true;
#else
    error = "Deep2 engine is not linked";
    return false;
#endif
}

size_t Deep2Bridge::ActiveTensorPatches()
{
    std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
    return m_tensorPatches.size();
}

std::string Deep2Bridge::TensorPatchMode()
{
    std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
    return (!m_patchBackingPath.empty() || weightsAreCached()) ? "session copy (weights reloaded)" : "in place";
}

namespace {
constexpr uint64_t MAX_X1111_PATCH_BYTES = 256ull * 1024 * 1024;
constexpr uint64_t MAX_X1111_VERIFY_BYTES = 1024ull * 1024 * 1024;
}

bool Deep2Bridge::ApplyX1111Patch(const std::string& spec, rawrxd::x1111::PatchRecord& applied, std::string& error)
{
    namespace x = rawrxd::x1111;
    error.clear();
    applied = x::PatchRecord{};
#ifdef HAVE_DEEP2_ENGINE
    x::Request request;
    PatchResult result = x::parseRequest(spec, request);
    if (!result.success) { error = result.detail; return false; }
    if (!quiesceBackground(error)) return false;
    std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
    if (m_generating.load()) { error = "Cannot hotpatch while generation is running"; return false; }
    const Deep2::TensorInfo* tensor = locateTensor(m_engine, request.tensor, 0, 1, error);
    if (!tensor) return false;
    if (Deep2::fabric::Enabled() || tensor->shardId != 0) {
        error = "Memory hotpatch is unavailable for Fabric-backed or multi-shard models";
        return false;
    }
    uint64_t length = 0;
    result = x::resolveRange(request, tensor->type, tensor->size, length);
    if (!result.success) { error = result.detail; return false; }
    if (length > MAX_X1111_PATCH_BYTES) { error = "An X1111 patch is limited to 256 MiB"; return false; }
    TensorPatch patch;
    patch.tensor = request.tensor;
    patch.offset = request.offset;
    patch.fileOffset = tensor->dataOffset;
    if (!ReadTensorBytes(patch.tensor, patch.offset, static_cast<size_t>(length), patch.original, error)) return false;
    result = x::Registry::instance().apply(request, tensor->type, patch.original, patch.patched, patch.x1111);
    if (!result.success) { error = result.detail; return false; }
    patch.x1111.id = m_nextX1111Id;
    const x::PatchRecord record = patch.x1111;
    if (!commitTensorPatch(std::move(patch), error)) return false;
    ++m_nextX1111Id;
    applied = record;
    return true;
#else
    (void)spec;
    error = "Deep2 engine is not linked";
    return false;
#endif
}

bool Deep2Bridge::ReverseX1111Patch(uint32_t id, std::string& how, std::string& error)
{
    namespace x = rawrxd::x1111;
    error.clear();
    how.clear();
#ifdef HAVE_DEEP2_ENGINE
    if (!quiesceBackground(error)) return false;
    std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
    if (m_generating.load()) { error = "Cannot hotpatch while generation is running"; return false; }
    size_t index = 0;
    while (index < m_tensorPatches.size() && (id == 0 || m_tensorPatches[index].x1111.id != id)) ++index;
    if (index == m_tensorPatches.size()) { error = "No active X1111 patch #" + std::to_string(id); return false; }
    const TensorPatch& patch = m_tensorPatches[index];
    const uint64_t end = patch.offset + patch.patched.size();
    for (size_t later = index + 1; later < m_tensorPatches.size(); ++later) {
        const TensorPatch& other = m_tensorPatches[later];
        if (other.tensor == patch.tensor && other.offset < end && patch.offset < other.offset + other.patched.size()) {
            error = other.x1111.id
                ? "Reverse the overlapping patch #" + std::to_string(other.x1111.id) + " first"
                : "A later memory patch overlaps this one; use Undo Memory Patches";
            return false;
        }
    }
    std::vector<unsigned char> current, restored;
    if (!ReadTensorBytes(patch.tensor, patch.offset, patch.patched.size(), current, error)) return false;
    bool exact = false;
    const PatchResult result = x::Registry::instance().reverse(patch.x1111, current, patch.original, restored, exact);
    if (!result.success) { error = result.detail; return false; }
    const x::PatchRecord record = patch.x1111;
    if (!m_patchBackingPath.empty()) {
        std::vector<TensorPatch> next = m_tensorPatches;
        next.erase(next.begin() + static_cast<std::ptrdiff_t>(index));
        if (!applyTensorPatchesToBacking(next, error)) return false;
        m_tensorPatches = std::move(next);
    } else {
        const Deep2::TensorInfo* tensor = locateTensor(m_engine, record.tensor, record.offset, restored.size(), error);
        if (!tensor) return false;
        if (!writeLive(m_engine, *tensor, record.offset, restored.data(), restored.size())) {
            error = "Could not restore " + record.tensor + "; reload the model";
            return false;
        }
        m_engine->resetInferenceState();
        m_tensorPatches.erase(m_tensorPatches.begin() + static_cast<std::ptrdiff_t>(index));
    }
    if (!ReadTensorBytes(record.tensor, record.offset, restored.size(), current, error)) return false;
    if (x::sha256(current.data(), current.size()) != record.hashBefore) {
        error = "Restored bytes of " + record.tensor + " do not match the original hash; reload the model";
        return false;
    }
    how = exact ? "field inverse" : "saved bytes";
    return true;
#else
    (void)id;
    error = "Deep2 engine is not linked";
    return false;
#endif
}

std::vector<rawrxd::x1111::PatchRecord> Deep2Bridge::ListX1111Patches()
{
    std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
    std::vector<rawrxd::x1111::PatchRecord> out;
    for (const auto& patch : m_tensorPatches)
        if (patch.x1111.id) out.push_back(patch.x1111);
    return out;
}

bool Deep2Bridge::VerifyX1111(const std::string& spec, rawrxd::x1111::VerifyReport& report, std::string& error)
{
    namespace x = rawrxd::x1111;
    error.clear();
    report = x::VerifyReport{};
#ifdef HAVE_DEEP2_ENGINE
    // Reuse the request parser for the tensor and range.
    const size_t comma = spec.find(',');
    x::Request request;
    PatchResult result = x::parseRequest(
        spec.substr(0, comma) + ",f32.flip" + (comma == std::string::npos ? "" : spec.substr(comma)), request);
    if (!result.success) { error = "Expected tensor[,offset:length]: " + result.detail; return false; }
    request.op.clear();
    std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
    const Deep2::TensorInfo* tensor = locateTensor(m_engine, request.tensor, 0, 1, error);
    if (!tensor) return false;
    uint64_t length = 0;
    result = x::resolveRange(request, tensor->type, tensor->size, length);
    if (!result.success) { error = result.detail; return false; }
    if (length > MAX_X1111_VERIFY_BYTES) { error = "X1111 verification is limited to 1 GiB per range"; return false; }
    std::vector<unsigned char> bytes;
    if (!ReadTensorBytes(request.tensor, request.offset, static_cast<size_t>(length), bytes, error)) return false;
    result = x::Registry::instance().verify(tensor->type, bytes.data(), bytes.size(), report);
    if (!result.success) error = result.detail;
    return result.success;
#else
    (void)spec;
    error = "Deep2 engine is not linked";
    return false;
#endif
}

bool Deep2Bridge::SaveX1111Patches(std::string& path, std::string& error)
{
    error.clear();
    std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
    if (m_tensorPatches.empty()) { error = "No memory patches are active"; return false; }
    std::vector<HotpatchFileEdit> edits;
    for (const auto& patch : m_tensorPatches) {
        if (patch.fileOffset < 24) { error = "Tensor " + patch.tensor + " has no single-file offset"; return false; }
        edits.push_back({patch.fileOffset + patch.offset, patch.patched});
    }
    if (path.empty()) path = NativeHotpatch::nextPatchedPath(m_modelPath);
    const PatchResult wrote = NativeHotpatch::instance().writePatchedCopy(m_modelPath, path, edits);
    if (!wrote.success) error = wrote.detail;
    return wrote.success;
}

std::string Deep2Bridge::DefaultX1111Spec()
{
#ifdef HAVE_DEEP2_ENGINE
    std::lock_guard<std::recursive_mutex> lock(m_engineMutex);
    if (!m_engine || !m_engine->isModelLoaded()) return {};
    for (const char* name : {"output_norm.weight", "token_embd.weight", "output.weight"}) {
        const Deep2::TensorInfo* tensor = m_engine->findLoadedTensor(name);
        if (!tensor) continue;
        if (tensor->type == rawrxd::x1111::TYPE_F32) return std::string(name) + ",f32.scale=0.5,0:all";
        if (tensor->type == rawrxd::x1111::TYPE_Q4K) return std::string(name) + ",q4k.d=0.5,0:all";
        if (tensor->type == rawrxd::x1111::TYPE_Q6K) return std::string(name) + ",q6k.d=0.5,0:all";
    }
#endif
    return {};
}

bool Deep2Bridge::GenerateWithLogits(const std::string& prompt, int maxTokens, std::string& response,
                                     std::vector<float>& logits, std::string& error)
{
    logits.clear();
    CancelBackground();
    std::lock_guard<std::recursive_mutex> owner(m_blockingMutex);
    if (m_generating.load()) { error = "Generation is running"; return false; }
    m_logitCapture = &logits;
    const bool ok = GenerateStreamBlocking(prompt, nullptr, maxTokens, response, error);
    m_logitCapture = nullptr;
    if (ok && logits.empty()) { error = "Deep2 did not report logits"; return false; }
    return ok;
}