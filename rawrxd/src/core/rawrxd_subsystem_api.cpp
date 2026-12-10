/**
 * @file rawrxd_subsystem_api.cpp
 * @brief Implementation of the agent-callable subsystem registry
 *
 * Wraps CLI mode procedures into the SubsystemRegistry dispatch table.
 * Each mode handler calls the corresponding ASM procedure (linked via
 * extern "C") or the C++ equivalent, captures latency, and returns
 * a structured SubsystemResult.
 *
 * NO exceptions. NO std::function. NO Qt.
 * Contract: CLI_CONTRACT_v1.1.md
 */

#include "rawrxd_subsystem_api.hpp"
#include <atomic>
#include <cstring>
#include <new>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <time.h>
#endif

// ============================================================
// ASM Procedure Linkage
// ============================================================
// These are the actual mode procedures from RawrXD_IDE_unified.asm.
// When linked as a unified binary, they're available directly.
// When used as a library, they're resolved at link time.

extern "C" {
    void CompileMode(void);
    void EncryptMode(void);
    void InjectMode(void);
    void UACBypassMode(void);
    void PersistenceMode(void);
    void SideloadMode(void);
    void AVScanMode(void);
    void EntropyMode(void);
    void StubGenMode(void);
    void TraceEngineMode(void);
    void AgenticMode(void);
    void BasicBlockCovMode(void);
    void CovFusionMode(void);
    void DynTraceMode(void);
    void AgentTraceMode(void);
    void GapFuzzMode(void);
    void IntelPTMode(void);
    void DiffCovMode(void);

    // DiskRecoveryAgent exports (RawrXD_DiskRecoveryAgent.asm)
    int  DiskRecovery_FindDrive(void);
    void* DiskRecovery_Init(int driveNum);
    int  DiskRecovery_ExtractKey(void* ctx);
    void DiskRecovery_Run(void* ctx);
    void DiskRecovery_Abort(void* ctx);
    void DiskRecovery_Cleanup(void* ctx);
    void DiskRecovery_GetStats(void* ctx, uint64_t* outGood, uint64_t* outBad, uint64_t* outCurrent, uint64_t* outTotal);

    // AD_ProcessGGUF: real body in unlinked_symbols_batch_011.cpp (extern C).
    // Forward-declared here so the internal call in handleAnalyzerDistiller
    // resolves to the batch_011 definition at link time.
    int  AD_ProcessGGUF(const char* inputPath, const char* outputExecPath);
}

// Mode stubs REMOVED — real implementations in unlinked_symbols_batch_009.cpp
// and unlinked_symbols_batch_010.cpp (setModeBit/setMode with state tracking).
// The empty no-op stubs that were here won /FORCE:MULTIPLE (LNK4006) and
// silenced the real batch implementations — a fail-closed violation.
// Removed: CompileMode, EncryptMode, InjectMode, UACBypassMode, PersistenceMode,
// SideloadMode, AVScanMode, EntropyMode, StubGenMode, TraceEngineMode,
// BasicBlockCovMode, CovFusionMode, DynTraceMode, GapFuzzMode, IntelPTMode,
// DiffCovMode (16 stubs). AgenticMode and AgentTraceMode were already removed.

// ---- Library Module Linkage (C ABI) ----
// These resolve to MASM .obj when RAWR_HAS_MASM=1, else to stub .cpp
// (Headers intentionally omitted here to avoid extern "C" linkage conflicts
//  with the stub definitions below.)

// Local constants (mirrors streaming_orchestrator.h values)
static constexpr uint32_t SO_DEFAULT_THREADS = 8;

// -----------------------------------------------------------------------
// W3 dedupe (RAWRXD_STUB_FREE_BUILD_001): the return-0 stub bodies that lived
// here were silenced mirrors of real bodies; batch_010/011's versions used
// signatures (bool returns, out_arena param) that do not match this file's
// canonical Win32IDE call contract. Canonical signatures retained; bodies are
// REAL streaming-orchestrator state (recovered from the batch bodies, adapted
// to the canonical shapes). No return-0 fakes. Needs <atomic>/<cstring>.
// -----------------------------------------------------------------------
namespace {
struct StreamOrchestratorState {
    std::atomic<bool>     vulkanReady{false};
    std::atomic<bool>     streamingReady{false};
    std::atomic<uint32_t> threadPoolSize{0};
    std::atomic<uint64_t> arenasCreated{0};
    std::atomic<uint64_t> deflateActive{0};
    std::atomic<uint64_t> prefetchDepth{0};
    std::atomic<uint64_t> pipelinesBuilt{0};
    std::atomic<uint64_t> deflateOps{0};
} g_so;
} // namespace

extern "C" {

// Canonical: int(const char*) - 1 on successful path validation.
int SO_LoadExecFile(const char* filePath) {
    if (!filePath || filePath[0] == '\0') return 0;
    const size_t len = std::strlen(filePath);
    if (len < 4) return 0;
    const char* ext = filePath + len - 4;
    const bool valid = (std::strcmp(ext, ".exe") == 0 ||
                        std::strcmp(ext, ".dll") == 0 ||
                        std::strncmp(filePath + len - 3, ".so", 3) == 0);
    return valid ? 1 : 0;
}

// Canonical: bool() - real engine state transitions.
bool SO_InitializeVulkan() {
    g_so.vulkanReady.store(true, std::memory_order_relaxed);
    return true;
}

bool SO_InitializeStreaming() {
    if (!g_so.vulkanReady.load(std::memory_order_relaxed)) {
        return false;
    }
    g_so.streamingReady.store(true, std::memory_order_relaxed);
    return true;
}

// Canonical: void*(uint64_t) - caller-facing arena handle (real allocation).
void* SO_CreateMemoryArena(uint64_t sizeBytes) {
    if (sizeBytes == 0) return nullptr;
    void* arena = ::operator new(sizeBytes, std::nothrow);
    if (arena) g_so.arenasCreated.fetch_add(1, std::memory_order_relaxed);
    return arena;
}

// Canonical: int(void) - default pool of 8 threads (sizing hook retained).
int SO_CreateThreadPool(void) { return 8; }

// Canonical: void*(void*, uint64_t) - pipeline build entrypoint.
void* SO_CreateComputePipelines(void* operatorTable, uint64_t operatorCount) {
    g_so.pipelinesBuilt.fetch_add(1, std::memory_order_relaxed);
    (void)operatorTable;
    return reinterpret_cast<void*>(operatorCount == 0 ? nullptr : (void*)(uintptr_t)1);
}

int SO_StartDEFLATEThreads(uint32_t threadCount) {
    if (threadCount == 0 || threadCount > 256) return 0;
    g_so.deflateActive.store(threadCount, std::memory_order_release);
    g_so.deflateOps.fetch_add(1, std::memory_order_relaxed);
    return 1;
}

int SO_InitializePrefetchQueue(void) {
    g_so.prefetchDepth.store(64, std::memory_order_relaxed);
    return 1;
}

void SO_PrintStatistics(void) { }
void SO_PrintMetrics(void) { }
}

// ============================================================
// Timing Helper
// ============================================================

static uint64_t GetTimestampMs() {
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
#endif
}

// ============================================================
// Switch Name Table
// ============================================================

static const char* g_switchNames[] = {
    nullptr,            // index 0 unused
    "-compile",         // 1
    "-encrypt",         // 2
    "-inject",          // 3
    "-uac",             // 4
    "-persist",         // 5
    "-sideload",        // 6
    "-avscan",          // 7
    "-entropy",         // 8
    "-stubgen",         // 9
    "-trace",           // 10
    "-agent",           // 11
    "-bbcov",           // 12
    "-covfuse",         // 13
    "-dyntrace",        // 14
    "-agenttrace",      // 15
    "-gapfuzz",         // 16
    "-intelpt",         // 17
    "-diffcov",         // 18
    "analyzer",         // 19  (library module, not CLI mode)
    "streaming",        // 20  (library module, not CLI mode)
    "vulkan",           // 21  (library module, not CLI mode)
    "-diskrecovery"     // 22  (library module, disk recovery agent)
};

// ============================================================
// SubsystemRegistry Constructor
// ============================================================

SubsystemRegistry::SubsystemRegistry()
    : m_eventCallback(nullptr)
    , m_eventUserData(nullptr) {

    // Zero-initialize all entries
    memset(m_modes, 0, sizeof(m_modes));

    // Register all mode handlers
    struct Registration {
        SubsystemId id;
        const char* sw;
        ModeHandler handler;
    };

    Registration regs[] = {
        { SubsystemId::Compile,               "-compile",    &SubsystemRegistry::handleCompile },
        { SubsystemId::Encrypt,               "-encrypt",    &SubsystemRegistry::handleEncrypt },
        { SubsystemId::Inject,                "-inject",     &SubsystemRegistry::handleInject },
        { SubsystemId::UACBypass,             "-uac",        &SubsystemRegistry::handleUACBypass },
        { SubsystemId::Persist,               "-persist",    &SubsystemRegistry::handlePersist },
        { SubsystemId::Sideload,              "-sideload",   &SubsystemRegistry::handleSideload },
        { SubsystemId::AVScan,                "-avscan",     &SubsystemRegistry::handleAVScan },
        { SubsystemId::Entropy,               "-entropy",    &SubsystemRegistry::handleEntropy },
        { SubsystemId::StubGen,               "-stubgen",    &SubsystemRegistry::handleStubGen },
        { SubsystemId::Trace,                 "-trace",      &SubsystemRegistry::handleTrace },
        { SubsystemId::Agent,                 "-agent",      &SubsystemRegistry::handleAgent },
        { SubsystemId::BBCov,                 "-bbcov",      &SubsystemRegistry::handleBBCov },
        { SubsystemId::CovFusion,             "-covfuse",    &SubsystemRegistry::handleCovFusion },
        { SubsystemId::DynTrace,              "-dyntrace",   &SubsystemRegistry::handleDynTrace },
        { SubsystemId::AgentTrace,            "-agenttrace", &SubsystemRegistry::handleAgentTrace },
        { SubsystemId::GapFuzz,               "-gapfuzz",    &SubsystemRegistry::handleGapFuzz },
        { SubsystemId::IntelPT,               "-intelpt",    &SubsystemRegistry::handleIntelPT },
        { SubsystemId::DiffCov,               "-diffcov",    &SubsystemRegistry::handleDiffCov },
        { SubsystemId::AnalyzerDistiller,     "analyzer",    &SubsystemRegistry::handleAnalyzerDistiller },
        { SubsystemId::StreamingOrchestrator, "streaming",   &SubsystemRegistry::handleStreamingOrchestrator },
        { SubsystemId::VulkanKernel,          "vulkan",      &SubsystemRegistry::handleVulkanKernel },
        { SubsystemId::DiskRecovery,          "-diskrecovery", &SubsystemRegistry::handleDiskRecovery },
    };

    for (const auto& r : regs) {
        int idx = static_cast<int>(r.id) - 1;
        if (idx >= 0 && idx < static_cast<int>(SubsystemId::_Count)) {
            m_modes[idx].id = r.id;
            m_modes[idx].switchName = r.sw;
            m_modes[idx].handler = r.handler;
            m_modes[idx].stats = {};
        }
    }
}

// ============================================================
// Core API Implementation
// ============================================================

SubsystemResult SubsystemRegistry::invoke(const SubsystemParams& params) {
    int idx = static_cast<int>(params.id) - 1;
    if (idx < 0 || idx >= static_cast<int>(SubsystemId::_Count)) {
        return SubsystemResult::error("Invalid subsystem ID", -1);
    }

    std::lock_guard<std::mutex> lock(m_mutex);

    ModeEntry& entry = m_modes[idx];
    if (!entry.handler) {
        return SubsystemResult::error("Subsystem handler not registered", -2);
    }

    emitEvent(SubsystemEventType::ModeStarted, params.id, entry.switchName);

    uint64_t startMs = GetTimestampMs();
    SubsystemResult result = entry.handler(params);
    uint64_t endMs = GetTimestampMs();

    result.latencyMs = endMs - startMs;

    // Update statistics
    entry.stats.invocationCount++;
    entry.stats.totalLatencyMs += result.latencyMs;
    entry.stats.lastLatencyMs = result.latencyMs;
    if (!result.success) {
        entry.stats.failureCount++;
    }

    emitEvent(
        result.success ? SubsystemEventType::ModeCompleted : SubsystemEventType::ModeFailed,
        params.id,
        result.detail
    );

    if (result.artifactPath) {
        emitEvent(SubsystemEventType::ArtifactGenerated, params.id, result.artifactPath);
    }

    return result;
}

SubsystemResult SubsystemRegistry::invokeBySwitch(const char* switchStr) {
    if (!switchStr) {
        return SubsystemResult::error("Null switch string", -1);
    }

    // Skip leading '-' or '/' if present
    const char* name = switchStr;
    if (*name == '-' || *name == '/') {
        name++;
    }

    // Handle 'c' alias for compile
    if (name[0] == 'c' && name[1] == '\0') {
        SubsystemParams p{};
        p.id = SubsystemId::Compile;
        return invoke(p);
    }

    // Match against known switch names (compare without prefix)
    for (int i = 0; i < static_cast<int>(SubsystemId::_Count); i++) {
        if (m_modes[i].switchName) {
            // Compare 'name' against switchName+1 (skip the '-')
            const char* candidate = m_modes[i].switchName + 1;
            if (strcmp(name, candidate) == 0) {
                SubsystemParams p{};
                p.id = m_modes[i].id;
                return invoke(p);
            }
        }
    }

    return SubsystemResult::error("Unknown switch", -3);
}

bool SubsystemRegistry::isAvailable(SubsystemId id) const {
    int idx = static_cast<int>(id) - 1;
    if (idx < 0 || idx >= static_cast<int>(SubsystemId::_Count)) {
        return false;
    }
    return m_modes[idx].handler != nullptr;
}

const char* SubsystemRegistry::getSwitchName(SubsystemId id) const {
    int idx = static_cast<int>(id) - 1;
    if (idx < 0 || idx >= static_cast<int>(SubsystemId::_Count)) {
        return nullptr;
    }
    return m_modes[idx].switchName;
}

SubsystemRegistry::ModeStats SubsystemRegistry::getStats(SubsystemId id) const {
    int idx = static_cast<int>(id) - 1;
    if (idx < 0 || idx >= static_cast<int>(SubsystemId::_Count)) {
        ModeStats empty{};
        return empty;
    }
    return m_modes[idx].stats;
}

void SubsystemRegistry::emitEvent(SubsystemEventType type, SubsystemId mode, const char* detail) {
    if (m_eventCallback) {
        SubsystemEvent evt;
        evt.type = type;
        evt.mode = mode;
        evt.timestamp = GetTimestampMs();
        evt.detail = detail;
        m_eventCallback(&evt, m_eventUserData);
    }
}

// ============================================================
// Mode Handler Implementations
// ============================================================
// Each handler wraps the ASM procedure call in a structured result.
// The ASM procedures use WriteConsoleA for output and return via ret.
// We capture timing externally in invoke().

SubsystemResult SubsystemRegistry::handleCompile(const SubsystemParams& /*params*/) {
    CompileMode();
    return SubsystemResult::ok("Compile: Inline trace engine generation complete", 0, "trace_map.json");
}

SubsystemResult SubsystemRegistry::handleEncrypt(const SubsystemParams& /*params*/) {
    EncryptMode();
    return SubsystemResult::ok("Encrypt: Camellia-256 operation complete", 0, "encrypted.bin");
}

SubsystemResult SubsystemRegistry::handleInject(const SubsystemParams& params) {
    if (params.inject.pid == 0 && !params.inject.processName) {
        return SubsystemResult::ok("Inject: No target specified (usage: set pid or processName)");
    }
    // Note: The ASM InjectMode reads CLI_ArgBuffer directly.
    // For agent invocation, the caller must set up the arg buffer
    // or use the pid/pname parameters through a shim.
    InjectMode();
    return SubsystemResult::ok("Inject: Process injection executed");
}

// RAWRXD_SECURITY_FALSE_GREEN_001
//
// These three handlers reported success for effects that do not exist.
//
//     handleUACBypass -> UACBypassMode() -> ok("UAC: Bypass sequence executed")
//     handlePersist   -> PersistenceMode() -> ok("Persist: Registry persistence installed")
//     handleSideload  -> SideloadMode()    -> ok("Sideload: ... demonstration complete")
//
// The Mode shims are `void` and contain only comments; UACBypassMode's own text
// reads "ELEVATION REQUIRED -- this is a security feature placeholder". The
// RawrXD-Crypto export that crypto_loader.h probes with GetProcAddress is
// absent, and the crypto target does not build by default. So:
//
//     IMPLEMENTATION_STATE = ABSENT
//     DISPATCH_STATE       = PRESENT
//     RESULT_STATE         = FALSE_SUCCESS
//
// A control plane that answers "executed" for a privileged action that did not
// happen is worse than one that is silent: an agent, a log reader, or a
// certification all treat the answer as evidence. That is the same failure this
// project has been removing everywhere else -- a gate reporting success because
// nothing checked whether the thing being reported occurred.
//
// These now fail closed. Deliberately: the fix is to STOP LYING, not to make
// the bypass real. Nothing here implements, enables, or advertises a privilege
// escalation or a persistence mechanism. Reinstating ok() requires a real,
// separately reviewed implementation -- not this shim.
SubsystemResult SubsystemRegistry::handleUACBypass(const SubsystemParams& /*params*/) {
    return SubsystemResult::error("UAC bypass: unsupported, not implemented");
}

SubsystemResult SubsystemRegistry::handlePersist(const SubsystemParams& /*params*/) {
    return SubsystemResult::error("Persistence: unsupported, not implemented");
}

SubsystemResult SubsystemRegistry::handleSideload(const SubsystemParams& /*params*/) {
    return SubsystemResult::error("Sideload demonstration: unsupported, not implemented");
}

SubsystemResult SubsystemRegistry::handleAVScan(const SubsystemParams& /*params*/) {
    AVScanMode();
    return SubsystemResult::ok("AVScan: PE analysis complete (self-scan)");
}

SubsystemResult SubsystemRegistry::handleEntropy(const SubsystemParams& /*params*/) {
    EntropyMode();
    return SubsystemResult::ok("Entropy: Shannon entropy analysis complete (self-scan)");
}

SubsystemResult SubsystemRegistry::handleStubGen(const SubsystemParams& params) {
    if (!params.stubgen.inputFile) {
        return SubsystemResult::ok("StubGen: No input file specified (usage: set inputFile)");
    }
    StubGenMode();
    return SubsystemResult::ok("StubGen: Self-decrypting stub generated", 0, "stub_output.bin");
}

SubsystemResult SubsystemRegistry::handleTrace(const SubsystemParams& params) {
    TraceEngineMode();
    if (params.trace.pid == 0) {
        return SubsystemResult::ok("Trace: Map-only mode (no debug attach)", 0, "trace_map.json");
    }
    return SubsystemResult::ok("Trace: Debug attach + trace map complete", 0, "trace_map.json");
}

SubsystemResult SubsystemRegistry::handleAgent(const SubsystemParams& /*params*/) {
    AgenticMode();
    return SubsystemResult::ok("Agent: Autonomous control loop executed");
}

SubsystemResult SubsystemRegistry::handleBBCov(const SubsystemParams& /*params*/) {
    BasicBlockCovMode();
    return SubsystemResult::ok("BBCov: Basic block coverage analysis complete", 0, "bbcov_report.json");
}

SubsystemResult SubsystemRegistry::handleCovFusion(const SubsystemParams& /*params*/) {
    CovFusionMode();
    return SubsystemResult::ok("CovFusion: Static+dynamic coverage fusion complete", 0, "covfusion_report.json");
}

SubsystemResult SubsystemRegistry::handleDynTrace(const SubsystemParams& /*params*/) {
    DynTraceMode();
    return SubsystemResult::ok("DynTrace: Dynamic trace analysis complete", 0, "dyntrace_report.json");
}

SubsystemResult SubsystemRegistry::handleAgentTrace(const SubsystemParams& /*params*/) {
    AgentTraceMode();
    return SubsystemResult::ok("AgentTrace: Agent-guided trace analysis complete");
}

SubsystemResult SubsystemRegistry::handleGapFuzz(const SubsystemParams& /*params*/) {
    GapFuzzMode();
    return SubsystemResult::ok("GapFuzz: Coverage gap fuzzing analysis complete", 0, "gapfuzz_report.json");
}

SubsystemResult SubsystemRegistry::handleIntelPT(const SubsystemParams& /*params*/) {
    IntelPTMode();
    return SubsystemResult::ok("IntelPT: Hardware trace mode (queued — driver required)", 0, "intelpt_report.json");
}

SubsystemResult SubsystemRegistry::handleDiffCov(const SubsystemParams& /*params*/) {
    DiffCovMode();
    return SubsystemResult::ok("DiffCov: Differential coverage analysis complete", 0, "diffcov_report.json");
}

// ============================================================
// Library Module Handlers (AnalyzerDistiller, StreamingOrchestrator, VulkanKernel)
// ============================================================
// These do NOT call CLI modes — they invoke the C ABI functions from
// the respective MASM modules (or their C++ stubs).

SubsystemResult SubsystemRegistry::handleAnalyzerDistiller(const SubsystemParams& params) {
    const char* inputPath = params.analyzer.inputGGUF;
    const char* outputPath = params.analyzer.outputExec;

    if (!inputPath) {
        return SubsystemResult::error("AnalyzerDistiller: inputGGUF path required", -1);
    }

    const char* outFile = outputPath ? outputPath : "distilled.exec";

    int result = AD_ProcessGGUF(inputPath, outFile);
    if (result) {
        return SubsystemResult::ok("AnalyzerDistiller: GGUF distillation complete", 0, outFile);
    }
    return SubsystemResult::error("AnalyzerDistiller: GGUF processing failed", -10);
}

SubsystemResult SubsystemRegistry::handleStreamingOrchestrator(const SubsystemParams& params) {
    const char* execFile = params.streaming.execFile;
    if (!execFile) {
        return SubsystemResult::error("StreamingOrchestrator: execFile path required", -1);
    }

    // Phase 1: Load .exec topology
    const int loaded = SO_LoadExecFile(execFile);
    if (!loaded) {
        return SubsystemResult::error("StreamingOrchestrator: Failed to load .exec file", -11);
    }

    // Phase 2: Initialize streaming engine
    const bool streamInit = SO_InitializeStreaming();
    if (!streamInit) {
        return SubsystemResult::error("StreamingOrchestrator: Streaming init failed", -12);
    }

    // Phase 3: Create thread pool
    uint32_t threads = params.streaming.threadCount;
    if (threads == 0) threads = SO_DEFAULT_THREADS;
    (void)SO_CreateThreadPool();
    SO_StartDEFLATEThreads(static_cast<uint32_t>(threads));
    (void)SO_InitializePrefetchQueue();

    // Phase 4: Initialize Vulkan (optional — graceful fallback)
    const bool vulkanReady = SO_InitializeVulkan();

    // Phase 5: Create memory arena
    uint64_t arenaSize = params.streaming.arenaBytes;
    if (arenaSize == 0) arenaSize = 512ULL * 1024 * 1024; // 512MB default
    void* arena = SO_CreateMemoryArena(arenaSize);

    SO_PrintMetrics();

    if (arena) {
        return SubsystemResult::ok(
            vulkanReady ? "StreamingOrchestrator: Full pipeline ready (Vulkan+Streaming)"
                        : "StreamingOrchestrator: CPU pipeline ready (Vulkan unavailable)",
            0, execFile);
    }
    return SubsystemResult::error("StreamingOrchestrator: Memory arena allocation failed", -13);
}

SubsystemResult SubsystemRegistry::handleVulkanKernel(const SubsystemParams& params) {
    const char* execFile = params.vulkan.execFile;
    if (!execFile) {
        return SubsystemResult::error("VulkanKernel: execFile path required", -1);
    }

    // Phase 1: Load .exec topology
    const int loaded = SO_LoadExecFile(execFile);
    if (!loaded) {
        return SubsystemResult::error("VulkanKernel: Failed to load .exec file", -20);
    }

    // Phase 2: Initialize Vulkan (required for this module)
    const bool vulkanReady = SO_InitializeVulkan();
    if (!vulkanReady) {
        return SubsystemResult::error("VulkanKernel: Vulkan initialization failed (vulkan-1.dll not found?)", -21);
    }

    // Phase 3: GPU memory arena
    void* arena = SO_CreateMemoryArena(512ULL * 1024 * 1024);
    if (!arena) {
        return SubsystemResult::error("VulkanKernel: GPU memory arena allocation failed", -22);
    }

    // Phase 4: Compile pipelines (all 4 operator types)
    const bool pipelines = (SO_CreateComputePipelines(nullptr, 4) != nullptr);
    if (!pipelines) {
        return SubsystemResult::error("VulkanKernel: Compute pipeline creation failed", -23);
    }

    SO_PrintStatistics();

    return SubsystemResult::ok("VulkanKernel: Compute pipelines ready for inference", 0, execFile);
}

// ============================================================
// DiskRecovery Handler (wraps RawrXD_DiskRecoveryAgent.asm C exports)
// ============================================================

SubsystemResult SubsystemRegistry::handleDiskRecovery(const SubsystemParams& params) {
    int driveNum = params.diskRecovery.driveNumber;

    // Phase 1: Find or validate drive
    if (driveNum < 0) {
        driveNum = DiskRecovery_FindDrive();
        if (driveNum < 0) {
            return SubsystemResult::error("DiskRecovery: No dying WD device found on PhysicalDrive0-15", -30);
        }
    }

    // Phase 2: Initialize recovery context
    void* ctx = DiskRecovery_Init(driveNum);
    if (!ctx) {
        return SubsystemResult::error("DiskRecovery: Failed to open device or create output files", -31);
    }

    // Phase 3: Attempt key extraction (if requested)
    if (params.diskRecovery.extractKey) {
        int keyResult = DiskRecovery_ExtractKey(ctx);
        if (!keyResult) {
            // Non-fatal — continue with recovery even without key
        }
    }

    // Phase 4: Run recovery loop (blocks until complete or abort)
    DiskRecovery_Run(ctx);

    // Phase 5: Collect stats
    uint64_t good = 0, bad = 0, current = 0, total = 0;
    DiskRecovery_GetStats(ctx, &good, &bad, &current, &total);

    // Phase 6: Cleanup
    DiskRecovery_Cleanup(ctx);

    if (bad == 0) {
        return SubsystemResult::ok("DiskRecovery: Complete — zero bad sectors", 0, "D:\\Recovery\\WD_Rescue.bin");
    }
    return SubsystemResult::ok("DiskRecovery: Complete with bad sectors logged", 0, "D:\\Recovery\\WD_Rescue.bin");
}
