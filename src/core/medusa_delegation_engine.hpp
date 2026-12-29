#pragma once

#include <cstdint>
#include <cstddef>
#include <atomic>
#include <array>
#include <string>
#include <string_view>
#include <vector>
#include <functional>

namespace RawrXD::Medusa {

// ============================================================================
// 1. 7-Director Cognitive Taxonomy & Emotional-State Telemetry
// ============================================================================

enum class DirectorId : uint8_t {
    Architect  = 0, // Structural synthesis, system topology, ABI design
    Sentinel   = 1, // Fault isolation, TDR/anomaly guard, memory invariants
    Catalyst   = 2, // Rapid execution, speculative dispatch, hotpath optimization
    Oracle     = 3, // Deep context retrieval, KV cache & Bloom routing
    Arbiter    = 4, // Collision resolution, priority arbitration, resource budgeting
    Artisan    = 5, // Code generation, AST/MASM emission, refactoring
    Auditor    = 6, // Post-execution verification, determinism & telemetry audit
    Count      = 7
};

constexpr size_t kDirectorCount = static_cast<size_t>(DirectorId::Count);

struct EmotionalTelemetry {
    float urgency       = 0.0f; // [0.0, 1.0] Time-critical pressure
    float frustration   = 0.0f; // [0.0, 1.0] Repeated failure / bottleneck friction
    float curiosity     = 0.0f; // [0.0, 1.0] Exploratory / generative breadth
    float confidence    = 1.0f; // [0.0, 1.0] Determinism & verification certainty
    float cognitiveLoad = 0.0f; // [0.0, 1.0] Context window & hardware saturation
};

// ============================================================================
// 2. NICE Protocol Wire Framing (Network/Node Inter-Director Cognitive Exchange)
// ============================================================================

constexpr uint32_t kNiceMagic   = 0x4E494345; // "NICE"
constexpr uint16_t kNiceVersion = 0x0100;

enum class NiceOpCode : uint16_t {
    TaskDispatch      = 0x0001,
    DirectorHandoff   = 0x0002,
    CollisionAlert    = 0x0003,
    KvRouteProbe      = 0x0004,
    VmSandboxExec     = 0x0005,
    TelemetrySync     = 0x0006,
    QuorumAck         = 0x0007
};

#pragma pack(push, 1)
struct NicePacketHeader {
    uint32_t   magic;
    uint16_t   version;
    NiceOpCode opCode;
    uint64_t   taskId;
    uint64_t   kvHash64;
    DirectorId sourceDirector;
    DirectorId targetDirector;
    uint8_t    priority;       // 0 (lowest) .. 255 (critical)
    uint8_t    flags;          // Bit 0: VM_SANDBOX_REQ, Bit 1: COLLISION_OVERRIDE
    uint32_t   payloadBytes;
    uint32_t   crc32;
};
#pragma pack(pop)

static_assert(sizeof(NicePacketHeader) == 36, "NicePacketHeader must be exactly 36 bytes");

enum NiceFlags : uint8_t {
    kNiceFlagNone              = 0x00,
    kNiceFlagVmSandboxRequired = 0x01,
    kNiceFlagCollisionOverride = 0x02,
    kNiceFlagZeroCopyKv        = 0x04
};

// ============================================================================
// 3. Lock-Free 64KB Split-Block Bloom Filter for KV Cache & Director Affinity
// ============================================================================

class KvBloomRouter {
public:
    static constexpr size_t kBitCount  = 524288; // 64 KiB bit array (L1/L2 cache resident)
    static constexpr size_t kWordCount = kBitCount / 64;
    static constexpr uint32_t kHashSeeds = 5;

    KvBloomRouter() noexcept;

    void Clear() noexcept;
    void Insert(uint64_t keyHash, DirectorId owner) noexcept;
    [[nodiscard]] bool MayContain(uint64_t keyHash) const noexcept;
    [[nodiscard]] DirectorId ProbeAffinity(uint64_t keyHash, bool& hit) const noexcept;

    static [[nodiscard]] uint64_t HashKey(std::string_view key) noexcept;

private:
    alignas(64) std::array<std::atomic<uint64_t>, kWordCount> bits_{};
    alignas(64) std::array<std::atomic<uint8_t>, 4096>        affinitySlot_{};
};

// ============================================================================
// 4. VM-Wrapped Sandbox Execution Descriptor & Result
// ============================================================================

struct VmSandboxConfig {
    uint64_t memoryQuotaBytes   = 64ULL * 1024ULL * 1024ULL; // 64 MiB default ceiling
    uint32_t timeoutMs          = 2500;                      // 2.5s execution watchdog
    bool     strictWxProtection = true;                      // Enforce W^X page transitions
    bool     isolateJobObject   = true;                      // Bind to restricted Win32 Job Object
};

struct VmExecutionResult {
    bool        success          = false;
    bool        timedOut         = false;
    bool        faultTrapped     = false;
    uint32_t    exceptionCode    = 0;
    uint64_t    elapsedMicros    = 0;
    uint64_t    peakWorkingSet   = 0;
    std::string outputPayload;
    std::string diagnostic;
};

using DirectorTaskCallback = std::function<bool(
    const NicePacketHeader& header,
    std::string_view payload,
    std::string& outResponse
)>;

// ============================================================================
// 5. Medusa Delegation Engine Core
// ============================================================================

struct MedusaTaskRequest {
    uint64_t           taskId       = 0;
    std::string        kvKey;
    std::string        payload;
    EmotionalTelemetry emotion;
    uint8_t            basePriority = 128;
    bool               requireVm    = false;
};

struct MedusaDecision {
    DirectorId        selectedDirector = DirectorId::Architect;
    DirectorId        secondaryDirector = DirectorId::Auditor;
    bool              collisionDetected = false;
    bool              kvCacheHit        = false;
    float             routingScore      = 0.0f;
    NicePacketHeader  packet{};
    VmExecutionResult execResult;
};

struct DirectorMetrics {
    std::atomic<uint64_t> tasksAssigned{0};
    std::atomic<uint64_t> collisionsWon{0};
    std::atomic<uint64_t> collisionsYielded{0};
    std::atomic<uint64_t> vmFaultsTrapped{0};
    std::atomic<uint64_t> totalMicros{0};
};

class MedusaDelegationEngine {
public:
    MedusaDelegationEngine();
    ~MedusaDelegationEngine();

    MedusaDelegationEngine(const MedusaDelegationEngine&) = delete;
    MedusaDelegationEngine& operator=(const MedusaDelegationEngine&) = delete;

    // Lifecycle & MOTD Trigger State
    bool ActivateMedusaMode(std::string_view triggerToken) noexcept;
    void DeactivateMedusaMode() noexcept;
    [[nodiscard]] bool IsActive() const noexcept;

    // Register execution handlers per director
    void RegisterDirectorHandler(DirectorId director, DirectorTaskCallback handler);
    void SetVmSandboxConfig(const VmSandboxConfig& config) noexcept;

    // Primary Cognitive Routing & Execution Entrypoint
    [[nodiscard]] MedusaDecision DispatchTask(const MedusaTaskRequest& request);

    // Raw NICE packet ingestion (for external bridges / IPC)
    [[nodiscard]] bool VerifyNicePacket(const NicePacketHeader& header, std::string_view payload) const noexcept;
    [[nodiscard]] NicePacketHeader BuildNicePacket(
        NiceOpCode op,
        uint64_t taskId,
        uint64_t kvHash64,
        DirectorId src,
        DirectorId dst,
        uint8_t priority,
        uint8_t flags,
        std::string_view payload
    ) const noexcept;

    // Telemetry & Diagnostics
    [[nodiscard]] const DirectorMetrics& GetMetrics(DirectorId director) const noexcept;
    void ResetBloomRouter() noexcept;

    static [[nodiscard]] const char* DirectorName(DirectorId id) noexcept;
    static [[nodiscard]] uint32_t ComputeCrc32(const void* data, size_t len) noexcept;

private:
    struct ScoredDirector {
        DirectorId id;
        float      score;
    };

    [[nodiscard]] std::array<ScoredDirector, kDirectorCount> ScoreDirectors(
        const MedusaTaskRequest& req,
        uint64_t kvHash,
        bool kvHit,
        DirectorId kvOwner
    ) const noexcept;

    [[nodiscard]] DirectorId ResolveCollision(
        const ScoredDirector& first,
        const ScoredDirector& second,
        const EmotionalTelemetry& emotion,
        bool& outCollisionOccurred
    ) noexcept;

    [[nodiscard]] VmExecutionResult ExecuteInVmSandbox(
        const NicePacketHeader& header,
        std::string_view payload,
        const DirectorTaskCallback& handler
    );

    std::atomic<bool> active_{false};
    std::atomic<uint64_t> sequenceCounter_{1};
    VmSandboxConfig vmConfig_{};
    KvBloomRouter bloomRouter_{};

    std::array<DirectorTaskCallback, kDirectorCount> handlers_{};
    std::array<DirectorMetrics, kDirectorCount>      metrics_{};
};

} // namespace RawrXD::Medusa
