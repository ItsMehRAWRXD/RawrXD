#pragma once

#ifndef RAWRXD_CIRCULAR_BEACON_SYSTEM_H
#define RAWRXD_CIRCULAR_BEACON_SYSTEM_H

// ============================================================================
// circular_beacon_system.h — Circular Beacon Interconnect
// Architecture: C++20, Win32, no Qt, no exceptions
// Declares BeaconHub singleton, PanelBeaconBridge, and extern "C" bridges.
// ============================================================================

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace RawrXD {

// ============================================================================
// BeaconKind — Identity of every registered beacon (subsystem or panel)
// ============================================================================

enum class BeaconKind : uint32_t {
    Unknown = 0,

    // Core Subsystems
    AgenticEngine      = 0x0001,
    HotpatchManager    = 0x0002,
    PlanExecutor       = 0x0003,
    AutonomyManager    = 0x0004,
    LLMRouter          = 0x0005,
    EncryptionEngine   = 0x0006,
    IDECore            = 0x0007,
    InferenceEngine    = 0x0008,
    FeatureRegistry    = 0x0009,
    CommandDispatch    = 0x000A,
    ToolRegistry       = 0x000B,
    SubAgentManager    = 0x000C,
    SwarmCoordinator   = 0x000D,
    KnowledgeGraph     = 0x000E,
    DebugEngine        = 0x000F,
    LSPServer          = 0x0010,
    VulkanCompute      = 0x0011,
    FlightRecorder     = 0x0012,
    CrashContainment   = 0x0013,
    TelemetryCore      = 0x0014,
    MCPServer          = 0x0015,
    SessionManager     = 0x0016,
    BackendSwitcher    = 0x0017,
    ProxyHotpatcher    = 0x0018,
    SelfRepairAgent    = 0x0019,
    VoiceEngine        = 0x001A,
    StaticAnalysis     = 0x001B,
    SemanticIntel      = 0x001C,
    GitIntegration     = 0x001D,

    // GUI Panels
    PanelChat           = 0x1001,
    PanelAgent          = 0x1002,
    PanelHotpatch       = 0x1003,
    PanelHotpatchCtrl   = 0x1004,
    PanelSwarm          = 0x1005,
    PanelDualAgent      = 0x1006,
    PanelCrucible       = 0x1007,
    PanelTranscendence  = 0x1008,
    PanelPipeline       = 0x1009,
    PanelSemantic       = 0x100A,
    PanelStaticAnalysis = 0x100B,
    PanelTelemetry      = 0x100C,
    PanelVoiceChat      = 0x100D,
    PanelNetwork        = 0x100E,
    PanelPowerShell     = 0x100F,
    PanelGit            = 0x1010,
    PanelFailureIntel   = 0x1011,
    PanelAgentHistory   = 0x1012,
    PanelDebugger       = 0x1013,
    PanelDecompiler     = 0x1014,
    PanelAudit          = 0x1015,
    PanelGauntlet       = 0x1016,
    PanelMarketplace    = 0x1017,
    PanelTestExplorer   = 0x1018,
    PanelGameEngine     = 0x1019,
    PanelCopilotGap     = 0x101A,
    PanelProvableAgent  = 0x101B,
    PanelAIReverseEng   = 0x101C,
    PanelAirgapped      = 0x101D,
    PanelNativeDebug    = 0x101E,
    PanelShortcutEditor = 0x101F,
    PanelColorPicker    = 0x1020,
    PanelPlanDialog     = 0x1021,
    PanelOutline        = 0x1022,
    PanelReference      = 0x1023,
    PanelBreadcrumbs    = 0x1024,
    PanelMCP            = 0x1025,
    PanelInstructions   = 0x1026,
    PanelCursorParity   = 0x1027,
    PanelFlagship       = 0x1028,

    // Language/Domain
    BeaconJava         = 0x2001,
    BeaconPython       = 0x2002,
    BeaconMASM         = 0x2003,
    BeaconRust         = 0x2004,
    BeaconTypeScript   = 0x2005,
    BeaconCSharp       = 0x2006,
    BeaconGo           = 0x2007,
    BeaconEncryption   = 0x2008,
    BeaconCompression  = 0x2009,
    BeaconReverseEng   = 0x200A,
    BeaconSecurity     = 0x200B,
    BeaconCustom       = 0x200C,
};

// ============================================================================
// BeaconDirection — Message routing direction
// ============================================================================

enum class BeaconDirection : uint32_t {
    Forward,
    Reverse,
    Bilateral,
    Middle,
    Circular,
};

// ============================================================================
// BeaconMessage — In-flight message between beacons
// ============================================================================

struct BeaconMessage {
    static constexpr uint32_t FLAG_FIRE_AND_FORGET = 0x00000001u;

    uint32_t   messageId  = 0;
    BeaconKind sourceKind = BeaconKind::Unknown;
    BeaconKind targetKind = BeaconKind::Unknown;
    BeaconDirection direction = BeaconDirection::Forward;
    const char* verb      = nullptr;
    const char* payload   = nullptr;
    size_t     payloadLen = 0;
    void*      userData   = nullptr;
    uint32_t   flags      = 0;
};

// ============================================================================
// BeaconResponse — Reply from a beacon handler
// ============================================================================

struct BeaconResponse {
    bool          handled   = false;
    int32_t       statusCode = -1;
    std::string   result;
    BeaconKind    responderKind = BeaconKind::Unknown;
};

// ============================================================================
// BeaconHandler — Handler function signature
// ============================================================================

using BeaconHandler = BeaconResponse (*)(const BeaconMessage&);

// ============================================================================
// BeaconEntry — Registered beacon record
// ============================================================================

struct BeaconEntry {
    BeaconKind     kind          = BeaconKind::Unknown;
    std::string    name;
    void*          instance      = nullptr;
    BeaconHandler  handler       = nullptr;
    bool           active        = false;
    uint32_t       msgSentCount  = 0;
    uint32_t       msgRecvCount  = 0;
    uint64_t       registeredAt  = 0;
};

// ============================================================================
// BeaconHub — Singleton circular beacon interconnect
// ============================================================================

class BeaconHub {
public:
    static BeaconHub& instance();

    // ── Registration ───────────────────────────────────────────────────────
    bool registerBeacon(BeaconKind kind, const char* name, void* instance,
                        BeaconHandler handler);
    bool unregisterBeacon(BeaconKind kind);
    bool isRegistered(BeaconKind kind) const;
    void setActive(BeaconKind kind, bool active);
    void* getBeaconRaw(BeaconKind kind) const;
    const char* getBeaconName(BeaconKind kind) const;

    // ── Message Dispatch ──────────────────────────────────────────────────
    BeaconResponse send(BeaconKind from, BeaconKind to, const char* verb,
                        const char* payload, size_t payloadLen,
                        uint32_t flags = 0);
    std::vector<BeaconResponse> broadcast(BeaconKind from, const char* verb,
                                          const char* payload, size_t payloadLen);
    std::vector<BeaconResponse> sendDirectional(BeaconKind from, const char* verb,
                                                 BeaconDirection dir,
                                                 const char* payload, size_t payloadLen);

    // ── Enumeration ───────────────────────────────────────────────────────
    std::vector<BeaconKind> getActiveBeacons() const;
    std::vector<BeaconKind> getBeaconsByPrefix(uint32_t kindPrefix) const;
    size_t getBeaconCount() const;

    struct HubStats {
        size_t totalBeacons      = 0;
        size_t activeBeacons     = 0;
        size_t totalBroadcasts   = 0;
        uint64_t totalMessagesSent   = 0;
        uint64_t totalMessagesReceived = 0;
    };
    HubStats getStats() const;

    void walkRing(BeaconKind start,
                  std::function<bool(const BeaconEntry&)> visitor) const;

    // ── Verb Routing ─────────────────────────────────────────────────────
    void registerVerb(const char* verb, BeaconKind handler);
    BeaconKind resolveVerb(const char* verb) const;

private:
    BeaconHub() = default;
    ~BeaconHub() = default;
    BeaconHub(const BeaconHub&) = delete;
    BeaconHub& operator=(const BeaconHub&) = delete;

    mutable std::mutex m_mutex;
    std::map<uint32_t, BeaconEntry> m_beaconMap;
    std::vector<BeaconKind> m_ringOrder;
    std::map<std::string, BeaconKind> m_verbRoutes;
    std::atomic<uint32_t> m_nextMsgId{0};
    uint64_t m_totalBroadcasts = 0;
};

// ============================================================================
// PanelBeaconBridge — Bridge from a panel instance to BeaconHub
// ============================================================================

class PanelBeaconBridge {
public:
    ~PanelBeaconBridge();

    bool init(BeaconKind kind, const char* name, void* panelInstance,
              BeaconHandler handler);
    void shutdown();

    BeaconResponse sendTo(BeaconKind target, const char* verb,
                          const char* payload, size_t len);
    std::vector<BeaconResponse> broadcast(const char* verb,
                                          const char* payload, size_t len);
    std::vector<BeaconResponse> sendDirectional(const char* verb,
                                                 BeaconDirection dir,
                                                 const char* payload, size_t len);

private:
    BeaconKind m_kind = BeaconKind::Unknown;
    bool m_initialized = false;
};

// ============================================================================
// Extern "C" bridges — MASM / cross-module dispatch
// ============================================================================

#ifdef __cplusplus
extern "C" {
#endif

int rawrxd_beacon_register(uint32_t kind, const char* name, void* instance);
int rawrxd_beacon_unregister(uint32_t kind);
void* rawrxd_beacon_get(uint32_t kind);
int rawrxd_beacon_send(uint32_t from, uint32_t to, const char* verb,
                       const char* payload, size_t payloadLen);
int rawrxd_beacon_broadcast(uint32_t from, const char* verb,
                            const char* payload, size_t payloadLen);
int rawrxd_beacon_count();

#ifdef __cplusplus
}
#endif

} // namespace RawrXD

#endif // RAWRXD_CIRCULAR_BEACON_SYSTEM_H
