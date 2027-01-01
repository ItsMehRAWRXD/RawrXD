#pragma once

// Class forward (must precede AgenticBridge / Autonomy / LoopBridge includes).
#ifndef RAWRXD_WIN32IDE_CLASS_FWD
#define RAWRXD_WIN32IDE_CLASS_FWD
class Win32IDE;
#endif
class Win32IDE_AgentExecutor;

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WINSOCKAPI_
#define _WINSOCKAPI_
#endif
#include <winsock2.h>
#include <windows.h>
#include <richedit.h>
#include "Win32IDE_Types.h"
#include "Win32IDE_TextFormat.h"
#include "Win32IDE_LanguagePlugin.h"

// Forward declarations for peek overlay (definition in Win32IDE_PeekOverlay.cpp)
class PeekOverlayWindow;
struct PeekOverlayWindowDeleter {
    void operator()(PeekOverlayWindow*) noexcept;
};
#include "AnnotationOverlay.h"
namespace RawrXD { namespace LSPServer { class RawrXDLSPServer; } }
#include <algorithm>
#include <array>

// ---------------------------------------------------------------------------
// Document tab strip (VS Code style). IDC_DOC_TABS identifies the control in
// WM_COMMAND/WM_NOTIFY; DOC_TAB_HEIGHT is the tab bar height used by the window
// layout so the editor is positioned below it. Declared here because both the
// lifecycle TU (which owns the WindowProc) and the main TU create/reference it.
// ---------------------------------------------------------------------------
#ifndef IDC_DOC_TABS
#define IDC_DOC_TABS 1030
#endif
// Pointer-free tab activate for external harness (T08 buffer sync).
#ifndef kRawrxdActivateDocTab
#define kRawrxdActivateDocTab (WM_APP + 111)
#endif
#ifndef DOC_TAB_HEIGHT
#define DOC_TAB_HEIGHT 26
#endif
#ifndef IDC_GENESIS_SRC_OPEN
#define IDC_GENESIS_SRC_OPEN 1227
#define IDC_GENESIS_SRC_INSERT 1228
#define IDC_GENESIS_SRC_REPLACE 1229
#define IDC_GENESIS_SRC_CREATE 1230
#define IDC_GENESIS_SRC_DIFF 1231
#define IDC_GENESIS_SRC_COMPILE 1232
#define IDC_GENESIS_SRC_COMBO 1233
#endif

#ifndef IDC_TERMTAB_BAR
#define IDC_TERMTAB_BAR 9300
#define IDC_TERMTAB_ADD_BTN 9301
#define IDC_TERMTAB_PROFILE 9302
#define IDC_TERMTAB_FIRST 9310
#endif

// Docked Terminal panel child controls. These MUST stay unique across the
// whole IDE: WM_COMMAND handlers dispatch on the numeric id, and several
// translation units #define their own local ids. 1315/1316 collided with
// IDC_DEBUGGER_BREAKPOINTS / IDC_DEBUGGER_WATCH in Win32IDE.cpp, so a
// BN_CLICKED from the debugger reached the terminal Execute handler.
// 10930/10931 sit clear of IDC_SEARCH_* (10901-10911) and IDC_TASK_* (11640+).
#ifndef IDC_PANEL_TERMINAL_INPUT
#define IDC_PANEL_TERMINAL_INPUT 10930
#endif
#ifndef IDC_PANEL_TERMINAL_EXECUTE
#define IDC_PANEL_TERMINAL_EXECUTE 10931
#endif
#ifndef IDM_LSP_SERVER_START
#define IDM_LSP_SERVER_START            9200
#define IDM_LSP_SERVER_STOP             9201
#define IDM_LSP_SERVER_STATUS           9202
#define IDM_LSP_SERVER_REINDEX          9203
#define IDM_LSP_SERVER_STATS            9204
#define IDM_LSP_SERVER_PUBLISH_DIAG     9205
#define IDM_LSP_SERVER_CONFIG           9206
#define IDM_LSP_SERVER_EXPORT_SYMBOLS   9207
#define IDM_LSP_SERVER_LAUNCH_STDIO     9208
#endif

// Activity-bar IDs are shared by the VS Code-style UI implementation and the
// lifecycle command router.  Keep them in the common header so the live
// startup path can route activity-bar clicks without relying on TU-local
// defines.
#ifndef IDC_ACTIVITY_BAR
#define IDC_ACTIVITY_BAR 1100
#endif
#ifndef IDC_ACTBAR_EXPLORER
#define IDC_ACTBAR_EXPLORER 1101
#endif
#ifndef IDC_ACTBAR_SEARCH
#define IDC_ACTBAR_SEARCH 1102
#endif
#ifndef IDC_ACTBAR_SCM
#define IDC_ACTBAR_SCM 1103
#endif
#ifndef IDC_ACTBAR_DEBUG
#define IDC_ACTBAR_DEBUG 1104
#endif
#ifndef IDC_ACTBAR_EXTENSIONS
#define IDC_ACTBAR_EXTENSIONS 1105
#endif
#ifndef IDC_ACTBAR_SETTINGS
#define IDC_ACTBAR_SETTINGS 1106
#endif
#ifndef IDC_ACTBAR_ACCOUNTS
#define IDC_ACTBAR_ACCOUNTS 1107
#endif
#ifndef IDC_TITLE_TEXT
#define IDC_TITLE_TEXT 1018
#endif
// Native WaitForDebugEvent backend posts snapshot* in lParam to UI thread.
#ifndef kRawrxdNativeDebugState
#define kRawrxdNativeDebugState (WM_APP + 620)
#endif

// Chat session tabs are created by Win32IDE.cpp but their TCN_SELCHANGE
// notification is owned by the lifecycle/window-procedure translation unit.
// Keep the control ID in the shared header so both translation units use the
// same routing contract.
#ifndef IDC_COPILOT_SEND_BTN
#define IDC_COPILOT_SEND_BTN 1204
#endif
#ifndef IDC_COPILOT_CLEAR_BTN
#define IDC_COPILOT_CLEAR_BTN 1205
#endif
#ifndef IDC_COPILOT_STOP_BTN
#define IDC_COPILOT_STOP_BTN 1210
#endif
#ifndef IDC_CHAT_SESSIONS
#define IDC_CHAT_SESSIONS 1208
#endif
#ifndef IDC_NEW_CHAT
#define IDC_NEW_CHAT 1209
#endif
#ifndef IDC_CLOSE_CHAT
#define IDC_CLOSE_CHAT 1214
#endif
#ifndef IDC_RESTORE_CHAT
#define IDC_RESTORE_CHAT 1215
#endif
#ifndef IDC_ROLLBACK_CHAT
#define IDC_ROLLBACK_CHAT 1216
#endif
#ifndef IDC_COPILOT_REASONING_SELECTOR
#define IDC_COPILOT_REASONING_SELECTOR 1217
#endif
#ifndef IDC_COPILOT_WEB_BROWSE
#define IDC_COPILOT_WEB_BROWSE 1218
#endif
#ifndef IDC_COPILOT_MAX_TOKENS_SELECTOR
#define IDC_COPILOT_MAX_TOKENS_SELECTOR 1219
#endif
#ifndef IDC_COPILOT_CONTEXT_SELECTOR
#define IDC_COPILOT_CONTEXT_SELECTOR 1220
#endif
#ifndef IDC_AGENT_STEP_STRIP
#define IDC_AGENT_STEP_STRIP 1225
#endif

// Undefine Windows macros that conflict with our code
#ifdef ERROR
#undef ERROR
#endif

#include <commctrl.h>
#include <shlobj.h>
#include <cstdint>
#include <string>
#include <vector>

struct GenesisGeneratedArtifact {
    std::string name;
    std::string language;
    std::string source;
};
std::vector<GenesisGeneratedArtifact> parseGenesisGeneratedArtifacts(const std::string& raw);
std::string formatGenesisGeneratedChat(const std::vector<GenesisGeneratedArtifact>& artifacts);
void publishGenesisGeneratedArtifacts(const std::vector<GenesisGeneratedArtifact>& artifacts);
std::vector<GenesisGeneratedArtifact> takePublishedGenesisGeneratedArtifacts();
#include <memory>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <thread>
#include <mutex>
#include <atomic>
#include <condition_variable>
#include <chrono>
#include <functional>
#include <sstream>
#include "nlohmann/json.hpp"
#include "IDELogger.h"
#include "IDEPlugin.h"

// ---------------------------------------------------------------------------
// Streaming log macro used by Minimap and other Tier-1 cosmetic TUs.
// Matches the LOG_INFO pattern but supports << streaming.
// ---------------------------------------------------------------------------
struct RawrXDLogStream {
    std::ostringstream ss;
    std::string tag;
    explicit RawrXDLogStream(const char* t) : tag(t ? t : "") {}
    RawrXDLogStream(RawrXDLogStream&& other) noexcept
        : ss(std::move(other.ss)), tag(std::move(other.tag)) {}
    RawrXDLogStream(const RawrXDLogStream&) = delete;
    RawrXDLogStream& operator=(const RawrXDLogStream&) = delete;
    template <typename T>
    RawrXDLogStream& operator<<(const T& value) {
        ss << value;
        return *this;
    }
    ~RawrXDLogStream() {
        if (ss.tellp() > 0) {
            const std::string msg = tag + ": " + ss.str();
            LOG_INFO(msg);
        } else {
            LOG_INFO(tag);
        }
    }
};
#ifndef RAWRXD_LOG_INFO
#define RAWRXD_LOG_INFO(tag) RawrXDLogStream(tag)
#endif
#ifndef RAWRXD_IDE_LABEL_BREADCRUMB_BAR
#define RAWRXD_IDE_LABEL_BREADCRUMB_BAR "RawrXD.BreadcrumbBar"
#endif
#ifndef RAWRXD_IDE_LABEL_MAIN_WINDOW
#define RAWRXD_IDE_LABEL_MAIN_WINDOW "RawrXD.MainWindow"
#endif

#include "Win32TerminalManager.h"
#include "TransparentRenderer.h"
#include "gguf_loader.h"
#include "streaming_gguf_loader.h"
#include "cpu_inference_engine.h"
#include "Win32IDE_AgenticBridge.h"
#include "Win32IDE_AgentExecutor.h"
#include "Win32IDE_Autonomy.h"
#include "Win32IDE_AgenticLoopBridge.h"
#include "agent_esp.hpp"
#include "Win32IDE_GhostText.h"
#include "Win32IDE_AgentStepTimeline.h"

// Forward declaration for Deep2Bridge
class Deep2Bridge;

namespace RawrXD {
namespace Agent {
class AgentSession;
class ToolCallBridge;
struct ToolCall;
struct ToolResultMessage;
}
}

namespace rawrxd {
class Win32NativeDebugBackend;
struct NativeDebugSnapshot;
}

// Global IDE instance pointer for menu handler routing
extern Win32IDE* g_ideInstance;

struct ChatModelEntry {
    enum class Source {
        LocalFile,
        Ollama,
        KiloFree
    };

    Source source = Source::LocalFile;
    std::string breadcrumb;
    std::string identifier;
};

// Discovery results are fenced to the UI request that created them.  The
// generation is carried with the owned payload so a queued WM_APP+106 from an
// older worker can never overwrite a newer model catalog.
struct ModelDiscoveryPayload {
    uint64_t generationID = 0;
    std::vector<ChatModelEntry> models;
    // The first payload replaces the old discovered catalog; later scoped
    // payloads merge into it so the fast Ollama catalog is never regressed
    // while local GGUF scanning finishes.
    bool mergeOnly = false;
};

enum class GhostTextMode { Disabled, AutoLocal, FollowChat, Independent };

// Ollama's native API currently exposes reasoning as a boolean on the
// /api/generate route.  These UI modes are deliberately client-side policies:
// Instant disables reasoning; the remaining levels enable it and reserve a
// bounded amount of the generation budget for the model's thinking stream.
// This keeps the control honest across Ollama versions instead of sending
// unsupported provider-specific strings such as "high" to /api/generate.
enum class ReasoningMode { Instant, Low, Medium, High, Max };

struct ChatSessionCheckpoint {
    std::string reason;
    ChatModelEntry model;
    ChatModelEntry ghostTextModel;
    GhostTextMode ghostTextMode = GhostTextMode::AutoLocal;
    ReasoningMode reasoningMode = ReasoningMode::Instant;
    bool allowCloudGhostText = false;
    bool webBrowsingEnabled = false;
    int maxTokens = 4096;
    int contextTokens = 65536;
    std::vector<std::pair<std::string, std::string>> history;
    std::string responseBuffer;
};

// A chat session owns its route, transcript, and bounded rollback history
// independently. The workspace/file snapshot system remains separate: chat
// rollback never writes or restores project files.
struct ChatSessionState {
    int id = 0;
    std::string title;
    std::string label;
    ChatModelEntry model;
    std::vector<std::pair<std::string, std::string>> history;
    std::string responseBuffer;
    bool running = false;
    ReasoningMode reasoningMode = ReasoningMode::Instant;
    bool webBrowsingEnabled = false;
    std::vector<ChatSessionCheckpoint> checkpoints;
    // Per-session agent step strip (thought / tool / powershell chips).
    std::vector<std::string> stepRows;
};

// Inference workers post owned updates to the UI thread instead of touching
// Win32 controls or chat-session containers directly.
struct CopilotChatUiUpdate {
    int sessionId = 0;
    uint64_t generation = 0;
    std::string response;
    bool complete = false;
};

inline constexpr UINT kRawrxdCopilotUiUpdate = WM_APP + 107;
inline constexpr UINT kRawrxdAIEditResult = WM_APP + 160;
struct AIEditResultUpdate { uint64_t request; std::string text; bool success; };

// Legacy AgenticBridge completion (isolated from AgenticLoop WM_APP+105).
inline constexpr UINT kRawrxdLegacyAgentComplete = WM_APP + 109;

// Dedicated PowerShell terminal callbacks originate on reader/monitor threads.
// Own the payload and marshal it through the main window before touching any
// RichEdit or status-bar control.
struct PowerShellUiUpdate {
    enum class Kind { Output, Error, Finished };
    Kind kind = Kind::Output;
    std::string text;
    COLORREF color = RGB(200, 200, 200);
    int exitCode = 0;
};

inline constexpr UINT kRawrxdPowerShellUiUpdate = WM_APP + 108;
// Cross-process panel command (harness/automation). COPYDATASTRUCT.dwData must match.
inline constexpr ULONG_PTR kRawrxdPowerShellCopyDataCmd = 0x5053434Dull; // 'PSCM'
// Cross-process chat input staging (Issue #49). Payload = UTF-8 text bytes.
inline constexpr ULONG_PTR kRawrxdChatInputCopyDataCmd = 0x4348494Eull; // 'CHIN'

inline void RawrxdProductAgentSessionDeleterNoop(void*) {}

namespace rawrxd {
namespace tools {
class Registry;
}
}

// Legacy terminal pane callbacks originate on Win32TerminalManager reader
// threads.  Own their payload and marshal it through the main window before
// touching the terminal or Problems controls.
struct TerminalUiUpdate {
    enum class Kind { Output, Error, Finished, OutputToPane };
    Kind kind = Kind::Output;
    int paneId = -1;
    std::string text;
    int exitCode = 0;
};

inline constexpr UINT kRawrxdTerminalUiUpdate = WM_APP + 110;

// Define LOG_FUNCTION macro if not already defined
#ifndef LOG_FUNCTION
#define LOG_FUNCTION() LOG_DEBUG(std::string("ENTER ") + __FUNCTION__)
#endif
#include "Win32TerminalManager.h"
#include "TransparentRenderer.h"
#include "gguf_loader.h"
#include "streaming_gguf_loader.h"

// Theme and customization structures
struct IDETheme {
    COLORREF backgroundColor;
    COLORREF textColor;
    COLORREF keywordColor;
    COLORREF commentColor;
    COLORREF stringColor;
    COLORREF numberColor;
    COLORREF operatorColor;
    COLORREF selectionColor;
    COLORREF lineNumberColor;
    COLORREF typeColor;
    COLORREF preprocessorColor;
    COLORREF functionColor;
    COLORREF accentColor;
    std::string fontName;
    int fontSize;
    bool darkMode;
};

// Types CodeSnippet, ModuleInfo, TerminalPane, GitStatus, GitFile,
// FileExplorerItem, Breakpoint, StackFrame, Variable, WatchItem are
// defined in Win32IDE_Types.h and included above.

namespace vscode { class VSCodeExtensionAPI; }

class Win32IDE
{
public:
    // Read-only access to the embedded Deep2 bridge (agentic routing).
    // Lazily create the bridge so callers that never opened a model through the
    // IDE menus (e.g. the agentic chat route) can still use native Deep2.
    Deep2Bridge* deep2Bridge() {
        if (!m_deep2Bridge) initializeDeep2Bridge();
        return m_deep2Bridge;
    }
    Deep2Bridge* existingDeep2Bridge() const { return m_deep2Bridge; }
    enum class OutputSeverity {
        Debug = 0,
        Info = 1,
        Warning = 2,
        Error = 3
    };

    // -----------------------------------------------------------------------
    // Shared editor model types. Declared at class scope (before first use)
    // because the editor/declaration sections below reference them.
    // -----------------------------------------------------------------------
    enum class TokenType {
        Default, Keyword, BuiltinType, String, Comment, Number, Preprocessor, Operator, Function, Bracket
    };
    struct SyntaxToken {
        int start = 0;
        int length = 0;
        TokenType type = TokenType::Default;
    };

    // Model Lab / Model Browser (Batch 5 M01)
    struct ModelInfo {
        std::string name;
        std::string path;
        std::string format;
        size_t size = 0;
    };

    // Quantization Selector (Batch 5 M02)
    enum class QuantizationType {
        Q4_K_M, Q5_K_M, Q8_0, Q4_0, Q5_0, Q6_K, Unknown
    };

    // GGUF Inspector (Batch 5 M06)
    struct GGUFInfo {
        std::string filename;
        std::string quantization;
        int tensorCount = 0;
        size_t fileSize = 0;
    };

    // Model Benchmarking (Batch 5 M05)
    struct BenchmarkResult {
        std::string modelName;
        double tokensPerSecond = 0.0;
        double memoryMB = 0.0;
    };

    // VRAM Bridge (Batch 5 M04)
    struct VRAMInfo {
        double totalMB = 0.0;
        double availableMB = 0.0;
        double usedMB = 0.0;
    };

    struct BreadcrumbItem {
        std::string name;
        std::string path;
        std::string label;       // display text (filename / symbol)
        std::string symbolKind;  // "file" | "class" | "method" | ...
        int line = 0;
        int column = 0;
    };

    // Symbol kind constants (LSP-compatible) used by OutlinePanel and symbol index
    enum SymbolKind {
        SK_File = 1,
        SK_Module = 2,
        SK_Namespace = 3,
        SK_Package = 4,
        SK_Class = 5,
        SK_Method = 6,
        SK_Property = 7,
        SK_Field = 8,
        SK_Constructor = 9,
        SK_Enum = 10,
        SK_Interface = 11,
        SK_Function = 12,
        SK_Variable = 13,
        SK_Constant = 14,
        SK_String = 15,
        SK_Number = 16,
        SK_Boolean = 17,
        SK_Array = 18,
        SK_Object = 19,
        SK_Key = 20,
        SK_Null = 21,
        SK_EnumMember = 22,
        SK_Struct = 23,
        SK_Event = 24,
        SK_Operator = 25,
        SK_TypeParameter = 26
    };

    struct WorkspaceSymbol {
        std::string name;
        std::string kind;
        std::string filePath;
        int line = 0;
        int column = 0;
    };
    struct OutlineSymbol {
        std::string name;
        int kind = 0;              // LSP SymbolKind integer
        std::string detail;
        int line = 0;
        int column = 0;
        int endLine = 0;
        bool expanded = true;
        std::vector<OutlineSymbol> children;
    };

    enum class SyntaxLanguage {
        None = 0, Cpp, Python, JavaScript, PowerShell, JSON, Markdown, Assembly, Unknown
    };

    // Editor surface lines currently visible in the scrolled viewport.
    struct VisibleLineRange {
        int firstLine = 0;
        int lastLine = 0;
        int lineCount = 0;
        int lineHeight = 16;
    };

    Win32IDE(HINSTANCE hInstance);
    ~Win32IDE();

    bool createWindow();
    void showWindow();
    int runMessageLoop();
    bool loadModelForInference(const std::string& filepath);

    HBRUSH panelThemeBackgroundBrush();
    LRESULT panelThemeControlColor(UINT message, WPARAM wParam, LPARAM lParam);

    // Test agent access
    HWND getMainWindow() const { return m_hwndMain; }
    void runNativeCodexPrompt(const std::string& prompt);
    // Returns a non-blocking, idempotent cancel handle for the dispatched
    // GhostText request. An empty handle means no transport was started.
    NativeGhostTextController::RequestCancel requestNativeGhostText(
        const std::string& prompt,
        NativeGhostTextController::RequestCallback callback);
    void appendNativeDebugOutput(const std::string& text, bool error = false);
    bool openDocumentPath(const std::string& path);
    void openFile();
    void openFile(const std::string& filePath);
    // Argv/fixture open must wait until finishSession loadEditorSession completes;
    // early openDocumentPath is overwritten by sticky session (broken_multi drift).
    void queueInitialDocumentPath(const std::string& path);
    bool flushPendingInitialDocument();

    // Agentic Framework
    std::unique_ptr<AgenticBridge> m_agenticBridge;
    void initializeAgenticBridge();
    void onAgentStartLoop();
    void onAgentExecuteCommand();
    void onAgentConfigureModel();
    void onAgentViewTools();
    void onAgentViewStatus();
    void onAgentStop();

    // Native Computer Use (RAWRXD_HAS_COMPUTER_USE)
    void ensureComputerUseReady();
    void cancelComputerUse();
    std::vector<std::string> listComputerUseTools() const;
    bool isAgentModeActive() const;
    void setAgentModeActive(bool active);
    rawrxd::tools::Registry* agentToolsRegistry();
    RawrXD::Agent::ToolCallBridge* agentToolCallBridge();
    bool ensureAgentToolSsotReady();
    // Single IDE DispatchTool choke point (ToolCallBridge SSOT).
    RawrXD::Agent::ToolResultMessage dispatchAgentTool(const RawrXD::Agent::ToolCall& call);
    bool m_computerUseToolsRegistered = false;
    void* m_computerUseRegistry = nullptr; // bound to session registry (not orphan-only)
    // Session-owned tools registry + ToolCallBridge (lifetime = IDE session).
    std::unique_ptr<void, void(*)(void*)> m_agentToolsRegistry{
        nullptr, &RawrxdProductAgentSessionDeleterNoop};
    std::unique_ptr<void, void(*)(void*)> m_agentToolCallBridge{
        nullptr, &RawrxdProductAgentSessionDeleterNoop};
    bool m_agentModeActive = false;

    // Deep2 Inference Bridge (GPU-accelerated)
    Deep2Bridge* m_deep2Bridge = nullptr;
    void initializeDeep2Bridge();
    void onDeep2LoadModel();
    void onDeep2Generate();
    void onDeep2Cancel();
    void onDeep2ModelInfo();
    void onDeep2Configure();

    // Agentic Loop Bridge � NON-OWNING. Owned by AgenticBridge (gap 8 SSOT).
    // Observers may call through this pointer; construction/destruction is
    // exclusively AgenticBridge::EnsureLoopTransport / ~AgenticBridge.
    AgenticLoopBridge* m_agenticLoopBridge = nullptr;
    // Product executor entry (never always-true stub).
    std::unique_ptr<Win32IDE_AgentExecutor> m_agentExecutor;
    // Chat session receiving the canonical CLI agent's streamed stdout/stderr.
    // Keeping the origin session explicit prevents a later chat-tab switch
    // from attaching agent output to the wrong conversation.
    int m_agenticChatSessionId = 0;
    // Product AgentSession (rawrxd_agentic_backend) � opaque holder; typed in .cpp.
    // H01: must be linked + constructed on Native-Ext path (not CLI-only).
    std::unique_ptr<void, void(*)(void*)> m_productAgentSession{
        nullptr, &RawrxdProductAgentSessionDeleterNoop};
    uint64_t m_productAgentSessionId = 0;
    // TaskLedger SSOT: PersistentTaskBacklog (opaque; typed in AgentCommands.cpp).
    std::unique_ptr<void, void(*)(void*)> m_productTaskBacklog{
        nullptr, &RawrxdProductAgentSessionDeleterNoop};
    std::string m_productTaskId;
    bool m_productTaskResumed = false;
    void initializeAgenticLoopBridge();
    void onAgenticLoopRunTask();
    void onAgenticLoopCancel();
    void onAgenticLoopStatus();
    bool stageCopilotChatInputUtf8(const std::string& utf8);
    // Native --chat-smoke: local Ollama send/cancel/recover + editor save probe.
    void beginChatSmoke(const char* receiptPath);

    // A5 native --agent-e2e-test: drive the real agent-panel submission path in
    // an isolated workspace and write an execution receipt, then ExitProcess.
    void beginAgentE2ETest(const char* receiptPath);
    void tickChatSmoke();
    bool ensureProductAgentSession(const std::string& modelIdentity,
                                   const std::string& workspaceRoot,
                                   const std::string& task);
    bool ensureProductTaskLedger(const std::string& workspaceRoot,
                                 const std::string& task,
                                 const std::string& modelIdentity);

    // Autonomy Framework Controls
    std::unique_ptr<AutonomyManager> m_autonomyManager; // high-level autonomous orchestrator
    void onAutonomyStart();
    void onAutonomyStop();
    void onAutonomyToggle();
    void onAutonomySetGoal();
    void onAutonomyViewStatus();
    void onAutonomyViewMemory();

    // Comprehensive Logging System
    void initializeLogging();
    void shutdownLogging();
    void logMessage(const std::string& category, const std::string& message);
    void logFunction(const std::string& functionName);
    void logError(const std::string& functionName, const std::string& error);
    void logWarning(const std::string& functionName, const std::string& warning);
    void logInfo(const std::string& message);
    void logWindowCreate(const std::string& windowName, HWND hwnd);
    void logWindowDestroy(const std::string& windowName, HWND hwnd);
    void logFileOperation(const std::string& operation, const std::string& filePath, bool success);
    void logUIEvent(const std::string& event, const std::string& details);

    // ---- tip_ext_host_001 / VSCodeExtensionAPI bridge (slim-compatible) ----
    // Minimal IDESettings surface restored for ExtensionHost TUs. Not a full
    // Types.h import (collides with slim POD names). Slim behavior unchanged
    // when EXT TUs are not linked.
    struct IDESettings {
        bool autoSaveEnabled = false;
        bool lineNumbersVisible = true;
        bool wordWrapEnabled = false;
        int fontSize = 14;
        std::string fontName = "Consolas";
        std::string workingDirectory;
        int autoSaveIntervalSec = 60;
        float aiTemperature = 0.7f;
        float aiTopP = 0.9f;
        int aiTopK = 40;
        int aiMaxTokens = 512;
        int aiContextWindow = 4096;
        std::string aiModelPath;
        std::string aiOllamaUrl;
        bool ghostTextEnabled = true;
        bool failureDetectorEnabled = true;
        int failureMaxRetries = 3;
        int tabSize = 4;
        bool useSpaces = true;
        std::string encoding = "UTF-8";
        std::string eolStyle = "LF";
        bool syntaxColoringEnabled = true;
        bool minimapEnabled = true;
        bool breadcrumbsEnabled = true;
        bool localServerEnabled = false;
        int localServerPort = 11435;
    };
    // Appearance settings used by Settings/Themes TUs (Batch17 link unblock).
    struct AppearanceSettings {
        std::string themeName;
        float uiScale = 1.0f;
        std::string fontFamily = "Consolas";
        int editorFontSizePt = 14;
        bool ligatures = false;
        int tabSize = 4;
        bool insertSpaces = true;
    };
    HWND getToolbar() const { return m_hwndToolbar; }
    HWND getSidebar() const { return m_hwndSidebar; }
    HWND getEditor() const { return m_hwndEditor; }
    HWND m_hwndEditor = nullptr;
    VisibleLineRange getVisibleEditorLines() const;
    HWND getStatusBar() const { return m_hwndStatusBar; }
    const IDESettings& getSettings() const { return m_settings; }
    IDESettings& getSettingsMut() { return m_settings; }
    bool isDebugActive() const { return m_debuggingActive; }
    const std::string& getDebugCurrentFile() const { return m_debuggerCurrentFile; }
    // Public trampolines for non-member command lambdas in vscode_extension_api.cpp
    void HandleCopilotStreamUpdatePublic(const char* token, size_t length = 0) {
        HandleCopilotStreamUpdate(token, length);
    }
    void onInferenceCompletePublic(const std::string& fullResponse) {
        onInferenceComplete(fullResponse);
    }
    // ConPTY diagnostic ingest (anonymous free fn) ? Problems model.
    void addProblemPublic(const std::string& file, int line, int col,
                          const std::string& msg, int severity) {
        addProblem(file, line, col, msg, severity);
    }
    // Allow vscode::VSCodeExtensionAPI members to reach private UI helpers.
    friend class vscode::VSCodeExtensionAPI;

private:
    IDESettings m_settings;
    AppearanceSettings m_appearance;
    void loadSettings();
    void saveSettings();
    void applySettings();
    void applyDefaultSettings();
    void showSettingsDialog();
    void showSettingsGUI();
    std::string getSettingsFilePath() const;
    // Window procedure
    static LRESULT CALLBACK WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
    friend void sehCallOnCreateLifecycle(Win32IDE* ide, HWND hwnd);
    static LRESULT CALLBACK AgentModelDialogProc(HWND hwnd, UINT uMsg,
                                                 WPARAM wParam, LPARAM lParam);
    static LRESULT CALLBACK ModelSelectorSubclassProc(HWND hwnd, UINT uMsg,
                                                       WPARAM wParam, LPARAM lParam,
                                                       UINT_PTR subclassId,
                                                       DWORD_PTR refData);
    void installModelSelectorProc(HWND combo);

    // Message handlers
    LRESULT handleMessage(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
    void onCreate(HWND hwnd);
    void onDestroy();
    // Frees heap-allocated strings retained by Sidebar TreeView/ListView
    // controls (TVIF_TEXT/LVIF_TEXT do not copy text; they retain pointers).
    // Called on window destruction to prevent leaks when the Sidebar heap
    // is not drained by refreshSourceControlView().
    void cleanupSidebarStrings();
    void onSize(int width, int height);
    // SEH trampoline: WM_SIZE AV must not escalate to 0xC000041D.
    void onSizeSeh(int width, int height);
    LRESULT handleThemeControlColor(UINT message, WPARAM wParam, LPARAM lParam);
    void onCommand(HWND hwnd, int id, HWND hwndCtl, UINT codeNotify);
    void onTerminalOutput(int paneId, const std::string& output);
    void onTerminalError(int paneId, const std::string& error);

    // UI creation
    void createMenuBar(HWND hwnd);
    void createToolbar(HWND hwnd);
    void createSidebar(HWND hwnd);
    void createTitleBarControls();
    void layoutTitleBar(int width);
    void updateTitleBarText();
    void updateEditorBreadcrumb();
    std::string extractLeafName(const std::string& path) const;
    // Reject leaf-only / illegal names (e.g. "t8 01 doc") that cannot open.
    bool isOpenableDocumentPath(const std::string& path) const;
    void setCurrentDirectoryFromFile(const std::string& filePath);
    void createEditor(HWND hwnd);
    void createTerminal(HWND hwnd);
    void createStatusBar(HWND hwnd);

    // File operations (9 features)
    void newFile();
    void openFileDialog();
    // Loads a file by path into the editor and registers it as the active
    // document. Used by the document tabs (which must switch buffers without
    // showing the open dialog). Returns false if the file cannot be read.
    bool loadFileIntoEditor(const std::string& path);
    void setEditorText(const std::string& text);
    void openRecentFile(int index);
    bool saveFile();
    bool saveFileAs();
    void saveAll();
    void closeFile();
    bool promptSaveChanges();
    void updateRecentFiles(const std::string& filePath);
    void loadRecentFiles();
    void saveRecentFiles();
    void clearRecentFiles();
    void saveIdeSession();
    void loadIdeSession();
    // panel.height / visible / tab — product ide_session.json (P08)
    void saveSessionPanelState(nlohmann::json& session);
    void restoreSessionPanelState(const nlohmann::json& session);
    void persistActiveDocumentBuffer();
    void reclaimDocumentTabControlId();
    // File safety runs on the main window's WM_TIMER dispatch. It detects an
    // on-disk change without replacing dirty editor content and periodically
    // snapshots unsaved buffers so a crash can recover them on the next start.
    void armFileSafetyMonitor();
    void disarmFileSafetyMonitor();
    void pollFileSafety();
    void captureFileSafetyBaseline();
    // File-operations boundary: RichEdit is created as RichEdit20A, so file
    // bytes must cross it explicitly as UTF-8 instead of through the process
    // ANSI code page.  These helpers are implemented in Win32IDE_FileOps.cpp.
    bool setEditorTextUtf8FromFile(const std::string& text);
    std::string getEditorTextUtf8ForFile() const;
    // Records the on-disk format of the active document, just loaded into the editor.
    void rememberTextFormat(const std::string& bytes, bool afterSave = false);
    // Encodes editor text in the active document's format for writing.
    std::string encodeActiveDocument(const std::string& editorText);
    std::shared_ptr<const rawrxd::textformat::Format> m_detachedTextFormat;
    std::string m_detachedTextFormatPath;
    bool m_savingAs = false;
    static std::string sha256Hex(const std::string& bytes);
    std::string getFileDialogPath(bool isSave = false);

    // T07 shared helper: detect binary/NUL-bearing content and show the
    // rejection dialog. Returns true if the content is binary and the load
    // should be aborted. Deduplicates the NUL-byte check previously inline in
    // both Win32IDE_FileOps.cpp (open dialog) and Win32IDE.cpp
    // (loadFileIntoEditor).
    bool rejectBinaryFile(const std::string& path, const std::string& content);
    
    // GGUF Model operations
    bool loadGGUFModel(const std::string& filepath);
    std::string getModelInfo() const;
    bool loadTensorData(const std::string& tensorName, std::vector<uint8_t>& data);
    
    // AI Inference Engine - Local GGUF Model Chat
    struct InferenceConfig {
        int maxTokens = 512;
        float temperature = 0.7f;
        float topP = 0.9f;
        int topK = 40;
        float repetitionPenalty = 1.1f;
        std::string systemPrompt;
        bool streamOutput = true;
    };
    
    bool initializeInference();
    void shutdownInference();
    bool isModelLoaded() const;
    std::string generateResponse(const std::string& prompt);
    void generateResponseAsync(const std::string& prompt,
                               std::function<void(const std::string&, bool, bool)> callback,
                               uint64_t* assignedGeneration = nullptr,
                               bool chatRequest = true);
    void stopInference();
    // Join a cancelled (generation==0) inference worker. Stop aborts WinHTTP
    // and clears admission immediately; the join closes the lifetime gap before
    // COMCTL discovery flush or Request B admission (T05 CRASH_B).
    void drainCancelledInferenceWorker();
    void setInferenceConfig(const InferenceConfig& config);
    InferenceConfig getInferenceConfig() const;
    std::string buildChatPrompt(const std::string& userMessage);
    void onInferenceToken(const std::string& token);
    void onInferenceComplete(const std::string& fullResponse);

    // Editor Operations
    void undo();
    void redo();
    void editCut();
    void editCopy();
    void editPaste();
    
    // View Operations
    void toggleOutputPanel();
    void toggleTerminal();
    void showAbout();

    // Terminal operations (original)
    void startPowerShell();

    // Docked-Terminal Execute contract: guarantee the panel is visible on the
    // Terminal tab, that a pane and its manager exist, and that the shell is
    // running with a usable input transport — without stopping an already
    // running session. Returns false when a pane or process could not be
    // created; callers must then keep the pending command rather than drop it.
    bool ensureTerminalRunningForCommand();
    void startCommandPrompt();
    void stopTerminal();
    void executeCommand();
    
    // ========================================================================
    // FULL POWERSHELL ACCESS - Complete PowerShell Integration
    // ========================================================================
    
    // PowerShell Execution
    std::string executePowerShellScript(const std::string& scriptPath, const std::vector<std::string>& args = {});
    std::string executePowerShellCommand(const std::string& command, bool async = false);
    std::string invokePowerShellCmdlet(const std::string& cmdlet, const std::map<std::string, std::string>& parameters = {});
    
    // PowerShell Pipeline Support
    std::string executePowerShellPipeline(const std::vector<std::string>& commands);
    std::string pipeToPowerShell(const std::string& input, const std::string& command);
    
    // PowerShell Module Management
    std::vector<std::string> getPowerShellModules();
    bool importPowerShellModule(const std::string& moduleName);
    bool removePowerShellModule(const std::string& moduleName);
    std::string getPowerShellModuleInfo(const std::string& moduleName);
    
    // PowerShell Variable Access
    std::string getPowerShellVariable(const std::string& varName);
    bool setPowerShellVariable(const std::string& varName, const std::string& value);
    std::map<std::string, std::string> getAllPowerShellVariables();
    
    // PowerShell Function Invocation
    std::string invokePowerShellFunction(const std::string& functionName, const std::vector<std::string>& args = {});
    bool definePowerShellFunction(const std::string& functionName, const std::string& functionBody);
    std::vector<std::string> listPowerShellFunctions();
    
    // PowerShell Remoting
    bool enterPowerShellRemoteSession(const std::string& computerName, const std::string& credential = "");
    void exitPowerShellRemoteSession();
    std::string invokePowerShellRemoteCommand(const std::string& computerName, const std::string& command);
    
    // PowerShell Object Manipulation
    std::string convertToPowerShellJson(const std::string& object);
    std::string convertFromPowerShellJson(const std::string& json);
    std::string selectPowerShellObject(const std::string& inputObject, const std::vector<std::string>& properties);
    std::string wherePowerShellObject(const std::string& inputObject, const std::string& filter);
    
    // PowerShell Script Analysis
    struct PSScriptAnalysis {
        std::vector<std::string> errors;
        std::vector<std::string> warnings;
        std::vector<std::string> information;
        bool hasErrors;
        int errorCount;
        int warningCount;
    };
    PSScriptAnalysis analyzePowerShellScript(const std::string& scriptPath);
    std::vector<std::string> getPowerShellCommandSyntax(const std::string& cmdlet);
    
    // PowerShell Provider Access
    std::vector<std::string> getPowerShellProviders();
    std::string getPowerShellDrive(const std::string& driveName);
    std::vector<std::string> listPowerShellDrives();
    bool newPowerShellDrive(const std::string& name, const std::string& root, const std::string& provider = "FileSystem");
    
    // PowerShell Job Management
    int startPowerShellJob(const std::string& scriptBlock, const std::string& name = "");
    std::string getPowerShellJobStatus(int jobId);
    std::string receivePowerShellJob(int jobId);
    bool removePowerShellJob(int jobId);
    std::vector<int> listPowerShellJobs();
    bool waitPowerShellJob(int jobId, int timeoutMs = -1);
    
    // PowerShell Transcription
    bool startPowerShellTranscript(const std::string& path);
    bool stopPowerShellTranscript();
    std::string getPowerShellHistory(int count = 100);
    void clearPowerShellHistory();
    
    // PowerShell Debugger Integration
    bool setPowerShellBreakpoint(const std::string& scriptPath, int line);
    bool removePowerShellBreakpoint(int breakpointId);
    std::vector<int> listPowerShellBreakpoints();
    bool enablePowerShellDebugMode();
    void disablePowerShellDebugMode();
    
    // PowerShell Help System
    std::string getPowerShellHelp(const std::string& cmdlet, bool detailed = false, bool examples = false);
    std::vector<std::string> searchPowerShellHelp(const std::string& query);
    std::string getPowerShellAboutTopic(const std::string& topic);
    
    // PowerShell Configuration
    std::string getPowerShellVersion();
    std::string getPowerShellEdition(); // Core or Desktop
    std::string getPowerShellExecutionPolicy();
    bool setPowerShellExecutionPolicy(const std::string& policy);
    std::map<std::string, std::string> getPowerShellEnvironmentVariables();
    bool setPowerShellEnvironmentVariable(const std::string& name, const std::string& value);
    
    // PowerShell Event Handling
    bool registerPowerShellEvent(const std::string& sourceIdentifier, const std::string& eventName, const std::string& action);
    bool unregisterPowerShellEvent(const std::string& sourceIdentifier);
    std::vector<std::string> getPowerShellEvents();
    
    // PowerShell Profile Management
    std::string getPowerShellProfilePath();
    bool editPowerShellProfile();
    bool reloadPowerShellProfile();
    
    // PowerShell Output Formatting
    std::string formatPowerShellTable(const std::string& data, const std::vector<std::string>& properties = {});
    std::string formatPowerShellList(const std::string& data);
    std::string formatPowerShellWide(const std::string& data, int columns = 2);
    std::string formatPowerShellCustom(const std::string& data, const std::string& formatString);
    
    // PowerShell Workflow Integration
    bool importPowerShellWorkflow(const std::string& workflowPath);
    std::string executePowerShellWorkflow(const std::string& workflowName, const std::map<std::string, std::string>& parameters = {});
    
    // Direct RawrXD.ps1 Integration
    bool loadRawrXDPowerShellModule();
    std::string invokeRawrXDFunction(const std::string& functionName, const std::vector<std::string>& args = {});
    std::string getRawrXDAgentTools();
    bool executeRawrXDAgenticCommand(const std::string& command);
    std::string getRawrXDModelStatus();
    bool loadRawrXDGGUFModel(const std::string& modelPath, int maxZoneMB = 512);
    std::string invokeRawrXDInference(const std::string& prompt, int maxTokens = 100);
    
    // Terminal Integration (5 features - Split panes, multiple terminals)
    int createTerminalPane(Win32TerminalManager::ShellType shellType, const std::string& name = "");
    void splitTerminalHorizontal();
    void splitTerminalVertical();
    void switchTerminalPane(int paneId);
    void closeTerminalPane(int paneId);
    void resizeTerminalPanes();
    void clearAllTerminals();
    void sendToAllTerminals(const std::string& command);
    TerminalPane* getActiveTerminalPane();
    void layoutTerminalPanes(int width, int top, int height);
    
    // Git Integration (7 features - Status, commit, push, pull)
    void updateGitStatus();
    void showGitStatus();
    void gitCommit(const std::string& message);
    void gitPush();
    void gitPull();
    void gitStageFile(const std::string& filePath);
    void gitStage(const std::string& file);
    void gitBranch(const std::string& name);
    void gitStash();
    void gitCherryPick(const std::string& commit);
    void gitStatus();
    void gitUnstageFile(const std::string& filePath);
    void showGitPanel();
    void refreshGitPanel();
    bool isGitRepository() const;
    std::string getCurrentGitBranch() const;
    std::vector<GitFile> getGitChangedFiles() const;
    bool executeGitCommand(const std::string& command, std::string& output);
    void showCommitDialog(); // simple commit message dialog (Ctrl+Shift+C)
    
    // Menu Command System (25 features)
    void handleFileCommand(int commandId);
    void handleEditCommand(int commandId);
    void handleHotpatchCommand(int commandId);
    bool runHotpatchSelfTest(const std::string& modelPath, const std::string& reportPath);
    // IDM_AI_EDIT=2060 � deterministic T15 repair or optional model edit.
    void triggerAIEdit();
    void applyAIEdit();
    void showAIChat();
    void launchAIEdit(const std::string& prompt);
    void completeAIEdit(uint64_t request, const std::string& text, bool success);
    void rejectAIEdit();
    void clearAIEdit();
    std::string aiEditRangeText(const CHARRANGE& range) const;
    std::string queryOllamaForEdit(const std::string& prompt);
    void handleViewCommand(int commandId);
    void handleTerminalCommand(int commandId);
    void handleToolsCommand(int commandId);
    void handleModulesCommand(int commandId);
    void handleHelpCommand(int commandId);
    
    // Command routing
    bool routeCommand(int commandId);
    void registerCommandHandler(int commandId, std::function<void()> handler);
    std::string getCommandDescription(int commandId) const;
    bool isCommandEnabled(int commandId) const;
    void updateCommandStates();
    void updateMenuEnableStates(); // dynamic enable/disable for Git & terminal items

    // Theme and customization
    void loadTheme(const std::string& themeName);
    void saveTheme(const std::string& themeName);
    void initThemes();
    void applyTheme();
    void applyTheme(const std::string& themeName);
    void showThemeEditor();
    void resetToDefaultTheme();

    // Code snippets
    void loadCodeSnippets();
    void saveCodeSnippets();
    void insertSnippet(const std::string& trigger);
    void showSnippetManager();
    void createSnippet();

    // Integrated help
    void showGetHelp(const std::string& cmdlet = "");
    void showCommandReference();
    void showPowerShellDocs();
    void searchHelp(const std::string& query);
    void runEnvironmentDoctor();

    // Enhanced output panel (public for AutonomousLoop/DAP)
public:
    void createOutputTabs();
    void addOutputTab(const std::string& name);
    void appendToOutput(const std::string& text, const std::string& tabName = "General", OutputSeverity severity = OutputSeverity::Info);
    void clearOutput(const std::string& tabName = "General");
    void formatOutput(const std::string& text, COLORREF color, const std::string& tabName = "");

    // Document tabs (VS Code style editor tabs)
    void createDocumentTabs();
    void addDocumentTab(const std::string& path);
    void removeDocumentTab(int index);
    void switchDocumentTab(int index);
    void updateDocumentTabs();
    void closeDocumentTab(int index);
    int findDocumentTab(const std::string& path) const;
    void loadEditorSession();
    void saveEditorSession();

    // Multi-document dirty-state protection
    bool hasUnsavedBuffers() const;
    bool promptSaveAllChanges();

    // Enhanced clipboard
    void copyWithFormatting();
    void pasteWithoutFormatting();
    void copyLineNumbers();

    // Line-number gutter (B03). updateLineNumbers() invalidates the gutter for
    // the current visible range; paintLineNumbers() draws it on WM_PAINT.
    void updateLineNumbers();
    void paintLineNumbers(HWND hwndGutter);
    static LRESULT CALLBACK LineNumbersWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp,
                                               UINT_PTR id, DWORD_PTR data);
    void showClipboardHistory();
    void clearClipboardHistory();

    // Terminal output helper
    void AppendTerminalText(const std::string& text);

    // File path helper
    std::string getCurrentFilePath() const;

    // DPI scaling helper
    int dpiScale(int value) const;

    // Task Runner (Batch 4 P05)
    struct TaskRunnerEntry {
        std::string label;
        std::string command;
        std::vector<std::string> args;
    };
    void showTaskRunnerDialog();
public:
    std::vector<TaskRunnerEntry> getTaskRunnerTasks() const;
    void runSelectedTask(int index);

    // Model Lab / Model Browser (Batch 5 M01)
    void initModelLab();
    void addModel(const std::string& name, const std::string& path,
                  const std::string& format, size_t size);
    void removeModel(const std::string& name);
    std::vector<ModelInfo> listModels() const;

    // Model Discovery (Batch 5 M01)
    void discoverModels(const std::string& rootPath);

    // Quantization Selector (Batch 5 M02)
    void setQuantization(QuantizationType quant);
    QuantizationType getQuantization() const;

    // GGUF Inspector (Batch 5 M06)
    void scanGGUFModels(const std::string& rootPath);
    std::vector<GGUFInfo> listGGUFModels() const;

    // GGUF Reader (Batch 5 M06)
    void unloadGGUFModel();

    // Model Benchmarking (Batch 5 M05)
    void runModelBenchmark(const std::string& modelName);
    std::vector<BenchmarkResult> getBenchmarkResults() const;
    void updateVRAMInfo();
    VRAMInfo getVRAMInfo() const;
    void setGPULayerOffload(int layers);
    int getGPULayerOffload() const;

    // KV-Cache Management (Batch 5 I06)
    void initKVCache();
    void cleanupKVCache();
    size_t getKVCacheSize() const;

    // Layer Eviction (Batch 5 M04)
    void evictLayers(int count);
    int getEvictedLayers() const;

    // Prompt Template Library (Batch 3 AI/Agent)
    void ShowPromptTemplateManager();

    // Static Analysis Panel (Batch 3 AI/Agent)
    void initStaticAnalysisPanel();
    void handleStaticAnalysisCommand(int commandId);

    // Agentic Browser / Terminal Command Generation (Batch 3 AI/Agent)
    bool initAgenticBrowser();
    void showAgenticBrowser();
    void hideAgenticBrowser();
    bool isAgenticBrowserVisible() const;

    void shutdownAgenticBrowser();

    void backAgenticBrowser();
    void forwardAgenticBrowser();
    void reloadAgenticBrowser();
          void stopAgenticBrowser();
    std::wstring agenticBrowserUrl() const;
    std::wstring agenticBrowserTitle() const;

    // Annotation Overlay (Batch 6 C02)
    void initAnnotationOverlay();
    void showAnnotationOverlay();
    void hideAnnotationOverlay();
    bool isAnnotationOverlayVisible() const;
    void addAnnotationOverlayItem(int line, const std::string& message, OutputSeverity severity);

    // Voice Assistant (Batch 6 C04)
    void initVoiceAssistant();
    void startVoiceListening();
void stopVoiceListening();

    bool isVoiceListening() const;

    void speakText(const std::string& text);
    void navigateAgenticBrowser(const std::wstring& url);
    // FileSystem Events / Incremental Indexing (Batch 6 R04)
    void initFileSystemWatcher();
    bool fileNeedsReindex(const std::string& filePath);
    void removeWatchedFile(const std::string& filePath);

    // Agent Inline Annotations (Win32IDE_Annotations.cpp)
    enum class AnnotationSeverity {
        Hint = 0,
        Info = 1,
        Warning = 2,
        Error = 3,
        Suggestion = 4
    };
    enum class AnnotationActionType {
        None = 0,
        JumpToLine,
        ApplyFix,
        AskAgent,
        OpenFile,
        RunCommand,
        Suppress
    };
    struct AnnotationAction {
        AnnotationActionType type = AnnotationActionType::None;
        std::string label;
        int targetLine = 0;
        std::string targetFile;
        std::string fixContent;
        int fixStartLine = 0;
        int fixEndLine = 0;
        std::string agentPrompt;
        std::string commandId;
    };
    struct InlineAnnotation {
        int line = 0;
        int column = 0;
        AnnotationSeverity severity = AnnotationSeverity::Info;
        std::string text;
        std::string source;
        COLORREF color = 0;
        bool visible = true;
        std::vector<AnnotationAction> actions;
    };
    void addAnnotation(int line, AnnotationSeverity severity, const std::string& text, const std::string& source = "agent");
    void addAnnotationWithAction(int line, AnnotationSeverity severity, const std::string& text,
                                 const AnnotationAction& action, const std::string& source = "agent");
    void removeAnnotations(int line, const std::string& source = "");
    void clearAllAnnotations(const std::string& source = "");
    void paintAnnotations(HDC hdc, RECT& rc);
    void paintAnnotationGutterIcons(HDC hdc, RECT& gutterRC);
    void updateAnnotationPositions(int fromLine, int lineDelta);
    std::vector<InlineAnnotation> getAnnotationsForLine(int line) const;
    std::string getAnnotationTooltip(int line) const;
    void toggleAnnotationVisibility(const std::string& source);
    COLORREF getAnnotationColor(AnnotationSeverity severity) const;
    int getAnnotationGutterIconWidth() const;
    static LRESULT CALLBACK AnnotationOverlayProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
    void clearAnnotationsForCurrentFile();
    void storeAnnotationsForTab();
    void restoreAnnotationsForTab();
    void executeAnnotationAction(const InlineAnnotation& annotation);
    void onAnnotationClicked(int line, int clickX, int clickY);
    void showAnnotationActionMenu(HWND hwndParent, int x, int y, const std::vector<InlineAnnotation>& annotations);
    void saveSessionAnnotations(nlohmann::json& session);
    void restoreSessionAnnotations(const nlohmann::json& session);

    // Call Stack Symbols (Batch 6 D02)
    void initCallStackSymbols();
    bool handleCallStackCommand(int commandId);
    void cmdCallStackCapture();
    void cmdCallStackShowDialog();
    void cmdCallStackCopy();
    void cmdCallStackResolve();

    // Debug Watch Format (Batch 6 D02)
    void initDebugWatchFormat();
    bool handleDebugWatchFormatCommand(int commandId);
    void cmdDbgWatchShow();
    void cmdDbgWatchAdd();
    void cmdDbgWatchFormatHex();
    void cmdDbgWatchFormatDec();
    void cmdDbgWatchFormatBin();
    void cmdDbgWatchFormatStruct();
    void cmdDbgWatchClear();
    // DAP evaluate request — out-params result/type; returns false if unavailable.
    bool evaluateWatchExpression(const std::string& expression, int frameId,
                                 std::string& result, std::string& type);

    // Call Stack command IDs
    static constexpr int IDM_CALLSTACK_CAPTURE = 15001;
    static constexpr int IDM_CALLSTACK_SHOW = 15002;
    static constexpr int IDM_CALLSTACK_COPY = 15003;
    static constexpr int IDM_CALLSTACK_RESOLVE = 15004;

    // Debug Watch command IDs
    static constexpr int IDM_DBGWATCH_SHOW = 15101;
    static constexpr int IDM_DBGWATCH_ADD = 15102;
    static constexpr int IDM_DBGWATCH_FORMAT_HEX = 15103;
    static constexpr int IDM_DBGWATCH_FORMAT_DEC = 15104;
    static constexpr int IDM_DBGWATCH_FORMAT_BIN = 15105;
    static constexpr int IDM_DBGWATCH_FORMAT_STRUCT = 15106;
    static constexpr int IDM_DBGWATCH_CLEAR = 15107;

    // Debug state members
    bool m_callStackSymbolsInitialized = false;
    bool m_debugWatchFormatInitialized = false;

    public:
    // Collaboration (Batch 6 C01)
    void showCollabPanel();

    // ===========================================================================
    // Batch 7: Performance/Security/Enterprise/Build (15 features)
    // ===========================================================================

    // Performance & Resource (Batch 7 PR01, PR03, PR05, PR07)
    void initMemoryStats();
    void getMemoryUsage(uint64_t& total, uint64_t& used);

    void initHeapHardening();

    void initPerfTelemetry();
    void showPerfTelemetryReport();

    void initLazyLoading();
    void deferModelLoading(const std::string& modelName);
    void loadDeferredModels();

    void initIOCPFileWatcher();
    void startBackgroundIndexing(const std::string& path);
    void stopBackgroundIndexing();

    void initPageFaultHandler();
    void handleMemoryPressure();
    bool isMemoryPressure() const;

    void runEnterpriseStressTests();

    // Security & Privacy (Batch 7 SP04, SP05, SP06, SP07)
    void runSecretScan(const std::string& path);
    void scanForSecretsInFile(const std::string& filePath);

    void showSecurityDashboard();

    void initTelemetry();
    bool isTelemetryEnabled() const;
    void optInTelemetry();
    void optOutTelemetry();
    void recordTelemetryEvent(const std::string& event);

    void initializeSovereignAttestation();
    void recordModelLoadAttestation(const std::string& modelPath, const void* mappedBase, size_t size);
    void exportAttestationReport();

    void showLicenseManager();
    void activateLicense(const std::string& key);
    bool isLicenseValid() const;

    // Data & State / Build & Distribution (Batch 7 BD04, BD05)
    void initCrashReporter();
    void showCrashReport(const std::string& crashFile);
    std::string getLastCrashLog();
    bool writeTestMinidump(const char* outPath);

    void initAirgappedMode();
    void showAirgapStatus();
    bool isAirgapped() const;

    void showDownloadsPanel();
    void downloadModel(const std::string& modelUrl);
    void installSilent();
    bool isPortableMode() const;

    // Compliance & Enterprise (Batch 7 CE01, CE03)
    void showAuditDashboard();
    void recordAuditEvent(const std::string& event, const std::string& user, const std::string& details);

    // Static Analysis command IDs
    static constexpr int IDM_SA_BUILD_CFG = 14001;
    static constexpr int IDM_SA_COMPUTE_DOMINATORS = 14002;
    static constexpr int IDM_SA_CONVERT_SSA = 14003;
    static constexpr int IDM_SA_DETECT_LOOPS = 14004;
    static constexpr int IDM_SA_OPTIMIZE = 14005;
    static constexpr int IDM_SA_FULL_ANALYSIS = 14006;
    static constexpr int IDM_SA_EXPORT_DOT = 14007;
    static constexpr int IDM_SA_EXPORT_JSON = 14008;
    static constexpr int IDM_SA_STATS = 14009;

    // Minimap
    public:
    void createMinimap();
    void updateMinimap();
    void scrollToMinimapPosition(int y);
    void toggleMinimap();
    void paintMinimap(HDC hdc, RECT& rc);
    void minimapHitTest(int mouseY, int& outLine);
    void scheduleMinimapUpdate();
    void captureMinimapTabState(int index);
    void restoreMinimapTabState(int index);
    void onMinimapMouseWheel(WPARAM wParam, LPARAM lParam);
    void onMinimapTimer(UINT_PTR timerId);
    void onMinimapGitReady();
    void handleMinimapMouseDown(int mouseY, bool ctrlHeld);
    void handleMinimapMouseMove(int mouseY);
    void handleMinimapMouseUp();
    void toggleMinimapBookmark(int mouseY);
    void refreshMinimapViewport();
    bool m_minimapHighlightCursor = true;
    bool m_minimapDragging = false;
    HFONT m_editorFont = nullptr;

    // Syntax Highlighting (Tree-sitter based)
    void toggleSyntaxHighlighting();
    void updateSyntaxHighlighting();
    void applySyntaxHighlighting(const std::vector<SyntaxToken>& tokens);
    void applySyntaxHighlighting(const std::vector<IDEPlugin::SyntaxToken>& tokens);
    void initSyntaxColorizer();
    void applySyntaxColoring();
    void scheduleSyntaxColoring();
    void applySyntaxColoringForRange(int startChar, int endChar);
    void applySyntaxColoringForVisibleRange();
    void onEditorContentChanged();
    static void CALLBACK SyntaxColorTimerProc(HWND hwnd, UINT uMsg, UINT_PTR idEvent, DWORD dwTime);
    COLORREF getTokenColor(TokenType type) const;
    SyntaxLanguage detectLanguageFromExtension(const std::string& filePath) const;
    bool isKeyword(const std::string& word, SyntaxLanguage lang) const;
    bool isBuiltinType(const std::string& word, SyntaxLanguage lang) const;
    std::vector<SyntaxToken> tokenizeLine(const std::string& line, int lineStartOffset, SyntaxLanguage lang);
    std::vector<SyntaxToken> tokenizeDocument(const std::string& text, SyntaxLanguage lang);
    SyntaxLanguage getCurrentSyntaxLanguage() const;
    void setSyntaxLanguage(SyntaxLanguage lang);
    void triggerGhostTextCompletion();

    // Syntax coloring timer constants
    static constexpr int SYNTAX_COLOR_TIMER_ID = 1001;
    static constexpr int SYNTAX_COLOR_DELAY_MS = 150;

    // Multi-Cursor Editing
    void initMultiCursor();
    bool isMultiCursorActive() const;
    void multiCursorInsertText(const std::string& text);
    void multiCursorBackspace();
    void multiCursorDelete();
    void paintMultiCursorIndicators(HDC hdc);
    bool handleMultiCursorKeyDown(WPARAM vk, bool ctrl, bool shift, bool alt);
    bool handleMultiCursorChar(WPARAM ch);
    bool handleMultiCursorClick(int charPos, bool altHeld);
    void updateMultiCursorStatusBar();
    void clearSecondaryCursors();
    void addCursorAtPosition(int charPos);
    void addCursorAbove();
    void addCursorBelow();
    void selectNextOccurrence();
    void selectAllOccurrences();
    int getMultiCursorCount() const;

    // Breadcrumbs
    static constexpr int IDM_T1_BREADCRUMBS_TOGGLE = 12020;
    static constexpr int IDC_BREADCRUMB_BAR = 9825;
    void createBreadcrumbBar(HWND hwndParent);
    void updateBreadcrumbs();
    void updateBreadcrumbsOnCursorMove();
    void updateBreadcrumbsForCursor(int line, int column);
    void onBreadcrumbClick(int index);
    void paintBreadcrumbs(HDC hdc, RECT& rc);
    static LRESULT CALLBACK BreadcrumbProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
    std::vector<BreadcrumbItem> m_breadcrumbPath;
    std::vector<RECT> m_breadcrumbRects;
    int m_breadcrumbHeight = 22;
    HFONT m_breadcrumbFont = nullptr;
    HWND m_hwndBreadcrumbs = nullptr;

    // Outline View (code structure) - enhanced
    std::vector<OutlineSymbol> m_outlineSymbols;
    std::string m_outlineFilter;
    bool m_outlineSortByName = false;
    void initOutlinePanel();
    void refreshOutlineFromLSP();
    void setOutlineFilter(const std::string& filter);
    void setOutlineSortOrder(bool byName);
    void filterOutlineView(const std::string& filter);
    void sortOutlineView(bool byName);
    void renderOutlineIcons(HDC hdc, int kind, RECT iconRect);
    std::string outlineKindToString(int kind) const;
    COLORREF outlineKindColor(int kind) const;
    static constexpr int IDM_TIER2_OUTLINE_REFRESH = 11730;
    static constexpr int IDM_TIER2_OUTLINE_FILTER = 11731;
    static constexpr int IDM_TIER2_OUTLINE_SORT = 11732;

    // Diff Viewer
    struct DiffViewHunk {
        enum Type { Equal = 0, Added, Removed, Modified };
        Type type = Equal;
        int leftStart = 0;
        int rightStart = 0;
        int leftCount = 0;
        int rightCount = 0;
        std::string leftText;
        std::string rightText;
        // Legacy fields retained for older call sites
        int lineNumber = 0;
        std::string content;
        bool isAdded = false;
        bool isRemoved = false;
    };
    struct DiffViewState {
        std::vector<DiffViewHunk> hunks;
        int currentHunk = -1;
        bool isValid = false;
        bool visible = false;
        bool inlineMode = false;
        int scrollPos = 0;
        std::string leftTitle;
        std::string rightTitle;
        std::vector<std::string> leftLines;
        std::vector<std::string> rightLines;
        HFONT hFont = nullptr;
    };
    static constexpr int IDC_DIFF_PANEL = 9901;
    static constexpr int IDC_DIFF_TOOLBAR = 9902;
    static constexpr int IDC_DIFF_PREV_BTN = 9903;
    static constexpr int IDC_DIFF_NEXT_BTN = 9904;
    static constexpr int IDC_DIFF_INLINE_BTN = 9905;
    static constexpr int IDC_DIFF_CLOSE_BTN = 9906;
    static constexpr int IDC_DIFF_LEFT = 9907;
    static constexpr int IDC_DIFF_RIGHT = 9908;
    void initGitDiffViewer();
    void shutdownGitDiffViewer();
    void closeGitDiffViewer();
    void initDiffView();
    void shutdownDiffView();
    void openDiffView(const std::string& leftContent, const std::string& rightContent, const std::string& leftTitle, const std::string& rightTitle);
    void closeDiffView();
    void computeDiffHunks();
    void diffNavigateHunk(int direction);
    void toggleDiffInlineMode();
    void renderDiffPanel(HWND hwnd, HDC hdc, bool isRight);
    void openGitDiffForCurrentFile();
    static LRESULT CALLBACK DiffPanelProc(HWND, UINT, WPARAM, LPARAM);
    DiffViewState m_diffState;
    HWND m_hwndDiffPanel = nullptr;
    HWND m_hwndDiffToolbar = nullptr;

    // Command Palette (Ctrl+Shift+P)
    struct CommandPaletteItem {
        int id;
        std::string name;
        std::string shortcut;
        std::string category;
    };
    void showCommandPalette();
    void hideCommandPalette();
    void filterCommandPalette(const std::string& query);
    void executeCommandFromPalette(int index);
    void buildCommandRegistry();
    void showFuzzyCommandPalette();
    void fuzzyFilterCommandPalette(const std::string& query);
    static LRESULT CALLBACK CommandPaletteProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
    static LRESULT CALLBACK CommandPaletteInputProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
    // Command palette UI handles and data
    HWND m_hwndCommandPalette = nullptr;
    HWND m_hwndCommandPaletteInput = nullptr;
    HWND m_hwndCommandPaletteList = nullptr;
    bool m_commandPaletteVisible;
    WNDPROC m_oldCommandPaletteInputProc = nullptr;
    std::vector<CommandPaletteItem> m_commandRegistry;
    std::vector<CommandPaletteItem> m_filteredCommands;
    std::vector<int> m_commandPaletteFilteredIndices;
    std::unordered_map<int, std::function<void()>> m_commandHandlers;

    // Quick Open (fuzzy file picker)
    void showQuickOpenPicker();
    void hideQuickOpenPicker();
    bool isQuickOpenPickerVisible() const;
    std::wstring quickOpenRoot();
    bool openQuickOpenPath(const std::wstring& path);
    void showLocationPicker(const std::wstring& title, const std::vector<std::wstring>& labels, std::function<void(size_t)> pick);
    void createQuickOpenWindow(const wchar_t* title, const wchar_t* cue);
    void handleGenesisCommand(int commandId);
    void handleRepairCommand(int commandId);
    void handleSourceDebugCommand(int commandId);
    HWND m_hwndQuickOpen = nullptr;
    HWND m_hwndQuickOpenInput = nullptr;
    bool m_quickOpenVisible = false;

    // Code Completion (LSP-driven)
    struct HybridCompletionItem {
        std::string label;
        std::string insertText;
        std::string detail;
        std::string documentation;
        int kind = 0;
        int sortOrder = 0;
        std::string source;
        float confidence = 0.0f;
    };
    void triggerCodeCompletion();
    void showCodeCompletions(int position);
    void hideCodeCompletions();
    bool isCodeCompletionVisible() const;
    void createCompletionPopup();
    void showCompletionPopup();
    void hideCompletionPopup();
    void onCompletionReady(LPARAM lParam);
    void acceptCompletion();
    bool handleCompletionKeyDown(WPARAM vk);
    void updateCompletionFilter();
    void updateCompletionDetail();
    bool shouldAutoTriggerCompletion(wchar_t ch);
    bool isCompletionPopupVisible() const;
    static LRESULT CALLBACK CompletionPopupProc(HWND, UINT, WPARAM, LPARAM);
    HWND m_hwndCodeCompletion = nullptr;
    bool m_codeCompletionVisible = false;
    std::vector<HybridCompletionItem> m_completionItems;

    // Inline/Ghost Completion
    void initInlineCompletion();
    void shutdownInlineCompletion();
    void acceptInlineCompletion();
    void dismissInlineCompletion();
    bool isInlineCompletionVisible() const;

    // Go to Symbol (Ctrl+Shift+O)
    void showGoToSymbolPicker();
    void showGoToWorkspaceSymbolPicker();
    void hideGoToSymbolPicker();
    bool isGoToSymbolPickerVisible() const;
    void populateSymbolPickerData();
    void refreshWorkspaceSymbolPickerResults(const std::string& queryUtf8);
    void jumpToWorkspaceSymbolPickerResult(const std::string& filePath, uint32_t line1Based);
    void navigateToLine(int line);
    void navigateToFileLine(const std::string& filePath, uint32_t line1Based);
    HWND m_hwndGoToSymbol = nullptr;
    bool m_goToSymbolVisible = false;

    // Find All References
    struct ReferenceLocation {
        std::string filePath;
        int line = 0;
        int column = 0;
        std::string contextLine;
        std::string lineText;
        std::string matchText;
    };
    struct ReferenceGroup {
        std::string filePath;
        std::vector<ReferenceLocation> refs;
        bool expanded = true;
    };
    struct ReferencePanelState {
        std::string symbolName;
        int totalCount = 0;
        bool visible = false;
        HFONT hFont = nullptr;
        HWND hwndPanel = nullptr;
        HWND hwndTree = nullptr;
        HWND hwndCountLabel = nullptr;
        std::vector<ReferenceGroup> groups;
    };
    static constexpr int IDC_REFS_PANEL = 9920;
    static constexpr int IDC_REFS_TREE = 9921;
    static constexpr int IDC_REFS_COUNT_LABEL = 9922;
    static constexpr int IDC_REFS_CLOSE_BTN = 9923;
    void initReferencesPanel();
    void shutdownReferencesPanel();
    void showReferencesPanel();
    void hideReferencesPanel();
    void showReferences(const std::string& symbolName, const std::vector<ReferenceLocation>& refs);
    void closeReferencesPanel();
    void populateReferences(const std::vector<std::string>& references);
    void populateReferencesTree();
    void navigateToReference(int groupIndex, int refIndex);
    void renderReferencesPanel(HDC hdc, RECT rc);
    static LRESULT CALLBACK ReferencesPanelProc(HWND, UINT, WPARAM, LPARAM);
    HWND m_hwndReferencesPanel = nullptr;
    bool m_referencesPanelVisible = false;
    ReferencePanelState m_refsState;

    // Semantic Index / Workspace Symbols
    void showSemanticIndex();
    void hideSemanticIndex();
    void shutdownSemanticIndex();
    void initSemanticIndex();
    bool handleSemanticIndexCommand(int commandId);
    bool m_semanticIndexInitialized = false;

    // Rename Refactoring Preview
    struct RenameChange {
        std::string filePath;
        int line = 0;
        int column = 0;
        std::string oldName;
        std::string newName;
        std::string oldText;
        std::string newText;
        std::string contextLine;
        bool isModified = false;
        bool selected = true;
    };
    struct RenamePreviewState {
        std::vector<RenameChange> changes;
        int selectedIndex = -1;
        bool isValid = false;
        bool visible = false;
        std::string oldName;
        std::string newName;
        HFONT hFont = nullptr;
        HWND hwndPanel = nullptr;
        HWND hwndList = nullptr;
    };
    static constexpr int IDC_RENAME_PREVIEW = 9930;
    static constexpr int IDC_RENAME_INPUT = 9931;
    static constexpr int IDC_RENAME_CHECKLIST = 9932;
    static constexpr int IDC_RENAME_APPLY_BTN = 9933;
    static constexpr int IDC_RENAME_CANCEL_BTN = 9934;
    void initRenamePreview();
    void shutdownRenamePreview();
    void showRenamePreview(const std::string& oldName, const std::string& newName, const std::string& filePath, int line, int column);
    void showRenamePreview(const std::string& oldName, const std::string& newName, const std::vector<RenameChange>& changes);
    void closeRenamePreview();
    void applySelectedRenames();
    void renderRenamePreviewItem(HDC hdc, RECT itemRect, const RenameChange& change);
    static LRESULT CALLBACK RenamePreviewProc(HWND, UINT, WPARAM, LPARAM);
    RenamePreviewState m_renamePreview;

    // Hover Tooltips
    struct HoverTooltipState {
        std::string content;
        int line = 0;
        int column = 0;
        bool isValid = false;
        bool visible = false;
        bool pending = false;
        HFONT hFont = nullptr;
        HFONT hBoldFont = nullptr;
        HWND hwndPopup = nullptr;
        POINT screenPos = {};
    };
    static constexpr UINT_PTR HOVER_TIMER_ID = 0x484F56; // 'HOV'
    void initHoverTooltip();
    void initHoverTooltips();
    void shutdownHoverTooltip();
    void shutdownHoverTooltips();
    void onEditorMouseHover(int x, int y);
    void onHoverTimer();
    void onHoverReady(const std::string& content, int line, int col);
    void showHoverTooltip(int screenX, int screenY, const std::string& content);
    void dismissHoverTooltip();
    void renderHoverContent(HDC hdc, RECT rc, const std::string& content);
    static LRESULT CALLBACK HoverTooltipProc(HWND, UINT, WPARAM, LPARAM);
    HoverTooltipState m_hoverState;

    // Performance profiling
    void startProfiling();
    void stopProfiling();
    void showProfileResults();
    void analyzeScript();
    void measureExecutionTime();

    // Module management
    void refreshModuleList();
    void loadModule(const std::string& moduleName);
    void unloadModule(const std::string& moduleName);
    void showModuleBrowser();
    void importModule();
    void exportModule();

    // Utility
    std::string getWindowText(HWND hwnd);
    // Explicit UTF-8 boundary for text that crosses into JSON/agent APIs.
    std::string getWindowTextUtf8(HWND hwnd);
    void appendCopilotChatUtf8(const std::string& text);
    void armAgentThoughtTimer();
    void disarmAgentThoughtTimer();
    void setWindowText(HWND hwnd, const std::string& text);
    void appendText(HWND hwnd, const std::string& text);
    // A1 agent panel host (Win32IDE_AgentPanel.cpp).
    void initAgentPanel();
    void toggleAgentPanel();
    void appendAgentTranscript(const std::string& text);
    void submitAgentPrompt();
    // I1 go-to-definition (Win32IDE_LspCommands.cpp).
    void lspGotoDefinitionAtCursor();
    void installLspEditorSubclass();
    // I2 SAST inline diagnostics (Win32IDE_SastBridge.cpp).
    void scanCurrentFileSAST();
    void scanCurrentFileSecrets();
    // A4 prompt templates (Win32IDE_PromptTemplates.cpp).
    struct PromptTemplate { std::string name; std::string body; std::string scope; };
    std::vector<PromptTemplate> listPromptTemplates() const;
    bool savePromptTemplate(const std::string& name, const std::string& body,
                            const std::string& scope);
    bool applyPromptTemplate(const std::string& name);
    std::string m_activeSystemPrompt;
    // I5/T3 test explorer bridge (Win32IDE_TestExplorerTree.cpp).
    void runTestExplorer();
    // D3 watch UI (Win32IDE_WatchUI.cpp).
    void promptAddWatchExpression();
    void removeSelectedWatch();
    // D4 conditional breakpoints (Win32IDE_Debugger.cpp).
    void setBreakpointCondition(const std::string& file, int line,
                                const std::string& condition);
    // D6 call stack follow (Win32IDE_Debugger.cpp).
    void debuggerStackFollow(int index);
    // D7 disassembly at RIP (Win32IDE_Debugger.cpp).
    void debuggerDisasmAtRip();
    // P0 chat worker trace (Win32IDE_ComputerUse.cpp).
    void ChatTraceMark(const char* op);
    // D5 memory breakpoints (Win32IDE_Debugger.cpp).
    void debuggerAddDataBreakpoint(const std::string& args);
    // P0 worker->UI chat text dispatch (Win32IDE.cpp).
    void PostChatTextToUi(const std::string& text);
    // A6 sub-agent panel (Win32IDE_SubAgentPanel.cpp).
    void initSubAgentPanel();
    void refreshSubAgentList();
    void spawnSubAgent(const std::string& description);
    void killSubAgent(const std::string& agentId);
    // T2 coverage bridge (Win32IDE_CoverageBridge.cpp).
    void showCoverageReport();
    // I4/C1 build output -> Problems (Win32IDE_BuildParser.cpp).
    void parseBuildOutputForProblems(const std::string& chunk);
    int m_buildProblemCount = 0;
    void syncEditorToGpuSurface();
    void initializeEditorSurface();
    static LRESULT CALLBACK EditorSubclassProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
    static constexpr const wchar_t* kEditorWndProp = L"RawrXD_IDE_PTR";
    static constexpr const wchar_t* kEditorProcProp = L"RawrXD_EDITOR_PROC";
    TerminalPane* findTerminalPane(int paneId);
    void setActiveTerminalPane(int paneId);

    // Search and Replace
    void showFindDialog();
    void showReplaceDialog();
    void findNext();
    void findPrevious();
    void replaceNext();
    void replaceAll();
    bool findText(const std::string& searchText, bool forward, bool caseSensitive, bool wholeWord, bool useRegex);
    int replaceText(const std::string& searchText, const std::string& replaceText, bool all, bool caseSensitive, bool wholeWord, bool useRegex);
    static INT_PTR CALLBACK FindDialogProc(HWND hwndDlg, UINT uMsg, WPARAM wParam, LPARAM lParam);
    static INT_PTR CALLBACK ReplaceDialogProc(HWND hwndDlg, UINT uMsg, WPARAM wParam, LPARAM lParam);

    // Floating Panel
    void createFloatingPanel();
    void showFloatingPanel();
    void hideFloatingPanel();
    void toggleFloatingPanel();
    void updateFloatingPanelContent(const std::string& content);
    void setFloatingPanelTab(int tabIndex);
    static LRESULT CALLBACK FloatingPanelProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);

    // Git/Module panel helpers
    int getPanelAreaWidth() const;
    static LRESULT CALLBACK GitPanelProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
    static LRESULT CALLBACK ModulePanelProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
    static LRESULT CALLBACK CommitDialogProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);

    // File Explorer Sidebar
    void createFileExplorer(HWND hwndParent);
    void populateFileTree(HTREEITEM parentItem, const std::string& path);
    void onFileTreeExpand(HTREEITEM item, const std::string& path);
    void onFileTreeSelect(HTREEITEM item);
    void onFileTreeDoubleClick(HTREEITEM item);
    std::string getTreeItemPath(HTREEITEM item) const;
    void loadModelFromPath(const std::string& filepath);
    static LRESULT CALLBACK FileExplorerProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);

    // Primary Sidebar (Left) - VS Code Activity Bar + Sidebar
    enum class SidebarView {
        None = 0,
        Explorer = 1,
        Search = 2,
        SourceControl = 3,
        RunDebug = 4,
        Extensions = 5
    };
    
    void createActivityBar(HWND hwndParent);
    void createPrimarySidebar(HWND hwndParent);
    void toggleSidebar(); // Ctrl+B
    void setSidebarView(SidebarView view);
    void updateSidebarContent();
    void resizeSidebar(int width, int height);
    static LRESULT CALLBACK ActivityBarProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
    static LRESULT CALLBACK SidebarProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
    
    // Explorer View
    void createExplorerView(HWND hwndParent);
    void refreshFileTree();
    void expandFolder(const std::string& path);
    void collapseAllFolders();
    void newFileInExplorer();
    void newFolderInExplorer();
    void deleteItemInExplorer();
    void deleteItemInExplorer(const std::string& path);
    void renameItemInExplorer();
    void renameItemInExplorer(const std::string& path);
    void revealInExplorer(const std::string& filePath);
    void handleExplorerContextMenu(POINT pt);
    static LRESULT CALLBACK ExplorerTreeProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
    
    // Search View
    void createSearchView(HWND hwndParent);
    void performWorkspaceSearch(const std::string& query, bool useRegex, bool caseSensitive, bool wholeWord);
    void updateSearchResults(const std::vector<std::string>& results);
    void applySearchFilters(const std::string& includePattern, const std::string& excludePattern);
    void searchInFiles(const std::string& query);
    void replaceInFiles(const std::string& searchText, const std::string& replaceText);
    void clearSearchResults();
    
    // Source Control View
    void createSourceControlView(HWND hwndParent);
    void refreshSourceControlView();
    void stageSelectedFiles();
    void unstageSelectedFiles();
    void discardChanges();
    void commitChangesFromSidebar();
    void syncRepository(); // push & pull
    void showSCMContextMenu(POINT pt);
    
    // Run and Debug View
    void createRunDebugView(HWND hwndParent);
    void createLaunchConfiguration();
    void startDebugging();
    void stopDebugging();
    void setBreakpoint(const std::string& file, int line);
    void removeBreakpoint(const std::string& file, int line);
    void stepOver();
    void stepInto();
    void stepOut();
    void continueExecution();
    void showDebugConsole();
    void updateDebugVariables();
    
    // Extensions View
    void createExtensionsView(HWND hwndParent);
    void searchExtensions(const std::string& query);
    void installExtension(const std::string& extensionId);
    void uninstallExtension(const std::string& extensionId);
    void enableExtension(const std::string& extensionId);
    void disableExtension(const std::string& extensionId);
    void updateExtension(const std::string& extensionId);
    void showExtensionDetails(const std::string& extensionId);
    void loadInstalledExtensions();
#if defined(RAWRXD_NATIVE_IDE_EXT) && RAWRXD_NATIVE_IDE_EXT
    // Tip-ext product surface: initialize QuickJS host + load/activate a VSIX.
    // Slim Native builds omit this (RAWRXD_NATIVE_IDE_EXT=0).
    bool ensureJsExtensionHost();
    bool loadVsixFromPath(const std::string& vsixPath);
    void shutdownJsExtensionHost();
#endif

private:
    // ========================================================================
    // POWERSHELL ACCESS - Private State
    // ========================================================================
    
    // PowerShell Runtime State
    struct PowerShellState {
        bool initialized;
        bool remoteSessionActive;
        std::string remoteComputerName;
        std::string currentExecutionPolicy;
        bool debugModeEnabled;
        bool transcriptActive;
        std::string transcriptPath;
        std::map<std::string, std::string> sessionVariables;
        std::vector<int> activeJobs;
        std::vector<int> activeBreakpoints;
        std::map<std::string, std::string> loadedModules;
        std::string profilePath;
        std::string version;
        std::string edition;
    };
    PowerShellState m_psState;
    
    // PowerShell Command Queue
    struct PSCommand {
        int id;
        std::string command;
        bool async;
        std::function<void(const std::string&)> callback;
    };
    std::vector<PSCommand> m_psCommandQueue;
    int m_nextPSCommandId;
    
    // PowerShell Job Tracking
    struct PSJob {
        int id;
        std::string name;
        std::string scriptBlock;
        bool completed;
        std::string output;
        std::string error;
    };
    std::map<int, PSJob> m_psJobs;
    int m_nextPSJobId;
    
    // PowerShell Module Cache
    struct PSModule {
        std::string name;
        std::string version;
        std::string path;
        bool loaded;
        std::vector<std::string> exportedCmdlets;
        std::vector<std::string> exportedFunctions;
    };
    std::map<std::string, PSModule> m_psModuleCache;
    
    // PowerShell Function Registry
    std::map<std::string, std::string> m_psFunctions; // name -> body
    
    // PowerShell Event Handlers
    std::map<std::string, std::string> m_psEventHandlers; // sourceId -> action
    
    // RawrXD.ps1 Integration
    bool m_rawrXDModuleLoaded;
    std::string m_rawrXDModulePath;
    std::map<std::string, std::string> m_rawrXDFunctions;
    
    // PowerShell Helper Functions
    std::string escapePowerShellString(const std::string& str);
    std::string buildPowerShellCommand(const std::string& cmdlet, const std::map<std::string, std::string>& params);
    std::string buildPowerShellPipeline(const std::vector<std::string>& commands);
    bool parsePowerShellOutput(const std::string& output, std::vector<std::string>& lines);
    std::string extractPowerShellError(const std::string& output);
    bool isPowerShellCommandAvailable(const std::string& cmdlet);
    void initializePowerShellState();
    void updatePowerShellModuleCache();
    std::string getRawrXDPowerShellPath();
    
    // GGUF Model loader (initialized in constructor) - supports both streaming and standard implementations
    std::unique_ptr<RawrXD::IGGUFLoader> m_ggufLoader;
    std::string m_loadedModelPath;
    RawrXD::GGUFMetadata m_currentModelMetadata;
    std::vector<RawrXD::TensorInfo> m_modelTensors;
    bool m_useStreamingLoader; // preference to use streaming loader to minimize memory
    bool m_useVulkanRenderer; // preference to use Vulkan renderer if enabled

    // Native CPU inference fallback engine (see Win32IDE.cpp constructor).
    // Raw-owning pointer, released in the destructor.
    RawrXD::CPUInferenceEngine* m_nativeEngine = nullptr;
    bool m_nativeEngineLoaded = false;
    
    // AI Inference State
    InferenceConfig m_inferenceConfig;
    std::atomic_bool m_inferenceRunning{false};
    std::atomic_bool m_inferenceStopRequested{false};
    std::atomic<uint64_t> m_nextInferenceGeneration{0};
    std::atomic<uint64_t> m_activeInferenceGeneration{0};
    std::atomic<uint64_t> m_lastCompletedInferenceGeneration{0};
    // Live WinHTTP handles for the in-flight Ollama generate call. Stop must
    // close these so a blocked ReceiveResponse cannot keep ownership forever.
    std::atomic<void*> m_ollamaHttpSession{nullptr};
    std::atomic<void*> m_ollamaHttpConnect{nullptr};
    std::atomic<void*> m_ollamaHttpRequest{nullptr};
    std::string m_currentInferencePrompt;
    std::string m_currentInferenceResponse;
    std::thread m_inferenceThread;
    std::thread m_inferenceWatchdog;
    std::mutex m_inferenceMutex;
    std::function<void(const std::string&, bool, bool)> m_inferenceCallback;
    void abortActiveOllamaHttp();

    // File Explorer Sidebar - tree view items
    HWND m_hwndFileTree = nullptr;
    std::map<HTREEITEM, std::string> m_treeItemPaths;

    HINSTANCE m_hInstance = nullptr;
    HWND m_hwndMain = nullptr;
    HWND m_hwndEditorBreadcrumb = nullptr;
    HWND m_hwndCommandInput = nullptr;
    HWND m_hwndStatusBar = nullptr;
    HWND m_hwndOutputTabs = nullptr;
    HWND m_hwndMinimap = nullptr;
    HWND m_hwndHelp = nullptr;
    HWND m_hwndFloatingPanel = nullptr;
    HWND m_hwndFloatingContent = nullptr;

    HMENU m_hMenu = nullptr;
    HWND m_hwndToolbar = nullptr;
    HWND m_hwndTitleLabel = nullptr;
    HWND m_hwndBtnMinimize = nullptr;
    HWND m_hwndBtnMaximize = nullptr;
    HWND m_hwndBtnClose = nullptr;
    HWND m_hwndBtnGitHub = nullptr;
    HWND m_hwndBtnMicrosoft = nullptr;
    HWND m_hwndBtnSettings = nullptr;
    std::string m_lastTitleBarText;

    // Document tabs (VS Code style). m_openDocuments holds the file path of every
    // open editor buffer; an empty entry is the scratch "Untitled" buffer.
    static constexpr size_t kMaxOpenDocuments = 1000;
    HWND m_hwndDocTabs = nullptr;
    bool m_updatingDocumentTabs = false;
    struct DocumentBuffer {
        std::string path;
        std::string label;
        std::string text;
        bool modified = false;
        int selStart = 0;
        int selEnd = 0;
        int firstVisibleLine = 0;
        bool hasViewState = false;
        std::shared_ptr<const rawrxd::textformat::Format> format;
    };
    std::vector<std::string> m_openDocuments;
    std::vector<DocumentBuffer> m_documentBuffers;
    int m_activeDocument = -1;
    std::vector<DocumentBuffer> m_editorTabs;
    int m_activeTabIndex = -1;
    HWND m_hwndTabBar = nullptr;
    bool m_ghostTextEnabled = false;

    // Per-pane terminal managers replace the previous single manager
    std::string m_currentFile;
    bool m_fileModified;
    bool m_suppressEditorDirty = false;
    
    // Multi-terminal support
    std::vector<TerminalPane> m_terminalPanes;
    int m_nextTerminalId;
    int m_activeTerminalId;
    bool m_terminalSplitHorizontal;
    
    // Git integration
    GitStatus m_gitStatus;
    HWND m_hwndGitPanel = nullptr;
    HWND m_hwndGitStatusText = nullptr;
    HWND m_hwndGitFileList = nullptr;
    std::vector<GitFile> m_currentGitFiles;
    bool m_gitPanelVisible;
    WNDPROC m_gitPanelProc;
    std::string m_gitRepoPath;
    bool m_gitAutoRefresh;
    HWND m_hwndCommitDialog = nullptr; // commit dialog handle
    
    // File operations
    std::vector<std::string> m_recentFiles;
    static const size_t MAX_RECENT_FILES = 10;
    std::string m_currentDirectory;
    std::string m_defaultFileExtension;
    bool m_autoSaveEnabled;

    struct FileSafetyFingerprint {
        bool exists = false;
        ULONGLONG size = 0;
        FILETIME lastWriteTime{};
        DWORD attributes = INVALID_FILE_ATTRIBUTES;
    };
    FileSafetyFingerprint m_fileSafetyBaseline{};
    std::string m_fileSafetyBaselinePath;
    bool m_fileSafetyBaselineValid = false;
    bool m_fileSafetyPromptActive = false;
    bool m_fileSafetyTimerArmed = false;
    bool m_fileSafetyAutosaveInProgress = false;
    bool m_pendingSessionEditorMaterialize = false;
    std::string m_pendingInitialDocumentPath;
    
    // Menu command system
    std::map<int, std::string> m_commandDescriptions;
    std::map<int, bool> m_commandStates;

    // Theme system
    IDETheme m_currentTheme{};
    std::map<std::string, IDETheme> m_themes;
    HBRUSH m_backgroundBrush = nullptr;

    // Code snippets
    std::vector<CodeSnippet> m_codeSnippets;
    std::unordered_map<std::string, size_t> m_snippetTriggers;

    // Output tabs
    std::map<std::string, HWND> m_outputWindows;
    std::string m_activeOutputTab;
    bool m_outputPanelVisible;
    int m_selectedOutputTab;
    HWND m_hwndSeverityFilter = nullptr;
    int m_severityFilterLevel; // 0=All, 1=Info+, 2=Warn+, 3=Error only

    // Clipboard history
    std::vector<std::string> m_clipboardHistory;
    static const size_t MAX_CLIPBOARD_HISTORY = 50;

    // Minimap
    bool m_minimapVisible;
    int m_minimapWidth;
    std::vector<std::string> m_minimapLines;
    std::vector<int> m_minimapLineStarts;
    int m_minimapScrollY = 0;
    int m_minimapTotalLines = 0;
    HFONT m_minimapFont = nullptr;
    RECT m_minimapViewRect = {};
    // Minimap enhanced (cursor highlight)
    void initMinimapEnhanced();
    void paintMinimapEnhanced(HDC hdc, const RECT& rect);

    // Batch 1 editor state (members declared alongside their public API above)

    // Multi-cursor state is owned by Win32IDE_MultiCursor.cpp (file-static
    // MultiCursorState with nested Cursor). No duplicate declaration here.

    // ===========================================================================
    bool m_syntaxHighlightingEnabled = true;
    bool m_syntaxColoringEnabled = true;
    bool m_syntaxDirty = false;
    bool m_inBlockComment = false;
    SyntaxLanguage m_syntaxLanguage = SyntaxLanguage::None;
    std::vector<SyntaxToken> m_syntaxTokens;

    // Inline/Ghost Completion state
    bool m_inlineCompletionEnabled = true;
    std::string m_inlineCompletionText;
    bool m_inlineCompletionVisible = false;

    // Diff View state
    HWND m_hwndDiffView = nullptr;
    HWND m_hwndDiffLeft = nullptr;
    HWND m_hwndDiffRight = nullptr;

    // Semantic Index state
    std::vector<WorkspaceSymbol> m_workspaceSymbols;
    std::unordered_map<std::string, std::vector<WorkspaceSymbol>> m_symbolMap;

    // Rename Preview state
    HWND m_hwndRenamePreview = nullptr;

    // Hover Tooltip state
    HWND m_hwndHoverTooltip = nullptr;

    // ===========================================================================
    // Batch 2: LSP / Language Support (Win32IDE_LSPClient*.cpp, Win32IDE_LSPServer.cpp,
    // Win32IDE_LanguagePlugin.cpp, Win32IDE_SnippetEngine.cpp, Win32IDE_SemanticTokens.cpp,
    // Win32IDE_CodeActions.cpp, RawrXD_SymbolEngine.cpp)
    // ===========================================================================
public:
    enum class LSPLanguage {
        Cpp = 0, CPP = Cpp, Python = 1, TypeScript = 2, JavaScript = 3, Rust = 4, Go = 5,
        Java = 6, CSharp = 7, Ruby = 8, PHP = 9, Swift = 10, Kotlin = 11,
        Assembly = 12,  // embedded RawrXDLSPServer MASM path (no external asm LS)
        Unknown = 13,
        Count = 14
    };
    LSPLanguage detectLanguageForFile(const std::string& filePath) const;
    std::string lspLanguageId(LSPLanguage lang) const;
    std::string lspLanguageString(LSPLanguage lang) const;
    LSPLanguage lspLanguageFromString(const std::string& name) const;
    std::string getLSPStatusString() const;
    std::string getLSPConfigFilePath() const;
    std::string getSessionFilePath() const;
    void handleLSPStatusEndpoint(SOCKET client);
    void handleLSPDiagnosticsEndpoint(SOCKET client);
    std::string getSyntaxLanguageName() const;
    std::string buildLanguageAwarePrompt(const std::string& basePrompt) const;
    void cmdLSPFormatDocument();
    void cmdLSPGotoDefinition();
    void cmdLSPFindReferences();
    void cmdLSPRenameSymbol();
    void cmdLSPHoverInfo();

    std::wstring utf8ToWide(const std::string& utf8) const;
    std::string showInputDialog(const std::string& title, const std::string& prompt, const std::string& defaultValue);
    void addTab(const std::string& filePath, const std::string& displayName = "");
    void setActiveTab(int index);
    int findTabByPath(const std::string& filePath) const;
    std::string uriToFilePath(const std::string& uri) const;
    std::string filePathToUri(const std::string& filePath) const;
    std::pair<int, int> getCursorPosition() const;
    std::vector<HybridCompletionItem> requestHybridCompletion(
        const std::string& filePath, int line, int column);
    enum class LSPServerState {
        Stopped = 0, Starting = 1, Running = 2, Stopping = 3, ShuttingDown = 3, Error = 4
    };

    struct LSPRangePos {
        int line = 0;
        int character = 0;
    };
    struct LSPRange {
        LSPRangePos start;
        LSPRangePos end;
    };
    struct LSPLocation {
        std::string uri;
        int line = 0;
        int character = 0;
        LSPRange range{};
    };

    // Peek Overlay — Definition/References Overlay (Win32IDE_PeekOverlay.cpp)
    void initPeekOverlay();
    void shutdownPeekOverlay();
    void showPeekDefinition(int line, int col);
    void showPeekReferences(int line, int col);
    void showPeekOverlayWithItems(const std::vector<PeekItem>& items, int triggerLine, int triggerCol);
    std::vector<PeekItem> buildPeekItemsFromLspLocations(const std::vector<LSPLocation>& locations, PeekItemType type,
                                                        int contextLinesBefore = 3, int contextLinesAfter = 3);
    std::vector<PeekItem> findDefinitionsAt(int line, int col);
    std::vector<PeekItem> findReferencesAt(int line, int col);
    void handlePeekOverlayKey(UINT vk, bool ctrl, bool alt, bool shift);
    bool isPeekOverlayActive() const;
    void postPeekFinishFromOverlay(bool navigate, const std::string& filePath, uint32_t line1Based);
    static constexpr UINT WM_RAWRXD_PEEK_FINISH = WM_USER + 520;
    std::unique_ptr<PeekOverlayWindow, PeekOverlayWindowDeleter> m_peekOverlayWindow;
    bool m_peekOverlayActive = false;
    bool m_peekDeferredNavigate = false;
    std::string m_peekDeferredFile;
    uint32_t m_peekDeferredLine = 0;

    struct LSPSymbolLocation {
        std::string uri;
        LSPRange range;
    };
    struct LSPSymbolInfo {
        std::string name;
        int kind = 0;
        std::string detail;
        std::string containerName;
        LSPSymbolLocation location;
    };
    std::vector<LSPSymbolInfo> lspDocumentSymbols(const std::string& uri);
    std::vector<LSPSymbolInfo> lspWorkspaceSymbols(const std::string& query);
    struct LSPDiagnostic {
        LSPRange range{};
        int severity = 1;
        std::string message;
        std::string source;
        std::string code;
    };
    struct LSPHoverInfo {
        std::string contents;
        LSPRange range{};
        bool valid = false;
    };
    struct LSPCompletionItem {
        std::string label;
        int kind = 0;
        std::string detail;
        std::string documentation;
        std::string insertText;
        bool isSnippet = false;
    };
    struct LSPSignatureHelpInfo {
        std::vector<std::string> signatures;
        int activeSignature = 0;
        int activeParameter = 0;
        std::string activeSignatureLabel;
        std::string activeDocumentation;
        bool valid = false;
    };
    struct LSPWorkspaceEdit {
        struct TextEdit {
            LSPRange range{};
            std::string newText;
            std::string rangeText;
        };
        struct ResourceOperation {
            enum class Type { Create, Rename, Delete };
            Type type = Type::Create;
            std::string uri;
            std::string newUri;
            bool overwrite = false;
            bool ignoreIfExists = false;
            bool recursive = false;
            bool ignoreIfNotExists = false;
        };
        std::vector<TextEdit> edits;
        std::string uri;
        std::map<std::string, std::vector<TextEdit>> changes;
        std::vector<ResourceOperation> resourceOperations;
    };
    struct LSPServerConfig {
        LSPLanguage language = LSPLanguage::Cpp;
        std::string name;
        std::string executablePath;
        std::vector<std::string> args;
        bool enabled = true;
        int initTimeoutMs = 15000;
        std::string rootUri;
    };
    struct LSPServerStateInfo {
        LSPLanguage language = LSPLanguage::Cpp;
        LSPServerState state = LSPServerState::Stopped;
        int processId = 0;
        int lastError = 0;
    };

    void initLSPClient();
    void shutdownLSPClient();
    bool startLSPServer(LSPLanguage lang);
    void stopLSPServer(LSPLanguage lang);
    void restartLSPServer(LSPLanguage lang);
    void startAllLSPServers();
    void stopAllLSPServers();
    void loadLSPConfig();
    void saveLSPConfig();
    void lspReaderThread(LSPLanguage lang);
    static int64_t currentEpochMs();
    std::string getLSPStatsString() const;
    std::string getLSPDiagnosticsSummary() const;
    void onDiagnosticsReceived(const std::string& uri, const std::vector<LSPDiagnostic>& diagnostics);
    void displayDiagnosticsAsAnnotations(const std::string& uri);
    void refreshProblemsView();
    void clearDiagnostics(const std::string& uri);
    void clearAllDiagnostics();
    LSPServerState getLSPServerState(LSPLanguage lang) const;
    int sendLSPRequest(LSPLanguage lang, const std::string& method, const nlohmann::json& params);
    void sendLSPNotification(LSPLanguage lang, const std::string& method, const nlohmann::json& params);
    nlohmann::json readLSPResponse(LSPLanguage lang, int requestId, int timeoutMs = 5000);
    bool sendInitialize(LSPLanguage lang);
    void sendInitialized(LSPLanguage lang);
    void sendShutdown(LSPLanguage lang);
    void sendExit(LSPLanguage lang);
    void sendDidOpen(LSPLanguage lang, const std::string& uri, const std::string& languageId, const std::string& content);
    void sendDidChange(LSPLanguage lang, const std::string& uri, const std::string& content);
    void sendDidClose(LSPLanguage lang, const std::string& uri);
    void sendDidSave(LSPLanguage lang, const std::string& uri);
    std::vector<LSPLocation> lspGotoDefinition(const std::string& uri, int line, int character);
    std::vector<LSPLocation> lspFindReferences(const std::string& uri, int line, int character);
    LSPWorkspaceEdit lspRenameSymbol(const std::string& uri, int line, int character, const std::string& newName);
    LSPHoverInfo lspHover(const std::string& uri, int line, int character);
    std::vector<LSPCompletionItem> lspCompletion(const std::string& uri, int line, int character);
    LSPSignatureHelpInfo lspSignatureHelp(const std::string& uri, int line, int character, int triggerKind = 1);
    std::vector<LSPLocation> lspImplementation(const std::string& uri, int line, int character);
    std::vector<LSPLocation> lspTypeDefinition(const std::string& uri, int line, int character);
    struct LSPInlayHint {
        LSPRangePos position;
        std::string label;
        std::string kind;
        std::string tooltip;
        bool paddingLeft = false;
        bool paddingRight = false;
    };
    struct LSPCodeAction {
        std::string title;
        std::string kind;
        bool isPreferred = false;
        bool hasEdit = false;
        nlohmann::json edit;
        std::string command;
    };
    std::vector<LSPWorkspaceEdit::TextEdit> lspRangeFormatting(
        const std::string& filePath, int startLine, int startChar, int endLine, int endChar);
    std::vector<LSPInlayHint> lspInlayHints(const std::string& uri, int startLine, int endLine);
    std::vector<LSPCodeAction> lspCodeActions(const std::string& uri, int line, int startChar, int endChar,
                                              const std::vector<std::string>& diagnosticCodes);
    bool applyWorkspaceEdit(const LSPWorkspaceEdit& edit);
    bool applyWorkspaceEdit(const nlohmann::json& editJson);
    void cmdLSPFormatRange();
    void cmdLSPDocumentSymbols();
    void cmdLSPWorkspaceSymbols();
    void cmdLSPImplementation();
    void cmdLSPTypeDefinition();
    void cmdLSPInlayHints();
    void cmdLSPCodeActions();
    std::vector<LSPDiagnostic> getDiagnosticsForFile(const std::string& uri) const;
    std::vector<std::pair<std::string, std::vector<LSPDiagnostic>>> getAllDiagnostics() const;

    void initLSPServer();
    void shutdownLSPServer();
    bool handleLSPServerCommand(int commandId);
    void cmdLSPServerStart();
    void cmdLSPServerStop();
    void cmdLSPServerReindex();
    void cmdLSPServerStatus();
    void cmdLSPServerStats();
    void cmdLSPServerPublishDiagnostics();
    void cmdLSPServerConfig();
    void cmdLSPServerExportSymbols();
    void cmdLSPServerLaunchStdio();
    void forwardToLSPServer(const std::string& method, const nlohmann::json& params);
    void notifyLSPServerDidOpen(const std::string& uri, const std::string& languageId, const std::string& content);
    void notifyLSPServerDidChange(const std::string& uri, const std::string& content, int version = 1);
    void notifyLSPServerDidClose(const std::string& uri);

    void initLanguagePlugin();
    void shutdownLanguagePlugin();
    void loadLanguagePlugins();
    void unloadLanguagePlugins();
    bool isLanguagePluginLoaded(const std::string& language) const;
    std::string getLanguagePluginVersion(const std::string& language) const;
    void setLanguagePluginEnabled(const std::string& language, bool enabled);
    bool isLanguagePluginEnabled(const std::string& language) const;
    void updateDiagnostics();
    void clearDiagnostics();
    void addDiagnostic(const IDEPlugin::Diagnostic& diagnostic);
    bool initializeLanguageServer(const std::string& filename);
    std::vector<std::string> getSupportedLanguages() const;
    std::string getEditorText() const { return getEditorTextUtf8ForFile(); }

    void initSnippetEngine();
    void shutdownSnippetEngine();
    void insertSnippetWithTabStops(const std::string& snippetBody);
    bool snippetNextField();
    bool snippetPrevField();
    void selectCurrentSnippetField();
    void endSnippetSession();
    bool isSnippetSessionActive() const;
    bool handleSnippetTab(bool shiftHeld);
    void loadSnippetsFromJson(const std::string& filePath, const std::string& language);
    void loadBuiltInSnippets();
    void loadUserSnippetFiles();
    int findSnippetByTrigger(const std::string& trigger, const std::string& language);
    std::vector<std::pair<std::string, std::string>> getSnippetCompletions(const std::string& prefix, const std::string& language);
    bool tryExpandSnippetAtCursor();

    struct SemanticToken {
        int line = 0;
        int character = 0;
        int length = 0;
        int tokenType = 0;
        int tokenModifiers = 0;
    };
    struct SemanticTokensLegend {
        std::vector<std::string> tokenTypes;
        std::vector<std::string> tokenModifiers;
    };
    COLORREF getTokenColor(int tokenType, int tokenModifiers, const SemanticTokensLegend& legend) const;
    struct SemanticTokensResult {
        std::string resultId;
        std::vector<SemanticToken> tokens;
        bool valid = false;
    };
    void initSemanticTokens();
    void shutdownSemanticTokens();
    void updateSemanticTokens();
    void clearSemanticTokens();
    void requestSemanticTokens(LSPLanguage lang, const std::string& uri);
    void onSemanticTokensReceived(LSPLanguage lang, const std::string& uri, const nlohmann::json& payload);
    SemanticTokensLegend getSemanticTokensLegend(LSPLanguage lang);
    SemanticTokensResult lspSemanticTokensFull(const std::string& uri);
    SemanticTokensResult lspSemanticTokensRange(const std::string& uri, int startLine, int startChar,
                                                int endLine, int endChar);
    SemanticTokensResult lspSemanticTokensDelta(const std::string& uri, const std::string& previousResultId);
    void applySemanticTokens(const std::vector<SemanticToken>& tokens, const SemanticTokensLegend& legend);
    void renderSemanticTokens(HDC hdc, int firstLine, int lastLine);
    void cmdRefreshSemanticTokens();
    void cmdToggleSemanticHighlighting();

    struct CodeAction {
        std::string title;
        std::string kind;
        bool isFromLSP = false;
        std::string lspEditJson;
    };
    void initCodeActions();
    void shutdownCodeActions();
    void showCodeActions();
    void showCodeActions(int line, int character);
    void hideCodeActions();
    bool isCodeActionsVisible() const;
    void requestCodeActions(int line, int column);
    void applyCodeAction(int actionIndex);
    void applyCodeAction(const CodeAction& action);
    void handleCodeActionResponse(const nlohmann::json& response);
    void applyTextEdit(const LSPWorkspaceEdit::TextEdit& edit);
    void cmdFixAllDiagnostics();
    void cmdOrganizeImports();
    void executeLSPCommand(const std::string& command, const nlohmann::json& arguments);
    void handleLSPServerStatusEndpoint(SOCKET client);

    void initSymbolEngine();
    void shutdownSymbolEngine();
    bool indexSymbolFile(const std::string& filePath);
    std::vector<WorkspaceSymbol> queryWorkspaceSymbols(const std::string& query, int limit = 100) const;

    // Semantic Code Intelligence panel (Win32IDE_SemanticPanel.cpp)
    void initSemanticPanel();
    void handleSemanticCommand(int commandId);
    bool getEditorCursorFileLineCol(std::string& outFile, uint32_t& outLine1Based, uint32_t& outCol) const;
    void cmdSemGoToDefinition();
    void cmdSemFindReferences();
    void cmdSemFindImplementations();
    void cmdSemTypeHierarchy();
    void cmdSemCallGraph();
    void cmdSemSearchSymbols();
    void cmdSemFileSymbols();
    void cmdSemFindUnused();
    void cmdSemIndexFile();
    void cmdSemRebuildIndex();
    void cmdSemSaveIndex();
    void cmdSemLoadIndex();
    void cmdSemShowStats();

private:
    struct LSPServerStatus {
        LSPLanguage language = LSPLanguage::Cpp;
        LSPServerState state = LSPServerState::Stopped;
        HANDLE hProcess = nullptr;
        HANDLE hStdinWrite = nullptr;
        HANDLE hStdoutRead = nullptr;
        int pid = 0;
        int requestIdCounter = 1;
        bool initialized = false;
        bool embedded = false;  // Assembly → in-process RawrXDLSPServer
        std::string lastError;
        int64_t startedEpochMs = 0;
        int requestCount = 0;
        int notificationCount = 0;
    };
    struct LSPClientStats {
        uint64_t totalDefinitionRequests = 0;
        uint64_t totalReferenceRequests = 0;
        uint64_t totalRenameRequests = 0;
        uint64_t totalHoverRequests = 0;
        uint64_t totalCompletionRequests = 0;
        uint64_t totalSignatureRequests = 0;
        uint64_t totalDiagnosticsReceived = 0;
        uint64_t totalServerRestarts = 0;
        uint64_t totalFormattingRequests = 0;
        uint64_t totalDocumentSymbolRequests = 0;
        uint64_t totalWorkspaceSymbolRequests = 0;
        uint64_t totalImplementationRequests = 0;
        uint64_t totalTypeDefinitionRequests = 0;
        uint64_t totalInlayHintRequests = 0;
        uint64_t totalCodeActionRequests = 0;
        uint64_t totalSemanticTokensRequests = 0;
    };
    bool m_lspInitialized = false;
    bool m_lspServerInitialized = false;
    // Opaque owning ptr (complete type only in LSPServer TU)
    RawrXD::LSPServer::RawrXDLSPServer* m_lspServer = nullptr;
    std::array<LSPServerStatus, static_cast<size_t>(LSPLanguage::Count)> m_lspStatuses{};
    LSPClientStats m_lspStats{};
    std::array<LSPServerConfig, static_cast<size_t>(LSPLanguage::Count)> m_lspConfigs{};
    std::unordered_map<int, LSPServerState> m_lspStates;
    std::unordered_map<int, HANDLE> m_lspProcesses;
    std::unordered_map<int, HANDLE> m_lspStdinWrite;
    std::unordered_map<int, HANDLE> m_lspStdoutRead;
    std::vector<std::thread> m_lspReaderThreads;
    std::unordered_map<int, std::mutex> m_lspMutexes;
    std::unordered_map<int, std::atomic_bool> m_lspShutdownFlags;
    std::unordered_map<int, int> m_lspNextRequestIds;
    std::unordered_map<int, std::unordered_map<int, std::string>> m_lspPendingRequests;
    std::unordered_map<int, nlohmann::json> m_lspPendingResponses;
    std::unordered_map<int, std::unordered_map<int, nlohmann::json>> m_lspResponses;
    std::unordered_map<int, std::condition_variable> m_lspCvMutexes;
    std::unordered_map<int, std::condition_variable> m_lspCvs;
    std::unordered_map<std::string, std::vector<LSPDiagnostic>> m_lspDiagnostics;
    std::unordered_map<std::string, std::string> m_lspOpenedUris;
    std::mutex m_lspDiagnosticsMutex;
    std::mutex m_lspMutex;
    std::mutex m_lspResponseMutex;
    std::condition_variable m_lspResponseCV;
    std::unique_ptr<RawrXD::UI::AnnotationOverlay> m_lspDiagnosticOverlay;
    std::unique_ptr<RawrXD::UI::AnnotationOverlay> m_annotationOverlay;

    // Agent Inline Annotations state
    std::vector<InlineAnnotation> m_annotations;
    bool m_annotationsVisible = true;
    HWND m_hwndAnnotationOverlay = nullptr;
    HWND m_hwndLineNumbers = nullptr;
    bool m_lineNumbersUpdating = false;  // reentrancy guard for updateLineNumbers()
    HFONT m_annotationFont = nullptr;
    std::map<std::string, std::vector<InlineAnnotation>> m_annotationCache;

    bool m_languagePluginInitialized = false;
    std::map<std::string, std::string> m_languagePluginVersions;
    std::map<std::string, bool> m_languagePluginEnabled;
    LanguagePluginManager* m_languageManager = nullptr;

    bool m_snippetEngineInitialized = false;
    struct SnippetDef {
        std::string trigger;
        std::string body;
        std::string language;
        std::string description;
    };
    std::vector<SnippetDef> m_snippetDefs;
    bool m_snippetSessionActive = false;
    int m_snippetCurrentField = -1;
    std::vector<std::pair<int, int>> m_snippetFieldRanges;

    bool m_semanticTokensInitialized = false;
    std::unordered_map<std::string, std::vector<SyntaxToken>> m_semanticTokensByUri;
    std::vector<SemanticToken> m_semanticTokens;
    SemanticTokensLegend m_semanticTokensLegend;
    bool m_semanticTokensValid = false;
    bool m_semanticHighlightingEnabled = true;

    bool m_semanticPanelInitialized = false;

    bool m_codeActionsInitialized = false;
    bool m_codeActionsVisible = false;
    HWND m_hwndCodeActions = nullptr;
    std::vector<LSPWorkspaceEdit> m_pendingCodeActions;

    bool m_symbolEngineInitialized = false;
    std::vector<WorkspaceSymbol> m_symbolIndex;
    std::unordered_map<std::string, std::vector<size_t>> m_symbolNameIndex;

    bool m_staticAnalysisPanelInitialized = false;

    private:
    // AI/Agent features (Batch 3)
    bool m_securityScansInitialized = false;
    bool m_agentHistoryInitialized = false;
    bool m_promptTemplatesInitialized = false;

public:
    void lspDiagnosticsToAnnotations(const std::string& uri);
    std::string editorUriForCurrentFile() const;
    void applyLspRenameToEditor(const LSPWorkspaceEdit& edit);

    // Security Scans / Code Review AI
    void initSecurityScans();
    void runSecurityScan(const std::string& filePath);

    // Agent History / Undo Stack (AF05 � restore file bytes on undo)
    void pushAgentEdit(const std::string& filePath,
                       const std::string& oldContent,
                       const std::string& newContent,
                       int line, int column);
    bool undoLastAgentEdit();
    void snapshotAgentFileBytes(const std::string& filePath);
    bool recordAgentFileMutation(const std::string& filePath);

    // Profiling
    bool m_profilingActive;
    std::vector<std::pair<std::string, double>> m_profilingResults;
    LARGE_INTEGER m_profilingStart;
    LARGE_INTEGER m_profilingFreq;

    // Module management
    HWND m_hwndModuleBrowser = nullptr;
    HWND m_hwndModuleList = nullptr;
    HWND m_hwndModuleLoadButton = nullptr;
    HWND m_hwndModuleUnloadButton = nullptr;
    HWND m_hwndModuleRefreshButton = nullptr;
    bool m_moduleBrowserVisible;
    WNDPROC m_modulePanelProc;
    std::vector<ModuleInfo> m_modules;
    bool m_moduleListDirty;

    // Window dimensions
    int m_editorHeight;
    int m_terminalHeight;
    int m_minimapX;
    int m_outputTabHeight;
    RECT m_editorRect;
    bool m_gpuTextEnabled;
    bool m_editorHooksInstalled;
    
    // Splitter bar for terminal/output resize
    HWND m_hwndSplitter = nullptr;
    bool m_splitterDragging;
    int m_splitterY;
    
    std::unique_ptr<IRenderer> m_renderer;
    bool m_rendererReady;

    // Search and Replace state
    std::string m_lastSearchText;
    std::string m_lastReplaceText;
    bool m_searchCaseSensitive;
    bool m_searchWholeWord;
    bool m_searchUseRegex;
    int m_lastFoundPos;
    HWND m_hwndFindDialog = nullptr;
    HWND m_hwndReplaceDialog = nullptr;
    HWND m_hwndFindInput = nullptr;
    HWND m_hwndReplaceInput = nullptr;
    
    // Primary Sidebar state
    HWND m_hwndActivityBar = nullptr;
    HWND m_hwndSidebar = nullptr;
    HWND m_hwndSidebarContent = nullptr;
    bool m_sidebarVisible;
    int m_sidebarWidth;
    SidebarView m_currentSidebarView;
    
    // Explorer View
    HWND m_hwndExplorerTree = nullptr;
    HWND m_hwndExplorerToolbar = nullptr;
    HIMAGELIST m_hImageListExplorer = nullptr;
    std::string m_explorerRootPath;
    WNDPROC m_explorerTreeOriginalProc = nullptr;
    
    // Search View
    HWND m_hwndSearchInput = nullptr;
    HWND m_hwndSearchResults = nullptr;
    HWND m_hwndSearchOptions = nullptr;
    HWND m_hwndIncludePattern = nullptr;
    HWND m_hwndExcludePattern = nullptr;
    HWND m_hwndSearchReplace = nullptr;
    HWND m_hwndSearchInclude = nullptr;
    HWND m_hwndSearchExclude = nullptr;
    void createSearchPanel();
    void performSearch();
    void searchDirectory(const std::string& dir, const char* query, int depth,
                         bool caseSensitive, bool useRegex, bool wholeWord,
                         const std::string& includeFilter,
                         const std::string& excludeFilter);
    void performSearchReplace(bool replaceAll);
    HWND m_hwndSearchStatus = nullptr;
    std::vector<std::string> m_searchResults;
    bool m_searchInProgress;

    // Problems Panel (Batch 4 P07)
    void createProblemsPanel();
    // BATCH17_LINK_UNBLOCK decls
    void addWorkspaceRoot(const std::string& path, const std::string& name = std::string());
    void removeWorkspaceRoot(const std::string& path);
    std::vector<std::string> listWorkspaceRoots() const;
    void ShowCompilerOutput();
    void navigateToError(const std::string& file, int line);
    void loadMonacoThemes();
    void showShortcutEditor();
    void initStatusBar();
    void updateStatusBar();
    HWND m_hwndProblemsPanel = nullptr;
    HWND m_hwndTerminal = nullptr; // compiler/terminal output pane (may be null)

    // Terminal Tabs (Batch 4 P06)
    void initTerminalTabs();
    void shutdownTerminalTabs();
    void createTerminalTabBar(HWND hwndParent);
    void createTerminalTab(const std::string& profile);
    void closeTerminalTab(int index);
    void switchTerminalTab(int index);
    void renameTerminalTab(int index, const std::string& name);
    void updateTerminalTabBar();
    static LRESULT CALLBACK TermTabBarProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    static LRESULT CALLBACK TerminalInputSubclassProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    HWND m_hwndTermTabBar = nullptr;
    struct TerminalTabInfo {
        std::string profile;
        std::string title;
        bool active = false;
        HWND hwndContent = nullptr;
        HWND hwndTabButton = nullptr;
        HWND hwndInput = nullptr;
        HANDLE hProcess = nullptr;
        HANDLE hWritePipe = nullptr;
        HANDLE hReadPipe = nullptr;
        WNDPROC origInputProc = nullptr;
        std::vector<std::string> commandHistory;
        int historyIndex = 0;
    };
    std::vector<TerminalTabInfo> m_terminalTabs;
    int m_activeTerminalTab = -1;
    std::vector<TaskRunnerEntry> m_taskRunnerTasks;

    // Source Control View (extends existing Git)
    HWND m_hwndSCMFileList = nullptr;
    HWND m_hwndSCMToolbar = nullptr;
    HWND m_hwndSCMMessageBox = nullptr;
    
    // Run and Debug View
    HWND m_hwndDebugConfigs = nullptr;
    HWND m_hwndDebugToolbar = nullptr;
    HWND m_hwndDebugVariables = nullptr;
    HWND m_hwndDebugCallStack = nullptr;
    HWND m_hwndDebugConsole = nullptr;
    // A1 agent panel host: transcript + input + send, docked as panel tab 4.
    HWND m_hwndAgentPanel = nullptr;
    HWND m_hwndAgentTranscript = nullptr;
    HWND m_hwndAgentInput = nullptr;
    HWND m_hwndAgentSendBtn = nullptr;
    bool m_agentPanelSeeded = false;
    // A5: when non-empty, the agent panel uses this workspace root instead of
    // the process current directory (used by --agent-e2e-test isolation).
    std::string m_agentRootOverride;
    // A6 sub-agent panel (tab 5).
    HWND m_hwndSubAgentList = nullptr;
    HWND m_hwndSubAgentSpawnInput = nullptr;
    bool m_debuggingActive;
    // m_breakpoints defined in Debugger State section with Breakpoint struct
    
    // Extensions View
    HWND m_hwndExtensionsList = nullptr;
    HWND m_hwndExtensionSearch = nullptr;
    HWND m_hwndExtensionDetails = nullptr;
    struct Extension {
        std::string id;
        std::string name;
        std::string version;
        std::string description;
        std::string author;
        bool installed;
        bool enabled;
    };
    std::vector<Extension> m_extensions;
    bool m_extensionsLoadInProgress = false;
    
    // Outline View (code structure)
    HWND m_hwndOutlineTree = nullptr;
    struct OutlineItem {
        std::string name;
        std::string type;  // function, class, variable, etc.
        int line;
        int column;
        std::vector<OutlineItem> children;
    };
    std::vector<OutlineItem> m_outlineItems;
    void createOutlineView(HWND hwndParent);
    void updateOutlineView();
    void parseCodeForOutline();
    void goToOutlineItem(int index);
    
    // Timeline View (file history)
    HWND m_hwndTimelineList = nullptr;
    struct TimelineEntry {
        std::string message;
        std::string author;
        std::string date;
        std::string commitHash;
        bool isGitCommit;
    };
    std::vector<TimelineEntry> m_timelineEntries;
    void createTimelineView(HWND hwndParent);
    void updateTimelineView();
    void loadGitHistory();
    void goToTimelineEntry(int index);
    
    // =========================================================================
    // VS Code-like UI Components
    // =========================================================================
    
    // Activity Bar (Far Left) - vertical icon bar for switching sidebar views
    static const int ACTIVITY_BAR_WIDTH = 48;
    HWND m_activityBarButtons[7]{};  // Explorer, Search, SCM, Debug, Extensions, Settings, Accounts
    int m_activeActivityBarButton;
    HBRUSH m_actBarBackgroundBrush = nullptr;
    HBRUSH m_actBarHoverBrush = nullptr;
    HBRUSH m_actBarActiveBrush = nullptr;
    static LRESULT CALLBACK ActivityBarButtonProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
    
    // Secondary Sidebar (Right) - AI Chat / Copilot area
    HWND m_hwndSecondarySidebar = nullptr;
    HWND m_hwndSecondarySidebarHeader = nullptr;
    HWND m_hwndCopilotChatInput = nullptr;
    HWND m_hwndCopilotChatOutput = nullptr;
    // Cross-process SetWindowTextW cache for IDC_COPILOT_CHAT_INPUT (1202).
    std::string m_copilotChatInputCache;
    // --chat-smoke state machine (IDT_CHAT_SMOKE). -1 = idle/off.
    int m_chatSmokePhase = -1;
    ULONGLONG m_chatSmokeStartMs = 0;
    size_t m_chatSmokeOutBaseline = 0;
    bool m_chatSmokeSawTokens = false;
    bool m_chatSmokeSawTokens2 = false;
    bool m_chatSmokeCancelOk = false;
    bool m_chatSmokeSecondReqCompleted = false;  // 2nd request reached terminal state (m_inferenceRunning cleared)
    bool m_chatSmokeEditorOk = false;
    bool m_chatSmokeModelOk = false;
    std::string m_chatSmokeReceiptPath;
    std::string m_chatSmokeModelId;
    std::string m_chatSmokeBackend;
    std::atomic<bool> m_chatSmokeFinalized{false};
    bool m_chatSmokeWatchdogTokensWritten = false;
    bool m_chatSmokeRetried = false;
    bool m_chatSmokeExplicitModel = false;
    std::string m_chatSmokeFeatures;
    bool m_chatSmokeFeaturesOk = true;
    ULONGLONG m_chatSmokePhaseStart = 0;
    // Outcome of the most recent chat request, recorded by the response callback.
    std::atomic<uint32_t> m_chatTokenEvents{0};
    std::atomic<int> m_chatLastOutcome{0};  // 0 pending, 1 success, -1 failure
    static LRESULT CALLBACK CopilotChatInputProc(HWND hwnd, UINT uMsg,
                                                 WPARAM wParam, LPARAM lParam);
    void installCopilotChatInputSubclass();
    AgentStepTimeline m_agentStepTimeline;
    HWND m_hwndCopilotSendBtn = nullptr;
    HWND m_hwndCopilotStopBtn = nullptr;
    HWND m_hwndCopilotClearBtn = nullptr;
    HWND m_hwndGenesisSourceCombo = nullptr;
    HWND m_hwndGenesisOpenBtn = nullptr;
    HWND m_hwndGenesisInsertBtn = nullptr;
    HWND m_hwndGenesisReplaceBtn = nullptr;
    HWND m_hwndGenesisCreateBtn = nullptr;
    HWND m_hwndGenesisDiffBtn = nullptr;
    HWND m_hwndGenesisCompileBtn = nullptr;
    std::vector<GenesisGeneratedArtifact> m_genesisArtifacts;
    int m_genesisArtifactIndex = 0;
    bool m_genesisSourceVisible = false;
    HWND m_hwndModelLabel = nullptr;
    HWND m_hwndModelSelector = nullptr;
    HWND m_hwndBackendSelector = nullptr;
    void onBackendSelectionChanged();
    HWND m_hwndGhostTextModelLabel = nullptr;
    HWND m_hwndGhostModelSelector = nullptr;
    HWND m_hwndAllowCloudGhostText = nullptr;
    HWND m_hwndMaxTokensCaption = nullptr;
    HWND m_hwndMaxTokensSlider = nullptr;
    HWND m_hwndMaxTokensSelector = nullptr;
    HWND m_hwndMaxTokensLabel = nullptr;
    HWND m_hwndContextCaption = nullptr;
    HWND m_hwndContextLabel = nullptr;
    HWND m_hwndContextSlider = nullptr;
    HWND m_hwndContextSelector = nullptr;
    HWND m_hwndReasoningLabel = nullptr;
    HWND m_hwndReasoningSelector = nullptr;
    HWND m_hwndWebBrowseToggle = nullptr;
    HWND m_hwndChatSessionTabs = nullptr;
    HWND m_hwndNewChatBtn = nullptr;
    HWND m_hwndCloseChatBtn = nullptr;
    HWND m_hwndRestoreChatBtn = nullptr;
    HWND m_hwndRollbackChatBtn = nullptr;
    bool m_secondarySidebarVisible;
    int m_secondarySidebarWidth;
    int m_currentMaxTokens;
    int m_currentContextTokens = 65536;
    ReasoningMode m_reasoningMode = ReasoningMode::Instant;
    bool m_webBrowsingEnabled = false;
    std::vector<ChatModelEntry> m_availableModels;
    ChatModelEntry m_selectedChatModel;
    ChatModelEntry m_ghostTextModel;
    ChatModelEntry m_pendingInferenceModel;
    GhostTextMode m_ghostTextMode = GhostTextMode::AutoLocal;
    bool m_allowCloudGhostText = false;
    std::unique_ptr<NativeGhostTextController> m_ghostText;
    std::vector<std::unique_ptr<NativeGhostTextController>> m_ghostTextInputs;
    std::string m_agenticChatLoadedModelPath;
    std::thread m_modelDiscoveryThread;
    uint64_t m_currentModelGenID = 0;
    std::shared_ptr<std::atomic_bool> m_modelDiscoveryCancel =
        std::make_shared<std::atomic_bool>(false);
    std::atomic_bool m_modelDiscoveryRunning{false};
    // Blocks COMCTL model-combo rebuilds for the whole chat Send?Stop/complete
    // window. Discovery WM_APP+106 can otherwise race invalidateNativeGhostText
    // + CB_RESETCONTENT into Request A and APPCRASH in comctl32 (0xC000041D).
    std::atomic_bool m_blockModelDiscoveryUi{false};
    // Model discovery results are delivered on the UI thread.  Keep the
    // newest result staged while either model combo's popup is open so that
    // CB_RESETCONTENT cannot tear down an active native dropdown.
    std::unique_ptr<ModelDiscoveryPayload> m_deferredModelDiscovery;
    bool m_modelDiscoveryUpdateDeferred = false;
    std::vector<std::pair<std::string, std::string>> m_chatHistory; // role, message
    // P0: shared_ptr ownership - an in-flight worker callback holds the
    // session alive by value even if the UI thread closes/clears the list.
    std::vector<std::shared_ptr<ChatSessionState>> m_chatSessions;
    std::vector<std::shared_ptr<ChatSessionState>> m_closedChatSessions;
    // P0: responseBuffer is written by the inference worker and read by the
    // UI timer thread (chat smoke) - every access must hold this mutex.
    mutable std::mutex m_responseBufferMutex;
    // P0: chat session registry (m_chatSessions/m_closedChatSessions) is
    // mutated by the UI thread and iterated by workers - registry access
    // holds this mutex. Distinct from m_responseBufferMutex.
    mutable std::mutex m_chatMutex;
    int m_activeChatSession = -1;
    int m_nextChatSessionId = 1;

    // AI Edit State
    CHARRANGE m_aiEditRange{};
    std::string m_aiEditOriginalText;
    std::string m_aiEditResult;
    bool m_aiEditPending = false;
    uint64_t m_aiEditRequest = 0;
    std::string m_aiEditFile;

    // AI Chat Panel
    HWND m_hwndAIChatPanel = nullptr;

    // Suppress TCN_SELCHANGE?switchChatSession while TabCtrl_DeleteAllItems /
    // InsertItem run; nested rebuilds AV in comctl32 during Request A.
    bool m_updatingChatSessionTabs = false;
    static LRESULT CALLBACK SecondarySidebarProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
    
    // Panel (Bottom) - Terminal, Output, Problems, Debug Console
    enum class PanelTab {
        Terminal = 0,
        Output = 1,
        Problems = 2,
        DebugConsole = 3,
        Agent = 4,
        Agents = 5
    };
    HWND m_hwndPanelContainer = nullptr;
    HWND m_hwndPanelTabs = nullptr;
    HWND m_hwndPanelToolbar = nullptr;
    HWND m_hwndPanelNewTerminalBtn = nullptr;
    HWND m_hwndPanelSplitTerminalBtn = nullptr;
    HWND m_hwndPanelKillTerminalBtn = nullptr;
    HWND m_hwndPanelMaximizeBtn = nullptr;
    HWND m_hwndPanelCloseBtn = nullptr;
    // Stable panel-body HWNDs (IDs 1302/1303) for P07 VisId probes.
    // Distinct from peer m_terminalPanes / legacy m_outputWindows strip.
    HWND m_hwndPanelTerminal = nullptr;
    HWND m_hwndPanelTerminalInput = nullptr;
    HWND m_hwndPanelTerminalExecute = nullptr;
    HWND m_hwndPanelOutput = nullptr;
    HWND m_hwndProblemsListView = nullptr;
    PanelTab m_activePanelTab = PanelTab::Terminal;
    bool m_panelVisible = true;
    bool m_panelMaximized = false;
    int m_panelHeight = 250;
    
    // Problems tracking
    struct ProblemItem {
        std::string file;
        int line;
        int column;
        std::string message;
        int severity;  // 0=Error, 1=Warning, 2=Info
    };
    std::vector<ProblemItem> m_problems;
    int m_errorCount;
    int m_warningCount;
    
    // Enhanced Status Bar items
    struct StatusBarInfo {
        std::string remoteName;       // e.g., "WSL: Ubuntu" or empty
        std::string branchName;       // e.g., "main"
        int syncAhead;                // commits ahead
        int syncBehind;               // commits behind
        int errors;
        int warnings;
        int line;
        int column;
        int spacesOrTabWidth;
        bool useSpaces;
        std::string encoding;         // e.g., "UTF-8"
        std::string eolSequence;      // e.g., "LF" or "CRLF"
        std::string languageMode;     // e.g., "C++", "Python"
        bool copilotActive;
        int copilotSuggestions;       // number of available suggestions
    };
    StatusBarInfo m_statusBarInfo;
    HWND m_statusBarParts[12]{};  // Individual status bar items for custom drawing
    
    // VS Code UI Creation/Update functions
    void createActivityBarUI(HWND hwndParent);
    void createSecondarySidebar(HWND hwndParent);
    void createPanel(HWND hwndParent);
    static LRESULT CALLBACK PanelContainerThemeProc(
        HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam,
        UINT_PTR uIdSubclass, DWORD_PTR dwRefData);
    void createEnhancedStatusBar(HWND hwndParent);
    
    // Agent ESP Panel
    void createESPPanel(HWND hwndParent);
    void updateESPPanel();
    void onESPEvent(const rawrxd::esp::Event& event);
    void toggleESPPanel();  // Ctrl+Shift+E

    void updateActivityBarState();
    void updateSecondarySidebarContent();
    void updatePanelContent();
    void updateEnhancedStatusBar();
    void updateProblemsPanel();
    
    void toggleSecondarySidebar();      // Ctrl+Alt+B
    void togglePanel();                  // Ctrl+J
    void ensurePanelVisible();           // show-only four-panel dock
    void layoutBottomDock();             // re-entrancy-safe IDC_PANEL_CONTAINER geometry
    void ensurePanelTabBodies();         // create-if-missing 1302/1303/1312/1305
    void maximizePanel();
    void restorePanel();
    
    void switchPanelTab(PanelTab tab);
    void addProblem(const std::string& file, int line, int col, const std::string& msg, int severity);
    void addProblem(const std::string& file, int line, const std::string& message, OutputSeverity severity);
    void clearProblems();
    void goToProblem(int index);
    
    void sendCopilotMessage(const std::string& message);
    void clearCopilotChat();
    void appendCopilotResponse(const std::string& response);
    
    void updateCursorPosition();
    void updateLanguageMode();
    void detectLanguageFromFile(const std::string& filePath);
    
    // File Explorer
    void createFileExplorer();
    void populateFileTree();
    void refreshFileExplorer();
    void expandTreeNode(HTREEITEM hItem);
    void onFileExplorerDoubleClick();
    void onFileExplorerRightClick();
    void showFileContextMenu(const std::string& filePath, bool isDirectory);
    void loadModelFromExplorer(const std::string& filePath);
    bool isModelFile(const std::string& filePath);
    HTREEITEM addTreeItem(HTREEITEM hParent, const std::string& text, const std::string& fullPath, bool isDirectory);
    void scanDirectory(const std::string& dirPath, HTREEITEM hParent);
    std::string getSelectedFilePath();

    // Model Chat Interface
    std::string sendMessageToModel(const std::string& message);
    void toggleChatMode();
    void appendChatMessage(const std::string& user, const std::string& message);
    bool trySendToOllama(const std::string& prompt, std::string& outResponse);

    // Ollama config
    std::string m_ollamaBaseUrl;      // e.g., http://localhost:11434
    std::string m_ollamaModelOverride; // if set, use this tag instead of deriving from filename

    // File Explorer members (additional)
    HIMAGELIST m_hImageList = nullptr;
    std::vector<FileExplorerItem> m_rootItems;
    std::string m_currentExplorerPath;
    HWND m_hwndFileExplorer = nullptr;  // Primary file explorer window
    
    // Model Chat state
    bool m_chatMode;
    
    // ========================================================================
    // DEDICATED POWERSHELL PANEL - Always Available PowerShell Console
    // ========================================================================
    
    // PowerShell Panel Window Handles
    HWND m_hwndPowerShellPanel = nullptr;           // Main PowerShell panel container
    HWND m_hwndPowerShellOutput = nullptr;          // PowerShell output/console area
    HWND m_hwndPowerShellInput = nullptr;           // PowerShell command input
    HWND m_hwndPowerShellToolbar = nullptr;         // PowerShell panel toolbar
    HWND m_hwndPowerShellStatusBar = nullptr;       // PowerShell status (version, execution policy)
    
    // PowerShell Panel Buttons
    HWND m_hwndPSBtnExecute = nullptr;              // Execute button
    HWND m_hwndPSBtnClear = nullptr;                // Clear console
    HWND m_hwndPSBtnStop = nullptr;                 // Stop execution
    HWND m_hwndPSBtnHistory = nullptr;              // Command history
    HWND m_hwndPSBtnRestart = nullptr;              // Restart PowerShell session
    HWND m_hwndPSBtnLoadRawrXD = nullptr;           // Load RawrXD.ps1 module
    HWND m_hwndPSBtnToggle = nullptr;               // Toggle panel visibility
    
    // PowerShell Panel State
    bool m_powerShellPanelVisible;
    bool m_powerShellPanelDocked;         // true=docked, false=floating
    bool m_powerShellSessionActive;
    bool m_powerShellRawrXDLoaded;
    int m_powerShellPanelHeight;          // Height when docked
    int m_powerShellPanelWidth;           // Width when floating
    std::string m_powerShellCurrentCommand;
    std::vector<std::string> m_powerShellCommandHistory;
    int m_powerShellHistoryIndex;
    size_t m_maxPowerShellHistory;
    
    // PowerShell Execution State
    bool m_powerShellExecuting;
    std::string m_powerShellCurrentOutput;
    HANDLE m_powerShellProcessHandle = nullptr;
    std::unique_ptr<Win32TerminalManager> m_dedicatedPowerShellTerminal;
    
    // PowerShell Panel Functions
    void createPowerShellPanel();
    void createPowerShellToolbar();
    void showPowerShellPanel();
    void hidePowerShellPanel();
    void togglePowerShellPanel();         // Ctrl+`
    void dockPowerShellPanel();
    void floatPowerShellPanel();
    void resizePowerShellPanel(int width, int height);
    void layoutPowerShellPanel();
    
    // PowerShell Execution
    void executePowerShellInput();
    void executePowerShellPanelCommand(const std::string& command);
    void stopPowerShellExecution();
    void clearPowerShellConsole();
    void appendPowerShellOutput(const std::string& text, COLORREF color = RGB(200, 200, 200));
    
    // PowerShell History Management
    void addPowerShellHistory(const std::string& command);
    void navigatePowerShellHistoryUp();
    void navigatePowerShellHistoryDown();
    void showPowerShellHistory();
    
    // PowerShell Session Management
    void startPowerShellSession();
    void restartPowerShellSession();
    void stopPowerShellSession();
    bool isPowerShellSessionActive() const;
    void updatePowerShellStatus();
    
    // RawrXD.ps1 Integration
    void loadRawrXDModule();
    void unloadRawrXDModule();
    void executeRawrXDCommand(const std::string& command);
    void quickLoadGGUFModel();            // Quick model loader dialog
    void quickInference();                 // Quick inference dialog
    
    // PowerShell Panel Helpers
    void initializePowerShellPanel();
    void updatePowerShellPanelLayout(int mainWidth, int mainHeight);
    std::string getPowerShellPrompt();
    void scrollPowerShellOutputToBottom();
    static LRESULT CALLBACK PowerShellPanelProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
    static LRESULT CALLBACK PowerShellInputProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
    static LRESULT CALLBACK TerminalInputProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);

    // ========================================================================
    // DEBUGGER IMPLEMENTATION
    // ========================================================================
    
    // Debugger UI Creation & Management
    void createDebuggerUI();
    void updateDebuggerUI();
    void toggleDebugger();
    void attachDebugger();
    void detachDebugger();
    
    // ========================================================================
    // AI CHAT PANEL IMPLEMENTATION
    // ========================================================================
    
    void createChatPanel();
    void HandleCopilotSend();
    void HandleCopilotStop();
    void HandleCopilotClear();
    void createGenesisSourceControls();
    void adoptGenesisGeneratedArtifacts();
    void clearGenesisGeneratedArtifacts();
    void handleGenesisSourceCommand(int id);
    void onGenesisSourceSelectionChanged();
    bool genesisSourceActionsVisible() const { return m_genesisSourceVisible && !m_genesisArtifacts.empty(); }
    void handleCopilotUiUpdate(int sessionId, uint64_t generation,
                               const std::string& response, bool complete);
    // Legacy agent-loop messages do not own the Ollama generation fence.
    // They remain supported, while ChatWindow callbacks use the overload
    // above with a nonzero generation.
    void handleCopilotUiUpdate(int sessionId, const std::string& response,
                               bool complete);
    void HandleCopilotStreamUpdate(const char* token, size_t length = 0);
    void populateModelSelector();
    void onModelSelectionChanged();
    void onGhostTextSelectionChanged();
    void onGhostTextCloudConsentChanged();
    void onModelDiscoveryComplete(ModelDiscoveryPayload* discovered);
    void flushDeferredModelDiscoveryIfIdle();
    void onMaxTokensChanged(int newValue);
    void onContextPresetChanged();
    void onReasoningModeChanged();
    void onWebBrowsingChanged();
    void updateReasoningControls();
    void updateContextControls();
    int effectiveMaxTokensForPrompt(const std::string& prompt) const;
    void initializeNativeGhostText();
    bool handleNativeGhostTextMessage(UINT message, WPARAM wParam, LPARAM lParam);
    void invalidateNativeGhostText();
    void notifyGhostTextInputChanged(HWND input);
    void createChatSession(const std::string& title = "");
    void switchChatSession(int index);
    void updateChatSessionTabs();
    void closeActiveChatSession();
    void restoreClosedChatSession();
    void checkpointActiveChat(const std::string& reason);
    void rollbackActiveChat();
    bool saveChatLog(const std::string& requestedPath = {});
    ChatSessionState* activeChatSession();
    
    // Debugger Execution Control
    void pauseExecution();
    void resumeExecution();
    void stepOverExecution();
    void stepIntoExecution();
    void stepOutExecution();
    void restartDebugger();
    void stopDebugger();
    
    // Breakpoint Management
    void addBreakpoint(const std::string& file, int line);
    void toggleBreakpoint(const std::string& file, int line);
    void updateBreakpointList();
    void clearAllBreakpoints();
    
    // Watch Expression Management
    void addWatchExpression(const std::string& expression);
    void removeWatchExpression(const std::string& expression);
    void updateWatchList();
    void evaluateWatch(WatchItem& item);
    
    // Variable & Stack Inspection
    void updateVariables();
    void updateCallStack();
    void updateMemoryView();
    void expandVariable(const std::string& name);
    void collapseVariable(const std::string& name);
    
    // Debugger Commands
    void debuggerStepCommand(const std::string& command);
    void debuggerSetVariable(const std::string& name, const std::string& value);
    void debuggerInspectMemory(uint64_t address, size_t bytes);
    void debuggerEvaluateExpression(const std::string& expression);
    
    // Debugger Callbacks
    void onDebuggerBreakpoint(const std::string& file, int line);
    void onDebuggerException(const std::string& message);
    void onDebuggerOutput(const std::string& text);
    void onDebuggerContinued();
    void onDebuggerTerminated();
    
    // Helper Methods
    std::string formatDebuggerValue(const std::string& value, const std::string& type);
    bool isBreakpointAtLine(const std::string& file, int line) const;
    void highlightDebuggerLine(const std::string& file, int line);
    void clearDebuggerHighlight();
    LRESULT handleESPEvent(WPARAM wParam, LPARAM lParam);
    LRESULT handleAgenticLoopProgress(WPARAM wParam, LPARAM lParam);
    LRESULT handleAgenticLoopToolResult(WPARAM wParam, LPARAM lParam);
    LRESULT handleAgenticLoopComplete(WPARAM wParam, LPARAM lParam);
    LRESULT handleLegacyAgentComplete(WPARAM wParam, LPARAM lParam);

private:
    // Agent ESP Telemetry
    rawrxd::esp::Bus m_espBus;
    std::unique_ptr<rawrxd::esp::Recorder> m_espRecorder;
    std::atomic<bool> m_espActive{false};
    HWND m_hwndESPPanel = nullptr;
    HWND m_hwndESPList = nullptr;
    std::vector<rawrxd::esp::Event> m_espEvents; // Recent events for display
    static constexpr size_t MAX_ESP_EVENTS = 1000;
    std::mutex m_espEventsMutex;
    // Presentation-level idempotence. Raw CLI output and the structured ESP
    // recorder can both reach the UI; a request/sequence pair is rendered
    // once while the raw JSONL evidence remains untouched on disk.
    std::unordered_set<std::string> m_espDisplayedKeys;
    uint64_t m_espRequestId = 1;

    // Debugger UI Components
    HWND m_hwndDebuggerContainer = nullptr;
    HWND m_hwndDebuggerTabs = nullptr;
    HWND m_hwndDebuggerBreakpoints = nullptr;
    HWND m_hwndDebuggerWatch = nullptr;
    HWND m_hwndDebuggerVariables = nullptr;
    HWND m_hwndDebuggerStackTrace = nullptr;
    HWND m_hwndDebuggerMemory = nullptr;
    HWND m_hwndDebuggerToolbar = nullptr;
    HWND m_hwndDebuggerInput = nullptr;
    HWND m_hwndDebuggerStatus = nullptr;
    
    // Debugger State
    bool m_debuggerEnabled;
    bool m_debuggerAttached;
    bool m_debuggerPaused;
    std::string m_debuggerCurrentFile;
    int m_debuggerCurrentLine;
    COLORREF m_debuggerBreakpointColor;
    COLORREF m_debuggerCurrentLineColor;
    
    // Breakpoints
    std::vector<Breakpoint> m_breakpoints;
    
    // Call Stack
    std::vector<StackFrame> m_callStack;
    
    // Variables
    std::vector<Variable> m_watchVariables;
    std::vector<Variable> m_localVariables;
    
    // Watch List
    std::vector<WatchItem> m_watchList;
    
    // Debugger Configuration
    bool m_debuggerBreakOnException;
    bool m_debuggerBreakOnError;
    bool m_debuggerBreakOnWarning;
    uint64_t m_debuggerMaxMemory;
    int m_debuggerRefreshRate;
    
    // Debugger History
    std::vector<std::string> m_debuggerCommandHistory;
    size_t m_debuggerHistoryIndex;

    // Native WaitForDebugEvent backend (product path; not UI mock).
    std::unique_ptr<rawrxd::Win32NativeDebugBackend> m_nativeDebug;
    std::string m_nativeDebuggeePath;
    int m_nativeDebugSettleTicks = 0;
    void ensureNativeDebugBackend();
    bool launchNativeDebuggee();
    void applyNativeDebugSnapshot(const rawrxd::NativeDebugSnapshot& snap);
    LRESULT handleNativeDebugState(WPARAM wParam, LPARAM lParam);
};
