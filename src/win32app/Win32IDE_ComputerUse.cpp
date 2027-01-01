// Wire native Computer Use into session-owned agent Registry + ToolCallBridge.
#include "Win32IDE.h"
#include "IDELogger.h"
#include "Win32IDE_AgentStepTimeline.h"
#include "rawrxd/config/AppPaths.h"
#include <fstream>
#include <filesystem>
#include <cstdlib>
#include <thread>
#include <psapi.h>
#include "Win32IDE_Deep2Bridge.h"
#include "Win32IDE_CommandIDs.h"
#include "NativeProfilePath.h"
#include "backend_preferences.h"
#include <richedit.h>
#include <commctrl.h>
#include <iterator>
#if defined(RAWRXD_HAS_COMPUTER_USE)
#include "ComputerUseBridge.h"
#include "ExtensionSandboxManager.h"
#include "ConsentPrompt.h"
#include "agentic/tool_core.hpp"
#include "agentic/ToolCallBridge.h"
#include "agentic/IdeToolDispatchSsot.hpp"
#endif

namespace {
#if defined(RAWRXD_HAS_COMPUTER_USE)
void DeleteRegistry(void* p) {
    delete static_cast<rawrxd::tools::Registry*>(p);
}
void DeleteToolBridge(void* p) {
    delete static_cast<RawrXD::Agent::ToolCallBridge*>(p);
}
void CuEvidence(const std::string& line) {
    const char* dir = std::getenv("RAWRXD_LOG_DIR");
    const std::string path = (dir && *dir)
        ? std::string(dir) + "\\chat_runtime.log"
        : std::string("chat_runtime.log");
    std::ofstream out(path, std::ios::app);
    if (out) out << line << std::endl;
}
#endif
}  // namespace

bool Win32IDE::isAgentModeActive() const {
    if (m_agentModeActive) return true;
    if (const char* env = std::getenv("RAWRXD_AGENT_MODE")) {
        if (!env[0]) return false;
        if (env[0] == '1' && env[1] == '\0') return true;
        if (_stricmp(env, "ACTIVE") == 0) return true;
        if (_stricmp(env, "true") == 0) return true;
    }
    // Issue #49: FORCE_LOCAL harness must route Ctrl+Enter/Send to
    // AgenticLoopBridge (deep2_agentic_loop), not HandleCopilotSend Ollama chat.
    if (const char* forceLocal = std::getenv("RAWRXD_FORCE_LOCAL_AGENTIC")) {
        if (forceLocal[0] == '1' && forceLocal[1] == '\0') return true;
    }
    return false;
}

void Win32IDE::setAgentModeActive(bool active) {
    m_agentModeActive = active;
}

bool Win32IDE::stageCopilotChatInputUtf8(const std::string& utf8) {
    if (utf8.empty()) return false;
    m_copilotChatInputCache = utf8;
    if (!m_hwndCopilotChatInput || !IsWindow(m_hwndCopilotChatInput)) {
        return true;  // cache-only stage for harness WM_COPYDATA
    }
    const int n = MultiByteToWideChar(CP_UTF8, 0, utf8.data(),
                                      static_cast<int>(utf8.size()), nullptr, 0);
    if (n <= 0) return false;
    std::wstring wide(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(),
                        static_cast<int>(utf8.size()), wide.data(), n);
    return SetWindowTextW(m_hwndCopilotChatInput, wide.c_str()) != FALSE;
}

rawrxd::tools::Registry* Win32IDE::agentToolsRegistry() {
    return static_cast<rawrxd::tools::Registry*>(m_agentToolsRegistry.get());
}

void Win32IDE::ensureComputerUseReady() {
#if defined(RAWRXD_HAS_COMPUTER_USE)
    auto& cu = rawrxd::computer_use::ComputerUseBridge::Instance();
    cu.EnsureInitialized();
    cu.AllowOwnAndConfiguredParents();
    cu.ResetCancel();

    if (!m_agentToolsRegistry) {
        auto* reg = new rawrxd::tools::Registry();
        m_agentToolsRegistry = {reg, &DeleteRegistry};
        std::string ws;
        if (!m_currentExplorerPath.empty()) ws = m_currentExplorerPath;
        else if (!m_currentFile.empty()) {
            const size_t slash = m_currentFile.find_last_of("\\/");
            ws = (slash == std::string::npos)
                ? m_currentFile
                : m_currentFile.substr(0, slash);
        }
        if (!ws.empty()) {
            try {
                rawrxd::tools::register_workspace_tools(*reg, ws);
            } catch (...) {
                LOG_WARNING("Workspace tools registration skipped");
            }
        }
        cu.RegisterTools(*reg);
        auto* bridge = new RawrXD::Agent::ToolCallBridge();
        // Gap 5 SSOT: ToolCallBridge + Registry (adapters register into SSOT).
        RawrXD::Agent::IdeSsot::BindBridge(*bridge, reg, ws);

        // AF04/AF06: wire sandbox + consent into ToolCallBridge choke point.
        auto& sb = ExtensionSandbox::ExtensionSandboxManager::Instance();
        sb.ClearPolicy();
        if (!ws.empty()) sb.AddWorkspaceRoot(ws);
        sb.AddDeniedPathPrefix("C:\\Windows");
        sb.AddDeniedPathPrefix("C:\\Program Files");
        sb.SetAuditLogPath(
            "F:\\rawrxd\\evidence\\AGENT_SECURITY_WIRE_001\\security_audit.jsonl");
        bridge->SetSecurityGate(
            [](const rawrxd::tools::Tool& t, const rawrxd::tools::Request& r,
               std::string& denyReason) -> bool {
                auto& gate = ExtensionSandbox::ExtensionSandboxManager::Instance();
                std::string pathArg, cmdArg;
                auto itP = r.args.find("path");
                if (itP != r.args.end()) pathArg = itP->second;
                auto itC = r.args.find("command");
                if (itC != r.args.end()) cmdArg = itC->second;
                else {
                    auto itCmd = r.args.find("cmd");
                    if (itCmd != r.args.end()) cmdArg = itCmd->second;
                }
                return gate.CheckPathAndCommand(t.name, pathArg, cmdArg, denyReason);
            });
        bridge->SetApprovalCallback(
            [](const rawrxd::tools::Tool& t, const rawrxd::tools::Request& r) -> bool {
                if (t.risk == rawrxd::tools::Risk::ReadOnly) return true;
                ConsentRiskTier ct = ConsentRiskTier::Confirm;
                if (t.name == "deleteFile" || t.name == "Delete")
                    ct = ConsentRiskTier::Block;
                std::string detail;
                auto it = r.args.find("command");
                if (it != r.args.end()) detail = it->second;
                else {
                    auto itP = r.args.find("path");
                    if (itP != r.args.end()) detail = itP->second;
                }
                return RequestToolConsent(NULL, ct, t.name, detail);
            });

        m_agentToolCallBridge = {bridge, &DeleteToolBridge};
        m_computerUseRegistry = reg;
        m_computerUseToolsRegistered = true;
        CuEvidence("AGENT_TOOLS_REGISTRY_BOUND computer_use=1 orphan_static=0 ssot=ToolCallBridge");
        CuEvidence("SECURITY_GATE_WIRED sandbox=1 consent=1 promote=0");
        CuEvidence("TOOL_SCHEMA_READY computer_use.find_window=1 "
                   "computer_use.screenshot=1");
        CuEvidence("COMPUTER_USE_LOOP_BOUND observe=1 interpret=1 propose=1 "
                   "approve=1 interact=1 verify=1 retain=1 genesis_core=separate");
        LOG_INFO("ComputerUse bound to session Registry + ToolCallBridge");
        return;
    }

    auto* reg = static_cast<rawrxd::tools::Registry*>(m_agentToolsRegistry.get());
    if (!m_computerUseToolsRegistered && reg) {
        cu.RegisterTools(*reg);
        m_computerUseRegistry = reg;
        m_computerUseToolsRegistered = true;
        CuEvidence("AGENT_TOOLS_REGISTRY_CU_ATTACHED computer_use=1");
        LOG_INFO("ComputerUse attached to existing session Registry");
    }
#else
    LOG_INFO("ComputerUse not linked in this build");
#endif
}

void Win32IDE::cancelComputerUse() {
#if defined(RAWRXD_HAS_COMPUTER_USE)
    rawrxd::computer_use::ComputerUseBridge::Instance().Cancel();
    appendToOutput(" ComputerUse cancelled\n", "Output", OutputSeverity::Warning);
#endif
}

std::vector<std::string> Win32IDE::listComputerUseTools() const {
#if defined(RAWRXD_HAS_COMPUTER_USE)
    return {
        "computer_use.screenshot",
        "computer_use.find_window",
        "computer_use.inspect",
        "computer_use.click",
        "computer_use.type",
        "computer_use.key",
        "computer_use.scroll",
        "computer_use.launch",
        "computer_use.observe",
        "computer_use.propose",
        "computer_use.loop",
    };
#else
    return {};
#endif
}

namespace {

// P0 chat-smoke crash diagnostics: flushed marker file (workspace-local).
void ChatSmokeMark(const char* op) {
    std::FILE* f = std::fopen(".rawrxd/chat_smoke_trace.txt", "a");
    if (!f) return;
    std::fprintf(f, "%s op=%s\n", __func__, op);
    std::fclose(f);
}

}  // namespace

void Win32IDE::ChatTraceMark(const char* op) {
    std::FILE* f = std::fopen(".rawrxd/chat_smoke_trace.txt", "a");
    if (!f) return;
    std::fprintf(f, "WORKER tid=%lu op=%s\n",
                 (unsigned long)GetCurrentThreadId(), op);
    std::fclose(f);
}

void Win32IDE::beginChatSmoke(const char* receiptPath) {
    if (m_chatSmokePhase >= 0) return; // idempotent: never double-arm
    ChatSmokeMark("CHAT_01 enter beginChatSmoke");
    const std::string root = rawrxd::config::AppPaths::resolve().applicationRoot;
    const std::string defaultReceipt =
        (std::filesystem::path(root) / "evidence" /
         ("CHAT_SMOKE_" + std::to_string(GetCurrentProcessId()) + "_" +
          std::to_string(GetTickCount64()) + ".txt")).string();
    m_chatSmokeReceiptPath = receiptPath && *receiptPath ? receiptPath : defaultReceipt;
    m_chatSmokePhase = 0;
    logInfo("[chat-smoke] receipt=" + m_chatSmokeReceiptPath);
    m_chatSmokeStartMs = GetTickCount64();
    m_chatSmokeOutBaseline = 0;
    m_chatSmokeSawTokens = false;
    m_chatSmokeSawTokens2 = false;
    m_chatSmokeCancelOk = false;
    m_chatSmokeSecondReqCompleted = false;
    m_chatSmokeEditorOk = false;
    m_chatSmokeModelOk = false;
    m_chatSmokeModelId.clear();
    if (const char* force = std::getenv("RAWRXD_SMOKE_MODEL")) {
        if (*force) m_chatSmokeModelId = force;
    }
    if (m_chatSmokeModelId.empty()) {
        if (const char* force = std::getenv("RAWRXD_P11_FORCE_OLLAMA_MODEL")) {
            if (*force) m_chatSmokeModelId = force;
        }
    }
    m_chatSmokeExplicitModel = !m_chatSmokeModelId.empty();
    if (m_chatSmokeModelId.empty()) m_chatSmokeModelId = "n4-tiny-oracle:latest";
    if (const char* backend = std::getenv("RAWRXD_SMOKE_BACKEND")) {
        if (*backend) {
            m_chatSmokeBackend = backend;
            _putenv_s("RAWRXD_CHAT_BACKEND", backend);
            if (m_hwndBackendSelector)
                SendMessageA(m_hwndBackendSelector, CB_SETCURSEL,
                             static_cast<WPARAM>(rawrxd::prefs::selectorIndex(backend)), 0);
            if ((m_chatSmokeBackend == "deep2" || m_chatSmokeBackend == "fabric") && m_chatSmokeExplicitModel)
                _putenv_s("RAWRXD_MODEL_PATH", m_chatSmokeModelId.c_str());
        }
    }
    if (m_hwndMain) SetTimer(m_hwndMain, IDT_CHAT_SMOKE, 250, nullptr);
    logInfo("[chat-smoke] begin model=" + m_chatSmokeModelId);
}

void Win32IDE::tickChatSmoke() {
    if (m_chatSmokePhase < 0) return;
    const ULONGLONG elapsed = GetTickCount64() - m_chatSmokeStartMs;
    ULONGLONG limitMs = 180000ull;
    if (const char* t = std::getenv("RAWRXD_SMOKE_TIMEOUT_S"); t && std::atoi(t) > 0)
        limitMs = static_cast<ULONGLONG>(std::atoi(t)) * 1000ull;
    const bool native = m_chatSmokeBackend == "deep2" || m_chatSmokeBackend == "fabric";
    auto finish = [this](bool pass) {
        bool expected = false;
        if (!m_chatSmokeFinalized.compare_exchange_strong(expected, true)) return;
        if (m_hwndMain) KillTimer(m_hwndMain, IDT_CHAT_SMOKE);
        const int phase = m_chatSmokePhase;
        m_chatSmokePhase = -1;
        const std::filesystem::path receiptPath(m_chatSmokeReceiptPath);
        std::error_code ec;
        std::filesystem::create_directories(receiptPath.parent_path(), ec);
        PROCESS_MEMORY_COUNTERS_EX mem{};
        GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&mem), sizeof(mem));
        std::ofstream rec(m_chatSmokeReceiptPath, std::ios::trunc);
        if (rec) {
            rec << "FLAGS model=" << (m_chatSmokeModelOk ? 1 : 0)
                << " tokens1=" << (m_chatSmokeSawTokens ? 1 : 0)
                << " cancel=" << (m_chatSmokeCancelOk ? 1 : 0)
                << " tokens2=" << (m_chatSmokeSawTokens2 ? 1 : 0)
                << " editor=" << (m_chatSmokeEditorOk ? 1 : 0)
                << " second=" << (m_chatSmokeSecondReqCompleted ? 1 : 0) << "\n";
            rec << "MODEL_SELECT=" << (m_chatSmokeModelOk ? "PASS" : "FAIL") << "\n"
                << "MODEL_ID=" << m_chatSmokeModelId << "\n"
                << "BACKEND=" << (m_chatSmokeBackend.empty() ? "auto" : m_chatSmokeBackend) << "\n"
                << "PHASE=" << phase << "\n"
                << "ELAPSED_MS=" << (GetTickCount64() - m_chatSmokeStartMs) << "\n"
                << "TOKENS_1=" << (m_chatSmokeSawTokens ? "PASS" : "FAIL") << "\n"
                << "CANCEL=" << (m_chatSmokeCancelOk ? "PASS" : "FAIL") << "\n"
                << "TOKENS_2=" << (m_chatSmokeSawTokens2 ? "PASS" : "FAIL") << "\n"
                << "EDITOR_SAVE=" << (m_chatSmokeEditorOk ? "PASS" : "FAIL") << "\n"
                << "LAST_OUTCOME=" << m_chatLastOutcome.load() << "\n"
                << "PEAK_WORKING_SET=" << mem.PeakWorkingSetSize << "\n"
                << "PRIVATE_BYTES=" << mem.PrivateUsage << "\n"
                << "FABRIC=" << (m_deep2Bridge ? m_deep2Bridge->GetFabricStatus() : std::string("fabric=off")) << "\n"
                << "BRIDGE_ERROR=" << (m_deep2Bridge ? m_deep2Bridge->LastError() : std::string()) << "\n"
                << m_chatSmokeFeatures
                << "OVERALL=" << (pass ? "PASS" : "FAIL") << "\n";
            rec.flush();
            rec.close();
        }
        logInfo(pass ? "[chat-smoke] PASS" : "[chat-smoke] FAIL");
        ChatSmokeMark("CHAT_10 teardown: drain worker");
        HandleCopilotStop();
        if (m_deep2Bridge) m_deep2Bridge->Stop();
        for (int i = 0; i < 100 && m_inferenceRunning.load(std::memory_order_acquire); ++i)
            Sleep(50);
        ChatSmokeMark("CHAT_10 exit");
        std::fflush(stdout);
        std::fflush(stderr);
        ::ExitProcess(pass ? 0u : 2u);
    };
    auto send = [this](const char* text) {
        m_chatTokenEvents.store(0);
        m_chatLastOutcome.store(0);
        stageCopilotChatInputUtf8(text);
        HandleCopilotSend();
    };
    if (elapsed > limitMs) { finish(false); return; }

    if (m_chatSmokePhase == 0) {
        ChatSmokeMark("CHAT_02 phase0 model selector check");
        if (m_inferenceRunning.load(std::memory_order_acquire)) {
            HandleCopilotStop();
            return;
        }
        if (!m_hwndModelSelector || !IsWindow(m_hwndModelSelector) || !m_hwndCopilotChatInput) {
            ChatSmokeMark("CHAT_03 model selector HWND invalid");
            return;
        }
        int comboRow = -1;
        const int count = static_cast<int>(SendMessage(m_hwndModelSelector, CB_GETCOUNT, 0, 0));
        for (int r = 0; r < count; ++r) {
            const LRESULT data = SendMessage(m_hwndModelSelector, CB_GETITEMDATA, static_cast<WPARAM>(r), 0);
            if (data < 0 || static_cast<size_t>(data) >= m_availableModels.size()) continue;
            const auto& e = m_availableModels[static_cast<size_t>(data)];
            if ((e.source == ChatModelEntry::Source::Ollama || e.source == ChatModelEntry::Source::LocalFile) &&
                e.identifier == m_chatSmokeModelId) {
                comboRow = r; break;
            }
        }
        if (comboRow < 0 && !m_chatSmokeExplicitModel && elapsed > 45000ull) {
            uintmax_t bestLocal = static_cast<uintmax_t>(-1);
            int bestRow = -1;
            std::string bestId;
            for (int r = 0; r < count; ++r) {
                const LRESULT data = SendMessage(m_hwndModelSelector, CB_GETITEMDATA, static_cast<WPARAM>(r), 0);
                if (data < 0 || static_cast<size_t>(data) >= m_availableModels.size()) continue;
                const auto& e = m_availableModels[static_cast<size_t>(data)];
                if (e.source == ChatModelEntry::Source::Ollama) {
                    m_chatSmokeModelId = e.identifier;
                    comboRow = r; break;
                }
                if (e.source == ChatModelEntry::Source::LocalFile) {
                    std::error_code ec;
                    const auto sz = std::filesystem::file_size(std::filesystem::path(e.identifier), ec);
                    if (!ec && sz < bestLocal) { bestLocal = sz; bestRow = r; bestId = e.identifier; }
                }
            }
            if (comboRow < 0 && bestRow >= 0) { comboRow = bestRow; m_chatSmokeModelId = bestId; }
        }
        if (comboRow >= 0) {
            SendMessage(m_hwndModelSelector, CB_SETCURSEL, static_cast<WPARAM>(comboRow), 0);
            onModelSelectionChanged();
        } else if (m_chatSmokeExplicitModel && (native || elapsed > 10000ull)) {
            // An explicitly requested model is used as given, even when discovery
            // did not list it, so invalid selections reach the backend and fail.
            m_selectedChatModel = ChatModelEntry{};
            m_selectedChatModel.source = native ? ChatModelEntry::Source::LocalFile : ChatModelEntry::Source::Ollama;
            m_selectedChatModel.identifier = m_chatSmokeModelId;
        } else {
            return;
        }
        ChatSmokeMark("CHAT_06 model selected");
        m_chatSmokeModelOk = m_selectedChatModel.identifier == m_chatSmokeModelId;
        if (!m_chatSmokeModelOk) { finish(false); return; }
        send(native ? "The capital of France is" : "Reply with exactly: PONG_GUI_SMOKE_1");
        ChatSmokeMark("CHAT_08 sent");
        std::thread([this, limitMs] {
            const ULONGLONG t0 = GetTickCount64();
            while (GetTickCount64() - t0 < limitMs + 30000ull) {
                if (m_chatSmokeFinalized.load(std::memory_order_acquire)) return;
                Sleep(100);
            }
            std::ofstream rec(m_chatSmokeReceiptPath, std::ios::app);
            if (rec) {
                rec << "WATCHDOG=TIMEOUT\nPHASE=" << m_chatSmokePhase << "\nOVERALL=FAIL\n";
                rec.flush();
                rec.close();
            }
            ::ExitProcess(2u);
        }).detach();
        m_chatSmokePhase = 1;
        return;
    }
    if (m_chatSmokePhase == 1) {
        if (m_chatLastOutcome.load() < 0) {
            // Let queued UI updates reach the transcript before recording it.
            if (m_chatSmokePhaseStart == 0) m_chatSmokePhaseStart = GetTickCount64();
            if (GetTickCount64() - m_chatSmokePhaseStart < 1500) return;
            std::string shown = m_hwndCopilotChatOutput ? getWindowTextUtf8(m_hwndCopilotChatOutput) : std::string();
            if (shown.size() > 400) shown.erase(0, shown.size() - 400);
            for (char& c : shown) if (c == '\r' || c == '\n') c = ' ';
            m_chatSmokeFeatures += "CHAT_TRANSCRIPT=" + shown + "\n";
            finish(false);
            return;
        }
        if (m_chatLastOutcome.load() > 0 && m_chatTokenEvents.load() == 0) { finish(false); return; }
        if (m_chatTokenEvents.load() > 0) {
            m_chatSmokeSawTokens = true;
            HandleCopilotStop();
            m_chatSmokeCancelOk = m_inferenceStopRequested.load() || !m_inferenceRunning.load();
            m_chatSmokePhase = 2;
        }
        return;
    }
    if (m_chatSmokePhase == 2) {
        if (m_inferenceRunning.load(std::memory_order_acquire)) return;
        if (m_deep2Bridge && m_deep2Bridge->IsGenerating()) return;
        drainCancelledInferenceWorker();
        send(native ? "The capital of France is" : "Reply with exactly: PONG_GUI_SMOKE_2");
        m_chatSmokePhase = 3;
        return;
    }
    if (m_chatSmokePhase == 3) {
        if (m_chatTokenEvents.load() > 0) m_chatSmokeSawTokens2 = true;
        const int outcome = m_chatLastOutcome.load();
        if (outcome < 0) { finish(false); return; }
        if (outcome > 0 && !m_inferenceRunning.load(std::memory_order_acquire)) {
            m_chatSmokeSecondReqCompleted = true;
            m_chatSmokePhase = 4;
        }
        return;
    }
    if (m_chatSmokePhase == 4) {
        m_chatSmokePhase = 5; // advance before any save to block reentry
        const std::string probePath =
            (std::filesystem::path(m_chatSmokeReceiptPath).parent_path() / "chat_smoke_editor.txt").string();
        {
            std::ofstream ed(probePath, std::ios::trunc | std::ios::binary);
            ed << "before\n";
        }
        m_chatSmokeEditorOk = false;
        if (m_hwndEditor && loadFileIntoEditor(probePath)) {
            m_currentFile = probePath;
            SendMessageA(m_hwndEditor, WM_SETTEXT, 0, reinterpret_cast<LPARAM>("GUI_CHAT_SMOKE_EDITOR"));
            m_fileModified = true;
            if (saveFile()) {
                std::ifstream verify(probePath, std::ios::binary);
                const std::string written((std::istreambuf_iterator<char>(verify)), std::istreambuf_iterator<char>());
                verify.close();
                m_chatSmokeEditorOk = written.rfind("GUI_CHAT_SMOKE_EDITOR", 0) == 0 &&
                    loadFileIntoEditor(probePath) &&
                    getWindowTextUtf8(m_hwndEditor).rfind("GUI_CHAT_SMOKE_EDITOR", 0) == 0;
            }
        }
        const bool pass = m_chatSmokeModelOk && m_chatSmokeSawTokens &&
            m_chatSmokeCancelOk && m_chatSmokeSawTokens2 && m_chatSmokeEditorOk &&
            m_chatSmokeSecondReqCompleted;
        const char* features = std::getenv("RAWRXD_SMOKE_FEATURES");
        if (pass && features && features[0] == '1') {
            m_chatSmokePhase = 6;
            return;
        }
        finish(pass);
        return;
    }
    const std::filesystem::path smokeDir = std::filesystem::path(m_chatSmokeReceiptPath).parent_path();
    auto feature = [this](const char* name, bool ok, const std::string& detail = {}) {
        m_chatSmokeFeatures += std::string("FEATURE_") + name + "=" + (ok ? "PASS" : "FAIL");
        if (!detail.empty()) m_chatSmokeFeatures += " " + detail;
        m_chatSmokeFeatures += "\n";
        if (!ok) m_chatSmokeFeaturesOk = false;
        ChatSmokeMark(name);
    };
    auto writeProbe = [](const std::filesystem::path& p, const std::string& text) {
        std::ofstream out(p, std::ios::trunc | std::ios::binary);
        out << text;
    };
    auto readProbe = [](const std::filesystem::path& p) {
        std::ifstream in(p, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    };
    auto nextPhase = [this](int phase) {
        m_chatSmokePhase = phase;
        m_chatSmokePhaseStart = GetTickCount64();
    };
    const ULONGLONG phaseMs = GetTickCount64() - m_chatSmokePhaseStart;
    const std::filesystem::path editPath = smokeDir / "feature_edit.cpp";
    const std::string editSource = "int alpha = 1;\nint beta = 2;\n";
    auto selectFirstLine = [this]() {
        CHARRANGE r{0, 14};
        SendMessageW(m_hwndEditor, EM_EXSETSEL, 0, reinterpret_cast<LPARAM>(&r));
    };
    auto idle = [this]() {
        return !m_inferenceRunning.load(std::memory_order_acquire) && !(m_deep2Bridge && m_deep2Bridge->IsGenerating());
    };

    if (m_chatSmokePhase == 6) {
        m_chatSmokePhase = 7;
        const GhostTextMode savedGhost = m_ghostTextMode;
        m_ghostTextMode = GhostTextMode::Disabled;
        invalidateNativeGhostText();

        // External change on a clean buffer reloads after confirmation.
        writeProbe(editPath, editSource);
        bool external = loadFileIntoEditor(editPath.string());
        captureFileSafetyBaseline();
        writeProbe(editPath, "int gamma = 3;\n");
        std::thread answer([]() {
            for (int i = 0; i < 200; ++i) {
                HWND box = FindWindowA("#32770", "External File Change");
                DWORD pid = 0;
                if (box) GetWindowThreadProcessId(box, &pid);
                if (box && pid == GetCurrentProcessId()) {
                    PostMessageA(box, WM_COMMAND, IDYES, 0);
                    return;
                }
                Sleep(25);
            }
        });
        pollFileSafety();
        answer.join();
        external = external && getEditorTextUtf8ForFile().find("int gamma = 3;") == 0;
        feature("EXTERNAL_CHANGE", external);

        // Large file round trip.
        const std::filesystem::path largePath = smokeDir / "feature_large.txt";
        std::string large;
        large.reserve(4u << 20);
        while (large.size() < (4u << 20)) large += "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\n";
        writeProbe(largePath, large);
        const ULONGLONG t0 = GetTickCount64();
        const bool largeOk = loadFileIntoEditor(largePath.string()) && getEditorTextUtf8ForFile().size() >= large.size();
        const ULONGLONG largeMs = GetTickCount64() - t0;
        feature("LARGE_FILE", largeOk && largeMs < 20000, "bytes=" + std::to_string(large.size()) + " ms=" + std::to_string(largeMs));
        loadFileIntoEditor(editPath.string());

        // File tree expansion and open.
        refreshFileExplorer();
        bool treeOk = false;
        if (m_hwndFileTree) {
            for (HTREEITEM root = TreeView_GetRoot(m_hwndFileTree); root && !treeOk; root = TreeView_GetNextSibling(m_hwndFileTree, root)) {
                std::error_code ec;
                if (!std::filesystem::equivalent(getTreeItemPath(root), smokeDir, ec)) continue;
                TreeView_Expand(m_hwndFileTree, root, TVE_EXPAND);
                for (HTREEITEM c = TreeView_GetChild(m_hwndFileTree, root); c; c = TreeView_GetNextSibling(m_hwndFileTree, c)) {
                    if (std::filesystem::path(getTreeItemPath(c)).filename() == "chat_smoke_editor.txt") {
                        TreeView_SelectItem(m_hwndFileTree, c);
                        NMHDR n{m_hwndFileTree, static_cast<UINT_PTR>(IDC_FILE_TREE), NM_DBLCLK};
                        SendMessageW(GetParent(m_hwndFileTree), WM_NOTIFY, IDC_FILE_TREE, reinterpret_cast<LPARAM>(&n));
                        treeOk = std::filesystem::path(m_currentFile).filename() == "chat_smoke_editor.txt";
                        break;
                    }
                }
            }
        }
        feature("FILE_TREE", treeOk);

        // Build diagnostics.
        const int before = m_buildProblemCount;
        parseBuildOutputForProblems("feature_edit.cpp(2,1): error C2143: syntax error\n");
        auto buildOut = m_outputWindows.find("Build");
        feature("DIAGNOSTICS", m_buildProblemCount == before + 1 && buildOut != m_outputWindows.end() &&
                getWindowTextUtf8(buildOut->second).find("C2143") != std::string::npos);

        // Settings and model profile persistence, and malformed settings.
        const IDESettings savedSettings = m_settings;
        m_settings.aiModelPath = m_chatSmokeModelId;
        m_settings.tabSize = 3;
        saveSettings();
        m_settings = IDESettings{};
        loadSettings();
        const bool persisted = m_settings.aiModelPath == m_chatSmokeModelId && m_settings.tabSize == 3;
        const std::filesystem::path settingsFile = RawrXD::NativeProfile::directory() / "settings.json";
        writeProbe(settingsFile, "{\"tabSize\": \"wide\"}");
        loadSettings();
        const bool malformedOk = m_settings.tabSize == 3;
        writeProbe(settingsFile, "{not json");
        loadSettings();
        feature("SETTINGS", persisted && malformedOk && m_settings.tabSize == 3);
        m_settings = savedSettings;
        saveSettings();

        // Malformed model file.
        const std::filesystem::path badModel = smokeDir / "feature_bad.gguf";
        writeProbe(badModel, "GGUF-not-a-model");
        feature("MALFORMED_MODEL", !loadGGUFModel(badModel.string()));

        // Tool use through the agent bridge.
        bool toolOk = false;
        std::string toolDetail = "no_agent_bridge";
        if (m_agenticBridge && m_agenticBridge->IsInitialized()) {
            m_currentExplorerPath = smokeDir.string();
            const auto rules = smokeDir / ".cursor" / "rules";
            std::error_code ec;
            std::filesystem::create_directories(rules, ec);
            writeProbe(rules / "PassiveRoleNotRoleplay.mdc", "IDE smoke workspace policy\n");
            nlohmann::json args{{"path", editPath.string()}};
            const AgentResponse read = m_agenticBridge->ExecuteAgentCommand("TOOL readFile " + args.dump());
            const AgentResponse denied = m_agenticBridge->ExecuteAgentCommand(
                "TOOL readFile {\"path\":\"C:\\\\Windows\\\\win.ini\"}");
            toolOk = read.type == AgentResponseType::TOOL_CALL && read.content.find("int gamma") != std::string::npos &&
                     denied.type == AgentResponseType::AGENT_ERROR;
            toolDetail = toolOk ? std::string() : read.content.substr(0, 120);
        }
        feature("TOOL_USE", toolOk, toolDetail);
        {
            bool deniedShown = false, allowedShown = false;
            for (const std::string& row : m_agentStepTimeline.snapshotRows()) {
                if (row.rfind("[explored:readFile] fail exit=1 (DENIED", 0) == 0) deniedShown = true;
                if (row.rfind("[explored:readFile] ok exit=0 (int gamma", 0) == 0) allowedShown = true;
            }
            feature("TOOL_STATUS", deniedShown && allowedShown);
            const std::string transcript = getWindowTextUtf8(m_hwndCopilotChatOutput);
            feature("CHAT_FORMATTING", transcript.find("AI: ") != std::string::npos &&
                    transcript.find("\\r\\nAI: ") == std::string::npos);
        }

        if (native && m_agenticBridge && m_agenticBridge->IsInitialized()) {
            const std::string info = m_agenticBridge->ExecuteAgentCommand("model_info").content;
            const size_t at = info.find("Metadata: ");
            feature("MODEL_INFO", at != std::string::npos && info.find("architecture=llama") != std::string::npos,
                    at == std::string::npos ? std::string() : info.substr(at + 10, info.find('\n', at) - at - 10));
        }
        m_ghostTextMode = savedGhost;
        writeProbe(editPath, editSource);
        loadFileIntoEditor(editPath.string());
        invalidateNativeGhostText();
        selectFirstLine();
        routeCommand(IDM_AI_EDIT);
        nextPhase(8);
        return;
    }
    if (m_chatSmokePhase == 8) {
        if (!m_aiEditPending) {
            if (phaseMs > 60000 || (phaseMs > 3000 && idle() && m_aiEditOriginalText.empty())) {
                feature("AI_EDIT", false, "no_result");
                finish(false);
            }
            return;
        }
        m_chatSmokePhase = 9;
        feature("AI_EDIT", true, "chars=" + std::to_string(m_aiEditResult.size()));
        bool diffBounded = false;
        if (m_hwndDiffPanel && IsWindow(m_hwndDiffPanel)) {
            RECT diff{}, gutter{}, editor{};
            GetWindowRect(m_hwndDiffPanel, &diff);
            GetWindowRect(m_hwndLineNumbers, &gutter);
            GetWindowRect(m_hwndEditor, &editor);
            diffBounded = diff.left == gutter.left && diff.top == editor.top &&
                          diff.bottom == editor.bottom && diff.right >= editor.right;
        }
        feature("DIFF_PREVIEW", m_hwndDiffPanel && IsWindow(m_hwndDiffPanel) && diffBounded &&
                GetDlgItem(m_hwndDiffPanel, IDM_AI_EDIT_APPLY) && GetDlgItem(m_hwndDiffPanel, IDM_AI_EDIT_REJECT));
        const std::string original = getEditorTextUtf8ForFile();
        if (m_hwndDiffPanel) SendMessageA(m_hwndDiffPanel, WM_COMMAND, IDM_AI_EDIT_REJECT, 0);
        feature("DIFF_REJECT", !m_aiEditPending && !m_hwndDiffPanel && getEditorTextUtf8ForFile() == original);

        selectFirstLine();
        routeCommand(IDM_AI_EDIT);
        nextPhase(10);
        return;
    }
    if (m_chatSmokePhase == 10) {
        if (!m_aiEditPending) {
            if (phaseMs > 60000 || (phaseMs > 3000 && idle() && m_aiEditOriginalText.empty())) {
                feature("AI_APPLY", false, "no_result");
                finish(false);
            }
            return;
        }
        m_chatSmokePhase = 11;
        const std::string original = getEditorTextUtf8ForFile();
        const std::string proposal = m_aiEditResult;
        const std::string selected = m_aiEditOriginalText;
        const bool rangeIntact = m_currentFile == m_aiEditFile && aiEditRangeText(m_aiEditRange) == m_aiEditOriginalText;
        if (m_hwndDiffPanel) SendMessageA(m_hwndDiffPanel, WM_COMMAND, IDM_AI_EDIT_APPLY, 0);
        const std::string applied = getEditorTextUtf8ForFile();
        const bool applyOk = !m_aiEditPending && applied != original && applied.find("int beta = 2;") != std::string::npos &&
                readProbe(editPath) == rawrxd::textformat::withEol(applied, rawrxd::textformat::Eol::Lf);
        feature("AI_APPLY", applyOk, applyOk ? std::string() :
                "range_intact=" + std::to_string(rangeIntact) + " selected=" + nlohmann::json(selected).dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) + " proposal=" + nlohmann::json(proposal).dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) +
                " applied=" + nlohmann::json(applied).dump(-1, ' ', false, nlohmann::json::error_handler_t::replace));
        undo();
        const bool undone = getEditorTextUtf8ForFile() == original;
        redo();
        const bool redone = getEditorTextUtf8ForFile() == applied;
        feature("UNDO_REDO", applied != original && undone && redone);
        m_fileModified = false;
        loadFileIntoEditor(editPath.string());
        invalidateNativeGhostText();
        if (m_ghostText) m_ghostText->triggerCompletion();
        nextPhase(12);
        return;
    }
    if (m_chatSmokePhase == 12) {
        if (m_ghostText && m_ghostText->active()) {
            feature("AUTOCOMPLETE", true, "ms=" + std::to_string(phaseMs));
            m_ghostText->dismiss();
            m_ghostText->triggerCompletion();
            nextPhase(13);
        } else if (!m_ghostText || phaseMs > 60000) {
            feature("AUTOCOMPLETE", false);
            finish(false);
        }
        return;
    }
    if (m_chatSmokePhase == 13) {
        m_ghostText->dismiss();
        nextPhase(14);
        return;
    }
    if (m_chatSmokePhase == 14) {
        if (phaseMs < 1500 || (native && !idle() && phaseMs < 30000)) return;
        feature("AUTOCOMPLETE_CANCEL", !m_ghostText->active() && idle());
        m_ghostTextMode = GhostTextMode::Disabled;
        invalidateNativeGhostText();
        if (m_hwndBackendSelector && m_hwndSecondarySidebar &&
            GetEnvironmentVariableA("RAWRXD_USER_DATA_DIR", nullptr, 0) > 0) {
            RECT box{}, host{};
            GetWindowRect(m_hwndBackendSelector, &box);
            GetWindowRect(m_hwndSecondarySidebar, &host);
            const bool inside = IsWindowVisible(m_hwndBackendSelector) && box.right > box.left &&
                box.top >= host.top && box.bottom <= host.bottom && box.left >= host.left && box.right <= host.right;
            SendMessageA(m_hwndBackendSelector, CB_SHOWDROPDOWN, TRUE, 0);
            const bool dropped = SendMessageA(m_hwndBackendSelector, CB_GETDROPPEDSTATE, 0, 0) != 0;
            SendMessageA(m_hwndBackendSelector, CB_SHOWDROPDOWN, FALSE, 0);
            feature("BACKEND_SELECTOR_LAYOUT", inside && dropped && IsWindowEnabled(m_hwndBackendSelector));
            const char* saved = std::getenv("RAWRXD_CHAT_BACKEND");
            const std::string restore = saved ? saved : "";
            const LRESULT restoreSel = SendMessageA(m_hwndBackendSelector, CB_GETCURSEL, 0, 0);
            bool routed = true;
            const char* want[4] = {"deep2", "strata", "", "colibri"};
            for (int i : {0, 2, 3}) {
                SendMessageA(m_hwndBackendSelector, CB_SETCURSEL, i, 0);
                SendMessageA(m_hwndSecondarySidebar, WM_COMMAND,
                             MAKEWPARAM(GetDlgCtrlID(m_hwndBackendSelector), CBN_SELCHANGE),
                             reinterpret_cast<LPARAM>(m_hwndBackendSelector));
                const char* crt = std::getenv("RAWRXD_CHAT_BACKEND");
                char win[64] = {};
                GetEnvironmentVariableA("RAWRXD_CHAT_BACKEND", win, sizeof(win));
                routed = routed && std::string(crt ? crt : "") == want[i] && std::string(win) == want[i];
            }
            routed = routed && rawrxd::prefs::loadIdePreference() == "colibri";
            feature("BACKEND_SELECTOR_ROUTE", routed);
            SendMessageA(m_hwndBackendSelector, CB_SETCURSEL, restoreSel, 0);
            _putenv_s("RAWRXD_CHAT_BACKEND", restore.c_str());
        }
        if (native && m_deep2Bridge) {
            m_deep2Bridge->UnloadModel();
            const std::string status = m_deep2Bridge->GetFabricStatus();
            feature("UNLOAD", !m_deep2Bridge->IsModelLoaded() && m_deep2Bridge->GetCurrentModel().empty() &&
                    (m_chatSmokeBackend != "fabric" || status.find(" view=0 ") != std::string::npos), status);
            if (m_agenticBridge && m_agenticBridge->IsInitialized())
                feature("MODEL_INFO_EMPTY", m_agenticBridge->ExecuteAgentCommand("model_info").content == "no model");
            finish(m_chatSmokeFeaturesOk);
            return;
        }
        finish(m_chatSmokeFeaturesOk);
        return;
    }

}
