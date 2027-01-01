#include "Win32IDE.h"
#include "Win32IDE_GhostTextGenesis.h"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <string>
#include <thread>

// Compile the Genesis reconstruction unit with this translation unit so the
// Native IDE target picks it up without a CMakeLists change.
#include "Win32IDE_GhostTextGenesis.cpp"

namespace {
constexpr int kGhostTextDebounceMsLog = 250;

void AppendGhostRuntimeEvidence(const std::string& line)
{
    const char* configured = std::getenv("RAWRXD_LOG_DIR");
    const std::string path = (configured && *configured)
        ? std::string(configured) + "\\chat_runtime.log"
        : std::string("chat_runtime.log");
    std::ofstream out(path, std::ios::app);
    if (out) out << line << std::endl;
}

std::atomic<uint64_t> g_nextGhostRuntimeRequest{1};

const char* syntaxLanguageHint(Win32IDE::SyntaxLanguage lang) {
    switch (lang) {
        case Win32IDE::SyntaxLanguage::Cpp: return "cpp";
        case Win32IDE::SyntaxLanguage::Assembly: return "assembly";
        case Win32IDE::SyntaxLanguage::Python: return "python";
        case Win32IDE::SyntaxLanguage::JavaScript: return "javascript";
        case Win32IDE::SyntaxLanguage::PowerShell: return "powershell";
        case Win32IDE::SyntaxLanguage::JSON: return "json";
        case Win32IDE::SyntaxLanguage::Markdown: return "markdown";
        default: return "";
    }
}

std::string wrapGenesisGhostPrompt(const std::string& prompt,
                                   const std::string& currentFile,
                                   const char* languageHint) {
    const std::string marker = "GHOSTTEXT/1\n";
    std::string out;
    if (prompt.compare(0, marker.size(), marker) == 0) {
        out = marker;
        out += "file=";
        out += currentFile;
        out += "\nlang=";
        out += languageHint ? languageHint : "";
        out += "\n";
        out += prompt.substr(marker.size());
        return out;
    }
    out = marker;
    out += "file=";
    out += currentFile;
    out += "\nlang=";
    out += languageHint ? languageHint : "";
    out += "\nprefix_bytes=";
    out += std::to_string(prompt.size());
    out += "\nsuffix_bytes=0\n";
    out += prompt;
    return out;
}
}

void Win32IDE::initializeNativeGhostText() {
    if (!m_hwndMain || !m_hwndEditor) return;
    const NativeGhostTextController::Request request =
        [this](const std::string& prompt,
               NativeGhostTextController::RequestCallback callback)
        -> NativeGhostTextController::RequestCancel {
            auto reject = [callback](const char* reason)
                -> NativeGhostTextController::RequestCancel {
                NativeGhostTextController::Response response;
                response.done = true;
                response.success = false;
                response.failureReason = reason;
                if (callback) callback(response);
                return {};
            };
            if (m_ghostTextMode == GhostTextMode::Disabled) {
                return reject("DISABLED");
            }
            ChatModelEntry genesisRoute;
            genesisRoute.source = ChatModelEntry::Source::LocalFile;
            genesisRoute.breadcrumb = "Genesis / aiXD";
            genesisRoute.identifier = "genesis-aixd";
            m_pendingInferenceModel = genesisRoute;
            logInfo("GhostText inference route: genesis-aixd backend=genesis timeout_s=0 debounce_ms=" +
                    std::to_string(kGhostTextDebounceMsLog) +
                    " GHOSTTEXT_MODEL=GENESIS_aiXD EXTERNAL_MODEL_FALLBACK=0");
            const std::string wrapped = wrapGenesisGhostPrompt(
                prompt, m_currentFile, syntaxLanguageHint(getCurrentSyntaxLanguage()));
            return requestNativeGhostText(wrapped, std::move(callback));
        };

    if (!m_ghostText) m_ghostText = std::make_unique<NativeGhostTextController>();
    const bool attached = m_ghostText->attach(
        m_hwndMain, m_hwndEditor, request,
        "Complete the following code. Return only the completion text, no markdown:",
        [this](const std::string& event) {
            appendNativeDebugOutput("[GhostText] " + event + "\n");
            AppendGhostRuntimeEvidence(event);
        });
    appendNativeDebugOutput(std::string("[GhostText] native controller ") +
                            (attached ? "READY\n" : "FAILED\n"), !attached);

    m_ghostTextInputs.clear();
    struct InputSurface { HWND hwnd; const char* prompt; };
    const InputSurface surfaces[] = {
        {m_hwndCopilotChatInput,
         "Suggest a helpful continuation to the following user message. Return only the completion text, no markdown:"},
        {m_hwndPowerShellInput,
         "Complete the following PowerShell command. Return only the command continuation, no markdown:"},
        {m_hwndCommandInput,
         "Suggest the next part of this RawrXD command. Return only the continuation, no markdown:"},
        {m_hwndSearchInput,
         "Complete the following search query. Return only the continuation, no markdown:"},
        {m_hwndIncludePattern,
         "Complete the following file include pattern. Return only the continuation, no markdown:"},
        {m_hwndExcludePattern,
         "Complete the following file exclude pattern. Return only the continuation, no markdown:"},
        {m_hwndSCMMessageBox,
         "Suggest a concise Git commit message for the following text. Return only the continuation, no markdown:"},
        {m_hwndDebuggerInput,
         "Complete the following debugger command or expression. Return only the continuation, no markdown:"},
        {m_hwndExtensionSearch,
         "Complete the following extension search query. Return only the continuation, no markdown:"}
        , {m_hwndFindInput,
           "Complete the following find query. Return only the continuation, no markdown:"}
        , {m_hwndReplaceInput,
           "Complete the following replacement text. Return only the continuation, no markdown:"}
    };
    for (const auto& surface : surfaces) {
        if (!surface.hwnd || surface.hwnd == m_hwndEditor) continue;
        auto controller = std::make_unique<NativeGhostTextController>();
        if (controller->attach(m_hwndMain, surface.hwnd, request, surface.prompt,
                               [this](const std::string& event) {
                                   appendNativeDebugOutput("[GhostText] " + event + "\n");
                                   AppendGhostRuntimeEvidence(event);
                               })) {
            m_ghostTextInputs.push_back(std::move(controller));
        }
    }
    appendNativeDebugOutput("[GhostText] attached input surfaces=" +
                            std::to_string(m_ghostTextInputs.size()) + "\n");
}

bool Win32IDE::handleNativeGhostTextMessage(UINT message, WPARAM wParam, LPARAM lParam) {
    if (m_ghostText && m_ghostText->ownsMessage(message, lParam)) {
        return m_ghostText->handleMessage(message, wParam, lParam);
    }
    for (auto& controller : m_ghostTextInputs) {
        if (controller && controller->ownsMessage(message, lParam)) {
            return controller->handleMessage(message, wParam, lParam);
        }
    }
    if (message == WM_APP + 73) {
        NativeGhostTextController::discardMessage(message, lParam);
        return true;
    }
    return false;
}

void Win32IDE::invalidateNativeGhostText() {
    m_pendingInferenceModel = {};
    if (m_ghostText) m_ghostText->dismiss();
    for (auto& controller : m_ghostTextInputs) {
        if (controller) controller->dismiss();
    }
}

void Win32IDE::notifyGhostTextInputChanged(HWND input) {
    if (!input) return;
    if (m_ghostText && m_ghostText->attachedTo(input)) {
        m_ghostText->onEditorChanged();
        return;
    }
    for (auto& controller : m_ghostTextInputs) {
        if (controller && controller->attachedTo(input)) {
            controller->onEditorChanged();
            return;
        }
    }
}

void Win32IDE::runNativeCodexPrompt(const std::string& prompt) {
    if (prompt.empty()) {
        appendNativeDebugOutput("[Codex] select or enter code first.\n");
        return;
    }
    auto streamed = std::make_shared<std::string>();
    generateResponseAsync(prompt, [this, streamed](const std::string& result, bool done, bool success) {
        if (!done) { *streamed += result; return; }
        appendNativeDebugOutput("[Codex]\n" + (success ? *streamed + result : result) + "\n", !success);
    });
}

NativeGhostTextController::RequestCancel Win32IDE::requestNativeGhostText(
    const std::string& prompt,
    NativeGhostTextController::RequestCallback callback)
{
    m_pendingInferenceModel = ChatModelEntry{};
    const uint64_t requestId =
        g_nextGhostRuntimeRequest.fetch_add(1, std::memory_order_relaxed);
    auto cancelled = std::make_shared<std::atomic<bool>>(false);
    std::thread([prompt, requestId, cancelled, callback = std::move(callback)]() {
        const auto start = std::chrono::steady_clock::now();
        AppendGhostRuntimeEvidence(
            "GHOSTTEXT_RUNTIME request_started request_id=" +
            std::to_string(requestId) +
            " model=genesis-aixd backend=genesis GHOSTTEXT_MODEL=GENESIS_aiXD EXTERNAL_MODEL_FALLBACK=0");
        NativeGhostTextController::Response gr;
        gr.done = true;
        if (cancelled->load(std::memory_order_acquire)) {
            gr.success = false;
            gr.failureReason = "CANCELLED";
        } else {
            GhostTextGenesisRequest req;
            parseGhostTextGenesisPrompt(prompt, req);
            const GhostTextGenesisResult recon = completeGhostTextGenesis(req);
            {
                std::string prefixTail = req.prefix.size() > 48
                    ? req.prefix.substr(req.prefix.size() - 48) : req.prefix;
                std::string suffixHead = req.suffix.size() > 24
                    ? req.suffix.substr(0, 24) : req.suffix;
                for (char& c : prefixTail) if (c == '\r' || c == '\n') c = '|';
                for (char& c : suffixHead) if (c == '\r' || c == '\n') c = '|';
                AppendGhostRuntimeEvidence(
                    "GHOSTTEXT_RUNTIME context request_id=" +
                    std::to_string(requestId) +
                    " file=" + req.currentFile +
                    " lang_hint=" + req.languageHint +
                    " prefix_bytes=" + std::to_string(req.prefix.size()) +
                    " suffix_bytes=" + std::to_string(req.suffix.size()) +
                    " prefix_tail=[" + prefixTail + "]" +
                    " suffix_head=[" + suffixHead + "]" +
                    " candidate=[" + recon.text + "]");
            }
            if (cancelled->load(std::memory_order_acquire)) {
                gr.success = false;
                gr.failureReason = "CANCELLED";
            } else if (recon.emitted && !recon.text.empty()) {
                gr.success = true;
                gr.text = recon.text;
            } else {
                gr.success = false;
                gr.failureReason = recon.abstainReason.empty()
                    ? "ABSTAIN" : recon.abstainReason;
            }
            gr.elapsedMs = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start).count());
            AppendGhostRuntimeEvidence(
                "GHOSTTEXT_RUNTIME response request_id=" +
                std::to_string(requestId) +
                " model=genesis-aixd backend=genesis success=" +
                (gr.success ? "1" : "0") +
                " elapsed_ms=" + std::to_string(gr.elapsedMs) +
                " elapsed_us=" + std::to_string(recon.elapsedUs) +
                " language=" + recon.language +
                " mechanism=" + (recon.mechanism.empty() ? "NONE" : recon.mechanism) +
                " multiline=" + (recon.multiline ? "1" : "0") +
                " response_bytes=" + std::to_string(gr.text.size()) +
                " failure_reason=" +
                    (gr.failureReason.empty() ? "NONE" : gr.failureReason));
            if (callback) callback(gr);
            return;
        }
        gr.elapsedMs = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start).count());
        AppendGhostRuntimeEvidence(
            "GHOSTTEXT_RUNTIME response request_id=" +
            std::to_string(requestId) +
            " model=genesis-aixd backend=genesis success=0 elapsed_ms=" +
            std::to_string(gr.elapsedMs) +
            " failure_reason=" + gr.failureReason);
        if (callback) callback(gr);
    }).detach();
    return [cancelled]() {
        cancelled->store(true, std::memory_order_release);
    };
}

void Win32IDE::appendNativeDebugOutput(const std::string& text, bool error)
{
    appendToOutput(text, "Debug", error ? OutputSeverity::Error : OutputSeverity::Info);
}
