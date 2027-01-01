// ============================================================================
// Win32IDE Chat Panel - Genesis-only routing
// Coding/chat assistance uses Genesis aiXD. Ollama, Deep2, and cloud routes
// are not admitted. Missing Genesis fails closed.
// ============================================================================

#include "Win32IDE.h"
#include <windows.h>
#include <string>
#include <vector>

namespace {
    static std::string wideToUtf8(const std::wstring& wide) {
        if (wide.empty()) return "";
        int size = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), -1, nullptr, 0, nullptr, nullptr);
        std::string result(size - 1, 0);
        WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), -1, &result[0], size, nullptr, nullptr);
        return result;
    }

    static std::wstring utf8ToWide(const std::string& utf8) {
        if (utf8.empty()) return L"";
        int size = MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), -1, nullptr, 0);
        std::wstring result(size - 1, 0);
        MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), -1, &result[0], size);
        return result;
    }
}

void Win32IDE::fetchOllamaModelsAsync()
{
    OutputDebugStringA("[Genesis] Ollama model fetch is not admitted on the Genesis-only chat path.\n");
}

void Win32IDE::onOllamaModelsUpdated(std::vector<std::string>* models)
{
    if (!models) return;
    m_availableModels.clear();
    ChatModelEntry genesis;
    genesis.source = ChatModelEntry::Source::LocalFile;
    genesis.breadcrumb = "Genesis / aiXD";
    genesis.identifier = "genesis-aixd";
    m_availableModels.push_back(genesis);
    m_selectedChatModel = genesis;

    if (m_hwndModelSelector) {
        SendMessage(m_hwndModelSelector, CB_RESETCONTENT, 0, 0);
        const std::wstring label(genesis.breadcrumb.begin(), genesis.breadcrumb.end());
        SendMessageW(m_hwndModelSelector, CB_ADDSTRING, 0, (LPARAM)label.c_str());
        SendMessage(m_hwndModelSelector, CB_SETCURSEL, 0, 0);
    }
}

void Win32IDE::sendChatMessageToOllama(const std::string& message,
                                       std::function<void(const std::string&, bool)> callback)
{
    const std::string response = generateResponse(message);
    const bool failed = response.rfind("GENESIS_ONLY:", 0) == 0;
    if (callback) {
        callback(response, false);
        callback("", true);
    }
    (void)failed;
}

void Win32IDE::HandleCopilotSend_Ollama()
{
    if (!m_hwndCopilotChatInput || !m_hwndCopilotChatOutput)
        return;

    wchar_t inputBuffer[4096] = {0};
    GetWindowTextW(m_hwndCopilotChatInput, inputBuffer, 4095);
    std::string userMessage = wideToUtf8(inputBuffer);

    if (userMessage.empty()) {
        return;
    }

    std::string displayText = "\n[User]: " + userMessage + "\n\n[AI]: ";

    int len = GetWindowTextLengthW(m_hwndCopilotChatOutput);
    if (len > 0) {
        SendMessage(m_hwndCopilotChatOutput, EM_SETSEL, len, len);
    }
    SendMessageW(m_hwndCopilotChatOutput, EM_REPLACESEL, FALSE,
        (LPARAM)utf8ToWide(displayText).c_str());

    SetWindowTextW(m_hwndCopilotChatInput, L"");

    m_chatHistory.push_back({"user", userMessage});

    const std::string response = generateResponse(userMessage);
    int elen = GetWindowTextLengthW(m_hwndCopilotChatOutput);
    SendMessage(m_hwndCopilotChatOutput, EM_SETSEL, elen, elen);
    SendMessageW(m_hwndCopilotChatOutput, EM_REPLACESEL, FALSE,
                 (LPARAM)utf8ToWide(response + "\n\n").c_str());
}

void Win32IDE::initializeChatPanelOllama()
{
    ChatModelEntry genesis;
    genesis.source = ChatModelEntry::Source::LocalFile;
    genesis.breadcrumb = "Genesis / aiXD";
    genesis.identifier = "genesis-aixd";
    m_selectedChatModel = genesis;
    m_availableModels = {genesis};

    OutputDebugStringA("[ChatPanel] Genesis aiXD is the exclusive chat backend\n");

    if (m_hwndStatusBar) {
        SetWindowTextW(m_hwndStatusBar, L"Local AI: Genesis aiXD");
    }
}
