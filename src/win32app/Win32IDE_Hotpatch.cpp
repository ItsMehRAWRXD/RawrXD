#include "Win32IDE.h"
#include "Win32IDE_CommandIDs.h"
#include "Win32IDE_Deep2Bridge.h"
#include "DialogBoxWithInput.h"
#include "IDELogger.h"
#include "backend_preferences.h"
#include "../core/native_hotpatch.hpp"

#include <commdlg.h>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <string>
#include <vector>

namespace {

constexpr size_t MAX_PATCH_BYTES = 16 * 1024 * 1024;

std::wstring widen(const std::string& text)
{
    if (text.empty()) return {};
    const int count = MultiByteToWideChar(CP_UTF8, 0, text.c_str(), -1, nullptr, 0);
    if (count <= 1) return {};
    std::wstring wide(static_cast<size_t>(count - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.c_str(), -1, wide.data(), count);
    return wide;
}

std::string narrow(const std::wstring& text)
{
    if (text.empty()) return {};
    const int count = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (count <= 1) return {};
    std::string narrowText(static_cast<size_t>(count - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.c_str(), -1, narrowText.data(), count, nullptr, nullptr);
    return narrowText;
}

std::string trim(const std::string& text)
{
    const size_t first = text.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    return text.substr(first, text.find_last_not_of(" \t\r\n") - first + 1);
}

// Returns false only when the user cancels.
bool promptText(HWND owner, const wchar_t* title, const std::string& label, std::string& value)
{
    std::vector<wchar_t> buffer(32768, L'\0');
    const std::wstring initial = widen(value);
    wcsncpy_s(buffer.data(), buffer.size(), initial.c_str(), _TRUNCATE);
    if (owner) SetActiveWindow(owner);
    if (!DialogBoxWithInput(title, widen(label).c_str(), buffer.data(), static_cast<int>(buffer.size()))) return false;
    value = narrow(buffer.data());
    return true;
}

std::string chooseModel(HWND owner)
{
    char chosen[MAX_PATH] = {};
    OPENFILENAMEA dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = owner;
    dialog.lpstrFile = chosen;
    dialog.nMaxFile = MAX_PATH;
    dialog.lpstrTitle = "Choose a GGUF model";
    dialog.lpstrFilter = "GGUF Models (*.gguf)\0*.gguf\0All Files\0*.*\0";
    dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    return GetOpenFileNameA(&dialog) ? std::string(chosen) : std::string();
}

bool parseNumber(const std::string& raw, uint64_t& value)
{
    const std::string text = trim(raw);
    if (text.empty() || !std::isdigit(static_cast<unsigned char>(text[0]))) return false;
    const bool hex = text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X');
    char* end = nullptr;
    errno = 0;
    value = _strtoui64(text.c_str(), &end, hex ? 16 : 10);
    return errno == 0 && end && *end == '\0';
}

int hexDigit(char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

// Accepts hex pairs, or "zero:N" to write N zero bytes.
bool parseBytes(const std::string& raw, std::vector<uint8_t>& bytes)
{
    const std::string text = trim(raw);
    bytes.clear();
    if (text.rfind("zero:", 0) == 0) {
        uint64_t count = 0;
        if (!parseNumber(text.substr(5), count) || count == 0 || count > MAX_PATCH_BYTES) return false;
        bytes.assign(static_cast<size_t>(count), 0);
        return true;
    }
    std::string compact;
    for (char ch : text) {
        if (ch == ' ' || ch == '\t') continue;
        if (hexDigit(ch) < 0) return false;
        compact.push_back(ch);
    }
    if (compact.empty() || (compact.size() % 2) != 0) return false;
    for (size_t i = 0; i < compact.size(); i += 2) {
        bytes.push_back(static_cast<uint8_t>(hexDigit(compact[i]) * 16 + hexDigit(compact[i + 1])));
    }
    return true;
}

std::string toHex(const std::vector<uint8_t>& bytes)
{
    static const char digits[] = "0123456789ABCDEF";
    std::string text;
    const size_t shown = bytes.size() < 32 ? bytes.size() : 32;
    for (size_t i = 0; i < shown; ++i) {
        text.push_back(digits[bytes[i] >> 4]);
        text.push_back(digits[bytes[i] & 15]);
    }
    if (shown < bytes.size()) text += "... (" + std::to_string(bytes.size()) + " bytes)";
    return text;
}

struct PatchSpec {
    std::string tensor;
    uint64_t offset = 0;
    std::vector<uint8_t> bytes;
};

bool parseSpec(const std::string& text, bool allowFileOffset, PatchSpec& spec)
{
    std::vector<std::string> parts;
    size_t start = 0;
    for (;;) {
        const size_t comma = text.find(',', start);
        parts.push_back(trim(text.substr(start, comma == std::string::npos ? comma : comma - start)));
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    if (parts.size() == 3 && !parts[0].empty()) {
        spec.tensor = parts[0];
        return parseNumber(parts[1], spec.offset) && parseBytes(parts[2], spec.bytes);
    }
    return allowFileOffset && parts.size() == 2 && parseNumber(parts[0], spec.offset) &&
           parseBytes(parts[1], spec.bytes);
}

std::string defaultSpec(Deep2Bridge* bridge)
{
    const std::string tensor = bridge->DefaultPatchTensor();
    std::vector<unsigned char> current;
    std::string error;
    if (tensor.empty() || !bridge->ReadTensorBytes(tensor, 0, 4, current, error)) return {};
    return tensor + ",0," + toHex(current);
}

std::string loadedModelPath(Win32IDE* ide)
{
    Deep2Bridge* bridge = ide->existingDeep2Bridge();
    return bridge && bridge->IsModelLoaded() ? bridge->GetCurrentModel() : std::string();
}

std::string chatBackend()
{
    char value[64] = {};
    GetEnvironmentVariableA("RAWRXD_CHAT_BACKEND", value, sizeof(value));
    return value;
}

void publish(Win32IDE* ide, const std::string& text, bool error)
{
    ide->ensurePanelVisible();
    ide->switchPanelTab(Win32IDE::PanelTab::Output);
    ide->appendToOutput(text, error ? "Errors" : "Output",
                        error ? Win32IDE::OutputSeverity::Error : Win32IDE::OutputSeverity::Info);
    if (ide->m_hwndPanelOutput && IsWindow(ide->m_hwndPanelOutput)) {
        ide->appendText(ide->m_hwndPanelOutput, text);
        SendMessageA(ide->m_hwndPanelOutput, WM_VSCROLL, SB_BOTTOM, 0);
    }
    if (error) LOG_ERROR(text); else LOG_INFO(text);
}

}  // namespace

void Win32IDE::handleHotpatchCommand(int commandId)
{
    NativeHotpatch& hotpatch = NativeHotpatch::instance();
    auto status = [this](const std::string& text) {
        SendMessageA(m_hwndStatusBar, SB_SETTEXTA, 0, reinterpret_cast<LPARAM>(text.c_str()));
    };
    auto fail = [&](const std::string& text) {
        publish(this, text + "\n", true);
        status(text);
    };
    auto done = [&](const std::string& text) {
        publish(this, text + "\n", false);
        status(text.substr(0, text.find('\n')));
    };
    // Hotpatched weights and server overrides only exist on the Deep2 route.
    auto adoptForChat = [&](const std::string& path) -> std::string {
        m_loadedModelPath = path;
        hotpatch.pinChatModel(path);
        invalidateNativeGhostText();
        const std::string backend = chatBackend();
        if (backend == "deep2" || backend == "fabric") return "Chat now uses this model.";
        if (backend.empty()) {
            rawrxd::prefs::applyChatBackend("deep2");
            if (m_hwndBackendSelector) {
                SendMessageA(m_hwndBackendSelector, CB_SETCURSEL,
                             static_cast<WPARAM>(rawrxd::prefs::selectorIndex("deep2")), 0);
            }
            return "Chat switched to the Deep2 backend for this session and now uses this model.";
        }
        return "Chat backend is '" + backend + "'; select Deep2 to chat with this model.";
    };
    auto swapTo = [&](const std::string& path, const char* verb) -> bool {
        if (m_inferenceRunning) {
            fail(std::string(verb) + " refused: stop the running chat response first.");
            return false;
        }
        Deep2Bridge* bridge = deep2Bridge();
        if (!bridge) {
            fail(std::string(verb) + " failed: Deep2 bridge is unavailable.");
            return false;
        }
        status(std::string(verb) + " in progress: " + path);
        HCURSOR previousCursor = SetCursor(LoadCursor(nullptr, IDC_WAIT));
        std::string error;
        const bool ok = bridge->HotSwapModel(path, error);
        SetCursor(previousCursor);
        if (!ok) {
            fail(std::string(verb) + " failed: " + error);
            return false;
        }
        done(std::string(verb) + " complete (load #" + std::to_string(bridge->LoadGeneration()) + "): " + path +
             "\n" + adoptForChat(path));
        return true;
    };
    auto serverNote = [&]() -> std::string {
        const std::string backend = chatBackend();
        if (backend == "deep2" || backend == "fabric") return "";
        const std::string loaded = loadedModelPath(this);
        if (!loaded.empty()) return "\n" + adoptForChat(loaded);
        return "\nThis override applies to Deep2 chat. Use Hotpatch > Hot-swap Model to load a model.";
    };

    switch (commandId) {
    case IDM_HOTPATCH_SHOW_STATUS: {
        std::string text = hotpatch.statusText();
        Deep2Bridge* bridge = existingDeep2Bridge();
        const bool loaded = bridge && bridge->IsModelLoaded();
        text += "  deep2_model: " + (loaded ? bridge->GetCurrentModel() : std::string("(none)")) + "\n";
        text += std::string("  deep2_loaded: ") + (loaded ? "1" : "0") + "\n";
        if (loaded) {
            text += "  deep2_load_count: " + std::to_string(bridge->LoadGeneration()) + "\n";
            text += "  active_memory_patches: " + std::to_string(bridge->ActiveTensorPatches()) + "\n";
            text += "  memory_patch_mode: " + bridge->TensorPatchMode() + "\n";
#ifdef HAVE_DEEP2_ENGINE
            for (const auto& patch : bridge->ListX1111Patches())
                text += "  x1111_patch: " + rawrxd::x1111::describe(patch) + "\n";
#endif
        }
#ifdef HAVE_DEEP2_ENGINE
        text += rawrxd::x1111::Registry::instance().status();
#endif
        const std::string backend = chatBackend();
        text += "  chat_backend: " + (backend.empty() ? std::string("(auto)") : backend) + "\n";
        publish(this, text, false);
        status("Hotpatch status written to Output");
        break;
    }
    case IDM_HOTPATCH_MEMORY_APPLY: {
        const std::string path = loadedModelPath(this);
        if (path.empty()) {
            fail("Memory hotpatch requires a loaded GGUF model. Use Hotpatch > Hot-swap Model first.");
            break;
        }
        Deep2Bridge* bridge = existingDeep2Bridge();
        std::string text = defaultSpec(bridge);
        if (!promptText(m_hwndMain, L"Memory Hotpatch",
                        "tensor,offset,hexbytes (or zero:N). The current bytes are shown.", text)) break;
        PatchSpec spec;
        if (!parseSpec(text, false, spec)) {
            fail("Memory hotpatch expected tensor,offset,hexbytes.");
            break;
        }
        std::vector<unsigned char> before, after;
        std::string error;
        if (!bridge->ReadTensorBytes(spec.tensor, spec.offset, spec.bytes.size(), before, error) ||
            !bridge->PatchTensorBytes(spec.tensor, spec.offset, spec.bytes.data(), spec.bytes.size(), error) ||
            !bridge->ReadTensorBytes(spec.tensor, spec.offset, spec.bytes.size(), after, error)) {
            fail("Memory hotpatch failed: " + error);
            break;
        }
        done("Memory hotpatch applied to " + spec.tensor + " at offset " + std::to_string(spec.offset) +
             "\n  before: " + toHex(before) + "\n  after:  " + toHex(after) +
             "\n  mode: " + bridge->TensorPatchMode() + "\n" + adoptForChat(path));
        break;
    }
    case IDM_HOTPATCH_MEMORY_UNDO: {
        Deep2Bridge* bridge = existingDeep2Bridge();
        std::string error = "No memory patches are active";
        if (!bridge || !bridge->UndoTensorPatches(error)) fail("Undo failed: " + error);
        else done("All memory hotpatches undone.");
        break;
    }
    case IDM_HOTPATCH_BYTE_APPLY: {
        std::string modelPath = loadedModelPath(this);
        if (modelPath.empty()) {
            modelPath = chooseModel(m_hwndMain);
            if (modelPath.empty() || !swapTo(modelPath, "Hot-swap")) break;
        }
        Deep2Bridge* bridge = existingDeep2Bridge();
        std::string text = defaultSpec(bridge);
        if (!promptText(m_hwndMain, L"Byte Hotpatch",
                        "tensor,offset,hexbytes or fileoffset,hexbytes. Saves a new copy.", text)) break;
        PatchSpec spec;
        if (!parseSpec(text, true, spec)) {
            fail("Byte hotpatch expected tensor,offset,hexbytes or fileoffset,hexbytes.");
            break;
        }
        uint64_t fileOffset = spec.offset;
        std::string error;
        if (!spec.tensor.empty()) {
            uint64_t base = 0, size = 0;
            if (!bridge->LocateTensor(spec.tensor, base, size, error)) {
                fail("Byte hotpatch failed: " + error);
                break;
            }
            if (spec.offset > size || spec.bytes.size() > size - spec.offset) {
                fail("Byte hotpatch is outside tensor " + spec.tensor);
                break;
            }
            fileOffset = base + spec.offset;
        }
        std::vector<uint8_t> before(spec.bytes.size());
        PatchResult result = NativeHotpatch::readFileBytes(modelPath, fileOffset, before.data(), before.size());
        const std::string saved = NativeHotpatch::nextPatchedPath(modelPath);
        if (result.success) {
            status("Writing patched copy: " + saved);
            HCURSOR previousCursor = SetCursor(LoadCursor(nullptr, IDC_WAIT));
            result = hotpatch.writePatchedCopy(modelPath, saved, {{fileOffset, spec.bytes}});
            SetCursor(previousCursor);
        }
        if (!result.success) {
            fail("Byte hotpatch failed: " + result.detail);
            break;
        }
        publish(this, "Byte hotpatch at file offset " + std::to_string(fileOffset) +
                          "\n  before: " + toHex(before) + "\n  after:  " + toHex(spec.bytes) + "\n", false);
        if (!swapTo(saved, "Patched model load")) {
            DeleteFileA(saved.c_str());
            publish(this, "The patched copy was removed.\n", true);
            break;
        }
        done("Byte hotpatch saved and loaded: " + saved);
        break;
    }
    case IDM_HOTPATCH_X1111_APPLY:
    case IDM_HOTPATCH_X1111_REVERSE:
    case IDM_HOTPATCH_X1111_VERIFY:
    case IDM_HOTPATCH_X1111_SAVE: {
        const std::string path = loadedModelPath(this);
        if (path.empty()) {
            fail("X1111 hotpatches require a loaded GGUF model. Use Hotpatch > Hot-swap Model first.");
            break;
        }
        Deep2Bridge* bridge = existingDeep2Bridge();
        std::string error;
        // Applying, reversing and saving can rewrite a full model copy.
        auto busy = [&](const char* what, auto&& work) {
            status(what);
            HCURSOR previousCursor = SetCursor(LoadCursor(nullptr, IDC_WAIT));
            const bool ok = work();
            SetCursor(previousCursor);
            return ok;
        };
        if (commandId == IDM_HOTPATCH_X1111_APPLY) {
            std::string text = bridge->DefaultX1111Spec();
#ifdef HAVE_DEEP2_ENGINE
            publish(this, "X1111 syntax: " + rawrxd::x1111::usage() + "\n", false);
#endif
            if (!promptText(m_hwndMain, L"X1111 Field Patch", "tensor,op[=value],offset:length (operations are listed in Output)", text)) break;
            rawrxd::x1111::PatchRecord record;
            if (!busy("Applying X1111 patch...", [&] { return bridge->ApplyX1111Patch(text, record, error); })) {
                fail("X1111 patch failed: " + error);
                break;
            }
            invalidateNativeGhostText();
#ifdef HAVE_DEEP2_ENGINE
            done("X1111 patch applied: " + rawrxd::x1111::describe(record) + "\n  mode: " + bridge->TensorPatchMode() +
                 "\n" + adoptForChat(path));
#endif
        } else if (commandId == IDM_HOTPATCH_X1111_REVERSE) {
            const auto patches = bridge->ListX1111Patches();
            if (patches.empty()) {
                fail("No X1111 patches are active.");
                break;
            }
#ifdef HAVE_DEEP2_ENGINE
            for (const auto& patch : patches) publish(this, "  " + rawrxd::x1111::describe(patch) + "\n", false);
#endif
            std::string text = std::to_string(patches.back().id);
            if (!promptText(m_hwndMain, L"Reverse X1111 Patch", "Number of the patch to reverse (active patches are listed in Output)", text)) break;
            text = trim(text);
            if (!text.empty() && text[0] == '#') text.erase(0, 1);
            uint64_t id = 0;
            if (!parseNumber(text, id) || id > UINT32_MAX) {
                fail("Enter the number of an active X1111 patch.");
                break;
            }
            std::string how;
            if (!busy("Reversing X1111 patch...", [&] { return bridge->ReverseX1111Patch(static_cast<uint32_t>(id), how, error); })) {
                fail("X1111 reversal failed: " + error);
                break;
            }
            invalidateNativeGhostText();
            done("X1111 patch #" + std::to_string(id) + " reversed (" + how + "); original bytes verified.");
        } else if (commandId == IDM_HOTPATCH_X1111_VERIFY) {
            std::string text = bridge->DefaultX1111Spec();
            text = text.substr(0, text.find(','));
            if (!promptText(m_hwndMain, L"Verify X1111 Round Trip", "tensor[,offset:length]. Nothing is written.", text)) break;
            rawrxd::x1111::VerifyReport report;
            if (!busy("Verifying X1111 round trip...", [&] { return bridge->VerifyX1111(text, report, error); })) {
                fail("X1111 verification failed: " + error);
                break;
            }
            done("X1111 round trip exact for " + trim(text) + " (" + std::to_string(report.bytes) + " bytes).");
        } else {
            std::string saved;
            if (!busy("Saving X1111 patches...", [&] { return bridge->SaveX1111Patches(saved, error); })) {
                fail("Saving X1111 patches failed: " + error);
                break;
            }
            done("X1111 patches saved to " + saved);
        }
        break;
    }
    case IDM_HOTPATCH_SERVER_PROMPT: {
        std::string prompt = hotpatch.systemPrompt();
        if (!promptText(m_hwndMain, L"Server Hotpatch", "System prompt added before each chat request (empty = off)", prompt)) break;
        hotpatch.setSystemPrompt(trim(prompt));
        done(trim(prompt).empty() ? "Server hotpatch system prompt disabled."
                                  : "Server hotpatch system prompt enabled." + serverNote());
        break;
    }
    case IDM_HOTPATCH_SERVER_PREFIX: {
        std::string prefix = hotpatch.responsePrefix();
        if (!promptText(m_hwndMain, L"Server Hotpatch", "Text added before each response (empty = off)", prefix)) break;
        hotpatch.setResponsePrefix(prefix);
        done(prefix.empty() ? "Server hotpatch response prefix disabled."
                            : "Server hotpatch response prefix enabled." + serverNote());
        break;
    }
    case IDM_HOTPATCH_SERVER_TEMPERATURE: {
        std::string text = hotpatch.hasTemperatureOverride() ? std::to_string(hotpatch.temperatureOverride()) : "";
        if (!promptText(m_hwndMain, L"Server Hotpatch", "Temperature from 0 to 2 (empty = off)", text)) break;
        text = trim(text);
        if (text.empty()) {
            hotpatch.setTemperatureOverride(false, 0.7f);
            done("Server hotpatch temperature override disabled.");
            break;
        }
        char* end = nullptr;
        const float value = std::strtof(text.c_str(), &end);
        if (!end || *end != '\0' || !(value >= 0.0f && value <= 2.0f)) {
            fail("Temperature must be a number from 0 to 2.");
            break;
        }
        hotpatch.setTemperatureOverride(true, value);
        done("Server hotpatch temperature set to " + text + "." + serverNote());
        break;
    }
    case IDM_HOTPATCH_SERVER_CLEAR:
        hotpatch.clearServerOverrides();
        done("Server hotpatch overrides cleared.");
        break;
    case IDM_HOTPATCH_SWAP_MODEL: {
        const std::string path = chooseModel(m_hwndMain);
        if (!path.empty()) swapTo(path, "Hot-swap");
        break;
    }
    case IDM_HOTPATCH_RELOAD: {
        std::string path = loadedModelPath(this);
        if (path.empty()) path = m_loadedModelPath;
        if (path.empty()) {
            fail("No model is loaded. Use Hotpatch > Hot-swap Model first.");
            break;
        }
        swapTo(path, "Reload");
        break;
    }
    default:
        fail("Unsupported hotpatch command: " + std::to_string(commandId));
        break;
    }
}

bool Win32IDE::runHotpatchSelfTest(const std::string& modelPath, const std::string& reportPath)
{
    std::string report;
    const bool layers = NativeHotpatch::instance().runLayerSelfTest(modelPath, report);
    bool swap = false;
    std::string swapDetail = "Deep2 bridge unavailable";
#ifdef HAVE_DEEP2_ENGINE
    Deep2Bridge* bridge = deep2Bridge();
    if (bridge) {
        std::string error;
        const bool first = bridge->HotSwapModel(modelPath, error);
        const unsigned generation = bridge->LoadGeneration();
        const bool second = first && bridge->HotSwapModel(modelPath, error);
        swap = first && second && bridge->LoadGeneration() > generation && bridge->GetCurrentModel() == modelPath;
        swapDetail = "path=" + bridge->GetCurrentModel() + " error=" + error;
    }
#endif
    report += std::string("MODEL_SWAP=") + (swap ? "PASS" : "FAIL") + " " + swapDetail + "\n";
    const bool pass = layers && swap;
    report += std::string("HOTPATCH_SELFTEST=") + (pass ? "PASS" : "FAIL") + "\n";
    HANDLE file = CreateFileA(reportPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(file, report.data(), static_cast<DWORD>(report.size()), &written, nullptr);
        CloseHandle(file);
    }
    LOG_INFO(report);
    return pass;
}
