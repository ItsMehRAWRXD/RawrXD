// Genesis chat-to-editor source integration for the Native IDE.
// Uses existing document tabs, editor, undo, save, diff, and build surfaces.

#include "Win32IDE.h"
#include "Win32IDE_CommandIDs.h"
#include "Win32TerminalManager.h"

#include <commctrl.h>
#include <richedit.h>

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <vector>

namespace {

std::string encodePowerShellCommandLocal(const std::string& command) {
    const int wideLength = MultiByteToWideChar(CP_UTF8, 0, command.data(),
        static_cast<int>(command.size()), nullptr, 0);
    if (wideLength <= 0) return {};
    std::wstring wide(static_cast<size_t>(wideLength), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, command.data(), static_cast<int>(command.size()),
                        wide.data(), wideLength);
    const auto* bytes = reinterpret_cast<const unsigned char*>(wide.data());
    const size_t byteCount = wide.size() * sizeof(wchar_t);
    static constexpr char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string encoded;
    encoded.reserve(((byteCount + 2) / 3) * 4);
    for (size_t i = 0; i < byteCount; i += 3) {
        const unsigned int a = bytes[i];
        const unsigned int b = (i + 1 < byteCount) ? bytes[i + 1] : 0;
        const unsigned int c = (i + 2 < byteCount) ? bytes[i + 2] : 0;
        const unsigned int block = (a << 16) | (b << 8) | c;
        encoded.push_back(alphabet[(block >> 18) & 0x3f]);
        encoded.push_back(alphabet[(block >> 12) & 0x3f]);
        encoded.push_back(i + 1 < byteCount ? alphabet[(block >> 6) & 0x3f] : '=');
        encoded.push_back(i + 2 < byteCount ? alphabet[block & 0x3f] : '=');
    }
    return encoded;
}

std::mutex g_genesisArtifactMutex;
std::vector<GenesisGeneratedArtifact> g_publishedGenesisArtifacts;

std::string wideToUtf8Path(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), out.data(), n, nullptr, nullptr);
    return out;
}

bool leafNameOk(const std::string& name) {
    if (name.empty() || name.size() > 64 || name[0] == '.') return false;
    for (unsigned char c : name) {
        if (!(std::isalnum(c) || c == '_' || c == '.' || c == '-')) return false;
    }
    return name.find("..") == std::string::npos;
}

bool pathExistsA(const std::string& path) {
    return GetFileAttributesA(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool ensureDirA(const std::string& path) {
    if (path.empty()) return false;
    if (pathExistsA(path)) return true;
    std::error_code ec;
    std::filesystem::create_directories(path, ec);
    return pathExistsA(path);
}

bool writeExactFile(const std::string& path, const std::string& bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    return static_cast<bool>(out);
}

std::string readExactFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

std::wstring utf8ToWideText(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    std::wstring crlf;
    crlf.reserve(w.size() + 8);
    for (size_t i = 0; i < w.size(); ++i) {
        if (w[i] == L'\n' && (i == 0 || w[i - 1] != L'\r')) crlf.push_back(L'\r');
        crlf.push_back(w[i]);
    }
    return crlf;
}

size_t skipEol(const std::string& raw, size_t at) {
    if (at < raw.size() && raw[at] == '\r') ++at;
    if (at < raw.size() && raw[at] == '\n') ++at;
    return at;
}

std::string lineAt(const std::string& raw, size_t at, size_t* next) {
    size_t end = raw.find('\n', at);
    if (end == std::string::npos) end = raw.size();
    std::string line = raw.substr(at, end - at);
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (next) *next = (end < raw.size()) ? end + 1 : raw.size();
    return line;
}

bool mindKeyLine(const std::string& line) {
    static const char* keys[] = {
        "decision ", "reason ", "SEMANTIC_", "artifact_pack ", "artifact_begin ",
        "artifact_end", "artifact_count ", "verified ", "compiled ", "engine ",
        "model ", "app ", "commands ", "procedure ", "lang ", "answer ", "final_answer "
    };
    for (const char* k : keys) {
        if (line.compare(0, std::strlen(k), k) == 0) return true;
    }
    return line == "artifact_end" || line.rfind("[FAIL] ", 0) == 0;
}

GenesisGeneratedArtifact fallbackProgramArtifact(const std::string& raw) {
    GenesisGeneratedArtifact art;
    art.name = "generated.c";
    art.language = "c";
    size_t at = 0;
    bool on = false;
    while (at < raw.size()) {
        size_t next = at;
        const std::string line = lineAt(raw, at, &next);
        if (!on) {
            if (line.compare(0, 8, "program ") == 0) {
                on = true;
                art.source = line.substr(8);
            } else if (line.compare(0, 10, "procedure ") == 0) {
                const std::string proc = line.substr(10);
                if (leafNameOk(proc)) art.name = proc + ".c";
            }
            at = next;
            continue;
        }
        if (mindKeyLine(line) || line.compare(0, 8, "program ") == 0) break;
        art.source.push_back('\n');
        art.source += line;
        at = next;
    }
    if (art.source.empty()) art.name.clear();
    return art;
}

std::string joinPath(const std::string& dir, const std::string& leaf) {
    if (dir.empty()) return leaf;
    const char last = dir.back();
    if (last == '\\' || last == '/') return dir + leaf;
    return dir + "\\" + leaf;
}

std::string findVcvars64() {
    const char* candidates[] = {
        "C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\VC\\Auxiliary\\Build\\vcvars64.bat",
        "C:\\Program Files\\Microsoft Visual Studio\\2022\\BuildTools\\VC\\Auxiliary\\Build\\vcvars64.bat",
        "C:\\Program Files\\Microsoft Visual Studio\\2022\\Community\\VC\\Auxiliary\\Build\\vcvars64.bat",
        "C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\Community\\VC\\Auxiliary\\Build\\vcvars64.bat"
    };
    for (const char* c : candidates) {
        if (pathExistsA(c)) return c;
    }
    return {};
}

HWND makeChatButton(HWND parent, HINSTANCE inst, const char* caption, int id) {
    HWND h = CreateWindowExA(0, "BUTTON", caption, WS_CHILD | BS_PUSHBUTTON,
                             0, 0, 80, 24, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
    if (h) SendMessageA(h, WM_SETFONT, reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)), TRUE);
    return h;
}

}  // namespace

std::vector<GenesisGeneratedArtifact> parseGenesisGeneratedArtifacts(const std::string& raw) {
    std::vector<GenesisGeneratedArtifact> out;
    size_t at = 0;
    while (at < raw.size()) {
        size_t begin = raw.find("artifact_begin ", at);
        if (begin == std::string::npos) break;
        if (begin != 0 && raw[begin - 1] != '\n') {
            at = begin + 1;
            continue;
        }
        size_t next = begin;
        const std::string header = lineAt(raw, begin, &next);
        std::string rest = header.size() > 15 ? header.substr(15) : std::string();
        const size_t sp1 = rest.find(' ');
        const size_t sp2 = (sp1 == std::string::npos) ? std::string::npos : rest.find(' ', sp1 + 1);
        if (sp1 == std::string::npos || sp2 == std::string::npos) break;
        GenesisGeneratedArtifact art;
        art.name = rest.substr(0, sp1);
        art.language = rest.substr(sp1 + 1, sp2 - sp1 - 1);
        const std::string ntext = rest.substr(sp2 + 1);
        if (ntext.empty() || ntext.find_first_not_of("0123456789") != std::string::npos) break;
        const unsigned long nbytes = std::strtoul(ntext.c_str(), nullptr, 10);
        if (!leafNameOk(art.name) || next + nbytes > raw.size()) break;
        art.source.assign(raw.data() + next, nbytes);
        size_t after = next + nbytes;
        if (after < raw.size() && (art.source.empty() || art.source.back() != '\n')) {
            after = skipEol(raw, after);
        }
        size_t endLine = after;
        const std::string endTok = lineAt(raw, after, &endLine);
        if (endTok != "artifact_end") break;
        out.push_back(std::move(art));
        at = endLine;
    }
    if (out.empty()) {
        GenesisGeneratedArtifact fallback = fallbackProgramArtifact(raw);
        if (!fallback.source.empty()) out.push_back(std::move(fallback));
    }
    return out;
}

std::string formatGenesisGeneratedChat(const std::vector<GenesisGeneratedArtifact>& artifacts) {
    std::string text = "Genesis — Generated source";
    for (const auto& art : artifacts) {
        text += "\n\n";
        text += art.name;
        if (!art.language.empty()) {
            text += " (";
            text += art.language;
            text += ")";
        }
        text += "\n";
        text += art.source;
        if (text.empty() || text.back() != '\n') text.push_back('\n');
    }
    text += "\nUse Open in Editor, Insert at Cursor, Replace Selection, Create Files, Preview Diff, or Compile Generated Source.";
    return text;
}

void publishGenesisGeneratedArtifacts(const std::vector<GenesisGeneratedArtifact>& artifacts) {
    std::lock_guard<std::mutex> lock(g_genesisArtifactMutex);
    g_publishedGenesisArtifacts = artifacts;
}

std::vector<GenesisGeneratedArtifact> takePublishedGenesisGeneratedArtifacts() {
    std::lock_guard<std::mutex> lock(g_genesisArtifactMutex);
    return g_publishedGenesisArtifacts;
}

void Win32IDE::createGenesisSourceControls() {
    if (!m_hwndSecondarySidebar || !m_hInstance) return;
    if (m_hwndGenesisOpenBtn && IsWindow(m_hwndGenesisOpenBtn)) return;
    m_hwndGenesisSourceCombo = CreateWindowExA(
        0, "COMBOBOX", "",
        WS_CHILD | WS_TABSTOP | CBS_DROPDOWNLIST | CBS_HASSTRINGS | WS_VSCROLL,
        0, 0, 200, 160, m_hwndSecondarySidebar,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_GENESIS_SRC_COMBO)), m_hInstance, nullptr);
    if (m_hwndGenesisSourceCombo) {
        SendMessageA(m_hwndGenesisSourceCombo, WM_SETFONT,
                     reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)), TRUE);
    }
    m_hwndGenesisOpenBtn = makeChatButton(m_hwndSecondarySidebar, m_hInstance, "Open in Editor", IDC_GENESIS_SRC_OPEN);
    m_hwndGenesisInsertBtn = makeChatButton(m_hwndSecondarySidebar, m_hInstance, "Insert at Cursor", IDC_GENESIS_SRC_INSERT);
    m_hwndGenesisReplaceBtn = makeChatButton(m_hwndSecondarySidebar, m_hInstance, "Replace Selection", IDC_GENESIS_SRC_REPLACE);
    m_hwndGenesisCreateBtn = makeChatButton(m_hwndSecondarySidebar, m_hInstance, "Create Files", IDC_GENESIS_SRC_CREATE);
    m_hwndGenesisDiffBtn = makeChatButton(m_hwndSecondarySidebar, m_hInstance, "Preview Diff", IDC_GENESIS_SRC_DIFF);
    m_hwndGenesisCompileBtn = makeChatButton(m_hwndSecondarySidebar, m_hInstance, "Compile Generated Source", IDC_GENESIS_SRC_COMPILE);
}

void Win32IDE::adoptGenesisGeneratedArtifacts() {
    m_genesisArtifacts = takePublishedGenesisGeneratedArtifacts();
    m_genesisArtifactIndex = 0;
    m_genesisSourceVisible = !m_genesisArtifacts.empty();
    if (m_hwndGenesisSourceCombo) {
        SendMessageA(m_hwndGenesisSourceCombo, CB_RESETCONTENT, 0, 0);
        for (const auto& art : m_genesisArtifacts) {
            SendMessageA(m_hwndGenesisSourceCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(art.name.c_str()));
        }
        if (!m_genesisArtifacts.empty()) SendMessageA(m_hwndGenesisSourceCombo, CB_SETCURSEL, 0, 0);
    }
    if (m_hwndMain) {
        RECT rc{};
        GetClientRect(m_hwndMain, &rc);
        onSize(rc.right, rc.bottom);
    }
}

void Win32IDE::clearGenesisGeneratedArtifacts() {
    m_genesisArtifacts.clear();
    m_genesisArtifactIndex = 0;
    m_genesisSourceVisible = false;
    publishGenesisGeneratedArtifacts({});
    if (m_hwndGenesisSourceCombo) SendMessageA(m_hwndGenesisSourceCombo, CB_RESETCONTENT, 0, 0);
    if (m_hwndMain) {
        RECT rc{};
        GetClientRect(m_hwndMain, &rc);
        onSize(rc.right, rc.bottom);
    }
}

void Win32IDE::onGenesisSourceSelectionChanged() {
    if (!m_hwndGenesisSourceCombo) return;
    const LRESULT sel = SendMessageA(m_hwndGenesisSourceCombo, CB_GETCURSEL, 0, 0);
    if (sel >= 0 && sel < static_cast<LRESULT>(m_genesisArtifacts.size())) {
        m_genesisArtifactIndex = static_cast<int>(sel);
    }
}

namespace {

const GenesisGeneratedArtifact* selectedArtifact(const std::vector<GenesisGeneratedArtifact>& arts,
                                                 int index) {
    if (arts.empty()) return nullptr;
    if (index < 0 || index >= static_cast<int>(arts.size())) index = 0;
    return &arts[static_cast<size_t>(index)];
}

}  // namespace

void Win32IDE::handleGenesisSourceCommand(int id) {
    if (m_genesisArtifacts.empty()) {
        MessageBoxA(m_hwndMain, "No Genesis source artifacts are available for this response.",
                    "Genesis source", MB_OK | MB_ICONINFORMATION);
        return;
    }
    const std::string workspace = wideToUtf8Path(quickOpenRoot());
    const std::string scratch = joinPath(workspace, ".rawrxd-genesis");
    auto writeScratch = [&](const GenesisGeneratedArtifact& art) -> std::string {
        if (!ensureDirA(scratch)) return {};
        const std::string path = joinPath(scratch, art.name);
        if (!writeExactFile(path, art.source)) return {};
        return path;
    };
    auto openArtifact = [&](const GenesisGeneratedArtifact& art) -> bool {
        const std::string path = writeScratch(art);
        if (path.empty()) return false;
        return openDocumentPath(path);
    };

    if (id == IDC_GENESIS_SRC_OPEN) {
        bool ok = true;
        for (const auto& art : m_genesisArtifacts) {
            if (!openArtifact(art)) ok = false;
        }
        appendToOutput(ok ? "Genesis source opened in editor tabs.\n"
                          : "Genesis source could not be fully opened.\n",
                       "Output", ok ? OutputSeverity::Info : OutputSeverity::Error);
        return;
    }

    const GenesisGeneratedArtifact* art = selectedArtifact(m_genesisArtifacts, m_genesisArtifactIndex);
    if (!art) return;

    if (id == IDC_GENESIS_SRC_INSERT || id == IDC_GENESIS_SRC_REPLACE) {
        if (!m_hwndEditor) return;
        CHARRANGE sel{};
        SendMessageW(m_hwndEditor, EM_EXGETSEL, 0, reinterpret_cast<LPARAM>(&sel));
        if (id == IDC_GENESIS_SRC_REPLACE && sel.cpMin == sel.cpMax) {
            MessageBoxA(m_hwndMain, "Select the editor text to replace.", "Replace Selection",
                        MB_OK | MB_ICONINFORMATION);
            return;
        }
        const std::wstring wide = utf8ToWideText(art->source);
        SendMessageW(m_hwndEditor, EM_REPLACESEL, TRUE, reinterpret_cast<LPARAM>(wide.c_str()));
        m_fileModified = true;
        applySyntaxColoring();
        return;
    }

    if (id == IDC_GENESIS_SRC_DIFF) {
        openDiffView(getEditorTextUtf8ForFile(), art->source,
                     m_currentFile.empty() ? "Current" : m_currentFile, art->name);
        return;
    }

    if (id == IDC_GENESIS_SRC_CREATE) {
        std::string existing;
        for (const auto& item : m_genesisArtifacts) {
            const std::string path = joinPath(workspace, item.name);
            if (pathExistsA(path)) {
                if (!existing.empty()) existing += "\n";
                existing += item.name;
            }
        }
        if (!existing.empty()) {
            const std::string ask = "These files already exist in the workspace:\n\n" + existing +
                                    "\n\nReplace them with the generated source?";
            if (MessageBoxA(m_hwndMain, ask.c_str(), "Create Files", MB_YESNO | MB_ICONWARNING) != IDYES) {
                appendToOutput("Genesis Create Files cancelled; existing files were preserved.\n",
                               "Output", OutputSeverity::Info);
                return;
            }
        }
        bool ok = true;
        for (const auto& item : m_genesisArtifacts) {
            const std::string path = joinPath(workspace, item.name);
            if (!writeExactFile(path, item.source) || !openDocumentPath(path)) ok = false;
        }
        appendToOutput(ok ? "Genesis source files created.\n" : "Genesis Create Files failed.\n",
                       "Output", ok ? OutputSeverity::Info : OutputSeverity::Error);
        return;
    }

    if (id == IDC_GENESIS_SRC_COMPILE) {
        bool hasCmake = false;
        for (const auto& item : m_genesisArtifacts) {
            if (_stricmp(item.name.c_str(), "CMakeLists.txt") == 0) hasCmake = true;
        }
        std::vector<std::string> sources;
        std::string work = scratch;
        bool usedWorkspace = true;
        for (const auto& item : m_genesisArtifacts) {
            const std::string wsPath = joinPath(workspace, item.name);
            if (!pathExistsA(wsPath) || readExactFile(wsPath) != item.source) usedWorkspace = false;
        }
        if (usedWorkspace) work = workspace;
        else {
            for (const auto& item : m_genesisArtifacts) {
                if (writeScratch(item).empty()) {
                    appendToOutput("Compile Generated Source could not write scratch files.\n",
                                   "Errors", OutputSeverity::Error);
                    return;
                }
            }
        }
        for (const auto& item : m_genesisArtifacts) {
            const std::string lower = item.name;
            if (lower.size() >= 2) {
                const std::string ext = lower.substr(lower.find_last_of('.') == std::string::npos ? 0 : lower.find_last_of('.'));
                if (_stricmp(ext.c_str(), ".c") == 0 || _stricmp(ext.c_str(), ".cpp") == 0) {
                    sources.push_back(joinPath(work, item.name));
                }
            }
            if (!openDocumentPath(joinPath(work, item.name))) {
                (void)openArtifact(item);
            }
        }
        if (hasCmake) {
            handleToolsCommand(IDM_BUILD_COMPILE);
            return;
        }
        if (sources.empty()) {
            appendToOutput("Compile Generated Source found no C/C++ translation units.\n",
                           "Errors", OutputSeverity::Error);
            return;
        }
        const std::string vcvars = findVcvars64();
        if (vcvars.empty()) {
            appendToOutput("Compile Generated Source: vcvars64.bat was not found.\n",
                           "Errors", OutputSeverity::Error);
            return;
        }
        if (m_terminalPanes.empty()) createTerminalPane(Win32TerminalManager::PowerShell, "Build");
        ensurePanelVisible();
        switchPanelTab(PanelTab::Output);
        auto* pane = getActiveTerminalPane();
        if (!pane || !pane->manager) {
            appendToOutput("Compile Generated Source: build terminal is unavailable.\n",
                           "Errors", OutputSeverity::Error);
            return;
        }
        std::string files;
        for (const auto& src : sources) {
            files += " \"";
            files += src;
            files += "\"";
        }
        const std::string exe = joinPath(work, "genesis_generated.exe");
        const std::string cmd =
            "$ErrorActionPreference='Continue'; "
            "Set-Location -LiteralPath \"" + work + "\"; "
            "Write-Output '[GENESIS_COMPILE_START]'; "
            "cmd.exe /d /s /c ('call \"" + vcvars + "\" && cl /nologo /W4 /Fe:\"" + exe + "\"" + files + "'); "
            "Write-Output ('[GENESIS_COMPILE_RESULT] EXIT=' + $LASTEXITCODE);\r\n";
        const std::string encoded = encodePowerShellCommandLocal(cmd);
        pane->manager->stop();
        if (encoded.empty() || !pane->manager->startCommandLine(
                Win32TerminalManager::PowerShell,
                "powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + encoded)) {
            appendToOutput("Compile Generated Source failed to launch the compiler.\n",
                           "Errors", OutputSeverity::Error);
            return;
        }
        appendToOutput("Compile Generated Source started.\n", "Build", OutputSeverity::Info);
        m_outputPanelVisible = true;
    }
}
