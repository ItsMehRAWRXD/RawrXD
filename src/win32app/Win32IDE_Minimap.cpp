// ============================================================================
// Win32IDE_Minimap.cpp — Native editor minimap (single implementation)
// ============================================================================
// Right-side miniature of the active document. Reuses the editor tokenizer,
// theme palette, document buffers, and scroll messages. Genesis overlays are
// optional; ordinary navigation works with Genesis absent.
// ============================================================================

#include "Win32IDE.h"
#include "Win32IDE_Minimap.h"

#include <richedit.h>
#include <commctrl.h>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <mutex>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <unordered_set>

using rawrxd::minimap::Blend;
using rawrxd::minimap::ColorRun;
using rawrxd::minimap::Dim;
using rawrxd::minimap::ExtraFlags;
using rawrxd::minimap::GitHunk;
using rawrxd::minimap::LineCache;
using rawrxd::minimap::LineFlag;
using rawrxd::minimap::TabState;
using rawrxd::minimap::kCharHeight;
using rawrxd::minimap::kCharWidth;
using rawrxd::minimap::kDebounceMs;
using rawrxd::minimap::kDefaultWidth;
using rawrxd::minimap::kGitDebounceMs;
using rawrxd::minimap::kHugeFileChars;
using rawrxd::minimap::kLargeFileLines;
using rawrxd::minimap::kMaxPaintChars;
using rawrxd::minimap::kMsgGitReady;
using rawrxd::minimap::kOverlayStrip;
using rawrxd::minimap::kTimerId;

namespace {

constexpr UINT_PTR kEditorSubclassId = 0x4D4D01;
constexpr UINT_PTR kGitTimerId = 0x4D4D02;

struct MinimapRuntime {
    Win32IDE* ide = nullptr;
    std::vector<LineCache> lines;
    ExtraFlags extra;
    std::vector<GitHunk> gitHunks;
    std::unordered_map<std::string, TabState> tabs;
    std::string activeKey;
    std::string gitPath;
    std::string lastSearch;
    HBITMAP dib = nullptr;
    void* dibBits = nullptr;
    int dibW = 0;
    int dibH = 0;
    int contentStamp = 0;
    int paintedStamp = -1;
    int firstVisible = 0;
    int visibleLines = 30;
    float yScale = 1.0f;
    bool contentDirty = true;
    bool rasterDirty = true;
    bool dragging = false;
    bool dragViewport = false;
    int dragOffsetY = 0;
    bool editorHooked = false;
    DWORD lastRebuildMs = 0;
    DWORD lastRebuildCostMs = 0;
    int gitSerial = 0;
    std::mutex gitMutex;
    std::vector<GitHunk> gitPending;
    int gitPendingSerial = 0;
    bool gitReady = false;
};

MinimapRuntime& Rt(Win32IDE* ide) {
    static std::unordered_map<Win32IDE*, MinimapRuntime> table;
    MinimapRuntime& rt = table[ide];
    rt.ide = ide;
    return rt;
}

std::string TabKeyFrom(const std::string& currentFile, int activeDocument) {
    if (!currentFile.empty()) return currentFile;
    const int idx = activeDocument >= 0 ? activeDocument : 0;
    return "untitled:" + std::to_string(idx);
}

std::string ReadEditorUtf8(HWND editor) {
    if (!editor) return {};
    GETTEXTLENGTHEX lengthInfo{};
    lengthInfo.flags = GTL_DEFAULT | GTL_NUMCHARS;
    lengthInfo.codepage = 1200;
    const LRESULT length = SendMessageW(editor, EM_GETTEXTLENGTHEX,
                                        reinterpret_cast<WPARAM>(&lengthInfo), 0);
    if (length <= 0) {
        const int ansiLen = GetWindowTextLengthW(editor);
        if (ansiLen <= 0) return {};
    }
    const int chars = static_cast<int>(length > 0 ? length : GetWindowTextLengthW(editor));
    if (chars <= 0) return {};
    std::wstring wide(static_cast<size_t>(chars) + 1, L'\0');
    GETTEXTEX request{};
    request.cb = static_cast<DWORD>(wide.size() * sizeof(wchar_t));
    request.flags = GT_DEFAULT;
    request.codepage = 1200;
    const LRESULT got = SendMessageW(editor, EM_GETTEXTEX, reinterpret_cast<WPARAM>(&request),
                                     reinterpret_cast<LPARAM>(wide.data()));
    if (got <= 0) {
        GetWindowTextW(editor, wide.data(), static_cast<int>(wide.size()));
    }
    const int wideLen = static_cast<int>(wcsnlen(wide.data(), wide.size()));
    if (wideLen <= 0) return {};
    const int bytes = WideCharToMultiByte(CP_UTF8, 0, wide.data(), wideLen, nullptr, 0, nullptr, nullptr);
    if (bytes <= 0) return {};
    std::string utf8(static_cast<size_t>(bytes), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), wideLen, utf8.data(), bytes, nullptr, nullptr);
    std::string normalized;
    normalized.reserve(utf8.size());
    for (size_t i = 0; i < utf8.size(); ++i) {
        if (utf8[i] == '\r') {
            normalized.push_back('\n');
            if (i + 1 < utf8.size() && utf8[i + 1] == '\n') ++i;
        } else {
            normalized.push_back(utf8[i]);
        }
    }
    return normalized;
}

void SplitLines(const std::string& content, std::vector<std::string>& out, std::vector<int>& starts) {
    out.clear();
    starts.clear();
    int offset = 0;
    size_t begin = 0;
    while (begin <= content.size()) {
        size_t end = content.find('\n', begin);
        if (end == std::string::npos) end = content.size();
        out.emplace_back(content.substr(begin, end - begin));
        starts.push_back(offset);
        offset += static_cast<int>(end - begin) + 1;
        if (end == content.size()) break;
        begin = end + 1;
    }
    if (out.empty()) {
        out.emplace_back();
        starts.push_back(0);
    }
}

int EditorVisibleLines(HWND editor, int fontSize) {
    if (!editor) return 30;
    RECT rc{};
    GetClientRect(editor, &rc);
    const int font = fontSize > 0 ? fontSize : 14;
    const int lineHeight = font + 4;
    const int h = rc.bottom - rc.top;
    if (lineHeight <= 0 || h <= 0) return 30;
    return (std::max)(1, h / lineHeight);
}

void EnsureDib(MinimapRuntime& rt, HDC hdc, int w, int h) {
    if (w <= 0 || h <= 0) return;
    if (rt.dib && rt.dibW == w && rt.dibH == h) return;
    if (rt.dib) {
        DeleteObject(rt.dib);
        rt.dib = nullptr;
        rt.dibBits = nullptr;
    }
    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    rt.dib = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &rt.dibBits, nullptr, 0);
    rt.dibW = w;
    rt.dibH = h;
    rt.rasterDirty = true;
}

void PutPixel(MinimapRuntime& rt, int x, int y, COLORREF c) {
    if (!rt.dibBits || x < 0 || y < 0 || x >= rt.dibW || y >= rt.dibH) return;
    auto* row = static_cast<unsigned char*>(rt.dibBits) + (y * rt.dibW + x) * 4;
    row[0] = GetBValue(c);
    row[1] = GetGValue(c);
    row[2] = GetRValue(c);
    row[3] = 255;
}

COLORREF GetPixel32(MinimapRuntime& rt, int x, int y) {
    if (!rt.dibBits || x < 0 || y < 0 || x >= rt.dibW || y >= rt.dibH) return 0;
    auto* row = static_cast<unsigned char*>(rt.dibBits) + (y * rt.dibW + x) * 4;
    return RGB(row[2], row[1], row[0]);
}

void FillDib(MinimapRuntime& rt, COLORREF c) {
    if (!rt.dibBits) return;
    const int n = rt.dibW * rt.dibH;
    auto* p = static_cast<unsigned char*>(rt.dibBits);
    const unsigned char b = GetBValue(c), g = GetGValue(c), r = GetRValue(c);
    for (int i = 0; i < n; ++i) {
        p[i * 4 + 0] = b;
        p[i * 4 + 1] = g;
        p[i * 4 + 2] = r;
        p[i * 4 + 3] = 255;
    }
}

void FillRectDib(MinimapRuntime& rt, int l, int t, int r, int b, COLORREF c) {
    l = (std::max)(0, l);
    t = (std::max)(0, t);
    r = (std::min)(rt.dibW, r);
    b = (std::min)(rt.dibH, b);
    for (int y = t; y < b; ++y) {
        for (int x = l; x < r; ++x) PutPixel(rt, x, y, c);
    }
}

bool LineLooksLikeFunction(const std::string& trimmed) {
    if (trimmed.size() < 4) return false;
    if (trimmed.find('(') == std::string::npos) return false;
    if (trimmed.find("if ") == 0 || trimmed.find("for ") == 0 || trimmed.find("while ") == 0 ||
        trimmed.find("switch ") == 0 || trimmed.find("return ") == 0)
        return false;
    return std::isalpha(static_cast<unsigned char>(trimmed[0])) || trimmed[0] == '_' ||
           trimmed.find("void ") == 0 || trimmed.find("int ") == 0 || trimmed.find("auto ") == 0 ||
           trimmed.find("bool ") == 0 || trimmed.find("static ") == 0;
}

void ClassifySemantic(const std::string& line, unsigned char& semantic) {
    size_t i = line.find_first_not_of(" \t");
    if (i == std::string::npos) return;
    const std::string trimmed = line.substr(i);
    if (trimmed.find("class ") == 0 || trimmed.find("struct ") == 0 ||
        trimmed.find("enum ") == 0 || trimmed.find("namespace ") == 0 ||
        trimmed.find("#pragma region") == 0 || trimmed.find("// region") == 0 ||
        trimmed.find("//region") == 0) {
        semantic = 1;
        return;
    }
    if (LineLooksLikeFunction(trimmed)) semantic = 2;
}

bool ContainsInsensitive(const std::string& hay, const std::string& needle) {
    if (needle.empty() || hay.size() < needle.size()) return false;
    auto it = std::search(hay.begin(), hay.end(), needle.begin(), needle.end(),
                          [](char a, char b) {
                              return std::tolower(static_cast<unsigned char>(a)) ==
                                     std::tolower(static_cast<unsigned char>(b));
                          });
    return it != hay.end();
}

std::string NormalizePath(std::string p) {
    for (char& c : p) {
        if (c == '/') c = '\\';
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return p;
}

bool PathEqualsLeaf(const std::string& a, const std::string& b) {
    if (a.empty() || b.empty()) return false;
    const std::string na = NormalizePath(a);
    const std::string nb = NormalizePath(b);
    if (na == nb) return true;
    auto leaf = [](const std::string& s) {
        const size_t p = s.find_last_of("\\/");
        return p == std::string::npos ? s : s.substr(p + 1);
    };
    return leaf(na) == leaf(nb);
}

void ComputeModifiedFlags(MinimapRuntime& rt, TabState& tab, const std::vector<LineCache>& lines) {
    if (tab.savedLines.empty()) {
        tab.savedLines.reserve(lines.size());
        for (const auto& line : lines) tab.savedLines.push_back(line.text);
        return;
    }
    const size_t n = lines.size();
    const size_t m = tab.savedLines.size();
    for (size_t i = 0; i < n; ++i) {
        const bool changed = i >= m || lines[i].text != tab.savedLines[i];
        if (changed) rt.lines[i].flags |= LineFlag::kFlagModified;
    }
}

void ApplyGitFlags(MinimapRuntime& rt) {
    for (const auto& hunk : rt.gitHunks) {
        for (int i = 0; i < hunk.count; ++i) {
            const int line = hunk.startLine + i;
            if (line < 0 || line >= static_cast<int>(rt.lines.size())) continue;
            rt.lines[static_cast<size_t>(line)].flags |= hunk.kind;
        }
    }
}

void ParseGitDiff(const std::string& diff, std::vector<GitHunk>& out) {
    out.clear();
    std::istringstream stream(diff);
    std::string line;
    while (std::getline(stream, line)) {
        if (line.size() < 4 || line[0] != '@' || line[1] != '@') continue;
        const size_t plus = line.find(" +");
        if (plus == std::string::npos) continue;
        int start = 0;
        int count = 1;
        sscanf_s(line.c_str() + plus + 2, "%d,%d", &start, &count);
        if (start <= 0) sscanf_s(line.c_str() + plus + 2, "%d", &start);
        if (count <= 0) count = 1;
        unsigned char kind = LineFlag::kFlagGitMod;
        if (line.find(" -0,0") != std::string::npos || line.find(" -0 ") != std::string::npos)
            kind = LineFlag::kFlagGitAdd;
        GitHunk hunk;
        hunk.startLine = start > 0 ? start - 1 : 0;
        hunk.count = count;
        hunk.kind = kind;
        out.push_back(hunk);
        if (line.find(" +0,0") != std::string::npos || line.find(" +0 ") != std::string::npos) {
            hunk.kind = LineFlag::kFlagGitDel;
            hunk.count = 1;
            out.push_back(hunk);
        }
    }
}

std::string RunGitDiff(const std::string& filePath) {
    if (filePath.empty()) return {};
    if (filePath.find('"') != std::string::npos) return {};
    std::string cmd = "git diff -U0 -- \"" + filePath + "\"";
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE readPipe = nullptr;
    HANDLE writePipe = nullptr;
    if (!CreatePipe(&readPipe, &writePipe, &sa, 0)) return {};
    SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = writePipe;
    si.hStdError = writePipe;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi{};
    std::vector<char> mutableCmd(cmd.begin(), cmd.end());
    mutableCmd.push_back('\0');
    const BOOL ok = CreateProcessA(nullptr, mutableCmd.data(), nullptr, nullptr, TRUE,
                                   CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(writePipe);
    std::string output;
    if (ok) {
        char buf[1024];
        DWORD got = 0;
        const DWORD start = GetTickCount();
        while (ReadFile(readPipe, buf, sizeof(buf), &got, nullptr) && got > 0) {
            output.append(buf, buf + got);
            if (output.size() > 2 * 1024 * 1024) break;
            if (GetTickCount() - start > 2500) break;
        }
        WaitForSingleObject(pi.hProcess, 500);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(readPipe);
    return output;
}

void RequestGitDiff(Win32IDE* ide, HWND hwndMinimap, MinimapRuntime& rt, const std::string& path) {
    if (!ide || path.empty() || !hwndMinimap) return;
    const int serial = ++rt.gitSerial;
    rt.gitPath = path;
    std::thread([path, serial, hwndMinimap, ide]() {
        std::string diff = RunGitDiff(path);
        std::vector<GitHunk> hunks;
        ParseGitDiff(diff, hunks);
        {
            MinimapRuntime& live = Rt(ide);
            std::lock_guard<std::mutex> lock(live.gitMutex);
            live.gitPending = std::move(hunks);
            live.gitPendingSerial = serial;
            live.gitReady = true;
        }
        if (IsWindow(hwndMinimap)) {
            PostMessageA(hwndMinimap, kMsgGitReady, static_cast<WPARAM>(serial), 0);
        }
    }).detach();
}

LRESULT CALLBACK MinimapEditorSubclass(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam,
                                       UINT_PTR, DWORD_PTR ref) {
    auto* ide = reinterpret_cast<Win32IDE*>(ref);
    const LRESULT result = DefSubclassProc(hwnd, msg, wParam, lParam);
    if (!ide) return result;
    switch (msg) {
    case WM_VSCROLL:
    case WM_MOUSEWHEEL:
    case WM_KEYUP:
    case EM_LINESCROLL:
    case WM_SETTEXT:
        if (msg == WM_SETTEXT) ide->scheduleMinimapUpdate();
        else ide->refreshMinimapViewport();
        break;
    default:
        break;
    }
    return result;
}

LRESULT CALLBACK MinimapWndProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);

} // namespace

// ============================================================================
// CREATION
// ============================================================================

void Win32IDE::createMinimap()
{
    if (m_hwndMinimap) return;

    m_minimapWidth = kDefaultWidth;
    m_minimapVisible = m_settings.minimapEnabled;
    m_minimapScrollY = 0;
    m_minimapTotalLines = 0;
    m_minimapDragging = false;

    m_hwndMinimap = CreateWindowExA(
        0, "STATIC", "",
        WS_CHILD | (m_minimapVisible ? WS_VISIBLE : 0) | SS_OWNERDRAW | SS_NOTIFY,
        0, 0, m_minimapWidth, 400,
        m_hwndMain, reinterpret_cast<HMENU>(static_cast<INT_PTR>(9800)), m_hInstance, nullptr);

    if (!m_hwndMinimap) {
        RAWRXD_LOG_INFO("Win32IDE_Minimap") << "Failed to create minimap window";
        return;
    }

    SetWindowLongPtr(m_hwndMinimap, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(this));
    SetWindowLongPtrA(m_hwndMinimap, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(MinimapWndProc));

    if (!m_minimapFont) {
        m_minimapFont = CreateFontA(
            -1, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            NONANTIALIASED_QUALITY, FIXED_PITCH | FF_MODERN, "Consolas");
    }

    MinimapRuntime& rt = Rt(this);
    rt.contentDirty = true;
    rt.rasterDirty = true;
    if (m_hwndEditor && !rt.editorHooked) {
        SetWindowSubclass(m_hwndEditor, MinimapEditorSubclass, kEditorSubclassId,
                          reinterpret_cast<DWORD_PTR>(this));
        rt.editorHooked = true;
    }

    RAWRXD_LOG_INFO("Win32IDE_Minimap") << "Minimap created (width=" << m_minimapWidth << ")";
    scheduleMinimapUpdate();
}

void Win32IDE::initMinimapEnhanced()
{
    createMinimap();
}

void Win32IDE::scheduleMinimapUpdate()
{
    if (!m_hwndMinimap) return;
    MinimapRuntime& rt = Rt(this);
    rt.contentDirty = true;
    SetTimer(m_hwndMinimap, kTimerId, kDebounceMs, nullptr);
}

void Win32IDE::refreshMinimapViewport()
{
    if (!m_hwndMinimap) return;
    InvalidateRect(m_hwndMinimap, nullptr, FALSE);
}

void Win32IDE::onMinimapMouseWheel(WPARAM wParam, LPARAM lParam)
{
    if (m_hwndEditor) {
        SendMessageW(m_hwndEditor, WM_MOUSEWHEEL, wParam, lParam);
    }
    if (m_hwndMinimap) InvalidateRect(m_hwndMinimap, nullptr, FALSE);
}

void Win32IDE::onMinimapTimer(UINT_PTR timerId)
{
    if (timerId == kTimerId) {
        if (m_hwndMinimap) KillTimer(m_hwndMinimap, kTimerId);
        updateMinimap();
    } else if (timerId == kGitTimerId) {
        if (m_hwndMinimap) KillTimer(m_hwndMinimap, kGitTimerId);
        RequestGitDiff(this, m_hwndMinimap, Rt(this), m_currentFile);
    }
}

void Win32IDE::onMinimapGitReady()
{
    updateMinimap();
}

void Win32IDE::toggleMinimapBookmark(int mouseY)
{
    if (m_minimapTotalLines <= 0) updateMinimap();
    int line = 0;
    minimapHitTest(mouseY, line);
    MinimapRuntime& rt = Rt(this);
    TabState& tab = rt.tabs[TabKeyFrom(m_currentFile, m_activeDocument)];
    auto it = std::find(tab.bookmarks.begin(), tab.bookmarks.end(), line);
    if (it == tab.bookmarks.end()) tab.bookmarks.push_back(line);
    else tab.bookmarks.erase(it);
    rt.contentDirty = true;
    updateMinimap();
}

void Win32IDE::handleMinimapMouseDown(int mouseY, bool ctrlHeld)
{
    if (ctrlHeld) {
        toggleMinimapBookmark(mouseY);
        return;
    }
    if (m_minimapTotalLines <= 0) updateMinimap();
    MinimapRuntime& rt = Rt(this);
    m_minimapDragging = true;
    rt.dragging = true;
    rt.dragViewport = mouseY >= m_minimapViewRect.top && mouseY <= m_minimapViewRect.bottom;
    rt.dragOffsetY = mouseY - m_minimapViewRect.top;
    if (m_hwndMinimap) SetCapture(m_hwndMinimap);
    scrollToMinimapPosition(mouseY);
}

void Win32IDE::handleMinimapMouseMove(int mouseY)
{
    if (m_minimapDragging) scrollToMinimapPosition(mouseY);
}

void Win32IDE::handleMinimapMouseUp()
{
    m_minimapDragging = false;
    MinimapRuntime& rt = Rt(this);
    rt.dragging = false;
    rt.dragViewport = false;
    ReleaseCapture();
}

void Win32IDE::captureMinimapTabState(int index)
{
    if (index < 0) return;
    MinimapRuntime& rt = Rt(this);
    std::string key = m_currentFile;
    if (key.empty()) key = "untitled:" + std::to_string(index);
    TabState& tab = rt.tabs[key];
    tab.visible = m_minimapVisible;
    if (m_hwndEditor) {
        tab.firstVisibleLine = static_cast<int>(
            SendMessageW(m_hwndEditor, EM_GETFIRSTVISIBLELINE, 0, 0));
    }
}

void Win32IDE::restoreMinimapTabState(int index)
{
    MinimapRuntime& rt = Rt(this);
    std::string key;
    if (index >= 0 && index < static_cast<int>(m_openDocuments.size()))
        key = m_openDocuments[static_cast<size_t>(index)];
    if (key.empty()) key = "untitled:" + std::to_string(index < 0 ? 0 : index);
    rt.activeKey = key;
    auto it = rt.tabs.find(key);
    if (it != rt.tabs.end()) {
        m_minimapVisible = it->second.visible;
        m_settings.minimapEnabled = m_minimapVisible;
        if (m_hwndMinimap) ShowWindow(m_hwndMinimap, m_minimapVisible ? SW_SHOW : SW_HIDE);
    }
    rt.contentDirty = true;
    rt.rasterDirty = true;
    scheduleMinimapUpdate();
}

// ============================================================================
// UPDATE — rebuild compact line cache without blocking paint on GDI brushes
// ============================================================================

void Win32IDE::updateMinimap()
{
    if (!m_hwndMinimap || !m_hwndEditor) return;
    MinimapRuntime& rt = Rt(this);
    const DWORD t0 = GetTickCount();

    const int firstVisible = static_cast<int>(SendMessageW(m_hwndEditor, EM_GETFIRSTVISIBLELINE, 0, 0));
    const int visLines = EditorVisibleLines(m_hwndEditor, m_settings.fontSize);
    const bool scrollOnly = !rt.contentDirty && firstVisible == rt.firstVisible &&
                            visLines == rt.visibleLines && m_lastSearchText == rt.lastSearch;
    rt.firstVisible = firstVisible;
    rt.visibleLines = visLines;
    m_minimapScrollY = firstVisible;
    if (scrollOnly && !rt.rasterDirty) {
        InvalidateRect(m_hwndMinimap, nullptr, FALSE);
        return;
    }

    std::string content = ReadEditorUtf8(m_hwndEditor);
    if (static_cast<int>(content.size()) > kHugeFileChars) {
        content.resize(static_cast<size_t>(kHugeFileChars));
    }

    std::vector<std::string> rawLines;
    SplitLines(content, rawLines, m_minimapLineStarts);
    m_minimapLines = rawLines;
    m_minimapTotalLines = static_cast<int>(rawLines.size());

    SyntaxLanguage lang = m_syntaxLanguage;
    if (lang == SyntaxLanguage::None || lang == SyntaxLanguage::Unknown) {
        lang = detectLanguageFromExtension(m_currentFile);
    }
    const bool savedBlock = m_inBlockComment;
    m_inBlockComment = false;

    rt.lines.assign(rawLines.size(), LineCache{});
    rt.extra.genesis.assign(rawLines.size(), 0);
    rt.extra.ghost.assign(rawLines.size(), 0);
    rt.extra.semantic.assign(rawLines.size(), 0);

    const bool huge = m_minimapTotalLines > kLargeFileLines;
    int offset = 0;
    for (int i = 0; i < m_minimapTotalLines; ++i) {
        LineCache& cache = rt.lines[static_cast<size_t>(i)];
        cache.text = rawLines[static_cast<size_t>(i)];
        const std::string& line = cache.text;
        if (!huge || (i % 2 == 0)) {
            auto tokens = tokenizeLine(line, offset, lang);
            cache.runs.clear();
            cache.runs.reserve(tokens.size());
            for (const auto& tok : tokens) {
                ColorRun run;
                const int local = tok.start - offset;
                if (local < 0 || tok.length <= 0) continue;
                run.start = static_cast<unsigned short>((std::min)(local, 65535));
                run.length = static_cast<unsigned short>((std::min)(tok.length, 65535));
                run.color = getTokenColor(tok.type);
                cache.runs.push_back(run);
            }
        } else if (i > 0) {
            cache.runs = rt.lines[static_cast<size_t>(i - 1)].runs;
        }
        ClassifySemantic(line, rt.extra.semantic[static_cast<size_t>(i)]);
        offset += static_cast<int>(line.size()) + 1;
    }
    m_inBlockComment = savedBlock;

    if (!m_lastSearchText.empty()) {
        for (auto& line : rt.lines) {
            if (ContainsInsensitive(line.text, m_lastSearchText))
                line.flags |= LineFlag::kFlagSearch;
        }
    }
    rt.lastSearch = m_lastSearchText;

    const std::string key = TabKeyFrom(m_currentFile, m_activeDocument);
    rt.activeKey = key;
    TabState& tab = rt.tabs[key];
    tab.visible = m_minimapVisible;
    tab.firstVisibleLine = firstVisible;
    for (int mark : tab.bookmarks) {
        if (mark >= 0 && mark < m_minimapTotalLines)
            rt.lines[static_cast<size_t>(mark)].flags |= LineFlag::kFlagBookmark;
    }
    if (!m_fileModified) {
        tab.savedLines.clear();
        tab.savedLines.reserve(rt.lines.size());
        for (const auto& line : rt.lines) tab.savedLines.push_back(line.text);
    } else {
        ComputeModifiedFlags(rt, tab, rt.lines);
    }

    for (const auto& problem : m_problems) {
        if (!PathEqualsLeaf(problem.file, m_currentFile) && !m_currentFile.empty()) continue;
        const int line = problem.line > 0 ? problem.line - 1 : 0;
        if (line < 0 || line >= m_minimapTotalLines) continue;
        if (problem.severity == 0) rt.lines[static_cast<size_t>(line)].flags |= LineFlag::kFlagError;
        else rt.lines[static_cast<size_t>(line)].flags |= LineFlag::kFlagWarning;
    }
    for (const auto& ann : m_annotations) {
        const int line = ann.line > 0 ? ann.line - 1 : ann.line;
        if (line < 0 || line >= m_minimapTotalLines) continue;
        if (ann.severity == AnnotationSeverity::Error)
            rt.lines[static_cast<size_t>(line)].flags |= LineFlag::kFlagError;
        else
            rt.lines[static_cast<size_t>(line)].flags |= LineFlag::kFlagWarning;
    }
    if (!m_currentFile.empty()) {
        auto diags = getDiagnosticsForFile(m_currentFile);
        for (const auto& d : diags) {
            const int line = d.range.start.line;
            if (line < 0 || line >= m_minimapTotalLines) continue;
            if (d.severity <= 1) rt.lines[static_cast<size_t>(line)].flags |= LineFlag::kFlagError;
            else rt.lines[static_cast<size_t>(line)].flags |= LineFlag::kFlagWarning;
        }
    }

    for (const auto& sym : m_outlineSymbols) {
        const int line = sym.line > 0 ? sym.line - 1 : 0;
        if (line >= 0 && line < m_minimapTotalLines)
            rt.extra.semantic[static_cast<size_t>(line)] = 1;
    }

    if (!m_genesisArtifacts.empty() && !content.empty()) {
        for (const auto& art : m_genesisArtifacts) {
            if (art.source.empty()) continue;
            if (content.find(art.source) == std::string::npos &&
                art.source.find(content) == std::string::npos)
                continue;
            for (size_t i = 0; i < rt.extra.genesis.size(); ++i) rt.extra.genesis[i] = 1;
            break;
        }
    }

    if (m_ghostText && m_ghostText->active()) {
        CHARRANGE sel{};
        SendMessageW(m_hwndEditor, EM_EXGETSEL, 0, reinterpret_cast<LPARAM>(&sel));
        const int caretLine = static_cast<int>(
            SendMessageW(m_hwndEditor, EM_EXLINEFROMCHAR, 0, sel.cpMax));
        if (caretLine >= 0 && caretLine < m_minimapTotalLines)
            rt.extra.ghost[static_cast<size_t>(caretLine)] = 1;
    }

    {
        std::lock_guard<std::mutex> lock(rt.gitMutex);
        if (rt.gitReady) {
            rt.gitHunks = rt.gitPending;
            rt.gitReady = false;
        }
    }
    ApplyGitFlags(rt);

    rt.contentDirty = false;
    rt.rasterDirty = true;
    rt.contentStamp++;
    rt.lastRebuildMs = GetTickCount();
    rt.lastRebuildCostMs = rt.lastRebuildMs - t0;
    InvalidateRect(m_hwndMinimap, nullptr, FALSE);

    if (m_currentFile != rt.gitPath) {
        SetTimer(m_hwndMinimap, kGitTimerId, kGitDebounceMs, nullptr);
    }
}

// ============================================================================
// NAVIGATION
// ============================================================================

void Win32IDE::scrollToMinimapPosition(int y)
{
    if (!m_hwndEditor || !m_hwndMinimap || m_minimapTotalLines <= 0) return;

    int targetLine = 0;
    minimapHitTest(y, targetLine);

    MinimapRuntime& rt = Rt(this);
    int editorVisibleLines = EditorVisibleLines(m_hwndEditor, m_settings.fontSize);
    int scrollTo = targetLine;
    if (rt.dragViewport) {
        const int yLine = static_cast<int>(
            (y - rt.dragOffsetY) / (std::max)(0.001f, kCharHeight * rt.yScale));
        scrollTo = yLine;
    } else {
        scrollTo = targetLine - editorVisibleLines / 2;
    }
    if (scrollTo < 0) scrollTo = 0;
    const int maxFirst = (std::max)(0, m_minimapTotalLines - editorVisibleLines);
    if (scrollTo > maxFirst) scrollTo = maxFirst;

    const int currentFirst = static_cast<int>(
        SendMessageW(m_hwndEditor, EM_GETFIRSTVISIBLELINE, 0, 0));
    if (scrollTo != currentFirst) {
        SendMessageW(m_hwndEditor, EM_LINESCROLL, 0, scrollTo - currentFirst);
    }

    const int charIndex = (targetLine < static_cast<int>(m_minimapLineStarts.size()))
        ? m_minimapLineStarts[static_cast<size_t>(targetLine)] : 0;
    if (!rt.dragViewport) {
        SendMessageW(m_hwndEditor, EM_SETSEL, charIndex, charIndex);
    }

    m_minimapScrollY = scrollTo;
    rt.firstVisible = scrollTo;
    rt.rasterDirty = true;
    InvalidateRect(m_hwndMinimap, nullptr, FALSE);
}

void Win32IDE::toggleMinimap()
{
    if (!m_hwndMinimap) {
        createMinimap();
        m_minimapVisible = false;
    }
    m_minimapVisible = !m_minimapVisible;
    m_settings.minimapEnabled = m_minimapVisible;
    MinimapRuntime& rt = Rt(this);
    rt.tabs[TabKeyFrom(m_currentFile, m_activeDocument)].visible = m_minimapVisible;

    if (m_hwndMinimap) {
        ShowWindow(m_hwndMinimap, m_minimapVisible ? SW_SHOW : SW_HIDE);
    }

    RECT rect{};
    GetClientRect(m_hwndMain, &rect);
    onSize(rect.right, rect.bottom);
    if (m_minimapVisible) scheduleMinimapUpdate();

    RAWRXD_LOG_INFO("Win32IDE_Minimap") << "Minimap " << (m_minimapVisible ? "shown" : "hidden");
}

// ============================================================================
// PAINT
// ============================================================================

void Win32IDE::paintMinimap(HDC hdc, RECT& rc)
{
    MinimapRuntime& rt = Rt(this);
    const int minimapHeight = rc.bottom - rc.top;
    const int minimapWidth = rc.right - rc.left;
    if (minimapHeight <= 0 || minimapWidth <= 0) return;

    if ((rt.contentDirty || m_lastSearchText != rt.lastSearch) && m_hwndEditor) {
        rt.contentDirty = true;
        updateMinimap();
    }

    EnsureDib(rt, hdc, minimapWidth, minimapHeight);
    const COLORREF bg = (m_currentTheme.backgroundColor || m_currentTheme.textColor)
        ? m_currentTheme.backgroundColor : RGB(30, 30, 30);
    const COLORREF accent = m_currentTheme.accentColor ? m_currentTheme.accentColor
        : (m_currentTheme.selectionColor ? m_currentTheme.selectionColor : RGB(0, 122, 204));

    int firstVisible = rt.firstVisible;
    int editorVisibleLines = rt.visibleLines;
    if (m_hwndEditor) {
        firstVisible = static_cast<int>(SendMessageW(m_hwndEditor, EM_GETFIRSTVISIBLELINE, 0, 0));
        editorVisibleLines = EditorVisibleLines(m_hwndEditor, m_settings.fontSize);
        rt.firstVisible = firstVisible;
        rt.visibleLines = editorVisibleLines;
    }

    float yScale = 1.0f;
    const int totalRendered = (std::max)(1, m_minimapTotalLines) * kCharHeight;
    if (totalRendered > minimapHeight) {
        yScale = static_cast<float>(minimapHeight) / static_cast<float>(totalRendered);
    }
    rt.yScale = yScale;

    if (rt.rasterDirty || rt.paintedStamp != rt.contentStamp) {
        FillDib(rt, bg);
        const int textWidth = (std::max)(1, minimapWidth - kOverlayStrip);
        const int maxChars = (std::min)(kMaxPaintChars, textWidth / kCharWidth);

        for (int i = 0; i < m_minimapTotalLines; ++i) {
            const int yPos = static_cast<int>(i * kCharHeight * yScale);
            if (yPos >= minimapHeight) break;
            const int blockH = (std::max)(1, static_cast<int>(kCharHeight * yScale));
            const LineCache& line = rt.lines[static_cast<size_t>(i)];

            if (!line.runs.empty()) {
                for (const auto& run : line.runs) {
                    int start = run.start;
                    int len = run.length;
                    if (start >= maxChars) continue;
                    if (start + len > maxChars) len = maxChars - start;
                    const COLORREF color = Dim(run.color ? run.color : m_currentTheme.textColor);
                    for (int c = 0; c < len; ++c) {
                        const int col = start + c;
                        if (col >= static_cast<int>(line.text.size())) break;
                        const char ch = line.text[static_cast<size_t>(col)];
                        if (ch == ' ' || ch == '\t') continue;
                        const int xPos = col * kCharWidth;
                        for (int dy = 0; dy < blockH; ++dy) {
                            PutPixel(rt, xPos, yPos + dy, color);
                            PutPixel(rt, xPos + 1, yPos + dy, color);
                        }
                    }
                }
            } else {
                const int lineLen = (std::min)(static_cast<int>(line.text.size()), maxChars);
                const COLORREF color = Dim(m_currentTheme.textColor ? m_currentTheme.textColor
                                                                   : RGB(180, 180, 180));
                for (int c = 0; c < lineLen; ++c) {
                    if (line.text[static_cast<size_t>(c)] == ' ' ||
                        line.text[static_cast<size_t>(c)] == '\t')
                        continue;
                    const int xPos = c * kCharWidth;
                    for (int dy = 0; dy < blockH; ++dy) {
                        PutPixel(rt, xPos, yPos + dy, color);
                        PutPixel(rt, xPos + 1, yPos + dy, color);
                    }
                }
            }

            auto paintTick = [&](COLORREF tick) {
                for (int dy = 0; dy < blockH; ++dy)
                    for (int x = minimapWidth - kOverlayStrip; x < minimapWidth; ++x)
                        PutPixel(rt, x, yPos + dy, tick);
            };
            if (line.flags & LineFlag::kFlagError) paintTick(RGB(220, 60, 60));
            else if (line.flags & LineFlag::kFlagWarning) paintTick(RGB(220, 170, 40));
            else if (line.flags & LineFlag::kFlagGitDel) paintTick(RGB(200, 70, 70));
            else if (line.flags & LineFlag::kFlagGitAdd) paintTick(RGB(70, 180, 90));
            else if (line.flags & LineFlag::kFlagGitMod) paintTick(RGB(70, 140, 210));
            else if (line.flags & LineFlag::kFlagModified) paintTick(RGB(80, 140, 200));
            else if (line.flags & LineFlag::kFlagSearch) paintTick(RGB(230, 200, 70));
            else if (line.flags & LineFlag::kFlagBookmark) paintTick(RGB(240, 210, 80));

            if (i < static_cast<int>(rt.extra.genesis.size()) && rt.extra.genesis[static_cast<size_t>(i)]) {
                for (int dy = 0; dy < blockH; ++dy) PutPixel(rt, 0, yPos + dy, RGB(180, 120, 220));
            }
            if (i < static_cast<int>(rt.extra.ghost.size()) && rt.extra.ghost[static_cast<size_t>(i)]) {
                for (int dy = 0; dy < blockH; ++dy) PutPixel(rt, 1, yPos + dy, RGB(90, 210, 210));
            }
            if (i < static_cast<int>(rt.extra.semantic.size()) && rt.extra.semantic[static_cast<size_t>(i)]) {
                const COLORREF sem = rt.extra.semantic[static_cast<size_t>(i)] == 1
                    ? RGB(196, 167, 231) : RGB(156, 207, 216);
                for (int dy = 0; dy < blockH; ++dy) PutPixel(rt, 2, yPos + dy, sem);
            }
        }
        rt.paintedStamp = rt.contentStamp;
        rt.rasterDirty = false;
    }

    int vpTop = static_cast<int>(firstVisible * kCharHeight * yScale);
    int vpBottom = static_cast<int>((firstVisible + editorVisibleLines) * kCharHeight * yScale);
    if (vpBottom <= vpTop) vpBottom = vpTop + (std::max)(4, static_cast<int>(kCharHeight * yScale));
    vpBottom = (std::min)(vpBottom, minimapHeight);
    vpTop = (std::max)(0, (std::min)(vpTop, minimapHeight - 1));
    m_minimapViewRect = {rc.left, vpTop, rc.right, vpBottom};

    HDC memDC = CreateCompatibleDC(hdc);
    HBITMAP oldBmp = static_cast<HBITMAP>(SelectObject(memDC, rt.dib));
    BitBlt(hdc, rc.left, rc.top, minimapWidth, minimapHeight, memDC, 0, 0, SRCCOPY);
    SelectObject(memDC, oldBmp);
    DeleteDC(memDC);

    for (int y = vpTop; y < vpBottom; ++y) {
        for (int x = 0; x < minimapWidth; ++x) {
            COLORREF src = GetPixel32(rt, x, y);
            COLORREF mixed = Blend(src, accent, 1, 4);
            SetPixelV(hdc, rc.left + x, rc.top + y, mixed);
        }
    }
    HPEN vpPen = CreatePen(PS_SOLID, 1, accent);
    HPEN oldPen = static_cast<HPEN>(SelectObject(hdc, vpPen));
    HBRUSH hollow = static_cast<HBRUSH>(GetStockObject(HOLLOW_BRUSH));
    HBRUSH oldBrush = static_cast<HBRUSH>(SelectObject(hdc, hollow));
    Rectangle(hdc, rc.left, vpTop, rc.right, vpBottom);
    SelectObject(hdc, oldBrush);
    SelectObject(hdc, oldPen);
    DeleteObject(vpPen);
}

void Win32IDE::paintMinimapEnhanced(HDC hdc, const RECT& rect)
{
    RECT rc = rect;
    paintMinimap(hdc, rc);
}

void Win32IDE::minimapHitTest(int mouseY, int& outLine)
{
    RECT rc{};
    GetClientRect(m_hwndMinimap, &rc);
    const int minimapHeight = (std::max)(1, static_cast<int>(rc.bottom - rc.top));
    MinimapRuntime& rt = Rt(this);
    float yScale = rt.yScale > 0.0f ? rt.yScale : 1.0f;
    const int totalRendered = m_minimapTotalLines * kCharHeight;
    if (totalRendered > minimapHeight && totalRendered > 0) {
        yScale = static_cast<float>(minimapHeight) / static_cast<float>(totalRendered);
    }
    if (yScale > 0.0f && kCharHeight > 0) {
        outLine = static_cast<int>(mouseY / (kCharHeight * yScale));
    } else {
        outLine = 0;
    }
    if (m_minimapTotalLines <= 0) outLine = 0;
    else outLine = (std::max)(0, (std::min)(outLine, m_minimapTotalLines - 1));
}

namespace {

LRESULT CALLBACK MinimapWndProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
    Win32IDE* pThis = reinterpret_cast<Win32IDE*>(GetWindowLongPtr(hwnd, GWLP_USERDATA));

    switch (uMsg) {
    case WM_PAINT:
    {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);

        HDC memDC = CreateCompatibleDC(hdc);
        HBITMAP memBmp = CreateCompatibleBitmap(hdc, rc.right, rc.bottom);
        HBITMAP oldBmp = static_cast<HBITMAP>(SelectObject(memDC, memBmp));

        if (pThis) {
            pThis->paintMinimap(memDC, rc);
        }

        BitBlt(hdc, 0, 0, rc.right, rc.bottom, memDC, 0, 0, SRCCOPY);

        SelectObject(memDC, oldBmp);
        DeleteObject(memBmp);
        DeleteDC(memDC);

        EndPaint(hwnd, &ps);
        return 0;
    }

    case WM_TIMER:
        if (pThis) pThis->onMinimapTimer(static_cast<UINT_PTR>(wParam));
        return 0;

    case kMsgGitReady:
        if (pThis) pThis->onMinimapGitReady();
        return 0;

    case WM_LBUTTONDOWN:
    {
        if (pThis) {
            const int mouseY = static_cast<int>(static_cast<short>(HIWORD(lParam)));
            pThis->handleMinimapMouseDown(mouseY, (GetKeyState(VK_CONTROL) & 0x8000) != 0);
        }
        return 0;
    }

    case WM_MOUSEMOVE:
    {
        if (pThis) {
            const int mouseY = static_cast<int>(static_cast<short>(HIWORD(lParam)));
            pThis->handleMinimapMouseMove(mouseY);
        }
        return 0;
    }

    case WM_LBUTTONUP:
    {
        if (pThis) pThis->handleMinimapMouseUp();
        return 0;
    }

    case WM_MOUSEWHEEL:
        if (pThis) pThis->onMinimapMouseWheel(wParam, lParam);
        return 0;

    case WM_SIZE:
        if (pThis) {
            Rt(pThis).rasterDirty = true;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;

    case WM_DESTROY:
        if (pThis) {
            MinimapRuntime& rt = Rt(pThis);
            if (rt.dib) {
                DeleteObject(rt.dib);
                rt.dib = nullptr;
                rt.dibBits = nullptr;
            }
        }
        return 0;

    case WM_ERASEBKGND:
        return 1;
    }

    return DefWindowProcA(hwnd, uMsg, wParam, lParam);
}

} // namespace
