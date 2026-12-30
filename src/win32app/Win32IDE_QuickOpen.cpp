// ============================================================================
// Win32IDE_QuickOpen.cpp - Quick Open file picker (Ctrl+P)
// ============================================================================
// Owned popup with a filter box and a ranked list of workspace files. The
// workspace is scanned on a background thread so large trees never block the
// editor. Up/Down select, Enter opens, Escape dismisses.
// ============================================================================

#include "Win32IDE.h"
#include <commctrl.h>
#include <algorithm>
#include <atomic>
#include <cwctype>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

namespace {

constexpr int kEditId = 9903;
constexpr int kListId = 9904;
constexpr int kLabelId = 9905;
constexpr UINT_PTR kPollTimer = 1;
constexpr UINT kDismiss = WM_APP + 41;
constexpr size_t kMaxFiles = 200000;
constexpr size_t kMaxShown = 200;
constexpr ULONGLONG kMaxScanMs = 15000;
constexpr ULONGLONG kMaxFileBytes = 10ull * 1024 * 1024;  // same limit as File > Open
constexpr wchar_t kClassName[] = L"RawrXD.QuickOpen";
constexpr COLORREF kBack = RGB(37, 37, 38);
constexpr COLORREF kField = RGB(50, 50, 52);
constexpr COLORREF kText = RGB(220, 220, 220);

std::wstring lower(std::wstring s) {
    if (!s.empty()) CharLowerBuffW(s.data(), static_cast<DWORD>(s.size()));
    return s;
}

// The editor opens files through narrow paths, so those use the ANSI code page.
std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_ACP, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(n > 0 ? n : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_ACP, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

bool narrow(const std::wstring& s, std::string& out) {
    out.clear();
    if (s.empty()) return true;
    const bool utf8 = GetACP() == CP_UTF8;
    BOOL lossy = FALSE;
    const DWORD flags = utf8 ? 0 : WC_NO_BEST_FIT_CHARS;
    const int n = WideCharToMultiByte(CP_ACP, flags, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, utf8 ? nullptr : &lossy);
    if (n <= 0 || lossy) return false;
    out.resize(n);
    WideCharToMultiByte(CP_ACP, flags, s.data(), static_cast<int>(s.size()), out.data(), n, nullptr, nullptr);
    return true;
}

std::wstring fullPath(std::wstring path) {
    if (path.empty()) return path;
    std::replace(path.begin(), path.end(), L'/', L'\\');
    const DWORD n = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if (n == 0) return path;
    std::wstring out(n, L'\0');
    const DWORD got = GetFullPathNameW(path.c_str(), n, out.data(), nullptr);
    if (got == 0 || got >= n) return path;
    out.resize(got);
    while (out.size() > 3 && out.back() == L'\\') out.pop_back();
    return out;
}

std::wstring join(const std::wstring& dir, const std::wstring& leaf) {
    if (dir.empty()) return leaf;
    return dir.back() == L'\\' ? dir + leaf : dir + L'\\' + leaf;
}

bool isDirectory(const std::wstring& path) {
    if (path.empty()) return false;
    const DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY);
}

// Path relative to root, or empty when path is outside it.
std::wstring relativeTo(const std::wstring& root, const std::wstring& path) {
    const std::wstring prefix = join(root, L"");
    if (root.empty() || path.size() <= prefix.size()) return {};
    if (CompareStringOrdinal(path.c_str(), static_cast<int>(prefix.size()), prefix.c_str(),
                             static_cast<int>(prefix.size()), TRUE) != CSTR_EQUAL) return {};
    return path.substr(prefix.size());
}

bool skipDirectory(const std::wstring& name) {
    static const std::unordered_set<std::wstring> skipped = {
        L".git", L".svn", L".hg", L".vs", L".idea", L"node_modules", L"__pycache__",
        L".cache", L"$recycle.bin", L"system volume information", L".rawrxd"};
    return skipped.count(lower(name)) > 0;
}

bool skipFile(const std::wstring& name) {
    static const std::unordered_set<std::wstring> skipped = {
        L"exe", L"dll", L"obj", L"o", L"a", L"lib", L"pdb", L"ilk", L"exp", L"pch", L"ipch", L"idb",
        L"iobj", L"ipdb", L"tlog", L"res", L"bin", L"gguf", L"safetensors", L"zip", L"7z", L"gz",
        L"tar", L"rar", L"png", L"jpg", L"jpeg", L"gif", L"bmp", L"ico", L"webp", L"pdf", L"mp3",
        L"mp4", L"wav", L"ttf", L"otf", L"woff", L"woff2", L"pyc", L"class", L"spv", L"dmp", L"msi",
        L"iso", L"db", L"sqlite"};
    const size_t dot = name.rfind(L'.');
    return dot != std::wstring::npos && skipped.count(lower(name.substr(dot + 1))) > 0;
}

struct Entry {
    std::wstring label;
    std::wstring key;
    size_t nameAt = 0;
    std::wstring path;
    int pinned = -1;  // rank among open and recent files
};

Entry makeEntry(std::wstring label, std::wstring path) {
    Entry e;
    e.key = lower(label);
    const size_t slash = e.key.rfind(L'\\');
    e.nameAt = slash == std::wstring::npos ? 0 : slash + 1;
    e.label = std::move(label);
    e.path = std::move(path);
    return e;
}

// Shared with the scan thread, which may outlive the picker briefly.
struct Scan {
    std::atomic<bool> cancel{false};
    std::mutex lock;
    std::vector<Entry> found;
    bool done = false;
    bool truncated = false;
};

void scanWorkspace(std::shared_ptr<Scan> scan, std::wstring root) {
    const ULONGLONG deadline = GetTickCount64() + kMaxScanMs;
    std::deque<std::wstring> pending{L""};
    std::vector<Entry> batch;
    size_t total = 0;
    bool truncated = false;
    auto flush = [&] {
        std::lock_guard<std::mutex> guard(scan->lock);
        for (auto& e : batch) scan->found.push_back(std::move(e));
        batch.clear();
    };
    while (!pending.empty() && !scan->cancel && !truncated) {
        const std::wstring rel = std::move(pending.front());
        pending.pop_front();
        const std::wstring dir = rel.empty() ? root : join(root, rel);
        // Generated CMake trees hold build output, not sources.
        if (!rel.empty() && GetFileAttributesW(join(dir, L"CMakeCache.txt").c_str()) != INVALID_FILE_ATTRIBUTES) continue;
        WIN32_FIND_DATAW data;
        HANDLE find = FindFirstFileExW(join(dir, L"*").c_str(), FindExInfoBasic, &data,
                                       FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
        if (find == INVALID_HANDLE_VALUE) continue;
        do {
            const std::wstring name = data.cFileName;
            if (name == L"." || name == L"..") continue;
            const std::wstring child = join(rel, name);
            if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (!(data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && !skipDirectory(name))
                    pending.push_back(child);
                continue;
            }
            const ULONGLONG bytes = (static_cast<ULONGLONG>(data.nFileSizeHigh) << 32) | data.nFileSizeLow;
            if (bytes > kMaxFileBytes || skipFile(name)) continue;
            std::string probe;
            if (!narrow(child, probe)) continue;
            batch.push_back(makeEntry(child, join(root, child)));
            if (++total >= kMaxFiles) { truncated = true; break; }
            if (batch.size() >= 500) flush();
        } while (!scan->cancel && FindNextFileW(find, &data));
        FindClose(find);
        if (GetTickCount64() > deadline) truncated = true;
    }
    flush();
    std::lock_guard<std::mutex> guard(scan->lock);
    scan->truncated = truncated;
    scan->done = true;
}

bool isBoundary(const std::wstring& s, size_t i) {
    if (i == 0) return true;
    const wchar_t c = s[i - 1];
    return c == L'\\' || c == L'_' || c == L'-' || c == L'.' || c == L' ';
}

// Subsequence match score, or -1.
int subsequence(const std::wstring& s, size_t from, const std::wstring& q) {
    int score = 0;
    size_t at = from;
    size_t prev = std::wstring::npos;
    for (wchar_t c : q) {
        const size_t hit = s.find(c, at);
        if (hit == std::wstring::npos) return -1;
        if (prev != std::wstring::npos && hit == prev + 1) score += 8;
        else if (isBoundary(s, hit)) score += 6;
        else score -= static_cast<int>((std::min<size_t>)(hit - at, 5));
        prev = hit;
        at = hit + 1;
    }
    return (std::max)(0, (std::min)(score + 100, 400));
}

int scoreEntry(const Entry& e, const std::wstring& q) {
    const std::wstring& s = e.key;
    const size_t nameLen = s.size() - e.nameAt;
    const int brevity = 200 - static_cast<int>((std::min<size_t>)(nameLen + s.size() / 4, 200));
    const int pin = e.pinned >= 0 ? 150 - (std::min)(e.pinned, 100) : 0;
    int base = -1;
    const size_t inName = s.find(q, e.nameAt);
    if (inName == e.nameAt) {
        if (nameLen == q.size()) base = 5000;
        else if (s[e.nameAt + q.size()] == L'.') base = 4500;
        else base = 4000;
    } else if (inName != std::wstring::npos) {
        base = isBoundary(s, inName) ? 3500 : 3000;
    } else if (s.find(q) != std::wstring::npos) {
        base = 2500;
    } else {
        int fuzzy = subsequence(s, e.nameAt, q);
        if (fuzzy >= 0) base = 1500 + fuzzy;
        else if ((fuzzy = subsequence(s, 0, q)) >= 0) base = 500 + fuzzy;
    }
    return base < 0 ? -1 : base + brevity + pin;
}

struct Picker {
    Win32IDE* ide = nullptr;
    HWND owner = nullptr;
    HWND window = nullptr;
    HWND edit = nullptr;
    HWND list = nullptr;
    HWND label = nullptr;
    HFONT font = nullptr;
    HBRUSH back = nullptr;
    HBRUSH field = nullptr;
    std::wstring root;
    std::vector<Entry> entries;
    std::unordered_set<std::wstring> pinned;
    std::vector<size_t> shown;
    std::shared_ptr<Scan> scan;
    bool scanning = false;
    bool truncated = false;
    bool moved = false;
    std::function<void(const std::wstring&)> open;
    std::function<void(size_t)> pick;  // set when showing a fixed list of locations
} g_picker;

std::wstring query() {
    wchar_t buf[260] = {};
    GetWindowTextW(g_picker.edit, buf, 260);
    std::wstring q = lower(buf);
    std::replace(q.begin(), q.end(), L'/', L'\\');
    const size_t a = q.find_first_not_of(L' ');
    if (a == std::wstring::npos) return {};
    return q.substr(a, q.find_last_not_of(L' ') - a + 1);
}

void refilter(bool keepSelection) {
    Picker& p = g_picker;
    if (!p.list) return;
    const int oldSel = static_cast<int>(SendMessageW(p.list, LB_GETCURSEL, 0, 0));
    size_t keep = static_cast<size_t>(-1);
    if (keepSelection && p.moved && oldSel >= 0 && oldSel < static_cast<int>(p.shown.size())) keep = p.shown[oldSel];
    if (!keepSelection) p.moved = false;

    const std::wstring q = query();
    std::vector<std::pair<int, size_t>> hits;
    for (size_t i = 0; i < p.entries.size(); ++i) {
        const int score = q.empty() ? 0 : p.pick ? (p.entries[i].key.find(q) != std::wstring::npos ? 0 : -1) : scoreEntry(p.entries[i], q);
        if (score >= 0) hits.emplace_back(score, i);
    }
    const size_t count = (std::min)(hits.size(), kMaxShown);
    if (!p.pick) std::partial_sort(hits.begin(), hits.begin() + count, hits.end(), [&](const auto& x, const auto& y) {
        if (x.first != y.first) return x.first > y.first;
        const Entry& a = p.entries[x.second];
        const Entry& b = p.entries[y.second];
        if (a.pinned != b.pinned && q.empty()) return a.pinned >= 0 && (b.pinned < 0 || a.pinned < b.pinned);
        if ((a.nameAt == 0) != (b.nameAt == 0)) return a.nameAt == 0;
        return a.key < b.key;
    });

    SendMessageW(p.list, WM_SETREDRAW, FALSE, 0);
    SendMessageW(p.list, LB_RESETCONTENT, 0, 0);
    p.shown.clear();
    int sel = 0;
    for (size_t i = 0; i < count; ++i) {
        if (hits[i].second == keep) sel = static_cast<int>(i);
        p.shown.push_back(hits[i].second);
        SendMessageW(p.list, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(p.entries[hits[i].second].label.c_str()));
    }
    if (count) SendMessageW(p.list, LB_SETCURSEL, sel, 0);
    SendMessageW(p.list, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(p.list, nullptr, TRUE);

    if (p.pick) {
        const std::wstring status = (hits.empty() ? std::wstring(L"No matches") : std::to_wstring(hits.size()) + L" of " + std::to_wstring(p.entries.size())) + L"   " + p.root;
        SetWindowTextW(p.label, status.c_str());
        return;
    }
    std::wstring status = hits.empty() && !p.scanning ? L"No matching files" : std::to_wstring(hits.size()) + L" of " + std::to_wstring(p.entries.size()) + L" files";
    if (p.scanning) status += L" (scanning...)";
    else if (p.truncated) status += L" (partial scan)";
    status += L"   " + p.root;
    SetWindowTextW(p.label, status.c_str());
}

void collectScan() {
    Picker& p = g_picker;
    if (!p.scan || !p.scanning) return;
    std::vector<Entry> found;
    {
        std::lock_guard<std::mutex> guard(p.scan->lock);
        found.swap(p.scan->found);
        if (p.scan->done) { p.scanning = false; p.truncated = p.scan->truncated; }
    }
    for (auto& e : found) {
        if (!p.pinned.count(lower(e.path))) p.entries.push_back(std::move(e));
    }
    if (!p.scanning) KillTimer(p.window, kPollTimer);
    if (!found.empty() || !p.scanning) refilter(true);
}

void commit() {
    Picker& p = g_picker;
    const int sel = static_cast<int>(SendMessageW(p.list, LB_GETCURSEL, 0, 0));
    if (sel < 0 || sel >= static_cast<int>(p.shown.size())) return;
    if (p.pick) {
        auto pick = p.pick;
        const size_t chosen = p.shown[sel];
        p.ide->hideQuickOpenPicker();
        pick(chosen);
        return;
    }
    const std::wstring path = p.entries[p.shown[sel]].path;
    auto open = p.open;
    p.ide->hideQuickOpenPicker();
    if (open) open(path);
}

void moveSelection(int delta) {
    const int count = static_cast<int>(g_picker.shown.size());
    if (count == 0) return;
    const int sel = static_cast<int>(SendMessageW(g_picker.list, LB_GETCURSEL, 0, 0));
    SendMessageW(g_picker.list, LB_SETCURSEL, (std::max)(0, (std::min)(count - 1, sel + delta)), 0);
    g_picker.moved = true;
}

LRESULT CALLBACK childProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR) {
    switch (msg) {
        case WM_NCDESTROY:
            RemoveWindowSubclass(hwnd, childProc, id);
            break;
        case WM_GETDLGCODE:
            return DLGC_WANTALLKEYS | DefSubclassProc(hwnd, msg, wp, lp);
        case WM_KEYDOWN:
            switch (wp) {
                case VK_ESCAPE: g_picker.ide->hideQuickOpenPicker(); return 0;
                case VK_RETURN: commit(); return 0;
                case VK_DOWN: moveSelection(1); return 0;
                case VK_UP: moveSelection(-1); return 0;
                case VK_NEXT: moveSelection(10); return 0;
                case VK_PRIOR: moveSelection(-10); return 0;
                case VK_TAB: return 0;
                default: break;
            }
            break;
        case WM_CHAR:
            if (wp == L'\r' || wp == 27 || wp == L'\t') return 0;
            if (hwnd == g_picker.list) {
                SetFocus(g_picker.edit);
                return SendMessageW(g_picker.edit, WM_CHAR, wp, lp);
            }
            break;
        default: break;
    }
    return DefSubclassProc(hwnd, msg, wp, lp);
}

void releaseState() {
    Picker& p = g_picker;
    if (p.scan) p.scan->cancel = true;
    p.scan.reset();
    p.window = p.edit = p.list = p.label = nullptr;
    p.entries.clear();
    p.pinned.clear();
    p.shown.clear();
    p.open = nullptr;
    p.pick = nullptr;
    p.scanning = p.truncated = p.moved = false;
    if (p.font) DeleteObject(p.font);
    if (p.back) DeleteObject(p.back);
    if (p.field) DeleteObject(p.field);
    p.font = nullptr;
    p.back = p.field = nullptr;
}

LRESULT CALLBACK pickerProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    Picker& p = g_picker;
    if (hwnd != p.window) return DefWindowProcW(hwnd, msg, wp, lp);
    switch (msg) {
        case WM_COMMAND:
            if (LOWORD(wp) == kEditId && HIWORD(wp) == EN_CHANGE) refilter(false);
            else if (LOWORD(wp) == kListId && HIWORD(wp) == LBN_DBLCLK) commit();
            else if (LOWORD(wp) == kListId && HIWORD(wp) == LBN_SELCHANGE) p.moved = true;
            return 0;
        case WM_TIMER:
            if (wp == kPollTimer) collectScan();
            return 0;
        case WM_ACTIVATE:
            if (LOWORD(wp) == WA_INACTIVE) PostMessageW(hwnd, kDismiss, 0, 0);
            else if (p.edit) { SetFocus(p.edit); return 0; }
            break;
        case kDismiss:
            if (GetActiveWindow() != hwnd) p.ide->hideQuickOpenPicker();
            return 0;
        case WM_CLOSE:
            p.ide->hideQuickOpenPicker();
            return 0;
        case WM_ERASEBKGND: {
            RECT rc;
            GetClientRect(hwnd, &rc);
            FillRect(reinterpret_cast<HDC>(wp), &rc, p.back);
            return 1;
        }
        case WM_CTLCOLORSTATIC:
            SetTextColor(reinterpret_cast<HDC>(wp), RGB(160, 160, 160));
            SetBkColor(reinterpret_cast<HDC>(wp), kBack);
            return reinterpret_cast<LRESULT>(p.back);
        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX:
            SetTextColor(reinterpret_cast<HDC>(wp), kText);
            SetBkColor(reinterpret_cast<HDC>(wp), kField);
            return reinterpret_cast<LRESULT>(p.field);
        case WM_DESTROY:
            KillTimer(hwnd, kPollTimer);
            break;
        case WM_NCDESTROY:
            releaseState();
            break;
        default: break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

} // namespace

std::wstring Win32IDE::quickOpenRoot()
{
    // Same preference as the file explorer, except that an implicit working
    // directory unrelated to the open file gives way to that file's folder.
    std::wstring root = fullPath(widen(m_currentExplorerPath));
    if (!isDirectory(root)) {
        root.clear();
        for (const auto& candidate : listWorkspaceRoots()) {
            const std::wstring dir = fullPath(widen(candidate));
            if (isDirectory(dir)) { root = dir; break; }
        }
    }
    if (root.empty()) {
        wchar_t cwd[MAX_PATH * 4] = {};
        GetCurrentDirectoryW(MAX_PATH * 4, cwd);
        root = fullPath(cwd);
        const std::wstring file = fullPath(widen(m_currentFile));
        if (!file.empty() && relativeTo(root, file).empty()) {
            const size_t slash = file.rfind(L'\\');
            if (slash != std::wstring::npos) root = file.substr(0, slash == 2 ? 3 : slash);
        }
    }
    return root;
}

bool Win32IDE::openQuickOpenPath(const std::wstring& path)
{
    const std::wstring wanted = lower(path);
    for (size_t i = 0; i < m_openDocuments.size(); ++i) {
        if (!m_openDocuments[i].empty() && lower(fullPath(widen(m_openDocuments[i]))) == wanted) {
            switchDocumentTab(static_cast<int>(i));
            SetFocus(m_hwndEditor);
            return true;
        }
    }
    std::string target;
    const bool opened = narrow(path, target) && openDocumentPath(target);
    if (!opened) SendMessageA(m_hwndStatusBar, SB_SETTEXTA, 0, reinterpret_cast<LPARAM>("Could not open the selected file."));
    SetFocus(m_hwndEditor);
    return opened;
}

void Win32IDE::createQuickOpenWindow(const wchar_t* title, const wchar_t* cue)
{
    Picker& p = g_picker;
    const HINSTANCE instance = GetModuleHandleW(nullptr);
    WNDCLASSEXW wc{sizeof(wc)};
    if (!GetClassInfoExW(instance, kClassName, &wc)) {
        wc = WNDCLASSEXW{sizeof(wc)};
        wc.style = CS_DROPSHADOW;
        wc.lpfnWndProc = pickerProc;
        wc.hInstance = instance;
        wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
        wc.lpszClassName = kClassName;
        if (!RegisterClassExW(&wc)) { releaseState(); return; }
    }

    HDC screen = GetDC(m_hwndMain);
    const int dpi = screen ? GetDeviceCaps(screen, LOGPIXELSY) : 96;
    if (screen) ReleaseDC(m_hwndMain, screen);
    auto px = [dpi](int v) { return MulDiv(v, dpi, 96); };
    p.font = CreateFontW(-px(15), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                         CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    p.back = CreateSolidBrush(kBack);
    p.field = CreateSolidBrush(kField);

    RECT client{};
    GetClientRect(m_hwndMain, &client);
    const int width = (std::max)(px(320), (std::min)(px(640), static_cast<int>(client.right) - px(40)));
    const int height = px(380);
    POINT origin{(client.right - width) / 2, px(40)};
    ClientToScreen(m_hwndMain, &origin);
    p.window = CreateWindowExW(WS_EX_TOOLWINDOW, kClassName, title, WS_POPUP | WS_BORDER | WS_CLIPCHILDREN,
                               origin.x, origin.y, width, height, m_hwndMain, nullptr, instance, nullptr);
    if (!p.window) { releaseState(); return; }
    m_hwndQuickOpen = p.window;

    RECT inner{};
    GetClientRect(p.window, &inner);
    const int pad = px(8), row = px(26), w = inner.right - 2 * pad;
    auto child = [&](const wchar_t* cls, DWORD style, int y, int h, int id) {
        HWND c = CreateWindowExW(0, cls, L"", WS_CHILD | WS_VISIBLE | style, pad, y, w, h, p.window,
                                 reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance, nullptr);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(p.font), FALSE);
        return c;
    };
    p.edit = child(L"EDIT", WS_BORDER | ES_AUTOHSCROLL, pad, row, kEditId);
    p.list = child(L"LISTBOX", WS_VSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT, 2 * pad + row,
                   inner.bottom - 3 * pad - 2 * row, kListId);
    p.label = child(L"STATIC", SS_LEFTNOWORDWRAP | SS_PATHELLIPSIS | SS_NOPREFIX | SS_CENTERIMAGE,
                    inner.bottom - row - pad / 2, row, kLabelId);
    m_hwndQuickOpenInput = p.edit;
    SendMessageW(p.edit, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(cue));
    SendMessageW(p.edit, EM_LIMITTEXT, 255, 0);
    SetWindowSubclass(p.edit, childProc, 1, 0);
    SetWindowSubclass(p.list, childProc, 1, 0);

    refilter(false);

    m_quickOpenVisible = true;
    ShowWindow(p.window, SW_SHOW);
    SetActiveWindow(p.window);
    SetFocus(p.edit);
}

// Shows a fixed, filterable list in the Quick Open popup.
void Win32IDE::showLocationPicker(const std::wstring& title, const std::vector<std::wstring>& labels, std::function<void(size_t)> pick)
{
    if (!m_hwndMain || labels.empty()) return;
    if (isQuickOpenPickerVisible()) hideQuickOpenPicker();
    if (m_commandPaletteVisible) hideCommandPalette();
    Picker& p = g_picker;
    releaseState();
    p.ide = this;
    p.owner = m_hwndMain;
    p.root = title;
    p.pick = std::move(pick);
    for (const auto& l : labels) p.entries.push_back(makeEntry(l, L""));
    createQuickOpenWindow(title.c_str(), L"Filter results");
}

void Win32IDE::showQuickOpenPicker()
{
    Picker& p = g_picker;
    if (p.window && IsWindow(p.window)) {
        SetActiveWindow(p.window);
        SetFocus(p.edit);
        SendMessageW(p.edit, EM_SETSEL, 0, -1);
        return;
    }
    if (!m_hwndMain) return;
    if (m_commandPaletteVisible) hideCommandPalette();

    const std::wstring root = quickOpenRoot();

    releaseState();
    p.ide = this;
    p.owner = m_hwndMain;
    p.root = root;
    p.open = [this](const std::wstring& path) { openQuickOpenPath(path); };

    auto pin = [&](const std::string& raw) {
        if (raw.empty()) return;
        const std::wstring path = fullPath(widen(raw));
        const DWORD attr = GetFileAttributesW(path.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) return;
        if (!p.pinned.insert(lower(path)).second) return;
        std::wstring label = relativeTo(root, path);
        Entry e = makeEntry(label.empty() ? path : label, path);
        e.pinned = static_cast<int>(p.entries.size());
        p.entries.push_back(std::move(e));
    };
    for (const auto& doc : m_recentFiles) if (doc != m_currentFile) pin(doc);
    for (const auto& doc : m_openDocuments) if (doc != m_currentFile) pin(doc);
    pin(m_currentFile);

    createQuickOpenWindow(L"Quick Open", L"Search files by name");
    if (!p.window) return;
    p.scan = std::make_shared<Scan>();
    p.scanning = true;
    std::thread(scanWorkspace, p.scan, root).detach();
    SetTimer(p.window, kPollTimer, 150, nullptr);
    refilter(false);

    refilter(false);
}

void Win32IDE::hideQuickOpenPicker()
{
    Picker& p = g_picker;
    m_hwndQuickOpen = nullptr;
    m_hwndQuickOpenInput = nullptr;
    m_quickOpenVisible = false;
    if (!p.window) return;
    const HWND window = p.window;
    const HWND active = GetActiveWindow();
    const bool restore = active == window || active == m_hwndMain || active == nullptr;
    if (active == window) SetActiveWindow(m_hwndMain);
    if (p.window == window) DestroyWindow(window);
    if (restore && m_hwndEditor) SetFocus(m_hwndEditor);
}

bool Win32IDE::isQuickOpenPickerVisible() const
{
    return g_picker.window && IsWindow(g_picker.window);
}
