// Win32IDE_Sidebar.cpp — File Explorer SysTreeView product path (C29)
#include "Win32IDE.h"
#include "Win32IDE_CommandIDs.h"
#include "Win32IDE_LayoutManifest.h"
#include "Win32IDE_LayoutTheme.h"
#include <commctrl.h>
#include <string>
#include <vector>

namespace {
WNDPROC g_sidebarPrevProc = nullptr;

LRESULT CALLBACK SidebarForwardProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    // STATIC parents swallow child BN_CLICKED; forward to the IDE main window.
    if (msg == WM_COMMAND || msg == WM_NOTIFY) {
        HWND main = GetParent(hwnd);
        if (main) {
            return SendMessageW(main, msg, wParam, lParam);
        }
    }
    if (g_sidebarPrevProc) {
        return CallWindowProcW(g_sidebarPrevProc, hwnd, msg, wParam, lParam);
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

HTREEITEM InsertTreeRoot(HWND tree, const std::string& path) {
    if (!tree || path.empty()) return nullptr;
    wchar_t text[MAX_PATH] = {};
    MultiByteToWideChar(CP_ACP, 0, path.c_str(), -1, text, MAX_PATH);
    TVINSERTSTRUCTW tvis = {};
    tvis.hParent = TVI_ROOT;
    tvis.hInsertAfter = TVI_LAST;
    tvis.item.mask = TVIF_TEXT | TVIF_CHILDREN;
    tvis.item.pszText = text;
    tvis.item.cChildren = 1;
    return reinterpret_cast<HTREEITEM>(SendMessageW(tree, TVM_INSERTITEMW, 0, (LPARAM)&tvis));
}
}  // namespace

void Win32IDE::createFileExplorer() {
    if (m_hwndSidebar && m_hwndFileTree && IsWindow(m_hwndFileTree)) return;

    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_TREEVIEW_CLASSES };
    InitCommonControlsEx(&icc);

    const int w = m_sidebarWidth > 0 ? m_sidebarWidth : 250;
    if (!m_hwndSidebar) {
        m_hwndSidebar = CreateWindowExW(
            0, L"STATIC", L"",
            WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN,
            0, 30, w, 500, m_hwndMain, rawrxd::layout::menuId(rawrxd::layout::kSidebarId), m_hInstance, nullptr);
        rawrxd::layout::themeControl(m_hwndSidebar, rawrxd::layout::kHost);
        if (m_hwndSidebar && !g_sidebarPrevProc) {
            g_sidebarPrevProc = reinterpret_cast<WNDPROC>(SetWindowLongPtrW(
                m_hwndSidebar, GWLP_WNDPROC,
                reinterpret_cast<LONG_PTR>(SidebarForwardProc)));
        }
    }
    if (!m_hwndSidebar) return;

    if (!m_hwndFileExplorer) {
        m_hwndFileExplorer = CreateWindowExW(
            0, L"STATIC", L"File Explorer",
            WS_CHILD | WS_VISIBLE | SS_LEFT | SS_CENTERIMAGE | SS_NOPREFIX | SS_ENDELLIPSIS,
            4, 2, w - 8, 18, m_hwndSidebar,
            (HMENU)(UINT_PTR)IDC_FILE_EXPLORER, m_hInstance, nullptr);
    }

    if (m_hwndFileExplorer) {
        SendMessageW(m_hwndFileExplorer, WM_SETFONT, (WPARAM)GetStockObject(DEFAULT_GUI_FONT), TRUE);
    }

    if (!m_hwndFileTree) {
        m_hwndFileTree = CreateWindowExW(
            0, WC_TREEVIEWW, L"",
            WS_CHILD | WS_VISIBLE | TVS_HASLINES |
                TVS_LINESATROOT | TVS_HASBUTTONS | TVS_SHOWSELALWAYS,
            4, 22, w - 8, 470, m_hwndSidebar,
            (HMENU)(UINT_PTR)IDC_FILE_TREE, m_hInstance, nullptr);
        if (m_hwndFileTree) {
            SendMessageW(m_hwndFileTree, WM_SETFONT,
                         (WPARAM)GetStockObject(DEFAULT_GUI_FONT), TRUE);
        }
    }

    refreshFileExplorer();
}

void Win32IDE::refreshFileExplorer() {
    if (!m_hwndFileTree || !IsWindow(m_hwndFileTree)) return;
    SendMessageW(m_hwndFileTree, TVM_DELETEITEM, 0, (LPARAM)TVI_ROOT);
    m_treeItemPaths.clear();

    std::vector<std::string> roots = listWorkspaceRoots();
    if (!m_currentExplorerPath.empty()) roots.push_back(m_currentExplorerPath);
    char cwd[MAX_PATH] = {};
    if (GetCurrentDirectoryA(MAX_PATH, cwd) > 0) roots.emplace_back(cwd);
    // Prefer explicit workspace / cwd only — avoid hard-forcing a mono-repo root
    // that makes project search hang during product UIA.

    std::vector<std::string> uniq;
    for (const auto& r : roots) {
        bool seen = false;
        for (const auto& u : uniq) {
            if (_stricmp(u.c_str(), r.c_str()) == 0) { seen = true; break; }
        }
        if (!seen && !r.empty()) uniq.push_back(r);
    }
    for (const auto& r : uniq) {
        if (HTREEITEM root = InsertTreeRoot(m_hwndFileTree, r)) m_treeItemPaths[root] = r;
    }

    std::string prefer = m_currentExplorerPath;
    if (prefer.empty()) {
        const auto roots = listWorkspaceRoots();
        if (!roots.empty()) prefer = roots.front();
    }
    if (prefer.empty()) {
        char cwd[MAX_PATH] = {};
        if (GetCurrentDirectoryA(MAX_PATH, cwd) > 0) prefer = cwd;
    }
    if (prefer.empty()) return;
    for (const auto& entry : m_treeItemPaths) {
        if (_stricmp(entry.second.c_str(), prefer.c_str()) != 0) continue;
        onFileTreeExpand(entry.first, entry.second);
        SendMessageW(m_hwndFileTree, TVM_EXPAND, TVE_EXPAND, reinterpret_cast<LPARAM>(entry.first));
        break;
    }
}
