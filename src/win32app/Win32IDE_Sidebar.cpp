// Win32IDE_Sidebar.cpp — File Explorer SysTreeView product path (C29)
#include "Win32IDE.h"
#include "Win32IDE_CommandIDs.h"
#include <commctrl.h>
#include <commdlg.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <filesystem>
#include <string>
#include <vector>

constexpr int IDC_EXPLORER_NEW_FILE = 6011;
constexpr int IDC_EXPLORER_NEW_FOLDER = 6012;

#ifndef GET_X_LPARAM
#define GET_X_LPARAM(lp) ((int)(short)LOWORD(lp))
#endif
#ifndef GET_Y_LPARAM
#define GET_Y_LPARAM(lp) ((int)(short)HIWORD(lp))
#endif

namespace {
WNDPROC g_sidebarPrevProc = nullptr;

LRESULT CALLBACK SidebarForwardProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    // STATIC parents swallow child BN_CLICKED; forward to the IDE main window.
    if (msg == WM_COMMAND) {
        HWND main = GetParent(hwnd);
        if (main) {
            return SendMessageW(main, WM_COMMAND, wParam, lParam);
        }
    }
    if (g_sidebarPrevProc) {
        return CallWindowProcW(g_sidebarPrevProc, hwnd, msg, wParam, lParam);
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void InsertTreeRoot(HWND tree, const std::string& path) {
    if (!tree || path.empty()) return;
    wchar_t text[MAX_PATH] = {};
    MultiByteToWideChar(CP_ACP, 0, path.c_str(), -1, text, MAX_PATH);
    TVINSERTSTRUCTW tvis = {};
    tvis.hParent = TVI_ROOT;
    tvis.hInsertAfter = TVI_LAST;
    tvis.item.mask = TVIF_TEXT;
    tvis.item.pszText = text;
    (void)SendMessageW(tree, TVM_INSERTITEMW, 0, (LPARAM)&tvis);
}
}  // namespace

void Win32IDE::createFileExplorer() {
    if (m_hwndSidebar && m_hwndFileTree && IsWindow(m_hwndFileTree)) return;

    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_TREEVIEW_CLASSES };
    InitCommonControlsEx(&icc);

    const int w = m_sidebarWidth > 0 ? m_sidebarWidth : 250;
    if (!m_hwndSidebar) {
        m_hwndSidebar = CreateWindowExW(
            0, L"STATIC", L"File Explorer",
            WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN,
            0, 30, w, 500, m_hwndMain, nullptr, m_hInstance, nullptr);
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
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            4, 2, w - 8, 18, m_hwndSidebar,
            (HMENU)(UINT_PTR)IDC_FILE_EXPLORER, m_hInstance, nullptr);
    }

    if (!m_hwndFileTree) {
        m_hwndFileTree = CreateWindowExW(
            WS_EX_CLIENTEDGE, WC_TREEVIEWW, L"",
            WS_CHILD | WS_VISIBLE | WS_BORDER | TVS_HASLINES |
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
    for (const auto& r : uniq) InsertTreeRoot(m_hwndFileTree, r);
}

// ============================================================================
// Recovered Explorer operations (IDE-C06, duplicate-only unique set)
// ============================================================================

void Win32IDE::expandFolder(const std::string& path)
{
    appendToOutput("Expanding folder: " + path + "\n", "Output", OutputSeverity::Info);
}

void Win32IDE::collapseAllFolders()
{
    if (!m_hwndExplorerTree) return;
    HTREEITEM hRoot = TreeView_GetRoot(m_hwndExplorerTree);
    TreeView_Expand(m_hwndExplorerTree, hRoot, TVE_COLLAPSE | TVE_COLLAPSERESET);
    appendToOutput("All folders collapsed\n", "Output", OutputSeverity::Info);
}

void Win32IDE::newFileInExplorer()
{
    newFile();
    appendToOutput("New file created from Explorer\n", "Output", OutputSeverity::Info);
}

void Win32IDE::newFolderInExplorer()
{
    if (MessageBoxA(m_hwndMain, "Create new folder in workspace?", "New Folder",
                    MB_OKCANCEL | MB_ICONQUESTION) == IDOK) {
        std::string newPath = m_explorerRootPath + "\\NewFolder";
        try {
            std::filesystem::create_directory(newPath);
            refreshFileTree();
            appendToOutput("Folder created: " + newPath + "\n", "Output", OutputSeverity::Info);
        } catch (const std::exception& e) {
            appendToOutput("Error creating folder: " + std::string(e.what()) + "\n",
                           "Output", OutputSeverity::Error);
        }
    }
}

void Win32IDE::revealInExplorer(const std::string& filePath)
{
    if (filePath.empty()) return;

    for (const auto& kv : m_treeItemPaths) {
        if (_stricmp(kv.second.c_str(), filePath.c_str()) == 0) {
            HTREEITEM item = kv.first;
            HTREEITEM parent = TreeView_GetParent(m_hwndExplorerTree, item);
            while (parent) {
                TreeView_Expand(m_hwndExplorerTree, parent, TVE_EXPAND);
                parent = TreeView_GetParent(m_hwndExplorerTree, parent);
            }
            TreeView_SelectItem(m_hwndExplorerTree, item);
            SetFocus(m_hwndExplorerTree);
            appendToOutput("Revealed in Explorer: " + filePath + "\n",
                           "Output", OutputSeverity::Info);
            return;
        }
    }

    ShellExecuteA(nullptr, "open", "explorer.exe", ("/select,\"" + filePath + "\"").c_str(),
                  nullptr, SW_SHOWNORMAL);
}

void Win32IDE::handleExplorerContextMenu(POINT pt)
{
    HMENU hMenu = CreatePopupMenu();
    AppendMenuA(hMenu, MF_STRING, IDC_EXPLORER_NEW_FILE, "New File");
    AppendMenuA(hMenu, MF_STRING, IDC_EXPLORER_NEW_FOLDER, "New Folder");
    AppendMenuA(hMenu, MF_SEPARATOR, 0, nullptr);
    AppendMenuA(hMenu, MF_STRING, 999, "Delete");
    AppendMenuA(hMenu, MF_STRING, 1000, "Rename");
    TrackPopupMenu(hMenu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, m_hwndMain, nullptr);
    DestroyMenu(hMenu);
}

LRESULT CALLBACK Win32IDE::ExplorerTreeProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
    Win32IDE* pThis = reinterpret_cast<Win32IDE*>(GetWindowLongPtrA(hwnd, GWLP_USERDATA));

    switch (uMsg) {
    case WM_RBUTTONDOWN: {
        if (pThis) {
            POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
            ClientToScreen(hwnd, &pt);
            pThis->handleExplorerContextMenu(pt);
        }
        return 0;
    }
    case WM_LBUTTONDBLCLK: {
        if (pThis) {
            HTREEITEM hItem = TreeView_GetSelection(hwnd);
            if (hItem) {
                TVITEMA item = {};
                char text[260];
                item.mask = TVIF_TEXT | TVIF_PARAM;
                item.pszText = text;
                item.cchTextMax = 260;
                item.hItem = hItem;
                if (TreeView_GetItem(hwnd, &item)) {
                    if (item.lParam == 0) {
                        std::string filePath = pThis->m_explorerRootPath + "\\" + text;
                        pThis->m_currentFile = filePath;
                        pThis->appendToOutput("Opening file: " + filePath + "\n",
                                              "Output", OutputSeverity::Info);
                    }
                }
            }
        }
        return 0;
    }
    }

    return DefWindowProcA(hwnd, uMsg, wParam, lParam);
}
