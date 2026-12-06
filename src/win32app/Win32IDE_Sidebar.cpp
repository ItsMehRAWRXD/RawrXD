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
constexpr int ACTIVITY_BAR_WIDTH = 48;
constexpr int SIDEBAR_DEFAULT_WIDTH = 250;
constexpr int IDC_ACTIVITY_EXPLORER = 6001;
constexpr int IDC_ACTIVITY_SEARCH = 6002;
constexpr int IDC_ACTIVITY_SCM = 6003;
constexpr int IDC_ACTIVITY_DEBUG = 6004;
constexpr int IDC_ACTIVITY_EXTENSIONS = 6005;
constexpr int IDC_EXPLORER_TREE = 6010;
constexpr int IDC_EXPLORER_REFRESH = 6013;
constexpr int IDC_EXPLORER_COLLAPSE = 6014;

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

// ============================================================================
// Recovered activity bar / sidebar container / layout (IDE-C06)
// ============================================================================

void Win32IDE::createActivityBar(HWND hwndParent)
{
    m_hwndActivityBar = CreateWindowExA(
        0, "STATIC", "",
        WS_CHILD | WS_VISIBLE | SS_OWNERDRAW,
        0, 0, ACTIVITY_BAR_WIDTH, 600,
        hwndParent, nullptr, m_hInstance, nullptr);

    SetWindowLongPtrA(m_hwndActivityBar, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(this));
    SetWindowLongPtrA(m_hwndActivityBar, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(ActivityBarProc));

    int y = 10;
    const struct { int id; const char* text; } buttons[] = {
        {IDC_ACTIVITY_EXPLORER, "Files"},
        {IDC_ACTIVITY_SEARCH, "Search"},
        {IDC_ACTIVITY_SCM, "Source"},
        {IDC_ACTIVITY_DEBUG, "Debug"},
        {IDC_ACTIVITY_EXTENSIONS, "Exts"}
    };
    for (const auto& btn : buttons) {
        CreateWindowExA(0, "BUTTON", btn.text,
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON | BS_OWNERDRAW,
                        4, y, 40, 40,
                        m_hwndActivityBar, reinterpret_cast<HMENU>(static_cast<INT_PTR>(btn.id)),
                        m_hInstance, nullptr);
        y += 48;
    }
    appendToOutput("Activity Bar created with 5 views\n", "Output", OutputSeverity::Info);
}

LRESULT CALLBACK Win32IDE::ActivityBarProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
    Win32IDE* pThis = reinterpret_cast<Win32IDE*>(GetWindowLongPtrA(hwnd, GWLP_USERDATA));

    switch (uMsg) {
    case WM_COMMAND:
        if (pThis) {
            switch (LOWORD(wParam)) {
            case IDC_ACTIVITY_EXPLORER: pThis->setSidebarView(SidebarView::Explorer); break;
            case IDC_ACTIVITY_SEARCH: pThis->setSidebarView(SidebarView::Search); break;
            case IDC_ACTIVITY_SCM: pThis->setSidebarView(SidebarView::SourceControl); break;
            case IDC_ACTIVITY_DEBUG: pThis->setSidebarView(SidebarView::RunDebug); break;
            case IDC_ACTIVITY_EXTENSIONS: pThis->setSidebarView(SidebarView::Extensions); break;
            }
        }
        return 0;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        HBRUSH hBrush = CreateSolidBrush(RGB(51, 51, 51));
        FillRect(hdc, &rc, hBrush);
        DeleteObject(hBrush);
        EndPaint(hwnd, &ps);
        return 0;
    }
    }
    return DefWindowProcA(hwnd, uMsg, wParam, lParam);
}

LRESULT CALLBACK Win32IDE::SidebarProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
    Win32IDE* pThis = reinterpret_cast<Win32IDE*>(GetWindowLongPtrA(hwnd, GWLP_USERDATA));

    switch (uMsg) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        HBRUSH hBrush = CreateSolidBrush(RGB(37, 37, 38));
        FillRect(hdc, &rc, hBrush);
        DeleteObject(hBrush);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_SIZE:
        if (pThis) pThis->resizeSidebar(LOWORD(lParam), HIWORD(lParam));
        return 0;
    }
    return DefWindowProcA(hwnd, uMsg, wParam, lParam);
}

void Win32IDE::updateSidebarContent()
{
    switch (m_currentSidebarView) {
    case SidebarView::Explorer: refreshFileTree(); break;
    case SidebarView::SourceControl: refreshSourceControlView(); break;
    case SidebarView::RunDebug: updateDebugVariables(); break;
    
    default: break;
    }
}

void Win32IDE::resizeSidebar(int width, int height)
{
    if (!m_hwndSidebarContent) return;
    MoveWindow(m_hwndSidebarContent, 0, 0, width, height, TRUE);

    if (m_hwndExplorerTree && m_currentSidebarView == SidebarView::Explorer) {
        MoveWindow(m_hwndExplorerToolbar, 0, 0, width, 30, TRUE);
        MoveWindow(m_hwndExplorerTree, 0, 30, width, height - 30, TRUE);
    } else if (m_hwndSearchInput && m_currentSidebarView == SidebarView::Search) {
        MoveWindow(m_hwndSearchInput, 5, 10, width - 10, 25, TRUE);
        MoveWindow(m_hwndSearchOptions, 5, 40, width - 10, 80, TRUE);
        MoveWindow(m_hwndSearchResults, 5, 125, width - 10, height - 130, TRUE);
    } else if (m_hwndSCMFileList && m_currentSidebarView == SidebarView::SourceControl) {
        MoveWindow(m_hwndSCMToolbar, 0, 0, width, 35, TRUE);
        MoveWindow(m_hwndSCMMessageBox, 5, 40, width - 10, 60, TRUE);
        MoveWindow(m_hwndSCMFileList, 5, 105, width - 10, height - 110, TRUE);
    } else if (m_hwndDebugConfigs && m_currentSidebarView == SidebarView::RunDebug) {
        MoveWindow(m_hwndDebugToolbar, 0, 0, width, 35, TRUE);
        MoveWindow(m_hwndDebugConfigs, 5, 40, width - 10, 100, TRUE);
        MoveWindow(m_hwndDebugVariables, 5, 145, width - 10, height - 150, TRUE);
    } else if (m_hwndExtensionsList && m_currentSidebarView == SidebarView::Extensions) {
        MoveWindow(m_hwndExtensionSearch, 5, 10, width - 10, 25, TRUE);
        MoveWindow(m_hwndExtensionsList, 5, 40, width - 10, height - 45, TRUE);
    }
}

void Win32IDE::createExplorerView(HWND hwndParent)
{
    m_hwndExplorerToolbar = CreateWindowExA(
        0, "STATIC", "", WS_CHILD | SS_OWNERDRAW,
        0, 0, SIDEBAR_DEFAULT_WIDTH, 30,
        hwndParent, nullptr, m_hInstance, nullptr);
    if (!m_hwndExplorerToolbar) {
        appendToOutput("Failed to create explorer toolbar\n", "Output", OutputSeverity::Error);
        return;
    }

    const struct { int id; const char* text; int x; } buttons[] = {
        {IDC_EXPLORER_NEW_FILE, "New", 5},
        {IDC_EXPLORER_NEW_FOLDER, "Folder", 50},
        {IDC_EXPLORER_REFRESH, "Refresh", 105},
        {IDC_EXPLORER_COLLAPSE, "Collapse", 165}
    };
    for (const auto& btn : buttons) {
        CreateWindowExA(0, "BUTTON", btn.text,
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                        btn.x, 3, 45, 24,
                        m_hwndExplorerToolbar,
                        reinterpret_cast<HMENU>(static_cast<INT_PTR>(btn.id)),
                        m_hInstance, nullptr);
    }

    m_hwndExplorerTree = CreateWindowExA(
        WS_EX_CLIENTEDGE, WC_TREEVIEWA, "",
        WS_CHILD | TVS_HASLINES | TVS_HASBUTTONS | TVS_LINESATROOT | TVS_SHOWSELALWAYS,
        0, 30, SIDEBAR_DEFAULT_WIDTH, 570,
        hwndParent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_EXPLORER_TREE)),
        m_hInstance, nullptr);
    if (!m_hwndExplorerTree) {
        appendToOutput("Failed to create Explorer TreeView\n", "Output", OutputSeverity::Error);
        return;
    }

    SetWindowLongPtrA(m_hwndExplorerTree, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(this));
    SetWindowLongPtrA(m_hwndExplorerTree, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(ExplorerTreeProc));

    auto roots = listWorkspaceRoots();
    m_explorerRootPath = roots.empty() ? std::string() : roots.front();
    appendToOutput("Explorer view created\n", "Output", OutputSeverity::Info);
}
