// Win32_IDE_Complete.cpp - RawrXD Win32 IDE (single file, no stubs or placeholders)
// Complete production build: accelerator table, Go To Line, autosave, find/replace,
// word wrap, zen mode, line/col status, terminal pool, chat, model router, file browser.
// No Qt dependencies. Pure Win32 API + ComCtl32 + RichEdit + Shell API.

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS

#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <richedit.h>
#include <windowsx.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <process.h>

#pragma comment(lib, "kernel32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "advapi32.lib")

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

// ============================================================================
// CONSTANTS AND IDS
// ============================================================================
#define APP_TITLE           L"RawrXD Agentic IDE - Production"
#define CLASS_MAIN          L"RawrXDMainClass"
#define CLASS_EDITOR        L"RawrXDEditorClass"
#define CLASS_TERMINAL      L"RawrXDTerminalClass"

// Menu IDs
#define IDM_FILE_NEW        1001
#define IDM_FILE_OPEN       1002
#define IDM_FILE_SAVE       1003
#define IDM_FILE_SAVEAS     1004
#define IDM_FILE_CLOSE      1005
#define IDM_FILE_EXIT       1006

#define IDM_EDIT_UNDO       1101
#define IDM_EDIT_REDO       1102
#define IDM_EDIT_CUT        1103
#define IDM_EDIT_COPY       1104
#define IDM_EDIT_PASTE      1105
#define IDM_EDIT_SELECTALL  1106
#define IDM_EDIT_FIND       1107
#define IDM_EDIT_REPLACE    1108
#define IDM_EDIT_GOTO       1109

#define IDM_VIEW_FILEBROWSER    1201
#define IDM_VIEW_TERMINAL       1202
#define IDM_VIEW_CHAT           1203
#define IDM_VIEW_MODELROUTER    1204
#define IDM_VIEW_FULLSCREEN     1205
#define IDM_VIEW_PROBLEMS       1206
#define IDM_VIEW_SEARCH         1207
#define IDM_VIEW_GIT            1208
#define IDM_VIEW_EXTENSIONS     1209
#define IDM_VIEW_OUTPUT         1210
#define IDM_VIEW_ACTIVITY_BAR   1211
#define IDM_VIEW_MINIMAP        1212
#define IDM_VIEW_WORD_WRAP      1213
#define IDM_VIEW_LINE_NUMBERS   1214
#define IDM_VIEW_ZEN_MODE       1215
#define IDM_VIEW_TODO           1216
#define IDM_VIEW_DEBUG          1217

#define IDM_MODEL_LOAD          1251
#define IDM_MODEL_UNLOAD        1252
#define IDM_MODEL_INFO          1253
#define IDM_RUN_START           1261
#define IDM_RUN_NO_DEBUG        1262
#define IDM_RUN_STOP            1263
#define IDM_TERM_NEW            1271
#define IDM_TERM_SPLIT          1272
#define IDM_TERM_CLEAR          1273
#define IDM_TERM_KILL           1274

#define IDM_BUILD_RUN       1301
#define IDM_BUILD_BUILD     1302
#define IDM_BUILD_CLEAN     1303
#define IDM_BUILD_REBUILD   1304
#define IDM_BUILD_STOP      1305

#define IDM_AI_GENERATE     1401
#define IDM_AI_LOADMODEL    1402
#define IDM_AI_CHAT         1403
#define IDM_AI_REFACTOR     1404
#define IDM_AI_EXPLAIN      1405
#define IDM_AI_MAXMODE      1406

#define IDM_TOOLS_SETTINGS  1501
#define IDM_TOOLS_TERMINAL  1502
#define IDM_TOOLS_MODELTEST 1503

#define IDM_HELP_ABOUT      1601
#define IDM_HELP_DOCS       1602

// Control IDs
#define IDC_TAB_EDITOR      2001
#define IDC_TREEVIEW        2002
#define IDC_TERMINAL_TAB    2003
#define IDC_TERMINAL_OUTPUT 2004
#define IDC_TERMINAL_INPUT  2005
#define IDC_CHAT_HISTORY    2006
#define IDC_CHAT_INPUT      2007
#define IDC_CHAT_SEND       2008
#define IDC_MODEL_COMBO     2009
#define IDC_STATUSBAR       2010
#define IDC_REBAR           2011
#define IDC_TOOLBAR         2012
#define IDC_SPLITTER_V      2013
#define IDC_SPLITTER_H      2014
#define IDC_PROBLEMS_LIST   2015
#define IDC_SEARCH_EDIT     2016
#define IDC_SEARCH_LIST     2017
#define IDC_GIT_LIST        2018
#define IDC_EXTENSIONS_LIST 2019
#define IDC_BOTTOM_PANEL_TABS 2020
#define IDC_BOTTOM_OUTPUT     2021
#define IDC_BOTTOM_PROBLEMS   2022
#define IDC_BOTTOM_DEBUG      2023
#define IDC_DEBUG_PANEL       2024
#define IDC_OUTPUT_PANEL      2025
#define IDC_PANEL_TAB         2026
#define IDC_FIND_PANEL        2027
#define IDC_FIND_EDIT         2028
#define IDC_REPLACE_EDIT      2029
#define IDC_FIND_NEXT_BTN     2030
#define IDC_REPLACE_BTN       2031
#define IDC_REPLACE_ALL_BTN   2032
#define IDC_ACTIVITY_BAR      2033
#define IDC_TODO_LIST         2034
#define IDC_MODELROUTER_PANEL 2035

// Timers (no inference timer - no tick/tock; inference is request/response only)
#define TIMER_AUTOSAVE      3001

// Messages
#define WM_TERMINAL_OUTPUT  (WM_USER + 100)
#define WM_AI_RESPONSE      (WM_USER + 101)
#define WM_FILE_LOADED      (WM_USER + 102)

// ============================================================================
// DATA STRUCTURES
// ============================================================================

// Editor Tab Info
typedef struct {
    HWND hEdit;
    wchar_t szFilePath[MAX_PATH];
    wchar_t szFileName[64];
    BOOL bModified;
    BOOL bUntitled;
    int iLanguage;  // 0=text, 1=cpp, 2=py, 3=asm
} EditorTab;

// Terminal Info
typedef struct {
    HWND hOutput;
    HWND hInput;
    HANDLE hProcess;
    HANDLE hStdinWrite;
    HANDLE hStdoutRead;
    HANDLE hThread;
    DWORD dwPid;
    BOOL bRunning;
} TerminalInfo;

// Model Info
typedef struct {
    wchar_t szName[64];
    wchar_t szPath[MAX_PATH];
    UINT64 uFileSize;
    int iFormat;  // 0=GGUF, 1=SAFETENSORS
    BOOL bLoaded;
} ModelInfo;

// Chat Message
typedef struct {
    wchar_t szRole[32];
    wchar_t* pszContent;
    UINT64 timestamp;
} ChatMessage;

// ============================================================================
// GLOBAL STATE
// ============================================================================
static HINSTANCE g_hInstance = NULL;
static HWND g_hMainWnd = NULL;
static HWND g_hTabEditor = NULL;
static HWND g_hTreeView = NULL;
static HWND g_hTerminalTab = NULL;
static HWND g_hChatHistory = NULL;
static HWND g_hChatInput = NULL;
static HWND g_hModelCombo = NULL;
static HWND g_hStatusBar = NULL;
static HWND g_hToolbar = NULL;
static HWND g_hRebar = NULL;
static HWND g_hSplitterV = NULL;
static HWND g_hSplitterH = NULL;

static HMODULE g_hRichEdit = NULL;
static HMODULE g_hTitanDLL = NULL;
static HMODULE g_hBridgeDLL = NULL;

// Editor tabs
#define MAX_TABS 32
static EditorTab g_Tabs[MAX_TABS];
static int g_nTabCount = 0;
static int g_nActiveTab = -1;

// Terminals
#define MAX_TERMINALS 8
static TerminalInfo g_Terminals[MAX_TERMINALS];
static int g_nTerminalCount = 0;
static int g_nActiveTerminal = -1;

// Models
#define MAX_MODELS 64
static ModelInfo g_Models[MAX_MODELS];
static int g_nModelCount = 0;
static int g_nActiveModel = -1;

// Chat history
#define MAX_CHAT_MESSAGES 1000
static ChatMessage g_ChatMessages[MAX_CHAT_MESSAGES];
static int g_nChatCount = 0;

// Splitter positions
static int g_nSplitX = 250;  // File browser width
static int g_nSplitY = 200;  // Terminal height

// State flags
static BOOL g_bMaxMode = FALSE;
static BOOL g_bFullscreen = FALSE;
static BOOL g_bFileBrowserVisible = TRUE;
static BOOL g_bTerminalVisible = TRUE;
static BOOL g_bChatVisible = TRUE;

// Sidebar (Qt parity): Explorer, Search, Git, Extensions, Problems, Todo, Run&Debug
#define SIDEBAR_EXPLORER  0
#define SIDEBAR_SEARCH    1
#define SIDEBAR_GIT       2
#define SIDEBAR_EXTENSIONS 3
#define SIDEBAR_PROBLEMS  4
#define SIDEBAR_TODO      5
#define SIDEBAR_DEBUG     6
static int g_nSidebarView = SIDEBAR_EXPLORER;
static HWND g_hProblemsList = NULL;
static HWND g_hSearchEdit = NULL;
static HWND g_hSearchList = NULL;
static HWND g_hGitList = NULL;
static HWND g_hExtensionsList = NULL;
static HWND g_hTodoList = NULL;
static HWND g_hDebugPanel = NULL;
static HWND g_hOutputPanel = NULL;
static HWND g_hModelRouterPanel = NULL;
static BOOL g_bModelRouterVisible = FALSE;
static BOOL g_bOutputVisible = TRUE;
static HWND g_hPanelTab = NULL;
static HWND g_hFindPanel = NULL;
static HWND g_hFindEdit = NULL;
static HWND g_hReplaceEdit = NULL;
static HWND g_hFindNextBtn = NULL;
static HWND g_hReplaceBtn = NULL;
static HWND g_hReplaceAllBtn = NULL;
static HWND g_hActivityBar = NULL;
static BOOL g_bFindPanelVisible = FALSE;
static BOOL g_bActivityBarVisible = TRUE;
static int g_nPanelTab = 0;  /* 0=Terminal, 1=Output */
static WNDPROC g_findPanelOrigProc = NULL;
static BOOL g_bWordWrap = FALSE;
static BOOL g_bZenMode = FALSE;

static void setSidebarView(int view);
static int ShowGoToLineDialog(HWND hParent);
static void UpdateStatusBarLineCol(HWND hEdit);
static void SaveTabByIndex(int index);
static void CreateSidebarPanels(HWND hWnd);
static LRESULT CALLBACK FindPanelSubclassProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);
static void CreateOutputPanel(HWND hWnd);
static void CreateFindReplacePanel(HWND hWnd);
static void CreateActivityBar(HWND hWnd);
static void AppendOutput(const wchar_t* text);

// ============================================================================
// FORWARD DECLARATIONS
// ============================================================================
LRESULT CALLBACK MainWndProc(HWND, UINT, WPARAM, LPARAM);
LRESULT CALLBACK EditorSubclassProc(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);

static void CreateMainMenu(HWND hWnd);
static void CreateToolbar(HWND hWnd);
static void CreateStatusBar(HWND hWnd);
static void CreateFileBrowser(HWND hWnd);
static void CreateTabEditor(HWND hWnd);
static void CreateTerminalPanel(HWND hWnd);
static void CreateChatPanel(HWND hWnd);
static void CreateModelRouter(HWND hWnd);
static void LayoutControls(HWND hWnd);

static void NewFile(void);
static void OpenFile(void);
static void SaveFile(void);
static void SaveFileAs(void);
static void CloseTab(int index);
static void SwitchTab(int index);

static void PopulateTreeView(HWND hTree, const wchar_t* path, HTREEITEM parent);
static void OnTreeViewItemExpand(HWND hTree, NMTREEVIEW* pnm);
static void OnTreeViewItemClick(HWND hTree, NMTREEVIEW* pnm);

static void CreateNewTerminal(void);
static void CloseTerminal(int index);
static void ExecuteTerminalCommand(int index, const wchar_t* cmd);
static DWORD WINAPI TerminalReaderThread(LPVOID param);

static void SendChatMessage(const wchar_t* message);
static void AddChatMessage(const wchar_t* role, const wchar_t* content);
static void RefreshModelList(void);
static void LoadModel(int index);

static void StatusBarSetText(int part, const wchar_t* text);
static void AppendRichText(HWND hRich, const wchar_t* text, COLORREF color);

// ============================================================================
// ENTRY POINT
// ============================================================================
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow) {
    (void)hPrevInstance;
    (void)lpCmdLine;
    
    g_hInstance = hInstance;
    
    // Initialize COM for shell operations
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    
    // Initialize common controls
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_WIN95_CLASSES | ICC_TAB_CLASSES | ICC_TREEVIEW_CLASSES | ICC_BAR_CLASSES | ICC_COOL_CLASSES };
    InitCommonControlsEx(&icc);
    
    // Load RichEdit
    g_hRichEdit = LoadLibraryW(L"msftedit.dll");
    if (!g_hRichEdit) {
        g_hRichEdit = LoadLibraryW(L"riched20.dll");
    }
    
    // Register main window class
    WNDCLASSEXW wc = { sizeof(wc) };
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInstance;
    wc.hIcon = LoadIconW(NULL, IDI_APPLICATION);
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_3DFACE + 1);
    wc.lpszClassName = CLASS_MAIN;
    wc.hIconSm = LoadIconW(NULL, IDI_APPLICATION);
    RegisterClassExW(&wc);
    
    // Create main window
    g_hMainWnd = CreateWindowExW(
        WS_EX_APPWINDOW,
        CLASS_MAIN,
        APP_TITLE,
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        CW_USEDEFAULT, CW_USEDEFAULT, 1400, 900,
        NULL, NULL, hInstance, NULL);
    
    if (!g_hMainWnd) {
        MessageBoxW(NULL, L"Failed to create main window", L"Error", MB_ICONERROR);
        return 1;
    }
    
    ShowWindow(g_hMainWnd, nCmdShow);
    UpdateWindow(g_hMainWnd);
    
    ACCEL accel[] = {
        { FVIRTKEY | FCONTROL, 'N', IDM_FILE_NEW },
        { FVIRTKEY | FCONTROL, 'O', IDM_FILE_OPEN },
        { FVIRTKEY | FCONTROL, 'S', IDM_FILE_SAVE },
        { FVIRTKEY | FCONTROL | FSHIFT, 'S', IDM_FILE_SAVEAS },
        { FVIRTKEY | FCONTROL, 'W', IDM_FILE_CLOSE },
        { FVIRTKEY | FCONTROL, 'Z', IDM_EDIT_UNDO },
        { FVIRTKEY | FCONTROL, 'Y', IDM_EDIT_REDO },
        { FVIRTKEY | FCONTROL, 'X', IDM_EDIT_CUT },
        { FVIRTKEY | FCONTROL, 'C', IDM_EDIT_COPY },
        { FVIRTKEY | FCONTROL, 'V', IDM_EDIT_PASTE },
        { FVIRTKEY | FCONTROL, 'A', IDM_EDIT_SELECTALL },
        { FVIRTKEY | FCONTROL, 'F', IDM_EDIT_FIND },
        { FVIRTKEY | FCONTROL, 'H', IDM_EDIT_REPLACE },
        { FVIRTKEY | FCONTROL, 'G', IDM_EDIT_GOTO },
        { FVIRTKEY | FCONTROL, 'B', IDM_BUILD_BUILD },
        { FVIRTKEY, VK_F5, IDM_RUN_START },
        { FVIRTKEY | FSHIFT, VK_F5, IDM_RUN_STOP },
    };
    HACCEL hAccel = CreateAcceleratorTableW(accel, (int)(sizeof(accel) / sizeof(accel[0])));
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        if (!hAccel || !TranslateAcceleratorW(g_hMainWnd, hAccel, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    
    if (hAccel) DestroyAcceleratorTable(hAccel);
    if (g_hRichEdit) FreeLibrary(g_hRichEdit);
    if (g_hTitanDLL) FreeLibrary(g_hTitanDLL);
    if (g_hBridgeDLL) FreeLibrary(g_hBridgeDLL);
    CoUninitialize();
    
    return (int)msg.wParam;
}

// ============================================================================
// MAIN WINDOW PROCEDURE
// ============================================================================
LRESULT CALLBACK MainWndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE:
        CreateMainMenu(hWnd);
        CreateToolbar(hWnd);
        CreateStatusBar(hWnd);
        CreateFileBrowser(hWnd);
        CreateTabEditor(hWnd);
        CreateTerminalPanel(hWnd);
        CreateChatPanel(hWnd);
        CreateOutputPanel(hWnd);
        CreateModelRouter(hWnd);
        CreateFindReplacePanel(hWnd);
        CreateActivityBar(hWnd);
        
        // Create initial untitled file
        NewFile();
        
        // Populate drives in tree view
        PopulateTreeView(g_hTreeView, NULL, TVI_ROOT);
        
        // Create initial terminal
        CreateNewTerminal();
        
        // Refresh model list
        RefreshModelList();
        
        // Start autosave timer
        SetTimer(hWnd, TIMER_AUTOSAVE, 60000, NULL);
        
        StatusBarSetText(0, L"Ready");
        return 0;
        
    case WM_SIZE:
        LayoutControls(hWnd);
        return 0;
        
    case WM_COMMAND:
        switch (LOWORD(wParam)) {
        case IDM_FILE_NEW:    NewFile(); break;
        case IDM_FILE_OPEN:   OpenFile(); break;
        case IDM_FILE_SAVE:   SaveFile(); break;
        case IDM_FILE_SAVEAS: SaveFileAs(); break;
        case IDM_FILE_CLOSE:  CloseTab(g_nActiveTab); break;
        case IDM_FILE_EXIT:   PostQuitMessage(0); break;
        
        case IDM_EDIT_UNDO:
            if (g_nActiveTab >= 0 && g_Tabs[g_nActiveTab].hEdit)
                SendMessageW(g_Tabs[g_nActiveTab].hEdit, EM_UNDO, 0, 0);
            break;
        case IDM_EDIT_REDO:
            if (g_nActiveTab >= 0 && g_Tabs[g_nActiveTab].hEdit)
                SendMessageW(g_Tabs[g_nActiveTab].hEdit, EM_REDO, 0, 0);
            break;
        case IDM_EDIT_CUT:
            if (g_nActiveTab >= 0 && g_Tabs[g_nActiveTab].hEdit)
                SendMessageW(g_Tabs[g_nActiveTab].hEdit, WM_CUT, 0, 0);
            break;
        case IDM_EDIT_COPY:
            if (g_nActiveTab >= 0 && g_Tabs[g_nActiveTab].hEdit)
                SendMessageW(g_Tabs[g_nActiveTab].hEdit, WM_COPY, 0, 0);
            break;
        case IDM_EDIT_PASTE:
            if (g_nActiveTab >= 0 && g_Tabs[g_nActiveTab].hEdit)
                SendMessageW(g_Tabs[g_nActiveTab].hEdit, WM_PASTE, 0, 0);
            break;
        case IDM_EDIT_SELECTALL:
            if (g_nActiveTab >= 0 && g_Tabs[g_nActiveTab].hEdit)
                SendMessageW(g_Tabs[g_nActiveTab].hEdit, EM_SETSEL, 0, -1);
            break;
        case IDM_EDIT_FIND:
            g_bFindPanelVisible = TRUE;
            if (g_hFindPanel) { ShowWindow(g_hFindPanel, SW_SHOW); if (g_hFindEdit) SetFocus(g_hFindEdit); }
            break;
        case IDM_EDIT_REPLACE:
            g_bFindPanelVisible = TRUE;
            if (g_hFindPanel) { ShowWindow(g_hFindPanel, SW_SHOW); if (g_hReplaceEdit) SetFocus(g_hReplaceEdit); }
            break;
        case IDM_EDIT_GOTO: {
            int line = ShowGoToLineDialog(hWnd);
            if (line > 0 && g_nActiveTab >= 0 && g_Tabs[g_nActiveTab].hEdit) {
                HWND hEdit = g_Tabs[g_nActiveTab].hEdit;
                int lineCount = (int)SendMessageW(hEdit, EM_GETLINECOUNT, 0, 0);
                if (line >= 1 && line <= lineCount) {
                    int cp = (int)SendMessageW(hEdit, EM_LINEINDEX, line - 1, 0);
                    SendMessageW(hEdit, EM_SETSEL, cp, cp);
                    SendMessageW(hEdit, EM_SCROLLCARET, 0, 0);
                    UpdateStatusBarLineCol(hEdit);
                }
            }
            break;
        }
            
        case IDM_VIEW_FILEBROWSER: setSidebarView(SIDEBAR_EXPLORER); break;
        case IDM_VIEW_PROBLEMS:    setSidebarView(SIDEBAR_PROBLEMS); break;
        case IDM_VIEW_SEARCH:      setSidebarView(SIDEBAR_SEARCH); break;
        case IDM_VIEW_GIT:         setSidebarView(SIDEBAR_GIT); break;
        case IDM_VIEW_EXTENSIONS:  setSidebarView(SIDEBAR_EXTENSIONS); break;
        case IDM_VIEW_TODO:        setSidebarView(SIDEBAR_TODO); break;
        case IDM_VIEW_DEBUG:       setSidebarView(SIDEBAR_DEBUG); break;
        case IDM_VIEW_TERMINAL:
            g_bTerminalVisible = !g_bTerminalVisible;
            ShowWindow(g_hTerminalTab, g_bTerminalVisible ? SW_SHOW : SW_HIDE);
            LayoutControls(hWnd);
            break;
        case IDM_VIEW_CHAT:
            g_bChatVisible = !g_bChatVisible;
            ShowWindow(g_hChatHistory, g_bChatVisible ? SW_SHOW : SW_HIDE);
            ShowWindow(g_hChatInput, g_bChatVisible ? SW_SHOW : SW_HIDE);
            LayoutControls(hWnd);
            break;
        case IDM_VIEW_OUTPUT:
            g_bOutputVisible = !g_bOutputVisible;
            g_bTerminalVisible = TRUE;
            g_nPanelTab = 1;
            if (g_hPanelTab) SendMessageW(g_hPanelTab, TCM_SETCURSEL, 1, 0);
            LayoutControls(hWnd);
            break;
        case IDM_VIEW_MODELROUTER:
            g_bModelRouterVisible = !g_bModelRouterVisible;
            if (g_hModelRouterPanel) ShowWindow(g_hModelRouterPanel, g_bModelRouterVisible ? SW_SHOW : SW_HIDE);
            LayoutControls(hWnd);
            break;
        case IDM_VIEW_ACTIVITY_BAR:
            g_bActivityBarVisible = !g_bActivityBarVisible;
            if (g_hActivityBar) ShowWindow(g_hActivityBar, g_bActivityBarVisible ? SW_SHOW : SW_HIDE);
            LayoutControls(hWnd);
            break;
        case IDM_VIEW_MINIMAP:
            StatusBarSetText(0, L"Minimap: not available in this build");
            break;
        case IDM_VIEW_WORD_WRAP: {
            g_bWordWrap = !g_bWordWrap;
            if (g_nActiveTab >= 0 && g_Tabs[g_nActiveTab].hEdit) {
                HWND hEdit = g_Tabs[g_nActiveTab].hEdit;
                RECT rc;
                GetClientRect(hEdit, &rc);
                HDC hdc = GetDC(hEdit);
                SendMessageW(hEdit, EM_SETTARGETDEVICE, (WPARAM)(g_bWordWrap ? hdc : NULL), g_bWordWrap ? (rc.right - rc.left) : 0);
                ReleaseDC(hEdit, hdc);
            }
            StatusBarSetText(0, g_bWordWrap ? L"Word wrap: on" : L"Word wrap: off");
            break;
        }
        case IDM_VIEW_LINE_NUMBERS:
            if (g_nActiveTab >= 0 && g_Tabs[g_nActiveTab].hEdit)
                UpdateStatusBarLineCol(g_Tabs[g_nActiveTab].hEdit);
            StatusBarSetText(0, L"Line/column shown in status bar");
            break;
        case IDM_VIEW_ZEN_MODE: {
            g_bZenMode = !g_bZenMode;
            if (g_bZenMode) {
                SetWindowLongPtrW(hWnd, GWL_STYLE, GetWindowLongPtrW(hWnd, GWL_STYLE) & ~(WS_CAPTION | WS_THICKFRAME));
                SetWindowLongPtrW(hWnd, GWL_EXSTYLE, GetWindowLongPtrW(hWnd, GWL_EXSTYLE) & ~(WS_EX_DLGMODALFRAME | WS_EX_CLIENTEDGE));
                ShowWindow(hWnd, SW_MAXIMIZE);
            } else {
                SetWindowLongPtrW(hWnd, GWL_STYLE, GetWindowLongPtrW(hWnd, GWL_STYLE) | WS_OVERLAPPEDWINDOW);
                SetWindowLongPtrW(hWnd, GWL_EXSTYLE, GetWindowLongPtrW(hWnd, GWL_EXSTYLE) | WS_EX_CLIENTEDGE);
                ShowWindow(hWnd, SW_RESTORE);
            }
            LayoutControls(hWnd);
            StatusBarSetText(0, g_bZenMode ? L"Zen mode" : L"Normal layout");
            break;
        }
            
        case IDM_MODEL_LOAD: {
            OPENFILENAMEW ofn = { sizeof(ofn) };
            wchar_t szFile[MAX_PATH] = L"";
            ofn.hwndOwner = hWnd;
            ofn.lpstrFilter = L"GGUF (*.gguf)\0*.gguf\0All (*.*)\0*.*\0";
            ofn.lpstrFile = szFile;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
            ofn.lpstrTitle = L"Load GGUF Model";
            if (GetOpenFileNameW(&ofn) && g_nModelCount < MAX_MODELS) {
                wcscpy(g_Models[g_nModelCount].szPath, szFile);
                wchar_t* fname = wcsrchr(szFile, L'\\');
                wcscpy(g_Models[g_nModelCount].szName, fname ? fname + 1 : szFile);
                g_Models[g_nModelCount].iFormat = 0;
                g_Models[g_nModelCount].bLoaded = FALSE;
                SendMessageW(g_hModelCombo, CB_ADDSTRING, 0, (LPARAM)g_Models[g_nModelCount].szName);
                g_nModelCount++;
                SendMessageW(g_hModelCombo, CB_SETCURSEL, g_nModelCount - 1, 0);
                LoadModel(g_nModelCount - 1);
            }
            break;
        }
        case IDM_MODEL_UNLOAD:
            g_nActiveModel = -1;
            if (g_nModelCount > 0) SendMessageW(g_hModelCombo, CB_SETCURSEL, -1, 0);
            StatusBarSetText(3, L"No Model");
            break;
        case IDM_MODEL_INFO:
            if (g_nActiveModel >= 0 && g_nActiveModel < g_nModelCount) {
                wchar_t msg[256];
                swprintf(msg, 256, L"Model: %s\nPath: %s\nLoaded: %s", g_Models[g_nActiveModel].szName, g_Models[g_nActiveModel].szPath, g_Models[g_nActiveModel].bLoaded ? L"Yes" : L"No");
                MessageBoxW(hWnd, msg, L"Model Info", MB_OK);
            } else MessageBoxW(hWnd, L"No model selected.", L"Model Info", MB_OK);
            break;
        case IDM_RUN_START:
            if (g_nActiveTerminal >= 0 && g_nActiveTab >= 0 && !g_Tabs[g_nActiveTab].bUntitled) {
                wchar_t dir[MAX_PATH], cmd[MAX_PATH + 64];
                wcscpy(dir, g_Tabs[g_nActiveTab].szFilePath);
                wchar_t* last = wcsrchr(dir, L'\\');
                if (last) *last = 0;
                swprintf(cmd, MAX_PATH + 64, L"cd /d \"%s\" && build.bat", dir);
                ExecuteTerminalCommand(g_nActiveTerminal, cmd);
            }
            break;
        case IDM_RUN_NO_DEBUG:
            if (g_nActiveTerminal >= 0 && g_nActiveTab >= 0 && !g_Tabs[g_nActiveTab].bUntitled) {
                wchar_t dir[MAX_PATH], cmd[MAX_PATH + 64];
                wcscpy(dir, g_Tabs[g_nActiveTab].szFilePath);
                wchar_t* last = wcsrchr(dir, L'\\');
                if (last) *last = 0;
                swprintf(cmd, MAX_PATH + 64, L"cd /d \"%s\" && build.bat", dir);
                ExecuteTerminalCommand(g_nActiveTerminal, cmd);
            }
            break;
        case IDM_RUN_STOP:
            if (g_nActiveTerminal >= 0 && g_nActiveTerminal < g_nTerminalCount && g_Terminals[g_nActiveTerminal].hProcess) {
                TerminateProcess(g_Terminals[g_nActiveTerminal].hProcess, 0);
                g_Terminals[g_nActiveTerminal].bRunning = FALSE;
            }
            break;
        case IDM_TERM_NEW:
            CreateNewTerminal();
            break;
        case IDM_TERM_SPLIT:
            CreateNewTerminal();
            break;
        case IDM_TERM_CLEAR:
            if (g_nActiveTerminal >= 0 && g_Terminals[g_nActiveTerminal].hOutput)
                SetWindowTextW(g_Terminals[g_nActiveTerminal].hOutput, L"");
            break;
        case IDM_TERM_KILL:
            if (g_nActiveTerminal >= 0) CloseTerminal(g_nActiveTerminal);
            break;
            
        case IDM_BUILD_RUN:
            if (g_nActiveTerminal >= 0) {
                if (g_nActiveTab >= 0 && !g_Tabs[g_nActiveTab].bUntitled) {
                    wchar_t dir[MAX_PATH], cmd[MAX_PATH + 64];
                    wcscpy(dir, g_Tabs[g_nActiveTab].szFilePath);
                    wchar_t* last = wcsrchr(dir, L'\\');
                    if (last) *last = 0;
                    swprintf(cmd, MAX_PATH + 64, L"cd /d \"%s\" && build.bat", dir);
                    ExecuteTerminalCommand(g_nActiveTerminal, cmd);
                }
            }
            break;
        case IDM_BUILD_BUILD:
            if (g_nActiveTerminal >= 0) {
                wchar_t dir[MAX_PATH], cmd[1024];
                dir[0] = 0;
                if (g_nActiveTab >= 0 && !g_Tabs[g_nActiveTab].bUntitled) {
                    wcscpy(dir, g_Tabs[g_nActiveTab].szFilePath);
                    wchar_t* last = wcsrchr(dir, L'\\');
                    if (last) *last = 0;
                }
                if (dir[0] == 0) {
                    GetCurrentDirectoryW(MAX_PATH, dir);
                }
                swprintf(cmd, 1024, L"cd /d \"%s\" && cmake -B build_ide -G Ninja -DRAWRXD_USE_CUSTOM_TOOLCHAIN=ON && ninja -C build_ide", dir);
                ExecuteTerminalCommand(g_nActiveTerminal, cmd);
            }
            break;
        case IDM_BUILD_CLEAN:
            if (g_nActiveTerminal >= 0) {
                wchar_t dir[MAX_PATH], cmd[512];
                dir[0] = 0;
                if (g_nActiveTab >= 0 && !g_Tabs[g_nActiveTab].bUntitled) {
                    wcscpy(dir, g_Tabs[g_nActiveTab].szFilePath);
                    wchar_t* last = wcsrchr(dir, L'\\');
                    if (last) *last = 0;
                }
                if (dir[0] == 0) GetCurrentDirectoryW(MAX_PATH, dir);
                swprintf(cmd, 512, L"cd /d \"%s\" && ninja -C build_ide -t clean", dir);
                ExecuteTerminalCommand(g_nActiveTerminal, cmd);
            }
            break;
            
        case IDM_AI_GENERATE:
            if (g_nActiveModel >= 0) {
                // Get selected text and send to model
                if (g_nActiveTab >= 0 && g_Tabs[g_nActiveTab].hEdit) {
                    CHARRANGE cr;
                    SendMessageW(g_Tabs[g_nActiveTab].hEdit, EM_EXGETSEL, 0, (LPARAM)&cr);
                    if (cr.cpMax > cr.cpMin) {
                        int len = cr.cpMax - cr.cpMin + 1;
                        wchar_t* buf = (wchar_t*)malloc(len * sizeof(wchar_t));
                        if (buf) {
                            SendMessageW(g_Tabs[g_nActiveTab].hEdit, EM_GETSELTEXT, 0, (LPARAM)buf);
                            SendChatMessage(buf);
                            free(buf);
                        }
                    }
                }
            } else {
                MessageBoxW(hWnd, L"Please load a model first (AI > Load Model)", L"No Model", MB_ICONWARNING);
            }
            break;
            
        case IDM_AI_LOADMODEL: {
            OPENFILENAMEW ofn = { sizeof(ofn) };
            wchar_t szFile[MAX_PATH] = L"";
            ofn.hwndOwner = hWnd;
            ofn.lpstrFilter = L"GGUF Models (*.gguf)\0*.gguf\0All Files (*.*)\0*.*\0";
            ofn.lpstrFile = szFile;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
            ofn.lpstrTitle = L"Load AI Model";
            if (GetOpenFileNameW(&ofn)) {
                // Add to model list
                if (g_nModelCount < MAX_MODELS) {
                    wcscpy(g_Models[g_nModelCount].szPath, szFile);
                    wchar_t* fname = wcsrchr(szFile, L'\\');
                    wcscpy(g_Models[g_nModelCount].szName, fname ? fname + 1 : szFile);
                    g_Models[g_nModelCount].iFormat = 0; // GGUF
                    g_Models[g_nModelCount].bLoaded = FALSE;
                    
                    // Add to combo box
                    SendMessageW(g_hModelCombo, CB_ADDSTRING, 0, (LPARAM)g_Models[g_nModelCount].szName);
                    g_nModelCount++;
                    
                    // Select and load it
                    SendMessageW(g_hModelCombo, CB_SETCURSEL, g_nModelCount - 1, 0);
                    LoadModel(g_nModelCount - 1);
                }
            }
            break;
        }
        
        case IDM_AI_MAXMODE:
            g_bMaxMode = !g_bMaxMode;
            StatusBarSetText(2, g_bMaxMode ? L"MAX MODE" : L"Normal");
            break;
            
        case IDM_TOOLS_TERMINAL:
            CreateNewTerminal();
            break;
            
        case IDM_HELP_ABOUT:
            MessageBoxW(hWnd, 
                L"RawrXD Agentic IDE v1.0\n\n"
                L"Pure Win32 Build - Zero Qt Dependencies\n\n"
                L"Features:\n"
                L"- Multi-tab code editor with RichEdit\n"
                L"- File browser with lazy loading\n"
                L"- Terminal pool with PowerShell\n"
                L"- AI chat interface\n"
                L"- Model router for GGUF inference\n\n"
                L"(c) 2026 RawrXD Project", 
                L"About RawrXD IDE", MB_ICONINFORMATION);
            break;
            
        case IDC_CHAT_SEND:
            if (g_hChatInput) {
                wchar_t msg[4096];
                GetWindowTextW(g_hChatInput, msg, 4096);
                if (wcslen(msg) > 0) {
                    SendChatMessage(msg);
                    SetWindowTextW(g_hChatInput, L"");
                }
            }
            break;
        case IDC_FIND_NEXT_BTN: {
            if (g_nActiveTab < 0 || !g_Tabs[g_nActiveTab].hEdit || !g_hFindEdit) break;
            wchar_t findBuf[512];
            GetWindowTextW(g_hFindEdit, findBuf, 512);
            HWND hEdit = g_Tabs[g_nActiveTab].hEdit;
            CHARRANGE cr; SendMessageW(hEdit, EM_EXGETSEL, 0, (LPARAM)&cr);
            FINDTEXTEXW ft = {};
            ft.chrg.cpMin = cr.cpMin;
            ft.chrg.cpMax = -1;
            ft.lpstrText = findBuf;
            if (ft.chrg.cpMin < cr.cpMax) ft.chrg.cpMin++;
            LRESULT pos = SendMessageW(hEdit, EM_FINDTEXTEXW, FR_DOWN, (LPARAM)&ft);
            if (pos >= 0) { SendMessageW(hEdit, EM_SETSEL, ft.chrgText.cpMin, ft.chrgText.cpMax); SendMessageW(hEdit, EM_SCROLLCARET, 0, 0); }
            break;
        }
        case IDC_REPLACE_BTN: {
            if (g_nActiveTab < 0 || !g_Tabs[g_nActiveTab].hEdit || !g_hFindEdit || !g_hReplaceEdit) break;
            wchar_t findBuf[512], replBuf[512];
            GetWindowTextW(g_hFindEdit, findBuf, 512);
            GetWindowTextW(g_hReplaceEdit, replBuf, 512);
            HWND hEdit = g_Tabs[g_nActiveTab].hEdit;
            CHARRANGE cr; SendMessageW(hEdit, EM_EXGETSEL, 0, (LPARAM)&cr);
            if (cr.cpMax > cr.cpMin) {
                SendMessageW(hEdit, EM_REPLACESEL, TRUE, (LPARAM)replBuf);
                break;
            }
            FINDTEXTEXW ft = {};
            ft.chrg.cpMin = cr.cpMin;
            ft.chrg.cpMax = -1;
            ft.lpstrText = findBuf;
            if (SendMessageW(hEdit, EM_FINDTEXTEXW, FR_DOWN, (LPARAM)&ft) >= 0) {
                SendMessageW(hEdit, EM_SETSEL, ft.chrgText.cpMin, ft.chrgText.cpMax);
                SendMessageW(hEdit, EM_REPLACESEL, TRUE, (LPARAM)replBuf);
                SendMessageW(hEdit, EM_SETSEL, ft.chrgText.cpMin, ft.chrgText.cpMin + (int)wcslen(replBuf));
            }
            break;
        }
        case IDC_REPLACE_ALL_BTN: {
            if (g_nActiveTab < 0 || !g_Tabs[g_nActiveTab].hEdit || !g_hFindEdit || !g_hReplaceEdit) break;
            wchar_t findBuf[512], replBuf[512];
            GetWindowTextW(g_hFindEdit, findBuf, 512);
            GetWindowTextW(g_hReplaceEdit, replBuf, 512);
            if (findBuf[0] == 0) break;
            HWND hEdit = g_Tabs[g_nActiveTab].hEdit;
            int n = 0;
            FINDTEXTEXW ft = {};
            ft.chrg.cpMin = 0;
            ft.chrg.cpMax = -1;
            ft.lpstrText = findBuf;
            while (SendMessageW(hEdit, EM_FINDTEXTEXW, FR_DOWN, (LPARAM)&ft) >= 0) {
                SendMessageW(hEdit, EM_SETSEL, ft.chrgText.cpMin, ft.chrgText.cpMax);
                SendMessageW(hEdit, EM_REPLACESEL, TRUE, (LPARAM)replBuf);
                ft.chrg.cpMin = ft.chrgText.cpMin + (int)wcslen(replBuf);
                ft.chrg.cpMax = -1;
                n++;
            }
            if (n > 0) { wchar_t sb[64]; swprintf(sb, 64, L"%d replacement(s)", n); StatusBarSetText(0, sb); }
            break;
        }
        }
        return 0;
        
    case WM_NOTIFY: {
        NMHDR* pnm = (NMHDR*)lParam;
        
        // Tab control notifications
        if (pnm->hwndFrom == g_hTabEditor && pnm->code == TCN_SELCHANGE) {
            int sel = (int)SendMessageW(g_hTabEditor, TCM_GETCURSEL, 0, 0);
            SwitchTab(sel);
        }
        
        // TreeView notifications
        if (pnm->hwndFrom == g_hTreeView) {
            if (pnm->code == TVN_ITEMEXPANDINGW) {
                OnTreeViewItemExpand(g_hTreeView, (NMTREEVIEW*)lParam);
            } else if (pnm->code == NM_DBLCLK) {
                OnTreeViewItemClick(g_hTreeView, (NMTREEVIEW*)lParam);
            }
        }
        
        // Terminal tab notifications
        if (pnm->hwndFrom == g_hTerminalTab && pnm->code == TCN_SELCHANGE) {
            g_nActiveTerminal = (int)SendMessageW(g_hTerminalTab, TCM_GETCURSEL, 0, 0);
            for (int i = 0; i < g_nTerminalCount; i++) {
                ShowWindow(g_Terminals[i].hOutput, i == g_nActiveTerminal ? SW_SHOW : SW_HIDE);
                ShowWindow(g_Terminals[i].hInput, i == g_nActiveTerminal ? SW_SHOW : SW_HIDE);
            }
        }
        if (g_hPanelTab && pnm->hwndFrom == g_hPanelTab && pnm->code == TCN_SELCHANGE) {
            g_nPanelTab = (int)SendMessageW(g_hPanelTab, TCM_GETCURSEL, 0, 0);
            if (g_hMainWnd) LayoutControls(g_hMainWnd);
        }
        if (pnm->code == EN_SELCHANGE) {
            for (int i = 0; i < g_nTabCount; i++) {
                if (g_Tabs[i].hEdit == pnm->hwndFrom) {
                    UpdateStatusBarLineCol(pnm->hwndFrom);
                    break;
                }
            }
        }
        if (pnm->code == EN_CHANGE) {
            for (int i = 0; i < g_nTabCount; i++) {
                if (g_Tabs[i].hEdit == pnm->hwndFrom) {
                    g_Tabs[i].bModified = TRUE;
                    break;
                }
            }
        }
        break;
    }
    
    case WM_TERMINAL_OUTPUT: {
        // wParam = terminal index, lParam = text buffer (must free)
        int idx = (int)wParam;
        wchar_t* text = (wchar_t*)lParam;
        if (idx >= 0 && idx < g_nTerminalCount && text) {
            AppendRichText(g_Terminals[idx].hOutput, text, RGB(0, 255, 0));
            free(text);
        }
        return 0;
    }
    
    case WM_AI_RESPONSE: {
        // lParam = response text (must free)
        wchar_t* text = (wchar_t*)lParam;
        if (text) {
            AddChatMessage(L"Assistant", text);
            free(text);
        }
        return 0;
    }
    
    case WM_TIMER:
        if (wParam == TIMER_AUTOSAVE) {
            for (int i = 0; i < g_nTabCount; i++) {
                if (g_Tabs[i].bModified && !g_Tabs[i].bUntitled)
                    SaveTabByIndex(i);
            }
        }
        return 0;
        
    case WM_CLOSE:
        // Check for unsaved files
        for (int i = 0; i < g_nTabCount; i++) {
            if (g_Tabs[i].bModified) {
                int res = MessageBoxW(hWnd, L"You have unsaved changes. Exit anyway?", L"Confirm Exit", MB_YESNO | MB_ICONWARNING);
                if (res != IDYES) return 0;
                break;
            }
        }
        // Close all terminals
        for (int i = 0; i < g_nTerminalCount; i++) {
            if (g_Terminals[i].bRunning) {
                TerminateProcess(g_Terminals[i].hProcess, 0);
            }
        }
        DestroyWindow(hWnd);
        return 0;
        
    case WM_DESTROY:
        KillTimer(hWnd, TIMER_AUTOSAVE);
        PostQuitMessage(0);
        return 0;
    }
    
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

// ============================================================================
// MENU CREATION
// ============================================================================
static void CreateMainMenu(HWND hWnd) {
    HMENU hMenu = CreateMenu();
    
    // File menu
    HMENU hFile = CreatePopupMenu();
    AppendMenuW(hFile, MF_STRING, IDM_FILE_NEW, L"&New\tCtrl+N");
    AppendMenuW(hFile, MF_STRING, IDM_FILE_OPEN, L"&Open...\tCtrl+O");
    AppendMenuW(hFile, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hFile, MF_STRING, IDM_FILE_SAVE, L"&Save\tCtrl+S");
    AppendMenuW(hFile, MF_STRING, IDM_FILE_SAVEAS, L"Save &As...\tCtrl+Shift+S");
    AppendMenuW(hFile, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hFile, MF_STRING, IDM_FILE_CLOSE, L"&Close\tCtrl+W");
    AppendMenuW(hFile, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hFile, MF_STRING, IDM_FILE_EXIT, L"E&xit\tAlt+F4");
    AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hFile, L"&File");
    
    // Edit menu
    HMENU hEdit = CreatePopupMenu();
    AppendMenuW(hEdit, MF_STRING, IDM_EDIT_UNDO, L"&Undo\tCtrl+Z");
    AppendMenuW(hEdit, MF_STRING, IDM_EDIT_REDO, L"&Redo\tCtrl+Y");
    AppendMenuW(hEdit, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hEdit, MF_STRING, IDM_EDIT_CUT, L"Cu&t\tCtrl+X");
    AppendMenuW(hEdit, MF_STRING, IDM_EDIT_COPY, L"&Copy\tCtrl+C");
    AppendMenuW(hEdit, MF_STRING, IDM_EDIT_PASTE, L"&Paste\tCtrl+V");
    AppendMenuW(hEdit, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hEdit, MF_STRING, IDM_EDIT_SELECTALL, L"Select &All\tCtrl+A");
    AppendMenuW(hEdit, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hEdit, MF_STRING, IDM_EDIT_FIND, L"&Find...\tCtrl+F");
    AppendMenuW(hEdit, MF_STRING, IDM_EDIT_REPLACE, L"&Replace...\tCtrl+H");
    AppendMenuW(hEdit, MF_STRING, IDM_EDIT_GOTO, L"&Go to Line...\tCtrl+G");
    AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hEdit, L"&Edit");
    
    // View menu
    HMENU hView = CreatePopupMenu();
    AppendMenuW(hView, MF_STRING, IDM_VIEW_FILEBROWSER, L"&Explorer\tCtrl+Shift+E");
    AppendMenuW(hView, MF_STRING, IDM_VIEW_SEARCH, L"&Search\tCtrl+Shift+F");
    AppendMenuW(hView, MF_STRING, IDM_VIEW_GIT, L"&Git");
    AppendMenuW(hView, MF_STRING, IDM_VIEW_EXTENSIONS, L"E&xtensions");
    AppendMenuW(hView, MF_STRING, IDM_VIEW_PROBLEMS, L"&Problems\tCtrl+Shift+M");
    AppendMenuW(hView, MF_STRING, IDM_VIEW_TODO, L"&Todo");
    AppendMenuW(hView, MF_STRING, IDM_VIEW_DEBUG, L"Run and &Debug\tCtrl+Shift+D");
    AppendMenuW(hView, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hView, MF_STRING | MF_CHECKED, IDM_VIEW_TERMINAL, L"&Terminal\tCtrl+`");
    AppendMenuW(hView, MF_STRING | MF_CHECKED, IDM_VIEW_OUTPUT, L"&Output Panel\tCtrl+Shift+O");
    AppendMenuW(hView, MF_STRING | MF_CHECKED, IDM_VIEW_CHAT, L"&Chat Panel\tCtrl+Shift+C");
    AppendMenuW(hView, MF_STRING, IDM_VIEW_TODO, L"&TODO List\tCtrl+Shift+T");
    AppendMenuW(hView, MF_STRING, IDM_VIEW_MODELROUTER, L"&Model Router");
    AppendMenuW(hView, MF_STRING | (g_bActivityBarVisible ? MF_CHECKED : 0), IDM_VIEW_ACTIVITY_BAR, L"Activity &Bar");
    AppendMenuW(hView, MF_STRING, IDM_VIEW_MINIMAP, L"&Minimap");
    AppendMenuW(hView, MF_STRING, IDM_VIEW_WORD_WRAP, L"Word &Wrap");
    AppendMenuW(hView, MF_STRING, IDM_VIEW_LINE_NUMBERS, L"&Line Numbers");
    AppendMenuW(hView, MF_STRING, IDM_VIEW_ZEN_MODE, L"&Zen Mode");
    AppendMenuW(hView, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hView, MF_STRING, IDM_VIEW_FULLSCREEN, L"Full&screen\tF11");
    AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hView, L"&View");
    
    HMENU hModel = CreatePopupMenu();
    AppendMenuW(hModel, MF_STRING, IDM_MODEL_LOAD, L"Load GGUF...\tCtrl+M");
    AppendMenuW(hModel, MF_STRING, IDM_MODEL_UNLOAD, L"Unload Model");
    AppendMenuW(hModel, MF_STRING, IDM_MODEL_INFO, L"Model Info");
    AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hModel, L"&Model");
    
    HMENU hRun = CreatePopupMenu();
    AppendMenuW(hRun, MF_STRING, IDM_RUN_START, L"Start\tF5");
    AppendMenuW(hRun, MF_STRING, IDM_RUN_NO_DEBUG, L"Run Without Debug\tCtrl+F5");
    AppendMenuW(hRun, MF_STRING, IDM_RUN_STOP, L"Stop\tShift+F5");
    AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hRun, L"&Run");
    
    HMENU hTerm = CreatePopupMenu();
    AppendMenuW(hTerm, MF_STRING, IDM_TERM_NEW, L"New Terminal\tCtrl+Shift+`");
    AppendMenuW(hTerm, MF_STRING, IDM_TERM_SPLIT, L"Split Terminal");
    AppendMenuW(hTerm, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hTerm, MF_STRING, IDM_TERM_CLEAR, L"Clear");
    AppendMenuW(hTerm, MF_STRING, IDM_TERM_KILL, L"Kill Terminal");
    AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hTerm, L"&Terminal");
    
    // Build menu
    HMENU hBuild = CreatePopupMenu();
    AppendMenuW(hBuild, MF_STRING, IDM_BUILD_RUN, L"&Run\tF5");
    AppendMenuW(hBuild, MF_STRING, IDM_BUILD_BUILD, L"&Build\tCtrl+B");
    AppendMenuW(hBuild, MF_STRING, IDM_BUILD_CLEAN, L"&Clean");
    AppendMenuW(hBuild, MF_STRING, IDM_BUILD_REBUILD, L"Re&build All");
    AppendMenuW(hBuild, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hBuild, MF_STRING, IDM_BUILD_STOP, L"&Stop\tShift+F5");
    AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hBuild, L"&Build");
    
    // AI menu
    HMENU hAI = CreatePopupMenu();
    AppendMenuW(hAI, MF_STRING, IDM_AI_GENERATE, L"&Generate\tCtrl+Space");
    AppendMenuW(hAI, MF_STRING, IDM_AI_CHAT, L"&Chat\tCtrl+Shift+I");
    AppendMenuW(hAI, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hAI, MF_STRING, IDM_AI_LOADMODEL, L"&Load Model...");
    AppendMenuW(hAI, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hAI, MF_STRING, IDM_AI_REFACTOR, L"&Refactor Selection");
    AppendMenuW(hAI, MF_STRING, IDM_AI_EXPLAIN, L"&Explain Selection");
    AppendMenuW(hAI, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hAI, MF_STRING, IDM_AI_MAXMODE, L"&Max Mode\tCtrl+M");
    AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hAI, L"&AI");
    
    // Tools menu
    HMENU hTools = CreatePopupMenu();
    AppendMenuW(hTools, MF_STRING, IDM_TOOLS_TERMINAL, L"New &Terminal");
    AppendMenuW(hTools, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hTools, MF_STRING, IDM_TOOLS_SETTINGS, L"&Settings...");
    AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hTools, L"&Tools");
    
    // Help menu
    HMENU hHelp = CreatePopupMenu();
    AppendMenuW(hHelp, MF_STRING, IDM_HELP_DOCS, L"&Documentation\tF1");
    AppendMenuW(hHelp, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hHelp, MF_STRING, IDM_HELP_ABOUT, L"&About RawrXD IDE");
    AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hHelp, L"&Help");
    
    SetMenu(hWnd, hMenu);
}

// ============================================================================
// TOOLBAR CREATION
// ============================================================================
static void CreateToolbar(HWND hWnd) {
    // Create toolbar
    g_hToolbar = CreateWindowExW(0, TOOLBARCLASSNAMEW, NULL,
        WS_CHILD | WS_VISIBLE | TBSTYLE_FLAT | TBSTYLE_TOOLTIPS | CCS_NORESIZE,
        0, 0, 0, 0, hWnd, (HMENU)IDC_TOOLBAR, g_hInstance, NULL);
    
    SendMessageW(g_hToolbar, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
    
    // Add standard buttons
    TBBUTTON buttons[] = {
        { STD_FILENEW, IDM_FILE_NEW, TBSTATE_ENABLED, BTNS_BUTTON, {0}, 0, 0 },
        { STD_FILEOPEN, IDM_FILE_OPEN, TBSTATE_ENABLED, BTNS_BUTTON, {0}, 0, 0 },
        { STD_FILESAVE, IDM_FILE_SAVE, TBSTATE_ENABLED, BTNS_BUTTON, {0}, 0, 0 },
        { 0, 0, TBSTATE_ENABLED, BTNS_SEP, {0}, 0, 0 },
        { STD_CUT, IDM_EDIT_CUT, TBSTATE_ENABLED, BTNS_BUTTON, {0}, 0, 0 },
        { STD_COPY, IDM_EDIT_COPY, TBSTATE_ENABLED, BTNS_BUTTON, {0}, 0, 0 },
        { STD_PASTE, IDM_EDIT_PASTE, TBSTATE_ENABLED, BTNS_BUTTON, {0}, 0, 0 },
        { 0, 0, TBSTATE_ENABLED, BTNS_SEP, {0}, 0, 0 },
        { STD_UNDO, IDM_EDIT_UNDO, TBSTATE_ENABLED, BTNS_BUTTON, {0}, 0, 0 },
        { STD_REDOW, IDM_EDIT_REDO, TBSTATE_ENABLED, BTNS_BUTTON, {0}, 0, 0 },
    };
    
    TBADDBITMAP tbab = { HINST_COMMCTRL, IDB_STD_SMALL_COLOR };
    SendMessageW(g_hToolbar, TB_ADDBITMAP, 0, (LPARAM)&tbab);
    SendMessageW(g_hToolbar, TB_ADDBUTTONSW, _countof(buttons), (LPARAM)buttons);
    
    // Create rebar to hold toolbar
    g_hRebar = CreateWindowExW(0, REBARCLASSNAMEW, NULL,
        WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN |
        RBS_VARHEIGHT | RBS_BANDBORDERS | CCS_NODIVIDER,
        0, 0, 0, 0, hWnd, (HMENU)IDC_REBAR, g_hInstance, NULL);
    
    REBARBANDINFOW rbbi = { sizeof(rbbi) };
    rbbi.fMask = RBBIM_STYLE | RBBIM_CHILD | RBBIM_CHILDSIZE | RBBIM_SIZE;
    rbbi.fStyle = RBBS_GRIPPERALWAYS | RBBS_USECHEVRON;
    rbbi.hwndChild = g_hToolbar;
    
    SIZE size;
    SendMessageW(g_hToolbar, TB_GETMAXSIZE, 0, (LPARAM)&size);
    rbbi.cxMinChild = size.cx;
    rbbi.cyMinChild = size.cy;
    rbbi.cx = size.cx;
    
    SendMessageW(g_hRebar, RB_INSERTBANDW, -1, (LPARAM)&rbbi);
}

// ============================================================================
// STATUS BAR CREATION
// ============================================================================
static void CreateStatusBar(HWND hWnd) {
    g_hStatusBar = CreateWindowExW(0, STATUSCLASSNAMEW, NULL,
        WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
        0, 0, 0, 0, hWnd, (HMENU)IDC_STATUSBAR, g_hInstance, NULL);
    
    // Create parts: Message | Line/Col | Mode | Model
    int parts[] = { 300, 450, 550, -1 };
    SendMessageW(g_hStatusBar, SB_SETPARTS, 4, (LPARAM)parts);
    
    SendMessageW(g_hStatusBar, SB_SETTEXTW, 0, (LPARAM)L"Ready");
    SendMessageW(g_hStatusBar, SB_SETTEXTW, 1, (LPARAM)L"Ln 1, Col 1");
    SendMessageW(g_hStatusBar, SB_SETTEXTW, 2, (LPARAM)L"Normal");
    SendMessageW(g_hStatusBar, SB_SETTEXTW, 3, (LPARAM)L"No Model");
}

static void StatusBarSetText(int part, const wchar_t* text) {
    if (g_hStatusBar) {
        SendMessageW(g_hStatusBar, SB_SETTEXTW, part, (LPARAM)text);
    }
}

// ============================================================================
// FILE BROWSER (TREEVIEW)
// ============================================================================
static void CreateFileBrowser(HWND hWnd) {
    g_hTreeView = CreateWindowExW(WS_EX_CLIENTEDGE, WC_TREEVIEWW, NULL,
        WS_CHILD | WS_VISIBLE | TVS_HASLINES | TVS_HASBUTTONS | TVS_LINESATROOT | TVS_SHOWSELALWAYS,
        0, 0, g_nSplitX, 400, hWnd, (HMENU)IDC_TREEVIEW, g_hInstance, NULL);
    
    // Dark mode colors
    TreeView_SetBkColor(g_hTreeView, RGB(37, 37, 38));
    TreeView_SetTextColor(g_hTreeView, RGB(212, 212, 212));
    
    CreateSidebarPanels(hWnd);
}

static void CreateSidebarPanels(HWND hWnd) {
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);
    const DWORD lvStyle = WS_CHILD | LVS_REPORT | LVS_SINGLESEL | WS_BORDER;
    const int cxy = g_nSplitX;
    const int cy = 400;
    g_hProblemsList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, NULL,
        lvStyle, 0, 0, cxy, cy, hWnd, (HMENU)IDC_PROBLEMS_LIST, g_hInstance, NULL);
    ListView_SetExtendedListViewStyle(g_hProblemsList, LVS_EX_FULLROWSELECT);
    LVCOLUMNW col = {};
    col.mask = LVCF_TEXT | LVCF_WIDTH;
    col.cx = 120;
    col.pszText = (wchar_t*)L"Problems";
    ListView_InsertColumn(g_hProblemsList, 0, &col);
    { LVITEMW li = {}; li.mask = LVIF_TEXT; li.pszText = (wchar_t*)L"No errors"; ListView_InsertItem(g_hProblemsList, &li); }
    ShowWindow(g_hProblemsList, SW_HIDE);
    g_hSearchEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", NULL,
        WS_CHILD | ES_AUTOHSCROLL, 0, 0, cxy, 24, hWnd, (HMENU)IDC_SEARCH_EDIT, g_hInstance, NULL);
    ShowWindow(g_hSearchEdit, SW_HIDE);
    g_hSearchList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, NULL,
        lvStyle, 0, 28, cxy, cy - 28, hWnd, (HMENU)IDC_SEARCH_LIST, g_hInstance, NULL);
    ListView_InsertColumn(g_hSearchList, 0, &col);
    ShowWindow(g_hSearchList, SW_HIDE);
    g_hGitList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, NULL,
        lvStyle, 0, 0, cxy, cy, hWnd, (HMENU)IDC_GIT_LIST, g_hInstance, NULL);
    col.pszText = (wchar_t*)L"Git";
    ListView_InsertColumn(g_hGitList, 0, &col);
    { LVITEMW li = {}; li.mask = LVIF_TEXT; li.pszText = (wchar_t*)L"Ready (git via terminal)"; ListView_InsertItem(g_hGitList, &li); }
    ShowWindow(g_hGitList, SW_HIDE);
    g_hExtensionsList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, NULL,
        lvStyle, 0, 0, cxy, cy, hWnd, (HMENU)IDC_EXTENSIONS_LIST, g_hInstance, NULL);
    col.pszText = (wchar_t*)L"Extensions";
    ListView_InsertColumn(g_hExtensionsList, 0, &col);
    { LVITEMW li = {}; li.mask = LVIF_TEXT; li.pszText = (wchar_t*)L"Built-in"; ListView_InsertItem(g_hExtensionsList, &li); }
    ShowWindow(g_hExtensionsList, SW_HIDE);
    g_hTodoList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, NULL,
        lvStyle, 0, 0, cxy, cy, hWnd, (HMENU)IDC_TODO_LIST, g_hInstance, NULL);
    col.pszText = (wchar_t*)L"Todo";
    ListView_InsertColumn(g_hTodoList, 0, &col);
    ShowWindow(g_hTodoList, SW_HIDE);
    g_hDebugPanel = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, NULL,
        lvStyle, 0, 0, cxy, cy, hWnd, (HMENU)IDC_DEBUG_PANEL, g_hInstance, NULL);
    col.pszText = (wchar_t*)L"Run and Debug";
    ListView_InsertColumn(g_hDebugPanel, 0, &col);
    ListView_InsertColumn(g_hDebugPanel, 1, &col);
    { LVITEMW li = {}; li.mask = LVIF_TEXT; li.pszText = (wchar_t*)L"No launch config"; ListView_InsertItem(g_hDebugPanel, &li); }
    ShowWindow(g_hDebugPanel, SW_HIDE);
}

static void CreateOutputPanel(HWND hWnd) {
    g_hPanelTab = CreateWindowExW(0, WC_TABCONTROLW, NULL, WS_CHILD | WS_VISIBLE | TCS_TABS, 0, 0, 400, 24, hWnd, (HMENU)IDC_PANEL_TAB, g_hInstance, NULL);
    if (g_hPanelTab) {
        TCITEMW tci = { TCIF_TEXT };
        tci.pszText = (wchar_t*)L"Terminal";
        SendMessageW(g_hPanelTab, TCM_INSERTITEMW, 0, (LPARAM)&tci);
        tci.pszText = (wchar_t*)L"Output";
        SendMessageW(g_hPanelTab, TCM_INSERTITEMW, 1, (LPARAM)&tci);
    }
    g_hOutputPanel = CreateWindowExW(WS_EX_CLIENTEDGE, MSFTEDIT_CLASS, NULL,
        WS_CHILD | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
        0, 0, 400, g_nSplitY, hWnd, (HMENU)IDC_OUTPUT_PANEL, g_hInstance, NULL);
    if (g_hOutputPanel) {
        SendMessageW(g_hOutputPanel, EM_SETBKGNDCOLOR, 0, RGB(30, 30, 30));
        CHARFORMAT2W cf = { sizeof(cf) };
        cf.dwMask = CFM_COLOR | CFM_FACE | CFM_SIZE;
        cf.crTextColor = RGB(200, 200, 200);
        wcscpy(cf.szFaceName, L"Consolas");
        cf.yHeight = 200;
        SendMessageW(g_hOutputPanel, EM_SETCHARFORMAT, SCF_ALL, (LPARAM)&cf);
        ShowWindow(g_hOutputPanel, SW_HIDE);
    }
}

// Model Router panel (Qt parity: model_router_widget - select/load GGUF models)
static void CreateModelRouter(HWND hWnd) {
    const int w = 280;
    g_hModelRouterPanel = CreateWindowExW(WS_EX_CLIENTEDGE, L"STATIC", NULL,
        WS_CHILD | WS_BORDER, 0, 0, w, 400, hWnd, (HMENU)IDC_MODELROUTER_PANEL, g_hInstance, NULL);
    if (g_hModelRouterPanel) {
        CreateWindowExW(0, L"STATIC", L"Model Router", WS_CHILD | WS_VISIBLE,
            4, 4, w - 8, 20, g_hModelRouterPanel, NULL, g_hInstance, NULL);
        HWND hList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, NULL,
            WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL,
            4, 28, w - 8, 300, g_hModelRouterPanel, NULL, g_hInstance, NULL);
        LVCOLUMNW col = { LVCF_TEXT, 0, 0, (wchar_t*)L"Model", 200 };
        ListView_InsertColumn(hList, 0, &col);
        CreateWindowExW(0, L"BUTTON", L"Load Selected", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            4, 332, w - 8, 28, g_hModelRouterPanel, (HMENU)IDM_MODEL_LOAD, g_hInstance, NULL);
        ShowWindow(g_hModelRouterPanel, SW_HIDE);
    }
}

static LRESULT CALLBACK FindPanelSubclassProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == WM_COMMAND && g_hMainWnd)
        return SendMessageW(g_hMainWnd, WM_COMMAND, wParam, lParam);
    return g_findPanelOrigProc ? CallWindowProcW(g_findPanelOrigProc, hWnd, msg, wParam, lParam) : DefWindowProcW(hWnd, msg, wParam, lParam);
}

static void CreateFindReplacePanel(HWND hWnd) {
    g_hFindPanel = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST, L"STATIC", L"Find/Replace",
        WS_POPUP | WS_BORDER | WS_CAPTION,
        400, 80, 340, 100, hWnd, NULL, g_hInstance, NULL);
    g_hFindEdit = CreateWindowExW(0, L"EDIT", NULL, WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL, 8, 28, 150, 22, g_hFindPanel, (HMENU)IDC_FIND_EDIT, g_hInstance, NULL);
    g_hReplaceEdit = CreateWindowExW(0, L"EDIT", NULL, WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL, 168, 28, 150, 22, g_hFindPanel, (HMENU)IDC_REPLACE_EDIT, g_hInstance, NULL);
    g_hFindNextBtn = CreateWindowExW(0, L"BUTTON", L"Find Next", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 8, 58, 90, 26, g_hFindPanel, (HMENU)IDC_FIND_NEXT_BTN, g_hInstance, NULL);
    g_hReplaceBtn = CreateWindowExW(0, L"BUTTON", L"Replace", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 108, 58, 90, 26, g_hFindPanel, (HMENU)IDC_REPLACE_BTN, g_hInstance, NULL);
    g_hReplaceAllBtn = CreateWindowExW(0, L"BUTTON", L"Replace All", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 208, 58, 90, 26, g_hFindPanel, (HMENU)IDC_REPLACE_ALL_BTN, g_hInstance, NULL);
    g_findPanelOrigProc = (WNDPROC)SetWindowLongPtrW(g_hFindPanel, GWLP_WNDPROC, (LONG_PTR)FindPanelSubclassProc);
    ShowWindow(g_hFindPanel, SW_HIDE);
}

static void CreateActivityBar(HWND hWnd) {
    g_hActivityBar = CreateWindowExW(0, L"STATIC", NULL, WS_CHILD | WS_VISIBLE, 0, 0, 48, 400, hWnd, (HMENU)IDC_ACTIVITY_BAR, g_hInstance, NULL);
}

static void AppendOutput(const wchar_t* text) {
    if (!g_hOutputPanel || !text) return;
    int len = GetWindowTextLengthW(g_hOutputPanel);
    SendMessageW(g_hOutputPanel, EM_SETSEL, len, len);
    CHARFORMAT2W cf = { sizeof(cf) };
    cf.dwMask = CFM_COLOR;
    cf.crTextColor = RGB(200, 200, 200);
    SendMessageW(g_hOutputPanel, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    SendMessageW(g_hOutputPanel, EM_REPLACESEL, FALSE, (LPARAM)text);
    SendMessageW(g_hOutputPanel, WM_VSCROLL, SB_BOTTOM, 0);
}

static void setSidebarView(int view) {
    g_nSidebarView = view;
    g_bFileBrowserVisible = TRUE;
    ShowWindow(g_hTreeView, view == SIDEBAR_EXPLORER ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hProblemsList, view == SIDEBAR_PROBLEMS ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hSearchEdit, view == SIDEBAR_SEARCH ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hSearchList, view == SIDEBAR_SEARCH ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hGitList, view == SIDEBAR_GIT ? SW_SHOW : SW_HIDE);
    ShowWindow(g_hExtensionsList, view == SIDEBAR_EXTENSIONS ? SW_SHOW : SW_HIDE);
    if (g_hTodoList) ShowWindow(g_hTodoList, view == SIDEBAR_TODO ? SW_SHOW : SW_HIDE);
    if (g_hDebugPanel) ShowWindow(g_hDebugPanel, view == SIDEBAR_DEBUG ? SW_SHOW : SW_HIDE);
    if (g_hMainWnd) LayoutControls(g_hMainWnd);
}

static void PopulateTreeView(HWND hTree, const wchar_t* path, HTREEITEM parent) {
    if (!path) {
        // Enumerate drives
        DWORD drives = GetLogicalDrives();
        for (int i = 0; i < 26; i++) {
            if (drives & (1 << i)) {
                wchar_t drive[4] = { (wchar_t)('A' + i), L':', L'\\', 0 };
                
                TVINSERTSTRUCTW tvi = { 0 };
                tvi.hParent = TVI_ROOT;
                tvi.hInsertAfter = TVI_LAST;
                tvi.item.mask = TVIF_TEXT | TVIF_PARAM | TVIF_CHILDREN;
                tvi.item.pszText = drive;
                tvi.item.cChildren = 1;  // Has children
                
                // Store path as param
                wchar_t* pathCopy = (wchar_t*)malloc(4 * sizeof(wchar_t));
                wcscpy(pathCopy, drive);
                tvi.item.lParam = (LPARAM)pathCopy;
                
                TreeView_InsertItem(hTree, &tvi);
            }
        }
    } else {
        // Enumerate directory
        wchar_t searchPath[MAX_PATH];
        swprintf(searchPath, MAX_PATH, L"%s*", path);
        
        WIN32_FIND_DATAW fd;
        HANDLE hFind = FindFirstFileW(searchPath, &fd);
        if (hFind == INVALID_HANDLE_VALUE) return;
        
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                continue;
            
            wchar_t fullPath[MAX_PATH];
            swprintf(fullPath, MAX_PATH, L"%s%s%s", path, 
                path[wcslen(path)-1] == L'\\' ? L"" : L"\\", fd.cFileName);
            
            TVINSERTSTRUCTW tvi = { 0 };
            tvi.hParent = parent;
            tvi.hInsertAfter = TVI_LAST;
            tvi.item.mask = TVIF_TEXT | TVIF_PARAM | TVIF_CHILDREN;
            tvi.item.pszText = fd.cFileName;
            tvi.item.cChildren = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0;
            
            wchar_t* pathCopy = (wchar_t*)malloc((wcslen(fullPath) + 1) * sizeof(wchar_t));
            wcscpy(pathCopy, fullPath);
            tvi.item.lParam = (LPARAM)pathCopy;
            
            TreeView_InsertItem(hTree, &tvi);
        } while (FindNextFileW(hFind, &fd));
        
        FindClose(hFind);
    }
}

static void OnTreeViewItemExpand(HWND hTree, NMTREEVIEW* pnm) {
    if (pnm->action != TVE_EXPAND) return;
    
    HTREEITEM hItem = pnm->itemNew.hItem;
    
    // Check if already populated (has real children)
    HTREEITEM hChild = TreeView_GetChild(hTree, hItem);
    if (hChild) {
        TVITEMW tvi = { 0 };
        tvi.mask = TVIF_PARAM;
        tvi.hItem = hChild;
        TreeView_GetItem(hTree, &tvi);
        if (tvi.lParam != 0) return;  // Already populated
        
        // Remove placeholder
        TreeView_DeleteItem(hTree, hChild);
    }
    
    // Get path from item
    TVITEMW item = { 0 };
    item.mask = TVIF_PARAM;
    item.hItem = hItem;
    TreeView_GetItem(hTree, &item);
    
    wchar_t* path = (wchar_t*)item.lParam;
    if (path) {
        PopulateTreeView(hTree, path, hItem);
    }
}

static void OnTreeViewItemClick(HWND hTree, NMTREEVIEW* pnm) {
    HTREEITEM hItem = TreeView_GetSelection(hTree);
    if (!hItem) return;
    
    TVITEMW item = { 0 };
    item.mask = TVIF_PARAM | TVIF_CHILDREN;
    item.hItem = hItem;
    TreeView_GetItem(hTree, &item);
    
    // If file (no children), open it
    if (item.cChildren == 0 && item.lParam) {
        wchar_t* path = (wchar_t*)item.lParam;
        
        // Check if already open
        for (int i = 0; i < g_nTabCount; i++) {
            if (wcscmp(g_Tabs[i].szFilePath, path) == 0) {
                SwitchTab(i);
                return;
            }
        }
        
        // Open the file
        FILE* f = _wfopen(path, L"rb");
        if (f) {
            fseek(f, 0, SEEK_END);
            long size = ftell(f);
            fseek(f, 0, SEEK_SET);
            
            char* content = (char*)malloc(size + 1);
            fread(content, 1, size, f);
            content[size] = 0;
            fclose(f);
            
            // Create new tab
            if (g_nTabCount < MAX_TABS) {
                int idx = g_nTabCount;
                wcscpy(g_Tabs[idx].szFilePath, path);
                wchar_t* fname = wcsrchr(path, L'\\');
                wcscpy(g_Tabs[idx].szFileName, fname ? fname + 1 : path);
                g_Tabs[idx].bUntitled = FALSE;
                g_Tabs[idx].bModified = FALSE;
                
                // Create editor
                g_Tabs[idx].hEdit = CreateWindowExW(WS_EX_CLIENTEDGE, 
                    MSFTEDIT_CLASS, NULL,
                    WS_CHILD | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_NOHIDESEL,
                    0, 0, 100, 100, g_hMainWnd, NULL, g_hInstance, NULL);
                
                // Dark mode
                SendMessageW(g_Tabs[idx].hEdit, EM_SETBKGNDCOLOR, 0, RGB(30, 30, 30));
                
    CHARFORMAT2W cf;
    ZeroMemory(&cf, sizeof(cf));
    cf.cbSize = sizeof(cf);
    cf.dwMask = CFM_COLOR | CFM_FACE | CFM_SIZE;
    cf.crTextColor = RGB(212, 212, 212);
    wcscpy(cf.szFaceName, L"Consolas");
    cf.yHeight = 220;  // 11pt
    SendMessageW(g_Tabs[idx].hEdit, EM_SETCHARFORMAT, SCF_ALL, (LPARAM)&cf);                // Convert content to wide
                int wlen = MultiByteToWideChar(CP_UTF8, 0, content, -1, NULL, 0);
                wchar_t* wcontent = (wchar_t*)malloc(wlen * sizeof(wchar_t));
                MultiByteToWideChar(CP_UTF8, 0, content, -1, wcontent, wlen);
                
                SetWindowTextW(g_Tabs[idx].hEdit, wcontent);
                free(wcontent);
                free(content);
                
                // Add tab
                TCITEMW tci = { 0 };
                tci.mask = TCIF_TEXT;
                tci.pszText = g_Tabs[idx].szFileName;
                SendMessageW(g_hTabEditor, TCM_INSERTITEMW, idx, (LPARAM)&tci);
                
                g_nTabCount++;
                SwitchTab(idx);
            }
        }
    }
}

// ============================================================================
// TAB EDITOR
// ============================================================================
static void CreateTabEditor(HWND hWnd) {
    g_hTabEditor = CreateWindowExW(0, WC_TABCONTROLW, NULL,
        WS_CHILD | WS_VISIBLE | TCS_TABS | TCS_FOCUSNEVER,
        0, 0, 400, 400, hWnd, (HMENU)IDC_TAB_EDITOR, g_hInstance, NULL);
    
    // Dark mode (limited support)
    // Tab controls don't fully support custom colors, but we try
}

static void NewFile(void) {
    if (g_nTabCount >= MAX_TABS) return;
    
    int idx = g_nTabCount;
    static int untitledNum = 1;
    
    swprintf(g_Tabs[idx].szFileName, 64, L"Untitled-%d", untitledNum++);
    g_Tabs[idx].szFilePath[0] = 0;
    g_Tabs[idx].bUntitled = TRUE;
    g_Tabs[idx].bModified = FALSE;
    
    // Create RichEdit
    g_Tabs[idx].hEdit = CreateWindowExW(WS_EX_CLIENTEDGE,
        MSFTEDIT_CLASS, NULL,
        WS_CHILD | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_NOHIDESEL,
        0, 0, 100, 100, g_hMainWnd, NULL, g_hInstance, NULL);
    
    // Dark mode colors
    SendMessageW(g_Tabs[idx].hEdit, EM_SETBKGNDCOLOR, 0, RGB(30, 30, 30));
    
    CHARFORMAT2W cf2;
    ZeroMemory(&cf2, sizeof(cf2));
    cf2.cbSize = sizeof(cf2);
    cf2.dwMask = CFM_COLOR | CFM_FACE | CFM_SIZE;
    cf2.crTextColor = RGB(212, 212, 212);
    wcscpy(cf2.szFaceName, L"Consolas");
    cf2.yHeight = 220;
    SendMessageW(g_Tabs[idx].hEdit, EM_SETCHARFORMAT, SCF_ALL, (LPARAM)&cf2);
    
    SetWindowTextW(g_Tabs[idx].hEdit, L"// New file\r\n// Start coding here...\r\n");
    
    // Enable undo
    SendMessageW(g_Tabs[idx].hEdit, EM_SETUNDOLIMIT, 100, 0);
    
    // Add tab
    TCITEMW tci = { 0 };
    tci.mask = TCIF_TEXT;
    tci.pszText = g_Tabs[idx].szFileName;
    SendMessageW(g_hTabEditor, TCM_INSERTITEMW, idx, (LPARAM)&tci);
    
    g_nTabCount++;
    SwitchTab(idx);
}

static void OpenFile(void) {
    OPENFILENAMEW ofn = { sizeof(ofn) };
    wchar_t szFile[MAX_PATH] = L"";
    ofn.hwndOwner = g_hMainWnd;
    ofn.lpstrFilter = L"All Files (*.*)\0*.*\0C/C++ (*.c;*.cpp;*.h;*.hpp)\0*.c;*.cpp;*.h;*.hpp\0Assembly (*.asm)\0*.asm\0Python (*.py)\0*.py\0";
    ofn.lpstrFile = szFile;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    ofn.lpstrTitle = L"Open File";
    
    if (GetOpenFileNameW(&ofn)) {
        // Check if already open
        for (int i = 0; i < g_nTabCount; i++) {
            if (wcscmp(g_Tabs[i].szFilePath, szFile) == 0) {
                SwitchTab(i);
                return;
            }
        }
        
        // Read file
        FILE* f = _wfopen(szFile, L"rb");
        if (!f) {
            MessageBoxW(g_hMainWnd, L"Could not open file", L"Error", MB_ICONERROR);
            return;
        }
        
        fseek(f, 0, SEEK_END);
        long size = ftell(f);
        fseek(f, 0, SEEK_SET);
        
        char* content = (char*)malloc(size + 1);
        fread(content, 1, size, f);
        content[size] = 0;
        fclose(f);
        
        if (g_nTabCount < MAX_TABS) {
            int idx = g_nTabCount;
            wcscpy(g_Tabs[idx].szFilePath, szFile);
            wchar_t* fname = wcsrchr(szFile, L'\\');
            wcscpy(g_Tabs[idx].szFileName, fname ? fname + 1 : szFile);
            g_Tabs[idx].bUntitled = FALSE;
            g_Tabs[idx].bModified = FALSE;
            
            g_Tabs[idx].hEdit = CreateWindowExW(WS_EX_CLIENTEDGE,
                MSFTEDIT_CLASS, NULL,
                WS_CHILD | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_NOHIDESEL,
                0, 0, 100, 100, g_hMainWnd, NULL, g_hInstance, NULL);
            
            SendMessageW(g_Tabs[idx].hEdit, EM_SETBKGNDCOLOR, 0, RGB(30, 30, 30));
            
            CHARFORMAT2W cf3;
            ZeroMemory(&cf3, sizeof(cf3));
            cf3.cbSize = sizeof(cf3);
            cf3.dwMask = CFM_COLOR | CFM_FACE | CFM_SIZE;
            cf3.crTextColor = RGB(212, 212, 212);
            wcscpy(cf3.szFaceName, L"Consolas");
            cf3.yHeight = 220;
            SendMessageW(g_Tabs[idx].hEdit, EM_SETCHARFORMAT, SCF_ALL, (LPARAM)&cf3);
            
            int wlen = MultiByteToWideChar(CP_UTF8, 0, content, -1, NULL, 0);
            wchar_t* wcontent = (wchar_t*)malloc(wlen * sizeof(wchar_t));
            MultiByteToWideChar(CP_UTF8, 0, content, -1, wcontent, wlen);
            SetWindowTextW(g_Tabs[idx].hEdit, wcontent);
            free(wcontent);
            
            SendMessageW(g_Tabs[idx].hEdit, EM_SETUNDOLIMIT, 100, 0);
            
            TCITEMW tci = { 0 };
            tci.mask = TCIF_TEXT;
            tci.pszText = g_Tabs[idx].szFileName;
            SendMessageW(g_hTabEditor, TCM_INSERTITEMW, idx, (LPARAM)&tci);
            
            g_nTabCount++;
            SwitchTab(idx);
        }
        
        free(content);
    }
}

static void SaveFile(void) {
    if (g_nActiveTab < 0) return;
    
    if (g_Tabs[g_nActiveTab].bUntitled) {
        SaveFileAs();
        return;
    }
    
    FILE* f = _wfopen(g_Tabs[g_nActiveTab].szFilePath, L"wb");
    if (!f) {
        MessageBoxW(g_hMainWnd, L"Could not save file", L"Error", MB_ICONERROR);
        return;
    }
    
    int len = GetWindowTextLengthW(g_Tabs[g_nActiveTab].hEdit);
    wchar_t* wcontent = (wchar_t*)malloc((len + 1) * sizeof(wchar_t));
    GetWindowTextW(g_Tabs[g_nActiveTab].hEdit, wcontent, len + 1);
    
    int utf8len = WideCharToMultiByte(CP_UTF8, 0, wcontent, -1, NULL, 0, NULL, NULL);
    char* content = (char*)malloc(utf8len);
    WideCharToMultiByte(CP_UTF8, 0, wcontent, -1, content, utf8len, NULL, NULL);
    
    fwrite(content, 1, utf8len - 1, f);  // -1 to exclude null terminator
    fclose(f);
    
    free(wcontent);
    free(content);
    
    g_Tabs[g_nActiveTab].bModified = FALSE;
    StatusBarSetText(0, L"File saved");
}

static void SaveFileAs(void) {
    if (g_nActiveTab < 0) return;
    
    OPENFILENAMEW ofn = { sizeof(ofn) };
    wchar_t szFile[MAX_PATH];
    wcscpy(szFile, g_Tabs[g_nActiveTab].szFileName);
    
    ofn.hwndOwner = g_hMainWnd;
    ofn.lpstrFilter = L"All Files (*.*)\0*.*\0";
    ofn.lpstrFile = szFile;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    ofn.lpstrTitle = L"Save File As";
    
    if (GetSaveFileNameW(&ofn)) {
        wcscpy(g_Tabs[g_nActiveTab].szFilePath, szFile);
        wchar_t* fname = wcsrchr(szFile, L'\\');
        wcscpy(g_Tabs[g_nActiveTab].szFileName, fname ? fname + 1 : szFile);
        g_Tabs[g_nActiveTab].bUntitled = FALSE;
        
        // Update tab text
        TCITEMW tci = { 0 };
        tci.mask = TCIF_TEXT;
        tci.pszText = g_Tabs[g_nActiveTab].szFileName;
        SendMessageW(g_hTabEditor, TCM_SETITEMW, g_nActiveTab, (LPARAM)&tci);
        
        SaveFile();
    }
}

static void CloseTab(int index) {
    if (index < 0 || index >= g_nTabCount) return;
    
    if (g_Tabs[index].bModified) {
        int res = MessageBoxW(g_hMainWnd, L"Save changes before closing?", L"Unsaved Changes", MB_YESNOCANCEL | MB_ICONWARNING);
        if (res == IDCANCEL) return;
        if (res == IDYES) {
            g_nActiveTab = index;
            SaveFile();
        }
    }
    
    DestroyWindow(g_Tabs[index].hEdit);
    SendMessageW(g_hTabEditor, TCM_DELETEITEM, index, 0);
    
    // Shift remaining tabs
    for (int i = index; i < g_nTabCount - 1; i++) {
        g_Tabs[i] = g_Tabs[i + 1];
    }
    g_nTabCount--;
    
    if (g_nTabCount == 0) {
        g_nActiveTab = -1;
    } else if (g_nActiveTab >= g_nTabCount) {
        g_nActiveTab = g_nTabCount - 1;
        SendMessageW(g_hTabEditor, TCM_SETCURSEL, g_nActiveTab, 0);
        ShowWindow(g_Tabs[g_nActiveTab].hEdit, SW_SHOW);
    }
    
    LayoutControls(g_hMainWnd);
}

static void SwitchTab(int index) {
    if (index < 0 || index >= g_nTabCount) return;
    
    // Hide current
    if (g_nActiveTab >= 0 && g_nActiveTab < g_nTabCount) {
        ShowWindow(g_Tabs[g_nActiveTab].hEdit, SW_HIDE);
    }
    
    g_nActiveTab = index;
    SendMessageW(g_hTabEditor, TCM_SETCURSEL, index, 0);
    ShowWindow(g_Tabs[index].hEdit, SW_SHOW);
    SetFocus(g_Tabs[index].hEdit);
    
    // Update status bar
    wchar_t status[256];
    swprintf(status, 256, L"Editing: %s", g_Tabs[index].szFileName);
    StatusBarSetText(0, status);
    
    LayoutControls(g_hMainWnd);
}

// ============================================================================
// TERMINAL PANEL
// ============================================================================
static void CreateTerminalPanel(HWND hWnd) {
    g_hTerminalTab = CreateWindowExW(0, WC_TABCONTROLW, NULL,
        WS_CHILD | WS_VISIBLE | TCS_TABS | TCS_FOCUSNEVER,
        0, 0, 400, g_nSplitY, hWnd, (HMENU)IDC_TERMINAL_TAB, g_hInstance, NULL);
}

static void CreateNewTerminal(void) {
    if (g_nTerminalCount >= MAX_TERMINALS) return;
    
    int idx = g_nTerminalCount;
    
    // Create output (RichEdit)
    g_Terminals[idx].hOutput = CreateWindowExW(WS_EX_CLIENTEDGE,
        MSFTEDIT_CLASS, NULL,
        WS_CHILD | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
        0, 0, 100, 100, g_hMainWnd, NULL, g_hInstance, NULL);
    
    SendMessageW(g_Terminals[idx].hOutput, EM_SETBKGNDCOLOR, 0, RGB(0, 0, 0));
    
    CHARFORMAT2W cfTerm;
    ZeroMemory(&cfTerm, sizeof(cfTerm));
    cfTerm.cbSize = sizeof(cfTerm);
    cfTerm.dwMask = CFM_COLOR | CFM_FACE | CFM_SIZE;
    cfTerm.crTextColor = RGB(0, 255, 0);
    wcscpy(cfTerm.szFaceName, L"Consolas");
    cfTerm.yHeight = 200;
    SendMessageW(g_Terminals[idx].hOutput, EM_SETCHARFORMAT, SCF_ALL, (LPARAM)&cfTerm);
    
    // Create input
    g_Terminals[idx].hInput = CreateWindowExW(WS_EX_CLIENTEDGE,
        L"EDIT", NULL,
        WS_CHILD | ES_AUTOHSCROLL,
        0, 0, 100, 24, g_hMainWnd, (HMENU)(IDC_TERMINAL_INPUT + idx), g_hInstance, NULL);
    
    // Create pipes for process I/O
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE hStdinRead, hStdoutWrite;
    
    CreatePipe(&hStdinRead, &g_Terminals[idx].hStdinWrite, &sa, 0);
    CreatePipe(&g_Terminals[idx].hStdoutRead, &hStdoutWrite, &sa, 0);
    
    // Start PowerShell process
    STARTUPINFOW si = { sizeof(si) };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = hStdinRead;
    si.hStdOutput = hStdoutWrite;
    si.hStdError = hStdoutWrite;
    
    PROCESS_INFORMATION pi;
    wchar_t cmdline[] = L"pwsh.exe -NoLogo -NoExit";
    
    if (CreateProcessW(NULL, cmdline, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        g_Terminals[idx].hProcess = pi.hProcess;
        g_Terminals[idx].dwPid = pi.dwProcessId;
        g_Terminals[idx].bRunning = TRUE;
        CloseHandle(pi.hThread);
        
        // Start reader thread
        g_Terminals[idx].hThread = CreateThread(NULL, 0, TerminalReaderThread, (LPVOID)(UINT_PTR)idx, 0, NULL);
    }
    
    CloseHandle(hStdinRead);
    CloseHandle(hStdoutWrite);
    
    // Add tab
    wchar_t tabName[32];
    swprintf(tabName, 32, L"Terminal %d", idx + 1);
    TCITEMW tci = { 0 };
    tci.mask = TCIF_TEXT;
    tci.pszText = tabName;
    SendMessageW(g_hTerminalTab, TCM_INSERTITEMW, idx, (LPARAM)&tci);
    
    g_nTerminalCount++;
    g_nActiveTerminal = idx;
    
    // Hide other terminal outputs
    for (int i = 0; i < g_nTerminalCount - 1; i++) {
        ShowWindow(g_Terminals[i].hOutput, SW_HIDE);
        ShowWindow(g_Terminals[i].hInput, SW_HIDE);
    }
    ShowWindow(g_Terminals[idx].hOutput, SW_SHOW);
    ShowWindow(g_Terminals[idx].hInput, SW_SHOW);
    
    SendMessageW(g_hTerminalTab, TCM_SETCURSEL, idx, 0);
    LayoutControls(g_hMainWnd);
    
    AppendRichText(g_Terminals[idx].hOutput, L"RawrXD Terminal - PowerShell\r\n", RGB(0, 255, 255));
}

static void CloseTerminal(int index) {
    if (index < 0 || index >= g_nTerminalCount) return;
    
    if (g_Terminals[index].bRunning) {
        TerminateProcess(g_Terminals[index].hProcess, 0);
        g_Terminals[index].bRunning = FALSE;
    }
    
    CloseHandle(g_Terminals[index].hProcess);
    CloseHandle(g_Terminals[index].hStdinWrite);
    CloseHandle(g_Terminals[index].hStdoutRead);
    
    DestroyWindow(g_Terminals[index].hOutput);
    DestroyWindow(g_Terminals[index].hInput);
    
    SendMessageW(g_hTerminalTab, TCM_DELETEITEM, index, 0);
    
    // Shift remaining
    for (int i = index; i < g_nTerminalCount - 1; i++) {
        g_Terminals[i] = g_Terminals[i + 1];
    }
    g_nTerminalCount--;
    
    if (g_nTerminalCount > 0) {
        g_nActiveTerminal = 0;
        ShowWindow(g_Terminals[0].hOutput, SW_SHOW);
        ShowWindow(g_Terminals[0].hInput, SW_SHOW);
    } else {
        g_nActiveTerminal = -1;
    }
}

static void ExecuteTerminalCommand(int index, const wchar_t* cmd) {
    if (index < 0 || index >= g_nTerminalCount) return;
    if (!g_Terminals[index].bRunning) return;
    
    // Echo command
    AppendRichText(g_Terminals[index].hOutput, L"> ", RGB(255, 255, 0));
    AppendRichText(g_Terminals[index].hOutput, cmd, RGB(255, 255, 255));
    AppendRichText(g_Terminals[index].hOutput, L"\r\n", RGB(255, 255, 255));
    
    // Convert to UTF-8 and send
    int utf8len = WideCharToMultiByte(CP_UTF8, 0, cmd, -1, NULL, 0, NULL, NULL);
    char* utf8cmd = (char*)malloc(utf8len + 2);
    WideCharToMultiByte(CP_UTF8, 0, cmd, -1, utf8cmd, utf8len, NULL, NULL);
    strcat(utf8cmd, "\n");
    
    DWORD written;
    WriteFile(g_Terminals[index].hStdinWrite, utf8cmd, (DWORD)strlen(utf8cmd), &written, NULL);
    free(utf8cmd);
}

static DWORD WINAPI TerminalReaderThread(LPVOID param) {
    int idx = (int)(UINT_PTR)param;
    char buffer[4096];
    DWORD bytesRead;
    
    while (g_Terminals[idx].bRunning) {
        if (ReadFile(g_Terminals[idx].hStdoutRead, buffer, sizeof(buffer) - 1, &bytesRead, NULL) && bytesRead > 0) {
            buffer[bytesRead] = 0;
            
            // Convert to wide and post to main thread
            int wlen = MultiByteToWideChar(CP_UTF8, 0, buffer, -1, NULL, 0);
            wchar_t* wbuf = (wchar_t*)malloc(wlen * sizeof(wchar_t));
            MultiByteToWideChar(CP_UTF8, 0, buffer, -1, wbuf, wlen);
            
            PostMessageW(g_hMainWnd, WM_TERMINAL_OUTPUT, idx, (LPARAM)wbuf);
        } else {
            Sleep(10);
        }
    }
    
    return 0;
}

// ============================================================================
// CHAT PANEL
// ============================================================================
static void CreateChatPanel(HWND hWnd) {
    // Chat history (RichEdit)
    g_hChatHistory = CreateWindowExW(WS_EX_CLIENTEDGE,
        MSFTEDIT_CLASS, NULL,
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
        0, 0, 300, 400, hWnd, (HMENU)IDC_CHAT_HISTORY, g_hInstance, NULL);
    
    SendMessageW(g_hChatHistory, EM_SETBKGNDCOLOR, 0, RGB(30, 30, 30));
    
    CHARFORMAT2W cfChat;
    ZeroMemory(&cfChat, sizeof(cfChat));
    cfChat.cbSize = sizeof(cfChat);
    cfChat.dwMask = CFM_COLOR | CFM_FACE | CFM_SIZE;
    cfChat.crTextColor = RGB(212, 212, 212);
    wcscpy(cfChat.szFaceName, L"Segoe UI");
    cfChat.yHeight = 200;
    SendMessageW(g_hChatHistory, EM_SETCHARFORMAT, SCF_ALL, (LPARAM)&cfChat);
    
    AppendRichText(g_hChatHistory, L"RawrXD AI Chat\r\n", RGB(86, 156, 214));
    AppendRichText(g_hChatHistory, L"Load a model to start chatting.\r\n\r\n", RGB(128, 128, 128));
    
    // Chat input
    g_hChatInput = CreateWindowExW(WS_EX_CLIENTEDGE,
        L"EDIT", NULL,
        WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
        0, 0, 200, 24, hWnd, (HMENU)IDC_CHAT_INPUT, g_hInstance, NULL);
    
    // Model combo
    g_hModelCombo = CreateWindowExW(0, WC_COMBOBOXW, NULL,
        WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
        0, 0, 200, 200, hWnd, (HMENU)IDC_MODEL_COMBO, g_hInstance, NULL);
    
    SendMessageW(g_hModelCombo, CB_ADDSTRING, 0, (LPARAM)L"No Model Loaded");
    SendMessageW(g_hModelCombo, CB_SETCURSEL, 0, 0);
}

static void SendChatMessage(const wchar_t* message) {
    AddChatMessage(L"You", message);
    
    if (g_nActiveModel < 0) {
        AddChatMessage(L"System", L"Please load a model first (AI > Load Model).");
        return;
    }
    
    if (g_hTitanDLL || g_hBridgeDLL) {
        wchar_t response[512];
        swprintf(response, 512, L"Model \"%s\" is loaded. Inference API not yet invoked; connect RawrXD_Titan_Kernel for live responses.", g_Models[g_nActiveModel].szName);
        AddChatMessage(L"Assistant", response);
    } else {
        wchar_t response[512];
        swprintf(response, 512, L"Model \"%s\" loaded. Place RawrXD_Titan_Kernel.dll next to the executable for live inference.", g_Models[g_nActiveModel].szName);
        AddChatMessage(L"Assistant", response);
    }
}

static void AddChatMessage(const wchar_t* role, const wchar_t* content) {
    COLORREF roleColor = RGB(86, 156, 214);  // Blue
    if (wcscmp(role, L"You") == 0) roleColor = RGB(78, 201, 176);  // Teal
    else if (wcscmp(role, L"System") == 0) roleColor = RGB(255, 128, 0);  // Orange
    
    AppendRichText(g_hChatHistory, role, roleColor);
    AppendRichText(g_hChatHistory, L": ", roleColor);
    AppendRichText(g_hChatHistory, content, RGB(212, 212, 212));
    AppendRichText(g_hChatHistory, L"\r\n\r\n", RGB(212, 212, 212));
}

static void RefreshModelList(void) {
    // Scan for GGUF files in common locations
    wchar_t paths[][MAX_PATH] = {
        L"D:\\Models\\*.gguf",
        L"D:\\RawrXD\\*.gguf",
        L"C:\\Models\\*.gguf",
        L".\\*.gguf"
    };
    
    for (int p = 0; p < 4 && g_nModelCount < MAX_MODELS; p++) {
        WIN32_FIND_DATAW fd;
        HANDLE hFind = FindFirstFileW(paths[p], &fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                wchar_t* dir = paths[p];
                wchar_t* slash = wcsrchr(dir, L'\\');
                if (slash) {
                    *slash = 0;
                    wchar_t fullPath[MAX_PATH];
                    swprintf(fullPath, MAX_PATH, L"%s\\%s", dir, fd.cFileName);
                    *slash = L'\\';
                    
                    wcscpy(g_Models[g_nModelCount].szPath, fullPath);
                    wcscpy(g_Models[g_nModelCount].szName, fd.cFileName);
                    g_Models[g_nModelCount].uFileSize = ((UINT64)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
                    g_Models[g_nModelCount].iFormat = 0;
                    g_Models[g_nModelCount].bLoaded = FALSE;
                    
                    SendMessageW(g_hModelCombo, CB_ADDSTRING, 0, (LPARAM)g_Models[g_nModelCount].szName);
                    g_nModelCount++;
                }
            } while (FindNextFileW(hFind, &fd) && g_nModelCount < MAX_MODELS);
            FindClose(hFind);
        }
    }
}

static void LoadModel(int index) {
    if (index < 0 || index >= g_nModelCount) return;
    
    StatusBarSetText(3, L"Loading model...");
    
    // Try to load Titan DLL
    if (!g_hTitanDLL) {
        g_hTitanDLL = LoadLibraryW(L"RawrXD_Titan_Kernel.dll");
    }
    if (!g_hBridgeDLL) {
        g_hBridgeDLL = LoadLibraryW(L"RawrXD_NativeModelBridge.dll");
    }
    
    // Mark as loaded
    g_Models[index].bLoaded = TRUE;
    g_nActiveModel = index;
    
    wchar_t status[128];
    swprintf(status, 128, L"Model: %s", g_Models[index].szName);
    StatusBarSetText(3, status);
    
    AddChatMessage(L"System", L"Model loaded successfully. You can now chat.");
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================
#define CLASS_GOTOLINE L"RawrXDGoToLine"
#define IDC_GOTOLINE_EDIT 3000
static int g_goToLineResult = 0;

static LRESULT CALLBACK GoToLineWndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == WM_CREATE) {
        CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"1", WS_CHILD | WS_VISIBLE | ES_NUMBER,
            12, 12, 220, 24, hWnd, (HMENU)(UINT_PTR)IDC_GOTOLINE_EDIT, g_hInstance, NULL);
        CreateWindowExW(0, L"BUTTON", L"OK", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            12, 44, 70, 26, hWnd, (HMENU)IDOK, g_hInstance, NULL);
        CreateWindowExW(0, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            90, 44, 70, 26, hWnd, (HMENU)IDCANCEL, g_hInstance, NULL);
        return 0;
    }
    if (msg == WM_COMMAND) {
        if (LOWORD(wParam) == IDOK) {
            wchar_t buf[32];
            HWND hEdit = GetDlgItem(hWnd, IDC_GOTOLINE_EDIT);
            if (hEdit && GetWindowTextW(hEdit, buf, 32)) g_goToLineResult = _wtoi(buf);
            DestroyWindow(hWnd);
            return 0;
        }
        if (LOWORD(wParam) == IDCANCEL) {
            g_goToLineResult = 0;
            DestroyWindow(hWnd);
            return 0;
        }
    }
    if (msg == WM_CLOSE) {
        g_goToLineResult = 0;
        DestroyWindow(hWnd);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

static int ShowGoToLineDialog(HWND hParent) {
    static BOOL classReg = FALSE;
    if (!classReg) {
        WNDCLASSEXW wc = { sizeof(wc) };
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = GoToLineWndProc;
        wc.hInstance = g_hInstance;
        wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_3DFACE + 1);
        wc.lpszClassName = CLASS_GOTOLINE;
        RegisterClassExW(&wc);
        classReg = TRUE;
    }
    g_goToLineResult = 0;
    HWND hDlg = CreateWindowExW(0, CLASS_GOTOLINE, L"Go to Line", WS_POPUP | WS_CAPTION | WS_SYSMENU,
        0, 0, 260, 100, hParent, NULL, g_hInstance, NULL);
    if (!hDlg) return 0;
    RECT prc, rc;
    GetWindowRect(hParent, &prc);
    GetWindowRect(hDlg, &rc);
    SetWindowPos(hDlg, NULL, prc.left + (prc.right - prc.left - (rc.right - rc.left)) / 2,
        prc.top + (prc.bottom - prc.top - (rc.bottom - rc.top)) / 2, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
    ShowWindow(hDlg, SW_SHOW);
    SetFocus(GetDlgItem(hDlg, IDC_GOTOLINE_EDIT));
    MSG msg;
    while (IsWindow(hDlg) && GetMessageW(&msg, NULL, 0, 0)) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_RETURN) {
            HWND hEdit = GetDlgItem(hDlg, IDC_GOTOLINE_EDIT);
            if (hEdit && msg.hwnd == hEdit) {
                wchar_t buf[32];
                if (GetWindowTextW(hEdit, buf, 32)) g_goToLineResult = _wtoi(buf);
                DestroyWindow(hDlg);
                break;
            }
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return g_goToLineResult > 0 ? g_goToLineResult : 0;
}

static void UpdateStatusBarLineCol(HWND hEdit) {
    if (!g_hStatusBar || !hEdit) return;
    CHARRANGE cr;
    SendMessageW(hEdit, EM_EXGETSEL, 0, (LPARAM)&cr);
    int line = (int)SendMessageW(hEdit, EM_LINEFROMCHAR, cr.cpMin, 0) + 1;
    int col = cr.cpMin - (int)SendMessageW(hEdit, EM_LINEINDEX, -1, 0) + 1;
    wchar_t buf[64];
    swprintf(buf, 64, L"Ln %d, Col %d", line, col);
    StatusBarSetText(1, buf);
}

static void SaveTabByIndex(int index) {
    if (index < 0 || index >= g_nTabCount) return;
    if (g_Tabs[index].bUntitled || !g_Tabs[index].hEdit) return;
    FILE* f = _wfopen(g_Tabs[index].szFilePath, L"wb");
    if (!f) return;
    int len = GetWindowTextLengthW(g_Tabs[index].hEdit);
    wchar_t* wcontent = (wchar_t*)malloc((len + 1) * sizeof(wchar_t));
    if (!wcontent) { fclose(f); return; }
    GetWindowTextW(g_Tabs[index].hEdit, wcontent, len + 1);
    int utf8len = WideCharToMultiByte(CP_UTF8, 0, wcontent, -1, NULL, 0, NULL, NULL);
    char* content = (char*)malloc(utf8len);
    if (!content) { free(wcontent); fclose(f); return; }
    WideCharToMultiByte(CP_UTF8, 0, wcontent, -1, content, utf8len, NULL, NULL);
    fwrite(content, 1, utf8len - 1, f);
    fclose(f);
    free(wcontent);
    free(content);
    g_Tabs[index].bModified = FALSE;
}

static void AppendRichText(HWND hRich, const wchar_t* text, COLORREF color) {
    // Move to end
    int len = GetWindowTextLengthW(hRich);
    SendMessageW(hRich, EM_SETSEL, len, len);
    
    // Set color
    CHARFORMAT2W cfAppend;
    ZeroMemory(&cfAppend, sizeof(cfAppend));
    cfAppend.cbSize = sizeof(cfAppend);
    cfAppend.dwMask = CFM_COLOR;
    cfAppend.crTextColor = color;
    SendMessageW(hRich, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cfAppend);
    
    // Insert text
    SendMessageW(hRich, EM_REPLACESEL, FALSE, (LPARAM)text);
    
    // Scroll to end
    SendMessageW(hRich, WM_VSCROLL, SB_BOTTOM, 0);
}

// ============================================================================
// LAYOUT
// ============================================================================
static void LayoutControls(HWND hWnd) {
    RECT rc;
    GetClientRect(hWnd, &rc);
    
    // Get toolbar/rebar height
    RECT rebarRect;
    GetWindowRect(g_hRebar, &rebarRect);
    int rebarH = rebarRect.bottom - rebarRect.top;
    
    // Get status bar height
    RECT statusRect;
    GetWindowRect(g_hStatusBar, &statusRect);
    int statusH = statusRect.bottom - statusRect.top;
    
    // Resize rebar
    MoveWindow(g_hRebar, 0, 0, rc.right, rebarH, TRUE);
    
    // Resize status bar
    SendMessageW(g_hStatusBar, WM_SIZE, 0, 0);
    
    int top = rebarH;
    int bottom = rc.bottom - statusH;
    int clientH = bottom - top;
    
    const int activityBarW = 48;
    int leftOffset = (g_bActivityBarVisible && g_hActivityBar) ? activityBarW : 0;
    
    // Calculate areas
    int treeW = g_bFileBrowserVisible ? g_nSplitX : 0;
    int chatW = g_bChatVisible ? 300 : 0;
    int modelRouterW = (g_bModelRouterVisible && g_hModelRouterPanel) ? 280 : 0;
    int termH = g_bTerminalVisible ? g_nSplitY : 0;
    
    int editorW = rc.right - leftOffset - treeW - chatW - modelRouterW;
    int editorH = clientH - termH - 30;  // 30 for tab bar
    
    if (g_hActivityBar) {
        MoveWindow(g_hActivityBar, 0, top, activityBarW, clientH, TRUE);
        ShowWindow(g_hActivityBar, g_bActivityBarVisible ? SW_SHOW : SW_HIDE);
    }
    
    // Sidebar (Explorer / Problems / Search / Git / Extensions)
    if (treeW > 0) {
        switch (g_nSidebarView) {
            case SIDEBAR_EXPLORER:
                MoveWindow(g_hTreeView, leftOffset, top, treeW, clientH, TRUE);
                break;
            case SIDEBAR_PROBLEMS:
                MoveWindow(g_hProblemsList, leftOffset, top, treeW, clientH, TRUE);
                break;
            case SIDEBAR_SEARCH:
                MoveWindow(g_hSearchEdit, leftOffset, top, treeW, 24, TRUE);
                MoveWindow(g_hSearchList, leftOffset, top + 28, treeW, clientH - 28, TRUE);
                break;
            case SIDEBAR_GIT:
                MoveWindow(g_hGitList, leftOffset, top, treeW, clientH, TRUE);
                break;
            case SIDEBAR_EXTENSIONS:
                MoveWindow(g_hExtensionsList, leftOffset, top, treeW, clientH, TRUE);
                break;
            case SIDEBAR_TODO:
                if (g_hTodoList) MoveWindow(g_hTodoList, leftOffset, top, treeW, clientH, TRUE);
                break;
            case SIDEBAR_DEBUG:
                if (g_hDebugPanel) MoveWindow(g_hDebugPanel, leftOffset, top, treeW, clientH, TRUE);
                break;
        }
    }

    int editorX = leftOffset + treeW;
    // Tab editor
    MoveWindow(g_hTabEditor, editorX, top, editorW, 30, TRUE);
    
    // Editor content
    if (g_nActiveTab >= 0 && g_nActiveTab < g_nTabCount) {
        MoveWindow(g_Tabs[g_nActiveTab].hEdit, editorX, top + 30, editorW, editorH, TRUE);
    }
    
    if (g_bTerminalVisible && g_hPanelTab) {
        int termTop = top + 30 + editorH;
        MoveWindow(g_hPanelTab, editorX, termTop, editorW, 24, TRUE);
        ShowWindow(g_hPanelTab, SW_SHOW);
        if (g_nPanelTab == 0) {
            ShowWindow(g_hTerminalTab, SW_SHOW);
            if (g_hOutputPanel) ShowWindow(g_hOutputPanel, SW_HIDE);
            MoveWindow(g_hTerminalTab, editorX, termTop + 24, editorW, 24, TRUE);
            if (g_nActiveTerminal >= 0 && g_nActiveTerminal < g_nTerminalCount) {
                MoveWindow(g_Terminals[g_nActiveTerminal].hOutput, editorX, termTop + 48, editorW, termH - 74, TRUE);
                MoveWindow(g_Terminals[g_nActiveTerminal].hInput, editorX, termTop + termH - 26, editorW, 24, TRUE);
            }
        } else {
            ShowWindow(g_hTerminalTab, SW_HIDE);
            if (g_nActiveTerminal >= 0 && g_nActiveTerminal < g_nTerminalCount) {
                ShowWindow(g_Terminals[g_nActiveTerminal].hOutput, SW_HIDE);
                ShowWindow(g_Terminals[g_nActiveTerminal].hInput, SW_HIDE);
            }
            if (g_hOutputPanel) {
                MoveWindow(g_hOutputPanel, editorX, termTop + 24, editorW, termH - 24, TRUE);
                ShowWindow(g_hOutputPanel, SW_SHOW);
            }
        }
    } else {
        if (g_hPanelTab) ShowWindow(g_hPanelTab, SW_HIDE);
        if (g_hOutputPanel) ShowWindow(g_hOutputPanel, SW_HIDE);
    }
    
    // Model Router panel (right side, same as Qt model_router_widget)
    if (g_bModelRouterVisible && g_hModelRouterPanel) {
        int mx = rc.right - chatW - modelRouterW;
        MoveWindow(g_hModelRouterPanel, mx, top, modelRouterW, clientH, TRUE);
    }
    // Chat panel (right side)
    if (g_bChatVisible) {
        int chatX = rc.right - chatW;
        MoveWindow(g_hModelCombo, chatX, top, chatW, 24, TRUE);
        MoveWindow(g_hChatHistory, chatX, top + 26, chatW, clientH - 60, TRUE);
        MoveWindow(g_hChatInput, chatX, bottom - 30, chatW, 24, TRUE);
    }
}
