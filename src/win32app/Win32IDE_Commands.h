// F:\rawrxd\src\win32app\Win32IDE_Commands.h
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>

// Canonical Win32IDE Command IDs (WM_COMMAND LOWORD(wParam))
constexpr UINT IDM_FILE_NEW             = 40001;
constexpr UINT IDM_FILE_OPEN            = 40002;
constexpr UINT IDM_FILE_SAVE            = 40003;
constexpr UINT IDM_FILE_EXIT            = 40004;

// Native MASM64 Toolchain Commands
constexpr UINT IDM_BUILD_NATIVE_ASM     = 40101; // Assemble -> COFF .obj via RawrCoff
constexpr UINT IDM_BUILD_NATIVE_PE64    = 40102; // Full native build -> PE32+ .exe via RawrPe
constexpr UINT IDM_BUILD_RUN_OUTPUT     = 40103; // Execute emitted native PE32+ binary & capture exit code
constexpr UINT IDM_BUILD_CLEAN          = 40104; // Purge build\native_out artifacts

// RGIE / REAPSELF Runtime Verification Commands
constexpr UINT IDM_RUNTIME_VERIFY_RGIE  = 40201; // Run standalone RGIE/REAPSELF parity check
constexpr UINT IDM_RUNTIME_STOP         = 40202; // Signal bounded cancellation flag

// Medusa Cognitive Command Router (WM_COMMAND -> RgieNativeHost worker thread)
constexpr UINT IDM_BEACON_EXECUTE       = 40203; // Dispatch cognitive command via Medusa native worker thread

// Custom window messages for background worker completion (keeps UI thread responsive)
constexpr UINT WM_APP_BUILD_COMPLETE    = WM_APP + 0x101;
constexpr UINT WM_APP_MEDUSA_DONE       = WM_APP + 0x102;
constexpr UINT WM_APP_RGIE_COGNITIVE_DONE = WM_APP + 0x103;

struct Win32IDEState {
    HWND hMainWnd;
    HWND hEditorEdit;
    HWND hCompilerLogEdit;
    HWND hStatusBar;
    HACCEL hAccelTable;
    volatile LONG isBuilding;
};

// Entry points implemented in Win32IDE_CommandRouter.cpp & Win32IDE_CompilerPanel.cpp
extern "C" {
    void Win32IDE_OnNativeBuildCommand(HWND hMainWnd, HWND hCompilerLogEdit);
    LRESULT CALLBACK Win32IDE_MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    int Win32IDE_RunMessageLoop(Win32IDEState* state);
}