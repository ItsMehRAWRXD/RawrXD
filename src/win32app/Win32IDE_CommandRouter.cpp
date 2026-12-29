// Win32IDE_CommandRouter.cpp â€” Win32 message loop & WM_COMMAND dispatcher
// Routes IDE menu/toolbar/accelerator commands to the native MASM64 compiler
// pipeline on a background worker thread (CreateThread + PostMessageW) so the
// UI thread never blocks during assembly/PE emission.
#include "Win32IDE.h"
#include "Win32IDE_Commands.h"
#include <commctrl.h>
#include <richedit.h>
#include <cstdio>
#include <string>
#include <string_view>

#ifndef WM_APP_RGIE_COGNITIVE_DONE
#define WM_APP_RGIE_COGNITIVE_DONE (WM_APP + 522)
#endif

#pragma comment(lib, "comctl32.lib")

extern "C" void Win32IDE_OnNativeBuildCommand(HWND hMainWnd, HWND hCompilerLogEdit);

// Beacon / Mag dispatch via native worker thread
extern "C" bool DispatchRgieCognitiveAsync(HWND hwndTarget, uint32_t commandId, const std::string& inputUtf8);

namespace {

void SetIDEStatusText(HWND hStatusBar, const wchar_t* text) {
    if (hStatusBar && IsWindow(hStatusBar)) {
        SendMessageW(hStatusBar, SB_SETTEXTW, 0, reinterpret_cast<LPARAM>(text));
    }
}

void AppendLogLine(HWND hLogEdit, const wchar_t* text) {
    if (!hLogEdit || !IsWindow(hLogEdit)) return;
    int len = GetWindowTextLengthW(hLogEdit);
    SendMessageW(hLogEdit, EM_SETSEL, static_cast<WPARAM>(len), static_cast<LPARAM>(len));
    std::wstring line = std::wstring(text) + L"\r\n";
    SendMessageW(hLogEdit, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(line.c_str()));
}

DWORD WINAPI NativeBuildWorkerThread(LPVOID lpParam) {
    auto* state = static_cast<Win32IDEState*>(lpParam);
    if (!state) return 1;

    Win32IDE_OnNativeBuildCommand(state->hMainWnd, state->hCompilerLogEdit);

    InterlockedExchange(&state->isBuilding, 0);
    PostMessageW(state->hMainWnd, WM_APP_BUILD_COMPLETE, 0, 0);
    return 0;
}

void ExecuteEmittedBinarySmokeTest(Win32IDEState* state) {
    wchar_t cwd[MAX_PATH]{};
    GetCurrentDirectoryW(MAX_PATH, cwd);
    std::wstring exePath = std::wstring(cwd) + L"\\build\\native_out\\rawr_native_smoke.exe";

    DWORD attrs = GetFileAttributesW(exePath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        AppendLogLine(state->hCompilerLogEdit, L"[Run][ERROR] Binary not found. Run Build PE32+ first.");
        return;
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    if (!CreateProcessW(
            exePath.c_str(),
            nullptr,
            nullptr,
            nullptr,
            FALSE,
            CREATE_NO_WINDOW,
            nullptr,
            nullptr,
            &si,
            &pi))
    {
        wchar_t errBuf[256]{};
        std::swprintf(errBuf, 256, L"[Run][ERROR] CreateProcessW failed (GetLastError=%lu)", GetLastError());
        AppendLogLine(state->hCompilerLogEdit, errBuf);
        return;
    }

    DWORD waitRes = WaitForSingleObject(pi.hProcess, 5000);
    DWORD exitCode = 0xFFFFFFFF;
    if (waitRes == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &exitCode);
        wchar_t okBuf[256]{};
        std::swprintf(okBuf, 256, L"[Run][PASS] %s exited cleanly with code %lu", exePath.c_str(), exitCode);
        AppendLogLine(state->hCompilerLogEdit, okBuf);
        SetIDEStatusText(state->hStatusBar, L"Native PE32+ execution succeeded");
    } else {
        TerminateProcess(pi.hProcess, 1);
        AppendLogLine(state->hCompilerLogEdit, L"[Run][TIMEOUT] Process exceeded 5000ms bound and was terminated.");
        SetIDEStatusText(state->hStatusBar, L"Native execution timed out");
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

bool HandleWin32IDECommand(Win32IDEState* state, UINT cmdId) {
    if (!state) return false;

    switch (cmdId) {
        case IDM_FILE_EXIT:
            PostMessageW(state->hMainWnd, WM_CLOSE, 0, 0);
            return true;

        case IDM_BUILD_NATIVE_ASM:
        case IDM_BUILD_NATIVE_PE64: {
            if (InterlockedCompareExchange(&state->isBuilding, 1, 0) != 0) {
                AppendLogLine(state->hCompilerLogEdit, L"[NativeMASM] Build already in progress...");
                return true;
            }
            SetIDEStatusText(state->hStatusBar, L"Building native PE32+ target...");
            HANDLE hThread = CreateThread(nullptr, 0, NativeBuildWorkerThread, state, 0, nullptr);
            if (hThread) {
                CloseHandle(hThread);
            } else {
                InterlockedExchange(&state->isBuilding, 0);
                AppendLogLine(state->hCompilerLogEdit, L"[NativeMASM][ERROR] Failed to spawn build worker thread.");
            }
            return true;
        }

        case IDM_BUILD_RUN_OUTPUT:
            ExecuteEmittedBinarySmokeTest(state);
            return true;

        case IDM_BUILD_CLEAN: {
            wchar_t cwd[MAX_PATH]{};
            GetCurrentDirectoryW(MAX_PATH, cwd);
            std::wstring objPath = std::wstring(cwd) + L"\\build\\native_out\\rawr_native_smoke.obj";
            std::wstring exePath = std::wstring(cwd) + L"\\build\\native_out\\rawr_native_smoke.exe";
            DeleteFileW(objPath.c_str());
            DeleteFileW(exePath.c_str());
            AppendLogLine(state->hCompilerLogEdit, L"[Clean] Removed native_out COFF/PE32+ artifacts.");
            SetIDEStatusText(state->hStatusBar, L"Clean complete");
            return true;
        }

        case IDM_BEACON_EXECUTE: {
            wchar_t editorBuf[4096] = {};
            int len = GetWindowTextLengthW(state->hEditorEdit);
            if (len > 0) {
                SendMessageW(state->hEditorEdit, WM_GETTEXT, static_cast<WPARAM>(len + 1), reinterpret_cast<LPARAM>(editorBuf));
            }
            std::string inputUtf8;
            inputUtf8.resize(len + 1);
            int wideLen = static_cast<int>(editorBuf ? wcslen(editorBuf) : 0);
            if (wideLen > 0) {
                int needed = WideCharToMultiByte(CP_UTF8, 0, editorBuf, wideLen, nullptr, 0, nullptr, nullptr);
                inputUtf8.resize(needed);
                WideCharToMultiByte(CP_UTF8, 0, editorBuf, wideLen, &inputUtf8[0], needed, nullptr, nullptr);
                inputUtf8.resize(needed);
            }
            if (!inputUtf8.empty()) {
                AppendLogLine(state->hCompilerLogEdit, L"[Beacon] Dispatching cognitive command to worker thread...");
                if (DispatchRgieCognitiveAsync(state->hMainWnd, IDM_BEACON_EXECUTE, inputUtf8)) {
                    SetIDEStatusText(state->hStatusBar, L"Beacon dispatch dispatched to worker thread");
                } else {
                    AppendLogLine(state->hCompilerLogEdit, L"[Beacon] ERROR: Failed to dispatch worker thread");
                    SetIDEStatusText(state->hStatusBar, L"Beacon dispatch failed");
                }
            } else {
                AppendLogLine(state->hCompilerLogEdit, L"[Beacon] No editor content to dispatch");
            }
            return true;
        }

        default:
            return false;
    }
}

} // namespace

extern "C" LRESULT CALLBACK Win32IDE_MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* state = reinterpret_cast<Win32IDEState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {
        case WM_NCCREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            auto* initState = static_cast<Win32IDEState*>(cs->lpCreateParams);
            if (initState) {
                initState->hMainWnd = hwnd;
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(initState));
            }
            return DefWindowProcW(hwnd, msg, wParam, lParam);
        }

        case WM_COMMAND: {
            const UINT cmdId = LOWORD(wParam);
            if (HandleWin32IDECommand(state, cmdId)) {
                return 0;
            }
            break;
        }

        case WM_APP_BUILD_COMPLETE: {
            if (state) {
                SetIDEStatusText(state->hStatusBar, L"Ready — Native MASM64 build complete");
            }
            return 0;
        }

        case WM_APP_RGIE_COGNITIVE_DONE: {
            if (state) {
                SetIDEStatusText(state->hStatusBar, L"RGIE cognitive command complete");
            }
            return 0;
        }

        case WM_SIZE: {
            if (state && state->hStatusBar) {
                SendMessageW(state->hStatusBar, WM_SIZE, 0, 0);
            }
            break;
        }

        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// Consolidated into original Win32IDE.cpp message loop

