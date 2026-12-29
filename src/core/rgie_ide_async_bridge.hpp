#pragma once
#include <cstdint>
#include <string>
#include <windows.h>

// Canonical WM_APP message IDs from the shared IDE command header.
// Do NOT redefine here; Win32IDE_Commands.h is the single source of truth.
#include "../win32app/Win32IDE_Commands.h"

struct RgieCognitiveAsyncResult {
    uint32_t commandId;
    int statusCode;
    std::string outputUtf8;
};

// Launches RgieNativeHost cognitive execution on a detached Win32 worker thread;
// posts RgieCognitiveAsyncResult* via PostMessageW(hwndTarget, WM_APP_RGIE_COGNITIVE_DONE, commandId, (LPARAM)result).
extern "C" bool DispatchRgieCognitiveAsync(HWND hwndTarget, uint32_t commandId, const std::string& inputUtf8);