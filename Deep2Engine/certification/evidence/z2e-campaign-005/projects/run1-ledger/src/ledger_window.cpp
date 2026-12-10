#include <windows.h>
#include "ledger_window.h"
#include <vector>
#include <string>

HWND CreateLedgerWindow(HINSTANCE hInstance, int nCmdShow) {
    HWND hwnd = CreateWindowExW(
        0,
        LEDGER_VIEWER_WINDOW_CLASS,
        L"Ledger Viewer",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT,
        800, 600,
        NULL,
        NULL,
        hInstance,
        NULL
    );

    if (!hwnd) {
        MessageBoxW(NULL, L"Failed to create window", L"Error", MB_OK | MB_ICONERROR);
        return NULL;
    }

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);
    return hwnd;
}

void PaintLedgerWindow(HWND hwnd) {
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(hwnd, &ps);

    // Simple text drawing
    TextOut(hdc, 10, 10, L"Ledger Viewer", 13);

    EndPaint(hwnd, &ps);
}

void HandleWindowMessages(HWND hwnd) {
    // Handle any additional messages here
}
