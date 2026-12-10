#include <windows.h>
#include "LedgerViewerWindow.h"

// Window class name
#define LEDGERVIEWERWINDOW_WNDCLASS_NAME L"LedgerViewerWindow"

// Window class styles and extended styles
#define LEDGERVIEWERWINDOW_WNDCLASS_EXSTYLE WS_OVERLAPPEDWINDOW | WS_SYSMENU
#define LEDGERVIEWERWINDOW_WNDCLASS_STYLE CS_HREDRAW | CS_VREDRAW

// Window procedure
LRESULT CALLBACK WndProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    return LedgerViewerWindow::WndProc(hwnd, message, wParam, lParam);
}

// Entry point
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow) {
    // Register the window class
    WNDCLASSEX wc = { 0 };
    wc.cbSize = sizeof(WNDCLASSEX);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = LEDGERVIEWERWINDOW_WNDCLASS_NAME;
    wc.style = LEDGERVIEWERWINDOW_WNDCLASS_EXSTYLE;
    RegisterClassEx(&wc);

    // Create the window
    HWND hwnd = CreateWindowExW(LEDGERVIEWERWINDOW_WNDCLASS_EXSTYLE,
                                LEDGERVIEWERWINDOW_WNDCLASS_NAME,
                                L"Ledger Viewer",
                                WS_OVERLAPPEDWINDOW,
                                CW_USEDEFAULT, CW_USEDEFAULT, 640, 480,
                                NULL, NULL, hInstance, NULL);

    if (hwnd == NULL) {
        return 0;
    }

    // Show and update the window
    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    // Message loop
    MSG msg = { 0 };
    while (GetMessage(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return (int)msg.wParam;
}
