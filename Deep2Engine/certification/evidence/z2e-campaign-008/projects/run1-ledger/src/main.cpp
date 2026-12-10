#include <windows.h>
#include "LedgerViewer.h"

// Global variable for the window class
WNDCLASSW wc = { 0 };

// Window procedure implementation
LRESULT CALLBACK WndProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(hwnd, message, wParam, lParam);
    }
}

// Entry point of the application
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow) {
    // Register the window class
    RegisterWindowClass(hInstance);

    // Create and show the window
    InitializeWindow(hInstance, nCmdShow);

    // Message loop
    MSG msg = { 0 };
    while (GetMessage(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return (int)msg.wParam;
}

// Registers the window class
void RegisterWindowClass(HINSTANCE hInstance) {
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = LEDGER_VIEWER_WINDOW_CLASS;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);

    if (!RegisterClassW(&wc)) {
        MessageBoxW(NULL, L"Failed to register window class.", L"Error", MB_OK | MB_ICONERROR);
        exit(1);
    }
}

// Initializes the window and creates the main window
void InitializeWindow(HINSTANCE hInstance, int nCmdShow) {
    HWND hwnd = CreateWindowW(
        LEDGER_VIEWER_WINDOW_CLASS,
        L"Ledger Viewer",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 800, 600,
        NULL, NULL, hInstance, NULL
    );

    if (!hwnd) {
        MessageBoxW(NULL, L"Failed to create window.", L"Error", MB_OK | MB_ICONERROR);
        exit(1);
    }

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);
}
