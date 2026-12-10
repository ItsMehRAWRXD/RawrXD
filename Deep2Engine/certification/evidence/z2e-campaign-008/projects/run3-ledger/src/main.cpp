#include "LedgerViewer.h"
#include <windows.h>
#include <string>

// Global variables
HINSTANCE hInst = nullptr;

// Entry point
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow) {
    hInst = hInstance;
    InitializeWindow(hInstance, nCmdShow);
    HandleWindowMessages();
    return 0;
}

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

// Initialize window
void InitializeWindow(HINSTANCE hInstance, int nCmdShow) {
    RegisterWindowClass(hInstance);
    CreateMainWindow(hInstance, nCmdShow);
}

// Register window class
void RegisterWindowClass(HINSTANCE hInstance) {
    WNDCLASSEXW wcex = { sizeof(WNDCLASSEXW) };
    wcex.style = CS_HREDRAW | CS_VREDRAW;
    wcex.lpfnWndProc = WndProc;
    wcex.hInstance = hInstance;
    wcex.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wcex.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wcex.lpszClassName = LEDGER_VIEWER_WINDOW_CLASS;
    RegisterClassExW(&wcex);
}

// Create main window
void CreateMainWindow(HINSTANCE hInstance, int nCmdShow) {
    HWND hwnd = CreateWindowExW(
        0,
        LEDGER_VIEWER_WINDOW_CLASS,
        L"Ledger Viewer",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 800, 600,
        nullptr, nullptr, hInstance, nullptr
    );
    if (!hwnd) {
        MessageBoxW(nullptr, L"Failed to create window", L"Error", MB_ICONERROR | MB_OK);
        return;
    }
    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);
}

// Handle window messages
void HandleWindowMessages() {
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}
