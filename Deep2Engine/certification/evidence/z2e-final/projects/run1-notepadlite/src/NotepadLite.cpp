#include "NotepadLite.h"
#include <windows.h>

void HandleWindowMessages() {
    // This function is not used in this implementation
}

void InitializeWindow(HINSTANCE hInstance, int nCmdShow) {
    // Set window style
    DWORD dwExStyle = WS_EX_APPWINDOW;
    DWORD dwStyle = WS_OVERLAPPEDWINDOW;

    // Calculate window size
    int width = 800;
    int height = 600;

    // Create window
    hwnd = CreateWindowExW(
        dwExStyle,
        NOTEPADLITE_WINDOW_CLASS,
        L"NotepadLite",
        dwStyle,
        CW_USEDEFAULT, CW_USEDEFAULT,
        width, height,
        nullptr, nullptr,
        hInstance, nullptr
    );

    if (!hwnd) {
        // Handle error
        return;
    }

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);
}

void RegisterWindowClass(HINSTANCE hInstance) {
    WNDCLASSEXW wcex = { sizeof(WNDCLASSEXW) };
    wcex.style = CS_HREDRAW | CS_VREDRAW;
    wcex.lpfnWndProc = WndProc;
    wcex.hInstance = hInstance;
    wcex.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wcex.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wcex.lpszClassName = NOTEPADLITE_WINDOW_CLASS;

    if (!RegisterClassExW(&wcex)) {
        // Handle error
    }
}

void CreateMainWindow(HINSTANCE hInstance) {
    InitializeWindow(hInstance, SW_SHOWDEFAULT);
}
