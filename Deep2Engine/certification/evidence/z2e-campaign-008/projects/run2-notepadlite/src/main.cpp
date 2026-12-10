#include <windows.h>
#include "NotepadLite.h"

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
    CreateMainWindow(hInstance);
}

// Register window class
void RegisterWindowClass(HINSTANCE hInstance) {
    WNDCLASSEXW wcex = { sizeof(WNDCLASSEXW) };
    wcex.style = CS_HREDRAW | CS_VREDRAW;
    wcex.lpfnWndProc = WndProc;
    wcex.hInstance = hInstance;
    wcex.lpszClassName = NOTEPADLITE_WINDOW_CLASS;
    wcex.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wcex.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wcex.cbSize = sizeof(WNDCLASSEXW);

    if (!RegisterClassExW(&wcex)) {
        MessageBoxW(nullptr, L"Failed to register window class.", L"Error", MB_OK | MB_ICONERROR);
        exit(1);
    }
}

// Create main window
void CreateMainWindow(HINSTANCE hInstance) {
    HWND hwnd = CreateWindowExW(
        0,
        NOTEPADLITE_WINDOW_CLASS,
        L"NotepadLite",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 800, 600,
        nullptr,
        nullptr,
        hInstance,
        nullptr
    );

    if (!hwnd) {
        MessageBoxW(nullptr, L"Failed to create main window.", L"Error", MB_OK | MB_ICONERROR);
        exit(1);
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
