#include <windows.h>
#include "NotepadLite.h"

// Global variables
HINSTANCE hInst = nullptr;
HWND hwnd = nullptr;

// Window procedure implementation
LRESULT CALLBACK WndProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;

        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hwnd, &ps);
            EndPaint(hwnd, &ps);
            return 0;
        }

        default:
            return DefWindowProcW(hwnd, message, wParam, lParam);
    }
}

// Entry point
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow) {
    hInst = hInstance;

    RegisterWindowClass(hInstance);
    InitializeWindow(hInstance, nCmdShow);
    CreateMainWindow(hInstance);

    MSG msg;
    while (GetMessage(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return (int)msg.wParam;
}

// Initialize window
void InitializeWindow(HINSTANCE hInstance, int nCmdShow) {
    // Set window style
    WNDCLASSEXW wcex = { sizeof(WNDCLASSEXW) };
    wcex.style = CS_HREDRAW | CS_VREDRAW;
    wcex.lpfnWndProc = WndProc;
    wcex.hInstance = hInstance;
    wcex.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wcex.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wcex.lpszClassName = NOTEPADLITE_WINDOW_CLASS;

    if (!RegisterClassExW(&wcex)) {
        MessageBoxW(nullptr, L"Failed to register window class.", L"Error", MB_OK | MB_ICONERROR);
        return;
    }

    // Create main window
    hwnd = CreateWindowExW(
        0,
        NOTEPADLITE_WINDOW_CLASS,
        L"NotepadLite",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 800, 600,
        nullptr, nullptr, hInstance, nullptr
    );

    if (!hwnd) {
        MessageBoxW(nullptr, L"Failed to create main window.", L"Error", MB_OK | MB_ICONERROR);
        return;
    }

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);
}

// Register window class
void RegisterWindowClass(HINSTANCE hInstance) {
    // Already registered in InitializeWindow
}

// Create main window
void CreateMainWindow(HINSTANCE hInstance) {
    // Already created in InitializeWindow
}

// Handle window messages
void HandleWindowMessages() {
    // Already handled in the message loop
}
