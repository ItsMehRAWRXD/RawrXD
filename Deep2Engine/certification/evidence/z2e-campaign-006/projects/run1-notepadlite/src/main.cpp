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

    // Register window class
    if (!RegisterWindowClass(hInstance)) {
        MessageBoxW(nullptr, L"Failed to register window class", L"Error", MB_ICONERROR | MB_OK);
        return 1;
    }

    // Create main window
    hwnd = CreateMainWindow(hInstance, nCmdShow);
    if (!hwnd) {
        MessageBoxW(nullptr, L"Failed to create main window", L"Error", MB_ICONERROR | MB_OK);
        return 1;
    }

    // Show and update window
    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    // Message loop
    MSG msg;
    while (GetMessage(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return static_cast<int>(msg.wParam);
}
