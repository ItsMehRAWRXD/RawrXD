#include <windows.h>
#include "NotepadLite.h"

// Global variables
HINSTANCE hInstance = nullptr;

// Entry point
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow) {
    // Initialize the window class
    InitializeWindowClass(hInstance);

    // Create the main window
    CreateMainWindow(hInstance, nCmdShow);

    // Process messages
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
