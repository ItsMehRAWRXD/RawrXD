#include <windows.h>
#include "NotepadLiteWindow.h"

// Window class name
#define WC_NOTEPADLITEWINDOW L"NotepadLiteWindow"
// Window title
#define WC_NOTEPADLITETITLE L"NotepadLite"

// Entry point of the program
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow) {
    // Register the window class
    WNDCLASSEX wc = { 0 };
    wc.cbSize = sizeof(WNDCLASSEX);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = WC_NOTEPADLITEWINDOW;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);

    if (!RegisterClassEx(&wc)) {
        MessageBox(NULL, L"Failed to register the window class", L"Error", MB_ICONERROR | MB_OK);
        return 1;
    }

    // Create the main window
    HWND hwnd = CreateWindowExW(0, WC_NOTEPADLITEWINDOW, WC_NOTEPADLITETITLE, 0, 0, 0, 800, 600, NULL, NULL, hInstance, NULL);
    if (hwnd == NULL) {
        MessageBox(NULL, L"Failed to create the main window", L"Error", MB_ICONERROR | MB_OK);
        return 1;
    }

    // Show the main window
    ShowWindow(hwnd, nCmdShow);

    // Run the message loop
    MSG msg = { };
    while (GetMessage(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return (int) msg.wParam;
}
