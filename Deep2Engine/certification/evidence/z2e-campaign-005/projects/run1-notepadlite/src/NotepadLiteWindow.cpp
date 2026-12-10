#include <windows.h>
#include "NotepadLiteWindow.h"

NotepadLiteWindow::NotepadLiteWindow(HINSTANCE hInstance) : hInstance(hInstance), hwnd(nullptr) {}

NotepadLiteWindow::~NotepadLiteWindow() {
    if (hwnd) {
        DestroyWindow(hwnd);
    }
}

BOOL NotepadLiteWindow::Initialize() {
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = L"NotepadLiteWindow";

    if (!RegisterClassW(&wc)) {
        return FALSE;
    }

    hwnd = CreateWindowExW(
        0,
        L"NotepadLiteWindow",
        L"NotepadLite",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 800, 600,
        nullptr,
        nullptr,
        hInstance,
        nullptr
    );

    if (!hwnd) {
        return FALSE;
    }

    SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LPARAM>(this));
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);

    return TRUE;
}

LRESULT NotepadLiteWindow::HandleMessage(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(hwnd, message, wParam, lParam);
    }
}
