#include <windows.h>
#include "NotepadLiteWindow.h"

LRESULT CALLBACK WndProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    NotepadLiteWindow* window = reinterpret_cast<NotepadLiteWindow*>(GetWindowLongPtr(hwnd, GWLP_USERDATA));
    if (window) {
        return window->HandleMessage(hwnd, message, wParam, lParam);
    }
    return DefWindowProcW(hwnd, message, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow) {
    NotepadLiteWindow window(hInstance);
    if (!window.Initialize()) {
        return 1;
    }

    MSG msg = {0};
    while (GetMessage(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return static_cast<int>(msg.wParam);
}
