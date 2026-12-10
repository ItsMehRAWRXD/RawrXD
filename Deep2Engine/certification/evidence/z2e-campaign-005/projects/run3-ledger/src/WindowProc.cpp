#include <windows.h>

LRESULT CALLBACK WndProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
        case WM_CREATE: {
            HDC hdc = GetDC(hwnd);
            RECT rect = {0, 0, 100, 100};
            FillRect(hdc, &rect, (HBRUSH)(COLOR_WINDOW + 1));
            ReleaseDC(hwnd, hdc);
            break;
        }
        case WM_DESTROY: {
            PostQuitMessage(0);
            break;
        }
        default: {
            return DefWindowProcW(hwnd, message, wParam, lParam);
        }
    }
    return 0;
}
