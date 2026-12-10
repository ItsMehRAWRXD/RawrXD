#include <windows.h>
#include "WindowProc.h"
#include "Utils.h"

LRESULT CALLBACK WindowProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;

        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hwnd, &ps);
            // Custom painting code can be added here
            EndPaint(hwnd, &ps);
            return 0;
        }

        case WM_SIZE: {
            // Handle window resizing
            return 0;
        }

        case WM_COMMAND: {
            // Handle menu commands or button clicks
            return 0;
        }

        case WM_KEYDOWN: {
            // Handle keyboard input
            return 0;
        }

        default:
            return DefWindowProcW(hwnd, message, wParam, lParam);
    }
}
