#include <windows.h>
#include "Utils.h"

void SetWindowPosCentered(HWND hwnd) {
    RECT screenRect;
    GetWindowRect(GetDesktopWindow(), &screenRect);
    int screenWidth = screenRect.right - screenRect.left;
    int screenHeight = screenRect.bottom - screenRect.top;

    int windowWidth = 800;
    int windowHeight = 600;

    int x = (screenWidth - windowWidth) / 2;
    int y = (screenHeight - windowHeight) / 2;

    SetWindowPos(hwnd, NULL, x, y, windowWidth, windowHeight, SWP_SHOWWINDOW);
}

void ShowErrorMessage(HWND hwnd, LPCWSTR message, LPCWSTR title) {
    MessageBoxW(hwnd, message, title, MB_OK | MB_ICONERROR);
}
