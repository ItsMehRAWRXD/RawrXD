#include <windows.h>
#include "LedgerViewer.h"
#include <string>

void PaintLedgerViewerWindow(HWND hwnd) {
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(hwnd, &ps);

    // Set background color
    HBRUSH hBrush = CreateSolidBrush(RGB(255, 255, 255));
    FillRect(hdc, &ps.rcPaint, hBrush);
    DeleteObject(hBrush);

    // Draw a simple text message
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, RGB(0, 0, 0));
    DrawText(hdc, L"Welcome to Ledger Viewer", -1, &ps.rcPaint, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    EndPaint(hwnd, &ps);
}
