#include <windows.h>
#include "LedgerViewer.h"
#include <string>

void PaintLedgerViewerWindow(HWND hwnd) {
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(hwnd, &ps);

    // Set text color to black
    SetTextColor(hdc, RGB(0, 0, 0));

    // Set background color to white
    SetBkColor(hdc, RGB(255, 255, 255));

    // Draw the window title
    DrawText(hdc, L"Ledger Viewer", -1, &ps.rcPaint, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    // Draw a simple line to indicate the header
    MoveToEx(hdc, 0, 30, nullptr);
    LineTo(hdc, 780, 30);

    // Draw a simple line to indicate the footer
    MoveToEx(hdc, 0, 570, nullptr);
    LineTo(hdc, 780, 570);

    // Draw some sample text
    DrawText(hdc, L"Sample Ledger Data", -1, &ps.rcPaint, DT_LEFT | DT_TOP | DT_SINGLELINE);
    DrawText(hdc, L"------------------------", -1, &ps.rcPaint, DT_LEFT | DT_TOP | DT_SINGLELINE);
    DrawText(hdc, L"Account: 123456", -1, &ps.rcPaint, DT_LEFT | DT_TOP | DT_SINGLELINE);
    DrawText(hdc, L"Date: 2023-10-01", -1, &ps.rcPaint, DT_LEFT | DT_TOP | DT_SINGLELINE);
    DrawText(hdc, L"Amount: $100.00", -1, &ps.rcPaint, DT_LEFT | DT_TOP | DT_SINGLELINE);

    EndPaint(hwnd, &ps);
}
