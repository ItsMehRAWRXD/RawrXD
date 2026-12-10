#include <windows.h>
#include <string>
#include "LedgerViewer.h"

void PaintLedgerViewerWindow(HWND hwnd) {
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(hwnd, &ps);

    // Set text color to black
    SetTextColor(hdc, RGB(0, 0, 0));

    // Set background color to white
    SetBkColor(hdc, RGB(255, 255, 255));

    // Draw the window title
    DrawText(hdc, L"Ledger Viewer", -1, &ps.rcPaint, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    // Draw a simple ledger-like table
    RECT rect = ps.rcPaint;
    rect.top += 20;

    // Header row
    DrawText(hdc, L"Date", -1, &rect, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    rect.left += 100;
    DrawText(hdc, L"Description", -1, &rect, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    rect.left += 200;
    DrawText(hdc, L"Amount", -1, &rect, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    rect.left += 100;

    // Sample data row
    rect.top += 20;
    DrawText(hdc, L"2023-10-01", -1, &rect, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    rect.left += 100;
    DrawText(hdc, L"Salary", -1, &rect, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    rect.left += 200;
    DrawText(hdc, L"+$5000", -1, &rect, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    rect.left += 100;

    // Another sample data row
    rect.top += 20;
    DrawText(hdc, L"2023-10-05", -1, &rect, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    rect.left += 100;
    DrawText(hdc, L"Grocery", -1, &rect, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    rect.left += 200;
    DrawText(hdc, L"-$150", -1, &rect, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    rect.left += 100;

    EndPaint(hwnd, &ps);
}
