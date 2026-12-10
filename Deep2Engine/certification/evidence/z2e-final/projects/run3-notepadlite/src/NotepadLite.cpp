#include <windows.h>
#include "NotepadLite.h"

// Window painting logic
void PaintNotepadLiteWindow(HWND hwnd) {
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(hwnd, &ps);

    // Set text color to black
    SetTextColor(hdc, RGB(0, 0, 0));

    // Set background color to white
    SetBkColor(hdc, RGB(255, 255, 255));

    // Draw the window background
    RECT rect;
    GetClientRect(hwnd, &rect);
    FillRect(hdc, &rect, (HBRUSH)(COLOR_WINDOW + 1));

    // Draw the window title bar
    DrawText(hdc, NOTEPADLITE_WINDOW_CLASS, -1, &ps.rcPaint, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_NOPREFIX | DT_NOCLIP);

    EndPaint(hwnd, &ps);
}
