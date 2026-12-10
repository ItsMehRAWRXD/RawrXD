#include <windows.h>

void DrawLedger(HWND hwnd) {
    HDC hdc = GetDC(hwnd);
    RECT rect;
    GetClientRect(hwnd, &rect);

    HFONT hFont = CreateFont(
        24,                    // Height of the font
        0,                     // Width of the font
        0,                     // Escapement
        0,                     // Orientation
        FW_BOLD,               // Weight
        FALSE,                 // Italic
        FALSE,                 // Underline
        FALSE,                 // Strikeout
        ANSI_CHARSET,          // Character set
        OUT_DEFAULT_PRECIS,    // Output precision
        CLIP_DEFAULT_PRECIS,   // Clipping precision
        DEFAULT_QUALITY,       // Output quality
        DEFAULT_PITCH | FF_DONTCARE, // Pitch and family
        L"Arial"               // Font name
    );

    HGDIOBJ oldFont = SelectObject(hdc, hFont);

    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, RGB(0, 170, 0)); // Green text

    wchar_t text[] = L"Ledger ready";
    DrawText(hdc, text, -1, &rect, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    SelectObject(hdc, oldFont);
    DeleteObject(hFont);
    ReleaseDC(hwnd, hdc);
}
