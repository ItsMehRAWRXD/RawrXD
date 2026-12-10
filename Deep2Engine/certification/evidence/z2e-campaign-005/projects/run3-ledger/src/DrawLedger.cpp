#include <windows.h>

void DrawLedger(HWND hwnd) {
    HDC hdc = GetDC(hwnd);
    RECT rect;
    GetClientRect(hwnd, &rect);

    HFONT hFont = CreateFont(
        24,                    // Height of font
        0,                     // Width of font
        0,                     // Escapement
        0,                     // Orientation
        FW_BOLD,               // Weight
        FALSE,                 // Italic
        FALSE,                 // Underline
        FALSE,                 // Strikeout
        ANSI_CHARSET,          // CharSet
        OUT_DEFAULT_PRECIS,    // OutputPrecision
        CLIP_DEFAULT_PRECIS,   // ClipPrecision
        DEFAULT_QUALITY,       // Quality
        DEFAULT_PITCH | FF_DONTCARE, // PitchAndFamily
        L"Arial"               // Font name
    );

    HGDIOBJ oldFont = SelectObject(hdc, hFont);

    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, RGB(0, 120, 0)); // Green text

    wchar_t text[] = L"Ledger ready";
    DrawText(hdc, text, -1, &rect, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    SelectObject(hdc, oldFont);
    DeleteObject(hFont);
    ReleaseDC(hwnd, hdc);
}
