#include <windows.h>
#include "DrawLedger.h"

void DrawLedger(HDC hdc) {
    HFONT hFont = CreateFont(
        24,                    // Height of the font
        0,                     // Width of the font
        0,                     // Escapement
        0,                     // Orientation
        FW_NORMAL,             // Weight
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

    HFONT hOldFont = (HFONT)SelectObject(hdc, hFont);

    SetTextColor(hdc, RGB(0, 0, 0)); // Black text
    SetBkMode(hdc, TRANSPARENT);

    RECT rect;
    GetClientRect(GetWindowDC(hdc), &rect);
    DrawText(hdc, L"Ledger ready", -1, &rect, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    SelectObject(hdc, hOldFont);
    DeleteObject(hFont);
}
