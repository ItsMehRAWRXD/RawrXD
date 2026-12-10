#include <windows.h>
#include "DrawText.h"

void DrawText(HDC hdc) {
    HFONT hFont = CreateFontW(24, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH | FF_DONTCARE,
        L"Arial");

    HFONT hOldFont = (HFONT)SelectObject(hdc, hFont);

    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, RGB(0, 0, 255));

    RECT rect = { 0, 0, 800, 600 };
    DrawTextW(hdc, L"NotepadLite ready", -1, &rect);

    SelectObject(hdc, hOldFont);
    DeleteObject(hFont);
}
