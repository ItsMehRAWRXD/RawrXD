#pragma once

#include <windows.h>

class NotepadLiteWindow {
public:
    NotepadLiteWindow(HINSTANCE hInstance);
    ~NotepadLiteWindow();

    BOOL Initialize();
    LRESULT HandleMessage(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam);

private:
    HINSTANCE hInstance;
    HWND hwnd;
};
