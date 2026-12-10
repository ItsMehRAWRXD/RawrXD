#pragma once

#define LEDGERVIEWERWINDOW_API __declspec(dllexport)

#include <windows.h>

class LEDGERVIEWERWINDOW_API LedgerViewerWindow {
public:
    static LRESULT CALLBACK WndProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam);
};

#define LEDGERVIEWERWINDOW_WNDCLASS_NAME L"LedgerViewerWindow"
#define LEDGERVIEWERWINDOW_WNDCLASS_EXSTYLE WS_OVERLAPPEDWINDOW | WS_SYSMENU
#define LEDGERVIEWERWINDOW_WNDCLASS_STYLE CS_HREDRAW | CS_VREDRAW

LRESULT CALLBACK LedgerViewerWindowProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam);
HINSTANCE hInstance;
