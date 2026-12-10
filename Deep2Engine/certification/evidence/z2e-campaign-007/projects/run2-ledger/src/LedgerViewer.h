#pragma once

#include <windows.h>
#include <string>

// Window class name
#define LEDGER_VIEWER_WINDOW_CLASS L"LedgerViewerWindow"

// Window procedure declaration
LRESULT CALLBACK WndProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam);

// Function declarations
void InitializeWindow(HINSTANCE hInstance, int nCmdShow);
void RegisterWindowClass(HINSTANCE hInstance);
void CreateMainWindow(HINSTANCE hInstance, int nCmdShow);
void HandleWindowMessages();
