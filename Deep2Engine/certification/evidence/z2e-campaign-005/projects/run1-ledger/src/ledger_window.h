#pragma once

#include <windows.h>
#include <vector>
#include <string>

// Window class name
#define LEDGER_VIEWER_WINDOW_CLASS L"LedgerViewerWindow"

// Window procedure declaration
LRESULT CALLBACK LedgerViewerWindowProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam);

// Function to create the ledger window
HWND CreateLedgerWindow(HINSTANCE hInstance, int nCmdShow);

// Function to paint the ledger window
void PaintLedgerWindow(HWND hwnd);

// Function to handle window messages
void HandleWindowMessages(HWND hwnd);
