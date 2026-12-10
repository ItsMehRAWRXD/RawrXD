#pragma once

#include <windows.h>

// Window class name
#define NOTEPADLITE_WINDOW_CLASS L"NotepadLiteWindow"

// Window procedure declaration
LRESULT CALLBACK WndProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam);

// Function to initialize the window class
BOOL RegisterWindowClass(HINSTANCE hInstance);

// Function to create the main window
HWND CreateMainWindow(HINSTANCE hInstance, int nCmdShow);
