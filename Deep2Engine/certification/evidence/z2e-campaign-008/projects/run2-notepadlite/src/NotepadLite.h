#pragma once

#include <windows.h>

// Window class name
#define NOTEPADLITE_WINDOW_CLASS L"NotepadLiteWindow"

// Window procedure declaration
LRESULT CALLBACK WndProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam);

// Function prototypes
void InitializeWindow(HINSTANCE hInstance, int nCmdShow);
void RegisterWindowClass(HINSTANCE hInstance);
void CreateMainWindow(HINSTANCE hInstance);
void HandleWindowMessages();
