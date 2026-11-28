#pragma once

#include <windows.h>
#include "CallStackPanel.h"

namespace RawrXD {
namespace UI {

bool Initialize(HWND hwnd, CallStackPanel* panel);
void RegisterWithDapService();
void UnregisterFromDapService();
void Shutdown();
bool HandleDapMessages(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);

} // namespace UI
} // namespace RawrXD