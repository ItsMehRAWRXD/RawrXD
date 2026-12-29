#pragma once

#include <windows.h>
#include "CallStackPanel.h"

namespace RawrXD {
namespace UI {

bool Initialize(HWND hwnd, CallStackPanel* panel);
void RegisterWithDapService();
void UnregisterFromDapService();
void Shutdown();
bool IsInitialized();
bool HandleDapMessages(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);

class CallStackIntegration {
public:
    static bool Initialize(HWND hwnd, CallStackPanel* panel) { return RawrXD::UI::Initialize(hwnd, panel); }
    static bool IsInitialized() { return RawrXD::UI::IsInitialized(); }
    static void RegisterWithDapService() { RawrXD::UI::RegisterWithDapService(); }
    static void UnregisterFromDapService() { RawrXD::UI::UnregisterFromDapService(); }
    static void Shutdown() { RawrXD::UI::Shutdown(); }
};

} // namespace UI
} // namespace RawrXD