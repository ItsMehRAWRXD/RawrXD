#include "CallStackIntegration.hpp"
#include "CallStackPanel.h"
#include "../debug/DapService.hpp"

namespace RawrXD {
namespace UI {
namespace {
HWND g_hwnd = nullptr;
CallStackPanel* g_panel = nullptr;
bool g_registered = false;
} // namespace

bool Initialize(HWND hwnd, CallStackPanel* panel) {
    g_hwnd = hwnd;
    g_panel = panel;
    return hwnd != nullptr && panel != nullptr;
}

void RegisterWithDapService() {
    if (g_registered) return;
    g_registered = true;
    Debug::DapService::instance().setCallbacks({});
}

bool IsInitialized() { return g_hwnd != nullptr; }

void UnregisterFromDapService() { g_registered = false; }
void Shutdown() { g_hwnd = nullptr; g_panel = nullptr; g_registered = false; }

bool HandleDapMessages(HWND, UINT, WPARAM, LPARAM) { return false; }

} // namespace UI
} // namespace RawrXD