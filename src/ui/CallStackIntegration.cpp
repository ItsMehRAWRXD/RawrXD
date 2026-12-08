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
    Debug::DapService::Callbacks cb{};
    cb.onStateChanged = [](Debug::DapState, Debug::DapState) { if (g_hwnd) PostMessageW(g_hwnd, WM_APP + 620, 0, 0); };
    cb.onStopped = [](const std::string&, uint32_t, const std::string&) { if (g_panel) { g_panel->SetCurrentFrame(0); g_panel->Invalidate(); } if (g_hwnd) PostMessageW(g_hwnd, WM_APP + 620, 0, 0); };
    cb.onTerminated = [] { if (g_panel) { g_panel->ClearCallStack(); g_panel->Invalidate(); } if (g_hwnd) PostMessageW(g_hwnd, WM_APP + 620, 0, 0); };
    Debug::DapService::instance().setCallbacks(cb);
    g_registered = true;
}

bool IsInitialized() { return g_hwnd != nullptr; }

void UnregisterFromDapService() { if (g_registered) Debug::DapService::instance().setCallbacks({}); g_registered = false; }
void Shutdown() { UnregisterFromDapService(); g_hwnd = nullptr; g_panel = nullptr; }

bool HandleDapMessages(HWND hwnd, UINT msg, WPARAM, LPARAM) { if (!g_registered || hwnd != g_hwnd || msg != WM_APP + 620) return false; if (g_panel) g_panel->Invalidate(); return true; }

} // namespace UI
} // namespace RawrXD