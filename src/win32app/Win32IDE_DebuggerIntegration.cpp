#include "Win32IDE_DebuggerIntegration.hpp"

namespace RawrXD {
HWND Win32IDE_DebuggerIntegration::s_hwndMain = nullptr;
UI::CallStackPanel* Win32IDE_DebuggerIntegration::s_callStackPanel = nullptr;
bool Win32IDE_DebuggerIntegration::s_initialized = false;

bool Win32IDE_DebuggerIntegration::Initialize(HWND hwndMain, UI::CallStackPanel* panel) {
    if (!hwndMain || !panel) return false;
    s_hwndMain = hwndMain; s_callStackPanel = panel;
    s_initialized = UI::CallStackIntegration::Initialize(hwndMain, panel);
    if (s_initialized) UI::CallStackIntegration::RegisterWithDapService();
    return s_initialized;
}
void Win32IDE_DebuggerIntegration::Shutdown() {
    if (s_initialized) { UI::CallStackIntegration::UnregisterFromDapService(); UI::CallStackIntegration::Shutdown(); }
    s_initialized=false; s_hwndMain=nullptr; s_callStackPanel=nullptr;
}
bool Win32IDE_DebuggerIntegration::HandleMessages(HWND hwnd, UINT msg, WPARAM w, LPARAM l) {
    return s_initialized && UI::HandleDapMessages(hwnd,msg,w,l);
}
bool Win32IDE_DebuggerIntegration::StartDebugging(const std::string& program,const std::string& workingDir,bool stopOnEntry) {
    if (!s_initialized || program.empty()) return false;
    Debug::LaunchConfig c{}; c.program=program; c.workingDir=workingDir; c.workingDirectory=workingDir; c.stopOnEntry=stopOnEntry;
    auto& d=Debug::DapService::instance(); return d.initialize(c) && d.launch();
}
void Win32IDE_DebuggerIntegration::StopDebugging(){ Debug::DapService::instance().stop(); }
void Win32IDE_DebuggerIntegration::Continue(){ Debug::DapService::instance().continueExecution(); }
void Win32IDE_DebuggerIntegration::StepOver(){ Debug::DapService::instance().stepOver(); }
void Win32IDE_DebuggerIntegration::StepInto(){ Debug::DapService::instance().stepInto(); }
void Win32IDE_DebuggerIntegration::StepOut(){ Debug::DapService::instance().stepOut(); }
void Win32IDE_DebuggerIntegration::Pause(){ Debug::DapService::instance().pause(); }
void Win32IDE_DebuggerIntegration::SetBreakpoint(const std::string& f,uint32_t l){ Debug::DapService::instance().setBreakpoint(f,l); }
bool Win32IDE_DebuggerIntegration::IsDebugging(){ auto s=Debug::DapService::instance().state(); return s==Debug::DapState::Running||s==Debug::DapState::Paused||s==Debug::DapState::Stopped; }
Debug::DapState Win32IDE_DebuggerIntegration::GetState(){ return Debug::DapService::instance().state(); }
void Win32IDE_DebuggerIntegration::ShowError(HWND hwnd,const std::string& e){ MessageBoxA(hwnd,e.c_str(),"RawrXD Debugger",MB_OK|MB_ICONERROR); }
} // namespace RawrXD
