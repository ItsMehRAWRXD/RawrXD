#pragma once
// One table drives the Debug menu, the command registry, the command palette
// and the keyboard shortcuts of the source-level debugger.
#include <windows.h>
#include "Win32IDE_CommandIDs.h"

namespace rawrxd::sourcedebug {

struct Command {
    int id;
    const char* name;
    const char* menu;
    const char* shortcut;
    const char* canonical;
    WORD key;
    bool shift;
    bool sessionOnly;  // the shortcut applies only during a debug session
    bool separator;
};

inline constexpr Command kCommands[] = {
    {IDM_SRCDBG_START, "Debug: Start or Continue", "&Start or Continue\tF5", "F5", "debug.start", VK_F5, false, false, false},
    {IDM_SRCDBG_STOP, "Debug: Stop Debugging", "S&top Debugging\tShift+F5", "Shift+F5", "debug.stop", VK_F5, true, false, false},
    {IDM_SRCDBG_PAUSE, "Debug: Pause", "&Pause", "", "debug.pause", 0, false, false, false},
    {IDM_SRCDBG_TARGET, "Debug: Choose Executable", "Choose &Executable...", "", "debug.chooseExecutable", 0, false, false, false},
    {IDM_SRCDBG_OVER, "Debug: Step Over", "Step &Over\tF10", "F10", "debug.stepOver", VK_F10, false, true, true},
    {IDM_SRCDBG_INTO, "Debug: Step Into", "Step &Into\tF11", "F11", "debug.stepInto", VK_F11, false, true, false},
    {IDM_SRCDBG_OUT, "Debug: Step Out", "Step O&ut\tShift+F11", "Shift+F11", "debug.stepOut", VK_F11, true, true, false},
    {IDM_SRCDBG_TOGGLE, "Debug: Toggle Breakpoint", "Toggle &Breakpoint\tF9", "F9", "debug.toggleBreakpoint", VK_F9, false, false, true},
    {IDM_SRCDBG_LIST, "Debug: Show Breakpoints", "Show Brea&kpoints", "", "debug.showBreakpoints", 0, false, false, false},
    {IDM_SRCDBG_CLEAR, "Debug: Clear Breakpoints", "C&lear Breakpoints", "", "debug.clearBreakpoints", 0, false, false, false},
    {IDM_SRCDBG_STACK, "Debug: Show Call Stack", "Show &Call Stack", "", "debug.showCallStack", 0, false, false, true},
    {IDM_SRCDBG_LOCALS, "Debug: Show Variables", "Show &Variables", "", "debug.showVariables", 0, false, false, false},
    {IDM_SRCDBG_WATCH, "Debug: Add Watch", "Add &Watch...", "", "debug.addWatch", 0, false, false, false},
    {IDM_SRCDBG_UNWATCH, "Debug: Clear Watches", "Clear Watc&hes", "", "debug.clearWatches", 0, false, false, false},
    {IDM_SRCDBG_REGS, "Debug: Show Registers", "Show &Registers", "", "debug.showRegisters", 0, false, false, false},
    {IDM_SRCDBG_MEMORY, "Debug: Inspect Memory", "Inspect &Memory...", "", "debug.inspectMemory", 0, false, false, false},
};

inline bool isCommand(int id) { return id >= IDM_SRCDBG_START && id <= IDM_SRCDBG_MEMORY; }

inline void appendMenu(HMENU bar) {
    HMENU menu = CreatePopupMenu();
    for (const auto& c : kCommands) {
        if (c.separator) AppendMenuA(menu, MF_SEPARATOR, 0, nullptr);
        AppendMenuA(menu, MF_STRING, static_cast<UINT_PTR>(c.id), c.menu);
    }
    AppendMenuA(bar, MF_POPUP, reinterpret_cast<UINT_PTR>(menu), "&Debug");
}

// Defined in Win32IDE_SourceDebug.cpp.
bool active();
void shutdown();

// Command bound to a key message, or 0.
inline int shortcut(HWND main, const MSG& msg) {
    if ((msg.message != WM_KEYDOWN && msg.message != WM_SYSKEYDOWN) || msg.wParam < VK_F5 || msg.wParam > VK_F11) return 0;
    if (msg.hwnd != main && !IsChild(main, msg.hwnd)) return 0;
    if ((GetKeyState(VK_CONTROL) & 0x8000) || (GetKeyState(VK_MENU) & 0x8000)) return 0;
    const bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
    for (const auto& c : kCommands)
        if (c.key && c.key == msg.wParam && c.shift == shift) return c.sessionOnly && !active() ? 0 : c.id;
    return 0;
}

}  // namespace rawrxd::sourcedebug
