// ============================================================================
// Win32IDE_SourceDebug.cpp - Source-level debugging in the IDE.
// ============================================================================
// Drives Win32NativeDebugBackend from the Debug menu and the Run and Debug
// sidebar. The backend reports from its event thread; results are shown on
// the UI thread in the editor and the Output panel.
//
// The executable comes from Debug > Choose Executable, RAWRXD_DEBUG_TARGET
// (with RAWRXD_DEBUG_ARGS), or an executable named after the open source file.
// RAWRXD_DEBUG_SOURCE_MAP=<recorded folder>|<actual folder> relocates sources.
// ============================================================================

#include "Win32IDE.h"
#include "Win32IDE_SourceDebugCommands.h"
#include "Win32NativeDebugBackend.h"
#include "DialogBoxWithInput.h"
#include "IDELogger.h"

#include <commctrl.h>
#include <richedit.h>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cwctype>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;
using rawrxd::NativeDebugFrame;
using rawrxd::NativeDebugSnapshot;
using rawrxd::NativeDebugState;
using rawrxd::NativeSourceBp;
using rawrxd::Win32NativeDebugBackend;

constexpr UINT MSG_WAKE = WM_APP + 1;
constexpr wchar_t HOST_CLASS[] = L"RawrXD.SourceDebugHost";
constexpr size_t MEMORY_BYTES = 128;

std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_ACP, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(n > 0 ? n : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_ACP, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string narrow(const std::wstring& s) {
    if (s.empty()) return {};
    const int n = WideCharToMultiByte(CP_ACP, 0, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    std::string out(n > 0 ? n : 0, '\0');
    if (n > 0) WideCharToMultiByte(CP_ACP, 0, s.data(), static_cast<int>(s.size()), out.data(), n, nullptr, nullptr);
    return out;
}

std::string trim(const std::string& s) {
    const size_t a = s.find_first_not_of(" \t\r\n");
    return a == std::string::npos ? std::string() : s.substr(a, s.find_last_not_of(" \t\r\n") - a + 1);
}

std::string env(const char* name) {
    char buf[4096]{};
    const DWORD n = GetEnvironmentVariableA(name, buf, sizeof buf);
    return n && n < sizeof buf ? std::string(buf, n) : std::string();
}

std::string fullPath(const std::string& p) {
    if (p.empty()) return p;
    char buf[4096]{};
    const DWORD n = GetFullPathNameA(p.c_str(), sizeof buf, buf, nullptr);
    return n && n < sizeof buf ? std::string(buf, n) : p;
}

bool samePath(const std::string& a, const std::string& b) {
    return !a.empty() && !b.empty() && _stricmp(fullPath(a).c_str(), fullPath(b).c_str()) == 0;
}

bool isFile(const std::string& p) {
    if (p.empty()) return false;
    const DWORD a = GetFileAttributesA(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

std::string leaf(const std::string& p) {
    const size_t s = p.find_last_of("\\/");
    return s == std::string::npos ? p : p.substr(s + 1);
}

std::string place(const std::string& file, uint32_t line) { return leaf(file) + ":" + std::to_string(line); }

std::string hex(uint64_t v, bool wide = false) {
    char b[32];
    std::snprintf(b, sizeof b, wide ? "0x%016llX" : "0x%llX", static_cast<unsigned long long>(v));
    return b;
}

std::string code32(DWORD c) {
    char b[16];
    std::snprintf(b, sizeof b, "0x%08lX", static_cast<unsigned long>(c));
    return b;
}

// ---- Editor text ----
std::wstring editorText(HWND editor, size_t& a, size_t& b) {
    std::wstring text;
    a = b = 0;
    if (!editor || !IsWindow(editor)) return text;
    GETTEXTLENGTHEX li{};
    li.flags = GTL_DEFAULT | GTL_NUMCHARS;
    li.codepage = 1200;
    const LRESULT n = SendMessageW(editor, EM_GETTEXTLENGTHEX, reinterpret_cast<WPARAM>(&li), 0);
    if (n <= 0) return text;
    text.assign(static_cast<size_t>(n) + 1, L'\0');
    GETTEXTEX gt{};
    gt.cb = static_cast<DWORD>(text.size() * sizeof(wchar_t));
    gt.flags = GT_DEFAULT;
    gt.codepage = 1200;
    const LRESULT got = SendMessageW(editor, EM_GETTEXTEX, reinterpret_cast<WPARAM>(&gt), reinterpret_cast<LPARAM>(text.data()));
    text.resize(got > 0 ? static_cast<size_t>(got) : 0);
    CHARRANGE cr{};
    SendMessageW(editor, EM_EXGETSEL, 0, reinterpret_cast<LPARAM>(&cr));
    a = (std::min)(static_cast<size_t>((std::max<LONG>)(cr.cpMin, 0)), text.size());
    b = (std::min)(static_cast<size_t>((std::max<LONG>)(cr.cpMax, 0)), text.size());
    return text;
}

size_t breakLength(const std::wstring& t, size_t at) {
    return t[at] == L'\r' && at + 1 < t.size() && t[at + 1] == L'\n' ? 2 : 1;
}

// Lines are counted by real line breaks so that wrapping does not shift them.
uint32_t caretLine(HWND editor) {
    size_t a, b;
    const std::wstring t = editorText(editor, a, b);
    uint32_t line = 1;
    for (size_t at = t.find_first_of(L"\r\n"); at != std::wstring::npos && at < a; at = t.find_first_of(L"\r\n", at + breakLength(t, at))) ++line;
    return line;
}

void selectLine(HWND editor, uint32_t line) {
    size_t a, b;
    const std::wstring t = editorText(editor, a, b);
    size_t at = 0;
    for (uint32_t i = 1; i < line; ++i) {
        at = t.find_first_of(L"\r\n", at);
        if (at == std::wstring::npos) return;
        at += breakLength(t, at);
    }
    size_t end = t.find_first_of(L"\r\n", at);
    if (end == std::wstring::npos) end = t.size();
    while (at < end && (t[at] == L' ' || t[at] == L'\t')) ++at;
    CHARRANGE cr{static_cast<LONG>(at), static_cast<LONG>(end)};
    SendMessageW(editor, EM_EXSETSEL, 0, reinterpret_cast<LPARAM>(&cr));
    SendMessageW(editor, EM_SCROLLCARET, 0, 0);
}

bool isIdent(wchar_t c) { return iswalnum(c) || c == L'_'; }

// A short selection or the identifier under the caret.
std::string expressionAtCaret(HWND editor) {
    size_t a, b;
    const std::wstring t = editorText(editor, a, b);
    if (b > a) {
        const std::wstring s = t.substr(a, b - a);
        return s.size() <= 120 && s.find_first_of(L"\r\n;{}") == std::wstring::npos ? trim(narrow(s)) : std::string();
    }
    while (a > 0 && isIdent(t[a - 1])) --a;
    while (b < t.size() && isIdent(t[b])) ++b;
    return narrow(t.substr(a, b - a));
}

bool prompt(HWND owner, const wchar_t* title, const wchar_t* label, std::string& value) {
    std::vector<wchar_t> buf(4096, L'\0');
    wcsncpy_s(buf.data(), buf.size(), widen(value).c_str(), _TRUNCATE);
    if (owner) SetActiveWindow(owner);
    if (!DialogBoxWithInput(title, label, buf.data(), static_cast<int>(buf.size()))) return false;
    value = trim(narrow(buf.data()));
    return !value.empty();
}

// Splits `"C:\my dir\app.exe" args` or `C:\app.exe args`.
void splitCommand(const std::string& cmd, std::string& exe, std::string& args) {
    exe.clear();
    args.clear();
    if (cmd.empty()) return;
    if (cmd[0] == '"') {
        const size_t q = cmd.find('"', 1);
        exe = cmd.substr(1, q == std::string::npos ? q : q - 1);
        if (q != std::string::npos) args = trim(cmd.substr(q + 1));
        return;
    }
    if (isFile(cmd)) { exe = cmd; return; }
    const size_t sp = cmd.find(' ');
    exe = cmd.substr(0, sp);
    if (sp != std::string::npos) args = trim(cmd.substr(sp + 1));
}

std::string guessTarget(const std::string& source, const std::string& root) {
    if (source.empty()) return {};
    const fs::path src(fullPath(source));
    const std::string name = src.stem().string() + ".exe";
    std::vector<fs::path> bases{src.parent_path()};
    if (!root.empty() && !samePath(root, src.parent_path().string())) bases.emplace_back(root);
    for (const auto& base : bases)
        for (const char* sub : {"", "Debug", "x64\\Debug", "build", "build\\Debug", "build\\bin", "build\\bin\\Debug", "bin", "bin\\Debug"}) {
            const std::string c = (base / sub / name).lexically_normal().string();
            if (isFile(c)) return c;
        }
    return {};
}

// ---- Session ----
struct Event {
    bool output = false;
    std::string text;
    NativeDebugSnapshot snap;
};

struct Host {
    HWND window = nullptr;
    std::unique_ptr<Win32NativeDebugBackend> dbg = std::make_unique<Win32NativeDebugBackend>();
    std::mutex lock;
    std::vector<Event> events;  // guarded by lock
    std::function<void(std::vector<Event>&)> deliver;
    bool live = false;  // a session the UI has not yet closed
    DWORD pid = 0;
    std::string exe, args, lastMemory;
    std::vector<std::string> watches;
};

Host& host() {
    static Host h;
    return h;
}

void post(Event e) {
    Host& h = host();
    {
        std::lock_guard<std::mutex> g(h.lock);
        if (e.output && h.events.size() > 2000) return;
        h.events.push_back(std::move(e));
    }
    PostMessageW(h.window, MSG_WAKE, 0, 0);
}

std::vector<Event> take() {
    Host& h = host();
    std::vector<Event> out;
    std::lock_guard<std::mutex> g(h.lock);
    out.swap(h.events);
    return out;
}

LRESULT CALLBACK hostProc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
    if (m != MSG_WAKE) return DefWindowProcW(w, m, wp, lp);
    auto events = take();
    auto deliver = host().deliver;
    if (!events.empty() && deliver) deliver(events);
    return 0;
}

bool ensureHost() {
    Host& h = host();
    if (h.window) return true;
    WNDCLASSW wc{};
    wc.lpfnWndProc = hostProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = HOST_CLASS;
    RegisterClassW(&wc);
    h.window = CreateWindowExW(0, HOST_CLASS, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, wc.hInstance, nullptr);
    if (!h.window) return false;
    h.dbg->setStateCallback([](const NativeDebugSnapshot& s) { Event e; e.snap = s; post(std::move(e)); });
    h.dbg->setOutputCallback([](const std::string& t) {
        static const std::string tag = "[debuggee] ";
        if (t.rfind(tag, 0) != 0) return;
        Event e;
        e.output = true;
        e.text = t.substr(tag.size());
        post(std::move(e));
    });
    h.exe = env("RAWRXD_DEBUG_TARGET");
    h.args = env("RAWRXD_DEBUG_ARGS");
    return true;
}

// The innermost frame whose source can be shown.
const NativeDebugFrame* sourceFrame(const NativeDebugSnapshot& s) {
    for (const auto& f : s.stack) if (f.line && isFile(f.file)) return &f;
    return nullptr;
}

std::string frameText(const NativeDebugFrame& f) {
    std::string t = f.symbol;
    if (f.line) t += " at " + place(f.file, f.line);
    else if (!f.module.empty()) t += " in " + f.module;
    return t;
}

std::string stackText(const NativeDebugSnapshot& s) {
    std::string out;
    for (size_t i = 0; i < s.stack.size(); ++i) out += "  #" + std::to_string(i) + " " + frameText(s.stack[i]) + "\r\n";
    return out;
}

std::string localsText(const NativeDebugSnapshot& s) {
    std::string out;
    for (const auto& v : s.variables) if (!v.first.empty() && v.first[0] != '$') out += "  " + v.first + " = " + v.second + "\r\n";
    return out;
}

std::string watchText(const std::string& e) {
    std::string v;
    return "  " + e + " = " + (host().dbg->evaluateExpression(e, v) ? v : std::string("<cannot evaluate>")) + "\r\n";
}

std::string watchesText() {
    std::string out;
    for (const auto& w : host().watches) out += watchText(w);
    return out;
}

std::string registersText(const NativeDebugSnapshot& s) {
    static const char* names[] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip", "eflags"};
    std::string out;
    int n = 0;
    for (const char* name : names) {
        auto it = s.registers.find(name);
        if (it == s.registers.end()) continue;
        char b[64];
        std::snprintf(b, sizeof b, "  %-6s = %s", name, hex(it->second, true).c_str());
        out += b;
        if (++n % 3 == 0) out += "\r\n";
    }
    return n % 3 ? out + "\r\n" : out;
}

std::string memoryText(uint64_t addr) {
    unsigned char buf[MEMORY_BYTES];
    size_t n = MEMORY_BYTES;
    // Near the end of a mapping, show what is readable.
    while (n >= 16 && !host().dbg->readMemory(addr, buf, n)) n /= 2;
    if (n < 16) return {};
    std::string out;
    for (size_t r = 0; r < n; r += 16) {
        out += "  " + hex(addr + r, true) + " ";
        std::string ascii;
        for (size_t i = r; i < r + 16; ++i) {
            char b[4];
            std::snprintf(b, sizeof b, " %02X", buf[i]);
            out += b;
            ascii += buf[i] >= 32 && buf[i] < 127 ? static_cast<char>(buf[i]) : '.';
        }
        out += "  " + ascii + "\r\n";
    }
    return out;
}

}  // namespace

namespace rawrxd::sourcedebug {
bool active() { return host().live; }
void shutdown() {
    Host& h = host();
    h.deliver = nullptr;
    h.dbg->stop(true);
    h.live = false;
    take();
    if (h.window) DestroyWindow(h.window);
    h.window = nullptr;
}
}  // namespace rawrxd::sourcedebug

void Win32IDE::handleSourceDebugCommand(int commandId)
{
    using Publish = std::function<void(const std::string&, const std::string&, bool)>;
    const Publish publish = [this](const std::string& title, const std::string& body, bool error) {
        const std::string text = "[Debug] " + title + "\r\n" + body;
        ensurePanelVisible();
        switchPanelTab(PanelTab::Output);
        const auto it = m_outputWindows.find("Output");
        const bool shared = it != m_outputWindows.end() && it->second == m_hwndPanelOutput;
        appendToOutput(text, "Output", error ? OutputSeverity::Error : OutputSeverity::Info);
        if (m_hwndPanelOutput && IsWindow(m_hwndPanelOutput)) {
            if (!shared) appendText(m_hwndPanelOutput, text);
            SendMessageW(m_hwndPanelOutput, WM_VSCROLL, SB_BOTTOM, 0);
        }
        SendMessageW(m_hwndStatusBar, SB_SETTEXTW, 0, reinterpret_cast<LPARAM>(widen("Debug: " + title).c_str()));
        if (error) LOG_WARNING("SOURCE_DEBUG " + title); else LOG_INFO("SOURCE_DEBUG " + title);
    };
    auto say = [publish](const std::string& title, const std::string& body = {}) { publish(title, body, false); };
    auto fail = [publish](const std::string& title, const std::string& body = {}) { publish(title, body, true); };

    if (!ensureHost()) { fail("could not create the debugger."); return; }
    Host& h = host();
    Win32NativeDebugBackend& dbg = *h.dbg;

    const std::function<bool(const std::string&, uint32_t)> show = [this](const std::string& file, uint32_t line) {
        if (!line || !isFile(file)) return false;
        if (!samePath(m_currentFile, file) && !openQuickOpenPath(widen(fullPath(file)))) return false;
        selectLine(m_hwndEditor, line);
        SetFocus(m_hwndEditor);
        return true;
    };
    const std::function<void()> sync = [this] {
        m_breakpoints.clear();
        for (const auto& b : host().dbg->sourceBreakpoints())
            m_breakpoints.push_back({b.file, static_cast<int>(b.boundLine ? b.boundLine : b.line), true, "", static_cast<int>(b.hitCount)});
        if (m_sidebarVisible && m_currentSidebarView == SidebarView::RunDebug) setSidebarView(SidebarView::RunDebug);
    };

    h.deliver = [publish, show, sync](std::vector<Event>& events) {
        Host& h = host();
        if (!h.live) return;
        std::string output;
        auto flush = [&] {
            if (!output.empty()) publish("program output", output, false);
            output.clear();
        };
        for (const Event& e : events) {
            if (e.output) { output += "  " + e.text + "\r\n"; continue; }
            flush();
            const NativeDebugSnapshot& s = e.snap;
            if (s.state == NativeDebugState::Terminated) {
                h.dbg->stop(true);
                h.live = false;
                sync();
                publish("program exited with code " + (s.exitCode >= 0x80000000u ? code32(s.exitCode) : std::to_string(s.exitCode)) + ".", "", false);
                return;
            }
            if (s.state != NativeDebugState::Paused) continue;
            const NativeDebugFrame* f = sourceFrame(s);
            const std::string where = f ? " at " + place(f->file, f->line) + " in " + f->symbol
                                        : s.stack.empty() ? " at " + hex(s.rip) : " in " + frameText(s.stack[0]);
            std::string title;
            std::string body;
            const bool error = s.exception.code != 0;
            if (error) {
                title = std::string(s.exception.firstChance ? "exception " : "unhandled exception ") + code32(s.exception.code) + " (" +
                        s.exception.name + (s.exception.detail.empty() ? "" : ", " + s.exception.detail) + ")" + where;
                body = s.exception.firstChance ? "  Continue passes the exception to the program. Stop ends it.\r\n"
                                               : "  The program did not handle this exception. Continue or Stop ends it.\r\n";
                body += "Call stack:\r\n" + stackText(s);
            } else if (s.stopReason.rfind("breakpoint:", 0) == 0) title = "breakpoint hit" + where;
            else if (s.stopReason == "step") title = "stepped" + where;
            else if (s.stopReason == "entry") title = "stopped on entry" + where;
            else if (s.stopReason == "debugbreak") title = "program requested a break" + where;
            else title = "paused" + where;
            const std::string w = watchesText();
            if (!w.empty()) body += "Watches:\r\n" + w;
            const std::string l = localsText(s);
            if (!l.empty()) body += "Variables:\r\n" + l;
            sync();
            publish(title, body, error);
            if (f) show(f->file, f->line);
        }
        flush();
    };

    auto chooseTarget = [&] {
        std::string cmd = h.exe.empty() ? guessTarget(m_currentFile, narrow(quickOpenRoot())) : h.exe;
        if (cmd.find(' ') != std::string::npos) cmd = "\"" + cmd + "\"";
        if (!h.args.empty()) cmd += " " + h.args;
        if (!prompt(m_hwndMain, L"Debug: Choose Executable", L"Executable to debug, followed by its arguments", cmd)) return false;
        std::string exe, args;
        splitCommand(cmd, exe, args);
        exe = fullPath(exe);
        if (!isFile(exe)) { fail(exe + " was not found."); return false; }
        h.exe = exe;
        h.args = args;
        return true;
    };

    auto launch = [&] {
        if (h.exe.empty()) h.exe = guessTarget(m_currentFile, narrow(quickOpenRoot()));
        if (h.exe.empty() && !chooseTarget()) return;
        if (m_fileModified) say("the open file has unsaved edits. Line numbers may not match the built program.");
        take();
        dbg.setBreakOnEntry(dbg.sourceBreakpoints().empty());
        h.live = true;
        if (!dbg.launch(h.exe, h.args, fs::path(h.exe).parent_path().string())) {
            dbg.stop(true);
            h.live = false;
            take();
            fail("could not start " + h.exe + " under the debugger.");
            return;
        }
        h.pid = dbg.snapshot().pid;
        std::string body;
        for (const auto& b : dbg.sourceBreakpoints())
            if (!b.address) body += "  No code was found for the breakpoint at " + place(b.file, b.line) + ". Build with debug information (/Zi and /DEBUG).\r\n";
        say("started " + leaf(h.exe) + " (pid " + std::to_string(h.pid) + ")", body);
        sync();
    };

    auto paused = [&] {
        if (!h.live) { say("no debug session is running. Press F5 to start one."); return false; }
        if (dbg.state() != NativeDebugState::Paused) { say("the program is running. Pause it or wait for a breakpoint."); return false; }
        return true;
    };

    switch (commandId) {
    case IDM_SRCDBG_START:
        if (!h.live) launch();
        else if (paused()) dbg.continueExecution();
        break;
    case IDM_SRCDBG_STOP:
        if (!h.live) { say("no debug session is running."); break; }
        dbg.stop(true);
        h.live = false;
        take();
        sync();
        say("stopped " + leaf(h.exe) + " (pid " + std::to_string(h.pid) + ").");
        break;
    case IDM_SRCDBG_PAUSE:
        if (!h.live) say("no debug session is running.");
        else if (!dbg.pauseExecution()) say("the program is already paused.");
        break;
    case IDM_SRCDBG_TARGET:
        if (h.live) say("stop the current session before choosing another executable.");
        else if (chooseTarget()) say("target set to " + h.exe + (h.args.empty() ? "" : " " + h.args));
        break;
    case IDM_SRCDBG_OVER:
        if (paused() && !dbg.stepOver()) fail("could not step over.");
        break;
    case IDM_SRCDBG_INTO:
        if (paused() && !dbg.stepInto()) fail("could not step into.");
        break;
    case IDM_SRCDBG_OUT:
        if (paused() && !dbg.stepOut()) fail("could not step out of this frame.");
        break;
    case IDM_SRCDBG_TOGGLE: {
        if (!isFile(m_currentFile)) { fail("open a saved source file to set a breakpoint."); break; }
        const std::string file = fullPath(m_currentFile);
        const uint32_t line = caretLine(m_hwndEditor);
        for (const auto& b : dbg.sourceBreakpoints()) {
            if (samePath(b.file, file) && (b.line == line || b.boundLine == line)) {
                dbg.removeSourceBreakpoint(b.file, b.line);
                sync();
                say("breakpoint removed at " + place(file, line));
                return;
            }
        }
        if (!dbg.addSourceBreakpoint(file, line)) { fail("no code was found at " + place(file, line) + "."); break; }
        uint32_t bound = line;
        for (const auto& b : dbg.sourceBreakpoints()) if (b.line == line && b.boundLine && samePath(b.file, file)) bound = b.boundLine;
        sync();
        say("breakpoint set at " + place(file, bound));
        break;
    }
    case IDM_SRCDBG_CLEAR:
        dbg.clearBreakpoints();
        sync();
        say("all breakpoints cleared.");
        break;
    case IDM_SRCDBG_LIST: {
        const auto bps = dbg.sourceBreakpoints();
        if (bps.empty()) { say("no breakpoints are set."); break; }
        std::string body;
        std::vector<std::wstring> labels;
        for (const auto& b : bps) {
            std::string t = place(b.file, b.boundLine ? b.boundLine : b.line);
            if (h.live) t += b.address ? "  hits: " + std::to_string(b.hitCount) : "  (no code found)";
            body += "  " + t + "\r\n";
            labels.push_back(widen(t));
        }
        say(std::to_string(bps.size()) + " breakpoint(s)", body);
        showLocationPicker(L"Breakpoints", labels, [show, bps](size_t i) { show(bps[i].file, bps[i].boundLine ? bps[i].boundLine : bps[i].line); });
        break;
    }
    case IDM_SRCDBG_STACK: {
        if (!paused()) break;
        const auto s = dbg.snapshot();
        say("call stack (" + std::to_string(s.stack.size()) + " frames)", stackText(s));
        std::vector<NativeDebugFrame> frames;
        std::vector<std::wstring> labels;
        for (size_t i = 0; i < s.stack.size(); ++i) {
            if (!s.stack[i].line || !isFile(s.stack[i].file)) continue;
            frames.push_back(s.stack[i]);
            labels.push_back(widen("#" + std::to_string(i) + " " + frameText(s.stack[i])));
        }
        showLocationPicker(L"Call Stack", labels, [show, frames](size_t i) { show(frames[i].file, frames[i].line); });
        break;
    }
    case IDM_SRCDBG_LOCALS: {
        if (!paused()) break;
        std::string body = watchesText() + localsText(dbg.snapshot());
        say("variables", body.empty() ? "  No variables are available in this frame.\r\n" : body);
        break;
    }
    case IDM_SRCDBG_WATCH: {
        std::string e = expressionAtCaret(m_hwndEditor);
        if (!prompt(m_hwndMain, L"Debug: Add Watch", L"Expression to watch", e)) break;
        if (std::find(h.watches.begin(), h.watches.end(), e) == h.watches.end()) h.watches.push_back(e);
        if (h.live && dbg.state() == NativeDebugState::Paused) say("watch " + trim(watchText(e)));
        else say("watch added: " + e);
        break;
    }
    case IDM_SRCDBG_UNWATCH:
        h.watches.clear();
        say("all watches cleared.");
        break;
    case IDM_SRCDBG_REGS:
        if (paused()) say("registers", registersText(dbg.snapshot()));
        break;
    case IDM_SRCDBG_MEMORY: {
        if (!paused()) break;
        std::string e = h.lastMemory.empty() ? "$rsp" : h.lastMemory;
        if (!prompt(m_hwndMain, L"Debug: Inspect Memory", L"Address, variable or register", e)) break;
        uint64_t addr = 0;
        if (!dbg.resolveAddress(e, addr)) { fail("cannot find the address of " + e + "."); break; }
        h.lastMemory = e;
        const std::string body = memoryText(addr);
        if (body.empty()) fail("memory at " + hex(addr) + " is not readable.");
        else say("memory at " + e + " (" + hex(addr) + ")", body);
        break;
    }
    }
}
