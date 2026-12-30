// Source-level acceptance for Win32NativeDebugBackend (FG094-FG100).
// Usage: source_debug_test <case> <source_debuggee.exe> <source_debuggee.cpp>
#include "Win32NativeDebugBackend.h"

#include <cstdio>
#include <fstream>
#include <functional>
#include <map>
#include <string>

using namespace rawrxd;

static int failures = 0;
static std::string exe, src;
static std::map<std::string, uint32_t> marks;

static void report(bool ok, const std::string& what, const std::string& detail = {}) {
    std::printf("%s %s%s%s\n", ok ? "PASS" : "FAIL", what.c_str(), detail.empty() ? "" : "  ", detail.c_str());
    std::fflush(stdout);
    if (!ok) ++failures;
}
// The detail is read after the checked action has run.
#define check(ok, ...) do { const bool passed_ = (ok); report(passed_, __VA_ARGS__); } while (0)

static uint32_t L(const char* m) {
    auto it = marks.find(m);
    if (it == marks.end()) { std::printf("missing marker %s\n", m); ExitProcess(2); }
    return it->second;
}

static bool waitFor(const std::function<bool()>& f, int ms = 10000) {
    for (int t = 0; t < ms; t += 5) { if (f()) return true; Sleep(5); }
    return f();
}

struct Session {
    Win32NativeDebugBackend d;
    uint64_t seen = 0;
    NativeDebugSnapshot s;

    bool next() {
        const bool ok = waitFor([&] {
            const auto st = d.state();
            if (st == NativeDebugState::Terminated) return true;
            if (st != NativeDebugState::Paused) return false;
            return d.snapshot().stopCount != seen;
        });
        s = d.snapshot();
        seen = s.stopCount;
        return ok && s.state == NativeDebugState::Paused;
    }
    bool exited(DWORD code) {
        const bool done = waitFor([&] { return d.state() == NativeDebugState::Terminated; });
        if (!done || d.lastExitCode() != code) std::printf("  exit done=%d code=%lu\n", done, d.lastExitCode());
        return done && d.lastExitCode() == code;
    }
    std::string where() const {
        if (s.stack.empty()) return s.stopReason + " <no stack>";
        return s.stopReason + " " + s.stack[0].symbol + " " + s.stack[0].file + ":" + std::to_string(s.stack[0].line);
    }
    bool at(const char* m) const {
        return !s.stack.empty() && s.stack[0].line == L(m) && _stricmp(s.stack[0].file.c_str(), src.c_str()) == 0;
    }
    bool start(const char* m, const char* mode = "") {
        d.addSourceBreakpoint(src, L(m));
        return d.launch(exe, mode) && next() && at(m);
    }
    std::string eval(const char* e) { std::string v; d.evaluateExpression(e, v); return v; }
};

static void breakpoints() {
    check(L("crash") == 42, "fixture statement is on line 42");
    {
        Session g;
        check(g.start("crash", "crash") && g.s.stack[0].line == 42, "breakpoint at line 42 stops at line 42", g.where());
    }
    Session t;
    check(t.start("middle_call"), "breakpoint stops on its source line", t.where());
    check(t.s.stopReason.rfind("breakpoint:source_debuggee.cpp:", 0) == 0, "stop reason names the line", t.s.stopReason);
    check(!t.d.addSourceBreakpoint(src, 100000), "line without code is rejected");
    check(!t.d.addSourceBreakpoint("C:\\nowhere\\absent.cpp", 3), "unknown file is rejected");
    check(t.d.addSourceBreakpoint(src, L("recurse_body")), "breakpoint added while paused");
    check(t.d.continueExecution() && t.next() && t.at("recurse_body"), "second breakpoint hit", t.where());
    check(t.d.continueExecution() && t.next() && t.at("recurse_body"), "breakpoint re-armed after continue", t.where());
    check(t.eval("n") == "1", "second hit is the next call", t.eval("n"));
    auto bps = t.d.sourceBreakpoints();
    check(bps.size() == 2 && bps[1].hitCount == 2, "hit count recorded");
    check(t.d.removeSourceBreakpoint(src, L("recurse_body")), "breakpoint removed");
    check(t.d.continueExecution() && t.exited(42), "removed breakpoint no longer stops");
    check(t.d.restart() && t.next() && t.at("middle_call"), "breakpoint survives restart", t.where());
    t.d.stop();

    {
        // Sources that moved after the build.
        char tmp[MAX_PATH];
        GetTempPathA(MAX_PATH, tmp);
        const std::string dir = std::string(tmp) + "source_map_" + std::to_string(GetCurrentProcessId());
        const size_t cut = src.find_last_of('\\');
        const std::string moved = dir + src.substr(cut);
        CreateDirectoryA(dir.c_str(), nullptr);
        CopyFileA(src.c_str(), moved.c_str(), FALSE);
        SetEnvironmentVariableA("RAWRXD_DEBUG_SOURCE_MAP", (src.substr(0, cut) + "|" + dir).c_str());
        Session m;
        m.d.addSourceBreakpoint(moved, L("main_call"));
        check(m.d.launch(exe) && m.next() && !m.s.stack.empty() && _stricmp(m.s.stack[0].file.c_str(), moved.c_str()) == 0,
              "relocated sources map both ways", m.where());
        m.d.stop();
        SetEnvironmentVariableA("RAWRXD_DEBUG_SOURCE_MAP", nullptr);
        DeleteFileA(moved.c_str());
        RemoveDirectoryA(dir.c_str());
    }

    Session e;
    e.d.setBreakOnEntry(true);
    check(e.d.launch(exe) && e.next() && e.at("main_first") && e.s.stopReason == "entry", "break on entry", e.where());
    Session bad;
    check(!bad.d.launch("C:\\nowhere\\absent.exe"), "missing executable fails to launch");
}

static void memory() {
    Session t;
    check(t.start("main_call"), "stopped", t.where());
    check(t.s.registers.size() == 18, "all general registers present");
    check(t.s.registers["rip"] == t.s.rip && t.s.registers["rsp"] == t.s.rsp && t.s.rsp, "rip and rsp match");
    uint64_t a = 0;
    unsigned char b[8]{};
    check(t.d.resolveAddress("&g_bytes", a) && t.d.readMemory(a, b, 8) && b[0] == 0xDE && b[3] == 0xEF && b[7] == 4, "memory bytes read");
    unsigned char op = 0;
    t.d.addSourceBreakpoint(src, L("main_after"));
    uint64_t other = 0;
    for (auto& bp : t.d.sourceBreakpoints()) if (bp.line == L("main_after")) other = bp.address;
    check(other && t.d.readMemory(other, &op, 1) && op != 0xCC, "planted breakpoints hidden from reads");
    check(!t.d.readMemory(0x10, b, 8), "unmapped memory read fails");
    check(t.d.resolveAddress("$rsp", a) && a == t.s.rsp, "register resolves as address");
}

static void stepping() {
    Session t;
    check(t.start("main_call"), "stopped", t.where());
    check(t.d.stepInto() && t.next() && t.at("middle_first"), "step into enters callee", t.where());
    check(t.d.stepOver() && t.next() && t.at("middle_call"), "step over advances one line", t.where());
    check(t.d.stepOver() && t.next() && t.at("middle_after"), "step over skips a call", t.where());
    check(t.eval("g_total") == "107", "skipped call executed", t.eval("g_total"));
    check(t.d.stepOut() && t.next() && t.at("main_call"), "step out returns to caller", t.where());
    check(t.d.stepOver() && t.next() && t.at("main_after"), "step over after step out", t.where());
    t.d.stop();

    Session r;
    check(r.start("recurse_body"), "stopped in recursion", r.where());
    r.d.removeSourceBreakpoint(src, L("recurse_body"));
    check(r.d.stepOver() && r.next() && r.at("recurse_call"), "step to recursive call", r.where());
    check(r.d.stepOver() && r.next() && r.s.stack[0].line == L("recurse_call") + 1 && r.eval("n") == "2", "step over recursion stays in frame", r.where());
    check(r.d.stepOut() && r.next() && r.at("main_after"), "step out of recursion", r.where());
    check(r.d.continueExecution() && r.exited(42), "program completes after stepping");
}

static void stack() {
    Session t;
    check(t.start("leaf_second"), "stopped", t.where());
    const auto& f = t.s.stack;
    check(f.size() >= 3, "at least three frames", std::to_string(f.size()));
    if (f.size() >= 3) {
        check(f[0].symbol == "leaf" && f[0].line == L("leaf_second"), "frame 0", f[0].symbol);
        check(f[1].symbol == "middle" && f[1].line == L("middle_call"), "frame 1", f[1].symbol + ":" + std::to_string(f[1].line));
        check(f[2].symbol == "main" && f[2].line == L("main_call"), "frame 2", f[2].symbol + ":" + std::to_string(f[2].line));
        check(!f[0].module.empty(), "module name", f[0].module);
    }
}

static void watches() {
    Session t;
    check(t.start("main_call"), "stopped", t.where());
    auto is = [&](const char* e, const char* want) { const std::string v = t.eval(e); check(v == want, e, v); };
    check(t.s.variables.count("x") && t.s.variables["x"] == "50", "locals listed");
    is("x", "50");
    is("ratio", "1.5");
    is("pt.y", "9");
    is("ptr->x", "4");
    is("items[1]", "20");
    is("items", "[10, 20, 30]");
    is("pt", "{x=4, y=9}");
    is("g_total", "5");
    is("x * 2 + 1", "101");
    is("x == 50 && pt.x < 5", "1");
    check(t.eval("g_name").find("\"rawrxd\"") != std::string::npos, "string contents", t.eval("g_name"));
    std::string v;
    check(!t.d.evaluateExpression("missing_name", v), "unknown name rejected");
    check(!t.d.evaluateExpression("x / 0", v), "division by zero rejected");
    t.d.addSourceBreakpoint(src, L("leaf_return"));
    check(t.d.continueExecution() && t.next(), "reached callee");
    is("v", "51");
    is("doubled", "102");
    is("g_total", "107");
}

static void exceptions() {
    Session t;
    check(t.d.launch(exe, "crash") && t.next(), "stopped on exception", t.where());
    check(t.s.exception.code == EXCEPTION_ACCESS_VIOLATION && t.s.exception.firstChance, "access violation reported", t.s.stopReason);
    check(t.s.exception.detail == "writing address 0x10", "fault detail", t.s.exception.detail);
    check(t.at("crash"), "exception located on source line", t.where());
    check(t.d.continueExecution() && t.next() && !t.s.exception.firstChance, "unhandled exception returns as second chance", t.s.stopReason);
    check(t.d.continueExecution() && t.exited(EXCEPTION_ACCESS_VIOLATION), "process ends with the exception code");

    Session h;
    check(h.d.launch(exe, "handled") && h.next(), "stopped before handler");
    check(h.d.continueExecution() && h.exited(77), "exception passed to the program's handler");
    Session c;
    check(c.d.launch(exe, "throw") && c.exited(55), "handled C++ exception does not stop");
}

static void termination() {
    auto gone = [](HANDLE h) { return h && WaitForSingleObject(h, 5000) == WAIT_OBJECT_0; };
    {
        Session t;
        check(t.start("main_call"), "stopped", t.where());
        HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, t.s.pid);
        check(t.d.stop() && gone(h), "stop ends a paused process");
        CloseHandle(h);
        check(!t.d.isActive() && !t.d.continueExecution() && !t.d.stepOver(), "commands refused after stop");
    }
    {
        Session t;
        check(t.d.launch(exe, "spin"), "launched spinner");
        Sleep(300);
        check(t.d.pauseExecution() && t.next() && t.s.stopReason == "pause", "running process paused", t.where());
        check(t.d.continueExecution(), "resumed");
        HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, t.s.pid);
        check(t.d.stop() && gone(h), "stop ends a running process");
        CloseHandle(h);
    }
    {
        Session t;
        check(t.start("main_call"), "stopped", t.where());
        t.d.addSourceBreakpoint(src, L("main_after"));
        HANDLE h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, t.s.pid);
        DWORD code = 0;
        check(t.d.stop(false) && gone(h) && GetExitCodeProcess(h, &code) && code == 42, "detached process runs to completion", std::to_string(code));
        CloseHandle(h);
    }
    auto cycle = [] { Session t; t.start("main_call"); t.d.stop(); };
    cycle();
    DWORD before = 0, after = 0;
    GetProcessHandleCount(GetCurrentProcess(), &before);
    for (int i = 0; i < 5; ++i) cycle();
    GetProcessHandleCount(GetCurrentProcess(), &after);
    check(after <= before + 4, "no handle leak over 5 sessions", std::to_string(before) + " -> " + std::to_string(after));
}

int main(int argc, char** argv) {
    if (argc != 4) { std::puts("usage: source_debug_test <case> <exe> <source>"); return 2; }
    char full[MAX_PATH * 2];
    GetFullPathNameA(argv[2], sizeof full, full, nullptr);
    exe = full;
    GetFullPathNameA(argv[3], sizeof full, full, nullptr);
    src = full;
    std::ifstream in(src);
    std::string line;
    for (uint32_t n = 1; std::getline(in, line); ++n) {
        const size_t p = line.find("// @");
        if (p != std::string::npos) marks[line.substr(p + 4, line.find_last_not_of(" \r") - p - 3)] = n;
    }
    const std::map<std::string, void (*)()> cases = {{"breakpoints", breakpoints}, {"memory", memory}, {"stepping", stepping},
        {"stack", stack}, {"watches", watches}, {"exceptions", exceptions}, {"terminate", termination}};
    auto it = cases.find(argv[1]);
    if (it == cases.end()) return 2;
    it->second();
    std::printf("SOURCE_DEBUG_%s=%s failures=%d\n", argv[1], failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
