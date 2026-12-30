// ============================================================================
// Win32IDE_Repair.cpp - Task planning and bounded repair in the IDE.
// ============================================================================
// rawrxd_repair.exe runs as a child process watched by a worker thread. The
// user describes the job in a JSON spec file:
//   1. RAWRXD_REPAIR_SPEC, when set;
//   2. the active document, when it is named rawrxd-repair.json or *.repair.json;
//   3. rawrxd-repair.json in the active document's folder or a parent up to
//      the workspace root.
// A repair is confirmed before it starts, and the confirmed spec is copied
// into a per-run directory in the user profile together with the report.
// Cancelling, or closing the IDE, asks the host to stop and roll back.
//
// Environment: RAWRXD_REPAIR_EXE, RAWRXD_REPAIR_SPEC, RAWRXD_REPAIR_ENDPOINT,
// RAWRXD_REPAIR_MODEL. A spec with "backend": "genesis" runs on the native
// Genesis engine and ignores the endpoint and model settings.
// ============================================================================

#include "Win32IDE.h"
#include "Win32IDE_CommandIDs.h"
#include "DialogBoxWithInput.h"
#include "IDELogger.h"
#include "NativeProfilePath.h"

#include <commctrl.h>
#include <richedit.h>
#include <nlohmann/json.hpp>
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

namespace fs = std::filesystem;
namespace tf = rawrxd::textformat;
using Json = nlohmann::json;

constexpr UINT MSG_WAKE = WM_APP + 71;
constexpr wchar_t HOST_CLASS[] = L"RawrXD.RepairHost";
constexpr wchar_t EXE_NAME[] = L"rawrxd_repair.exe";
constexpr wchar_t SPEC_NAME[] = L"rawrxd-repair.json";
constexpr UINT_PTR FILE_SAFETY_TIMER = 0x52584653;  // owned by Win32IDE_FileOps.cpp
constexpr UINT_PTR SUBCLASS_ID = 0x52505231;
constexpr DWORD CLOSE_WAIT_MS = 15000;
constexpr size_t KEEP_RUNS = 20;
constexpr size_t MAX_FILE = 4 * 1024 * 1024;

// Exit codes of rawrxd_repair.exe.
enum : DWORD {
    RC_OK = 0, RC_INTERNAL = 1, RC_USAGE = 2, RC_REJECTED = 3, RC_BACKEND = 4, RC_ROLLED_BACK = 5,
    RC_ROLLBACK_FAILED = 6, RC_NOT_NEEDED = 7, RC_CANCELLED = 8, RC_CLARIFY = 9, RC_PLAN_FAILED = 10,
};

std::wstring widen(const std::string& s, UINT cp = CP_UTF8) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(cp, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(n > 0 ? n : 0, L'\0');
    if (n > 0) MultiByteToWideChar(cp, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string narrow(const std::wstring& s, UINT cp = CP_UTF8) {
    if (s.empty()) return {};
    const int n = WideCharToMultiByte(cp, 0, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    std::string out(n > 0 ? n : 0, '\0');
    if (n > 0) WideCharToMultiByte(cp, 0, s.data(), static_cast<int>(s.size()), out.data(), n, nullptr, nullptr);
    return out;
}

std::string trim(const std::string& s) {
    const size_t a = s.find_first_not_of(" \t\r\n");
    return a == std::string::npos ? std::string() : s.substr(a, s.find_last_not_of(" \t\r\n") - a + 1);
}

std::wstring env(const wchar_t* name) {
    const DWORD n = GetEnvironmentVariableW(name, nullptr, 0);
    if (n <= 1) return {};
    std::wstring v(n, L'\0');
    const DWORD got = GetEnvironmentVariableW(name, v.data(), n);
    v.resize(got < n ? got : 0);
    return v;
}

bool isFile(const fs::path& p) {
    const DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

bool readFile(const fs::path& p, std::string& out) {
    out.clear();
    HANDLE f = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    char buf[16384];
    DWORD got = 0;
    bool ok = true;
    for (;;) {
        if (!ReadFile(f, buf, sizeof buf, &got, nullptr)) { ok = false; break; }
        if (!got) break;
        out.append(buf, got);
        if (out.size() > MAX_FILE) { ok = false; break; }
    }
    CloseHandle(f);
    return ok;
}

bool writeFile(const fs::path& p, const std::string& data, DWORD mode = CREATE_ALWAYS) {
    HANDLE f = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, mode, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    DWORD put = 0;
    const bool ok = WriteFile(f, data.data(), static_cast<DWORD>(data.size()), &put, nullptr) && put == data.size();
    return CloseHandle(f) && ok;
}

fs::path resolved(const fs::path& p) {
    if (p.empty()) return {};
    std::error_code ec;
    fs::path abs = fs::absolute(p, ec);
    if (ec) return p.lexically_normal().make_preferred();
    fs::path c = fs::weakly_canonical(abs, ec);
    return (ec ? abs.lexically_normal() : c).make_preferred();
}

bool sameText(const std::wstring& a, const std::wstring& b) {
    return CompareStringOrdinal(a.c_str(), static_cast<int>(a.size()), b.c_str(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}

bool samePath(const fs::path& a, const fs::path& b) {
    return !a.empty() && !b.empty() && sameText(resolved(a).wstring(), resolved(b).wstring());
}

bool inside(const fs::path& root, const fs::path& p) {
    std::wstring r = resolved(root).wstring();
    const std::wstring c = resolved(p).wstring();
    if (r.empty()) return false;
    if (r.back() != L'\\') r += L'\\';
    return c.size() > r.size() && sameText(c.substr(0, r.size()), r);
}

fs::path docPath(const std::string& p) { return p.empty() ? fs::path() : resolved(widen(p, CP_ACP)); }
std::string show(const fs::path& p) { return narrow(p.wstring()); }

bool isSpecName(const fs::path& p) {
    std::wstring n = p.filename().wstring();
    if (!n.empty()) CharLowerBuffW(n.data(), static_cast<DWORD>(n.size()));
    const std::wstring suffix = L".repair.json";
    return n == SPEC_NAME || (n.size() > suffix.size() && n.compare(n.size() - suffix.size(), suffix.size(), suffix) == 0);
}

// An explicit override wins. Otherwise the host sits beside the IDE or in the
// bin-msvc output directory of the same build tree.
fs::path findHost() {
    const std::wstring forced = env(L"RAWRXD_REPAIR_EXE");
    if (!forced.empty()) return isFile(forced) ? resolved(forced) : fs::path();
    wchar_t buf[4096] = {};
    const DWORD len = GetModuleFileNameW(nullptr, buf, 4096);
    if (!len || len >= 4096) return {};
    const fs::path dir = fs::path(buf).parent_path();
    const fs::path tree = dir.parent_path().parent_path();
    for (const fs::path& c : {dir / EXE_NAME, tree / L"bin-msvc" / dir.filename() / EXE_NAME,
                              tree / L"bin-msvc" / L"Release" / EXE_NAME,
                              dir.parent_path() / L"bin-msvc" / EXE_NAME}) {
        if (isFile(c)) return c;
    }
    return {};
}

std::wstring quote(const std::wstring& arg) {
    if (!arg.empty() && arg.find_first_of(L" \t\"") == std::wstring::npos) return arg;
    std::wstring out = L"\"";
    size_t slashes = 0;
    for (wchar_t c : arg) {
        if (c == L'\\') { ++slashes; continue; }
        out.append(c == L'"' ? slashes * 2 + 1 : slashes, L'\\');
        slashes = 0;
        out += c;
    }
    out.append(slashes * 2, L'\\');
    return out + L"\"";
}

// ---- Tolerant JSON access ----
const Json& field(const Json& j, const char* k) {
    static const Json none;
    if (!j.is_object()) return none;
    const auto it = j.find(k);
    return it == j.end() ? none : *it;
}
std::string text(const Json& j, const char* k) {
    const Json& v = field(j, k);
    if (v.is_string()) return v.get<std::string>();
    if (v.is_number() || v.is_boolean()) return v.dump();
    return {};
}
bool flag(const Json& j, const char* k) { const Json& v = field(j, k); return v.is_boolean() && v.get<bool>(); }
const Json& list(const Json& j, const char* k) {
    static const Json empty = Json::array();
    const Json& v = field(j, k);
    return v.is_array() ? v : empty;
}
std::vector<std::string> strings(const Json& j, const char* k) {
    std::vector<std::string> out;
    for (const Json& v : list(j, k)) if (v.is_string()) out.push_back(v.get<std::string>());
    return out;
}
std::string dump(const Json& j, int indent = -1) { return j.dump(indent, ' ', false, Json::error_handler_t::replace); }

std::string join(const std::vector<std::string>& v) {
    std::string out;
    for (const auto& s : v) out += (out.empty() ? "" : ", ") + s;
    return out;
}

// Indents multi-line text and bounds its size.
std::string block(const std::string& s, const std::string& indent, size_t maxLines = 30) {
    std::string out;
    size_t at = 0, n = 0;
    const std::string t = trim(s);
    while (at < t.size()) {
        if (n++ == maxLines) { out += indent + "...\r\n"; break; }
        size_t end = t.find('\n', at);
        if (end == std::string::npos) end = t.size();
        std::string l = t.substr(at, end - at);
        while (!l.empty() && (l.back() == '\r' || l.back() == ' ')) l.pop_back();
        out += indent + l + "\r\n";
        at = end + 1;
    }
    return out;
}

// ---- Child process ----
struct Job {
    bool plan = false;
    fs::path dir, report;
    std::vector<fs::path> targets;
    std::wstring eventName;
    HANDLE cancelEvent = nullptr;
    HANDLE finished = nullptr;
    std::mutex lock;
    std::vector<std::string> pending;
    std::atomic<bool> done{false};
    bool cancelRequested = false;  // UI thread only
    DWORD code = RC_INTERNAL;
    std::string error, result, reason, lastError;

    Job() : finished(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}
    ~Job() {
        if (cancelEvent) CloseHandle(cancelEvent);
        if (finished) CloseHandle(finished);
    }
    Job(const Job&) = delete;
    Job& operator=(const Job&) = delete;

    void cancel() {
        cancelRequested = true;
        if (cancelEvent) SetEvent(cancelEvent);
        else writeFile(dir / L"cancel", "cancel\n");
    }
    bool isTarget(const fs::path& p) const {
        for (const auto& t : targets) if (samePath(t, p)) return true;
        return false;
    }
};

void runHost(Job& job, const fs::path& exe, const std::vector<std::wstring>& args, HWND notify) {
    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) { job.error = "could not create a pipe"; return; }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    HANDLE in = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);

    HANDLE inherit[2] = {wr, in};
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    std::vector<char> attrs(size);
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof si;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = in;
    si.StartupInfo.hStdOutput = si.StartupInfo.hStdError = wr;
    si.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrs.data());
    const bool listed = InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &size) != FALSE &&
        UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit,
                                  (in == INVALID_HANDLE_VALUE ? 1 : 2) * sizeof(HANDLE), nullptr, nullptr);

    std::wstring cmd = quote(exe.wstring());
    for (const auto& a : args) cmd += L" " + quote(a);
    // No kill-on-close job: the host must outlive a crashed IDE long enough
    // to restore the files. --parent-pid makes it cancel itself.
    PROCESS_INFORMATION pi{};
    const bool started = listed &&
        CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                       nullptr, job.dir.c_str(), &si.StartupInfo, &pi);
    const DWORD why = GetLastError();
    if (listed) DeleteProcThreadAttributeList(si.lpAttributeList);
    CloseHandle(wr);
    if (in != INVALID_HANDLE_VALUE) CloseHandle(in);
    if (!started) {
        CloseHandle(rd);
        job.error = "could not start rawrxd_repair.exe (error " + std::to_string(why) + ")";
        return;
    }
    CloseHandle(pi.hThread);

    std::string partial;
    auto push = [&](std::string l) {
        while (!l.empty() && (l.back() == '\r' || l.back() == ' ')) l.pop_back();
        if (l.empty()) return;
        std::lock_guard<std::mutex> g(job.lock);
        if (job.pending.size() < 2000) job.pending.push_back(std::move(l));
    };
    auto consume = [&](const char* data, DWORD n) {
        partial.append(data, n);
        size_t at = 0;
        for (size_t e; (e = partial.find('\n', at)) != std::string::npos; at = e + 1) push(partial.substr(at, e - at));
        partial.erase(0, at);
        if (partial.size() > 65536) { push(partial); partial.clear(); }
        PostMessageW(notify, MSG_WAKE, 0, 0);
    };
    char buf[8192];
    auto drain = [&] {
        DWORD avail = 0, got = 0;
        while (PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr) && avail &&
               ReadFile(rd, buf, (std::min<DWORD>)(avail, sizeof buf), &got, nullptr) && got) consume(buf, got);
    };
    // Polling keeps a grandchild that inherited the pipe from holding this open.
    while (WaitForSingleObject(pi.hProcess, 50) == WAIT_TIMEOUT) drain();
    drain();
    push(partial);
    if (!GetExitCodeProcess(pi.hProcess, &job.code)) job.code = RC_INTERNAL;
    CloseHandle(rd);
    CloseHandle(pi.hProcess);
}

struct Host {
    HWND window = nullptr;
    HWND subclassed = nullptr;
    std::shared_ptr<Job> job;
    std::function<void(const std::vector<std::string>&)> onLines;
    std::function<void(Job&)> onDone;
    std::function<bool()> holdFileSafety;
    std::function<void(bool)> setHold;
    std::wstring lastModel, lastObjective;
    unsigned counter = 0;
};
Host& host() { static Host* h = new Host(); return *h; }

void pump() {
    Host& h = host();
    auto job = h.job;
    if (!job) return;
    const bool finished = job->done;
    std::vector<std::string> lines;
    {
        std::lock_guard<std::mutex> g(job->lock);
        lines.swap(job->pending);
    }
    if (!lines.empty() && h.onLines) h.onLines(lines);
    if (!finished) return;
    auto done = std::move(h.onDone);
    h.job.reset();
    h.onLines = nullptr;
    h.onDone = nullptr;
    h.holdFileSafety = nullptr;
    h.setHold = nullptr;
    if (done) done(*job);
}

LRESULT CALLBACK hostProc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
    if (m != MSG_WAKE) return DefWindowProcW(w, m, wp, lp);
    pump();
    return 0;
}

void shutdownJob() {
    Host& h = host();
    auto job = h.job;
    if (!job) return;
    h.job.reset();
    h.onLines = nullptr;
    h.onDone = nullptr;
    h.holdFileSafety = nullptr;
    h.setHold = nullptr;
    if (job->done) return;
    job->cancel();
    LOG_INFO("REPAIR cancelling before the IDE closes");
    if (WaitForSingleObject(job->finished, CLOSE_WAIT_MS) == WAIT_OBJECT_0)
        LOG_INFO("REPAIR stopped before close, exit code " + std::to_string(job->code));
    else
        LOG_WARNING("REPAIR still stopping as the IDE closes; it will finish rolling back on its own");
}

LRESULT CALLBACK mainProc(HWND w, UINT m, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR) {
    Host& h = host();
    switch (m) {
    case WM_TIMER:
        // Candidate edits are temporary, so the external-change prompt waits
        // until the repair has settled.
        if (wp == FILE_SAFETY_TIMER && h.job && h.holdFileSafety && h.setHold && h.holdFileSafety()) {
            auto hold = h.setHold;
            hold(true);
            const LRESULT r = DefSubclassProc(w, m, wp, lp);
            hold(false);
            return r;
        }
        break;
    case WM_ENDSESSION:
        if (wp) shutdownJob();
        break;
    case WM_DESTROY:
        shutdownJob();
        break;
    case WM_NCDESTROY:
        RemoveWindowSubclass(w, mainProc, id);
        h.subclassed = nullptr;
        break;
    }
    return DefSubclassProc(w, m, wp, lp);
}

bool ensureHost(HWND main) {
    Host& h = host();
    if (!h.window) {
        WNDCLASSW wc{};
        wc.lpfnWndProc = hostProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.lpszClassName = HOST_CLASS;
        RegisterClassW(&wc);
        h.window = CreateWindowExW(0, HOST_CLASS, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, wc.hInstance, nullptr);
        if (!h.window) return false;
    }
    if (main && h.subclassed != main) {
        if (!SetWindowSubclass(main, mainProc, SUBCLASS_ID, 0)) return false;
        h.subclassed = main;
    }
    return true;
}

fs::path newRunDir() {
    const fs::path base = resolved(RawrXD::NativeProfile::directory() / L"repair");
    std::error_code ec;
    fs::create_directories(base, ec);
    std::vector<fs::path> old;
    for (fs::directory_iterator it(base, ec), end; !ec && it != end; it.increment(ec))
        if (it->path().filename().wstring().rfind(L"run-", 0) == 0) old.push_back(it->path());
    std::sort(old.begin(), old.end());
    for (size_t i = 0; i + KEEP_RUNS <= old.size(); ++i) fs::remove_all(old[i], ec);
    SYSTEMTIME t;
    GetLocalTime(&t);
    wchar_t name[80];
    swprintf_s(name, L"run-%04u%02u%02u-%02u%02u%02u-%03u-%lu-%u", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute,
               t.wSecond, t.wMilliseconds, GetCurrentProcessId(), ++host().counter);
    const fs::path dir = base / name;
    return CreateDirectoryW(dir.c_str(), nullptr) ? dir : fs::path();
}

bool prompt(HWND owner, const wchar_t* title, const wchar_t* label, std::wstring& value) {
    std::vector<wchar_t> buf(4096, L'\0');
    wcsncpy_s(buf.data(), buf.size(), value.c_str(), _TRUNCATE);
    if (owner) SetActiveWindow(owner);
    if (!DialogBoxWithInput(title, label, buf.data(), static_cast<int>(buf.size()))) return false;
    value = widen(trim(narrow(buf.data())));
    return !value.empty();
}

// ---- Presentation ----
std::string progressLine(const std::string& stage, const std::string& detail) {
    struct Label { const char* stage; const char* label; };
    static const Label labels[] = {
        {"connect", "Connecting to"}, {"baseline", "Checking the current code:"}, {"check", "Running check"},
        {"attempt_start", "Starting"}, {"model", "Model:"}, {"action", "Action:"}, {"attempt_end", "Finished"},
        {"rollback", "Restoring the original files:"}, {"cancel", "Stopping:"}, {"planning", "Planning:"}, {"genesis", "Genesis:"}};
    for (const auto& l : labels) if (stage == l.stage) return std::string("  ") + l.label + " " + detail + "\r\n";
    return "  " + stage + ": " + detail + "\r\n";
}

std::string checkLines(const Json& checks, const std::string& indent) {
    std::string out;
    for (const Json& c : checks) {
        const bool ok = flag(c, "passed");
        std::string how = ok ? "passed" : flag(c, "timed_out") ? "timed out" : "failed";
        if (!ok && !flag(c, "timed_out") && !text(c, "exit_code").empty()) how += " (exit code " + text(c, "exit_code") + ")";
        out += indent + "Check " + text(c, "name") + " " + how + "\r\n";
    }
    return out;
}

std::string planBody(const Json& r) {
    std::string out = "  Objective: " + trim(text(r, "objective")) + "\r\n";
    int n = 0;
    for (const Json& s : list(r, "steps")) {
        out += "  " + std::to_string(++n) + ". [" + text(s, "id") + "] " + text(s, "tool");
        const Json& args = field(s, "args");
        if (args.is_object())
            for (auto it = args.begin(); it != args.end(); ++it)
                out += " " + it.key() + "=" + (it->is_string() ? it->get<std::string>() : dump(*it));
        out += "\r\n";
        out += block(text(s, "purpose"), "       ", 4);
        const auto deps = strings(s, "depends_on");
        if (!deps.empty()) out += "       after: " + join(deps) + "\r\n";
    }
    return out + "  This is a proposal only. No files were changed.\r\n";
}

std::string repairBody(const Json& r) {
    std::string out;
    if (!list(r, "baseline").empty()) out += "  Before repair:\r\n" + checkLines(list(r, "baseline"), "    ");
    for (const Json& a : list(r, "attempts")) {
        out += "  Attempt " + text(a, "index") + (flag(a, "passed") ? " passed" : " failed") + " (" + text(a, "writes") + " edit(s))\r\n";
        out += checkLines(list(a, "checks"), "    ");
        if (!flag(a, "passed")) out += block(text(a, "failure"), "      ", 8);
    }
    return out;
}

std::string blockerBody(const Json& r) {
    const Json& b = field(r, "blocker");
    const std::string rule = "  ============================================================\r\n";
    std::string out = rule + "  REPAIR BLOCKED - your review is needed\r\n";
    out += "  Cause:    " + text(b, "kind") + "\r\n";
    out += "  Summary:  " + trim(text(b, "summary")) + "\r\n";
    out += "  Attempts: " + text(b, "attempts_used") + " of " + text(b, "max_attempts") + "\r\n";
    out += "  Files:    " + join(strings(b, "files")) + "\r\n";
    out += "  Last failure:\r\n" + block(text(b, "last_failure"), "    ", 20);
    return out + rule;
}

std::string genesisBody(const Json& r) {
    const Json& g = field(r, "genesis");
    if (!g.is_object()) return {};
    const Json& rc = field(g, "receipt");
    std::string out;
    const Json& in = field(rc, "interpretation");
    if (in.is_object()) out += "  Skill: " + text(in, "skill") + " (" + text(in, "intent") + " in " + text(in, "target") + ")\r\n";
    for (const Json& e : list(rc, "events")) {
        const std::string kind = text(e, "event");
        if (kind == "candidate") out += "  Candidate " + text(e, "attempt") + ": " + text(e, "program") + " (" + text(e, "method") + ")\r\n";
        else if (kind == "resumed") out += "  Resumed interrupted session " + text(e, "session") + "\r\n";
    }
    const Json& k = field(rc, "knowledge");
    if (k.is_object()) out += "  Knowledge " + text(k, "change") + ": " + text(k, "before") + " -> " + text(k, "after") + "\r\n";
    if (!text(g, "receipt_path").empty()) out += "  Receipt: " + text(g, "receipt_path") + "\r\n";
    return out;
}

const char* const kHelp =
    "  Bounded repair edits only the files you list and keeps the edits only if\r\n"
    "  every check you list exits with code 0. Otherwise the files are restored.\r\n"
    "  Describe the job in rawrxd-repair.json at the workspace root, or open any\r\n"
    "  file named *.repair.json and run this command from it.\r\n";

std::string specTemplate(const std::string& target, const std::string& model) {
    auto q = [](const std::string& s) { return dump(Json(s)); };
    wchar_t sys[MAX_PATH] = {};
    GetSystemDirectoryW(sys, MAX_PATH);
    std::string cmd = narrow((fs::path(sys) / L"cmd.exe").generic_wstring());
    return "{\r\n"
           "  \"workspace\": \".\",\r\n"
           "  \"goal\": \"Describe the bug to fix and the behavior you expect.\",\r\n"
           "  \"writable_files\": [" + q(target) + "],\r\n"
           "  \"readable_files\": [],\r\n"
           "  \"checks\": [\r\n"
           "    {\r\n"
           "      \"name\": \"tests\",\r\n"
           "      \"steps\": [\r\n"
           "        { \"argv\": [" + q(cmd) + ", \"/c\", \"echo Replace this step with your test command & exit 1\"], \"timeout_ms\": 60000 }\r\n"
           "      ]\r\n"
           "    }\r\n"
           "  ],\r\n"
           "  \"max_attempts\": 3,\r\n"
           "  \"endpoint\": \"http://127.0.0.1:11434\",\r\n"
           "  \"model\": " + q(model) + "\r\n"
           "}\r\n";
}

}  // namespace

void Win32IDE::handleRepairCommand(int commandId)
{
    Host& h = host();
    auto status = [this](const std::string& t) {
        SendMessageW(m_hwndStatusBar, SB_SETTEXTW, 0, reinterpret_cast<LPARAM>(widen(t).c_str()));
    };
    auto write = [this](const std::string& utf8, bool error) {
        const std::string t = narrow(widen(utf8), CP_ACP);
        const auto it = m_outputWindows.find("Output");
        const bool shared = it != m_outputWindows.end() && it->second == m_hwndPanelOutput;
        appendToOutput(t, "Output", error ? OutputSeverity::Error : OutputSeverity::Info);
        if (!shared && m_hwndPanelOutput && IsWindow(m_hwndPanelOutput)) appendText(m_hwndPanelOutput, t);
        if (m_hwndPanelOutput && IsWindow(m_hwndPanelOutput)) SendMessageW(m_hwndPanelOutput, WM_VSCROLL, SB_BOTTOM, 0);
        if (error) {
            const auto e = m_outputWindows.find("Errors");
            if (e == m_outputWindows.end() || e->second != m_hwndPanelOutput) appendToOutput(t, "Errors", OutputSeverity::Error);
        }
    };
    auto publish = [this, status, write](const std::string& tag, const std::string& title, const std::string& body, bool error) {
        ensurePanelVisible();
        switchPanelTab(PanelTab::Output);
        write("[" + tag + "] " + title + "\r\n" + body, error);
        status(tag + ": " + title);
        if (error) LOG_WARNING("REPAIR " + title); else LOG_INFO("REPAIR " + title);
    };

    if (commandId == IDM_REPAIR_CANCEL) {
        if (!h.job) { publish("Repair", "nothing is running.", "", false); return; }
        const std::string tag = h.job->plan ? "Plan" : "Repair";
        if (h.job->cancelRequested) { status(tag + ": still stopping..."); return; }
        h.job->cancel();
        publish(tag, h.job->plan ? "cancelling..." : "cancelling and restoring the original files...", "", false);
        return;
    }
    const bool plan = commandId == IDM_REPAIR_PLAN;
    if (!plan && commandId != IDM_REPAIR_RUN) return;
    const std::string tag = plan ? "Plan" : "Repair";
    if (h.job) {
        publish(tag, std::string(h.job->plan ? "a plan" : "a repair") + " is already running. Wait for it or use Agent > Cancel Repair.", "", false);
        return;
    }
    const fs::path exe = findHost();
    if (exe.empty()) {
        publish(tag, "rawrxd_repair.exe was not found.",
                "  Build the 'rawrxd_repair' target, place rawrxd_repair.exe beside the IDE, or set RAWRXD_REPAIR_EXE.\r\n", true);
        return;
    }

    auto activeDirty = [this] {
        if (m_fileModified) return true;
        return m_activeDocument >= 0 && m_activeDocument < static_cast<int>(m_documentBuffers.size()) &&
               m_documentBuffers[static_cast<size_t>(m_activeDocument)].modified;
    };
    // Names of the given files that have unsaved edits in any tab.
    auto unsaved = [this, activeDirty](const std::vector<fs::path>& files) {
        std::vector<std::string> out;
        for (const auto& f : files) {
            bool dirty = !m_currentFile.empty() && activeDirty() && samePath(docPath(m_currentFile), f);
            for (size_t i = 0; !dirty && i < m_documentBuffers.size(); ++i) {
                if (static_cast<int>(i) == m_activeDocument || !m_documentBuffers[i].modified) continue;
                const std::string& p = i < m_openDocuments.size() && !m_openDocuments[i].empty() ? m_openDocuments[i] : m_documentBuffers[i].path;
                dirty = !p.empty() && samePath(docPath(p), f);
            }
            if (dirty) out.push_back(show(f));
        }
        return out;
    };
    auto refuseUnsaved = [unsaved, publish, tag](const std::vector<fs::path>& files) {
        const auto dirty = unsaved(files);
        if (dirty.empty()) return false;
        std::string body;
        for (const auto& d : dirty) body += "  " + d + "\r\n";
        publish(tag, "not started: save or discard your unsaved edits first.", body, true);
        return true;
    };

    auto refresh = [this, activeDirty](const Job& job) {
        namespace fmt = rawrxd::textformat;
        std::string out;
        auto stale = [](const std::shared_ptr<const fmt::Format>& f, const std::string& shown, const std::string& disk) {
            if (f) return f->original != disk;
            return fmt::withEol(shown, fmt::Eol::Crlf) != fmt::detect(disk)->baseline;
        };
        auto kept = [&](const std::string& p) {
            out += "  WARNING: " + p + " changed on disk while you were editing it. Your edits were kept; compare before saving.\r\n";
        };
        if (!m_currentFile.empty() && m_hwndEditor && job.isTarget(docPath(m_currentFile))) {
            std::string disk;
            const bool tabbed = m_activeDocument >= 0 && m_activeDocument < static_cast<int>(m_documentBuffers.size());
            if (readFile(docPath(m_currentFile), disk)) {
                const auto format = tabbed ? m_documentBuffers[static_cast<size_t>(m_activeDocument)].format
                                           : m_detachedTextFormatPath == m_currentFile ? m_detachedTextFormat : nullptr;
                if (stale(format, getEditorTextUtf8ForFile(), disk)) {
                    if (activeDirty()) kept(m_currentFile);
                    else {
                        CHARRANGE sel{};
                        SendMessageW(m_hwndEditor, EM_EXGETSEL, 0, reinterpret_cast<LPARAM>(&sel));
                        const LRESULT top = SendMessageW(m_hwndEditor, EM_GETFIRSTVISIBLELINE, 0, 0);
                        if (setEditorTextUtf8FromFile(fmt::body(disk))) {
                            rememberTextFormat(disk);
                            m_fileModified = false;
                            SendMessageW(m_hwndEditor, EM_SETMODIFY, FALSE, 0);
                            SendMessageW(m_hwndEditor, EM_EXSETSEL, 0, reinterpret_cast<LPARAM>(&sel));
                            SendMessageW(m_hwndEditor, EM_LINESCROLL, 0, top - SendMessageW(m_hwndEditor, EM_GETFIRSTVISIBLELINE, 0, 0));
                            if (tabbed) {
                                auto& b = m_documentBuffers[static_cast<size_t>(m_activeDocument)];
                                b.path = m_currentFile;
                                b.text = fmt::body(disk);
                                b.modified = false;
                            }
                            updateTitleBarText();
                            updateDocumentTabs();
                            updateMenuEnableStates();
                            updateLineNumbers();
                            out += "  Reloaded " + m_currentFile + "\r\n";
                        } else out += "  Could not reload " + m_currentFile + "\r\n";
                    }
                }
                captureFileSafetyBaseline();
            }
        }
        for (size_t i = 0; i < m_documentBuffers.size(); ++i) {
            if (static_cast<int>(i) == m_activeDocument) continue;
            auto& b = m_documentBuffers[i];
            const std::string p = i < m_openDocuments.size() && !m_openDocuments[i].empty() ? m_openDocuments[i] : b.path;
            if (p.empty() || !job.isTarget(docPath(p))) continue;
            if (b.text.empty() && !b.modified && !b.hasViewState) continue;  // loads from disk when shown
            std::string disk;
            if (!readFile(docPath(p), disk) || !stale(b.format, b.text, disk)) continue;
            if (b.modified) { kept(p); continue; }
            b.text = fmt::body(disk);
            b.format = fmt::detect(disk);
            out += "  Reloaded " + p + "\r\n";
        }
        return out;
    };

    // ---- Locate the spec ----
    const fs::path root = resolved(quickOpenRoot());
    const fs::path current = docPath(m_currentFile);
    fs::path spec;
    const std::wstring forced = env(L"RAWRXD_REPAIR_SPEC");
    if (!forced.empty()) {
        spec = resolved(forced);
        if (!isFile(spec)) { publish(tag, "RAWRXD_REPAIR_SPEC names a missing file: " + show(spec), "", true); return; }
    } else if (!current.empty() && isSpecName(current)) {
        spec = current;
    } else {
        if (!current.empty()) {
            for (fs::path d = current.parent_path(); !d.empty(); d = d.parent_path()) {
                if (isFile(d / SPEC_NAME)) { spec = d / SPEC_NAME; break; }
                if (samePath(d, root) || !inside(root, d) || d == d.parent_path()) break;
            }
        }
        if (spec.empty() && !root.empty() && isFile(root / SPEC_NAME)) spec = root / SPEC_NAME;
    }

    auto relative = [](const fs::path& base, const fs::path& f) {
        return narrow(f.lexically_relative(base).generic_wstring());
    };

    Json j;
    fs::path base = root;
    if (!spec.empty()) {
        if (refuseUnsaved({spec})) return;
        std::string raw;
        if (!readFile(spec, raw)) { publish(tag, "cannot read " + show(spec), "", true); return; }
        try { j = Json::parse(tf::body(raw)); }
        catch (const std::exception& e) {
            publish(tag, show(spec) + " is not valid JSON.", block(e.what(), "  ", 3), true);
            return;
        }
        if (!j.is_object()) { publish(tag, show(spec) + " must contain a JSON object.", kHelp, true); return; }
        base = spec.parent_path();
    } else if (plan) {
        std::wstring objective = h.lastObjective;
        if (!prompt(m_hwndMain, L"Plan Task", L"What do you want to accomplish?", objective)) return;
        h.lastObjective = objective;
        j = Json::object();
        j["objective"] = narrow(objective);
        if (!current.empty() && isFile(current)) {
            if (!inside(base, current)) base = current.parent_path();
            j["writable_files"] = Json::array({relative(base, current)});
        }
    } else {
        publish(tag, "no repair spec found in " + show(root) + ".", kHelp, false);
        const fs::path target = root / SPEC_NAME;
        const std::string file = !current.empty() && inside(root, current) ? relative(root, current) : "path/to/file.cpp";
        showLocationPicker(L"No repair spec found", {L"Create a template rawrxd-repair.json in " + root.wstring(), L"Not now"},
                           [this, target, file, publish](size_t i) {
            if (i != 0) return;
            std::string model = narrow(env(L"RAWRXD_REPAIR_MODEL"));
            if (model.empty()) model = narrow(host().lastModel);
            if (!isFile(target) && !writeFile(target, specTemplate(file, model), CREATE_NEW)) {
                publish("Repair", "could not create " + show(target), "", true);
                return;
            }
            openQuickOpenPath(target.wstring());
            publish("Repair", "edit " + show(target) + ", save it, and run Agent > Run Bounded Repair again.",
                    "  goal: what is wrong and what should happen.\r\n"
                    "  writable_files: the only files the model may change.\r\n"
                    "  checks: commands, as argument lists, that must exit with 0.\r\n"
                    "  model: an Ollama model installed on this machine, for example qwen3:8b.\r\n", false);
        });
        return;
    }

    // ---- Resolve what the IDE needs to know ----
    fs::path workspace = base;
    if (j.contains("workspace")) {
        const fs::path given = widen(text(j, "workspace"));
        if (given.empty()) { publish(tag, "\"workspace\" in the spec must be a folder path.", "", true); return; }
        workspace = resolved(given.is_absolute() ? given : base / given);
    }
    std::vector<fs::path> targets, involved;
    for (const auto& f : strings(j, "writable_files")) targets.push_back(resolved(workspace / widen(trim(f))));
    involved = targets;
    for (const auto& f : strings(j, "readable_files")) involved.push_back(resolved(workspace / widen(trim(f))));
    if (refuseUnsaved(involved)) return;

    const bool genesis = text(j, "backend") == "genesis";
    std::wstring endpoint = genesis ? std::wstring() : env(L"RAWRXD_REPAIR_ENDPOINT");
    std::wstring model = genesis ? std::wstring() : env(L"RAWRXD_REPAIR_MODEL");
    if (!genesis && model.empty() && trim(text(j, "model")).empty()) {
        model = h.lastModel;
        if (!prompt(m_hwndMain, plan ? L"Plan Task" : L"Run Bounded Repair", L"Ollama model to use, for example qwen3:8b", model)) return;
        h.lastModel = model;
    }
    const std::string shownModel = genesis ? std::string("Genesis") : model.empty() ? text(j, "model") : narrow(model);
    std::string shownEndpoint = endpoint.empty() ? text(j, "endpoint") : narrow(endpoint);
    if (shownEndpoint.empty()) shownEndpoint = "http://127.0.0.1:11434";

    j["workspace"] = show(workspace);
    const std::string snapshot = dump(j, 2);

    auto launch = [=, this]() {
        Host& hh = host();
        if (hh.job || refuseUnsaved(involved)) return;
        auto job = std::make_shared<Job>();
        job->plan = plan;
        job->targets = plan ? std::vector<fs::path>() : targets;
        job->dir = newRunDir();
        if (job->dir.empty() || !job->finished || !writeFile(job->dir / L"spec.json", snapshot)) {
            publish(tag, "could not create a run folder in the user profile.", "", true);
            return;
        }
        job->report = job->dir / (plan ? L"plan.json" : L"repair.json");
        if (!ensureHost(m_hwndMain)) { publish(tag, "could not start a background task.", "", true); return; }
        std::vector<std::wstring> args = {plan ? L"plan" : L"repair", (job->dir / L"spec.json").wstring(), job->dir.wstring(),
                                          L"--parent-pid", std::to_wstring(GetCurrentProcessId())};
        job->eventName = L"Local\\RawrXD.RepairCancel." + std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(hh.counter);
        job->cancelEvent = CreateEventW(nullptr, TRUE, FALSE, job->eventName.c_str());
        if (job->cancelEvent) args.insert(args.end(), {L"--cancel-event", job->eventName});
        if (!spec.empty()) args.insert(args.end(), {L"--protect", spec.wstring()});
        if (!endpoint.empty()) args.insert(args.end(), {L"--endpoint", endpoint});
        if (!model.empty()) args.insert(args.end(), {L"--model", model});

        Job* raw = job.get();
        hh.onLines = [raw, write, status, tag](const std::vector<std::string>& lines) {
            std::string out, last;
            for (const auto& l : lines) {
                const size_t a = l.find(' ');
                const std::string kind = l.substr(0, a);
                const std::string rest = a == std::string::npos ? std::string() : l.substr(a + 1);
                const size_t b = rest.find(' ');
                const std::string key = rest.substr(0, b);
                const std::string val = b == std::string::npos ? std::string() : rest.substr(b + 1);
                if (kind == "PROGRESS") { out += progressLine(key, val); last = trim(progressLine(key, val)); }
                else if (kind == "RESULT") { raw->result = key; raw->reason = val; }
                else if (kind == "ERROR") raw->lastError = rest;
            }
            if (!out.empty()) { write(out, false); status(tag + ": " + last); }
        };
        hh.onDone = [publish, refresh, tag, plan, genesis](Job& done) {
            std::string raw2;
            const Json r = readFile(done.report, raw2) ? Json::parse(raw2, nullptr, false) : Json();
            const std::string where = r.is_object() ? genesisBody(r) + "  Report: " + show(done.report) + "\r\n" : std::string();
            const std::string why = !done.error.empty() ? done.error : !done.reason.empty() ? done.reason
                                  : !done.lastError.empty() ? done.lastError : "rawrxd_repair.exe exited with code " + std::to_string(done.code);
            const std::string reloaded = plan ? std::string() : refresh(done);
            if (!r.is_object() || done.result.empty()) {
                publish(tag, "stopped unexpectedly: " + why,
                        (plan ? std::string() : "  The files may hold partial edits. Review them before continuing.\r\n") + reloaded, true);
                return;
            }
            if (genesis && done.code == RC_CLARIFY) {
                publish(tag, "Genesis abstained: " + why, "  No files were changed.\r\n" + reloaded + where, false);
                return;
            }
            if (plan) {
                switch (done.code) {
                case RC_OK: publish(tag, "plan ready (" + std::to_string(list(r, "steps").size()) + " steps).", planBody(r) + where, false); break;
                case RC_CLARIFY: publish(tag, "more information is needed.", block(text(r, "clarification"), "  ") + where, false); break;
                case RC_CANCELLED: publish(tag, "planning cancelled.", "", false); break;
                default: publish(tag, "planning failed: " + why, where, true);
                }
                return;
            }
            const std::string body = repairBody(r);
            const std::string blocker = flag(field(r, "blocker"), "escalated") ? blockerBody(r) : std::string();
            switch (done.code) {
            case RC_OK: publish(tag, "repair succeeded: " + why, body + reloaded + where, false); break;
            case RC_NOT_NEEDED: publish(tag, "no repair needed: " + why, body + reloaded + where, false); break;
            case RC_CANCELLED:
                publish(tag, "repair cancelled. The original files are in place.", body + reloaded + where, false);
                break;
            case RC_ROLLED_BACK:
                publish(tag, "repair failed and the original files were restored.", body + blocker + reloaded + where, true);
                break;
            case RC_ROLLBACK_FAILED:
                publish(tag, "repair failed and the original files could NOT be restored.", body + blocker + reloaded + where, true);
                break;
            case RC_REJECTED: publish(tag, "repair was rejected: " + why, reloaded + where, true); break;
            case RC_BACKEND: publish(tag, "model unavailable: " + why, reloaded + where, true); break;
            default: publish(tag, "repair error: " + why, body + blocker + reloaded + where, true);
            }
        };
        hh.holdFileSafety = [this, raw] { return !m_fileSafetyPromptActive && !m_currentFile.empty() && raw->isTarget(docPath(m_currentFile)); };
        hh.setHold = [this](bool on) { m_fileSafetyPromptActive = on; };
        hh.job = job;
        publish(tag, plan ? "planning with " + shownModel + "..." : "starting repair with " + shownModel + "...",
                (spec.empty() ? std::string() : "  Spec: " + show(spec) + "\r\n") + "  Use Agent > Cancel Repair to stop.\r\n", false);
        const HWND w = hh.window;
        std::thread([job, exe, args, w] {
            runHost(*job, exe, args, w);
            job->done = true;
            SetEvent(job->finished);
            PostMessageW(w, MSG_WAKE, 0, 0);
        }).detach();
    };

    if (plan) { launch(); return; }

    // A spec can run any program, so the user sees what it will do first.
    std::string goal = trim(text(j, "goal"));
    if (goal.empty()) goal = trim(text(j, "objective"));
    const auto files = strings(j, "writable_files");
    std::string summary = "  Spec:       " + show(spec) + "\r\n  Workspace:  " + show(workspace) + "\r\n  Goal:       " + goal +
                          "\r\n  Model:      " + shownModel + (genesis ? std::string(" (native engine)") : " at " + shownEndpoint) + "\r\n  May edit:   " + join(files) +
                          "\r\n  Attempts:   " + (text(j, "max_attempts").empty() ? std::string("3") : text(j, "max_attempts")) + "\r\n";
    if (genesis) {
        const Json& g = field(j, "genesis");
        summary += "  Tests:      " + text(g, "tests") + "\r\n  State:      " + text(g, "state") +
                   "\r\n  Checks:     build, test and verify the code Genesis generates\r\n";
    }
    for (const Json& c : list(j, "checks")) {
        summary += "  Check " + text(c, "name") + ":\r\n";
        for (const Json& s : list(c, "steps")) {
            std::string line;
            for (const auto& a : strings(s, "argv")) line += (line.empty() ? "" : " ") + narrow(quote(widen(a)));
            summary += "    " + line + "\r\n";
        }
    }
    publish(tag, "review this repair before it runs.", summary, false);
    showLocationPicker(L"Run bounded repair?",
                       {L"Run repair: may edit " + widen(join(files)) + L" and run " + std::to_wstring(list(j, "checks").size() + (genesis ? 3 : 0)) + L" check(s)",
                        L"Open the spec to review it", L"Cancel"},
                       [this, launch, spec, status](size_t i) {
        if (i == 0) launch();
        else if (i == 1) openQuickOpenPath(spec.wstring());
        else status("Repair: not started.");
    });
}
