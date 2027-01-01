// ============================================================================
// Win32IDE_Genesis.cpp - Connects the IDE to the Genesis engine.
// ============================================================================
// genesis.exe runs as a child process on a worker thread, so indexing a large
// repository never blocks the editor and a fault in the engine cannot take the
// IDE down. Each workspace keeps its symbol index, versioned knowledge store
// and persistent --mind session in the user profile, outside the workspace.
// ============================================================================

#include "Win32IDE.h"
#include "Win32IDE_CommandIDs.h"
#include "DialogBoxWithInput.h"
#include "IDELogger.h"
#include "NativeProfilePath.h"

#include <richedit.h>
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdlib>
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
using Args = std::vector<std::wstring>;

constexpr UINT MSG_DONE = WM_APP + 61;
constexpr size_t MAX_OUTPUT = 4 * 1024 * 1024;
constexpr size_t MAX_CORPUS = 1024 * 1024;  // limit of genesis --chat
constexpr wchar_t HOST_CLASS[] = L"RawrXD.GenesisHost";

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

std::wstring trim(const std::wstring& s) {
    const size_t a = s.find_first_not_of(L" \t\r\n");
    return a == std::wstring::npos ? std::wstring() : s.substr(a, s.find_last_not_of(L" \t\r\n") - a + 1);
}

bool present(const fs::path& p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }

std::string readFile(const fs::path& p) {
    std::string out;
    HANDLE f = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return out;
    char buf[16384];
    DWORD got = 0;
    while (out.size() <= MAX_CORPUS && ReadFile(f, buf, sizeof buf, &got, nullptr) && got) out.append(buf, got);
    CloseHandle(f);
    return out;
}

bool writeFile(const fs::path& p, const std::string& data) {
    HANDLE f = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    DWORD put = 0;
    const bool ok = WriteFile(f, data.data(), static_cast<DWORD>(data.size()), &put, nullptr) && put == data.size();
    return CloseHandle(f) && ok;
}

// An explicit override wins. Otherwise genesis.exe sits beside the IDE or in
// the CMake output directory of the same build tree.
fs::path findEngine() {
    wchar_t buf[4096] = {};
    const DWORD n = GetEnvironmentVariableW(L"RAWRXD_GENESIS_EXE", buf, 4096);
    if (n > 0) return n < 4096 && present(buf) ? fs::path(buf) : fs::path();
    const DWORD len = GetModuleFileNameW(nullptr, buf, 4096);
    if (!len || len >= 4096) return {};
    const fs::path dir = fs::path(buf).parent_path();
    const fs::path config = dir.filename();
    for (const fs::path& c : {dir / L"genesis.exe", dir / L"genesis" / L"genesis.exe",
                              dir / L"genesis" / L"Release" / L"genesis.exe",
                              dir.parent_path().parent_path() / L"genesis" / config / L"genesis.exe",
                              dir.parent_path().parent_path() / L"genesis" / L"Release" / L"genesis.exe"}) {
        if (present(c)) return c;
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

// Splits on spaces. Double quotes group words and are removed.
Args splitArgs(const std::wstring& s) {
    Args out;
    std::wstring cur;
    bool quoted = false, any = false;
    for (wchar_t c : s) {
        if (c == L'"') { quoted = !quoted; any = true; }
        else if (!quoted && (c == L' ' || c == L'\t')) {
            if (any) out.push_back(cur);
            cur.clear(); any = false;
        } else { cur += c; any = true; }
    }
    if (any) out.push_back(cur);
    return out;
}

struct Result {
    DWORD code = 1;
    bool cancelled = false;
    std::string error;
    std::string raw;
    std::vector<std::string> lines;

    bool ok() const { return code == 0 && error.empty() && !cancelled; }
    std::string value(const std::string& key) const {
        for (const auto& l : lines) if (l.compare(0, key.size() + 1, key + "=") == 0) return l.substr(key.size() + 1);
        return {};
    }
    std::string reason() const {
        if (cancelled) return "cancelled";
        if (!error.empty()) return error;
        for (const auto& l : lines) if (l.rfind("[FAIL] ", 0) == 0) return l.substr(7);
        return "genesis.exe exited with code " + std::to_string(code);
    }
};

// Drops the engine's startup and persistence trace lines.
std::vector<std::string> cleanLines(const std::string& raw) {
    std::vector<std::string> all, out;
    size_t at = 0;
    while (at < raw.size()) {
        size_t end = raw.find('\n', at);
        if (end == std::string::npos) end = raw.size();
        std::string l = raw.substr(at, end - at);
        at = end + 1;
        while (!l.empty() && (l.back() == '\r' || l.back() == ' ')) l.pop_back();
        if (!l.empty()) all.push_back(std::move(l));
    }
    size_t first = 0;
    for (size_t i = 0; i < all.size(); ++i) if (all[i] == "MODE_DISPATCH_BEGIN") { first = i + 1; break; }
    bool loading = false;
    for (size_t i = first; i < all.size(); ++i) {
        const std::string& l = all[i];
        if (l == "LOAD_ARGS_OK") { loading = true; continue; }
        if (loading) {
            if (l == "LOAD_COMMIT") {
                loading = false;
                if (i + 1 < all.size() && all[i + 1].find_first_not_of("0123456789") == std::string::npos) ++i;
                continue;
            }
            if (l.rfind("[FAIL]", 0) != 0) continue;
            loading = false;
        }
        if (l == "ARGV_ALLOCATED" || l == "ARGV_RELEASED" || l == "PROCESS_EXIT" || l == "PARSE_BAD" ||
            l.rfind("[OK] Genesis pipeline", 0) == 0 || l.rfind("[DBG]", 0) == 0) continue;
        out.push_back(l);
    }
    return out;
}

struct Job {
    std::mutex lock;
    HANDLE job = nullptr;
    bool cancel = false;
    std::atomic<bool> done{false};
    Result result;

    void stop() {
        std::lock_guard<std::mutex> g(lock);
        cancel = true;
        if (job) TerminateJobObject(job, 1);
    }
};

Result runEngine(Job& job, const fs::path& exe, const Args& args, const fs::path& cwd) {
    Result r;
    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) { r.error = "could not create a pipe"; return r; }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    HANDLE in = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);

    // Only these two handles reach the child.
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
    const bool listed = InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &size) != FALSE;
    if (listed) UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit,
                                          (in == INVALID_HANDLE_VALUE ? 1 : 2) * sizeof(HANDLE), nullptr, nullptr);

    std::wstring cmd = quote(exe.wstring());
    for (const auto& a : args) cmd += L" " + quote(a);
    HANDLE group = CreateJobObjectW(nullptr, nullptr);
    if (group) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};
        lim.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(group, JobObjectExtendedLimitInformation, &lim, sizeof lim);
    }
    PROCESS_INFORMATION pi{};
    const bool started = group && listed &&
        CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE,
                       CREATE_NO_WINDOW | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT, nullptr, cwd.c_str(),
                       &si.StartupInfo, &pi);
    const DWORD why = GetLastError();
    if (listed) DeleteProcThreadAttributeList(si.lpAttributeList);
    CloseHandle(wr);
    if (in != INVALID_HANDLE_VALUE) CloseHandle(in);
    if (!started) {
        CloseHandle(rd);
        if (group) CloseHandle(group);
        r.error = "could not start genesis.exe (error " + std::to_string(why) + ")";
        return r;
    }
    if (!AssignProcessToJobObject(group, pi.hProcess)) {
        TerminateProcess(pi.hProcess, 1);
        r.error = "could not supervise genesis.exe";
    }
    {
        std::lock_guard<std::mutex> g(job.lock);
        job.job = group;
        if (job.cancel) TerminateJobObject(group, 1);
    }
    ResumeThread(pi.hThread);
    std::string raw;
    char buf[8192];
    DWORD got = 0;
    while (ReadFile(rd, buf, sizeof buf, &got, nullptr) && got)
        if (raw.size() < MAX_OUTPUT) raw.append(buf, got);
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &r.code);
    {
        std::lock_guard<std::mutex> g(job.lock);
        r.cancelled = job.cancel;
        job.job = nullptr;
    }
    CloseHandle(rd);
    CloseHandle(group);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    r.raw = raw;
    r.lines = cleanLines(raw);
    return r;
}

struct Relation {
    std::wstring file;  // relative to the workspace
    int line = 0;
    std::string context, kind;
};

// "REL path:line [context] kind symbol". Paths may contain spaces.
bool parseRelation(const std::string& l, Relation& out) {
    if (l.rfind("REL ", 0) != 0) return false;
    for (size_t c = l.find(':', 4); c != std::string::npos; c = l.find(':', c + 1)) {
        size_t e = c + 1;
        while (e < l.size() && l[e] >= '0' && l[e] <= '9') ++e;
        if (e == c + 1 || e >= l.size() || l[e] != ' ' || e - c > 10) continue;
        std::vector<std::string> words;
        for (size_t a = e + 1; a < l.size();) {
            size_t b = l.find(' ', a);
            if (b == std::string::npos) b = l.size();
            words.push_back(l.substr(a, b - a));
            a = b + 1;
        }
        if (words.size() < 2 || words.size() > 3) return false;
        out.file = widen(l.substr(4, c - 4));
        std::replace(out.file.begin(), out.file.end(), L'/', L'\\');
        if (out.file.empty() || out.file[0] == L'\\' || out.file.find(L':') != std::wstring::npos ||
            (L"\\" + out.file + L"\\").find(L"\\..\\") != std::wstring::npos) return false;
        out.line = std::atoi(l.c_str() + c + 1);
        out.context = words.size() == 3 ? words[0] : std::string();
        out.kind = words[words.size() - 2];
        return out.line > 0;
    }
    return false;
}

std::wstring editorText(HWND editor, int& a, int& b) {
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
    a = (std::min)(static_cast<int>(cr.cpMin), static_cast<int>(text.size()));
    b = (std::min)(static_cast<int>(cr.cpMax), static_cast<int>(text.size()));
    return text;
}

bool isIdent(wchar_t c) { return (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') || c == L'_'; }

std::wstring selection(HWND editor) {
    int a, b;
    const std::wstring t = editorText(editor, a, b);
    if (b <= a || b - a > 1000) return {};
    std::wstring s = trim(t.substr(a, b - a));
    return s.find_first_of(L"\r\n") == std::wstring::npos ? s : std::wstring();
}

std::wstring symbolAtCaret(HWND editor) {
    int a, b;
    const std::wstring t = editorText(editor, a, b);
    if (b > a) return b - a <= 63 ? trim(t.substr(a, b - a)) : std::wstring();
    while (a > 0 && isIdent(t[a - 1])) --a;
    while (b < static_cast<int>(t.size()) && isIdent(t[b])) ++b;
    return t.substr(a, b - a);
}

// Selects the symbol on a one-based line, counting real line breaks so that
// wrapped lines do not shift the target.
void selectOnLine(HWND editor, int line, const std::wstring& symbol) {
    int a, b;
    const std::wstring t = editorText(editor, a, b);
    size_t at = 0;
    for (int i = 1; i < line; ++i) {
        at = t.find_first_of(L"\r\n", at);
        if (at == std::wstring::npos) return;
        at += t[at] == L'\r' && at + 1 < t.size() && t[at + 1] == L'\n' ? 2 : 1;
    }
    size_t end = t.find_first_of(L"\r\n", at);
    if (end == std::wstring::npos) end = t.size();
    CHARRANGE cr{static_cast<LONG>(at), static_cast<LONG>(at)};
    for (size_t h = t.find(symbol, at); !symbol.empty() && h != std::wstring::npos && h + symbol.size() <= end; h = t.find(symbol, h + 1)) {
        if ((h > at && isIdent(t[h - 1])) || (h + symbol.size() < end && isIdent(t[h + symbol.size()]))) continue;
        cr = {static_cast<LONG>(h), static_cast<LONG>(h + symbol.size())};
        break;
    }
    SendMessageW(editor, EM_EXSETSEL, 0, reinterpret_cast<LPARAM>(&cr));
    SendMessageW(editor, EM_SCROLLCARET, 0, 0);
}

bool prompt(HWND owner, const wchar_t* title, const wchar_t* label, std::wstring& value) {
    std::vector<wchar_t> buf(8192, L'\0');
    wcsncpy_s(buf.data(), buf.size(), value.c_str(), _TRUNCATE);
    if (owner) SetActiveWindow(owner);
    if (!DialogBoxWithInput(title, label, buf.data(), static_cast<int>(buf.size()))) return false;
    value = trim(buf.data());
    return !value.empty();
}

// Per-workspace state directory inside the user profile.
fs::path stateDir(std::wstring root) {
    if (!root.empty()) CharLowerBuffW(root.data(), static_cast<DWORD>(root.size()));
    uint64_t h = 14695981039346656037ull;
    for (wchar_t c : root) { h ^= c; h *= 1099511628211ull; }
    wchar_t name[24];
    swprintf_s(name, L"%016llx", static_cast<unsigned long long>(h));
    return RawrXD::NativeProfile::directory() / L"genesis" / name;
}

using Work = std::function<Result(Job&)>;
using Done = std::function<void(const Result&)>;

struct Host {
    HWND window = nullptr;
    std::shared_ptr<Job> job;
    Done done;
    std::wstring lastEval, lastAsk, lastCommand, lastSession, lastScene, generatedFor;
};
Host& host() { static Host h; return h; }

LRESULT CALLBACK hostProc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
    if (m != MSG_DONE) return DefWindowProcW(w, m, wp, lp);
    Host& h = host();
    if (h.job && h.job->done) {
        auto job = std::move(h.job);
        Done done = std::move(h.done);
        h.job.reset();
        h.done = nullptr;
        if (done) done(job->result);
    }
    return 0;
}

bool start(Work work, Done done) {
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
    auto job = std::make_shared<Job>();
    h.job = job;
    h.done = std::move(done);
    const HWND w = h.window;
    std::thread([job, work = std::move(work), w] {
        job->result = work(*job);
        job->done = true;
        PostMessageW(w, MSG_DONE, 0, 0);
    }).detach();
    return true;
}

std::string joined(const std::vector<std::string>& lines) {
    std::string out;
    for (const auto& l : lines) out += "  " + l + "\r\n";
    return out;
}

void ramf(Args& a, const std::wstring& c) { a.insert(a.end(), {L"--ramf", L"knowledge.ramf", c}); }

bool hasKey(const Result& keys, const std::string& key) {
    const std::string prefix = "KEY " + key + " ";
    return std::any_of(keys.lines.begin(), keys.lines.end(), [&](const std::string& l) { return l.rfind(prefix, 0) == 0; });
}

// Lists the keys of the store. A store that does not exist yet has none.
Result storeKeys(Job& j, const fs::path& exe, const fs::path& dir) {
    if (!present(dir / L"knowledge.ramf")) { Result r; r.code = 0; return r; }
    Args a;
    ramf(a, L"keys");
    return runEngine(j, exe, a, dir);
}

// Runs a command with the workspace's learned skills loaded.
Result withSkills(Job& j, const fs::path& exe, const fs::path& dir, const Args& args) {
    Result keys = storeKeys(j, exe, dir);
    if (!keys.ok()) return keys;
    Args all;
    if (hasKey(keys, "skills")) ramf(all, L"loadskills skills");
    all.insert(all.end(), args.begin(), args.end());
    Result r = runEngine(j, exe, all, dir);
    r.lines.erase(std::remove_if(r.lines.begin(), r.lines.end(), [](const std::string& l) { return l.rfind("REPLAY_SKILLS=", 0) == 0; }), r.lines.end());
    return r;
}

Result problem(const std::string& text) { Result r; r.error = text; return r; }

// Mind replies use "key value" lines. The last match is the engine field,
// after the telemetry block that --mind also prints.
std::string mindField(const Result& r, const std::string& key) {
    const std::string prefix = key + " ";
    std::string found;
    for (const auto& l : r.lines) if (l.compare(0, prefix.size(), prefix) == 0) found = l.substr(prefix.size());
    return found;
}

bool mindHead(const std::wstring& s) {
    std::wstring head;
    for (wchar_t c : s) {
        if (c == L' ' || c == L'\t') break;
        head += (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c - L'A' + L'a') : c;
    }
    return head == L"ask" || head == L"question" || head == L"tell" || head == L"say" ||
           head == L"synthesize" || head == L"synth" || head == L"program-ask" ||
           head == L"program" || head == L"code" || head == L"texture" || head == L"tex" ||
           head == L"uvtex" || head == L"graphics-ask" || head == L"graphics" ||
           head == L"art-spec" || head == L"visual-spec" || head == L"art-compose" ||
           head == L"compose-art" || head == L"repair-c" || head == L"compile-repair" ||
           head == L"diagnose-c" || head == L"compiler-repair" ||
           head == L"synth-flow" || head == L"synth-ds" || head == L"synth-mod" ||
           head == L"scene" || head == L"shape" || head == L"noise" ||
           head == L"understand" || head == L"recur-eval" || head == L"science" ||
           head == L"emit-lang" || head == L"emit-skill" || head == L"emit-header" ||
           head == L"emit-prog" || head == L"complete" || head == L"complete-code" ||
           head == L"continue-code" || head == L"digest" || head == L"digest-inventory" ||
           head == L"digest-model" || head == L"repo-sem" || head == L"repo-ask" || head == L"algo-induce" ||
           head == L"app-synth" || head == L"xlate" || head == L"light" ||
           head == L"material" || head == L"relate" || head == L"causal" ||
           head == L"cx-solve" || head == L"xfer" ||
           head == L"gmg" || head == L"manifest-gen" || head == L"capability-gen" ||
           head == L"gnut" || head == L"toolchain" ||
           head == L"c" || head == L"cpp" || head == L"python" || head == L"py" ||
           head == L"js" || head == L"ts" || head == L"cs" || head == L"java" ||
           head == L"rust" || head == L"masm" || head == L"hlsl" ||
           head == L"think" || head == L"refactor" || head == L"explain-code" ||
           head == L"refactor-code" || head == L"rename-code" || head == L"fix-code" ||
           head == L"code-action" || head == L"hover-code" || head == L"hover" ||
           head == L"task-run" || head == L"task" || head == L"task-plan" ||
           head == L"masm-toolchain" || head == L"masm-build" || head == L"toolchain-status" ||
           head == L"gnut" || head == L"verify-skill" || head == L"correct" ||
           head == L"compositions" || head == L"context-ask" || head == L"context-status";
}

// GMG mind replies print "verified 1" only after independent acceptance.
bool gmgVerified(const Result& r) { return mindField(r, "verified") == "1"; }

bool gmgTelemetryLine(const std::string& line) {
    if (line.rfind("SEMANTIC_", 0) == 0 || line.rfind("decision ", 0) == 0 ||
        line.rfind("reason ", 0) == 0 || line.rfind("[FAIL] ", 0) == 0)
        return true;
    return line.find('=') != std::string::npos && line.find(' ') == std::string::npos;
}

// Extract generated source from a verified GMG reply. Unverified programs are
// dropped so the editor never receives a failed manifestation.
std::string verifiedGmgSource(const Result& r) {
    if (!gmgVerified(r)) return {};
    const std::string& raw = r.raw.empty() ? std::string() : r.raw;
    std::vector<std::string> lines = r.lines;
    if (lines.empty() && !raw.empty()) {
        size_t at = 0;
        while (at < raw.size()) {
            size_t end = raw.find('\n', at);
            if (end == std::string::npos) end = raw.size();
            std::string l = raw.substr(at, end - at);
            if (!l.empty() && l.back() == '\r') l.pop_back();
            lines.push_back(std::move(l));
            at = end + 1;
        }
    }
    std::string src;
    bool on = false;
    for (const auto& l : lines) {
        if (!on) {
            if (l.compare(0, 8, "program ") == 0) {
                on = true;
                src = l.substr(8);
            }
            continue;
        }
        if (gmgTelemetryLine(l) || l.compare(0, 8, "program ") == 0) break;
        src.push_back('\n');
        src += l;
    }
    while (!src.empty() && (src.back() == '\n' || src.back() == '\r' || src.back() == ' ')) src.pop_back();
    return src;
}

GenesisGeneratedArtifact verifiedGmgArtifact(const Result& r) {
    GenesisGeneratedArtifact art;
    art.source = verifiedGmgSource(r);
    if (art.source.empty()) return art;
    if (art.source.back() != '\n') art.source.push_back('\n');
    const std::string name = mindField(r, "name");
    art.name = name.empty() ? "generated.c" : name + ".c";
    art.language = "c";
    return art;
}

bool validSession(const std::wstring& name) {
    if (name.empty() || name.size() > 32) return false;
    for (wchar_t c : name)
        if (!((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9'))) return false;
    return true;
}

// One mind root and session identity per workspace, reused across asks.
fs::path mindRoot(const fs::path& dir) { return dir / L"mind"; }

std::wstring loadMindSession(const fs::path& mind) {
    const fs::path idFile = mind / L"ide.session";
    if (present(idFile)) {
        std::wstring name = trim(widen(readFile(idFile)));
        if (validSession(name)) {
            CharLowerBuffW(name.data(), static_cast<DWORD>(name.size()));
            return name;
        }
    }
    if (!writeFile(idFile, "ide")) return {};
    return L"ide";
}

std::wstring mindRequest(const std::wstring& session, const std::wstring& user) {
    const std::wstring body = mindHead(user) ? user : L"ask " + user;
    return L"session " + session + L" " + body;
}

std::string mindBody(const Result& r, const std::string& session, const std::string& file,
                     const std::string& sel, const std::string& contextNote) {
    std::string body = "  session " + session + "\r\n";
    if (!file.empty()) body += "  file " + file + "\r\n";
    if (!sel.empty()) body += "  selection " + sel + "\r\n";
    if (!contextNote.empty()) body += "  context " + contextNote + "\r\n";
    const std::string decision = mindField(r, "decision");
    std::string answer = mindField(r, "answer");
    if (answer.empty()) answer = mindField(r, "final_answer");
    const std::string reason = mindField(r, "reason");
    const std::string error = mindField(r, "error");
    if (!decision.empty()) body += "  decision " + decision + "\r\n";
    if (!answer.empty()) body += "  answer " + answer + "\r\n";
    if (!reason.empty()) body += "  reason " + reason + "\r\n";
    if (!error.empty()) body += "  error " + error + "\r\n";
    return body;
}

// The selection, or the whole document when nothing is selected.
std::string documentText(HWND editor) {
    int a, b;
    std::wstring t = editorText(editor, a, b);
    if (b > a) t = t.substr(a, b - a);
    std::replace(t.begin(), t.end(), L'\r', L'\n');
    std::string text = narrow(trim(t));
    return text.empty() ? text : text + "\n";
}

// A generated file that no open tab already shows.
fs::path freshFile(const fs::path& dir, const std::wstring& stem, const wchar_t* ext) {
    std::error_code ec;
    fs::create_directories(dir, ec);
    for (int i = 1;; ++i) {
        fs::path p = dir / (stem + (i == 1 ? L"" : L"-" + std::to_wstring(i)) + ext);
        if (!present(p)) return p;
    }
}

}  // namespace

void Win32IDE::handleGenesisCommand(int commandId)
{
    Host& h = host();
    auto status = [this](const std::string& text) {
        SendMessageW(m_hwndStatusBar, SB_SETTEXTW, 0, reinterpret_cast<LPARAM>(widen(text).c_str()));
    };
    auto publish = [this, status](const std::string& title, const std::string& body, bool error) {
        const std::string text = "[Genesis] " + title + "\r\n" + body;
        ensurePanelVisible();
        switchPanelTab(PanelTab::Output);
        const auto it = m_outputWindows.find(error ? "Errors" : "Output");
        const bool shared = it != m_outputWindows.end() && it->second == m_hwndPanelOutput;
        appendToOutput(text, error ? "Errors" : "Output", error ? OutputSeverity::Error : OutputSeverity::Info);
        if (!shared && m_hwndPanelOutput && IsWindow(m_hwndPanelOutput)) {
            appendText(m_hwndPanelOutput, text);
            SendMessageW(m_hwndPanelOutput, WM_VSCROLL, SB_BOTTOM, 0);
        }
        status("Genesis: " + title);
        if (error) LOG_WARNING("GENESIS " + title); else LOG_INFO("GENESIS " + title);
    };
    auto fail = [publish](const std::string& what, const Result& r) {
        std::string body = r.cancelled ? "" : joined(r.lines);
        if (!r.cancelled && r.reason() == "corrupt RAMF store") body += "  Use Genesis > Recover Knowledge to restore the backup.\r\n";
        publish(what + (r.cancelled ? " cancelled." : " failed: " + r.reason()), body, !r.cancelled);
    };

    if (commandId == IDM_GENESIS_CANCEL) {
        if (h.job) { h.job->stop(); status("Genesis: cancelling..."); }
        else status("Genesis: nothing is running.");
        return;
    }
    if (h.job) { status("Genesis is busy. Wait for it or use Genesis > Cancel."); return; }
    const fs::path exe = findEngine();
    if (exe.empty()) {
        publish("genesis.exe was not found.", "  Build the 'genesis' target, place genesis.exe beside the IDE, or set RAWRXD_GENESIS_EXE.\r\n", true);
        return;
    }
    std::wstring root = quickOpenRoot();
    // A generated file open in the editor still belongs to the workspace that made it.
    if (!h.generatedFor.empty() && _wcsicmp(root.c_str(), (stateDir(h.generatedFor) / L"generated").c_str()) == 0) root = h.generatedFor;
    const fs::path dir = stateDir(root);
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (!present(dir)) { publish("cannot create " + narrow(dir.wstring()), "", true); return; }
    const fs::path index = dir / L"index";
    const bool indexed = present(index / L"index.gix");
    const bool learned = present(dir / L"knowledge.ramf");
    if (!learned && present(dir / L"knowledge.ramf.bak") &&
        (commandId == IDM_GENESIS_LEARN || commandId == IDM_GENESIS_TRAIN)) {
        // A new store would replace the only remaining copy.
        publish("the knowledge store is missing. Use Genesis > Recover Knowledge to restore its backup.", "", true);
        return;
    }

    auto launch = [status, publish](const std::string& what, Work work, Done done) {
        status("Genesis: " + what + "...");
        if (!start(std::move(work), std::move(done))) publish("could not start a background task.", "", true);
    };
    auto simple = [launch, exe](const std::string& what, Args args, fs::path cwd, Done done) {
        launch(what, [exe, args, cwd](Job& j) { return runEngine(j, exe, args, cwd); }, std::move(done));
    };
    auto skilled = [launch, exe, dir](const std::string& what, Args args, Done done) {
        launch(what, [exe, dir, args](Job& j) { return withSkills(j, exe, dir, args); }, std::move(done));
    };
    auto provenance = [this] {
        std::string who = narrow(fs::path(widen(m_currentFile, CP_ACP)).filename().wstring());
        for (char& c : who) if (static_cast<unsigned char>(c) <= ' ' || c == 127) c = '_';
        if (who.empty()) who = "untitled";
        who.resize((std::min<size_t>)(who.size(), 40));
        return who;
    };
    auto show = [this, publish, root](const fs::path& file) {
        host().generatedFor = root;
        if (!openQuickOpenPath(file.wstring())) { publish("could not open " + narrow(file.wstring()), "", true); return false; }
        SetFocus(m_hwndEditor);
        return true;
    };
    const Args ingest = {L"--ingest", root, index.wstring()};

    auto open = [this, root, publish](const Relation& rel, const std::wstring& symbol) {
        const std::wstring path = (fs::path(root) / rel.file).wstring();
        if (!openQuickOpenPath(path)) { publish("could not open " + narrow(path), "", true); return; }
        selectOnLine(m_hwndEditor, rel.line, symbol);
        SetFocus(m_hwndEditor);
    };
    auto lookup = [=](const std::wstring& symbol, bool definitionOnly) {
        Work work = [=](Job& j) {
            Result r = runEngine(j, exe, {L"--refresh", root, index.wstring()}, dir);
            if (!r.ok()) return r;
            const Args find = {L"--lookup", index.wstring(), symbol};
            r = runEngine(j, exe, find, dir);
            if (r.code != 8 || r.cancelled) return r;
            // A damaged shard is only noticed on lookup.
            r = runEngine(j, exe, ingest, dir);
            return r.ok() ? runEngine(j, exe, find, dir) : r;
        };
        launch((indexed ? "looking up " : "indexing the workspace for ") + narrow(symbol), work, [=](const Result& r) {
            const std::string name = narrow(symbol);
            if (r.code == 9 && r.reason() == "symbol not found") {
                publish("'" + name + "' is not in the index. Save the file that contains it and try again.", "", false);
                return;
            }
            if (!r.ok()) { fail("Symbol lookup", r); return; }
            std::vector<Relation> rels;
            for (const auto& l : r.lines) { Relation rel; if (parseRelation(l, rel)) rels.push_back(rel); }
            if (definitionOnly) {
                rels.erase(std::remove_if(rels.begin(), rels.end(), [](const Relation& x) { return x.kind != "defines"; }), rels.end());
                if (rels.empty()) { publish("no definition of '" + name + "' is in the index.", "", false); return; }
                if (rels.size() == 1) {
                    open(rels[0], symbol);
                    status("Genesis: " + name + " defined at " + narrow(rels[0].file) + ":" + std::to_string(rels[0].line));
                    LOG_INFO("GENESIS definition " + name);
                    return;
                }
            }
            publish(name + ": " + r.value("LOOKUP_DEFINES") + " definitions, " + r.value("LOOKUP_CALLS") + " calls, " +
                    r.value("LOOKUP_REFERENCES") + " references", joined(r.lines), false);
            std::vector<std::wstring> labels;
            for (const auto& x : rels) {
                std::string what = x.kind == "defines" ? "definition" : x.kind == "calls" ? "called" : "referenced";
                if (x.kind != "defines" && !x.context.empty()) what += " in " + x.context;
                labels.push_back(x.file + L":" + std::to_wstring(x.line) + L"    " + widen(what));
            }
            showLocationPicker(symbol, labels, [open, rels, symbol](size_t i) { open(rels[i], symbol); });
        });
    };

    auto runMindText = [=, this](const std::string& what, const std::wstring& req) {
        const fs::path mind = mindRoot(dir);
        std::error_code mec;
        fs::create_directories(mind, mec);
        const std::wstring session = loadMindSession(mind);
        std::wstring full = L"session " + session + L" " + req;
        launch(what, [=](Job& j) {
            return runEngine(j, exe, {L"--mind", mind.wstring(), full}, mind);
        }, [=, this](const Result& r) {
            std::string body;
            const std::string dec = mindField(r, "decision");
            const std::string ans = mindField(r, "answer").empty() ? mindField(r, "final_answer") : mindField(r, "answer");
            const std::string rsn = mindField(r, "reason");
            std::string text = mindField(r, "detail");
            std::string sig = mindField(r, "signature");
            body += "  session " + narrow(session) + "\r\n";
            if (!sig.empty()) body += "  signature " + sig + "\r\n";
            if (!text.empty()) body += "  " + text + "\r\n";
            if (!dec.empty()) body += "  decision " + dec + "\r\n";
            if (!ans.empty()) body += "  answer " + ans + "\r\n";
            if (!rsn.empty()) body += "  reason " + rsn + "\r\n";
            std::vector<GenesisGeneratedArtifact> arts = parseGenesisGeneratedArtifacts(r.raw);
            if (!arts.empty()) {
                publishGenesisGeneratedArtifacts(arts);
                createGenesisSourceControls();
                adoptGenesisGeneratedArtifacts();
                for (const auto& a : arts) body += "  artifact " + a.name + " (use Preview Diff / Replace Selection / Insert at Cursor)\r\n";
            } else {
                publishGenesisGeneratedArtifacts({});
                clearGenesisGeneratedArtifacts();
            }
            if (r.cancelled || !r.ok()) { fail(what + " failed", r); return; }
            if (dec == "abstain") publish(narrow(req) + ": abstain", body, false);
            else publish(narrow(req), body, false);
        });
    };
    auto absCurrentFile = [=](const char*) -> std::string {
        if (m_currentFile.empty()) return std::string();
        fs::path p(widen(m_currentFile, CP_ACP));
        if (!p.is_absolute()) p = fs::path(root) / p;
        return narrow(p.wstring());
    };


    switch (commandId) {
    case IDM_GENESIS_FIND_SYMBOL: {
        std::wstring s = symbolAtCaret(m_hwndEditor);
        if (prompt(m_hwndMain, L"Genesis: Find Symbol", L"Symbol to find in the workspace", s)) lookup(s, false);
        break;
    }
    case IDM_GENESIS_DEFINITION: {
        std::wstring s = symbolAtCaret(m_hwndEditor);
        if (!s.empty() || prompt(m_hwndMain, L"Genesis: Go to Definition", L"Symbol to find in the workspace", s)) lookup(s, true);
        break;
    }
    case IDM_GENESIS_INDEX:
        simple("indexing " + narrow(root), ingest, dir, [=](const Result& r) {
            if (!r.ok()) { fail("Indexing", r); return; }
            publish("indexed " + r.value("INGEST_FILES") + " files, " + r.value("INGEST_DEFINES") + " definitions in " + narrow(root),
                    joined(r.lines), false);
        });
        break;
    case IDM_GENESIS_EVAL: {
        std::wstring s = selection(m_hwndEditor);
        if (s.empty()) s = h.lastEval;
        if (!prompt(m_hwndMain, L"Genesis: Evaluate", L"Integer expression, for example (6 + 1) * 6", s)) break;
        h.lastEval = s;
        skilled("evaluating", {L"--eval", s}, [=](const Result& r) {
            if (!r.ok()) { fail("Evaluation", r); return; }
            publish(narrow(s) + " = " + r.value("RESULT"), "", false);
        });
        break;
    }
    case IDM_GENESIS_LEARN: {
        const std::string text = documentText(m_hwndEditor);
        if (text.empty()) { publish("open a document or select text to learn from.", "", true); break; }
        const std::string who = provenance();
        launch("learning", [=](Job& j) {
            std::string corpus;
            const Result keys = storeKeys(j, exe, dir);
            if (!keys.ok()) return keys;
            if (hasKey(keys, "corpus")) {
                Args get;
                ramf(get, L"getfile corpus corpus.txt");
                Result r = runEngine(j, exe, get, dir);
                if (!r.ok()) return r;
                corpus = readFile(dir / L"corpus.txt");
            }
            corpus += text;
            Result r;
            if (corpus.size() > MAX_CORPUS) { r.error = "the knowledge corpus is limited to 1 MiB"; return r; }
            if (!writeFile(dir / L"corpus.txt", corpus)) { r.error = "could not write the corpus"; return r; }
            Args args = {L"--learn", L"corpus.txt"};
            ramf(args, L"as ide " + widen(who));
            ramf(args, L"begin");
            ramf(args, L"putfile corpus corpus.txt");
            ramf(args, L"savegraph graph");
            ramf(args, L"commit");
            ramf(args, L"backup");
            return runEngine(j, exe, args, dir);
        }, [=](const Result& r) {
            if (!r.ok()) { fail("Learning", r); return; }
            publish("learned from " + who + " (knowledge version " + r.value("RAMF_VERSION") + ").", "", false);
        });
        break;
    }
    case IDM_GENESIS_ASK: {
        const std::wstring selected = selection(m_hwndEditor);
        std::wstring s = selected;
        if (s.empty()) s = h.lastAsk;
        if (!prompt(m_hwndMain, L"Genesis: Ask", L"Question, GMG request, a tell statement, or a proof such as: is-a sparrow animal", s)) break;
        h.lastAsk = s;
        const bool proof = s.rfind(L"is-a ", 0) == 0;
        if (proof) {
            if (!learned) { publish("nothing learned yet. Use Genesis > Learn from Document first.", "", true); break; }
            Args args;
            ramf(args, L"loadgraph graph");
            args.insert(args.end(), {L"--prove", s});
            launch("asking", [=](Job& j) {
                Result keys = storeKeys(j, exe, dir);
                if (!keys.ok()) return keys;
                if (!hasKey(keys, "corpus")) return problem("nothing learned yet. Use Genesis > Learn from Document first.");
                return runEngine(j, exe, args, dir);
            }, [=](const Result& r) {
                if (!r.ok()) { fail("Question", r); return; }
                const std::string depth = r.value("PROOF_DEPTH");
                publish(narrow(s) + ": " + r.value("PROOF") + (depth.empty() || depth == "0" ? "" : " (" + depth + (depth == "1" ? " hop)" : " hops)")), "", false);
            });
            break;
        }
        const fs::path mind = mindRoot(dir);
        fs::create_directories(mind, ec);
        if (!present(mind)) { publish("cannot create " + narrow(mind.wstring()), "", true); break; }
        const std::wstring session = loadMindSession(mind);
        if (session.empty()) { publish("cannot persist the Genesis mind session identity.", "", true); break; }
        std::wstring filePath;
        if (!m_currentFile.empty()) {
            filePath = widen(m_currentFile, CP_ACP);
            std::error_code absEc;
            const fs::path opened(filePath);
            if (!filePath.empty() && !opened.is_absolute()) filePath = fs::absolute(fs::path(root) / opened, absEc).wstring();
        }
        const std::string fileName = filePath.empty() ? std::string() : narrow(fs::path(filePath).filename().wstring());
        const std::string selText = (selected.empty() || selected == s) ? std::string() : narrow(selected);
        const std::wstring request = mindRequest(session, s);
        launch("asking", [=](Job& j) {
            std::string contextNote;
            if (!filePath.empty() && present(filePath)) {
                Result ctx = runEngine(j, exe, {L"--mind", mind.wstring(), L"session " + session + L" context-load " + filePath}, mind);
                if (ctx.cancelled) return ctx;
                const std::string ctxDecision = mindField(ctx, "decision");
                if (!ctx.ok() || ctxDecision == "abstain" || ctxDecision.empty())
                    contextNote = "file context was not loaded: " + (mindField(ctx, "reason").empty() ? (mindField(ctx, "error").empty() ? ctx.reason() : mindField(ctx, "error")) : mindField(ctx, "reason"));
                else contextNote = "loaded " + narrow(fs::path(filePath).filename().wstring());
            }
            if (!selText.empty()) {
                const fs::path selFile = mind / L"ide.selection.txt";
                if (!writeFile(selFile, selText + "\n")) return problem("could not write the selection context");
                Result extra = runEngine(j, exe, {L"--mind", mind.wstring(), L"session " + session + L" context-append " + selFile.wstring()}, mind);
                if (extra.cancelled) return extra;
                const std::string extraDecision = mindField(extra, "decision");
                if (!extra.ok() || extraDecision == "abstain" || extraDecision.empty()) {
                    const std::string why = mindField(extra, "reason").empty() ? (mindField(extra, "error").empty() ? extra.reason() : mindField(extra, "error")) : mindField(extra, "reason");
                    contextNote += (contextNote.empty() ? "" : "; ") + std::string("selection context was not loaded: ") + why;
                } else contextNote += (contextNote.empty() ? "" : "; ") + std::string("selection appended");
            }
            Result r = runEngine(j, exe, {L"--mind", mind.wstring(), request}, mind);
            if (!contextNote.empty()) r.lines.insert(r.lines.begin(), "ide_context " + contextNote);
            return r;
        }, [=](const Result& r) {
            const std::string sessionName = narrow(session);
            const std::string contextNote = mindField(r, "ide_context");
            std::string body = mindBody(r, sessionName, fileName, selText, contextNote);
            if (r.cancelled) { fail("Question", r); return; }
            if (!r.ok()) {
                publish("Question failed: " + (mindField(r, "reason").empty() ? r.reason() : mindField(r, "reason")),
                        body.empty() ? joined(r.lines) : body, true);
                return;
            }
            const std::string decision = mindField(r, "decision");
            if (decision.empty()) {
                publish("Question failed: mind reply did not include a decision.", body, true);
                return;
            }
            std::string answer = mindField(r, "answer");
            if (answer.empty()) answer = mindField(r, "final_answer");
            const std::string reason = mindField(r, "reason");
            std::vector<GenesisGeneratedArtifact> allArts = parseGenesisGeneratedArtifacts(r.raw);
            const GenesisGeneratedArtifact art = verifiedGmgArtifact(r);
            if (allArts.size() > 1 || (allArts.size() == 1 && art.source.empty() && mindField(r, "decision") == "accept")) {
                publishGenesisGeneratedArtifacts(allArts);
                createGenesisSourceControls();
                adoptGenesisGeneratedArtifacts();
                for (const auto& a : allArts) body += "  generated " + a.name + "\r\n";
                body += "  Review with Preview Diff / Replace Selection / Insert at Cursor.\r\n";
            } else if (!art.source.empty()) {
                publishGenesisGeneratedArtifacts({art});
                createGenesisSourceControls();
                adoptGenesisGeneratedArtifacts();
                body += "  generated " + art.name + "\r\n";
                body += "  Use Insert at Cursor to place the verified source in the editor.\r\n";
            } else {
                publishGenesisGeneratedArtifacts({});
                clearGenesisGeneratedArtifacts();
            }
            if (decision == "abstain") {
                publish(narrow(s) + ": abstain", body, false);
                status("Genesis: abstain" + (reason.empty() ? std::string() : ": " + reason));
                return;
            }
            publish(narrow(s) + (answer.empty() ? ": " + decision : ": " + answer), body, false);
            status("Genesis: " + (answer.empty() ? decision : (art.source.empty() ? answer : answer + " (verified source ready to insert)")));
        });
        break;
    }
    case IDM_GENESIS_HISTORY: {
        if (!learned) { publish("nothing learned yet. Use Genesis > Learn from Document first.", "", true); break; }
        Args args;
        ramf(args, L"versions");
        ramf(args, L"audit 200");
        simple("reading history", args, dir, [=](const Result& r) {
            if (!r.ok()) { fail("History", r); return; }
            publish("knowledge history", joined(r.lines), false);
            auto field = [](const std::string& l, const std::string& k) {
                const size_t at = l.find(" " + k + "=");
                if (at == std::string::npos) return std::string();
                const size_t a = at + k.size() + 2;
                return l.substr(a, l.find(' ', a) - a);
            };
            std::vector<std::string> ids;
            std::vector<std::wstring> labels;
            for (const auto& l : r.lines) {
                if (l.rfind("VERSION ", 0) != 0) continue;
                const std::string id = l.substr(8, l.find(' ', 8) - 8);
                std::string label = "Version " + id + "    " + field(l, "time");
                const std::string from = field(l, "restored");
                if (!from.empty()) label += "    restored from " + from;
                else for (const auto& a : r.lines)
                    if (a.rfind("AUDIT ", 0) == 0 && field(a, "version") == id) { label += "    " + field(a, "provenance"); break; }
                if (id == r.value("RAMF_HEAD")) label += "    (current)";
                ids.insert(ids.begin(), id);
                labels.insert(labels.begin(), widen(label));
            }
            const std::string head = r.value("RAMF_HEAD");
            showLocationPicker(L"Choose a version to restore", labels, [=](size_t i) {
                if (ids[i] == head) { status("Genesis: that version is already current."); return; }
                if (host().job) return;
                Args back;
                ramf(back, L"as ide history");
                ramf(back, L"rollback " + widen(ids[i]));
                ramf(back, L"backup");
                const std::string id = ids[i];
                simple("restoring", back, dir, [=](const Result& done) {
                    if (!done.ok()) { fail("Restore", done); return; }
                    publish("restored knowledge version " + id + " as version " + done.value("RAMF_VERSION") + ".", "", false);
                });
            });
        });
        break;
    }
    case IDM_GENESIS_RECOVER: {
        Args args;
        ramf(args, L"recover");
        simple("recovering", args, dir, [=](const Result& r) {
            if (!r.cancelled && r.reason() == "RAMF store is intact") { publish("the knowledge store is intact.", "", false); return; }
            if (!r.ok()) { fail("Recovery", r); return; }
            publish("recovered knowledge version " + r.value("RAMF_RECOVERED") + " from the backup.",
                    learned ? "  The damaged file was kept as " + narrow((dir / L"knowledge.ramf.corrupt").wstring()) + "\r\n" : "", false);
        });
        break;
    }
    case IDM_GENESIS_TRAIN: {
        const std::string text = documentText(m_hwndEditor);
        if (text.empty()) {
            publish("open a document or select text with training examples.",
                    "  skill fadd\r\n  train 2 3 5\r\n  train 9 4 13\r\n  test 7 9 16\r\n", true);
            break;
        }
        const std::string who = provenance();
        launch("training", [=](Job& j) {
            if (!writeFile(dir / L"train.txt", text)) return problem("could not write the training examples");
            Args args = {L"--train", L"train.txt"};
            ramf(args, L"as ide " + widen(who));
            ramf(args, L"saveskills skills");
            ramf(args, L"backup");
            return withSkills(j, exe, dir, args);
        }, [=](const Result& r) {
            if (!r.ok()) { fail("Training", r); return; }
            publish("trained skills from " + who + " (" + r.value("SNAPSHOT_SKILLS") + " stored, knowledge version " + r.value("RAMF_VERSION") + ").",
                    joined(r.lines), false);
        });
        break;
    }
    case IDM_GENESIS_SKILLS:
        skilled("reading skills", {L"--skills"}, [=](const Result& r) {
            if (!r.ok()) { fail("Skills", r); return; }
            std::vector<std::wstring> names, labels;
            std::string body, arity;
            for (const auto& l : r.lines) {
                if (l.rfind("SKILL=", 0) == 0) names.push_back(widen(l.substr(6)));
                else if (l.rfind("ARITY=", 0) == 0) arity = l.substr(6);
                else if (l.rfind("PROGRAM=", 0) == 0 && labels.size() < names.size()) {
                    const std::string call = narrow(names.back()) + (arity == "1" ? "(x)" : "(x, y)");
                    body += "  " + call + " = " + l.substr(8) + "\r\n";
                    labels.push_back(widen(call + "    " + l.substr(8)));
                }
            }
            if (labels.empty()) { publish("no skills trained yet. Use Genesis > Train Skills from Document first.", "", false); return; }
            publish(std::to_string(labels.size()) + " trained skills. Call them in Evaluate Expression.", body, false);
            showLocationPicker(L"Choose a skill to generate assembly", labels, [=](size_t i) {
                if (host().job) return;
                const std::wstring name = names[i];
                const fs::path file = freshFile(dir / L"generated", L"skill_" + name, L".asm");
                skilled("generating", {L"--emit", name, file.wstring()}, [=](const Result& done) {
                    if (!done.ok()) { fail("Code generation", done); return; }
                    publish("generated assembly for " + narrow(name) + " in " + narrow(file.wstring()), "", false);
                    show(file);
                });
            });
        });
        break;
    case IDM_GENESIS_SESSION: {
        int a, b;
        editorText(m_hwndEditor, a, b);
        std::string script;
        if (b > a) script = documentText(m_hwndEditor);
        else {
            std::wstring s = h.lastSession;
            if (!prompt(m_hwndMain, L"Genesis: Engine Session", L"Engine commands separated by ';', for example: know ann parent bob; holds ann parent bob", s)) break;
            h.lastSession = s;
            std::replace(s.begin(), s.end(), L';', L'\n');
            script = narrow(s) + "\n";
        }
        launch("running session", [=](Job& j) {
            if (!writeFile(dir / L"script.txt", script)) return problem("could not write the engine script");
            return withSkills(j, exe, dir, {L"--session", L"session.txt", L"script.txt"});
        }, [=](const Result& r) {
            if (!r.ok()) {
                if (!r.cancelled && !r.value("SESSION_LINE").empty())
                    publish("Session failed: " + r.reason(), joined(r.lines) + "  Run 'reset' to start a new session.\r\n", true);
                else fail("Session", r);
                return;
            }
            publish("session holds " + r.value("SESSION_COMMANDS") + " commands", joined(r.lines), false);
        });
        break;
    }
    case IDM_GENESIS_CREATE: {
        std::wstring s = selection(m_hwndEditor);
        if (s.empty()) s = h.lastScene;
        if (!prompt(m_hwndMain, L"Genesis: Create Scene", L"Scene, for example: a flamingo riding a bicycle", s)) break;
        h.lastScene = s;
        const fs::path file = freshFile(dir / L"generated", L"scene", L".html");
        simple("creating", {L"--creative", s, L"--output", file.wstring()}, dir, [=](const Result& r) {
            if (!r.ok()) {
                DeleteFileW(file.c_str());
                if (r.code == 3 && !r.cancelled && r.error.empty())
                    publish("Scene failed: no known object in '" + narrow(s) + "'.",
                            "  Known objects: flamingo, bicycle, octopus, tractor, giraffe, skateboard, sunset.\r\n", true);
                else fail("Scene", r);
                return;
            }
            publish("created '" + narrow(s) + "' in " + narrow(file.wstring()), "", false);
            show(file);
        });
        break;
    }
    case IDM_GENESIS_RUN: {
        std::wstring s = h.lastCommand;
        if (!prompt(m_hwndMain, L"Genesis: Run Command", L"genesis.exe arguments, for example: --solve \"fit 2,3,5 4,4,8 | 10,1,11\"", s)) break;
        h.lastCommand = s;
        simple("running", splitArgs(s), root, [=](const Result& r) {
            if (!r.ok()) { fail("Command", r); return; }
            publish("genesis " + narrow(s), joined(r.lines), false);
        });
        break;
    }
    case IDM_GENESIS_EXPLAIN_CODE: {
        std::string fp = absCurrentFile("");
        if (fp.empty() && selection(m_hwndEditor).empty()) {
            std::wstring s = h.lastAsk;
            if (!prompt(m_hwndMain, L"Genesis: Explain Code", L"C file path or inline C source to explain", s)) break;
            runMindText("explaining code", L"explain-code " + s);
            break;
        }
        std::wstring deflt = fp.empty() ? selection(m_hwndEditor) : widen(fp);
        std::wstring s = deflt;
        if (!prompt(m_hwndMain, L"Genesis: Explain Code", L"C file path or code snippet", s)) break;
        runMindText("explaining code", L"explain-code " + s);
        break;
    }
    case IDM_GENESIS_FIX_CODE: {
        std::string fp = absCurrentFile("");
        std::wstring s = fp.empty() ? selection(m_hwndEditor) : widen(fp);
        if (!prompt(m_hwndMain, L"Genesis: Fix Code (Verified)", L"C file path, optionally followed by a test driver .c path", s)) break;
        runMindText("fixing code with verification", L"fix-code " + s);
        break;
    }
    case IDM_GENESIS_RENAME: {
        std::string fp = absCurrentFile("");
        std::wstring s = symbolAtCaret(m_hwndEditor);
        if (!s.empty()) s += L" ";
        if (fp.empty()) {
            std::wstring pth;
            if (!prompt(m_hwndMain, L"Genesis: Rename Symbol", L"Source .c file path", pth)) break;
            fp = narrow(pth);
        }
        s = widen(fp) + L" " + s;
        if (!prompt(m_hwndMain, L"Genesis: Rename Symbol (Verified)", L"File, old name, new name (e.g. C:\\x.c krel krel_new)", s)) break;
        runMindText("verifying symbol rename", L"refactor-code " + s);
        break;
    }
    case IDM_GENESIS_HOVER: {
        std::string fp = absCurrentFile("");
        std::wstring sym = symbolAtCaret(m_hwndEditor);
        std::wstring s = fp.empty() ? sym : (widen(fp) + L" " + sym);
        if (!prompt(m_hwndMain, L"Genesis: Symbol Hover Info", L"Source file and symbol name", s)) break;
        runMindText("reading symbol hover", L"hover-code " + s);
        break;
    }
    case IDM_GENESIS_THINK: {
        std::wstring s = h.lastAsk.empty() ? L"high" : h.lastAsk;
        if (!prompt(m_hwndMain, L"Genesis: Think (Deliberate)", L"Think budget and optional question, e.g. high krel of 5", s)) break;
        runMindText("deliberating", L"think " + s);
        break;
    }
    case IDM_GENESIS_TOOLCHAIN:
        runMindText("checking C:\\ toolchains", L"toolchain-status");
        break;
    default: break;
    }
}
