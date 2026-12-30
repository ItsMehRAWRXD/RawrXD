// repair_host_main.cpp - Out-of-process host for task planning and bounded repair.
//
//   rawrxd_repair plan|repair <spec.json> <output-dir> [options]
//
// Options:
//   --endpoint URL        overrides "endpoint" in the spec
//   --model NAME          overrides "model" in the spec
//   --cancel-file PATH    cancel when this file exists (default <output-dir>/cancel)
//   --cancel-event NAME   cancel when this named event is signalled
//   --parent-pid PID      cancel when this process exits
//   --protect PATH        file that may never be writable (repeatable)
//
// A spec with "backend": "genesis" runs the Genesis-native autonomy loop
// described in GenesisAutonomy.cpp. It never contacts a model server.
//
// The spec is written by the user. It alone decides which files may be
// written and which commands run; the model only proposes edits.
//
//   {
//     "workspace": ".",                      relative to the spec file
//     "goal": "...",                         repair goal ("objective" also accepted)
//     "objective": "...",                    planning objective ("goal" also accepted)
//     "writable_files": ["src/a.cpp"],
//     "readable_files": ["README.md"],
//     "checks": [{"name": "tests", "steps": [
//         {"argv": ["C:/tools/test.exe", "--fast"], "working_dir": "", "timeout_ms": 60000}]}],
//     "max_attempts": 3, "max_turns_per_attempt": 6,
//     "max_file_bytes": 65536, "total_timeout_ms": 600000,
//     "max_steps": 12, "max_tries": 3,
//     "content_policy": {"require": ["..."], "forbid": ["..."]},
//     "backend": "ollama", "endpoint": "http://127.0.0.1:11434", "model": "qwen3:8b",
//     "request_timeout_ms": 180000
//   }
//
// stdout carries one record per line:
//   PROGRESS <stage> <detail>
//   STEP <text>                    one per planned step
//   BLOCKER <field> <text>
//   ERROR <text>
//   REPORT <path>
//   RESULT <outcome> <reason>      always last
// Output from linked libraries goes to <output-dir>/host.log.
//
// Exit codes: see enum ExitCode.

#include "agentic/AgentOrchestrator.h"
#include "agentic/GenesisAutonomy.h"
#include "agentic/OllamaBackend.h"
#include "agentic/TaskPlanner.h"

#include <windows.h>
#include <fcntl.h>
#include <io.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace RawrXD::Agent;
namespace fs = std::filesystem;

namespace {

enum ExitCode : int {
    EXIT_OK = 0,                 // repaired or planned
    EXIT_INTERNAL = 1,           // host failure, including an unwritable report
    EXIT_USAGE = 2,
    EXIT_REJECTED = 3,           // invalid spec or rejected request
    EXIT_BACKEND = 4,            // Ollama endpoint or model unavailable
    EXIT_ROLLED_BACK = 5,
    EXIT_ROLLBACK_FAILED = 6,
    EXIT_NOT_NEEDED = 7,
    EXIT_CANCELLED = 8,          // cancelled; files were restored
    EXIT_NEEDS_CLARIFICATION = 9,
    EXIT_PLAN_FAILED = 10,
};

const char* const kUsage =
    "usage: rawrxd_repair plan|repair <spec.json> <output-dir> [--endpoint URL] [--model NAME]\n"
    "       [--cancel-file PATH] [--cancel-event NAME] [--parent-pid PID] [--protect PATH]...\n"
    "exit codes: 0 repaired/planned, 1 internal error, 2 usage, 3 rejected, 4 backend unavailable,\n"
    "            5 rolled back, 6 rollback failed, 7 not needed, 8 cancelled, 9 needs clarification,\n"
    "            10 planning failed\n";

const char* const kDefaultEndpoint = "http://127.0.0.1:11434";

// ---------------------------------------------------------------------------
// Protocol output
// ---------------------------------------------------------------------------
HANDLE g_out = nullptr;
std::mutex g_outLock;

void writeRaw(const std::string& s) {
    std::lock_guard<std::mutex> g(g_outLock);
    DWORD put = 0;
    if (g_out && g_out != INVALID_HANDLE_VALUE) WriteFile(g_out, s.data(), static_cast<DWORD>(s.size()), &put, nullptr);
}

std::string safe(const std::string& s) {
    return json::parse(json(s).dump(-1, ' ', false, json::error_handler_t::replace)).get<std::string>();
}

// One record per line: control characters become spaces and length is bounded.
std::string oneLine(const std::string& s, size_t limit = 600) {
    std::string out;
    bool space = false;
    for (unsigned char c : safe(s)) {
        if (c < 0x20 || c == 0x7f || c == ' ') { space = !out.empty(); continue; }
        if (space) out += ' ';
        space = false;
        out += static_cast<char>(c);
    }
    if (out.size() > limit) {
        size_t cut = limit;
        while (cut > 0 && (static_cast<unsigned char>(out[cut]) & 0xC0) == 0x80) --cut;
        out = out.substr(0, cut) + "...";
    }
    return out;
}

void emit(const std::string& kind, const std::string& text) { writeRaw(kind + " " + oneLine(text, 4000) + "\n"); }
void emit(const std::string& kind, const std::string& key, const std::string& text) {
    const std::string t = oneLine(text);
    writeRaw(kind + " " + oneLine(key, 80) + (t.empty() ? "" : " " + t) + "\n");
}
void progress(const std::string& stage, const std::string& detail) { emit("PROGRESS", stage, detail); }

// Keeps the real stdout for protocol records and sends library chatter elsewhere.
void divertLibraryOutput(const fs::path& log) {
    HANDLE self = GetCurrentProcess();
    HANDLE dup = nullptr;
    if (g_out && g_out != INVALID_HANDLE_VALUE &&
        DuplicateHandle(self, g_out, self, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS)) g_out = dup;
    else return;
    std::fflush(stdout);
    std::fflush(stderr);
    FILE* f = nullptr;
    if (_wfreopen_s(&f, log.c_str(), L"w", stdout) != 0 && _wfreopen_s(&f, L"NUL", L"w", stdout) != 0) return;
    FILE* e = nullptr;
    if (_wfreopen_s(&e, L"NUL", L"w", stderr) == 0) _dup2(_fileno(stdout), _fileno(stderr));
    SetStdHandle(STD_OUTPUT_HANDLE, reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(stdout))));
    SetStdHandle(STD_ERROR_HANDLE, reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(stdout))));
}

// ---------------------------------------------------------------------------
// Paths and files
// ---------------------------------------------------------------------------
std::string utf8(const fs::path& p) { return rawrxd::tools::path_utf8(p); }
fs::path fromUtf8(const std::string& s) { return rawrxd::tools::utf8_path(s); }

struct SpecError : std::runtime_error { using std::runtime_error::runtime_error; };
[[noreturn]] void bad(const std::string& why) { throw SpecError(why); }

// The orchestrator reads workspace and working directories in the ANSI code page.
std::string ansi(const fs::path& p) {
    const std::wstring w = p.wstring();
    if (w.empty()) return {};
    const bool isUtf8 = GetACP() == CP_UTF8;
    BOOL lossy = FALSE;
    const DWORD flags = isUtf8 ? 0 : WC_NO_BEST_FIT_CHARS;
    const int n = WideCharToMultiByte(CP_ACP, flags, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr,
                                      isUtf8 ? nullptr : &lossy);
    if (n <= 0 || lossy) bad("path cannot be represented in the system code page: " + utf8(p));
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_ACP, flags, w.data(), static_cast<int>(w.size()), out.data(), n, nullptr,
                        isUtf8 ? nullptr : &lossy);
    return out;
}

fs::path canonicalPath(const fs::path& p) {
    std::error_code ec;
    fs::path c = fs::weakly_canonical(fs::absolute(p), ec);
    return (ec ? fs::absolute(p).lexically_normal() : c).make_preferred();
}

bool sameText(const std::wstring& a, const std::wstring& b) {
    return CompareStringOrdinal(a.c_str(), static_cast<int>(a.size()), b.c_str(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}

bool samePath(const fs::path& a, const fs::path& b) {
    std::error_code ec;
    if (sameText(canonicalPath(a).wstring(), canonicalPath(b).wstring())) return true;
    return fs::equivalent(a, b, ec) && !ec;
}

bool inside(const fs::path& root, const fs::path& p) {
    std::wstring r = canonicalPath(root).wstring(), c = canonicalPath(p).wstring();
    if (!r.empty() && r.back() != L'\\') r += L'\\';
    return c.size() > r.size() && sameText(c.substr(0, r.size()), r);
}

std::string readAll(const fs::path& p, size_t limit) {
    std::error_code ec;
    if (!fs::is_regular_file(p, ec)) bad("cannot read " + utf8(p));
    if (fs::file_size(p, ec) > limit) bad(utf8(p) + " is too large");
    std::ifstream in(p, std::ios::binary);
    if (!in) bad("cannot read " + utf8(p));
    return {std::istreambuf_iterator<char>(in), {}};
}

bool writeReport(const fs::path& p, const json& j) {
    const std::string body = j.dump(2, ' ', false, json::error_handler_t::replace) + "\n";
    fs::path tmp = p;
    tmp += L".tmp";
    {
        std::ofstream o(tmp, std::ios::binary | std::ios::trunc);
        o.write(body.data(), static_cast<std::streamsize>(body.size()));
        o.close();
        if (!o) return false;
    }
    if (MoveFileExW(tmp.c_str(), p.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return true;
    DeleteFileW(tmp.c_str());
    return false;
}

// ---------------------------------------------------------------------------
// Spec
// ---------------------------------------------------------------------------
struct Options {
    bool plan = false;
    fs::path spec, outDir, cancelFile;
    std::wstring cancelEvent;
    DWORD parentPid = 0;
    std::string endpoint, model;
    std::vector<fs::path> protect;
};

struct Spec {
    fs::path workspace;
    std::string goal, objective, endpoint, model;
    std::vector<std::string> writable, readable;
    std::vector<fs::path> writablePaths;
    std::vector<RepairCheck> checks;
    std::vector<std::string> require, forbid;
    uint32_t maxAttempts = 3, maxTurns = 6, maxFileBytes = 64 * 1024, totalTimeoutMs = 600000;
    uint32_t maxSteps = 12, maxTries = 3, requestTimeoutMs = 180000;
};

void onlyKeys(const json& o, const std::set<std::string>& keys, const std::string& where) {
    if (!o.is_object()) bad(where + " must be an object");
    for (auto it = o.begin(); it != o.end(); ++it)
        if (!keys.count(it.key())) bad("unknown key '" + it.key() + "' in " + where);
}

std::string str(const json& o, const char* key, const std::string& where, const std::string& fallback = {}) {
    if (!o.contains(key)) return fallback;
    if (!o[key].is_string()) bad(where + "." + key + " must be a string");
    std::string s = o[key].get<std::string>();
    if (s.find('\0') != std::string::npos) bad(where + "." + key + " contains a NUL character");
    return s;
}

uint32_t num(const json& o, const char* key, const std::string& where, uint32_t fallback, uint32_t lo, uint32_t hi) {
    if (!o.contains(key)) return fallback;
    const json& v = o[key];
    if (!v.is_number_integer() || v.get<int64_t>() < lo || v.get<int64_t>() > hi)
        bad(where + "." + key + " must be an integer from " + std::to_string(lo) + " to " + std::to_string(hi));
    return static_cast<uint32_t>(v.get<int64_t>());
}

std::vector<std::string> strings(const json& o, const char* key, const std::string& where, bool allowEmpty = false) {
    std::vector<std::string> out;
    if (!o.contains(key)) return out;
    if (!o[key].is_array()) bad(where + "." + key + " must be an array of strings");
    for (const json& v : o[key]) {
        if (!v.is_string()) bad(where + "." + key + " must be an array of strings");
        std::string s = v.get<std::string>();
        if ((!allowEmpty && s.empty()) || s.find('\0') != std::string::npos) bad(where + "." + key + " has an invalid entry");
        out.push_back(std::move(s));
    }
    return out;
}

bool blank(const std::string& s) { return s.find_first_not_of(" \t\r\n") == std::string::npos; }

fs::path resolveFile(const fs::path& root, const std::string& name, const char* key) {
    const fs::path given = fromUtf8(rawrxd::tools::trim_path_argument(name));
    if (given.empty() || (!given.is_absolute() && (given.has_root_name() || given.has_root_directory())) ||
        given.relative_path().wstring().find(L':') != std::wstring::npos)
        bad(std::string(key) + ": invalid path '" + name + "'");
    const fs::path p = canonicalPath(given.is_absolute() ? given : root / given);
    if (!inside(root, p)) bad(std::string(key) + ": '" + name + "' is outside the workspace");
    std::error_code ec;
    if (!fs::is_regular_file(p, ec)) bad(std::string(key) + ": '" + name + "' is not an existing file");
    return p;
}

// A bare program name is looked up in absolute PATH entries outside the
// workspace, never in the current directory. Other relative paths are
// anchored at the workspace.
fs::path resolveProgram(const fs::path& root, const std::string& name, const std::string& where) {
    const fs::path given = fromUtf8(name);
    std::error_code ec;
    if (given.is_absolute()) return given;
    if (given.has_root_name() || given.has_root_directory()) bad(where + ": ambiguous program path '" + name + "'");
    if (given.has_parent_path()) return canonicalPath(root / given);
    std::wstring leaf = given.wstring();
    if (!given.has_extension()) leaf += L".exe";
    std::wstring path(32768, L'\0');
    const DWORD n = GetEnvironmentVariableW(L"PATH", path.data(), static_cast<DWORD>(path.size()));
    path.resize(n < path.size() ? n : 0);
    for (size_t a = 0; a <= path.size();) {
        size_t b = path.find(L';', a);
        if (b == std::wstring::npos) b = path.size();
        std::wstring dir = path.substr(a, b - a);
        a = b + 1;
        dir.erase(std::remove(dir.begin(), dir.end(), L'"'), dir.end());
        const fs::path d(dir);
        if (dir.empty() || !d.is_absolute()) continue;
        const fs::path c = d / leaf;
        if (fs::is_regular_file(c, ec) && !inside(root, c)) return c;
    }
    bad(where + ": program '" + name + "' was not found on PATH; give an absolute path");
}

Spec parseSpec(const Options& opt) {
    std::string text = readAll(opt.spec, 1024 * 1024);
    if (text.compare(0, 3, "\xEF\xBB\xBF") == 0) text.erase(0, 3);
    json j;
    try { j = json::parse(text); }
    catch (const json::exception& e) { bad(std::string("spec is not valid JSON: ") + e.what()); }
    const std::string W = "spec";
    onlyKeys(j, {"workspace", "goal", "objective", "writable_files", "readable_files", "checks", "max_attempts",
                 "max_turns_per_attempt", "max_file_bytes", "total_timeout_ms", "max_steps", "max_tries",
                 "content_policy", "backend", "endpoint", "model", "request_timeout_ms"}, W);

    Spec s;
    const std::string backend = str(j, "backend", W, "ollama");
    if (backend != "ollama") bad("unsupported backend '" + backend + "'; only 'ollama' is available");
    s.endpoint = opt.endpoint.empty() ? str(j, "endpoint", W, kDefaultEndpoint) : opt.endpoint;
    s.model = opt.model.empty() ? str(j, "model", W) : opt.model;
    if (s.endpoint.rfind("http://", 0) != 0 && s.endpoint.rfind("https://", 0) != 0)
        bad("endpoint must start with http:// or https://");
    if (blank(s.model)) bad("no model given; set \"model\" in the spec or pass --model");

    const std::string ws = str(j, "workspace", W, ".");
    if (blank(ws)) bad("spec.workspace is empty");
    const fs::path given = fromUtf8(ws);
    if (!given.is_absolute() && (given.has_root_name() || given.has_root_directory())) bad("ambiguous workspace path");
    s.workspace = canonicalPath(given.is_absolute() ? given : fs::absolute(opt.spec).parent_path() / given);
    std::error_code ec;
    if (!fs::is_directory(s.workspace, ec)) bad("workspace is not a directory: " + utf8(s.workspace));
    ansi(s.workspace);

    s.goal = str(j, "goal", W);
    s.objective = str(j, "objective", W);
    if (blank(s.goal)) s.goal = s.objective;
    if (blank(s.objective)) s.objective = s.goal;
    if (blank(s.goal)) bad(opt.plan ? "spec.objective is required" : "spec.goal is required");

    s.writable = strings(j, "writable_files", W);
    s.readable = strings(j, "readable_files", W);
    std::vector<fs::path> seen;
    auto add = [&](const std::string& name, const char* key) {
        const fs::path p = resolveFile(s.workspace, name, key);
        for (const auto& o : seen) if (samePath(o, p)) bad(std::string("duplicate file '") + name + "'");
        seen.push_back(p);
        return p;
    };
    std::vector<fs::path> guarded = opt.protect;
    guarded.insert(guarded.end(), {opt.spec, opt.cancelFile, opt.outDir / L"repair.json", opt.outDir / L"plan.json",
                                   opt.outDir / L"host.log"});
    for (const auto& n : s.writable) {
        const fs::path p = add(n, "writable_files");
        for (const auto& g : guarded) if (samePath(g, p)) bad("writable_files: '" + n + "' is protected and cannot be writable");
        s.writablePaths.push_back(p);
    }
    for (const auto& n : s.readable) add(n, "readable_files");

    s.maxAttempts = num(j, "max_attempts", W, s.maxAttempts, 1, 10);
    s.maxTurns = num(j, "max_turns_per_attempt", W, s.maxTurns, 1, 20);
    s.maxFileBytes = num(j, "max_file_bytes", W, s.maxFileBytes, 1, 1024 * 1024);
    s.totalTimeoutMs = num(j, "total_timeout_ms", W, s.totalTimeoutMs, 1000, 24 * 3600 * 1000);
    s.maxSteps = num(j, "max_steps", W, s.maxSteps, 1, 50);
    s.maxTries = num(j, "max_tries", W, s.maxTries, 1, 10);
    s.requestTimeoutMs = num(j, "request_timeout_ms", W, s.requestTimeoutMs, 1000, 3600 * 1000);

    if (j.contains("content_policy")) {
        onlyKeys(j["content_policy"], {"require", "forbid"}, "content_policy");
        s.require = strings(j["content_policy"], "require", "content_policy");
        s.forbid = strings(j["content_policy"], "forbid", "content_policy");
    }

    if (j.contains("checks")) {
        if (!j["checks"].is_array()) bad("spec.checks must be an array");
        std::set<std::string> names;
        for (const json& c : j["checks"]) {
            RepairCheck check;
            if (opt.plan && c.is_string()) check.name = c.get<std::string>();
            else {
                onlyKeys(c, {"name", "steps"}, "check");
                check.name = str(c, "name", "check");
            }
            if (blank(check.name)) bad("every check needs a name");
            if (!names.insert(check.name).second) bad("duplicate check '" + check.name + "'");
            const std::string where = "check '" + check.name + "'";
            if (c.is_object() && (c.contains("steps") || !opt.plan)) {
                if (!c.contains("steps") || !c["steps"].is_array() || c["steps"].empty())
                    bad(where + " needs a non-empty steps array");
                for (const json& st : c["steps"]) {
                    onlyKeys(st, {"argv", "working_dir", "timeout_ms"}, where + " step");
                    RepairStep step;
                    step.argv = strings(st, "argv", where, true);
                    if (step.argv.empty() || blank(step.argv[0])) bad(where + ": every step needs argv");
                    step.timeoutMs = num(st, "timeout_ms", where, step.timeoutMs, 1, 24 * 3600 * 1000);
                    if (!opt.plan) {
                        const fs::path exe = resolveProgram(s.workspace, step.argv[0], where);
                        if (!fs::is_regular_file(exe, ec)) bad(where + ": program not found: " + utf8(exe));
                        for (const auto& w : s.writablePaths)
                            if (samePath(w, exe)) bad(where + ": the program cannot be a writable file");
                        step.argv[0] = utf8(exe);
                        const std::string dir = str(st, "working_dir", where);
                        if (!dir.empty()) {
                            const fs::path d = fromUtf8(dir);
                            const fs::path full = canonicalPath(d.is_absolute() ? d : s.workspace / d);
                            if (!fs::is_directory(full, ec)) bad(where + ": working_dir not found: " + dir);
                            step.workingDir = ansi(full);
                        }
                    }
                    check.steps.push_back(std::move(step));
                }
            }
            s.checks.push_back(std::move(check));
        }
    }
    if (!opt.plan) {
        if (s.writable.empty()) bad("spec.writable_files must list at least one file");
        if (s.checks.empty()) bad("spec.checks must list at least one check");
    }
    return s;
}

// ---------------------------------------------------------------------------
// Cancellation
// ---------------------------------------------------------------------------
std::atomic<bool> g_cancel{false};

BOOL WINAPI onConsoleCtrl(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT) { g_cancel = true; return TRUE; }
    return FALSE;
}

class CancelWatcher {
public:
    explicit CancelWatcher(const Options& opt) : m_file(opt.cancelFile) {
        if (!opt.cancelEvent.empty()) {
            m_event = OpenEventW(SYNCHRONIZE, FALSE, opt.cancelEvent.c_str());
            if (!m_event) bad("cannot open cancel event");
        }
        m_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (opt.parentPid) {
            m_parent = OpenProcess(SYNCHRONIZE, FALSE, opt.parentPid);
            if (!m_parent) request("the parent process is gone");
        }
        poll();
        m_thread = std::thread([this] {
            while (WaitForSingleObject(m_stop, 100) == WAIT_TIMEOUT && !g_cancel) poll();
        });
    }
    ~CancelWatcher() {
        if (m_stop) SetEvent(m_stop);
        if (m_thread.joinable()) m_thread.join();
        for (HANDLE h : {m_stop, m_event, m_parent}) if (h) CloseHandle(h);
    }
    CancelWatcher(const CancelWatcher&) = delete;
    CancelWatcher& operator=(const CancelWatcher&) = delete;

private:
    static void request(const char* why) {
        if (!g_cancel.exchange(true)) progress("cancel", why);
    }
    void poll() {
        if (m_event && WaitForSingleObject(m_event, 0) == WAIT_OBJECT_0) request("cancellation requested");
        else if (m_parent && WaitForSingleObject(m_parent, 0) == WAIT_OBJECT_0) request("the parent process exited");
        else if (GetFileAttributesW(m_file.c_str()) != INVALID_FILE_ATTRIBUTES) request("cancel file found");
    }
    fs::path m_file;
    HANDLE m_stop = nullptr, m_event = nullptr, m_parent = nullptr;
    std::thread m_thread;
};

// ---------------------------------------------------------------------------
// Backend: the one configured Ollama server, with prompt cancellation.
// ---------------------------------------------------------------------------
std::atomic<bool> g_abandoned{false};

class HostBackend final : public InferenceBackend {
public:
    explicit HostBackend(OllamaBackend* inner) : m_inner(inner) {}
    bool Initialize(const BackendConfig&) override { return m_inner->IsInitialized(); }
    void Shutdown() override {}
    bool IsInitialized() const override { return m_inner->IsInitialized(); }
    BackendKind GetKind() const override { return BackendKind::Ollama; }
    BackendConfig GetConfig() const override { return m_config; }
    void SetConfig(const BackendConfig& c) override {
        if (g_abandoned) return;
        // Callers may tune sampling but cannot move the request elsewhere.
        BackendConfig next = c;
        next.kind = BackendKind::Ollama;
        next.endpoint = m_config.endpoint;
        next.model = m_config.model;
        m_inner->SetConfig(next);
        m_config = next;
    }
    BackendHealth GetHealth() const override { return g_abandoned ? BackendHealth{} : m_inner->GetHealth(); }
    bool CheckHealth() override { return !g_abandoned && m_inner->CheckHealth(); }
    bool Supports(BackendCapability cap) const override { return m_inner->Supports(cap); }
    std::vector<std::string> ListModels() override { return g_abandoned ? std::vector<std::string>{} : m_inner->ListModels(); }
    bool LoadModel(const std::string& m) override { return m == m_config.model; }

    InferenceResult ChatSync(const std::vector<ChatMessage>& messages, const json& tools) override {
        if (g_cancel) return InferenceResult::Error("cancelled");
        progress("model", "waiting for " + m_config.model + " (request " + std::to_string(++m_calls) + ")");
        struct Call {
            std::mutex lock;
            std::condition_variable cv;
            bool done = false;
            InferenceResult result;
        };
        auto call = std::make_shared<Call>();
        OllamaBackend* inner = m_inner;
        std::thread worker([call, inner, messages, tools] {
            InferenceResult r;
            try { r = inner->ChatSync(messages, tools); }
            catch (const std::exception& e) { r = InferenceResult::Error(e.what()); }
            catch (...) { r = InferenceResult::Error("inference failed"); }
            std::lock_guard<std::mutex> g(call->lock);
            call->result = std::move(r);
            call->done = true;
            call->cv.notify_all();
        });
        std::unique_lock<std::mutex> g(call->lock);
        while (!call->cv.wait_for(g, std::chrono::milliseconds(100), [&] { return call->done; })) {
            if (!g_cancel) continue;
            g.unlock();
            inner->Cancel();
            g.lock();
            if (!call->cv.wait_for(g, std::chrono::seconds(2), [&] { return call->done; })) {
                // The transport is still blocked. Roll back now; the process
                // exits without waiting for it.
                g_abandoned = true;
                worker.detach();
                return InferenceResult::Error("cancelled");
            }
        }
        g.unlock();
        worker.join();
        if (g_cancel) return InferenceResult::Error("cancelled");
        return std::move(call->result);
    }
    bool ChatStream(const std::vector<ChatMessage>& m, const json& t, TokenCallback tok, ToolCallCallback call,
                    DoneCallback done, ErrorCallback err) override {
        InferenceResult r = ChatSync(m, t);
        if (!r.success) { if (err) err(r.error_message); return false; }
        if (tok && !r.response.empty()) tok(r.response);
        if (call) for (const auto& c : r.tool_calls) call(c.first, c.second);
        if (done) done(r.response, r.prompt_tokens, r.completion_tokens, r.tokens_per_sec);
        return true;
    }
    InferenceResult FIMSync(const std::string&, const std::string&, const std::string&) override {
        return InferenceResult::Error("unsupported");
    }
    bool FIMStream(const std::string&, const std::string&, const std::string&, TokenCallback, DoneCallback,
                   ErrorCallback) override { return false; }
    void Cancel() override { m_inner->Cancel(); }
    bool IsStreaming() const override { return false; }
    uint64_t GetTotalRequests() const override { return m_inner->GetTotalRequests(); }
    double GetAvgTokensPerSec() const override { return m_inner->GetAvgTokensPerSec(); }

private:
    OllamaBackend* m_inner;
    BackendConfig m_config = m_inner->GetConfig();
    int m_calls = 0;
};

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------
struct Run {
    Options opt;
    fs::path report;
    json meta = json::object();

    int finish(json body, int code, const std::string& outcome, const std::string& reason) {
        meta["exit_code"] = code;
        meta["cancel_requested"] = g_cancel.load();
        body["host"] = meta;
        if (writeReport(report, body)) emit("REPORT", utf8(report));
        else {
            emit("ERROR", "cannot write " + utf8(report));
            if (code == EXIT_OK) code = EXIT_INTERNAL;
        }
        emit("RESULT", outcome, reason);
        return code;
    }

    // Ends before the planner or repair loop ran.
    int early(int code, const std::string& why) {
        const bool cancelled = code == EXIT_CANCELLED;
        if (!cancelled) emit("ERROR", why);
        meta["failure"] = code == EXIT_BACKEND ? "backend_unavailable" : cancelled ? "cancelled" : "rejected";
        if (opt.plan) {
            Plan p;
            p.error = why;
            return finish(planToJson(p), code, cancelled ? "cancelled" : code == EXIT_BACKEND ? "backend_unavailable" : "rejected", why);
        }
        RepairResult r;
        r.outcome = RepairOutcome::Rejected;
        r.reason = why;
        r.backendFailed = code == EXIT_BACKEND;
        return finish(repairResultToJson(r), code, cancelled ? "cancelled" : code == EXIT_BACKEND ? "backend_unavailable" : "rejected", why);
    }
};

std::string joined(const std::vector<std::string>& v) {
    std::string out;
    for (const auto& s : v) out += (out.empty() ? "" : ", ") + s;
    return out;
}

int runPlan(Run& run, const Spec& s, InferenceBackend& backend) {
    PlanRequest req;
    req.objective = s.objective;
    req.workspaceRoot = ansi(s.workspace);
    req.readableFiles = s.readable;
    req.writableFiles = s.writable;
    for (const auto& c : s.checks) req.checks.push_back(c.name);
    req.maxSteps = s.maxSteps;
    req.maxTries = s.maxTries;
    req.backend = &backend;
    progress("planning", s.objective);
    Plan plan = planTask(req);
    if (g_cancel) {
        Plan stopped;
        stopped.objective = s.objective;
        stopped.error = "cancelled";
        stopped.tries = plan.tries;
        stopped.completionTokens = plan.completionTokens;
        run.meta["failure"] = "cancelled";
        return run.finish(planToJson(stopped), EXIT_CANCELLED, "cancelled", "planning cancelled");
    }
    if (plan.status == PlanStatus::Planned) {
        const std::string invalid = validatePlan(req, plan.steps);
        if (!invalid.empty()) {
            plan.status = PlanStatus::Failed;
            plan.error = "invalid plan: " + invalid;
            plan.steps.clear();
        }
    }
    for (const auto& st : plan.steps) {
        std::string line = st.id + ": " + st.tool + " " + st.args.dump(-1, ' ', false, json::error_handler_t::replace);
        if (!st.purpose.empty()) line += " - " + st.purpose;
        if (!st.dependsOn.empty()) line += " (after " + joined(st.dependsOn) + ")";
        emit("STEP", line);
    }
    switch (plan.status) {
    case PlanStatus::Planned:
        return run.finish(planToJson(plan), EXIT_OK, "planned", std::to_string(plan.steps.size()) + " step(s)");
    case PlanStatus::NeedsClarification:
        return run.finish(planToJson(plan), EXIT_NEEDS_CLARIFICATION, "needs_clarification", plan.clarification);
    default:
        return run.finish(planToJson(plan), EXIT_PLAN_FAILED, "failed", plan.error);
    }
}

int runRepair(Run& run, const Spec& s, InferenceBackend& backend) {
    AgentOrchestrator::Config cfg;
    cfg.workspaceRoot = ansi(s.workspace);
    cfg.workspace_id = utf8(s.workspace);
    cfg.session_id = "repair-host-" + std::to_string(GetCurrentProcessId());
    AgentOrchestrator orchestrator(cfg);

    RepairRequest req;
    req.goal = s.goal;
    req.writableFiles = s.writable;
    req.readableFiles = s.readable;
    req.checks = s.checks;
    req.maxAttempts = s.maxAttempts;
    req.maxTurnsPerAttempt = s.maxTurns;
    req.maxFileBytes = s.maxFileBytes;
    req.totalTimeoutMs = s.totalTimeoutMs;
    req.backend = &backend;
    req.cancel = &g_cancel;
    req.onProgress = [](const std::string& stage, const std::string& detail) {
        if (stage != "done") progress(stage, detail);
    };
    if (!s.require.empty() || !s.forbid.empty()) {
        req.validateContent = [&s](const std::string&, const std::string& content) -> std::string {
            for (const auto& r : s.require)
                if (content.find(r) == std::string::npos) return "content must contain '" + r + "'";
            for (const auto& f : s.forbid)
                if (content.find(f) != std::string::npos) return "content must not contain '" + f + "'";
            return {};
        };
    }

    const RepairResult r = orchestrator.repair(req);
    const RepairBlocker& b = r.blocker;
    if (b.escalated) {
        emit("BLOCKER", "kind", b.kind);
        emit("BLOCKER", "summary", b.summary);
        emit("BLOCKER", "attempts", std::to_string(b.attemptsUsed) + " of " + std::to_string(b.maxAttempts));
        emit("BLOCKER", "files", joined(b.files));
        emit("BLOCKER", "last_failure", b.lastFailure);
    }
    int code = EXIT_INTERNAL;
    std::string outcome = repairOutcomeName(r.outcome);
    switch (r.outcome) {
    case RepairOutcome::Repaired: code = EXIT_OK; break;
    case RepairOutcome::NotNeeded: code = EXIT_NOT_NEEDED; break;
    case RepairOutcome::Rejected: code = EXIT_REJECTED; emit("ERROR", r.reason); break;
    case RepairOutcome::RollbackFailed: code = EXIT_ROLLBACK_FAILED; break;
    case RepairOutcome::RolledBack:
        code = b.kind == "cancelled" ? EXIT_CANCELLED : EXIT_ROLLED_BACK;
        if (code == EXIT_CANCELLED) outcome = "cancelled";
        break;
    }
    return run.finish(repairResultToJson(r), code, outcome, r.reason);
}

// Returns the spec when it selects Genesis; anything else takes the usual path.
json genesisSpec(const fs::path& spec) {
    try {
        std::string text = readAll(spec, 1024 * 1024);
        if (text.compare(0, 3, "\xEF\xBB\xBF") == 0) text.erase(0, 3);
        json j = json::parse(text, nullptr, false);
        return isAutonomySpec(j) ? j : json();
    } catch (const std::exception&) {
        return json();
    }
}

int runGenesis(Run& run, const json& spec) {
    const Options& o = run.opt;
    run.meta["backend"] = "genesis";
    run.meta["model"] = "genesis-native";
    if (!o.endpoint.empty() || !o.model.empty())
        return run.early(EXIT_REJECTED, "the Genesis backend does not accept --endpoint or --model");
    std::unique_ptr<CancelWatcher> watcher;
    try { watcher = std::make_unique<CancelWatcher>(o); }
    catch (const SpecError& e) { return run.early(EXIT_REJECTED, e.what()); }
    if (samePath(o.outDir / L"receipt.json", o.spec)) return run.early(EXIT_REJECTED, "the spec file would be overwritten");
    std::error_code ec;
    fs::remove(o.outDir / L"receipt.json", ec);
    divertLibraryOutput(o.outDir / L"host.log");
    SetConsoleCtrlHandler(onConsoleCtrl, TRUE);
    AutonomyRequest rq;
    rq.planOnly = o.plan;
    rq.spec = spec;
    rq.specFile = o.spec;
    rq.outDir = o.outDir;
    rq.protectedFiles = o.protect;
    rq.protectedFiles.insert(rq.protectedFiles.end(), {o.cancelFile, run.report, o.outDir / L"host.log", o.outDir / L"receipt.json"});
    rq.cancel = &g_cancel;
    rq.onProgress = progress;
    progress("connect", "genesis-native");
    AutonomyResult r = runAutonomy(rq);
    const int code = static_cast<int>(r.code);
    if (code == EXIT_REJECTED || code == EXIT_BACKEND || code == EXIT_INTERNAL) emit("ERROR", r.reason);
    const json& info = r.report["genesis"];
    if (info.is_object() && info.contains("receipt") && info["receipt"].contains("plan"))
        for (const json& st : info["receipt"]["plan"]["steps"])
            emit("STEP", st.value("id", "") + ": " + st.value("tool", "") + " " + st["args"].dump());
    if (info.is_object() && info.contains("receipt_path")) emit("RECEIPT", info["receipt_path"].get<std::string>());
    return run.finish(std::move(r.report), code, r.outcome, r.reason);
}

int usage(const std::string& why) {
    if (!why.empty()) emit("ERROR", why);
    writeRaw(kUsage);
    return why.empty() ? EXIT_OK : EXIT_USAGE;
}

int hostMain(const std::vector<std::wstring>& a) {
    if (a.size() == 1 && (a[0] == L"--help" || a[0] == L"-h" || a[0] == L"help")) return usage("");
    if (a.size() < 3) return usage("expected a command, a spec file and an output directory");
    Run run;
    Options& o = run.opt;
    if (a[0] != L"plan" && a[0] != L"repair") return usage("unknown command '" + utf8(a[0]) + "'");
    o.plan = a[0] == L"plan";
    if (a[1].empty() || a[2].empty() || a[1].rfind(L"--", 0) == 0 || a[2].rfind(L"--", 0) == 0)
        return usage("expected a spec file and an output directory");
    o.spec = fs::absolute(a[1]);
    o.outDir = fs::absolute(a[2]);
    o.cancelFile = o.outDir / L"cancel";
    for (size_t i = 3; i < a.size(); i += 2) {
        const std::wstring& k = a[i];
        if (i + 1 >= a.size() || a[i + 1].empty()) return usage("missing value for '" + utf8(k) + "'");
        const std::wstring& v = a[i + 1];
        if (k == L"--endpoint") o.endpoint = utf8(v);
        else if (k == L"--model") o.model = utf8(v);
        else if (k == L"--cancel-file") o.cancelFile = fs::absolute(v);
        else if (k == L"--cancel-event") o.cancelEvent = v;
        else if (k == L"--protect") o.protect.push_back(fs::absolute(v));
        else if (k == L"--parent-pid") {
            if (v.size() > 9 || v.find_first_not_of(L"0123456789") != std::wstring::npos || !(o.parentPid = wcstoul(v.c_str(), nullptr, 10)))
                return usage("invalid --parent-pid");
        } else return usage("unknown option '" + utf8(k) + "'");
    }
    std::error_code ec;
    fs::create_directories(o.outDir, ec);
    if (!fs::is_directory(o.outDir, ec)) { emit("ERROR", "cannot create output directory " + utf8(o.outDir)); return EXIT_USAGE; }
    run.report = o.outDir / (o.plan ? L"plan.json" : L"repair.json");
    if (samePath(run.report, o.spec) || samePath(o.outDir / L"host.log", o.spec)) {
        emit("ERROR", "the spec file would be overwritten; choose another output directory");
        return EXIT_USAGE;
    }
    fs::remove(run.report, ec);  // a stale report must never describe this run
    run.meta = {{"command", o.plan ? "plan" : "repair"}, {"spec", utf8(o.spec)}, {"backend", "ollama"}};

    const json genesis = genesisSpec(o.spec);
    if (!genesis.is_null()) return runGenesis(run, genesis);

    Spec s;
    std::unique_ptr<CancelWatcher> watcher;
    try {
        s = parseSpec(o);
        watcher = std::make_unique<CancelWatcher>(o);
    } catch (const SpecError& e) {
        return run.early(EXIT_REJECTED, e.what());
    } catch (const std::exception& e) {
        return run.early(EXIT_REJECTED, std::string("invalid spec: ") + e.what());
    }
    divertLibraryOutput(o.outDir / L"host.log");
    SetConsoleCtrlHandler(onConsoleCtrl, TRUE);
    run.meta["workspace"] = utf8(s.workspace);
    run.meta["endpoint"] = s.endpoint;
    run.meta["model"] = s.model;
    run.meta["writable_files"] = s.writable;
    if (g_cancel) return run.early(EXIT_CANCELLED, "cancelled before starting");

    progress("connect", "ollama " + s.model + " at " + s.endpoint);
    BackendConfig bc;
    bc.kind = BackendKind::Ollama;
    bc.endpoint = s.endpoint;
    bc.model = s.model;
    bc.temperature = 0.0f;
    bc.num_ctx = 8192;
    bc.max_tokens = 2048;
    bc.timeout_ms = static_cast<int>(s.requestTimeoutMs);
    auto* ollama = new OllamaBackend();  // released by process exit; a cancelled call may still use it
    if (!ollama->Initialize(bc)) {
        if (g_cancel) return run.early(EXIT_CANCELLED, "cancelled before starting");
        return run.early(EXIT_BACKEND, "cannot reach Ollama at " + s.endpoint);
    }
    const auto models = ollama->ListModels();
    auto known = [&](const std::string& m) { return std::find(models.begin(), models.end(), m) != models.end(); };
    if (!known(s.model)) {
        if (s.model.find(':') == std::string::npos && known(s.model + ":latest")) {
            bc.model = s.model + ":latest";
            ollama->SetConfig(bc);
            run.meta["model"] = bc.model;
        } else {
            return run.early(EXIT_BACKEND, "model '" + s.model + "' is not installed at " + s.endpoint);
        }
    }
    HostBackend backend(ollama);
    return o.plan ? runPlan(run, s, backend) : runRepair(run, s, backend);
}

// ---------------------------------------------------------------------------
// --self-test: argument and spec validation without a model server.
// ---------------------------------------------------------------------------
int runSelf(const fs::path& self, const std::vector<std::string>& args, const fs::path& dir, std::string& out) {
    RepairCheck c;
    c.name = "self";
    RepairStep st;
    st.argv.push_back(utf8(self));
    st.argv.insert(st.argv.end(), args.begin(), args.end());
    st.timeoutMs = 60000;
    c.steps.push_back(st);
    const RepairCheckResult r = AgentOrchestrator::runRepairCheck(c, ansi(dir));
    out = r.output;
    return r.launched ? r.exitCode : -100;
}

int selfTest(const fs::path& self, const fs::path& base) {
    int checks = 0, failures = 0;
    const fs::path dir = fs::absolute(base) / L"repair_host_cli";
    std::error_code ec;
    fs::remove_all(dir, ec);
    const fs::path ws = dir / L"ws", out = dir / L"out";
    fs::create_directories(ws);
    auto put = [](const fs::path& p, const std::string& t) { std::ofstream(p, std::ios::binary | std::ios::trunc) << t; };
    put(ws / L"a.txt", "one\n");
    put(dir / L"outside.txt", "x\n");
    const fs::path spec = ws / L"spec.json";
    const json good = {{"goal", "fix it"}, {"writable_files", {"a.txt"}}, {"model", "none:1b"},
                       {"endpoint", "http://127.0.0.1:9"},
                       {"checks", json::array({{{"name", "t"}, {"steps", json::array({{{"argv", {utf8(self), "--help"}}}})}}})}};
    auto expect = [&](const std::string& name, std::vector<std::string> args, int code, const std::string& needle) {
        std::string text;
        const int got = runSelf(self, args, dir, text);
        ++checks;
        const bool ok = got == code && text.find(needle) != std::string::npos;
        if (!ok) ++failures;
        writeRaw(std::string(ok ? "ok   " : "FAIL ") + name + (ok ? "" : " (exit " + std::to_string(got) + "): " + text) + "\n");
    };
    auto withSpec = [&](const std::string& name, const char* cmd, const json& j, int code, const std::string& needle,
                        std::vector<std::string> extra = {}) {
        put(spec, j.is_string() ? j.get<std::string>() : j.dump());
        std::vector<std::string> args = {cmd, utf8(spec), utf8(out)};
        args.insert(args.end(), extra.begin(), extra.end());
        expect(name, args, code, needle);
    };
    auto edit = [&](const char* k, json v) { json j = good; j[k] = std::move(v); return j; };

    expect("help", {"--help"}, EXIT_OK, "usage:");
    expect("no arguments", {}, EXIT_USAGE, "usage:");
    expect("unknown command", {"build", "a", "b"}, EXIT_USAGE, "unknown command");
    expect("unknown option", {"repair", "a", "b", "--x", "1"}, EXIT_USAGE, "unknown option");
    expect("missing option value", {"repair", "a", "b", "--model"}, EXIT_USAGE, "missing value");
    expect("bad pid", {"repair", "a", "b", "--parent-pid", "abc"}, EXIT_USAGE, "invalid --parent-pid");
    expect("missing spec", {"repair", utf8(dir / L"none.json"), utf8(out)}, EXIT_REJECTED, "RESULT rejected");
    withSpec("malformed json", "repair", json("{"), EXIT_REJECTED, "not valid JSON");
    withSpec("unknown key", "repair", edit("shell", "x"), EXIT_REJECTED, "unknown key");
    withSpec("other backend", "repair", edit("backend", "auto"), EXIT_REJECTED, "unsupported backend");
    withSpec("no model", "repair", edit("model", ""), EXIT_REJECTED, "no model");
    withSpec("bad endpoint", "repair", edit("endpoint", "native"), EXIT_REJECTED, "endpoint must");
    withSpec("no goal", "repair", edit("goal", " "), EXIT_REJECTED, "goal is required");
    withSpec("no objective", "plan", edit("goal", ""), EXIT_REJECTED, "objective is required");
    withSpec("too many attempts", "repair", edit("max_attempts", 11), EXIT_REJECTED, "max_attempts");
    withSpec("escape", "repair", edit("writable_files", {"../outside.txt"}), EXIT_REJECTED, "outside the workspace");
    withSpec("spec writable", "repair", edit("writable_files", {"spec.json"}), EXIT_REJECTED, "protected");
    withSpec("protected", "repair", good, EXIT_REJECTED, "protected", {"--protect", utf8(ws / L"a.txt")});
    withSpec("no checks", "repair", edit("checks", json::array()), EXIT_REJECTED, "at least one check");
    json shell = good;
    shell["checks"][0]["steps"][0]["argv"] = "cmd /c exit 0";
    withSpec("string command", "repair", shell, EXIT_REJECTED, "array of strings");
    withSpec("missing event", "repair", good, EXIT_REJECTED, "cancel event", {"--cancel-event", "Local\\rawrxd_absent_event"});
    put(dir / L"stop", "");
    withSpec("cancelled early", "repair", good, EXIT_CANCELLED, "RESULT cancelled", {"--cancel-file", utf8(dir / L"stop")});
    withSpec("plan cancelled early", "plan", good, EXIT_CANCELLED, "RESULT cancelled", {"--cancel-file", utf8(dir / L"stop")});
    withSpec("backend down", "repair", good, EXIT_BACKEND, "RESULT backend_unavailable");
    const json rep = json::parse(readAll(out / L"repair.json", 1 << 20), nullptr, false);
    ++checks;
    if (!rep.is_object() || rep.value("outcome", "") != "rejected" || rep["host"].value("exit_code", 0) != EXIT_BACKEND ||
        readAll(ws / L"a.txt", 100) != "one\n") {
        ++failures;
        writeRaw("FAIL report contents\n");
    }
    writeRaw("REPAIR_HOST_CLI checks=" + std::to_string(checks) + " failures=" + std::to_string(failures) + "\n");
    return failures ? 1 : 0;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    const std::vector<std::wstring> args(argv + 1, argv + argc);
    int code = EXIT_INTERNAL;
    try {
        if (args.size() == 2 && args[0] == L"--self-test") {
            wchar_t self[4096] = {};
            GetModuleFileNameW(nullptr, self, 4096);
            code = selfTest(self, args[1]);
        } else if (args.size() == 3 && args[0] == L"--genesis-check") {
            code = runAutonomyCheck(utf8(args[1]), args[2]);
        } else {
            code = hostMain(args);
        }
    } catch (const std::exception& e) {
        emit("ERROR", e.what());
        emit("RESULT", "error", e.what());
    }
    std::fflush(stdout);
    std::fflush(stderr);
    // Skips library teardown, which may wait on an abandoned request.
    TerminateProcess(GetCurrentProcess(), static_cast<UINT>(code));
    return code;
}
