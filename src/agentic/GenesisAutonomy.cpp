// GenesisAutonomy.cpp - Safety and execution host for Genesis-native autonomy.
//
// Spec (relative "skills", "state" and "toolchain" paths start at the workspace):
//   {
//     "backend": "genesis",
//     "workspace": ".",
//     "goal": "implement smaller in src/smaller.asm",
//     "writable_files": ["src/smaller.asm"],
//     "readable_files": ["tests.txt"],
//     "genesis": {"skills": "../skills.ramf", "state": "../state", "tests": "tests.txt",
//                 "toolchain": "C:/.../Hostx64/x64"},
//     skills is optional; without a snapshot Genesis learns skills from the tests.
//     "checks": [],              optional extra checks, same form as for repair
//     "max_attempts": 3, "max_steps": 12, "total_timeout_ms": 120000
//   }
//
// The tests file holds "case x y out" lines and an optional "rule expr" line.
// Only code emitted by Genesis in the current session is built and executed.
//
// The state folder, outside the workspace, keeps knowledge.ramf, session.json,
// receipts/ and, while a session is running, journal.json.

#include "GenesisAutonomy.h"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <cstdio>
#include <stdexcept>
#include <utility>

#pragma comment(lib, "bcrypt.lib")

#ifndef RAWRXD_GENESIS_TOOLCHAIN
#define RAWRXD_GENESIS_TOOLCHAIN ""
#endif

namespace RawrXD {
namespace Agent {

namespace {

namespace fs = std::filesystem;

constexpr size_t MAX_FILE = 16 * 1024;
constexpr size_t MAX_WRITABLE = 8;
constexpr uint32_t STEP_TIMEOUT_MS = 60000;
const char* const ENGINE_DLL = "rawrxd_genesis_v3_api.dll";

struct Stop {
    AutonomyExit code;
    std::string outcome, reason;
};
[[noreturn]] void reject(const std::string& why) { throw Stop{AutonomyExit::Rejected, "rejected", why}; }
[[noreturn]] void internal(const std::string& why) { throw Stop{AutonomyExit::Internal, "error", why}; }

// ---------------------------------------------------------------------------
// Text, files and digests
// ---------------------------------------------------------------------------
std::string utf8(const fs::path& p) { return rawrxd::tools::path_utf8(p); }
fs::path fromUtf8(const std::string& s) { return rawrxd::tools::utf8_path(s); }

std::string dump(const json& j, int indent = -1) { return j.dump(indent, ' ', false, json::error_handler_t::replace); }
std::string safe(const std::string& s) { return json::parse(dump(json(s))).get<std::string>(); }

std::string hex(const void* data, size_t n) {
    static const char d[] = "0123456789abcdef";
    const auto* p = static_cast<const unsigned char*>(data);
    std::string o;
    o.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) { o += d[p[i] >> 4]; o += d[p[i] & 15]; }
    return o;
}
std::string hex(const std::string& s) { return hex(s.data(), s.size()); }

bool unhex(const std::string& s, std::string& out) {
    auto nib = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
    out.clear();
    if (s.size() % 2) return false;
    for (size_t i = 0; i < s.size(); i += 2) {
        const int h = nib(s[i]), l = nib(s[i + 1]);
        if (h < 0 || l < 0) return false;
        out += static_cast<char>(h * 16 + l);
    }
    return true;
}

std::string sha256(const std::string& s) {
    unsigned char d[32] = {};
    if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, reinterpret_cast<PUCHAR>(const_cast<char*>(s.data())),
                   static_cast<ULONG>(s.size()), d, sizeof d) != 0)
        internal("SHA-256 is unavailable");
    return hex(d, sizeof d);
}

bool isFile(const fs::path& p) {
    const DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}
bool isLink(const fs::path& p) {
    const DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT);
}

bool readFile(const fs::path& p, std::string& out, size_t limit) {
    std::error_code ec;
    if (!isFile(p) || fs::file_size(p, ec) > limit || ec) return false;
    std::ifstream in(p, std::ios::binary);
    if (!in) return false;
    out.assign(std::istreambuf_iterator<char>(in), {});
    return out.size() <= limit;
}

bool writeFile(const fs::path& p, const std::string& data) {
    fs::path tmp = p;
    tmp += L".tmp";
    HANDLE f = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    DWORD put = 0;
    bool ok = WriteFile(f, data.data(), static_cast<DWORD>(data.size()), &put, nullptr) && put == data.size() &&
              FlushFileBuffers(f);
    ok = CloseHandle(f) && ok;
    if (ok) {
        for (int i = 0; i < 20; ++i) {
            if ((ok = MoveFileExW(tmp.c_str(), p.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0)) break;
            Sleep(25);
        }
    }
    if (!ok) DeleteFileW(tmp.c_str());
    return ok;
}
bool writeJson(const fs::path& p, const json& j) { return writeFile(p, dump(j, 2) + "\n"); }

json readJson(const fs::path& p, size_t limit = 4 << 20) {
    std::string s;
    if (!readFile(p, s, limit)) return json();
    json j = json::parse(s, nullptr, false);
    return j.is_discarded() ? json() : j;
}

std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::vector<std::string> split(const std::string& s, char sep) {
    std::vector<std::string> out;
    size_t a = 0;
    while (a <= s.size()) {
        size_t b = s.find(sep, a);
        if (b == std::string::npos) b = s.size();
        if (b > a) out.push_back(s.substr(a, b - a));
        a = b + 1;
    }
    return out;
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------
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

// The orchestrator reads directories in the ANSI code page.
std::string ansi(const fs::path& p) {
    const std::wstring w = p.wstring();
    const bool u = GetACP() == CP_UTF8;
    BOOL lossy = FALSE;
    const DWORD flags = u ? 0 : WC_NO_BEST_FIT_CHARS;
    const int n = WideCharToMultiByte(CP_ACP, flags, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, u ? nullptr : &lossy);
    if (n <= 0 || lossy) reject("a path cannot be represented in the system code page");
    std::string o(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_ACP, flags, w.data(), static_cast<int>(w.size()), o.data(), n, nullptr, u ? nullptr : &lossy);
    return o;
}

bool reserved(const std::string& part) {
    const std::string stem = lower(part.substr(0, part.find('.')));
    if (stem == "con" || stem == "prn" || stem == "aux" || stem == "nul") return true;
    return stem.size() == 4 && (stem.compare(0, 3, "com") == 0 || stem.compare(0, 3, "lpt") == 0) &&
           std::isdigit(static_cast<unsigned char>(stem[3]));
}

// Accepts plain workspace-relative paths only.
bool plainPath(const std::string& raw, std::string& out) {
    if (raw.empty() || raw.size() > 200) return false;
    out = raw;
    std::replace(out.begin(), out.end(), '\\', '/');
    if (out.front() == '/' || out.back() == '/' || out.find("//") != std::string::npos) return false;
    for (unsigned char c : out)
        if (!(std::isalnum(c) && c < 128) && c != '_' && c != '-' && c != '.' && c != '/') return false;
    for (const auto& part : split(out, '/'))
        if (part.back() == '.' || reserved(part) || lower(part) == ".git") return false;
    return true;
}

// Resolves an allowlisted file without following any link.
bool confine(const fs::path& root, const std::string& rel, fs::path& out) {
    fs::path cur = root;
    for (const auto& part : split(rel, '/')) {
        cur /= fromUtf8(part);
        if (isLink(cur)) return false;
    }
    if (!isFile(cur) || !inside(root, cur)) return false;
    out = cur.make_preferred();
    return true;
}

fs::path selfPath() {
    wchar_t buf[4096] = {};
    const DWORD n = GetModuleFileNameW(nullptr, buf, 4096);
    if (!n || n >= 4096) internal("cannot locate the host executable");
    return fs::path(buf);
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------
struct Reply {
    bool ok = false;
    std::vector<std::pair<std::string, std::string>> lines;
    std::string get(const std::string& k) const {
        for (const auto& l : lines) if (l.first == k) return l.second;
        return {};
    }
    std::vector<std::string> all(const std::string& k) const {
        std::vector<std::string> o;
        for (const auto& l : lines) if (l.first == k) o.push_back(l.second);
        return o;
    }
    uint64_t num(const std::string& k) const { return std::strtoull(get(k).c_str(), nullptr, 10); }
};

// The engine is loaded only from beside the host or from the same build tree.
fs::path findEngine() {
    const fs::path dir = selfPath().parent_path();
    const fs::path name = fromUtf8(ENGINE_DLL);
    for (const fs::path& c : {dir / name, dir.parent_path().parent_path() / L"genesis" / dir.filename() / name,
                              dir.parent_path().parent_path() / L"genesis" / L"Release" / name,
                              dir.parent_path() / L"genesis" / name})
        if (isFile(c)) return c;
    return {};
}

class Engine {
public:
    Engine() = default;
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;
    ~Engine() {
        if (m_decide) call("close");
        if (m_dll) FreeLibrary(m_dll);
    }

    bool load() {
        const fs::path p = findEngine();
        if (p.empty()) return false;
        m_dll = LoadLibraryExW(p.c_str(), nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!m_dll) return false;
        m_decide = reinterpret_cast<Decide>(reinterpret_cast<void*>(GetProcAddress(m_dll, "gv3_decide")));
        m_open = reinterpret_cast<Open>(reinterpret_cast<void*>(GetProcAddress(m_dll, "RAMF_Open")));
        m_close = reinterpret_cast<Close>(reinterpret_cast<void*>(GetProcAddress(m_dll, "RAMF_Close")));
        m_read = reinterpret_cast<Read>(reinterpret_cast<void*>(GetProcAddress(m_dll, "RAMF_Read")));
        return m_decide && m_open && m_close && m_read;
    }

    Reply call(const std::string& request) {
        Reply r;
        m_buf.assign(128 * 1024, '\0');
        r.ok = m_decide(request.c_str(), m_buf.data(), static_cast<unsigned>(m_buf.size())) == 0;
        ++m_calls;
        for (const auto& l : split(m_buf.data(), '\n')) {
            const size_t s = l.find(' ');
            r.lines.emplace_back(l.substr(0, s), s == std::string::npos ? std::string() : l.substr(s + 1));
        }
        return r;
    }

    // The session whose knowledge the engine committed last.
    std::string committed(const fs::path& store) {
        if (!isFile(store)) return {};
        int err = 0;
        void* s = m_open(store.c_str(), 16, 50u << 20, &err);
        if (!s) return {};
        char b[64] = {};
        unsigned n = 0;
        std::string o;
        if (m_read(s, 0, "session/committed", b, sizeof b, &n) == 0 && n <= sizeof b) o.assign(b, n);
        m_close(s);
        return o;
    }

    uint64_t calls() const { return m_calls; }

private:
    using Decide = int (*)(const char*, char*, unsigned);
    using Open = void* (*)(const wchar_t*, unsigned, unsigned, int*);
    using Close = void (*)(void*);
    using Read = int (*)(void*, unsigned long long, const char*, void*, unsigned, unsigned*);
    HMODULE m_dll = nullptr;
    Decide m_decide = nullptr;
    Open m_open = nullptr;
    Close m_close = nullptr;
    Read m_read = nullptr;
    std::vector<char> m_buf;
    uint64_t m_calls = 0;
};

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------
struct Case { uint64_t x = 0, y = 0, out = 0; };

bool parseCase(const std::string& s, Case& c) {
    std::istringstream in(s);
    return static_cast<bool>(in >> c.x >> c.y >> c.out);
}
std::vector<Case> cases(const std::vector<std::string>& lines) {
    std::vector<Case> o;
    for (const auto& l : lines) {
        Case c;
        if (!parseCase(l, c)) internal("the engine returned a malformed case");
        o.push_back(c);
    }
    return o;
}
std::string text(const Case& c) { return std::to_string(c.x) + " " + std::to_string(c.y) + " " + std::to_string(c.out); }

// ---------------------------------------------------------------------------
// Spec
// ---------------------------------------------------------------------------
struct Spec {
    fs::path workspace, skills, state, toolchain;
    std::string goal, tests;
    std::vector<std::string> writable, readable;
    std::map<std::string, fs::path> files;
    std::vector<RepairCheck> extra;
    json extraIdentity = json::array();
    uint32_t maxAttempts = 3, maxSteps = 12, timeoutMs = 120000;
};

void onlyKeys(const json& o, const std::set<std::string>& keys, const std::string& where) {
    if (!o.is_object()) reject(where + " must be an object");
    for (auto it = o.begin(); it != o.end(); ++it)
        if (!keys.count(it.key())) reject("unknown key '" + it.key() + "' in " + where);
}
std::string str(const json& o, const char* k, const std::string& where, const std::string& fallback = {}) {
    if (!o.contains(k)) return fallback;
    if (!o[k].is_string()) reject(where + "." + k + " must be a string");
    std::string s = o[k].get<std::string>();
    for (unsigned char c : s) if (c < 0x20 || c == 0x7f) reject(where + "." + k + " contains a control character");
    return s;
}
std::string need(const json& o, const char* k, const std::string& where) {
    std::string s = str(o, k, where);
    if (s.find_first_not_of(' ') == std::string::npos) reject(where + "." + k + " is required");
    return s;
}
uint32_t num(const json& o, const char* k, const std::string& where, uint32_t fallback, uint32_t lo, uint32_t hi) {
    if (!o.contains(k)) return fallback;
    if (!o[k].is_number_integer() || o[k].get<int64_t>() < lo || o[k].get<int64_t>() > hi)
        reject(where + "." + k + " must be an integer from " + std::to_string(lo) + " to " + std::to_string(hi));
    return static_cast<uint32_t>(o[k].get<int64_t>());
}
std::vector<std::string> strings(const json& o, const char* k, const std::string& where) {
    std::vector<std::string> out;
    if (!o.contains(k)) return out;
    if (!o[k].is_array()) reject(where + "." + k + " must be an array of strings");
    for (const json& v : o[k]) {
        if (!v.is_string() || v.get<std::string>().find('\0') != std::string::npos)
            reject(where + "." + k + " must be an array of strings");
        out.push_back(v.get<std::string>());
    }
    return out;
}

fs::path anchored(const fs::path& base, const std::string& s, const std::string& what) {
    const fs::path p = fromUtf8(s);
    if (!p.is_absolute() && (p.has_root_name() || p.has_root_directory())) reject("ambiguous " + what + " path");
    return canonicalPath(p.is_absolute() ? p : base / p);
}

bool hasToolchain(const fs::path& d) { return !d.empty() && isFile(d / L"ml64.exe") && isFile(d / L"link.exe"); }

fs::path findToolchain(const fs::path& root) {
    const fs::path built = fromUtf8(RAWRXD_GENESIS_TOOLCHAIN);
    if (hasToolchain(built) && !inside(root, built)) return canonicalPath(built);
    std::wstring path(32768, L'\0');
    const DWORD n = GetEnvironmentVariableW(L"PATH", path.data(), static_cast<DWORD>(path.size()));
    path.resize(n < path.size() ? n : 0);
    std::wstringstream in(path);
    for (std::wstring d; std::getline(in, d, L';');) {
        d.erase(std::remove(d.begin(), d.end(), L'"'), d.end());
        const fs::path p(d);
        if (!d.empty() && p.is_absolute() && hasToolchain(p) && !inside(root, p)) return canonicalPath(p);
    }
    return {};
}

Spec parseSpec(const AutonomyRequest& rq) {
    const json& j = rq.spec;
    const std::string W = "spec";
    if (j.contains("endpoint") || j.contains("model"))
        reject("the Genesis backend does not use an endpoint or an outside model");
    onlyKeys(j, {"backend", "workspace", "goal", "objective", "writable_files", "readable_files", "genesis", "checks",
                 "max_attempts", "max_steps", "total_timeout_ms"}, W);
    Spec s;
    s.goal = str(j, "goal", W);
    if (s.goal.empty()) s.goal = str(j, "objective", W);
    if (s.goal.find_first_not_of(' ') == std::string::npos) reject("spec.goal is required");
    if (s.goal.size() > 4096) reject("spec.goal is too long");

    std::error_code ec;
    s.workspace = anchored(fs::absolute(rq.specFile).parent_path(), str(j, "workspace", W, "."), "workspace");
    if (!fs::is_directory(s.workspace, ec)) reject("workspace is not a directory");
    ansi(s.workspace);

    if (!j.contains("genesis")) reject("spec.genesis is required");
    const json& g = j["genesis"];
    onlyKeys(g, {"skills", "state", "tests", "toolchain"}, "genesis");
    if (g.contains("skills")) {
        s.skills = anchored(s.workspace, need(g, "skills", "genesis"), "skills");
        if (!isFile(s.skills)) reject("the skill snapshot was not found");
    }
    s.state = anchored(s.workspace, need(g, "state", "genesis"), "state");
    if (samePath(s.state, s.workspace) || inside(s.workspace, s.state) || inside(s.state, s.workspace))
        reject("the state folder must be outside the workspace");
    if (isFile(s.state)) reject("the state path is a file");
    const std::string tc = str(g, "toolchain", "genesis");
    if (tc.empty()) s.toolchain = findToolchain(s.workspace);
    else {
        s.toolchain = anchored(s.workspace, tc, "toolchain");
        if (samePath(s.toolchain, s.workspace) || inside(s.workspace, s.toolchain))
            reject("the toolchain must be outside the workspace");
    }
    if (!hasToolchain(s.toolchain)) reject("no toolchain with ml64.exe and link.exe was found");

    s.maxAttempts = num(j, "max_attempts", W, s.maxAttempts, 1, 10);
    s.maxSteps = num(j, "max_steps", W, s.maxSteps, 1, 20);
    s.timeoutMs = num(j, "total_timeout_ms", W, s.timeoutMs, 1000, 3600000);

    std::vector<fs::path> guarded = rq.protectedFiles;
    guarded.push_back(rq.specFile);
    if (!s.skills.empty()) guarded.push_back(s.skills);
    auto add = [&](const std::string& raw, bool writable) {
        const std::string key = writable ? "writable_files" : "readable_files";
        std::string rel;
        fs::path p;
        if (!plainPath(raw, rel)) reject(key + ": forbidden path '" + raw + "'");
        if (!confine(s.workspace, rel, p)) reject(key + ": '" + raw + "' is not a plain existing file in the workspace");
        for (const auto& f : s.files) if (samePath(f.second, p)) reject("duplicate file '" + raw + "'");
        if (writable) {
            if (lower(rel).size() < 5 || lower(rel).compare(rel.size() - 4, 4, ".asm") != 0)
                reject(key + ": '" + raw + "' is forbidden; Genesis may only write .asm files");
            for (const auto& q : guarded) if (samePath(q, p)) reject(key + ": '" + raw + "' is protected");
        }
        s.files[rel] = p;
        (writable ? s.writable : s.readable).push_back(rel);
    };
    for (const auto& f : strings(j, "writable_files", W)) add(f, true);
    for (const auto& f : strings(j, "readable_files", W)) add(f, false);
    if (s.writable.empty()) reject("spec.writable_files must list at least one file");
    if (s.writable.size() > MAX_WRITABLE || s.readable.size() > MAX_WRITABLE) reject("too many files listed");
    const std::string tests = need(g, "tests", "genesis");
    if (!plainPath(tests, s.tests)) reject("genesis.tests: forbidden path '" + tests + "'");
    if (std::find(s.readable.begin(), s.readable.end(), s.tests) == s.readable.end())
        reject("genesis.tests must be one of the readable_files");

    if (j.contains("checks")) {
        if (!j["checks"].is_array() || j["checks"].size() > 4) reject("spec.checks must be an array of at most 4 checks");
        std::set<std::string> names = {"build", "test", "verify"};
        for (const json& c : j["checks"]) {
            onlyKeys(c, {"name", "steps"}, "check");
            RepairCheck check;
            check.name = need(c, "name", "check");
            if (!names.insert(check.name).second) reject("duplicate or reserved check name '" + check.name + "'");
            if (!c.contains("steps") || !c["steps"].is_array() || c["steps"].empty()) reject("check '" + check.name + "' needs steps");
            for (const json& st : c["steps"]) {
                onlyKeys(st, {"argv", "timeout_ms"}, "check step");
                RepairStep step;
                step.argv = strings(st, "argv", "check step");
                if (step.argv.empty()) reject("check '" + check.name + "': every step needs argv");
                step.timeoutMs = num(st, "timeout_ms", "check step", step.timeoutMs, 1, 3600000);
                const fs::path exe = fromUtf8(step.argv[0]);
                if (!exe.is_absolute() || !isFile(exe)) reject("check '" + check.name + "' needs an absolute path to an existing program");
                for (const auto& w : s.writable)
                    if (samePath(s.files[w], exe)) reject("check '" + check.name + "': the program cannot be a writable file");
                check.steps.push_back(std::move(step));
            }
            s.extraIdentity.push_back(c);
            s.extra.push_back(std::move(check));
        }
    }
    return s;
}

// ---------------------------------------------------------------------------
// Child side: build, test and verify
// ---------------------------------------------------------------------------
void say(const std::string& s) {
    DWORD put = 0;
    const std::string line = s + "\n";
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line.data(), static_cast<DWORD>(line.size()), &put, nullptr);
}

std::string withoutCr(std::string s) { s.erase(std::remove(s.begin(), s.end(), '\r'), s.end()); return s; }

struct Stage {
    fs::path dir, target, toolchain;
    json ctx;
    fs::path at(const wchar_t* n) const { return dir / n; }
};

bool tool(const Stage& st, std::vector<std::string> argv) {
    RepairCheck c;
    c.name = "tool";
    RepairStep s;
    s.argv = std::move(argv);
    s.workingDir = ansi(st.dir);
    s.timeoutMs = STEP_TIMEOUT_MS / 2;
    c.steps.push_back(s);
    const RepairCheckResult r = AgentOrchestrator::runRepairCheck(c, ansi(st.dir));
    if (!r.passed) say(r.output.substr(0, 2000));
    return r.passed;
}

bool build(const Stage& st, const std::string& source) {
    std::error_code ec;
    for (const wchar_t* n : {L"built.json", L"feature.obj", L"feature.dll", L"feature.exp", L"feature.lib",
                             L"helper.obj", L"helper.asm"})
        fs::remove(st.at(n), ec);
    const fs::path src = st.at(L"feature.asm"), obj = st.at(L"feature.obj"), dll = st.at(L"feature.dll");
    if (!writeFile(src, source)) return false;
    if (!tool(st, {utf8(st.toolchain / L"ml64.exe"), "/nologo", "/c", "/W3", "/WX", "/Fo" + utf8(obj), utf8(src)}) || !isFile(obj))
        return false;
    std::vector<std::string> link = {utf8(st.toolchain / L"link.exe"), "/nologo", "/DLL", "/NOENTRY", "/NODEFAULTLIB",
                                     "/INCREMENTAL:NO", "/EXPORT:genesis_generated"};
    if (st.ctx.value("domain", "") == "vec") link.push_back("/EXPORT:genesis_fold");
    link.push_back("/OUT:" + utf8(dll));
    link.push_back(utf8(obj));
    if (st.ctx.value("domain", "") == "pair") {
        std::string helper;
        if (!readFile(fromUtf8(st.ctx.at("helper").get<std::string>()), helper, MAX_FILE)) return false;
        const fs::path hsrc = st.at(L"helper.asm"), hobj = st.at(L"helper.obj");
        if (!writeFile(hsrc, helper)) return false;
        if (!tool(st, {utf8(st.toolchain / L"ml64.exe"), "/nologo", "/c", "/W3", "/WX", "/Fo" + utf8(hobj), utf8(hsrc)}) || !isFile(hobj))
            return false;
        link.push_back(utf8(hobj));
    }
    return tool(st, std::move(link)) && isFile(dll);
}

bool execute(const Stage& st, const std::vector<Case>& in, std::vector<uint64_t>& out) {
    HMODULE m = LoadLibraryExW(st.at(L"feature.dll").c_str(), nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!m) return false;
    if (st.ctx.value("domain", "") == "vec") {
        using Fold = uint64_t (*)(const uint64_t*, uint64_t);
        const auto f = reinterpret_cast<Fold>(reinterpret_cast<void*>(GetProcAddress(m, "genesis_fold")));
        std::string tests;
        if (!f || !readFile(fromUtf8(st.ctx.at("tests").get<std::string>()), tests, MAX_FILE)) { FreeLibrary(m); return false; }
        struct Row { uint64_t n = 0, expect = 0; std::vector<uint64_t> v; };
        std::vector<Row> rows;
        for (const auto& line : split(withoutCr(tests), '\n')) {
            if (line.rfind("vec ", 0) != 0) continue;
            std::istringstream inLine(line.substr(4));
            Row row;
            if (!(inLine >> row.n >> row.expect) || !row.n || row.n > 16) { FreeLibrary(m); return false; }
            row.v.resize(static_cast<size_t>(row.n));
            for (uint64_t i = 0; i < row.n; ++i) if (!(inLine >> row.v[static_cast<size_t>(i)])) { FreeLibrary(m); return false; }
            rows.push_back(std::move(row));
        }
        if (rows.empty()) { FreeLibrary(m); return false; }
        for (const auto& c : in) {
            const Row* hit = nullptr;
            for (const auto& row : rows) if (row.n == c.x && row.expect == c.out) { hit = &row; break; }
            if (!hit) { FreeLibrary(m); return false; }
            out.push_back(f(hit->v.data(), hit->v.size()));
        }
        FreeLibrary(m);
        return true;
    }
    using Fn = uint64_t (*)(uint64_t, uint64_t);
    const auto f = reinterpret_cast<Fn>(reinterpret_cast<void*>(GetProcAddress(m, "genesis_generated")));
    if (f) for (const auto& c : in) out.push_back(f(c.x, c.y));
    FreeLibrary(m);
    return f != nullptr;
}

std::string evidence(const std::vector<Case>& in, const std::vector<uint64_t>& got) {
    std::string o;
    for (size_t i = 0; i < in.size(); ++i) o += text(in[i]) + " " + std::to_string(got[i]) + "\n";
    return o;
}

int check(const std::string& phase, const fs::path& context) {
    Stage st;
    st.ctx = readJson(context);
    if (!st.ctx.is_object()) { say("GENESIS_CHECK missing context"); return 20; }
    st.dir = context.parent_path();
    st.target = fromUtf8(st.ctx.at("target").get<std::string>());
    st.toolchain = fromUtf8(st.ctx.at("toolchain").get<std::string>());
    const std::string allowed = st.ctx.value("source_sha256", "");
    std::string content;
    if (!readFile(st.target, content, MAX_FILE)) { say("GENESIS_CHECK cannot read the target"); return 20; }
    const std::string digest = sha256(content);
    // Nothing but code emitted by Genesis in this session is ever built.
    if (allowed.empty() || digest != allowed) { say("GENESIS_CHECK the target holds no code generated in this session"); return 10; }
    const std::vector<Case> tests = cases(st.ctx.at("cases").get<std::vector<std::string>>());
    std::error_code ec;

    if (phase == "build") {
        fs::remove(st.at(L"observed.json"), ec);
        fs::remove(st.at(L"verified.json"), ec);
        if (!build(st, content)) { say("GENESIS_CHECK build failed"); return 11; }
        return writeJson(st.at(L"built.json"), {{"sha256", digest}}) ? 0 : 20;
    }
    const json built = readJson(st.at(L"built.json"));
    if (!built.is_object() || built.value("sha256", "") != digest) { say("GENESIS_CHECK the target was not built"); return 12; }

    if (phase == "test") {
        std::vector<uint64_t> got;
        if (!execute(st, tests, got)) { say("GENESIS_CHECK cannot run the built code"); return 13; }
        size_t failed = 0;
        json first;
        for (size_t i = 0; i < tests.size(); ++i) {
            if (got[i] == tests[i].out) continue;
            if (!failed++) {
                first = {{"x", tests[i].x}, {"y", tests[i].y}, {"expected", tests[i].out}, {"actual", got[i]}};
                say("GENESIS_FAIL x=" + std::to_string(tests[i].x) + " y=" + std::to_string(tests[i].y) +
                    " expected=" + std::to_string(tests[i].out) + " actual=" + std::to_string(got[i]));
            }
        }
        say("GENESIS_TEST passed=" + std::to_string(tests.size() - failed) + " failed=" + std::to_string(failed));
        if (!writeJson(st.at(L"observed.json"), {{"sha256", digest}, {"evidence", evidence(tests, got)},
                                                 {"passed", tests.size() - failed}, {"failed", failed}, {"first_failure", first}}))
            return 20;
        return failed ? 1 : 0;
    }
    if (phase != "verify") return 20;

    // Verification rebuilds from scratch and lets Genesis judge the evidence.
    std::string testsText;
    if (!readFile(fromUtf8(st.ctx.at("tests").get<std::string>()), testsText, MAX_FILE) ||
        sha256(testsText) != st.ctx.at("tests_sha256").get<std::string>()) {
        say("GENESIS_CHECK the tests file changed during the session");
        return 14;
    }
    Engine e;
    if (!e.load()) { say("GENESIS_CHECK engine unavailable"); return 20; }
    auto ask = [&](const std::string& q) {
        Reply r = e.call(q);
        if (!r.ok) say("GENESIS_CHECK " + r.get("error"));
        return r;
    };
    if (!ask(st.ctx.at("open").get<std::string>()).ok) return 20;
    if (ask(st.ctx.at("task").get<std::string>()).get("decision") != "accept") return 20;
    if (ask("tests\n" + testsText).all("case") != st.ctx.at("cases").get<std::vector<std::string>>()) {
        say("GENESIS_CHECK the test cases changed");
        return 14;
    }
    std::string expected;
    const Reply adopted = ask("adopt\n" + st.ctx.at("checkpoint").get<std::string>());
    if (!adopted.ok || !unhex(adopted.get("source"), expected) || withoutCr(expected) != withoutCr(content)) {
        say("GENESIS_CHECK the target does not match the candidate");
        return 15;
    }
    std::vector<Case> all = tests;
    const Reply probes = ask("probe");
    if (!probes.ok) return 20;
    for (const auto& c : cases(probes.all("probe"))) all.push_back(c);
    std::vector<uint64_t> got;
    if (!build(st, content) || !execute(st, all, got)) { say("GENESIS_CHECK verification build failed"); return 11; }
    const std::string ev = evidence(all, got);
    const Reply v = ask("verify\n" + ev);
    if (!v.ok) return 20;
    if (!writeJson(st.at(L"verified.json"), {{"sha256", digest}, {"evidence", ev}, {"decision", v.get("decision")}})) return 20;
    if (v.get("decision") != "keep") { say("GENESIS_VERIFY rejected: " + v.get("reason")); return 2; }
    say("GENESIS_VERIFY keep verified=" + v.get("verified"));
    return 0;
}

// ---------------------------------------------------------------------------
// Backend adapter: carries Genesis decisions to the planner and repair loop.
// ---------------------------------------------------------------------------
class GenesisBackend final : public InferenceBackend {
public:
    using Handler = std::function<InferenceResult()>;
    explicit GenesisBackend(Handler h) : m_handler(std::move(h)) {
        m_config.kind = BackendKind::Unknown;
        m_config.endpoint = "native";
        m_config.model = "genesis-native";
    }
    bool Initialize(const BackendConfig&) override { return true; }
    void Shutdown() override {}
    bool IsInitialized() const override { return true; }
    BackendKind GetKind() const override { return BackendKind::Unknown; }
    BackendConfig GetConfig() const override { return m_config; }
    void SetConfig(const BackendConfig&) override {}
    BackendHealth GetHealth() const override {
        BackendHealth h;
        h.available = true;
        h.model_name = m_config.model;
        h.endpoint = m_config.endpoint;
        return h;
    }
    bool CheckHealth() override { return true; }
    bool Supports(BackendCapability c) const override { return c == BackendCapability::ToolCalling || c == BackendCapability::StructuredOutput; }
    std::vector<std::string> ListModels() override { return {m_config.model}; }
    bool LoadModel(const std::string& m) override { return m == m_config.model; }
    InferenceResult ChatSync(const std::vector<ChatMessage>&, const json&) override {
        ++m_calls;
        try { return m_handler(); }
        catch (const Stop& s) { return InferenceResult::Error(s.reason); }
        catch (const std::exception& e) { return InferenceResult::Error(e.what()); }
    }
    bool ChatStream(const std::vector<ChatMessage>&, const json&, TokenCallback, ToolCallCallback, DoneCallback,
                    ErrorCallback err) override {
        if (err) err("unsupported");
        return false;
    }
    InferenceResult FIMSync(const std::string&, const std::string&, const std::string&) override { return InferenceResult::Error("unsupported"); }
    bool FIMStream(const std::string&, const std::string&, const std::string&, TokenCallback, DoneCallback, ErrorCallback) override { return false; }
    void Cancel() override {}
    bool IsStreaming() const override { return false; }
    uint64_t GetTotalRequests() const override { return m_calls; }
    double GetAvgTokensPerSec() const override { return 0; }

private:
    Handler m_handler;
    BackendConfig m_config;
    uint64_t m_calls = 0;
};

std::vector<PlannerTool> planTools() {
    return {{"read_file", "Read an allowed file.", {"path"}, false},
            {"synthesize", "Produce a candidate program for a skill.", {"skill", "method"}, false},
            {"write_file", "Write the candidate to a writable file.", {"path"}, true},
            {"run_tests", "Run a registered check.", {"name"}, false},
            {"keep", "Keep the verified result and what was learned.", {"skill"}, false}};
}

// Translates Genesis plan actions into host operations.
json planSteps(const std::string& actions, const std::string& skill, const std::string& target) {
    json steps = json::array();
    std::string prev;
    for (const auto& a : split(actions, ',')) {
        std::string t, why;
        json args;
        if (a == "inspect") { t = "read_file"; args = {{"path", target}}; why = "inspect the current target"; }
        else if (a == "reuse") { t = "synthesize"; args = {{"skill", skill}, {"method", "reuse"}}; why = "reuse the selected skill"; }
        else if (a == "repair") { t = "synthesize"; args = {{"skill", skill}, {"method", "repair"}}; why = "repair the skill from the failure"; }
        else if (a == "write") { t = "write_file"; args = {{"path", target}}; why = "write the generated code"; }
        else if (a == "build" || a == "test" || a == "verify") { t = "run_tests"; args = {{"name", a}}; why = a + " the generated code"; }
        else if (a == "keep") { t = "keep"; args = {{"skill", skill}}; why = "keep the verified result"; }
        else { t = a; args = json::object(); }  // left for the validator to refuse
        const std::string id = "s" + std::to_string(steps.size() + 1);
        steps.push_back({{"id", id}, {"tool", t}, {"args", args}, {"purpose", why},
                         {"depends_on", prev.empty() ? json::array() : json::array({prev})}});
        prev = id;
    }
    return steps;
}

std::vector<PlanStep> toSteps(const json& steps) {
    std::vector<PlanStep> o;
    for (const json& s : steps)
        o.push_back({s["id"].get<std::string>(), s["tool"].get<std::string>(), s["args"], s["purpose"].get<std::string>(),
                     s["depends_on"].get<std::vector<std::string>>()});
    return o;
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------
class Lock {
public:
    explicit Lock(const fs::path& p)
        : m_h(CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, nullptr)) {}
    ~Lock() { if (held()) CloseHandle(m_h); }
    Lock(const Lock&) = delete;
    Lock& operator=(const Lock&) = delete;
    bool held() const { return m_h != INVALID_HANDLE_VALUE; }
private:
    HANDLE m_h;
};

std::string sealed(json receipt) {
    receipt["receipt_sha256"] = sha256(dump(receipt));
    return dump(receipt, 2) + "\n";
}

json checkSummary(const std::vector<RepairCheckResult>& checks) {
    json o = json::array();
    for (const auto& c : checks) {
        json e = {{"name", safe(c.name)}, {"passed", c.passed}, {"exit_code", c.exitCode}};
        if (c.timedOut) e["timed_out"] = true;
        if (!c.launched) e["launched"] = false;
        o.push_back(e);
    }
    return o;
}

class Session {
public:
    explicit Session(const AutonomyRequest& rq) : m_rq(rq) {}
    AutonomyResult run();

private:
    bool cancelled() const { return m_rq.cancel && m_rq.cancel->load(); }
    void progress(const std::string& stage, const std::string& detail) const { if (m_rq.onProgress) m_rq.onProgress(stage, detail); }
    void event(const std::string& kind, json detail = json::object()) {
        detail["event"] = kind;
        m_receipt["events"].push_back(std::move(detail));
    }
    fs::path stateFile(const wchar_t* n) const { return m_spec.state / n; }
    void saveJournal() { if (!writeJson(stateFile(L"journal.json"), m_journal)) internal("cannot write the session journal"); }
    void dropJournal() { std::error_code ec; fs::remove(stateFile(L"journal.json"), ec); }
    void stage() { if (!writeJson(m_stage / L"context.json", m_ctx)) internal("cannot stage the checks"); }

    void recover();
    void execute();
    void body(const fs::path& store, const std::string& testsText);
    PlanRequest planRequest() const;
    [[noreturn]] void abstain(const std::string& why);
    InferenceResult propose();
    AutonomyResult finish(AutonomyExit code, const std::string& outcome, const std::string& reason);

    const AutonomyRequest& m_rq;
    Spec m_spec;
    Engine m_engine;
    json m_receipt = json::object();
    json m_report = json::object();
    json m_journal, m_resume, m_ctx;
    fs::path m_target, m_stage;
    std::string m_rel, m_skill, m_original, m_taskSha, m_checkpoint, m_candidate, m_gaveUp;
    std::string m_rel2, m_original2, m_aux, m_domain;
    uint64_t m_session = 0;
    bool m_started = false, m_keepJournal = false, m_resuming = false, m_skipObserved = false;
    AutonomyResult m_result;
};

// Settles a session that was interrupted.
void Session::recover() {
    const fs::path path = stateFile(L"journal.json");
    if (!isFile(path)) return;
    const json j = readJson(path);
    auto conflict = [](const std::string& why) { throw Stop{AutonomyExit::RollbackFailed, "rollback_failed", why}; };
    if (!j.is_object()) conflict("the interrupted session's journal is unreadable");
    const std::string id = std::to_string(j.value("session", uint64_t{0}));
    if (m_engine.committed(stateFile(L"knowledge.ramf")) == id) {
        dropJournal();
        event("recovered", {{"session", j["session"]}, {"result", "already_committed"}});
        return;
    }
    if (!samePath(fromUtf8(j.value("workspace", "")), m_spec.workspace))
        conflict("an interrupted session belongs to another workspace");
    std::string rel, original, now;
    fs::path file;
    if (!plainPath(j.value("target", ""), rel) || !confine(m_spec.workspace, rel, file) ||
        std::find(m_spec.writable.begin(), m_spec.writable.end(), rel) == m_spec.writable.end())
        conflict("the interrupted session's target is not writable in this request");
    if (!unhex(j.value("original", ""), original) || sha256(original) != j.value("original_sha256", ""))
        conflict("the interrupted session's backup is corrupt");
    fs::path tmp = file;
    tmp += L".rawrxd_tmp";
    std::error_code ec;
    fs::remove(tmp, ec);
    if (!readFile(file, now, MAX_FILE)) conflict("cannot read the interrupted session's target");
    if (now != original) {
        const auto written = j.value("candidates", std::vector<std::string>{});
        if (std::find(written.begin(), written.end(), sha256(now)) == written.end())
            conflict("the target was changed outside the interrupted session");
        try { rawrxd::tools::write_atomic(file, original); } catch (const std::exception&) {}
        if (!readFile(file, now, MAX_FILE) || now != original) conflict("the interrupted session could not be rolled back");
    }
    if (j.value("task_sha256", "") == m_taskSha) {
        m_resume = j;
        return;
    }
    dropJournal();
    event("recovered", {{"session", j["session"]}, {"result", "rolled_back"}});
}

InferenceResult Session::propose() {
    std::string observed;
    const json seen = readJson(m_stage / L"observed.json");
    if (seen.is_object() && seen.value("sha256", "") == m_ctx.value("source_sha256", "")) {
        observed = seen.value("evidence", "");
        if (!m_skipObserved) event("observed", {{"passed", seen["passed"]}, {"failed", seen["failed"]}, {"first_failure", seen["first_failure"]}});
    }
    m_skipObserved = false;
    const Reply r = m_engine.call("propose\n" + observed);
    if (!r.ok) { m_gaveUp = r.get("error"); return InferenceResult::Error(m_gaveUp); }
    if (!r.get("plan").empty()) {
        const std::string err = validatePlan(planRequest(), toSteps(planSteps(r.get("plan"), m_skill, m_rel)));
        if (!err.empty()) { m_gaveUp = "the revised plan was refused: " + err; return InferenceResult::Error(m_gaveUp); }
        Case c;
        parseCase(r.get("counterexample"), c);
        event("replan", {{"plan", split(r.get("plan"), ',')}, {"cost", r.num("cost")},
                         {"counterexample", {{"x", c.x}, {"y", c.y}, {"expected", c.out}}}});
        progress("genesis", "replanning after a failed check");
    }
    if (r.get("decision") != "write") {
        m_gaveUp = r.get("reason");
        event("give_up", {{"reason", m_gaveUp}});
        return InferenceResult::Error(m_gaveUp);
    }
    if (!unhex(r.get("source"), m_candidate) || m_candidate.empty()) internal("the engine returned no code");
    if (!r.get("aux").empty() && !unhex(r.get("aux"), m_aux)) internal("the engine returned invalid helper code");
    if (!m_aux.empty() && !m_rel2.empty()) {
        try { rawrxd::tools::write_atomic(m_spec.files[m_rel2], m_aux); }
        catch (const std::exception&) { internal("cannot write the helper file"); }
    }
    m_checkpoint = r.get("checkpoint");
    const std::string digest = sha256(m_candidate);
    event("candidate", {{"attempt", r.num("attempt")}, {"method", r.get("method")}, {"program", r.get("program")},
                        {"sha256", digest}});
    progress("genesis", r.get("method") + " candidate " + r.get("program"));
    m_journal["candidates"].push_back(digest);
    m_journal["checkpoint"] = m_checkpoint;
    m_journal["events"] = m_receipt["events"];
    saveJournal();
    std::error_code ec;
    for (const wchar_t* n : {L"observed.json", L"verified.json", L"built.json"}) fs::remove(m_stage / n, ec);
    m_ctx["source_sha256"] = digest;
    m_ctx["checkpoint"] = m_checkpoint;
    stage();
    InferenceResult out = InferenceResult::Ok("");
    out.has_tool_calls = true;
    out.tool_calls.push_back({"write_file", {{"path", m_rel}, {"content", m_candidate}}});
    return out;
}

void Session::execute() {
    m_spec = parseSpec(m_rq);
    if (!m_engine.load()) throw Stop{AutonomyExit::Unavailable, "backend_unavailable", std::string(ENGINE_DLL) + " is unavailable"};
    for (const wchar_t* v : {L"_LINK_", L"LINK", L"ML"}) SetEnvironmentVariableW(v, nullptr);

    std::string skills, testsText;
    if (!m_spec.skills.empty() && !readFile(m_spec.skills, skills, 1 << 20)) reject("cannot read the skill snapshot");
    if (!readFile(m_spec.files[m_spec.tests], testsText, MAX_FILE) || testsText.find('\0') != std::string::npos)
        reject("the tests file is unreadable, too large or not text");
    m_taskSha = sha256(dump(json{{"goal", m_spec.goal}, {"writable", m_spec.writable}, {"readable", m_spec.readable},
                                 {"tests", m_spec.tests}, {"tests_sha256", sha256(testsText)}, {"skills_sha256", sha256(skills)},
                                 {"checks", m_spec.extraIdentity}, {"max_attempts", m_spec.maxAttempts},
                                 {"max_steps", m_spec.maxSteps}}));
    m_receipt = {{"schema", "rawrxd.genesis.autonomy.receipt.v1"}, {"engine", "genesis-native"},
                 {"mode", m_rq.planOnly ? "plan" : "run"}, {"task", m_spec.goal}, {"task_sha256", m_taskSha},
                 {"limits", {{"max_attempts", m_spec.maxAttempts}, {"max_steps", m_spec.maxSteps}, {"max_file_bytes", MAX_FILE}}},
                 {"allowed", {{"writable", m_spec.writable}, {"readable", m_spec.readable}}},
                 {"tests_sha256", sha256(testsText)}, {"events", json::array()},
                 {"release", {{"PROMOTE", 0}, {"CERTIFIED", 0}, {"RELEASE", "HELD"}}}};

    const fs::path store = stateFile(L"knowledge.ramf");
    std::unique_ptr<Lock> lock;
    struct Guard { std::function<void()> f; ~Guard() { if (f) f(); } } closer;
    if (!m_rq.planOnly) {
        std::error_code ec;
        fs::create_directories(stateFile(L"receipts"), ec);
        if (!fs::is_directory(stateFile(L"receipts"), ec)) reject("cannot create the state folder");
        lock = std::make_unique<Lock>(stateFile(L"lock"));
        if (!lock->held()) reject("another session is using this state folder");
        recover();
        const json last = readJson(stateFile(L"session.json"));
        if (isFile(stateFile(L"session.json")) && !last.is_object()) internal("session.json is corrupt");
        m_session = last.is_object() ? last.value("session", uint64_t{0}) : 0;
        if (m_resume.is_object()) {
            m_session = m_resume.value("session", m_session);
            m_resuming = true;
            m_receipt["events"] = m_resume.value("events", json::array());
            event("resumed", {{"session", m_session}});
        } else ++m_session;
        m_receipt["session"] = m_session;
        if (!writeJson(stateFile(L"session.json"), {{"session", m_session}, {"status", "running"}, {"task", m_spec.goal},
                                                    {"task_sha256", m_taskSha}}))
            internal("cannot write the session state");
        m_started = true;
        // The outcome is persisted while the lock is still held.
        closer.f = [this] { m_engine.call("close"); };
    }

    try {
        body(store, testsText);
    } catch (const Stop& s) {
        m_result = finish(s.code, s.outcome, s.reason);
    } catch (const std::exception& e) {
        m_result = finish(AutonomyExit::Internal, "error", e.what());
    }
}

PlanRequest Session::planRequest() const {
    PlanRequest pr;
    pr.objective = m_spec.goal;
    pr.workspaceRoot = ansi(m_spec.workspace);
    pr.writableFiles = m_rel.empty() ? m_spec.writable : std::vector<std::string>{m_rel};
    pr.readableFiles = m_spec.readable;
    pr.checks = {"build", "test", "verify"};
    pr.tools = planTools();
    pr.maxSteps = m_spec.maxSteps;
    pr.maxTries = 1;
    return pr;
}

void Session::abstain(const std::string& why) {
    event("abstain", {{"reason", why}});
    throw Stop{AutonomyExit::Abstained, "abstained", why};
}

void Session::body(const fs::path& store, const std::string& testsText) {
    const std::string where = "\n" + utf8(store) + "\n" + (m_spec.skills.empty() ? std::string("-") : utf8(m_spec.skills));
    Reply r = m_engine.call(std::string("open ") + (m_rq.planOnly ? "plan" : "run") + where);
    if (!r.ok) reject(r.get("error"));
    if (cancelled()) throw Stop{AutonomyExit::Cancelled, "cancelled", "cancelled before starting"};

    const std::string task = "task " + std::to_string(m_spec.maxSteps) + " " + std::to_string(m_spec.maxAttempts) + "\n" + m_spec.goal;
    progress("genesis", "interpreting the task");
    r = m_engine.call(task);
    if (!r.ok) reject(r.get("error"));
    if (r.get("decision") != "accept") abstain(r.get("reason"));
    m_skill = r.get("skill");
    const std::string asked = r.get("target");
    m_receipt["interpretation"] = {{"intent", r.get("intent")}, {"skill", m_skill}, {"arity", r.num("arity")},
                                   {"target", asked}, {"knowledge", r.get("knowledge")}, {"program", r.get("program")}};
    if (!r.get("explanation").empty()) m_receipt["interpretation"]["explanation"] = r.get("explanation");
    progress("genesis", "selected skill " + m_skill);

    // The host judges the chosen path before anything is read.
    std::string rel;
    std::string err = validatePlan(planRequest(), {{"s1", "write_file", {{"path", asked}}, "write", {}},
                                                   {"s2", "run_tests", {{"name", "test"}}, "test", {"s1"}}});
    if (err.empty() && (!plainPath(asked, rel) || std::find(m_spec.writable.begin(), m_spec.writable.end(), rel) == m_spec.writable.end()))
        err = "'" + asked + "' is not an allowlisted writable file";
    if (!err.empty()) {
        event("forbidden", {{"path", asked}});
        reject("forbidden path: " + err);
    }
    m_rel = rel;
    m_target = m_spec.files[rel];
    if (!r.get("helper").empty()) {
        std::string helper = r.get("helper");
        std::string rel2;
        if (!helper.empty()) {
            if (!plainPath(helper, rel2) || std::find(m_spec.writable.begin(), m_spec.writable.end(), rel2) == m_spec.writable.end()) {
                event("forbidden", {{"path", helper}});
                reject("forbidden path: helper is not an allowlisted writable file");
            }
            m_rel2 = rel2;
            if (!readFile(m_spec.files[rel2], m_original2, MAX_FILE)) reject("the helper target is unreadable or larger than 16 KiB");
        }
    }

    r = m_engine.call("tests\n" + testsText);
    if (!r.ok) reject(r.get("error"));
    if (r.get("decision") == "abstain") abstain(r.get("reason"));
    if (!r.get("skill").empty()) m_skill = r.get("skill");
    if (!r.get("program").empty()) {
        m_receipt["interpretation"]["skill"] = m_skill;
        m_receipt["interpretation"]["arity"] = r.num("arity");
        m_receipt["interpretation"]["knowledge"] = r.get("knowledge");
        m_receipt["interpretation"]["program"] = r.get("program");
    }
    if (!r.get("explanation").empty()) m_receipt["interpretation"]["explanation"] = r.get("explanation");
    m_domain = r.get("domain");
    const std::vector<std::string> testCases = r.all("case");
    m_receipt["test_cases"] = testCases.size();

    if (m_receipt["interpretation"].value("intent", "") == "explain") {
        const std::string explanation = m_receipt["interpretation"].value("explanation", "");
        if (explanation.empty()) abstain("Genesis could not explain this skill");
        if (!readFile(m_target, m_original, MAX_FILE)) reject("the target is unreadable or larger than 16 KiB");
        m_receipt["explanation"] = explanation;
        m_receipt["target"] = {{"path", m_rel}, {"before_sha256", sha256(m_original)}, {"after_sha256", sha256(m_original)}};
        throw Stop{AutonomyExit::Ok, "verified", "Genesis explained the skill without changing the workspace"};
    }

    if (!readFile(m_target, m_original, MAX_FILE)) reject("the target is unreadable or larger than 16 KiB");
    if (m_original.find('\0') != std::string::npos) reject("the target is not a text file");
    r = m_engine.call("inspect\n" + m_original);
    if (!r.ok) throw Stop{AutonomyExit::PlanFailed, "plan_failed", r.get("error")};
    if (r.get("decision") != "proceed") abstain(r.get("reason"));
    const bool generated = r.get("baseline") == "generated";
    m_checkpoint = r.get("checkpoint");
    if (!r.get("domain").empty()) m_domain = r.get("domain");
    if (!r.get("aux").empty() && !unhex(r.get("aux"), m_aux)) reject("the engine returned invalid helper code");
    if (!r.get("helper").empty() && m_rel2.empty()) {
        std::string rel2;
        if (!plainPath(r.get("helper"), rel2) || std::find(m_spec.writable.begin(), m_spec.writable.end(), rel2) == m_spec.writable.end()) {
            event("forbidden", {{"path", r.get("helper")}});
            reject("forbidden path: helper is not an allowlisted writable file");
        }
        m_rel2 = rel2;
        if (m_original2.empty() && !readFile(m_spec.files[rel2], m_original2, MAX_FILE))
            reject("the helper target is unreadable or larger than 16 KiB");
    }

    const json steps = planSteps(r.get("plan"), m_skill, m_rel);
    GenesisBackend planner([&] { return InferenceResult::Ok(dump(json{{"steps", steps}})); });
    PlanRequest pr = planRequest();
    pr.backend = &planner;
    progress("planning", m_spec.goal);
    const Plan plan = planTask(pr);
    if (plan.status != PlanStatus::Planned) {
        m_report = planToJson(plan);
        throw Stop{AutonomyExit::PlanFailed, "plan_failed", plan.error.empty() ? plan.clarification : plan.error};
    }
    m_receipt["plan"] = {{"actions", split(r.get("plan"), ',')}, {"cost", r.num("cost")}, {"steps", planToJson(plan)["steps"]}};
    m_receipt["target"] = {{"path", m_rel}, {"before_sha256", sha256(m_original)}, {"baseline", r.get("baseline")}};
    if (m_rq.planOnly) {
        m_report = planToJson(plan);
        throw Stop{AutonomyExit::Ok, "planned", std::to_string(plan.steps.size()) + " step(s)"};
    }

    uint32_t done = 0;
    m_journal = {{"session", m_session}, {"task_sha256", m_taskSha}, {"workspace", utf8(m_spec.workspace)},
                 {"target", m_rel}, {"original", hex(m_original)}, {"original_sha256", sha256(m_original)},
                 {"candidates", json::array()}, {"checkpoint", ""}, {"events", m_receipt["events"]},
                 {"attempts", json::array()}};
    if (m_resuming) {
        if (m_resume.value("original_sha256", "") != sha256(m_original)) internal("the restored target changed");
        const std::string saved = m_resume.value("checkpoint", "");
        if (!saved.empty()) {
            const Reply back = m_engine.call("resume\n" + saved);
            if (!back.ok) reject(back.get("error"));
            done = static_cast<uint32_t>(back.num("attempts_done"));
            m_skipObserved = true;
            m_journal["checkpoint"] = saved;
            m_journal["attempts"] = m_resume.value("attempts", json::array());
        }
    }
    saveJournal();

    std::error_code ec;
    m_stage = stateFile(L"stage");
    fs::remove_all(m_stage, ec);
    fs::create_directories(m_stage, ec);
    m_ctx = {{"target", utf8(m_target)}, {"toolchain", utf8(m_spec.toolchain)}, {"cases", testCases},
             {"tests", utf8(m_spec.files[m_spec.tests])}, {"tests_sha256", sha256(testsText)},
             {"open", "open plan" + where}, {"task", task}, {"checkpoint", m_checkpoint},
             {"source_sha256", generated ? sha256(m_original) : std::string()},
             {"domain", m_domain}, {"helper", m_rel2.empty() ? std::string() : utf8(m_spec.files[m_rel2])}};
    stage();

    GenesisBackend backend([this] { return propose(); });
    RepairRequest req;
    req.goal = m_spec.goal;
    req.writableFiles = {m_rel};
    req.readableFiles = {m_spec.tests};
    auto own = [&](const char* name) {
        RepairCheck c;
        c.name = name;
        RepairStep s;
        s.argv = {utf8(selfPath()), "--genesis-check", name, utf8(m_stage / L"context.json")};
        s.workingDir = ansi(m_stage);
        s.timeoutMs = STEP_TIMEOUT_MS;
        c.steps.push_back(s);
        req.checks.push_back(c);
    };
    own("build");
    own("test");
    for (const auto& c : m_spec.extra) req.checks.push_back(c);
    own("verify");
    req.maxAttempts = m_spec.maxAttempts - done;
    req.maxTurnsPerAttempt = 1;
    req.maxFileBytes = MAX_FILE;
    req.totalTimeoutMs = m_spec.timeoutMs;
    req.backend = &backend;
    req.cancel = m_rq.cancel;
    req.validateContent = [this](const std::string& path, const std::string& content) -> std::string {
        if (path != m_rel) return "only the planned target may be written";
        return content == m_candidate ? std::string() : "only code generated by Genesis may be written";
    };
    req.onProgress = [this](const std::string& st, const std::string& d) {
        if (st == "attempt_end" && d.find(" failed: ") != std::string::npos && m_gaveUp.empty() && !cancelled()) {
            const json seen = readJson(m_stage / L"observed.json");
            json a = {{"sha256", m_ctx["source_sha256"]}, {"passed", false}};
            if (seen.is_object()) { a["tests_passed"] = seen["passed"]; a["tests_failed"] = seen["failed"]; }
            m_journal["attempts"].push_back(a);
            saveJournal();
        }
        if (st != "done") progress(st, d);
    };

    AgentOrchestrator::Config cfg;
    cfg.workspaceRoot = ansi(m_spec.workspace);
    cfg.workspace_id = "genesis-autonomy";
    cfg.session_id = std::to_string(m_session);
    cfg.verification_workers = 1;
    RepairResult res;
    {
        AgentOrchestrator orchestrator(cfg);
        res = orchestrator.repair(req);
    }
    m_report = repairResultToJson(res);
    json attempts = json::array();
    for (const auto& a : res.attempts) {
        json acts = json::array();
        for (const auto& x : a.actions) acts.push_back({{"tool", x.tool}, {"target", x.target}, {"allowed", x.allowed}, {"ok", x.ok}});
        attempts.push_back({{"index", a.index + done}, {"actions", acts}, {"checks", checkSummary(a.checks)}, {"passed", a.passed}});
    }
    m_receipt["baseline"] = checkSummary(res.baseline);
    m_receipt["attempts"] = attempts;
    if (m_resuming) m_receipt["attempts_before_resume"] = m_resume.value("attempts", json::array());

    auto restore = [&] {
        std::string now;
        try { rawrxd::tools::write_atomic(m_target, m_original); } catch (const std::exception&) {}
        if (!m_rel2.empty()) {
            try { rawrxd::tools::write_atomic(m_spec.files[m_rel2], m_original2); } catch (const std::exception&) {}
            std::string helperNow;
            if (!readFile(m_spec.files[m_rel2], helperNow, MAX_FILE) || helperNow != m_original2) {
                m_keepJournal = true;
                throw Stop{AutonomyExit::RollbackFailed, "rollback_failed", "the original helper file could not be restored"};
            }
        }
        if (readFile(m_target, now, MAX_FILE) && now == m_original) return;
        m_keepJournal = true;
        throw Stop{AutonomyExit::RollbackFailed, "rollback_failed", "the original file could not be restored"};
    };

    switch (res.outcome) {
    case RepairOutcome::Repaired:
    case RepairOutcome::NotNeeded: {
        const json v = readJson(m_stage / L"verified.json");
        std::string now;
        std::string why;
        Reply verdict;
        if (!v.is_object() || !readFile(m_target, now, MAX_FILE) || sha256(now) != v.value("sha256", "") ||
            v.value("sha256", "") != m_ctx.value("source_sha256", ""))
            why = "the verified code is no longer in place";
        else {
            verdict = m_engine.call("verify\n" + v.value("evidence", ""));
            if (!verdict.ok) why = verdict.get("error");
            else if (verdict.get("decision") != "keep") why = verdict.get("reason");
        }
        if (why.empty() && cancelled()) { restore(); throw Stop{AutonomyExit::Cancelled, "cancelled", "cancelled before the result was kept"}; }
        Reply kept;
        if (why.empty()) {
            kept = m_engine.call("commit " + std::to_string(m_session));
            if (!kept.ok) why = kept.get("error");
        }
        if (why.empty()) {
            event("verified", {{"cases", verdict.num("verified")}});
            m_receipt["knowledge"] = {{"skill", m_skill}, {"change", kept.get("change")}, {"before", kept.get("before")},
                                      {"after", kept.get("after")}, {"revisions", kept.num("revisions")},
                                      {"uses", kept.num("uses")}, {"examples", kept.num("examples")}};
            if (!m_receipt["interpretation"].value("explanation", "").empty())
                m_receipt["explanation"] = m_receipt["interpretation"]["explanation"];
            {
                std::error_code fec;
                const auto storePath = stateFile(L"knowledge.ramf");
                if (isFile(storePath))
                    m_receipt["knowledge_store"] = {{"used", static_cast<uint64_t>(fs::file_size(storePath, fec))},
                                                    {"capacity", 50ull << 20}};
            }
            throw Stop{AutonomyExit::Ok, "verified", res.outcome == RepairOutcome::NotNeeded
                           ? "the existing code passed every check" : "all checks passed and Genesis verified the result"};
        }
        restore();
        event("rollback", {{"cause", "not_verified"}});
        throw Stop{AutonomyExit::RolledBack, "rolled_back", why};
    }
    case RepairOutcome::RollbackFailed:
        m_keepJournal = true;
        throw Stop{AutonomyExit::RollbackFailed, "rollback_failed", "the original file could not be restored"};
    case RepairOutcome::Rejected:
        reject(res.reason);
    case RepairOutcome::RolledBack:
        break;
    }
    restore();
    const std::string kind = res.blocker.kind;
    if (kind == "cancelled") {
        event("rollback", {{"cause", "cancelled"}});
        throw Stop{AutonomyExit::Cancelled, "cancelled", "cancelled; the original file was restored"};
    }
    if (!m_gaveUp.empty()) {
        event("rollback", {{"cause", "unrepairable"}});
        m_report["backend_failed"] = false;
        m_report["reason"] = m_gaveUp;
        m_report["blocker"]["kind"] = "unrepairable";
        m_report["blocker"]["summary"] = m_gaveUp + ". The original file is in place.";
        throw Stop{AutonomyExit::RolledBack, "rolled_back", m_gaveUp};
    }
    event("rollback", {{"cause", kind}});
    throw Stop{AutonomyExit::RolledBack, "rolled_back",
               kind == "attempts_exhausted" ? "the attempt limit was reached" : kind == "timeout" ? "the time limit was reached"
                                                                                              : "the repair loop stopped on an error"};
}

AutonomyResult Session::finish(AutonomyExit code, const std::string& outcome, const std::string& reason) {
    AutonomyResult out;
    out.code = code;
    out.outcome = outcome;
    out.reason = safe(reason);
    if (m_rq.planOnly) {
        if (!m_report.contains("status")) {
            Plan p;
            p.objective = m_spec.goal;
            if (code == AutonomyExit::Abstained) { p.status = PlanStatus::NeedsClarification; p.clarification = out.reason; }
            else p.error = out.reason;
            m_report = planToJson(p);
        }
    } else if (!m_report.contains("outcome")) {
        RepairResult r;
        r.reason = out.reason;
        m_report = repairResultToJson(r);
    }
    json info = {{"engine", "genesis-native"}, {"outcome", outcome}, {"reason", out.reason}};

    if (!m_receipt.empty() && (m_started || m_rq.planOnly)) {
        if (!m_target.empty() && m_receipt.contains("target")) {
            std::string now;
            if (readFile(m_target, now, MAX_FILE)) m_receipt["target"]["after_sha256"] = sha256(now);
        }
        m_receipt["outcome"] = outcome;
        m_receipt["reason"] = out.reason;
        const std::string body = sealed(json::parse(dump(m_receipt)));
        const json receipt = json::parse(body);
        info["receipt"] = receipt;
        bool ok = writeFile(m_rq.outDir / L"receipt.json", body);
        if (m_started) {
            const std::string name = "session-" + std::to_string(m_session) + ".json";
            ok = writeFile(stateFile(L"receipts") / fromUtf8(name), body) && ok;
            ok = writeJson(stateFile(L"session.json"), {{"session", m_session}, {"status", "finished"}, {"task", m_spec.goal},
                                                        {"task_sha256", m_taskSha}, {"outcome", outcome},
                                                        {"receipt", "receipts/" + name}, {"receipt_sha256", receipt["receipt_sha256"]}}) && ok;
            if (ok) info["receipt_path"] = utf8(stateFile(L"receipts") / fromUtf8(name));
            if (!m_keepJournal) dropJournal();
            std::error_code ec;
            if (!m_stage.empty()) fs::remove_all(m_stage, ec);
        } else if (ok) info["receipt_path"] = utf8(m_rq.outDir / L"receipt.json");
        if (!ok) {
            out.code = AutonomyExit::Internal;
            out.outcome = "error";
            out.reason = "cannot persist the receipt";
        }
    }
    m_report["genesis"] = info;
    out.report = m_report;
    return out;
}

AutonomyResult Session::run() {
    try {
        execute();
        return m_result;
    } catch (const Stop& s) {
        return finish(s.code, s.outcome, s.reason);
    } catch (const std::exception& e) {
        return finish(AutonomyExit::Internal, "error", e.what());
    }
}

}  // namespace

bool isAutonomySpec(const json& spec) {
    return spec.is_object() && spec.contains("backend") && spec["backend"].is_string() && spec["backend"] == "genesis";
}

AutonomyResult runAutonomy(const AutonomyRequest& request) {
    Session s(request);
    return s.run();
}

int runAutonomyCheck(const std::string& phase, const std::filesystem::path& context) {
    try { return check(phase, context); }
    catch (const Stop& s) { say("GENESIS_CHECK " + s.reason); }
    catch (const std::exception& e) { say(std::string("GENESIS_CHECK ") + e.what()); }
    return 20;
}

}  // namespace Agent
}  // namespace RawrXD
