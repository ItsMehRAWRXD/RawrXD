// =============================================================================
// WorkspaceToolHost.cpp
// =============================================================================
#include "WorkspaceToolHost.h"
#include "agent/acceptance_gate.hpp"
#include <sstream>
#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cwchar>

#ifdef _WIN32
#include <windows.h>
#include <cstdio>
#include "agent/native_process.hpp"
using popen_t  = FILE*;
static inline popen_t x_popen(const char* c, const char*) { return _popen(c, "r"); }
static inline int      x_pclose(FILE* f) { return _pclose(f); }
#else
static inline FILE* x_popen(const char* c, const char* m) { return popen(c, m); }
static inline int   x_pclose(FILE* f) { return pclose(f); }
#endif

namespace fs = std::filesystem;

namespace {

bool SamePathComponent(const fs::path& left, const fs::path& right) {
#ifdef _WIN32
    return _wcsicmp(left.native().c_str(), right.native().c_str()) == 0;
#else
    return left == right;
#endif
}

bool IsWithinRoot(const fs::path& root, const fs::path& candidate) {
    auto root_it = root.begin();
    auto candidate_it = candidate.begin();
    for (; root_it != root.end(); ++root_it, ++candidate_it) {
        if (candidate_it == candidate.end() ||
            !SamePathComponent(*root_it, *candidate_it)) {
            return false;
        }
    }
    return true;
}

} // namespace

namespace RawrXD {
namespace Agent {

WorkspaceToolHost::WorkspaceToolHost(std::string workspace_root)
    : m_root(std::move(workspace_root)) {
    std::error_code ec;
    fs::path p = fs::weakly_canonical(fs::absolute(m_root, ec));
    if (!ec && !p.empty()) m_root = p.string();
}

// ---------------------------------------------------------------------------
// Path policy
// ---------------------------------------------------------------------------
fs::path WorkspaceToolHost::ResolveInWorkspace(const std::string& path,
                                                std::string& error) const {
    std::error_code ec;
    fs::path root = fs::weakly_canonical(fs::absolute(m_root, ec));
    if (ec) root = fs::absolute(m_root);

    // Empty / "." / "./" all mean the workspace root.
    std::string effective = path.empty() ? "." : path;

    // Reject anything that is clearly not a filesystem path at all: a phrase
    // containing spaces that is neither absolute nor relative to the root.
    // This is the "What RawrXD Is" case — we do NOT guess, we explain.
    {
        fs::path candidate(effective);
        bool has_space = effective.find(' ') != std::string::npos;
        bool has_slash = effective.find('/') != std::string::npos ||
                          effective.find('\\') != std::string::npos;
        if (has_space && !has_slash && !candidate.is_absolute()) {
            error = "Path '" + effective + "' looks like a phrase, not a path. "
                    "To search for a phrase, use search_text with query='" +
                    effective + "' and path='.' (the workspace root).";
            return {};
        }
    }

    fs::path resolved;
    if (fs::path(effective).is_absolute()) {
        resolved = fs::weakly_canonical(fs::path(effective), ec);
        if (ec) resolved = fs::path(effective);
    } else {
        resolved = fs::weakly_canonical(root / fs::path(effective), ec);
        if (ec) resolved = root / fs::path(effective);
    }

    // Containment check: resolved must be the root or beneath it.  Compare
    // path components rather than strings so a sibling such as
    // "F:\\rawrxd-escape" can never pass as a child of "F:\\rawrxd".
    if (!IsWithinRoot(root, resolved)) {
        error = "Path '" + effective + "' resolves outside the workspace. " +
                SuggestAlternatives(effective);
        return {};
    }

    return resolved;
}

std::string WorkspaceToolHost::SuggestAlternatives(const std::string& bad_path) const {
    std::ostringstream oss;
    oss << "Permitted: path='.' (workspace root). ";
    try {
        std::error_code ec;
        oss << "Top-level entries: ";
        int n = 0;
        for (const auto& e : fs::directory_iterator(m_root, ec)) {
            if (!ec && n < 12) {
                if (n) oss << ", ";
                oss << e.path().filename().string()
                      << (e.is_directory(ec) ? "/" : "");
                n++;
            }
        }
    } catch (...) {
        oss << "use path='.' to list.";
    }
    return oss.str();
}

// ---------------------------------------------------------------------------
// Structured directory listing
// ---------------------------------------------------------------------------
std::vector<DirEntry> WorkspaceToolHost::ListRepo(const std::string& path,
                                                  std::string& error) const {
    std::vector<DirEntry> out;
    std::error_code ec;

    fs::path dir = ResolveInWorkspace(path, error);
    if (dir.empty()) return out;

    if (!fs::exists(dir, ec)) {
        error = "Path does not exist: " + (path.empty() ? std::string(".") : path) +
                ". " + SuggestAlternatives(path);
        return out;
    }
    if (!fs::is_directory(dir, ec)) {
        error = "Not a directory: " + (path.empty() ? std::string(".") : path) +
                ". For file contents use readFile.";
        return out;
    }

    int count = 0;
    for (const auto& e : fs::directory_iterator(dir, ec)) {
        if (ec) break;
        if (++count > 2000) break;
        DirEntry d;
        d.name = e.path().filename().string();
        d.type = e.is_directory(ec) ? "directory" : "file";
        d.size = e.is_regular_file(ec) ? e.file_size(ec) : 0;
        out.push_back(d);
    }
    std::sort(out.begin(), out.end(), [](const DirEntry& a, const DirEntry& b) {
        if (a.type != b.type) return a.type == "directory";
        return a.name < b.name;
    });
    return out;
}

// ---------------------------------------------------------------------------
// Source-scope policy for text search (RAWRXD_SEARCH_SCOPE_001)
// ---------------------------------------------------------------------------
// Code questions asked of a model must not be answered from build artifacts:
// obj files, logs, cmake output and vendored copies pollute the hit list and
// mislead the model. The default scope is source-like extensions; searching
// everything (logs, marks, json) requires the caller to pass {"all":true},
// which the agent can use deliberately.
static bool IsSourceLike(const std::filesystem::path& p) {
    static const char* kExt[] = {
        ".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".hh", ".inl", ".ipp",
        ".asm", ".s", ".inc", ".cu", ".cuh", ".metal", ".glsl", ".hlsl",
        ".spv", ".vert", ".frag", ".comp", ".py", ".rs", ".go", ".java",
        ".cs", ".js", ".jsx", ".ts", ".tsx", ".m", ".mm", ".swift", ".kt"
    };
    std::string e = p.extension().string();
    for (auto& c : e) c = static_cast<char>(::tolower(c));
    for (const char* s : kExt)
        if (e == s) return true;
    return false;
}

static bool IsIgnoredDir(const std::filesystem::path& p) {
    static const char* kSkip[] = {
        "build", "build_ggml", "build_ggml_profiler", ".git", ".svn",
        "node_modules", "__pycache__", ".vs", ".vscode", ".kilo", ".archive",
        "3rdparty", "vendor", "deps", "output", "dist", "bin", "obj",
        "CMakeFiles", "x64", "Debug", "Release", "MinSizeRel", "RelWithDebInfo"
    };
    const std::string n = p.filename().string();
    for (const char* s : kSkip)
        if (n == s) return true;
    return false;
}

// ---------------------------------------------------------------------------
// Structured text search (defaults to the workspace root)
// ---------------------------------------------------------------------------
std::vector<SearchHit> WorkspaceToolHost::SearchText(const std::string& query,
                                                     const std::string& path,
                                                     std::string& error,
                                                     bool searchAll) const {
    std::vector<SearchHit> hits;
    if (query.empty()) {
        error = "search_text requires a non-empty query. "
                "Set query to the phrase you want to find, e.g. query=\"What RawrXD Is\".";
        return hits;
    }

    fs::path dir = ResolveInWorkspace(path, error);
    if (dir.empty()) return hits;

    // `path` may name a file; then search that file only.
    std::error_code ec;
    bool path_is_file = fs::is_regular_file(dir, ec);
    fs::path root_to_walk = path_is_file ? dir.parent_path() : dir;

    int matches = 0;
    std::vector<std::string> candidates;
    if (path_is_file) {
        candidates.push_back(dir.string());
    } else if (fs::is_directory(root_to_walk, ec)) {
        for (fs::recursive_directory_iterator it(
                 root_to_walk,
                 fs::directory_options::skip_permission_denied, ec), end;
             it != end && matches < 250 && !ec; it.increment(ec)) {
            if (it->is_directory(ec) && IsIgnoredDir(it->path())) {
                it.disable_recursion_pending();
                continue;
            }
            if (it->is_regular_file(ec)) {
                if (!searchAll && !IsSourceLike(it->path())) continue;
                if (it->file_size(ec) <= 1024 * 1024) {
                    candidates.push_back(it->path().string());
                }
            }
        }
    }

    for (const auto& file : candidates) {
        std::ifstream f(file);
        if (!f) continue;
        std::string line;
        int ln = 0;
        while (std::getline(f, line) && matches < 250) {
            ++ln;
            if (line.find(query) != std::string::npos) {
                SearchHit h;
                h.path = file;
                h.line = ln;
                h.text = line.substr(0, 240);
                hits.push_back(h);
                ++matches;
            }
            if (matches >= 250) break;
        }
        if (matches >= 250) break;
    }
    return hits;
}

std::vector<DirEntry> WorkspaceToolHost::FindFiles(const std::string& pattern,
                                                   const std::string& path,
                                                   std::string& error) const {
    std::vector<DirEntry> out;
    std::error_code ec;
    fs::path dir = ResolveInWorkspace(path, error);
    if (dir.empty()) return out;

    for (fs::recursive_directory_iterator it(
             dir, fs::directory_options::skip_permission_denied, ec), end;
         it != end && !ec && out.size() < 500; it.increment(ec)) {
        const std::string name = it->path().filename().string();
        if (name.find(pattern) != std::string::npos) {
            DirEntry d;
            d.name = name;
            d.type = it->is_directory(ec) ? "directory" : "file";
            d.size = it->is_regular_file(ec) ? it->file_size(ec) : 0;
            out.push_back(d);
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// Tool registration
// ---------------------------------------------------------------------------
void WorkspaceToolHost::RegisterWorkspaceTools(rawrxd::tools::Registry& registry) const {
    // The rawrxd::tools::register_workspace_tools helper registers the
    // filesystem tools with workspace scoping. We then ADD the structured
    // search/list tools with the corrected path semantics on top.
    rawrxd::tools::register_workspace_tools(registry, m_root);
}

// ---------------------------------------------------------------------------
// Process execution
// ---------------------------------------------------------------------------
std::string WorkspaceToolHost::RunProcess(const std::string& cmd,
                                          int& exit_code,
                                          int timeout_minutes,
                                          rawrxd::AcceptanceResult& acceptance_out) const {
    exit_code = -1;
    acceptance_out = rawrxd::AcceptanceResult{};
    // G: use the native runner for INDEPENDENT stdout/stderr capture and
    // accurate launch/timeout status (x_popen merges stderr into stdout).
    const int timeoutMs = (timeout_minutes > 0 ? timeout_minutes : 1) * 60 * 1000;
    const NativeProcessResult pr =
        NativeProcess::execute("cmd.exe", {"/c", cmd}, "", timeoutMs);
    exit_code = pr.exitCode;
    std::string out = pr.stdoutOutput + pr.stderrOutput;
    if (out.size() > 8 * 1024 * 1024) {
        out.resize(8 * 1024 * 1024);
        out.append("\n...[output truncated]\n");
    }

    // RAWRXD_ACCEPTANCE: evaluate the captured outcome. A route that guarantees a
    // success marker declares it via RAWRXD_ACCEPTANCE_MARKER; ordinary shell
    // commands leave it unset and are judged on exit code and timeout only.
    {
        rawrxd::ProcessOutcome outcome;
        // A process that started always has a real exit code; -1 means it never
        // launched (PROCESS_START_FAILED / PIPE_CREATE_FAILED). NativeProcess
        // also stores a "NONZERO_EXIT_CODE:N" annotation in error, which must
        // NOT be treated as a launch failure: a launched process that exited
        // nonzero is a real exit, not "not_launched".
        outcome.launched   = (pr.exitCode != -1);
        outcome.exitCode   = pr.exitCode;
        outcome.timedOut   = pr.timedOut;
        outcome.error.clear();
        if (pr.exitCode == -1)
            outcome.error = pr.error;              // genuine launch/pipe failure
        else if (pr.timedOut)
            outcome.error = "COMMAND_TIMEOUT";     // timeout stays distinguishable
        outcome.stdoutText = pr.stdoutOutput;
        outcome.stderrText = pr.stderrOutput;
        rawrxd::AcceptanceCriteria criteria;
        criteria.expectedExit = 0;
        if (const char* m = std::getenv("RAWRXD_ACCEPTANCE_MARKER"); m && *m)
            criteria.stderrMustContain = m;
        const rawrxd::AcceptanceResult verdict =
            rawrxd::EvaluateAcceptance(outcome, criteria);
        acceptance_out = verdict;
        std::fprintf(stderr, "[TOOL_ACCEPTANCE] accepted=%d firstFailure=%s\n",
                     verdict.passed ? 1 : 0, verdict.firstFailure.c_str());
        std::fflush(stderr);
    }
    return out;
}

// ---------------------------------------------------------------------------
// Certified build
// ---------------------------------------------------------------------------
BuildEvidence WorkspaceToolHost::RunBuild(const std::string& target,
                                          const std::string& config,
                                          const std::string& evidence_dir,
                                          int timeout_minutes) const {
    BuildEvidence ev;
    ev.build_target = target.empty() ? "all" : target;
    ev.build_configuration = config.empty() ? "Release" : config;
    ev.log_path = evidence_dir + "/build.log";

    auto t0 = std::chrono::steady_clock::now();

    std::string cmd = "cmake --build build --config " + ev.build_configuration +
                      " --parallel";
    if (!target.empty()) cmd += " --target " + target;

    ev.command = cmd;
    int exit_code = -1;
    rawrxd::AcceptanceResult acceptance;
    std::string log = RunProcess(cmd, exit_code, timeout_minutes, acceptance);
    ev.process_exit_code = exit_code;
    // Request-associated acceptance verdict for THIS build invocation. A build
    // that exits 0 but omits its required evidence marker is NOT accepted.
    // EvaluateAcceptance always returns a verdict, so acceptance is evaluated.
    ev.acceptance_evaluated = true;
    ev.acceptance_passed = acceptance.passed;
    ev.acceptance_failure = acceptance.firstFailure;
    // A captured log is not evidence that the build succeeded.  The process
    // exit code is authoritative; a missing log on a zero-exit build remains
    // a diagnostic issue, not a reason to turn a failed process into PASS.
    ev.tool_ok = (exit_code == 0);
    ev.compiler_errors   = CountCompilerErrors(log);
    ev.compiler_warnings = CountCompilerWarnings(log);

    // Persist the log into the evidence directory.
    std::error_code ec;
    fs::create_directories(evidence_dir, ec);
    {
        std::ofstream lf(ev.log_path, std::ios::trunc);
        if (lf) lf << log;
    }

    // Artifacts are verified from the filesystem, not from the log text.
    if (exit_code == 0) {
        ev.artifacts_verified = VerifyArtifact("build", target.empty() ? "" : target,
                                               ev.artifact_paths);
    }

    auto t1 = std::chrono::steady_clock::now();
    ev.elapsed_seconds = std::chrono::duration<double>(t1 - t0).count();
    return ev;
}

int WorkspaceToolHost::CountCompilerErrors(const std::string& log) const {
    int n = 0;
    size_t pos = 0;
    while ((pos = log.find("error", pos)) != std::string::npos) {
        // Only count MSVC/gcc style "file(line): error C..." occurrences.
        size_t line_start = log.rfind('\n', pos);
        line_start = (line_start == std::string::npos) ? 0 : line_start + 1;
        std::string line = log.substr(line_start, pos - line_start);
        if (line.find("error C") != std::string::npos ||
            line.find(": error:") != std::string::npos) {
            n++;
        }
        pos += 5;
    }
    return n;
}

int WorkspaceToolHost::CountCompilerWarnings(const std::string& log) const {
    int n = 0;
    size_t pos = 0;
    while ((pos = log.find("warning", pos)) != std::string::npos) {
        size_t line_start = log.rfind('\n', pos);
        line_start = (line_start == std::string::npos) ? 0 : line_start + 1;
        std::string line = log.substr(line_start, pos - line_start);
        if (line.find("warning C") != std::string::npos ||
            line.find(": warning:") != std::string::npos) {
            n++;
        }
        pos += 7;
    }
    return n;
}

bool WorkspaceToolHost::VerifyArtifact(const fs::path& build_dir,
                                       const std::string& target,
                                       std::vector<std::string>& found) const {
    std::error_code ec;
    if (!fs::exists(build_dir, ec)) return false;

    for (fs::recursive_directory_iterator it(build_dir, ec), end; it != end && !ec; it.increment(ec)) {
        const std::string p = it->path().string();
        if (it->is_regular_file(ec)) {
            if (p.size() >= 4 && p.substr(p.size() - 4) == ".exe") {
                found.push_back(p);
            } else if (p.size() >= 4 && p.substr(p.size() - 4) == ".lib") {
                found.push_back(p);
            } else if (p.size() >= 4 && p.substr(p.size() - 4) == ".dll") {
                found.push_back(p);
            }
        }
        if (found.size() > 64) break;
    }

    if (found.empty()) return false;

    if (!target.empty()) {
        std::string requested = target;
        std::transform(requested.begin(), requested.end(), requested.begin(),
                       [](unsigned char c) { return static_cast<char>(::tolower(c)); });
        if (requested == "all") return true;
        for (const auto& f : found) {
            const std::string filename = fs::path(f).filename().string();
            std::string lower = filename;
            std::transform(lower.begin(), lower.end(), lower.begin(),
                           [](unsigned char c) { return static_cast<char>(::tolower(c)); });
            const std::string stem = fs::path(filename).stem().string();
            std::string lowerStem = stem;
            std::transform(lowerStem.begin(), lowerStem.end(), lowerStem.begin(),
                           [](unsigned char c) { return static_cast<char>(::tolower(c)); });
            if (lower == requested || lowerStem == requested ||
                lower == requested + ".exe" || lower == requested + ".lib" ||
                lower == requested + ".dll") {
                return true;
            }
        }
        // Never accept an unrelated artifact as proof that the requested
        // target built.  The target name is part of the certificate.
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Certified test run
// ---------------------------------------------------------------------------
TestEvidence WorkspaceToolHost::RunTests(const std::string& filter,
                                         const std::string& evidence_dir,
                                         int timeout_minutes) const {
    TestEvidence ev;
    ev.log_path = evidence_dir + "/test.log";

    auto t0 = std::chrono::steady_clock::now();

    std::string cmd = "ctest --test-dir build -C Release --output-on-failure";
    if (!filter.empty()) cmd += " -R " + filter;
    ev.command = cmd;

    int exit_code = -1;
    rawrxd::AcceptanceResult acceptance;
    std::string log = RunProcess(cmd, exit_code, timeout_minutes, acceptance);
    ev.process_exit_code = exit_code;
    // Request-associated acceptance verdict for THIS test invocation.
    ev.acceptance_evaluated = true;
    ev.acceptance_passed = acceptance.passed;
    ev.acceptance_failure = acceptance.firstFailure;
    // Parse the result before deciding whether the test wrapper succeeded.
    // Non-empty output alone can be a compiler/shell error transcript.
    ev.tool_ok = false;
    ev.tests_total = 0;

    // Parse ctest output: "100% tests passed, 0 tests failed out of N"
    {
        size_t pos = log.find("tests passed");
        if (pos != std::string::npos) {
            size_t pct = log.rfind('%', pos);
            if (pct != std::string::npos) {
                size_t sp = log.rfind(' ', pct);
                if (sp != std::string::npos) {
                    try { ev.tests_total = std::stoi(log.substr(sp + 1, pct - sp - 1)); }
                    catch (...) {}
                }
            }
            size_t fail = log.find("failed");
            if (fail != std::string::npos) {
                size_t sp = log.rfind(',', fail);
                if (sp != std::string::npos) {
                    std::string seg = log.substr(sp + 1, fail - sp - 1);
                    try { ev.tests_failed = std::stoi(seg); }
                    catch (...) { ev.tests_failed = 0; }
                }
            }
            ev.tests_passed = ev.tests_total - ev.tests_failed;
        } else {
            // Fall back to counting pass/fail lines.
            size_t p = 0;
            while ((p = log.find("Passed", p)) != std::string::npos) { ev.tests_passed++; p += 6; }
            p = 0;
            while ((p = log.find("Failed", p)) != std::string::npos) { ev.tests_failed++; p += 6; }
            ev.tests_total = ev.tests_passed + ev.tests_failed;
        }
    }

    ev.tool_ok = (exit_code == 0 && ev.tests_total > 0);

    // Capture individual failures.
    {
        std::istringstream iss(log);
        std::string line;
        while (std::getline(iss, line)) {
            if (line.find("Failed") != std::string::npos ||
                line.find("***Failed") != std::string::npos ||
                line.rfind("Failed Test", 0) == 0) {
                ev.failures.push_back(line.substr(0, 240));
            }
        }
    }

    std::error_code ec;
    fs::create_directories(evidence_dir, ec);
    {
        std::ofstream lf(ev.log_path, std::ios::trunc);
        if (lf) lf << log;
    }

    auto t1 = std::chrono::steady_clock::now();
    ev.elapsed_seconds = std::chrono::duration<double>(t1 - t0).count();
    return ev;
}

// ---------------------------------------------------------------------------
// Approval
// ---------------------------------------------------------------------------
bool WorkspaceToolHost::IsApproved(const std::string& tool_name, const json& args) const {
    if (!m_approval) return false;
    return m_approval(tool_name, args);
}

} // namespace Agent
} // namespace RawrXD
