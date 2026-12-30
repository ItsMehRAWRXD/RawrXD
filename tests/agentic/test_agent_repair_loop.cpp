// test_agent_repair_loop.cpp - FG116 bounded repair loop and escalation.
//
//   test_agent_repair_loop controller <workdir>
//   test_agent_repair_loop live <workdir> <endpoint> <model>
//
// Checks run out of process: this executable re-invokes itself as a checker
// that judges a small key=value configuration file.

#include "agentic/AgentOrchestrator.h"
#include "agentic/BackendRouter.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace RawrXD::Agent;
namespace fs = std::filesystem;

namespace {

int g_checks = 0;
int g_failures = 0;
std::string g_self;
fs::path g_work;

void check(bool ok, const std::string& what) {
    ++g_checks;
    if (!ok) ++g_failures;
    std::cout << (ok ? "  ok:   " : "  FAIL: ") << what << std::endl;
}

void section(const char* name) { std::cout << "\n== " << name << " ==" << std::endl; }

std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), {}};
}

void spit(const fs::path& p, const std::string& s) {
    fs::create_directories(p.parent_path());
    std::ofstream(p, std::ios::binary | std::ios::trunc) << s;
}

bool has(const std::string& s, const std::string& needle) { return s.find(needle) != std::string::npos; }

std::string trim(const std::string& s) {
    const size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return {};
    return s.substr(a, s.find_last_not_of(" \t\r\n") - a + 1);
}

// ---------------------------------------------------------------------------
// Out-of-process checker: --check <mode> <file> <harness dir>
// ---------------------------------------------------------------------------
int runChecker(const std::string& mode, const fs::path& file, const fs::path& harness) {
    std::ofstream(harness / "runs.log", std::ios::app) << mode << "\n";
    const std::string text = slurp(file);
    std::map<std::string, std::string> values;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        line = trim(line);
        if (line.empty() || line[0] == '#') continue;
        const size_t eq = line.find('=');
        if (eq == std::string::npos) {
            std::cout << "FAIL: malformed line '" << line << "', expected key=value\n";
            return 2;
        }
        values[trim(line.substr(0, eq))] = trim(line.substr(eq + 1));
    }
    const std::string port = values["port"];

    if (mode == "port") {
        if (port != "8080") { std::cout << "FAIL: port must be 8080, got '" << port << "'\n"; return 1; }
        if (values["host"] != "localhost") { std::cout << "FAIL: host must stay localhost\n"; return 1; }
        std::cout << "PASS\n";
        return 0;
    }
    if (mode == "never") {
        // Always demands a different value, so no edit can satisfy it.
        const long want = std::atol(port.c_str()) + 1000;
        std::cout << "FAIL: port must be " << want << ", got '" << port << "'\n";
        return 1;
    }
    if (mode == "bytes") {
        std::cout << "FAIL: bad bytes \xFF\xFE\xC3( here\n";
        return 1;
    }
    if (mode == "mark") {
        spit(harness / "marked", "1");
        return 0;
    }
    if (mode == "hang" || mode == "hang_after_edit") {
        if (mode == "hang_after_edit" && port == "80") { std::cout << "FAIL: port must be 8080\n"; return 1; }
        // Start a grandchild so the test can confirm the whole job is killed.
        std::wstring cmd = L"\"" + fs::path(g_self).wstring() + L"\" --sleep";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
            return 9;
        spit(harness / "pids.tmp", std::to_string(GetCurrentProcessId()) + " " + std::to_string(pi.dwProcessId));
        fs::rename(harness / "pids.tmp", harness / "pids");
        Sleep(60000);
        return 0;
    }
    std::cout << "unknown mode\n";
    return 90;
}

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------
const char* const kTarget = "config/server.ini";
const char* const kBuggy = "# Server settings\nhost=localhost\nport=80\n";
const char* const kGood = "# Server settings\nhost=localhost\nport=8080\n";

std::string withPort(int port) { return "# Server settings\nhost=localhost\nport=" + std::to_string(port) + "\n"; }

struct Fixture {
    fs::path base, ws, harness, log;
    explicit Fixture(const std::string& name, const std::string& content = kBuggy) {
        base = g_work / name;
        ws = base / "ws";
        harness = base / "harness";
        log = g_work / (name + ".json");
        fs::remove_all(base);
        fs::remove(log);
        fs::create_directories(harness);
        spit(ws / kTarget, content);
    }
    std::string content() const { return slurp(ws / kTarget); }
    RepairStep step(const std::string& mode) const {
        return {{g_self, "--check", mode, (ws / kTarget).string(), harness.string()}, harness.string(), 90000};
    }
    RepairRequest request(const std::string& mode, uint32_t attempts = 3) const {
        RepairRequest r;
        r.goal = "Fix the configuration file config/server.ini so the tests pass. Keep the key=value format.";
        r.writableFiles = {kTarget};
        r.checks = {{"config", {step(mode)}}};
        r.maxAttempts = attempts;
        r.reportPath = log.string();
        return r;
    }
    AgentOrchestrator::Config config() const {
        AgentOrchestrator::Config c;
        c.workspaceRoot = ws.string();
        c.workspace_id = "fg116";
        c.session_id = base.filename().string();
        return c;
    }
    json logged() const { return json::parse(slurp(log), nullptr, false); }
    size_t runs() const {
        const std::string s = slurp(harness / "runs.log");
        return static_cast<size_t>(std::count(s.begin(), s.end(), '\n'));
    }
};

// ---------------------------------------------------------------------------
// Scripted model
// ---------------------------------------------------------------------------
using Call = std::pair<std::string, json>;
InferenceResult calls(std::vector<Call> c) {
    InferenceResult r = InferenceResult::Ok("");
    r.has_tool_calls = true;
    r.tool_calls = std::move(c);
    r.completion_tokens = 10;
    return r;
}
Call writeCall(const std::string& content) { return {"write_file", {{"path", kTarget}, {"content", content}}}; }

class Scripted final : public InferenceBackend {
public:
    std::function<InferenceResult(size_t)> script;
    size_t count = 0;
    explicit Scripted(std::function<InferenceResult(size_t)> s) : script(std::move(s)) {}
    bool Initialize(const BackendConfig&) override { return true; }
    void Shutdown() override {}
    bool IsInitialized() const override { return true; }
    BackendKind GetKind() const override { return BackendKind::Unknown; }
    BackendConfig GetConfig() const override { return {}; }
    void SetConfig(const BackendConfig&) override {}
    BackendHealth GetHealth() const override { return {}; }
    bool CheckHealth() override { return true; }
    bool Supports(BackendCapability) const override { return true; }
    std::vector<std::string> ListModels() override { return {}; }
    bool LoadModel(const std::string&) override { return true; }
    InferenceResult ChatSync(const std::vector<ChatMessage>&, const json&) override { return script(count++); }
    bool ChatStream(const std::vector<ChatMessage>&, const json&, TokenCallback, ToolCallCallback,
                    DoneCallback, ErrorCallback) override { return false; }
    InferenceResult FIMSync(const std::string&, const std::string&, const std::string&) override {
        return InferenceResult::Error("unsupported");
    }
    bool FIMStream(const std::string&, const std::string&, const std::string&, TokenCallback,
                   DoneCallback, ErrorCallback) override { return false; }
    void Cancel() override {}
    bool IsStreaming() const override { return false; }
    uint64_t GetTotalRequests() const override { return count; }
    double GetAvgTokensPerSec() const override { return 0; }
};

InferenceResult wrongFix(size_t i) { return calls({writeCall(withPort(100 + static_cast<int>(i)))}); }

RepairResult runScripted(const Fixture& f, RepairRequest r, Scripted& s) {
    r.backend = &s;
    AgentOrchestrator o(f.config());
    return o.repair(r);
}

bool logMatches(const Fixture& f, const RepairResult& r) {
    const json j = f.logged();
    return r.reportWritten && j.is_object() && j == repairResultToJson(r);
}

bool escalated(const RepairResult& r, const std::string& kind, uint32_t used, uint32_t limit) {
    const RepairBlocker& b = r.blocker;
    return r.outcome == RepairOutcome::RolledBack && b.escalated && b.kind == kind && b.attemptsUsed == used &&
           b.maxAttempts == limit && !b.summary.empty() && !b.lastFailure.empty() &&
           b.files == std::vector<std::string>{kTarget};
}

bool notEscalated(const RepairResult& r) { return !r.blocker.escalated && r.blocker.kind.empty(); }

// Waits for the hanging checker, opens its processes, then cancels.
struct Canceller {
    std::atomic<bool> flag{false};
    std::vector<HANDLE> procs;
    std::chrono::steady_clock::time_point at{};
    std::thread t;
    explicit Canceller(fs::path pids) : t([this, pids]() {
        for (int i = 0; i < 3000 && !fs::exists(pids); ++i) Sleep(10);
        std::istringstream in(slurp(pids));
        DWORD pid = 0;
        while (in >> pid)
            if (HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid)) procs.push_back(h);
        at = std::chrono::steady_clock::now();
        flag = true;
    }) {}
    bool allDead() {
        if (t.joinable()) t.join();
        bool dead = procs.size() == 2;
        for (HANDLE h : procs) dead = (WaitForSingleObject(h, 5000) == WAIT_OBJECT_0) && dead;
        return dead;
    }
    long long elapsedMs() {
        if (t.joinable()) t.join();
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - at).count();
    }
    ~Canceller() {
        if (t.joinable()) t.join();
        for (HANDLE h : procs) CloseHandle(h);
    }
};

void controllerTests() {
    section("unfixable bug stops after 3 attempts");
    {
        Fixture f("unfixable");
        Scripted s(wrongFix);
        RepairRequest q = f.request("never");
        q.maxAttempts = RepairRequest{}.maxAttempts;
        auto r = runScripted(f, q, s);
        check(r.attempts.size() == 3, "exactly 3 attempts");
        check(s.count == 3, "no model call after the third attempt");
        check(f.runs() == 4, "baseline plus three evaluations ran out of process");
        check(r.reason == "repair attempt limit reached (3)", "existing reason string kept");
        check(escalated(r, "attempts_exhausted", 3, 3), "escalated attempts_exhausted blocker");
        check(has(r.blocker.lastFailure, "got '102'") && has(r.blocker.summary, "Human review"),
              "blocker carries the last failure and a handoff summary");
        check(f.content() == kBuggy, "file rolled back");
        check(logMatches(f, r), "attempt log on disk matches the result");
        json j = f.logged();
        bool shaped = j.is_object() && j["outcome"] == "rolled_back" && j["completion_tokens"] == 30 &&
                      j["backend_failed"] == false && j["baseline"].size() == 1 && j["attempts"].size() == 3 &&
                      j["blocker"]["escalated"] == true && j["blocker"]["kind"] == "attempts_exhausted" &&
                      j["blocker"]["attempts_used"] == 3 && j["blocker"]["max_attempts"] == 3 &&
                      j["blocker"]["files"][0] == kTarget && j["blocker"].contains("summary") &&
                      j["blocker"].contains("last_failure") && j.contains("reason");
        for (const char* k : {"index", "feedback_given", "actions", "checks", "revision_ids", "writes",
                              "evaluated", "passed", "failure"})
            shaped = shaped && j["attempts"][2].contains(k);
        check(shaped && j["attempts"][2]["index"] == 3 && j["attempts"][2]["writes"] == 1 &&
                  j["attempts"][2]["checks"][0]["exit_code"] == 1, "attempt log has the agreed keys");
    }

    section("fixable bug resolves on attempt 2");
    {
        Fixture f("fixable");
        spit(f.log, "stale");
        Scripted s([](size_t i) { return i == 0 ? wrongFix(i) : calls({writeCall(kGood)}); });
        auto r = runScripted(f, f.request("port"), s);
        check(r.outcome == RepairOutcome::Repaired && r.attempts.size() == 2 && s.count == 2, "repaired on attempt 2");
        check(notEscalated(r), "no escalation");
        check(f.content() == kGood, "fix kept");
        check(logMatches(f, r), "stale log replaced");
        bool leftovers = false;
        for (const auto& e : fs::directory_iterator(g_work)) leftovers = leftovers || e.path().extension() == ".tmp";
        check(!leftovers, "no temporary report files left");

        auto again = runScripted(f, f.request("port"), s);
        check(again.outcome == RepairOutcome::NotNeeded && notEscalated(again) && logMatches(f, again),
              "not_needed outcome is logged");
    }

    section("limits");
    for (uint32_t n : {1u, 5u}) {
        Fixture f("limit_" + std::to_string(n));
        Scripted s(wrongFix);
        auto r = runScripted(f, f.request("never", n), s);
        check(r.attempts.size() == n && s.count == n && escalated(r, "attempts_exhausted", n, n) &&
                  f.content() == kBuggy && logMatches(f, r), "limit " + std::to_string(n) + " honored");
    }
    for (uint32_t n : {0u, 11u, 100000u}) {
        Fixture f("invalid_" + std::to_string(n));
        Scripted s(wrongFix);
        auto r = runScripted(f, f.request("never", n), s);
        check(r.outcome == RepairOutcome::Rejected && r.reason == "maxAttempts out of range" && s.count == 0 &&
                  f.runs() == 0 && notEscalated(r) && logMatches(f, r),
              "invalid limit " + std::to_string(n) + " rejected and logged");
    }

    section("other failures");
    {
        Fixture f("backend_failed");
        Scripted s([](size_t i) { return i == 0 ? wrongFix(i) : InferenceResult::Error("backend down"); });
        auto r = runScripted(f, f.request("never"), s);
        check(r.backendFailed && s.count == 2 && escalated(r, "backend_failed", 2, 3), "backend failure escalates");
        check(f.content() == kBuggy && logMatches(f, r), "backend failure rolls back and is logged");

        Fixture t("timeout");
        Scripted s2(wrongFix);
        RepairRequest q = t.request("never");
        q.totalTimeoutMs = 0;
        r = runScripted(t, q, s2);
        check(escalated(r, "timeout", 1, 3) && s2.count == 0 && logMatches(t, r), "timeout escalates");

        Fixture e("error");
        Scripted s3([](size_t i) -> InferenceResult {
            if (i == 0) return wrongFix(i);
            throw std::runtime_error("boom");
        });
        r = runScripted(e, e.request("never"), s3);
        check(escalated(r, "error", 2, 3) && e.content() == kBuggy && logMatches(e, r), "exception escalates");

        Fixture rb("rollback_failed");
        Scripted s4([&](size_t i) -> InferenceResult {
            if (i == 0) return wrongFix(i);
            fs::create_directories(rb.ws / (std::string(kTarget) + ".rawrxd_tmp"));
            return InferenceResult::Error("backend down");
        });
        r = runScripted(rb, rb.request("never"), s4);
        check(r.outcome == RepairOutcome::RollbackFailed && r.blocker.escalated &&
                  r.blocker.kind == "rollback_failed" && logMatches(rb, r), "failed rollback escalates");
    }

    section("cancellation");
    {
        Fixture f("cancel_before");
        std::atomic<bool> stop{true};
        Scripted s(wrongFix);
        RepairRequest q = f.request("port");
        q.cancel = &stop;
        auto r = runScripted(f, q, s);
        check(escalated(r, "cancelled", 0, 3) && r.reason == "cancelled", "cancel before start is honored");
        check(s.count == 0 && f.runs() == 0 && f.content() == kBuggy && logMatches(f, r),
              "nothing ran and the outcome is logged");
    }
    {
        Fixture f("cancel_running");
        Scripted s([](size_t) { return calls({writeCall(kGood)}); });
        RepairRequest q = f.request("hang_after_edit");
        q.checks[0].steps.push_back(f.step("mark"));
        Canceller c(f.harness / "pids");
        q.cancel = &c.flag;
        auto r = runScripted(f, q, s);
        check(c.elapsedMs() < 15000, "running check stops promptly");
        check(c.allDead(), "check process and its child are killed");
        check(escalated(r, "cancelled", 1, 3) && s.count == 1, "cancellation escalates as cancelled");
        check(r.attempts.size() == 1 && !r.attempts[0].passed && r.attempts[0].checks.size() == 1 &&
                  !r.attempts[0].checks[0].passed, "cancelled check does not pass");
        check(!fs::exists(f.harness / "marked"), "later steps do not run");
        check(f.content() == kBuggy && logMatches(f, r), "file rolled back and outcome logged");
    }
    {
        Fixture f("cancel_baseline");
        Scripted s(wrongFix);
        RepairRequest q = f.request("hang");
        Canceller c(f.harness / "pids");
        q.cancel = &c.flag;
        auto r = runScripted(f, q, s);
        check(c.allDead() && escalated(r, "cancelled", 0, 3) && s.count == 0 &&
                  r.baseline.size() == 1 && !r.baseline[0].passed, "cancel during baseline stops the check");
    }
    {
        Fixture f("cancel_between");
        std::atomic<bool> stop{false};
        Scripted s([](size_t) { return calls({writeCall(kGood)}); });
        RepairRequest q = f.request("port");
        q.cancel = &stop;
        int seen = 0;
        q.onProgress = [&](const std::string& stage, const std::string&) {
            if (stage == "check" && ++seen == 2) stop = true;
        };
        auto r = runScripted(f, q, s);
        check(escalated(r, "cancelled", 1, 3) && f.runs() == 1 && f.content() == kBuggy,
              "cancel between steps prevents the next check");

        stop = false;
        Scripted m([&](size_t) { stop = true; return calls({writeCall(kGood)}); });
        q.onProgress = nullptr;
        r = runScripted(f, q, m);
        check(escalated(r, "cancelled", 1, 3) && r.attempts[0].writes == 0 && f.content() == kBuggy,
              "cancel during inference discards the reply");
    }

    section("progress");
    {
        Fixture f("progress");
        Scripted s([](size_t i) { return i == 0 ? wrongFix(i) : calls({writeCall(kGood)}); });
        std::string seen;
        bool details = true;
        RepairRequest q = f.request("port");
        q.onProgress = [&](const std::string& stage, const std::string& d) {
            seen += stage + " ";
            details = details && !d.empty();
        };
        runScripted(f, q, s);
        const std::string one = "attempt_start action check attempt_end ";
        check(seen == "baseline check " + one + one + "done ", "repair progress order");
        check(details, "every event has detail");

        spit(f.ws / kTarget, kBuggy);
        seen.clear();
        Scripted w(wrongFix);
        q.maxAttempts = 1;
        runScripted(f, q, w);
        check(seen == "baseline check " + one + "rollback done ", "rollback progress order");

        seen.clear();
        q.maxAttempts = 0;
        runScripted(f, q, w);
        check(seen == "done ", "rejected request ends with done");

        q.maxAttempts = 2;
        q.onProgress = [](const std::string&, const std::string&) { throw std::runtime_error("observer"); };
        auto r = runScripted(f, q, w);
        check(escalated(r, "attempts_exhausted", 2, 2) && f.content() == kBuggy && logMatches(f, r),
              "throwing observer does not break rollback");
        q.onProgress = [](const std::string&, const std::string&) { throw 42; };
        Scripted g([](size_t) { return calls({writeCall(kGood)}); });
        r = runScripted(f, q, g);
        check(r.outcome == RepairOutcome::Repaired && f.content() == kGood, "throwing observer does not break repair");
    }

    section("report path");
    {
        Fixture f("report_path");
        Scripted s(wrongFix);
        auto refused = [&](const std::string& path, uint32_t limit = 3) {
            RepairRequest q = f.request("never", limit);
            q.reportPath = path;
            auto r = runScripted(f, q, s);
            return r.outcome == RepairOutcome::Rejected && !r.reportWritten && s.count == 0 && f.content() == kBuggy;
        };
        const std::string target = (f.ws / "config" / "server.ini").string();
        std::string upper = target;
        std::transform(upper.begin(), upper.end(), upper.begin(),
                       [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
        const fs::path link = f.harness / "link.json";
        fs::create_hard_link(target, link);
        check(refused("relative.json"), "relative report path rejected");
        check(refused(target), "report path equal to a writable file rejected");
        check(refused((f.ws / "config" / ".." / "config" / "server.ini").string()), "'..' alias rejected");
        check(refused(upper), "case alias rejected");
        check(refused(link.string()), "hard link alias rejected");
        check(refused(target + ":stream"), "alternate data stream rejected");
        check(refused(target + ".rawrxd_tmp") && !fs::exists(target + ".rawrxd_tmp"), "staging alias rejected");
        check(refused(target, 0), "alias is not written when the request is otherwise invalid");
        check(refused(f.harness.string()), "directory rejected");

        RepairRequest q = f.request("never", 1);
        q.reportPath.clear();
        auto r = runScripted(f, q, s);
        check(r.outcome == RepairOutcome::RolledBack && !r.reportWritten && !fs::exists(f.log), "report is optional");
    }

    section("serialization");
    {
        check(std::string(repairOutcomeName(RepairOutcome::Repaired)) == "repaired" &&
                  std::string(repairOutcomeName(RepairOutcome::RolledBack)) == "rolled_back" &&
                  std::string(repairOutcomeName(RepairOutcome::RollbackFailed)) == "rollback_failed" &&
                  std::string(repairOutcomeName(RepairOutcome::NotNeeded)) == "not_needed" &&
                  std::string(repairOutcomeName(RepairOutcome::Rejected)) == "rejected", "outcome names");
        Fixture f("invalid_utf8");
        Scripted s(wrongFix);
        auto r = runScripted(f, f.request("bytes", 1), s);
        check(!r.baseline.empty() && has(r.baseline[0].output, "\xFF"), "checker emitted invalid UTF-8");
        check(logMatches(f, r), "log written despite invalid UTF-8");
        const std::string bad = "x\xFF\xC3";
        r.reason = bad;
        r.blocker.summary = r.blocker.lastFailure = bad;
        r.blocker.files = {bad};
        if (!r.attempts.empty()) {
            r.attempts[0].failure = r.attempts[0].feedbackGiven = bad;
            r.attempts[0].revisionIds = {bad};
            r.attempts[0].actions.push_back({bad, bad, false, false, bad});
        }
        std::string dumped;
        try { dumped = repairResultToJson(r).dump(); } catch (...) {}
        check(!dumped.empty() && !json::parse(dumped, nullptr, false).is_discarded(), "plain dump() succeeds");
    }
}

void report(const std::string& tag, const RepairResult& r) {
    std::cout << "FG116_" << tag << "_OUTCOME=" << repairOutcomeName(r.outcome) << "\n"
              << "FG116_" << tag << "_ATTEMPTS=" << r.attempts.size() << "\n"
              << "FG116_" << tag << "_TOKENS=" << r.completionTokens << "\n"
              << "  reason: " << r.reason << "\n";
    for (const auto& a : r.attempts) {
        std::cout << "  attempt " << a.index << " writes=" << a.writes << " passed=" << a.passed << "\n";
        for (const auto& x : a.actions)
            std::cout << "    " << (x.tool.empty() ? "(none)" : x.tool) << " " << x.target << " -> "
                      << x.detail.substr(0, 160) << "\n";
    }
    if (r.blocker.escalated) std::cout << "  blocker: " << r.blocker.kind << ": " << r.blocker.summary << "\n";
    std::cout.flush();
}

int liveTests(const std::string& endpoint, const std::string& model) {
    const bool required = std::getenv("RAWRXD_REQUIRE_FG116") != nullptr;
    RouterConfig cfg;
    cfg.mode = BackendMode::Ollama;
    cfg.primary_ollama_endpoint = endpoint;
    cfg.primary_ollama_model = model;
    cfg.fallback_endpoint = endpoint;
    cfg.fallback_model = model;
    cfg.health_check_interval_s = 0;
    BackendRouter router;
    bool available = router.Initialize(cfg) && router.CheckPrimaryOllamaHealth();
    if (available) {
        const auto models = router.GetPrimaryOllamaBackend()->ListModels();
        available = std::find(models.begin(), models.end(), model) != models.end();
    }
    if (!available) {
        std::cout << "FG116: " << (required ? "FAILED" : "SKIPPED") << " model " << model
                  << " unavailable at " << endpoint << std::endl;
        return required ? 1 : 77;
    }
    OllamaBackend* backend = router.GetPrimaryOllamaBackend();
    BackendConfig bc = backend->GetConfig();
    bc.temperature = 0.0f;
    bc.num_ctx = 8192;
    bc.max_tokens = 2048;
    bc.timeout_ms = 180000;
    backend->SetConfig(bc);
    std::cout << "FG116_MODEL=" << model << "\nFG116_ENDPOINT=" << endpoint << std::endl;

    section("live fixable case");
    {
        Fixture f("fixable");
        AgentOrchestrator o(f.config(), &router);
        auto r = o.repair(f.request("port"));
        report("FIXABLE", r);
        check(r.outcome == RepairOutcome::Repaired, "model repaired the configuration");
        check(!r.attempts.empty() && r.attempts.size() <= 3, "within the attempt limit");
        check(notEscalated(r), "no escalation");
        check(r.completionTokens > 0, "model generated tokens");
        check(AgentOrchestrator::runRepairCheck({"again", {f.step("port")}}, f.ws.string()).passed,
              "repaired file passes an independent rerun");
        check(logMatches(f, r), "attempt log on disk");
    }

    section("live unfixable case");
    {
        Fixture f("unfixable");
        AgentOrchestrator o(f.config(), &router);
        auto r = o.repair(f.request("never"));
        report("UNFIXABLE", r);
        check(r.attempts.size() == 3 && !r.backendFailed, "stopped after exactly 3 attempts");
        check(escalated(r, "attempts_exhausted", 3, 3), "escalated attempts_exhausted blocker");
        uint32_t writes = 0;
        for (const auto& a : r.attempts) writes += a.writes;
        check(writes > 0, "model changed the file before rollback");
        check(r.completionTokens > 0, "model generated tokens");
        check(f.content() == kBuggy, "original bytes restored");
        check(logMatches(f, r), "attempt log on disk");
    }
    router.Shutdown();
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> a(argv + 1, argv + argc);
    wchar_t self[MAX_PATH * 4];
    GetModuleFileNameW(nullptr, self, MAX_PATH * 4);
    g_self = fs::path(self).string();
    // Checker processes exit at once so library shutdown output stays out.
    if (a.size() == 1 && a[0] == "--sleep") { Sleep(60000); TerminateProcess(GetCurrentProcess(), 0); }
    if (a.size() == 4 && a[0] == "--check") {
        int rc = 91;
        try { rc = runChecker(a[1], a[2], a[3]); } catch (...) {}
        std::cout.flush();
        TerminateProcess(GetCurrentProcess(), static_cast<UINT>(rc));
    }
    const bool live = a.size() == 4 && a[0] == "live";
    if (!live && !(a.size() == 2 && a[0] == "controller")) {
        std::cerr << "usage: test_agent_repair_loop controller|live <workdir> [endpoint model]\n";
        return 2;
    }
    g_work = fs::absolute(fs::path(a[1]) / a[0]).make_preferred();
    fs::create_directories(g_work);
    g_work = fs::canonical(g_work);
    try {
        if (live) {
            if (int rc = liveTests(a[2], a[3])) return rc;
        } else {
            controllerTests();
        }
    } catch (const std::exception& e) {
        check(false, std::string("unexpected exception: ") + e.what());
    }
    std::cout << "\nFG116_CHECKS=" << g_checks << "\nFG116_FAILURES=" << g_failures << std::endl;
    return g_failures ? 1 : 0;
}
