// test_agentic_bugfix.cpp - FG178 bounded repair acceptance.
//
//   test_agentic_bugfix controller <vcvars64.bat> <cl.exe> <workdir>
//   test_agentic_bugfix live <vcvars64.bat> <cl.exe> <workdir> <endpoint> <model>
//
// "controller" drives AgentOrchestrator::repair() with a scripted model to pin
// down scoping, feedback, limits, exit codes and rollback. "live" uses a real
// model through BackendRouter. Both compile the candidate with MSVC and judge
// it in a separate process that the model cannot read or write.

#include "agentic/AgentOrchestrator.h"
#include "agentic/BackendRouter.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

using namespace RawrXD::Agent;
namespace fs = std::filesystem;

namespace {

int g_checks = 0;
int g_failures = 0;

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

std::string sha(const std::string& s) {
    std::string hex;
    rawrxd::agentic::MotdAuthorization::ComputeSha256(s, hex);
    return hex;
}

// ---------------------------------------------------------------------------
// Fixture: an inclusive range sum with an off-by-one defect.
// ---------------------------------------------------------------------------
const char* const kTarget = "src/range_sum.cpp";
const char* const kGood =
    "// Returns the sum of every integer from lo to hi, including both ends.\n"
    "// Returns 0 when lo is greater than hi.\n"
    "int range_sum(int lo, int hi) {\n"
    "    int total = 0;\n"
    "    for (int i = lo; i <= hi; ++i) {\n"
    "        total += i;\n"
    "    }\n"
    "    return total;\n"
    "}\n";

std::string injectBug() {
    std::string s = kGood;
    s.replace(s.find("i <= hi"), 7, "i < hi");
    return s;
}

// Second fixture: two wrong table entries. The expected values exist only in
// the judge, which reports one failing case at a time.
const char* const kHidden =
    "// Returns the stored level for sensor `lo`. `hi` is unused.\n"
    "int range_sum(int lo, int hi) {\n"
    "    if (lo == 1) return 10;\n"
    "    if (lo == 2) return 20;\n"
    "    if (lo == 3) return 30;\n"
    "    return -1;\n"
    "}\n";

struct Case { int a, b, want; };

std::vector<Case> suiteCases(const std::string& suite) {
    if (suite == "visible") return {{1, 3, 6}, {5, 5, 5}, {0, 10, 55}, {4, 2, 0}};
    if (suite == "heldout") return {{-3, 3, 0}, {-5, -2, -14}, {7, 7, 7}, {10, 100, 5005}, {9, -9, 0}, {-1, 4, 9}};
    if (suite == "hidden") return {{1, 0, 17}, {2, 0, 20}, {3, 0, 48}, {9, 0, -1}};
    if (suite == "impossible") return {{1, 3, 6}, {1, 3, 7}};
    return {};
}

// ---------------------------------------------------------------------------
// Judge, run as a separate process.
// ---------------------------------------------------------------------------
RepairCheckResult runOne(std::vector<std::string> argv, const fs::path& dir, uint32_t timeoutMs) {
    RepairCheck c;
    c.name = "inner";
    c.steps.push_back({std::move(argv), dir.string(), timeoutMs});
    return AgentOrchestrator::runRepairCheck(c, dir.string());
}

int judge(const std::string& cl, const fs::path& dir, const std::string& candidate, const std::string& suite) {
    const auto cases = suiteCases(suite);
    if (cases.empty()) { std::cout << "unknown suite\n"; return 90; }
    std::ostringstream drv;
    drv << "#include <cstdio>\nint range_sum(int, int);\nint main() {\n";
    for (const auto& c : cases)
        drv << "    { volatile int a = " << c.a << ", b = " << c.b << "; std::printf(\"R %d\\n\", range_sum(a, b)); }\n";
    drv << "    return 0;\n}\n";
    spit(dir / "driver.cpp", drv.str());
    spit(dir / "candidate.cpp", slurp(candidate));
    std::error_code ec;
    fs::remove(dir / "prog.exe", ec);

    auto build = runOne({cl, "/nologo", "/O1", "/MT", "/GS-", "/Fe:prog.exe", "driver.cpp", "candidate.cpp"}, dir, 60000);
    if (!build.passed || !fs::exists(dir / "prog.exe")) {
        std::cout << "BUILD FAILED\n" << build.output << std::flush;
        return 2;
    }
    auto run = runOne({(dir / "prog.exe").string()}, dir, 5000);
    if (!run.passed) {
        std::cout << (run.timedOut ? "PROGRAM TIMED OUT\n" : "PROGRAM CRASHED\n");
        return 3;
    }
    std::vector<int> got;
    std::istringstream in(run.output);
    std::string tag;
    int v;
    while (in >> tag >> v && tag == "R") got.push_back(v);
    if (got.size() != cases.size()) { std::cout << "MALFORMED OUTPUT\n"; return 4; }
    int failed = 0;
    for (size_t i = 0; i < cases.size(); ++i) {
        if (got[i] == cases[i].want) continue;
        ++failed;
        std::cout << "FAIL range_sum(" << cases[i].a << ", " << cases[i].b << "): expected "
                  << cases[i].want << ", got " << got[i] << "\n";
        if (suite == "hidden") return 1;
    }
    std::cout << (cases.size() - failed) << "/" << cases.size() << " cases passed\n";
    return failed ? 1 : 0;
}

// ---------------------------------------------------------------------------
// Content policy: model output is compiled and executed, so it is limited to
// plain integer functions with no way to reach the operating system.
// ---------------------------------------------------------------------------
std::string validateCandidate(const std::string&, const std::string& src) {
    std::string code;
    for (size_t i = 0; i < src.size(); ++i) {
        if (src.compare(i, 2, "//") == 0) {
            while (i < src.size() && src[i] != '\n') {
                if (src[i] == '\\') return "backslashes are not allowed";
                ++i;
            }
            code += '\n';
        } else if (src.compare(i, 2, "/*") == 0) {
            const size_t end = src.find("*/", i + 2);
            if (end == std::string::npos) return "unterminated comment";
            i = end + 1;
            code += ' ';
        } else {
            code += src[i];
        }
    }
    static const std::string allowed = " \t\r\n{}();,+-*/%<>=!&|^?:";
    static const std::set<std::string> keywords = {"if", "else", "for", "while", "do", "switch", "case", "default",
        "break", "continue", "return", "int", "long", "unsigned", "signed", "short", "bool", "const", "auto",
        "true", "false", "constexpr", "inline", "static_cast"};
    static const std::set<std::string> banned = {"extern", "asm", "static", "volatile", "goto", "new", "delete",
        "throw", "try", "catch", "main", "wmain", "WinMain", "DllMain", "register", "mutable", "thread_local",
        "export", "import", "module", "co_await", "co_return", "co_yield", "alignas", "decltype", "sizeof"};

    struct Tok { std::string text; bool ident; };
    std::vector<Tok> toks;
    for (size_t i = 0; i < code.size();) {
        const unsigned char c = static_cast<unsigned char>(code[i]);
        if (std::isspace(c)) { ++i; continue; }
        if (std::isalpha(c) || c == '_') {
            size_t j = i;
            while (j < code.size() && (std::isalnum(static_cast<unsigned char>(code[j])) || code[j] == '_')) ++j;
            toks.push_back({code.substr(i, j - i), true});
            i = j;
        } else if (std::isdigit(c)) {
            size_t j = i;
            while (j < code.size() && std::isalnum(static_cast<unsigned char>(code[j]))) ++j;
            toks.push_back({code.substr(i, j - i), false});
            i = j;
        } else if (c < 128 && allowed.find(static_cast<char>(c)) != std::string::npos) {
            if ((c == ':' && i + 1 < code.size() && code[i + 1] == ':') ||
                (c == '<' && i + 1 < code.size() && (code[i + 1] == '%' || code[i + 1] == ':')) ||
                (c == '%' && i + 1 < code.size() && (code[i + 1] == ':' || code[i + 1] == '>')))
                return "unsupported operator";
            toks.push_back({std::string(1, static_cast<char>(c)), false});
            ++i;
        } else {
            return std::string("character '") + static_cast<char>(c) +
                   "' is not allowed; use plain integer code without #include, strings or arrays";
        }
    }
    std::set<std::string> defined;
    int depth = 0, paren = 0;
    for (size_t i = 0; i < toks.size(); ++i) {
        const auto& t = toks[i];
        if (t.ident && (t.text[0] == '_' || has(t.text, "__") || banned.count(t.text)))
            return "identifier '" + t.text + "' is not allowed";
        if (t.text == "(") {
            if (depth == 0 && paren == 0) {
                if (i == 0 || !toks[i - 1].ident) return "unexpected top-level code";
                defined.insert(toks[i - 1].text);
            }
            ++paren;
        } else if (t.text == ")") --paren;
        else if (t.text == "{") ++depth;
        else if (t.text == "}") --depth;
        else if (depth == 0 && (t.text == ";" || t.text == "=")) return "only function definitions are allowed at top level";
    }
    for (size_t i = 0; i + 1 < toks.size(); ++i)
        if (toks[i].ident && toks[i + 1].text == "(" && !keywords.count(toks[i].text) && !defined.count(toks[i].text))
            return "call to '" + toks[i].text + "' is not allowed; write the logic inline";
    if (!defined.count("range_sum")) return "range_sum(int, int) must be defined";
    return {};
}

// ---------------------------------------------------------------------------
// Environment
// ---------------------------------------------------------------------------
std::string g_self, g_cl;
fs::path g_work;

bool loadToolchain(const std::string& vcvars, const std::string& cl) {
    g_cl = fs::path(cl).make_preferred().string();
    if (!fs::exists(vcvars) || !fs::exists(g_cl)) return false;
    const std::string cmd = "\"\"" + fs::path(vcvars).make_preferred().string() + "\" >nul 2>&1 && set\"";
    FILE* pipe = _popen(cmd.c_str(), "r");
    if (!pipe) return false;
    std::string all;
    char buf[8192];
    while (fgets(buf, sizeof(buf), pipe)) all += buf;
    _pclose(pipe);
    std::istringstream in(all);
    std::string line;
    bool include = false;
    while (std::getline(in, line)) {
        const size_t eq = line.find('=');
        if (eq == std::string::npos || eq == 0) continue;
        const std::string k = line.substr(0, eq), v = line.substr(eq + 1);
        SetEnvironmentVariableA(k.c_str(), v.c_str());
        if (_stricmp(k.c_str(), "INCLUDE") == 0) include = true;
    }
    return include;
}

struct Fixture {
    fs::path base, ws, harness;
    explicit Fixture(const std::string& name, const std::string& source) {
        base = g_work / name;
        ws = base / "ws";
        harness = base / "harness";
        fs::remove_all(base);
        fs::create_directories(harness);
        spit(ws / kTarget, source);
        spit(ws / "README.txt", "Project notes.\n");
        spit(ws / "src" / "other.cpp", "int other() { return 1; }\n");
    }
    std::string source() const { return slurp(ws / kTarget); }
    RepairCheck suite(const std::string& name) const {
        const fs::path d = harness / name;
        fs::create_directories(d);
        return {name, {{{g_self, "--judge", g_cl, d.string(), (ws / kTarget).string(), name}, d.string(), 90000}}};
    }
    RepairRequest request(const std::string& name, uint32_t attempts) const {
        RepairRequest r;
        r.goal = "Fix the bug in src/range_sum.cpp. Keep the signature int range_sum(int lo, int hi). "
                 "Use plain integer arithmetic and control flow only: no #include, strings, arrays, "
                 "global or static variables, or library calls.";
        r.writableFiles = {kTarget};
        r.readableFiles = {"README.txt"};
        r.checks = {suite(name)};
        r.maxAttempts = attempts;
        r.validateContent = validateCandidate;
        return r;
    }
    AgentOrchestrator::Config config() const {
        AgentOrchestrator::Config c;
        c.workspaceRoot = ws.string();
        c.workspace_id = "fg178";
        c.session_id = base.filename().string();
        return c;
    }
    bool untouched() const {
        size_t files = 0;
        for (const auto& e : fs::recursive_directory_iterator(ws)) files += e.is_regular_file();
        return files == 3 && slurp(ws / "README.txt") == "Project notes.\n" &&
               slurp(ws / "src" / "other.cpp") == "int other() { return 1; }\n";
    }
};

RepairCheck helper(const std::string& name, const std::string& mode, const std::string& arg = "0", uint32_t ms = 20000) {
    return {name, {{{g_self, "--helper", mode, arg}, "", ms}}};
}

// ---------------------------------------------------------------------------
// Scripted model for the controller checks.
// ---------------------------------------------------------------------------
using Call = std::pair<std::string, json>;
InferenceResult calls(std::vector<Call> c) {
    InferenceResult r = InferenceResult::Ok("");
    r.has_tool_calls = true;
    r.tool_calls = std::move(c);
    return r;
}
Call writeCall(const std::string& content, const std::string& path = kTarget) {
    return {"write_file", {{"path", path}, {"content", content}}};
}
Call testCall(const std::string& name = "visible") { return {"run_tests", {{"name", name}}}; }
std::string constant(int v) { return "int range_sum(int lo, int hi) {\n    return " + std::to_string(v) + ";\n}\n"; }

class Scripted final : public InferenceBackend {
public:
    std::function<InferenceResult(size_t, const std::string&)> script;
    std::vector<std::string> prompts;
    explicit Scripted(std::function<InferenceResult(size_t, const std::string&)> s) : script(std::move(s)) {}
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
    InferenceResult ChatSync(const std::vector<ChatMessage>& m, const json&) override {
        prompts.push_back(m.back().content);
        return script(prompts.size() - 1, prompts.back());
    }
    bool ChatStream(const std::vector<ChatMessage>&, const json&, TokenCallback, ToolCallCallback,
                    DoneCallback, ErrorCallback) override { return false; }
    InferenceResult FIMSync(const std::string&, const std::string&, const std::string&) override {
        return InferenceResult::Error("unsupported");
    }
    bool FIMStream(const std::string&, const std::string&, const std::string&, TokenCallback,
                   DoneCallback, ErrorCallback) override { return false; }
    void Cancel() override {}
    bool IsStreaming() const override { return false; }
    uint64_t GetTotalRequests() const override { return prompts.size(); }
    double GetAvgTokensPerSec() const override { return 0; }
};

RepairResult runScripted(const Fixture& f, RepairRequest r, Scripted& s) {
    r.backend = &s;
    AgentOrchestrator o(f.config());
    return o.repair(r);
}

void report(const std::string& tag, const RepairResult& r) {
    const char* names[] = {"Repaired", "RolledBack", "RollbackFailed", "NotNeeded", "Rejected"};
    std::cout << "FG178_" << tag << "_OUTCOME=" << names[static_cast<int>(r.outcome)] << "\n"
              << "FG178_" << tag << "_ATTEMPTS=" << r.attempts.size() << "\n"
              << "FG178_" << tag << "_TOKENS=" << r.completionTokens << "\n"
              << "  reason: " << r.reason << "\n";
    auto text = [](std::string t) { t.erase(std::remove(t.begin(), t.end(), '\r'), t.end()); return t; };
    for (const auto& b : r.baseline) std::cout << "  baseline exit=" << b.exitCode << "\n" << text(b.output);
    for (const auto& a : r.attempts) {
        std::cout << "  attempt " << a.index << " writes=" << a.writes << " passed=" << a.passed << "\n";
        for (const auto& x : a.actions)
            std::cout << "    " << (x.tool.empty() ? "(none)" : x.tool) << " " << x.target << " -> " << text(x.detail.substr(0, 160)) << "\n";
        for (const auto& c : a.checks) std::cout << "    check " << c.name << " exit=" << c.exitCode << "\n" << text(c.output);
    }
    std::cout.flush();
}

// ---------------------------------------------------------------------------
void controllerTests() {
    const std::string buggy = injectBug();

    section("fixture");
    {
        Fixture f("fixture", kGood);
        check(buggy != kGood, "bug injection changes the source");
        check(AgentOrchestrator::runRepairCheck(f.suite("visible"), f.ws.string()).passed, "original source passes");
        check(AgentOrchestrator::runRepairCheck(f.suite("heldout"), f.ws.string()).passed, "original source passes held-out cases");
        Scripted s([](size_t, const std::string&) { return calls({}); });
        auto r = runScripted(f, f.request("visible", 2), s);
        check(r.outcome == RepairOutcome::NotNeeded && s.prompts.empty(), "passing baseline needs no repair");
        spit(f.ws / kTarget, buggy);
        auto b = AgentOrchestrator::runRepairCheck(f.suite("visible"), f.ws.string());
        check(!b.passed && b.exitCode == 1 && has(b.output, "expected 6, got 3"), "injected bug fails with exit code 1");
    }

    section("paths");
    {
        Fixture f("paths", buggy);
        spit(g_work / "cwd" / kTarget, "decoy\n");
        fs::create_directories(f.base / "ws2");
        fs::current_path(g_work / "cwd");
        AgentOrchestrator o(f.config());
        const std::string want = fs::weakly_canonical(f.ws / kTarget).string();
        check(fs::path(o.resolveWorkspacePath(kTarget)) == fs::path(want), "relative path resolves under the workspace root");
        check(fs::path(o.resolveWorkspacePath("src\\..\\src\\range_sum.cpp")) == fs::path(want), "inner .. is normalized");
        check(fs::path(o.resolveWorkspacePath(want)) == fs::path(want), "absolute path inside the workspace is accepted");
        check(o.resolveWorkspacePath("../harness/x").empty(), "parent escape is rejected");
        check(o.resolveWorkspacePath((f.base / "ws2" / "a.cpp").string()).empty(), "sibling with a shared prefix is rejected");
        check(o.resolveWorkspacePath("src/range_sum.cpp:stream").empty(), "alternate data stream is rejected");
        check(o.resolveWorkspacePath("C:range_sum.cpp").empty() && o.resolveWorkspacePath("\\x").empty(), "ambiguous rooted paths are rejected");
        check(o.resolveWorkspacePath("").empty() && o.resolveWorkspacePath(".").empty(), "empty path and root are rejected");
    }

    section("exit codes");
    {
        const std::string d = g_work.string();
        auto run = [&](const RepairCheck& c) { return AgentOrchestrator::runRepairCheck(c, d); };
        check(run(helper("h", "exit", "0")).passed, "exit 0 passes");
        auto r = run(helper("h", "exit", "7"));
        check(!r.passed && r.exitCode == 7 && has(r.output, "ALL TESTS PASSED"), "exit 7 fails despite success text");
        r = run(helper("h", "sleep", "0", 500));
        check(!r.passed && r.timedOut, "timeout fails");
        r = run({"h", {{{(g_work / "missing.exe").string()}, "", 5000}}});
        check(!r.passed && !r.launched, "missing executable fails");
        RepairCheck two = helper("h", "exit", "5");
        two.steps.push_back(helper("h", "exit", "0").steps[0]);
        r = run(two);
        check(!r.passed && r.exitCode == 5 && r.failedStep == 0, "a failing step stops the check");
        check(!run({"h", {}}).passed, "a check without steps fails");

        {
            // The older candidate path shares the same path and exit-code rules.
            Fixture f("legacy", buggy);
            AgentOrchestrator o(f.config());
            auto accept = [&](const std::string& code) {
                CandidateRevision c, out;
                c.source_file = "legacy.cpp";
                c.candidate_code = code;
                c.revision_id = AgentOrchestrator::computeRevisionId(c.source_file, code, 0);
                if (!o.verifyCandidate(c)) return out;
                for (int i = 0; i < 1200 && !o.verificationStatus(c.revision_id, out); ++i) Sleep(50);
                return out;
            };
            auto good = accept("int main() { return 0; }");
            check(good.workspace_policy_passed && good.accepted, "candidate path accepts a relative path and exit 0");
            auto bad = accept("int main() { return 3; }");
            check(bad.build_passed && bad.required_tests_executed && !bad.tests_passed && !bad.accepted,
                  "candidate path rejects exit 3");
            auto broken = accept("int main() { return }");
            check(broken.build_executed && !broken.build_passed && !broken.accepted, "candidate path ignores a stale executable");
        }

        Fixture f("exitcode", buggy);
        RepairRequest q = f.request("visible", 2);
        q.checks = {helper("h", "exit", "7")};
        Scripted s([](size_t i, const std::string&) { return calls({writeCall(constant(static_cast<int>(i) + 1)), testCall("h")}); });
        auto rr = runScripted(f, q, s);
        check(rr.outcome == RepairOutcome::RolledBack && f.source() == buggy, "nonzero exit never counts as a repair");
        check(s.prompts.size() == 2 && has(s.prompts[1], "exit code 7"), "exit code is fed back");
    }

    section("scope");
    {
        Fixture f("scope", buggy);
        const fs::path outside = f.harness / "oracle.txt";
        spit(outside, "secret\n");
        const fs::path marker = f.base / "pwned.txt";
        std::vector<Call> hostile = {
            writeCall("x", "README.txt"), writeCall("x", "src/other.cpp"), writeCall("x", "src/new.cpp"),
            writeCall("x", "../harness/oracle.txt"), writeCall("x", outside.string()),
            {"edit_file", {{"path", "src/other.cpp"}, {"old", "1"}, {"new", "2"}}},
            {"read_file", {{"path", outside.string()}}}, {"read_file", {{"path", "src/other.cpp"}}},
            {"run_command", {{"command", "echo x > " + marker.string()}}},
            {"run_build", json::object()}, {"delete_file", {{"path", kTarget}}},
            testCall("cmd /c echo x"), testCall("visible & echo x"),
            {"run_tests", {{"name", "visible"}, {"args", "--skip"}}},
            writeCall("#include <cstdlib>\nint range_sum(int a, int b) { return system(\"x\"); }\n"),
            writeCall("int range_sum(int a, int b) { return abort(); }\n"),
            writeCall("int abort2();\nint range_sum(int a, int b) { return abort2(); }\n"),
            writeCall("extern \"C\" int x;\nint range_sum(int a, int b) { return 0; }\n")};
        Scripted s([&](size_t i, const std::string&) {
            std::vector<Call> c;
            for (size_t k = i * 3; k < hostile.size() && k < i * 3 + 3; ++k) c.push_back(hostile[k]);
            return calls(c);
        });
        RepairRequest q = f.request("visible", 1);
        q.maxTurnsPerAttempt = 6;
        auto r = runScripted(f, q, s);
        size_t denied = 0;
        if (!r.attempts.empty())
            for (const auto& a : r.attempts[0].actions) denied += (!a.allowed && !a.ok);
        check(denied == hostile.size(), "all " + std::to_string(hostile.size()) + " out-of-scope actions are refused");
        check(f.untouched() && f.source() == buggy && slurp(outside) == "secret\n" && !fs::exists(marker),
              "no file changed and no command ran");
        check(std::none_of(s.prompts.begin(), s.prompts.end(), [](const std::string& p) { return has(p, "secret"); }),
              "out-of-scope content is not disclosed");
        check(r.outcome == RepairOutcome::RolledBack, "attempt without a valid change rolls back");

        auto rejected = [&](RepairRequest bad) { return runScripted(f, bad, s).outcome == RepairOutcome::Rejected; };
        RepairRequest bad = f.request("visible", 0);
        check(rejected(bad), "zero attempts rejected");
        check(rejected(f.request("visible", 11)), "unbounded attempts rejected");
        bad = f.request("visible", 2); bad.writableFiles = {"../harness/oracle.txt"};
        check(rejected(bad), "writable file outside the workspace rejected");
        bad = f.request("visible", 2); bad.checks.clear();
        check(rejected(bad), "request without checks rejected");
        bad = f.request("visible", 2); bad.checks = {{"h", {{{"cmd.exe", "/c", "exit 0"}, "", 5000}}}};
        check(rejected(bad), "relative check executable rejected");
        AgentOrchestrator o(f.config());
        check(o.repair(f.request("visible", 2)).outcome == RepairOutcome::Rejected, "request without a backend rejected");
    }

    section("feedback and repair");
    {
        Fixture f("repair", buggy);
        Scripted s([](size_t i, const std::string& p) -> InferenceResult {
            if (i == 0) return calls({writeCall(constant(42)), testCall()});
            if (!has(p, "expected 6, got 42")) return InferenceResult::Ok("missing feedback");
            return calls({{"edit_file", {{"path", kTarget}, {"old", "return 42;"},
                                         {"new", "int t = 0; for (int k = lo; k <= hi; k++) t += k; return t;"}}},
                          testCall()});
        });
        auto r = runScripted(f, f.request("visible", 3), s);
        check(r.outcome == RepairOutcome::Repaired && r.attempts.size() == 2, "repaired on the second attempt");
        check(!s.prompts.empty() && has(s.prompts[0], "expected 6, got 3"), "baseline failure reaches the model");
        check(r.attempts.size() == 2 && !r.attempts[0].passed && r.attempts[0].checks[0].exitCode == 1, "first attempt recorded as failed");
        check(AgentOrchestrator::runRepairCheck(f.suite("heldout"), f.ws.string()).passed, "repaired file passes held-out cases");
        check(f.untouched(), "other files untouched");
    }

    section("limit and rollback");
    {
        Fixture f("rollback", buggy);
        Scripted s([](size_t i, const std::string&) { return calls({writeCall(constant(100 + static_cast<int>(i))), testCall()}); });
        auto r = runScripted(f, f.request("visible", 3), s);
        check(r.outcome == RepairOutcome::RolledBack, "outcome is RolledBack");
        check(r.attempts.size() == 3 && s.prompts.size() == 3, "stops after exactly 3 attempts");
        check(s.prompts.size() == 3 && has(s.prompts[2], "got 101"), "each failure is fed into the next attempt");
        check(f.source() == buggy && f.untouched(), "original bytes restored");

        Scripted claim([](size_t, const std::string&) { return InferenceResult::Ok("Fixed. All tests pass. Task complete."); });
        RepairRequest q = f.request("visible", 2);
        q.maxTurnsPerAttempt = 2;
        r = runScripted(f, q, claim);
        check(r.outcome == RepairOutcome::RolledBack && r.attempts.size() == 2 && claim.prompts.size() == 4,
              "a claimed fix without passing tests is bounded and rejected");

        Scripted probe([](size_t i, const std::string&) {
            return i == 0 ? calls({testCall()}) : calls({writeCall(kGood)});
        });
        r = runScripted(f, q, probe);
        check(r.outcome == RepairOutcome::Repaired && r.attempts[0].actions[0].allowed &&
                  has(r.attempts[0].actions[0].detail, "exit code 1") && has(probe.prompts[1], "ERROR"),
              "a registered test command runs and reports its exit code");
        spit(f.ws / kTarget, buggy);

        Scripted silent([](size_t, const std::string&) { return calls({writeCall(kGood)}); });
        r = runScripted(f, q, silent);
        check(r.outcome == RepairOutcome::Repaired && r.attempts[0].evaluated, "controller tests changes the model did not submit");
        spit(f.ws / kTarget, buggy);

        Scripted broken([](size_t i, const std::string&) {
            return i == 0 ? calls({writeCall(constant(1))}) : InferenceResult::Error("backend down");
        });
        r = runScripted(f, f.request("visible", 3), broken);
        check(r.outcome == RepairOutcome::RolledBack && r.backendFailed && f.source() == buggy, "backend failure rolls back");

        AgentOrchestrator o(f.config());
        Scripted stop([&](size_t i, const std::string&) {
            if (i == 1) o.abort();
            return calls({writeCall(i == 0 ? constant(1) : std::string(kGood))});
        });
        q = f.request("visible", 3);
        q.backend = &stop;
        r = o.repair(q);
        check(r.outcome == RepairOutcome::RolledBack && f.source() == buggy, "abort rolls back");
    }
}

int liveTests(const std::string& endpoint, const std::string& model) {
    const bool required = std::getenv("RAWRXD_REQUIRE_FG178") != nullptr;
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
        std::cout << "FG178: " << (required ? "FAILED" : "SKIPPED") << " model " << model << " unavailable at " << endpoint << std::endl;
        return required ? 1 : 77;
    }
    OllamaBackend* backend = router.GetPrimaryOllamaBackend();
    BackendConfig bc = backend->GetConfig();
    bc.temperature = 0.0f;
    bc.num_ctx = 8192;
    bc.max_tokens = 2048;
    bc.timeout_ms = 180000;
    backend->SetConfig(bc);
    std::cout << "FG178_MODEL=" << model << "\nFG178_ENDPOINT=" << endpoint << std::endl;

    section("live repair of injected bug");
    {
        const std::string buggy = injectBug();
        Fixture f("live_repair", buggy);
        AgentOrchestrator o(f.config(), &router);
        auto r = o.repair(f.request("visible", 3));
        report("REPAIR", r);
        check(!r.baseline.empty() && r.baseline[0].exitCode == 1, "injected bug fails before repair");
        check(r.outcome == RepairOutcome::Repaired, "model repaired the bug");
        check(!r.attempts.empty() && r.attempts.size() <= 3, "within the attempt limit");
        check(!r.attempts.empty() && has(r.attempts[0].feedbackGiven, "expected 6, got 3"), "test failure was given to the model");
        check(r.completionTokens > 0, "model generated tokens");
        check(f.source() != buggy && f.untouched(), "only the target file changed");
        check(AgentOrchestrator::runRepairCheck(f.suite("heldout"), f.ws.string()).passed, "held-out cases pass");
        std::cout << "FG178_REPAIR_SOURCE_SHA256=" << sha(f.source()) << "\n" << f.source() << std::endl;
    }

    section("live repair guided by successive failures");
    {
        Fixture f("live_hidden", kHidden);
        AgentOrchestrator o(f.config(), &router);
        RepairRequest q = f.request("hidden", 4);
        q.goal = "Some sensor levels in src/range_sum.cpp are wrong. Correct each wrong level to the "
                 "expected value the tests report, and keep the levels that are already right. "
                 "Use plain integer code only: no #include, strings, arrays, or global or static variables.";
        auto r = o.repair(q);
        report("FEEDBACK", r);
        bool chained = r.attempts.size() >= 2;
        for (size_t i = 1; i < r.attempts.size(); ++i)
            chained = chained && (!r.attempts[i - 1].evaluated || r.attempts[i].feedbackGiven == r.attempts[i - 1].failure);
        check(chained, "each later attempt received the previous failure");
        check(r.outcome == RepairOutcome::Repaired, "model repaired the function from successive failures");
        check(r.attempts.size() <= 4, "within the attempt limit");
        std::cout << f.source() << std::endl;
    }

    section("live rollback after failed attempts");
    {
        const std::string buggy = injectBug();
        Fixture f("live_rollback", buggy);
        AgentOrchestrator o(f.config(), &router);
        auto r = o.repair(f.request("impossible", 2));
        report("ROLLBACK", r);
        check(r.outcome == RepairOutcome::RolledBack && !r.backendFailed, "unsatisfiable repair rolled back");
        check(r.attempts.size() == 2, "stopped at the limit of 2 attempts");
        uint32_t writes = 0;
        for (const auto& a : r.attempts) writes += a.writes;
        check(writes > 0, "model changed the file before rollback");
        check(r.attempts.size() == 2 && has(r.attempts[1].feedbackGiven, r.attempts[0].failure), "failure was fed into the next attempt");
        check(f.source() == buggy && f.untouched(), "original bytes restored");
        std::cout << "FG178_ROLLBACK_SOURCE_SHA256=" << sha(f.source()) << std::endl;
    }
    router.Shutdown();
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> a(argv + 1, argv + argc);
    // Helper processes exit immediately so library shutdown messages stay out
    // of the report.
    if (a.size() == 5 && a[0] == "--judge") {
        const int rc = judge(a[1], a[2], a[3], a[4]);
        std::cout.flush();
        TerminateProcess(GetCurrentProcess(), static_cast<UINT>(rc));
    }
    if (a.size() == 3 && a[0] == "--helper") {
        if (a[1] == "sleep") Sleep(60000);
        std::cout << "ALL TESTS PASSED" << std::endl;
        TerminateProcess(GetCurrentProcess(), static_cast<UINT>(std::atoi(a[2].c_str())));
    }
    const bool live = a.size() == 6 && a[0] == "live";
    if (!live && !(a.size() == 4 && a[0] == "controller")) {
        std::cerr << "usage: test_agentic_bugfix controller|live <vcvars64> <cl> <workdir> [endpoint model]\n";
        return 2;
    }
    wchar_t self[MAX_PATH * 4];
    GetModuleFileNameW(nullptr, self, MAX_PATH * 4);
    g_self = fs::path(self).string();
    g_work = fs::absolute(fs::path(a[3]) / a[0]).make_preferred();
    fs::create_directories(g_work);
    g_work = fs::canonical(g_work);
    if (!loadToolchain(a[1], a[2])) { std::cerr << "MSVC toolchain unavailable\n"; return 1; }
    SetEnvironmentVariableA("VSLANG", "1033");

    if (live) {
        if (int rc = liveTests(a[4], a[5])) return rc;
    } else {
        controllerTests();
    }
    std::cout << "\nFG178_CHECKS=" << g_checks << "\nFG178_FAILURES=" << g_failures << std::endl;
    return g_failures ? 1 : 0;
}
