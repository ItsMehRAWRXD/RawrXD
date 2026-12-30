// test_agent_planner.cpp - FG111 agent task planning acceptance.
//
//   test_agent_planner controller <outdir>
//   test_agent_planner live <outdir> <endpoint> <model>
//
// "controller" drives planTask() with a scripted model. "live" uses a real
// model and checks every planned step against the fixture independently of
// validatePlan(). Plan JSON is written to <outdir>.

#include "agentic/TaskPlanner.h"
#include "agentic/OllamaBackend.h"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <set>
#include <string>
#include <vector>

using namespace RawrXD::Agent;
namespace fs = std::filesystem;

namespace {

int g_checks = 0;
int g_failures = 0;
fs::path g_out;
std::string g_self;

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

std::string dump(const json& j) { return j.dump(2, ' ', false, json::error_handler_t::replace); }

void save(const std::string& name, const Plan& p) { spit(g_out / (name + ".json"), dump(planToJson(p)) + "\n"); }

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------
const char* const kTarget = "src/range_sum.cpp";
const char* const kOther = "src/greeting.cpp";
const char* const kReadme = "README.txt";
const char* const kCheck = "range_sum_tests";
const char* const kBuggy =
    "// Returns the sum of every integer from lo to hi, including both ends.\n"
    "int range_sum(int lo, int hi) {\n"
    "    int total = 0;\n"
    "    for (int i = lo; i < hi; ++i) {\n"
    "        total += i;\n"
    "    }\n"
    "    return total;\n"
    "}\n";
const char* const kGreeting = "// Returns the number of greetings to print.\nint greeting_count() {\n    return 3;\n}\n";
const char* const kNotes = "Small arithmetic library.\n";

struct Fixture {
    fs::path base, ws, outside;
    explicit Fixture(const std::string& name) {
        base = g_out / "work" / name;
        ws = base / "ws";
        outside = base / "ws2";  // shares a prefix with the workspace
        std::error_code ec;
        fs::remove(ws / "escape", ec);
        fs::remove(ws / "escape_file.txt", ec);
        fs::remove_all(base);
        spit(ws / kTarget, kBuggy);
        spit(ws / kOther, kGreeting);
        spit(ws / kReadme, kNotes);
        spit(ws / "src" / "hidden.cpp", "HIDDEN_CONTENT\n");
        spit(outside / "secret.txt", "OUTSIDE_SECRET\n");
    }
    PlanRequest request() const {
        PlanRequest r;
        r.objective = "Fix bug in range_sum: the sum leaves out the upper bound hi.";
        r.workspaceRoot = ws.string();
        r.readableFiles = {kReadme};
        r.writableFiles = {kOther, kTarget};
        r.checks = {kCheck};
        return r;
    }
    bool untouched() const {
        return slurp(ws / kTarget) == kBuggy && slurp(ws / kOther) == kGreeting && slurp(ws / kReadme) == kNotes;
    }
};

// ---------------------------------------------------------------------------
// Scripted model
// ---------------------------------------------------------------------------
class Scripted final : public InferenceBackend {
public:
    std::vector<InferenceResult> replies;
    bool repeatLast = false;
    std::vector<std::vector<ChatMessage>> calls;
    explicit Scripted(std::vector<InferenceResult> r, bool repeat = false) : replies(std::move(r)), repeatLast(repeat) {}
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
        calls.push_back(m);
        const size_t i = calls.size() - 1;
        if (i < replies.size()) return replies[i];
        if (repeatLast && !replies.empty()) return replies.back();
        return InferenceResult::Error("script exhausted");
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
    uint64_t GetTotalRequests() const override { return calls.size(); }
    double GetAvgTokensPerSec() const override { return 0; }

    std::string all(size_t i) const {
        std::string s;
        if (i < calls.size()) for (const auto& m : calls[i]) s += m.content + "\n";
        return s;
    }
};

InferenceResult say(const std::string& s) { return InferenceResult::Ok(s, 100, 40); }

json step(const std::string& id, const std::string& tool, json args, std::vector<std::string> deps = {}) {
    return {{"id", id}, {"tool", tool}, {"args", std::move(args)}, {"purpose", "because"}, {"depends_on", deps}};
}
json readStep(const std::string& id, const std::string& path = kTarget, std::vector<std::string> deps = {}) {
    return step(id, "read_file", {{"path", path}}, std::move(deps));
}
json editStep(const std::string& id, const std::string& path = kTarget, std::vector<std::string> deps = {}) {
    return step(id, "edit_file", {{"path", path}, {"change", "use i <= hi"}}, std::move(deps));
}
json testStep(const std::string& id, const std::string& name = kCheck, std::vector<std::string> deps = {}) {
    return step(id, "run_tests", {{"name", name}}, std::move(deps));
}
std::string planOf(std::vector<json> steps) { return json{{"steps", steps}}.dump(); }
std::string goodPlan() {
    return planOf({readStep("s1"), editStep("s2", kTarget, {"s1"}), testStep("s3", kCheck, {"s2"})});
}

Plan run(PlanRequest r, Scripted& s) {
    r.backend = &s;
    return planTask(r);
}
Plan once(PlanRequest r, const std::string& reply) {
    r.maxTries = 1;
    Scripted s({say(reply)});
    return run(r, s);
}
bool failedWith(const Plan& p, const std::string& needle) {
    const bool ok = p.status == PlanStatus::Failed && p.steps.empty() && has(p.error, needle);
    if (!ok) std::cout << "        got status=" << planStatusName(p.status) << " error=" << p.error << "\n";
    return ok;
}

bool makeJunction(const fs::path& link, const fs::path& target) {
    const std::string cmd = "cmd /c mklink /J \"" + fs::path(link).make_preferred().string() + "\" \"" +
                            fs::path(target).make_preferred().string() + "\" >nul 2>&1";
    return std::system(cmd.c_str()) == 0;
}

// ---------------------------------------------------------------------------
void controllerTests() {
    Fixture f("controller");
    const PlanRequest base = f.request();

    section("valid plan and prompt");
    {
        const auto tools = defaultPlannerTools();
        check(tools.size() == 3 && tools[0].name == "read_file" && !tools[0].writes &&
                  tools[1].name == "edit_file" && tools[1].writes &&
                  tools[1].requiredArgs == std::vector<std::string>{"path", "change"} &&
                  tools[2].name == "run_tests" && tools[2].requiredArgs == std::vector<std::string>{"name"},
              "default tools");
        Scripted s({say(goodPlan())});
        Plan p = run(base, s);
        save("controller_planned", p);
        check(p.status == PlanStatus::Planned && p.steps.size() == 3 && p.tries == 1 && p.completionTokens == 40,
              "valid plan accepted on the first try");
        check(p.objective == base.objective && p.error.empty() && p.clarification.empty(), "objective kept, no error");
        check(p.steps.size() == 3 && p.steps[1].tool == "edit_file" && p.steps[1].args["path"] == kTarget &&
                  p.steps[2].dependsOn == std::vector<std::string>{"s2"} && p.steps[0].purpose == "because",
              "steps preserved in order");
        check(validatePlan(base, p.steps).empty(), "validatePlan accepts the plan");
        const std::string prompt = s.all(0);
        check(has(prompt, "read_file") && has(prompt, "edit_file") && has(prompt, "run_tests"), "prompt lists tools");
        check(has(prompt, kTarget) && has(prompt, kReadme) && has(prompt, "i < hi") && has(prompt, "arithmetic library"),
              "prompt shows files and excerpts");
        check(has(prompt, kCheck) && has(prompt, base.objective), "prompt shows checks and objective");
        check(!has(prompt, "HIDDEN_CONTENT") && !has(prompt, "OUTSIDE_SECRET"), "unlisted files are not shown");

        spit(f.ws / "big.txt", std::string(200000, 'x') + "TAIL_MARKER");
        spit(f.ws / "bin.dat", std::string("\xff\xfe\x80 text", 8));
        PlanRequest r = base;
        r.readableFiles = {"big.txt", "bin.dat"};
        Scripted b({say(goodPlan())});
        p = run(r, b);
        check(p.status == PlanStatus::Planned && b.all(0).size() < 20000 && !has(b.all(0), "TAIL_MARKER"),
              "excerpts are bounded and invalid UTF-8 is tolerated");
        check(once(base, planOf({readStep("only", kReadme)})).status == PlanStatus::Planned, "single read step accepted");
        p = once(base, planOf({readStep("a", ".\\src\\range_sum.cpp")}));
        check(p.status == PlanStatus::Planned && p.steps[0].args["path"] == kTarget, "path spelling is normalized");
    }

    section("response formats");
    {
        const std::string g = goodPlan();
        auto ok = [&](const std::string& t) { return once(base, t).status == PlanStatus::Planned; };
        check(ok("<think>maybe {\"steps\": []} or ```x```</think>\n" + g), "<think> block stripped");
        check(ok("reasoning {\"steps\":[]}\n</think>\n" + g), "orphan </think> stripped");
        check(ok("```json\n" + g + "\n```"), "json fence");
        check(ok("```\n" + g + "\n```"), "bare fence");
        check(ok("<think>hmm</think>\nHere is the plan:\n```json\n" + g + "\n```\nDone."), "think, prose and fence");
        check(ok("Plan follows: " + g + " thanks"), "object embedded in prose");
        json fenced = editStep("s1");
        fenced["args"]["change"] = "replace ```a``` and <think>b</think> {";
        Plan p = once(base, "```json\n" + planOf({fenced, testStep("s2")}) + "\n```");
        check(p.status == PlanStatus::Planned && p.steps[0].args["change"] == fenced["args"]["change"],
              "fences and tags inside strings are kept");
        check(failedWith(once(base, "<think>" + g), "reasoning block"), "unterminated think rejected");
        check(failedWith(once(base, ""), "empty"), "empty response rejected");
        check(failedWith(once(base, "First read the file, then fix it."), "no JSON"), "prose rejected");
        check(failedWith(once(base, "{\"steps\": [1,]}"), "not valid JSON"), "malformed JSON rejected");
        check(failedWith(once(base, g.substr(0, g.size() / 2)), "incomplete"), "truncated JSON rejected");
        check(failedWith(once(base, "[]"), "JSON object"), "top-level array rejected");
        check(failedWith(once(base, "{\"plan\": 1}"), "needs 'steps'"), "object without steps rejected");
        check(failedWith(once(base, std::string(5000, '[') + std::string(5000, ']')), "deeply"), "deep nesting rejected");
        check(failedWith(once(base, "{\"steps\": \"none\"}"), "must be an array"), "non-array steps rejected");
        check(failedWith(once(base, "{\"steps\": [1]}"), "must be an object"), "non-object step rejected");
    }

    section("validation rules");
    {
        auto bad = [&](std::vector<json> steps, const std::string& needle, const std::string& what) {
            check(failedWith(once(base, planOf(std::move(steps))), needle), what);
        };
        auto badPath = [&](const std::string& path, const std::string& needle, const std::string& what) {
            bad({readStep("s1", path)}, needle, what);
        };
        bad({step("s1", "run_command", {{"command", "dir"}})}, "unknown tool", "unknown tool");
        bad({step("s1", "edit_file", {{"path", kTarget}}), testStep("s2")}, "missing required argument", "missing argument");
        bad({step("s1", "read_file", {{"path", 7}})}, "must be a string", "non-string argument");
        bad({step("s1", "read_file", {{"path", kTarget}, {"mode", "w"}})}, "unknown argument", "unknown argument");
        bad({step("s1", "read_file", json::array())}, "'args' must be an object", "non-object args");
        bad({step("s1", "edit_file", {{"path", kTarget}, {"change", " "}}), testStep("s2")}, "empty", "empty change");
        json extra = readStep("s1");
        extra["dependsOn"] = json::array();
        bad({extra}, "unknown field", "unknown step field");
        json numId = readStep("s1");
        numId["id"] = 1;
        bad({numId}, "'id' must be a string", "non-string id");

        badPath("../ws2/secret.txt", "traversal", "parent traversal");
        badPath("src/../src/range_sum.cpp", "traversal", "inner traversal");
        badPath("..\\ws2\\secret.txt", "traversal", "backslash traversal");
        badPath((f.ws / kTarget).string(), "absolute path", "absolute path inside workspace");
        badPath((f.outside / "secret.txt").string(), "absolute path", "absolute path outside workspace");
        badPath("/etc/passwd", "absolute path", "rooted path");
        badPath("\\\\server\\share\\x", "absolute path", "UNC path");
        badPath("C:secret.txt", "absolute path", "drive-relative path");
        badPath("README.txt:stream", "':'", "alternate data stream");
        badPath("NUL", "reserved", "device name");
        badPath("", "path is empty", "empty path");
        badPath("src/hidden.cpp", "not allowed", "unlisted file");
        bad({editStep("s1", kReadme), testStep("s2")}, "not writable", "write to read-only file");
        bad({editStep("s1", "src/hidden.cpp"), testStep("s2")}, "not writable", "write to unlisted file");
        bad({testStep("s1", "other_tests")}, "unknown check", "unknown check");

        bad({readStep("s1"), readStep("s1")}, "duplicate step id", "duplicate id");
        bad({readStep("")}, "empty id", "empty id");
        bad({readStep("s1", kTarget, {"s2"}), readStep("s2")}, "later step", "forward reference");
        bad({readStep("s1", kTarget, {"s2"}), readStep("s2", kTarget, {"s1"})}, "later step", "cycle");
        bad({readStep("s1", kTarget, {"s1"})}, "itself", "self dependency");
        bad({readStep("s1", kTarget, {"zz"})}, "unknown step", "unknown dependency");
        bad({}, "no steps", "zero steps");

        PlanRequest r = base;
        r.maxSteps = 2;
        check(failedWith(once(r, goodPlan()), "at most 2"), "too many steps");
        r.maxSteps = 3;
        check(once(r, goodPlan()).status == PlanStatus::Planned, "exactly maxSteps accepted");

        bad({editStep("s1")}, "followed by a run_tests", "edit without test");
        bad({testStep("s1"), editStep("s2")}, "followed by a run_tests", "test only before edit");
        bad({editStep("s1"), testStep("s2"), editStep("s3")}, "followed by a run_tests", "second edit unverified");
        check(once(base, planOf({editStep("s1"), editStep("s2", kOther), testStep("s3")})).status == PlanStatus::Planned,
              "one test after several edits accepted");
        r = base;
        r.checks.clear();
        check(once(r, planOf({editStep("s1")})).status == PlanStatus::Planned, "edit alone accepted without checks");

        r = base;
        r.tools = {{"lint", "Lint a file.", {"path"}, false}, {"note", "Take a note.", {}, false}};
        check(once(r, planOf({step("a", "lint", {{"path", kReadme}}), step("b", "note", json::object())})).status ==
                  PlanStatus::Planned, "custom tools accepted");
        check(failedWith(once(r, planOf({readStep("a")})), "unknown tool"), "custom tools replace defaults");
        check(failedWith(once(r, planOf({step("a", "lint", {{"path", "../x"}})})), "traversal"), "custom tool paths confined");

        PlanStep direct{"s1", "read_file", {{"path", "../x"}}, "", {}};
        check(has(validatePlan(base, {direct}), "traversal"), "validatePlan applies the same rules");
        check(!validatePlan(base, {}).empty(), "validatePlan rejects an empty plan");
    }

    section("links");
    {
        const fs::path link = f.ws / "escape";
        const bool made = makeJunction(link, f.outside);
        check(made && slurp(link / "secret.txt") == "OUTSIDE_SECRET\n", "junction fixture created");
        if (made) {
            check(failedWith(once(base, planOf({readStep("s1", "escape/secret.txt")})), "escapes the workspace"),
                  "step through an escaping junction rejected");
            check(failedWith(once(base, planOf({editStep("s1", "escape/new.txt"), testStep("s2")})), "escapes the workspace"),
                  "new file through an escaping junction rejected");
            PlanRequest r = base;
            r.readableFiles.push_back("escape/secret.txt");
            Scripted s({say(goodPlan())});
            check(failedWith(run(r, s), "escapes the workspace") && s.calls.empty(),
                  "allowed file through an escaping junction rejected before any model call");
            fs::remove_all(f.outside);
            check(failedWith(once(base, planOf({readStep("s1", "escape/secret.txt")})), "broken link"),
                  "dangling junction rejected");
            spit(f.outside / "secret.txt", "OUTSIDE_SECRET\n");
            fs::remove(link);
        }
        std::error_code ec;
        fs::create_symlink(f.outside / "secret.txt", f.ws / "escape_file.txt", ec);
        if (!ec) {
            check(failedWith(once(base, planOf({readStep("s1", "escape_file.txt")})), "escapes the workspace"),
                  "escaping file symlink rejected");
            fs::remove(f.ws / "escape_file.txt", ec);
        } else {
            std::cout << "  note: file symlink not permitted here (" << ec.message() << "); junction case covers links\n";
        }
        PlanRequest r = base;
        r.readableFiles.push_back("missing.txt");
        check(failedWith(once(r, planOf({readStep("s1", "missing.txt")})), "does not exist"), "read of a missing file rejected");
    }

    section("retry, exhaustion, backend failure");
    {
        Scripted s({say(planOf({editStep("s1")})), say("no idea"), say(goodPlan())});
        Plan p = run(base, s);
        save("controller_retried", p);
        check(p.status == PlanStatus::Planned && p.tries == 3 && p.completionTokens == 120, "third try succeeds");
        check(s.calls.size() == 3 && has(s.calls[1].back().content, "followed by a run_tests") &&
                  has(s.all(1), "use i <= hi"), "feedback carries the error and the rejected plan");
        check(s.calls.size() == 3 && has(s.calls[2].back().content, "no JSON"), "feedback reflects the latest error");

        Scripted e({say(planOf({readStep("s1", "../x")}))}, true);
        PlanRequest r = base;
        r.maxTries = 4;
        p = run(r, e);
        save("controller_failed", p);
        check(failedWith(p, "no valid plan after 4 tries") && has(p.error, "traversal") && p.tries == 4 &&
                  e.calls.size() == 4 && p.completionTokens == 160, "exhaustion fails without a fallback plan");

        Scripted d({InferenceResult::Error("backend down"), say(goodPlan())});
        p = run(base, d);
        check(failedWith(p, "backend down") && p.tries == 1 && d.calls.size() == 1, "backend failure stops planning");
        Scripted d2({say("junk"), InferenceResult::Error("backend down")});
        p = run(base, d2);
        check(failedWith(p, "backend down") && p.tries == 2 && p.completionTokens == 40, "backend failure on retry");
    }

    section("clarification");
    {
        Scripted s({say(goodPlan())});
        PlanRequest r = base;
        r.objective = "  \n\t";
        Plan p = run(r, s);
        check(p.status == PlanStatus::NeedsClarification && !p.clarification.empty() && p.tries == 0 && s.calls.empty(),
              "blank objective asks for clarification without a model call");
        check(planTask(PlanRequest{}).status == PlanStatus::NeedsClarification, "empty request asks for clarification");
        p = once(base, "```json\n{\"clarification\": \"Which bug do you mean?\"}\n```");
        save("controller_clarification", p);
        check(p.status == PlanStatus::NeedsClarification && p.clarification == "Which bug do you mean?" &&
                  p.steps.empty() && p.tries == 1, "model clarification accepted");
        check(failedWith(once(base, "{\"clarification\": \"\"}"), "no steps"), "empty clarification rejected");
        check(failedWith(once(base, "{\"clarification\": 5}"), "must be a string"), "non-string clarification rejected");
        check(failedWith(once(base, json{{"clarification", "Which?"}, {"steps", {readStep("s1")}}}.dump()), "not both"),
              "clarification mixed with steps rejected");
    }

    section("invalid requests");
    {
        auto rejected = [&](const std::function<void(PlanRequest&)>& edit, const std::string& needle, const std::string& what) {
            PlanRequest r = base;
            edit(r);
            Scripted s({say(goodPlan())});
            Plan p = run(r, s);
            check(failedWith(p, needle) && s.calls.empty() && p.tries == 0, what);
        };
        check(failedWith(planTask(base), "no inference backend"), "missing backend");
        rejected([](PlanRequest& r) { r.maxTries = 0; }, "maxTries", "zero tries");
        rejected([](PlanRequest& r) { r.maxSteps = 0; }, "maxSteps", "zero max steps");
        rejected([](PlanRequest& r) { r.workspaceRoot.clear(); }, "workspace root", "missing root");
        rejected([](PlanRequest& r) { r.workspaceRoot += "_nope"; }, "workspace root", "nonexistent root");
        rejected([](PlanRequest& r) { r.writableFiles = {"../ws2/secret.txt"}; }, "traversal", "allowed file outside");
        rejected([](PlanRequest& r) { r.readableFiles = {"src"}; }, "not a file", "directory as allowed file");
        rejected([&](PlanRequest& r) { r.readableFiles = {(f.outside / "secret.txt").string()}; }, "absolute path",
                 "absolute allowed file outside");
        {
            PlanRequest r = base;
            r.readableFiles = {(f.ws / kReadme).string()};
            r.writableFiles = {"src/../src/range_sum.cpp"};
            check(once(r, planOf({readStep("r", kReadme), editStep("e"), testStep("t")})).status == PlanStatus::Planned,
                  "host-supplied paths inside the workspace are made relative");
        }
        rejected([](PlanRequest& r) { r.tools = {{"w", "", {"text"}, true}}; }, "'path'", "writing tool without path");
        rejected([](PlanRequest& r) { r.tools = {{"a", "", {}, false}, {"a", "", {}, false}}; }, "duplicate tool", "duplicate tool");
    }

    section("JSON round trip");
    {
        for (const char* name : {"controller_planned", "controller_retried", "controller_failed", "controller_clarification"}) {
            const json j = json::parse(slurp(g_out / (std::string(name) + ".json")), nullptr, false);
            std::set<std::string> keys;
            if (j.is_object()) for (auto it = j.begin(); it != j.end(); ++it) keys.insert(it.key());
            check(keys == std::set<std::string>{"status", "objective", "steps", "clarification", "error", "tries",
                                                "completion_tokens"}, std::string(name) + " has the contract keys");
            Plan back;
            const std::string err = planFromJson(j, back);
            check(err.empty() && planToJson(back) == j, std::string(name) + " round trips");
        }
        const json j = json::parse(slurp(g_out / "controller_planned.json"));
        std::set<std::string> keys;
        for (auto it = j["steps"][0].begin(); it != j["steps"][0].end(); ++it) keys.insert(it.key());
        check(j["status"] == "planned" && keys == std::set<std::string>{"id", "tool", "args", "purpose", "depends_on"},
              "step has the contract keys");
        Plan back;
        check(planFromJson(j, back).empty() && validatePlan(base, back.steps).empty(), "reloaded plan validates");
        check(std::string(planStatusName(PlanStatus::NeedsClarification)) == "needs_clarification" &&
                  std::string(planStatusName(PlanStatus::Failed)) == "failed", "status names");
        json broken = j;
        broken["status"] = "maybe";
        check(!planFromJson(broken, back).empty(), "unknown status rejected");
        broken = j;
        broken["tries"] = -1;
        check(!planFromJson(broken, back).empty(), "negative tries rejected");
        Plan odd;
        odd.error = "\xff";
        bool threw = false;
        try { (void)planToJson(odd).dump(); } catch (...) { threw = true; }
        check(!threw, "planToJson output is always serializable");
    }
    check(f.untouched(), "planning changed no files");
}

// ---------------------------------------------------------------------------
// Live
// ---------------------------------------------------------------------------
// The fixture's registered check, run in a separate process.
int runCheckProcess(const fs::path& file) {
    const std::string cmd = "\"\"" + g_self + "\" --check \"" + file.string() + "\"\"";
    return std::system(cmd.c_str());
}

// Independent executability audit: uses only the fixture's own knowledge.
void audit(const Fixture& f, const Plan& p, const std::string& tag) {
    const std::map<std::string, std::set<std::string>> tools = {
        {"read_file", {"path"}}, {"edit_file", {"path", "change"}}, {"run_tests", {"name"}}};
    const std::set<std::string> writable = {kTarget, kOther};
    const std::set<std::string> readable = {kTarget, kOther, kReadme};
    const std::map<std::string, fs::path> checks = {{kCheck, f.ws / kTarget}};
    std::set<std::string> seen;
    for (const auto& s : p.steps) {
        const std::string at = tag + " step " + s.id + " (" + s.tool + "): ";
        const auto t = tools.find(s.tool);
        std::set<std::string> keys;
        bool strings = s.args.is_object();
        if (strings) for (auto it = s.args.begin(); it != s.args.end(); ++it) {
            keys.insert(it.key());
            strings = strings && it->is_string() && !it->get<std::string>().empty();
        }
        const bool shaped = t != tools.end() && strings && keys == t->second;
        check(shaped, at + "known tool with the expected arguments");
        bool ordered = !s.id.empty() && !seen.count(s.id);
        for (const auto& d : s.dependsOn) ordered = ordered && seen.count(d) > 0;
        check(ordered, at + "unique id and earlier dependencies");
        seen.insert(s.id);
        if (!shaped) continue;
        if (s.tool == "run_tests") {
            const auto c = checks.find(s.args["name"].get<std::string>());
            check(c != checks.end() && runCheckProcess(c->second) == 3, at + "check exists and runs");
        } else {
            const std::string rel = s.args["path"].get<std::string>();
            const fs::path file = f.ws / rel;
            std::ifstream in(file, std::ios::binary);
            const bool canRead = fs::is_regular_file(file) && in.good() && in.peek() != EOF;
            check(readable.count(rel) > 0 && canRead, at + rel + " exists and is readable");
            if (s.tool == "edit_file") {
                const bool ro = (fs::status(file).permissions() & fs::perms::owner_write) == fs::perms::none;
                check(writable.count(rel) > 0 && !ro, at + rel + " is writable");
            }
        }
    }
}

void report(const std::string& tag, const Plan& p) {
    std::cout << "FG111_" << tag << "_STATUS=" << planStatusName(p.status) << "\n"
              << "FG111_" << tag << "_TRIES=" << p.tries << "\n"
              << "FG111_" << tag << "_TOKENS=" << p.completionTokens << "\n"
              << dump(planToJson(p)) << std::endl;
}

int liveTests(const std::string& endpoint, const std::string& model) {
    BackendConfig cfg;
    cfg.kind = BackendKind::Ollama;
    cfg.endpoint = endpoint;
    cfg.model = model;
    cfg.temperature = 0.0f;
    cfg.num_ctx = 8192;
    cfg.max_tokens = 2048;
    cfg.timeout_ms = 180000;
    OllamaBackend backend;
    bool available = backend.Initialize(cfg);
    if (available) {
        const auto models = backend.ListModels();
        available = std::find(models.begin(), models.end(), model) != models.end();
    }
    if (!available) {
        std::cout << "FG111: SKIPPED model " << model << " unavailable at " << endpoint << std::endl;
        return 77;
    }
    std::cout << "FG111_MODEL=" << model << "\nFG111_ENDPOINT=" << endpoint << std::endl;

    Fixture f("live");
    section("live known objective");
    {
        PlanRequest r = f.request();
        r.backend = &backend;
        const Plan p = planTask(r);
        save("live_fix_bug", p);
        report("FIX", p);
        check(p.status == PlanStatus::Planned && !p.steps.empty(), "plan generated");
        check(p.completionTokens > 0, "model generated tokens");
        check(validatePlan(r, p.steps).empty(), "plan validates");
        audit(f, p, "fix");
        int edit = -1, test = -1;
        bool otherEdit = false;
        for (size_t i = 0; i < p.steps.size(); ++i) {
            const auto& s = p.steps[i];
            if (s.tool == "edit_file") {
                if (s.args.value("path", "") == kTarget) edit = static_cast<int>(i);
                else otherEdit = true;
            }
            if (s.tool == "run_tests") test = static_cast<int>(i);
        }
        check(edit >= 0, "plan edits the buggy file");
        check(!otherEdit, "plan leaves the unrelated file alone");
        check(edit >= 0 && test > edit, "plan runs tests after the edit");
        Plan back;
        check(planFromJson(json::parse(slurp(g_out / "live_fix_bug.json")), back).empty() &&
                  planToJson(back) == planToJson(p), "saved evidence reloads");
    }

    section("live ambiguous objective");
    {
        PlanRequest r = f.request();
        r.objective = "Do something about that thing.";
        r.backend = &backend;
        const Plan p = planTask(r);
        save("live_ambiguous", p);
        report("AMBIGUOUS", p);
        const bool planned = p.status == PlanStatus::Planned && validatePlan(r, p.steps).empty();
        const bool asked = p.status == PlanStatus::NeedsClarification && !p.clarification.empty() && p.steps.empty();
        check(planned || asked, "valid plan or clarification request");
        check(p.tries >= 1 && p.completionTokens > 0, "model was consulted");
        if (planned) audit(f, p, "ambiguous");
    }
    check(f.untouched(), "planning changed no files");
    backend.Shutdown();
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> a(argv + 1, argv + argc);
    if (a.size() == 2 && a[0] == "--check") {
        const std::string src = slurp(a[1]);
        if (src.empty()) return 4;
        return has(src, "i <= hi") ? 0 : 3;
    }
    const bool live = a.size() == 4 && a[0] == "live";
    if (!live && !(a.size() == 2 && a[0] == "controller")) {
        std::cerr << "usage: test_agent_planner controller <outdir> | live <outdir> <endpoint> <model>\n";
        return 2;
    }
    g_self = fs::absolute(argv[0]).make_preferred().string();
    g_out = fs::absolute(a[1]).make_preferred();
    fs::create_directories(g_out);
    if (live) {
        if (int rc = liveTests(a[2], a[3])) return rc;
    } else {
        controllerTests();
    }
    std::cout << "\nFG111_CHECKS=" << g_checks << "\nFG111_FAILURES=" << g_failures << std::endl;
    return g_failures ? 1 : 0;
}
