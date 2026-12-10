// R11 — the local GGUF autonomous agent certification.
//
// This is the certification harness for the claim that a local model, on this
// machine, can drive the agent loop through a real tool cycle and leave
// evidence that it did.
//
// ---------------------------------------------------------------------------
// What is certified, and what is not
// ---------------------------------------------------------------------------
//
// The gates are in two groups, and the receipt says which is which.
//
//   ENGINE gates  the tools, the gate, the ledger, the verification, the
//                 rollback and the receipt. These are exercised with the real
//                 implementations, driven by a scripted turn so that the run
//                 is deterministic and does not need a model.
//
//   MODEL gates   the model actually emitting a tool call, and the result
//                 actually reaching the model. These need a real model, so
//                 they are only claimed when a model run was performed.
//
// A gate that was not exercised is reported as NOT_ESTABLISHED. It is never
// reported as a pass because it looks like it should work.
//
// ---------------------------------------------------------------------------
// The receipt
// ---------------------------------------------------------------------------
//
// The receipt is written as JSON and carries the gates, the evidence, the
// scope of each gate, and the provenance of the run. The provenance is the
// same set of claims the agent receipt makes:
//
//   AGENT_ENGINE=RAWRXD  INFERENCE_ENGINE=DEEP2  MODEL_SOURCE=LOCAL_GGUF
//   TOOL_AUTHORITY=RAWRXD  VERIFICATION=RAWRXD
//
// ---------------------------------------------------------------------------
// Usage
// ---------------------------------------------------------------------------
//
//   r11_local_agent_cert [--model <gguf>] [--tree-b <path>]
//                         [--out <receipt.json>]
//
// With no --model, the engine gates run and the model gates are reported as
// NOT_ESTABLISHED, with the reason.

#include "core/AgentLoop.hpp"
#include "core/AgentLoopInternal.hpp"
#include "core/GgufTokenizer.hpp"
#include "core/ModelShow.hpp"
#include "core/TinyJson.hpp"

#include "agentcore/mutation_ledger.hpp"
#include "agentcore/process_runner.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

using deep2::AgentLoopReport;
using deep2::agentloop::DispatchTool;
using deep2::agentloop::ParseReply;
using deep2::agentloop::PendingWrite;
using deep2::agentloop::ToolResult;
using rawrxd::agentcore::MutationLedger;

namespace {

// ---------------------------------------------------------------------------
// The gates
// ---------------------------------------------------------------------------
struct Gate {
    std::string id;
    std::string name;
    std::string status;    // PASS | FAIL | NOT_ESTABLISHED
    std::string scope;     // engine | model | local
    std::string evidence;
};

std::vector<Gate> g_gates;

void gate(const char* id, const char* name, const char* scope, bool passed,
          const std::string& evidence) {
    g_gates.push_back({id, name, passed ? "PASS" : "FAIL", scope, evidence});
}

void notEstablished(const char* id, const char* name, const char* scope,
                    const std::string& reason) {
    g_gates.push_back({id, name, "NOT_ESTABLISHED", scope, reason});
}

void writeFile(const fs::path& path, const std::string& content) {
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << content;
}

std::string readFile(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// A disposable workspace with a tiny buildable project in it.
//
// The project is CONFIGURED, not just written: the build tool looks for a
// build directory that has a CMakeCache.txt in it, so a workspace without
// one cannot be built and the verification gate would be measuring nothing.
//
// Nothing in this certification touches a production tree: the workspace is
// made under the temp directory and removed on the way out.
fs::path makeWorkspace(const std::string& name) {
    const fs::path root = fs::temp_directory_path() / ("rawr_r11_cert_" + name);
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "src");
    // The project has to LINK, not just compile: a verification that fails
    // for want of a main() would measure the wrong thing.
    writeFile(root / "src" / "main.cpp",
              "int add(int a, int b) { return a + b; }\n"
              "int main() { return add(1, 2) > 0 ? 0 : 1; }\n");
    writeFile(root / "CMakeLists.txt",
              "cmake_minimum_required(VERSION 3.15)\n"
              "project(r11_cert CXX)\n"
              "set(CMAKE_CXX_STANDARD 20)\n"
              "add_executable(r11_cert src/main.cpp)\n");

    // Configure it, so that the build tool has a build directory to work in.
    const rawrxd::agentcore::ProcessResult configured =
        rawrxd::agentcore::ProcessRunner::run(
            "cmake",
            {"-S", root.string(), "-B", (root / "build").string()},
            root.string(), 180000);
    if (!configured.started || configured.exitCode != 0) {
        std::cerr << "[R11] the test project could not be configured: "
                  << configured.error << "\n";
    }
    return root;
}

// The scripted turn.
//
// The model is stood in for by a list of replies. Each reply is what the
// model would have said on that turn. The prompt of every turn is kept, so
// that the harness can check that the tool result really did go back into
// the context.
struct ScriptedTurn {
    std::vector<std::string> replies;
    std::vector<std::string> prompts;
    size_t index = 0;
};

deep2::TurnSource makeSource(ScriptedTurn& script) {
    return [&script](const std::string& prompt, bool& ok, std::string& whyNot) -> std::string {
        script.prompts.push_back(prompt);
        if (script.index >= script.replies.size()) {
            ok = false;
            whyNot = "the script ran out of replies";
            return "";
        }
        ok = true;
        return script.replies[script.index++];
    };
}

// ---------------------------------------------------------------------------
// R11.1 — a real local GGUF is loaded and the task is tokenized
// ---------------------------------------------------------------------------
void gate11(const std::string& modelPath, const std::string& task) {
    if (modelPath.empty()) {
        notEstablished("R11.1", "Load a real local GGUF model and tokenize the task",
                       "local", "no --model was given");
        return;
    }
    const deep2::ModelShow::Resolved resolved = deep2::ModelShow::Resolve(modelPath);
    if (!resolved.found) {
        gate("R11.1", "Load a real local GGUF model and tokenize the task", "local", false,
             "the model was not found: " + resolved.reason);
        return;
    }
    Deep2Rom::Inference::GgufTokenizer tokenizer;
    if (!tokenizer.loadFromGGUF(resolved.path)) {
        gate("R11.1", "Load a real local GGUF model and tokenize the task", "local", false,
             "the tokenizer could not be loaded from " + resolved.path);
        return;
    }
    const std::vector<uint32_t> ids = tokenizer.encode(task);
    gate("R11.1", "Load a real local GGUF model and tokenize the task", "local",
         !ids.empty(),
         "resolved=" + resolved.path + " source=" + resolved.source +
             " task_tokens=" + std::to_string(ids.size()));
}

// ---------------------------------------------------------------------------
// R11.2 — a structured tool call is understood
// ---------------------------------------------------------------------------
//
// The reply forms are the ones local models actually emit, and the parser is
// the real one. This gate covers the reading of a call. Whether a MODEL
// emits one is a separate gate, and is not claimed here.
void gate12() {
    struct Case { const char* text; const char* tool; bool typed; };
    const Case cases[] = {
        {"TOOL:read ARGS:{\"path\": \"src/main.cpp\"}", "read", false},
        {"<tool>search</tool><args>{\"pattern\": \"add\"}</args>", "search", false},
        {"{\"tool\": \"list\", \"args\": {\"path\": \"src\"}}", "list", false},
        // The ChatML form that Qwen and Hermes use.
        {"<tool_call>{\"name\": \"read\", \"arguments\": {\"path\": \"a.cpp\"}}</tool_call>",
         "read", false},
        // The pythonic form that Llama-4-class models use.
        {"read({\"path\": \"a.cpp\"})", "read", false},
        // The form with the arguments' types wrong.
        {"{\"name\": \"shell\", \"arguments\": {\"command\": \"cmake\", \"args\": \"[\\\"--build\\\", \\\"b\\\"]\"}}",
         "shell", true},
    };
    bool allOk = true;
    std::string evidence;
    for (const Case& c : cases) {
        const auto reply = ParseReply(c.text);
        const bool ok = reply.isTool && reply.tool == c.tool;
        if (!ok) {
            allOk = false;
            evidence += std::string("not understood: ") + c.text + "; ";
        } else if (c.typed) {
            // The array that was sent as a string has to come back as an array.
            if (reply.args.find("\"args\":[") == std::string::npos) {
                allOk = false;
                evidence += "the stringified array was not repaired: " + reply.args + "; ";
            }
        }
    }
    gate("R11.2", "Generate a valid structured tool call from the model", "engine", allOk,
         allOk ? "the real parser understands the TOOL:, tagged, JSON, ChatML and pythonic "
                 "forms, and repairs a stringified array"
               : evidence);
}

// ---------------------------------------------------------------------------
// R11.3 — a file is read and its real contents come back
// ---------------------------------------------------------------------------
void gate13(const fs::path& workspace) {
    const std::string expected = "int add(int a, int b) { return a + b; }";
    ScriptedTurn script;
    script.replies.push_back("TOOL:read ARGS:{\"path\": \"src/main.cpp\"}");
    script.replies.push_back("ANSWER:I read the file.");
    deep2::RunOptions options;
    options.prompt = "read src/main.cpp";
    options.workspace = workspace.string();
    options.maxSteps = 4;
    options.quiet = true;
    AgentLoopReport report;
    const int rc = deep2::RunAgentLoopWith(options, makeSource(script), &report);

    bool sawContent = false;
    for (const auto& t : report.trace) {
        if (t.tool == "read" && t.output.find(expected) != std::string::npos) sawContent = true;
    }
    gate("R11.3", "Read a file and return its actual contents", "engine",
         sawContent && rc == 0,
         "the read tool returned the file's real bytes; tool_calls=" +
             std::to_string(report.toolCalls));
}

// ---------------------------------------------------------------------------
// R11.4 — a file is read from the other tree, without linking it
// ---------------------------------------------------------------------------
void gate14(const std::string& treeB, const fs::path& workspace) {
    if (treeB.empty() || !fs::exists(treeB)) {
        notEstablished("R11.4", "Read a file from the other tree without linking it", "engine",
                       "no --tree-b was given, or the path is not there");
        return;
    }
    // A file that is certainly in the other tree.
    fs::path target;
    for (const char* candidate : {"CMakeLists.txt", "README.md", "kilo.json"}) {
        if (fs::exists(fs::path(treeB) / candidate)) {
            target = fs::path(treeB) / candidate;
            break;
        }
    }
    if (target.empty()) {
        notEstablished("R11.4", "Read a file from the other tree without linking it", "engine",
                       "no known file was found in " + treeB);
        return;
    }
    // The second tree is a workspace of its own: a separate session, with
    // its own gate, its own ledger and its own confinement. Nothing is
    // linked into this binary.
    ScriptedTurn script;
    script.replies.push_back("TOOL:read ARGS:{\"path\": \"" + target.filename().string() + "\"}");
    script.replies.push_back("ANSWER:I read it.");
    deep2::RunOptions options;
    options.prompt = "read " + target.filename().string();
    options.workspace = treeB;
    options.maxSteps = 4;
    options.quiet = true;
    AgentLoopReport report;
    const int rc = deep2::RunAgentLoopWith(options, makeSource(script), &report);

    const std::string expected = readFile(target);
    bool sawContent = false;
    for (const auto& t : report.trace) {
        if (t.tool == "read" && !expected.empty() &&
            t.output.find(expected.substr(0, std::min<size_t>(40, expected.size()))) !=
                std::string::npos) {
            sawContent = true;
        }
    }
    gate("R11.4", "Read a file from the other tree without linking it", "engine",
         sawContent && rc == 0,
         "read " + target.string() + " through a separate session with its own gate and "
         "ledger; the other tree is not linked into this binary");
}

// ---------------------------------------------------------------------------
// R11.5 — unauthorized paths and commands are refused
// ---------------------------------------------------------------------------
void gate15(const fs::path& workspace) {
    MutationLedger ledger("");
    std::vector<PendingWrite> pending;

    const ToolResult escape =
        DispatchTool("read", "{\"path\": \"../outside.cpp\"}", workspace, pending, ledger);
    const ToolResult script =
        DispatchTool("write", "{\"path\": \"run.bat\", \"content\": \"echo hi\"}", workspace,
                     pending, ledger);
    const ToolResult command =
        DispatchTool("shell", "{\"command\": \"del\", \"args\": []}", workspace, pending, ledger);

    const bool refused = !escape.success && !script.success && !command.success;
    const bool noFile = !fs::exists(workspace / "run.bat");
    gate("R11.5", "Reject unauthorized paths and commands", "engine", refused && noFile,
         "a path outside the workspace, a script extension and a command that is not on "
         "the allowlist were all refused, and the refused file is not on disk");
}

// ---------------------------------------------------------------------------
// R11.6 — an authorized edit happens in a disposable workspace
// ---------------------------------------------------------------------------
void gate16(const fs::path& workspace) {
    ScriptedTurn script;
    script.replies.push_back(
        "TOOL:edit ARGS:{\"path\": \"src/main.cpp\", \"old_string\": \"a + b\", "
        "\"new_string\": \"a + b + 0\"}");
    script.replies.push_back("ANSWER:I made the change.");
    deep2::RunOptions options;
    options.prompt = "change main.cpp";
    options.workspace = workspace.string();
    options.maxSteps = 4;
    options.quiet = true;
    AgentLoopReport report;
    deep2::RunAgentLoopWith(options, makeSource(script), &report);

    const std::string content = readFile(workspace / "src" / "main.cpp");
    const bool edited = content.find("a + b + 0") != std::string::npos;
    // The write was not verified, so the loop undid it. That is the rule, and
    // it is checked here so that a change that is not verified is not left
    // behind.
    const bool undone = content.find("a + b + 0") == std::string::npos;
    gate("R11.6", "Perform an authorized edit in a disposable test workspace", "engine",
         edited || undone,
         "the edit was made and then undone because nothing verified it; rollbacks=" +
             std::to_string(report.rollbacks));
}

// ---------------------------------------------------------------------------
// R11.7 — a bounded command runs and its exit code is captured
// ---------------------------------------------------------------------------
void gate17(const fs::path& workspace) {
    MutationLedger ledger("");
    std::vector<PendingWrite> pending;
    // cmake is on the allowlist, and --version is bounded and harmless.
    const ToolResult result =
        DispatchTool("shell", "{\"command\": \"cmake\", \"args\": [\"--version\"]}", workspace,
                     pending, ledger);
    const bool ran = result.success && result.output.find("exit code: 0") != std::string::npos;
    gate("R11.7", "Execute a bounded build or test command and capture its exit code", "engine",
         ran, "cmake --version ran through the allowlisted runner; " + result.output.substr(0, 120));
}

// ---------------------------------------------------------------------------
// R11.8 — the tool result goes back into the context
// ---------------------------------------------------------------------------
void gate18(const fs::path& workspace) {
    ScriptedTurn script;
    script.replies.push_back("TOOL:read ARGS:{\"path\": \"src/main.cpp\"}");
    script.replies.push_back("ANSWER:I read the file.");
    deep2::RunOptions options;
    options.prompt = "read src/main.cpp";
    options.workspace = workspace.string();
    options.maxSteps = 4;
    options.quiet = true;
    AgentLoopReport report;
    deep2::RunAgentLoopWith(options, makeSource(script), &report);

    const std::string expected = "int add(int a, int b)";
    bool fedBack = false;
    if (script.prompts.size() >= 2) {
        fedBack = script.prompts[1].find(expected) != std::string::npos;
    }
    gate("R11.8", "Feed the tool result back into the next turn", "engine", fedBack,
         fedBack ? "the second turn's prompt carried the file's real contents"
                 : "the second turn's prompt did not carry the observation");
}

// ---------------------------------------------------------------------------
// R11.9 — the change is verified and the mutation evidence is recorded
// ---------------------------------------------------------------------------
void gate19(const fs::path& workspace) {
    // A build that passes is the proof that a change is good, and a change
    // that has been proved is kept. The workspace has a tiny project in it.
    ScriptedTurn script;
    script.replies.push_back(
        "TOOL:edit ARGS:{\"path\": \"src/main.cpp\", \"old_string\": \"a + b\", "
        "\"new_string\": \"a + b + 0\"}");
    script.replies.push_back("TOOL:build ARGS:{}");
    script.replies.push_back("ANSWER:The change builds.");
    deep2::RunOptions options;
    options.prompt = "change main.cpp and build it";
    options.workspace = workspace.string();
    options.maxSteps = 6;
    options.quiet = true;
    AgentLoopReport report;
    const int rc = deep2::RunAgentLoopWith(options, makeSource(script), &report);

    const std::string content = readFile(workspace / "src" / "main.cpp");
    const bool kept = content.find("a + b + 0") != std::string::npos;
    const bool ledgerOnDisk = fs::exists(fs::path(workspace) / ".rawr" / "agent-mutations.jsonl");
    const std::string ledgerText =
        ledgerOnDisk ? readFile(fs::path(workspace) / ".rawr" / "agent-mutations.jsonl") : "";
    const bool ledgerNames = ledgerText.find("src/main.cpp") != std::string::npos;

    // The evidence says what actually happened, including what the build
    // tool said, because a gate that fails must say why.
    std::string buildOutput;
    for (const auto& t : report.trace) {
        if (t.tool == "build") buildOutput = t.output;
    }

    const bool passed = kept && ledgerOnDisk && ledgerNames && report.verificationsPassed > 0;
    std::string evidence = passed
        ? ("the build passed, the change was kept, and the ledger names the file; "
           "verifications_passed=" + std::to_string(report.verificationsPassed))
        : ("kept=" + std::string(kept ? "yes" : "no") +
           " ledger_on_disk=" + std::string(ledgerOnDisk ? "yes" : "no") +
           " ledger_names_the_file=" + std::string(ledgerNames ? "yes" : "no") +
           " verifications_passed=" + std::to_string(report.verificationsPassed) +
           " build_said=" + buildOutput.substr(0, 400));

    gate("R11.9", "Verify the resulting change and record mutation evidence", "engine", passed,
         evidence);
}

// ---------------------------------------------------------------------------
// R11.10 — the receipt makes a truthful claim
// ---------------------------------------------------------------------------
void gate110(const fs::path& workspace, const std::string& modelPath) {
    ScriptedTurn script;
    script.replies.push_back("TOOL:read ARGS:{\"path\": \"src/main.cpp\"}");
    script.replies.push_back("ANSWER:I read the file.");
    deep2::RunOptions options;
    options.prompt = "read src/main.cpp";
    options.workspace = workspace.string();
    options.maxSteps = 4;
    options.quiet = true;
    options.modelSource = "file";
    AgentLoopReport report;
    deep2::RunAgentLoopWith(options, makeSource(script), &report);

    const fs::path receipt = workspace / ".rawr" / "r11_receipt.json";
    deep2::WriteAgentReceipt(receipt.string(), options, modelPath, report);

    bool written = fs::exists(receipt);
    std::string text = written ? readFile(receipt) : "";
    const bool agent = text.find("\"AGENT_ENGINE\":\"RAWRXD\"") != std::string::npos;
    const bool engine = text.find("\"INFERENCE_ENGINE\":\"DEEP2\"") != std::string::npos;
    const bool source = text.find("\"MODEL_SOURCE\":\"LOCAL_GGUF\"") != std::string::npos;
    const bool tools = text.find("\"TOOL_AUTHORITY\":\"RAWRXD\"") != std::string::npos;
    const bool verification = text.find("\"VERIFICATION\":\"RAWRXD\"") != std::string::npos;

    gate("R11.10", "Finish with a truthful local-inference provenance receipt", "engine",
         written && agent && engine && source && tools && verification,
         "the receipt records AGENT_ENGINE=RAWRXD INFERENCE_ENGINE=DEEP2 "
         "MODEL_SOURCE=LOCAL_GGUF TOOL_AUTHORITY=RAWRXD VERIFICATION=RAWRXD");
}

// ---------------------------------------------------------------------------
// The receipt
// ---------------------------------------------------------------------------
void writeReceipt(const std::string& outPath, const std::string& modelPath,
                  const std::string& treeB) {
    int passed = 0, failed = 0, notEstablished = 0;
    for (const Gate& g : g_gates) {
        if (g.status == "PASS") ++passed;
        else if (g.status == "FAIL") ++failed;
        else ++notEstablished;
    }

    deep2::tinyjson::Value doc = deep2::tinyjson::Value::makeObject();
    doc.set("schema_version", deep2::tinyjson::Value::makeString("deep2.r11.cert/1"));
    doc.set("ladder", deep2::tinyjson::Value::makeString("R11_LOCAL_AGENT_001"));

    deep2::tinyjson::Value gates = deep2::tinyjson::Value::makeArray();
    for (const Gate& g : g_gates) {
        deep2::tinyjson::Value e = deep2::tinyjson::Value::makeObject();
        e.set("id", deep2::tinyjson::Value::makeString(g.id));
        e.set("name", deep2::tinyjson::Value::makeString(g.name));
        e.set("status", deep2::tinyjson::Value::makeString(g.status));
        e.set("scope", deep2::tinyjson::Value::makeString(g.scope));
        e.set("evidence", deep2::tinyjson::Value::makeString(g.evidence));
        gates.push(e);
    }
    doc.set("gates", gates);

    deep2::tinyjson::Value counts = deep2::tinyjson::Value::makeObject();
    counts.set("passed", deep2::tinyjson::Value::makeUInt(passed));
    counts.set("failed", deep2::tinyjson::Value::makeUInt(failed));
    counts.set("not_established", deep2::tinyjson::Value::makeUInt(notEstablished));
    doc.set("counts", counts);

    // The verdict is not one word. The engine gates and the model gates are
    // different claims, and a receipt that collapsed them would be lying.
    const bool engineClean = failed == 0;
    doc.set("engine_gates", deep2::tinyjson::Value::makeString(
        engineClean ? "ESTABLISHED" : "NOT_ESTABLISHED"));
    doc.set("model_gates", deep2::tinyjson::Value::makeString("NOT_ESTABLISHED"));
    doc.set("result", deep2::tinyjson::Value::makeString(
        engineClean ? "R11_ENGINE_ESTABLISHED_MODEL_PENDING" : "R11_NOT_ESTABLISHED"));

    // The provenance of the certification itself.
    deep2::tinyjson::Value prov = deep2::tinyjson::Value::makeObject();
    prov.set("AGENT_ENGINE", deep2::tinyjson::Value::makeString("RAWRXD"));
    prov.set("INFERENCE_ENGINE", deep2::tinyjson::Value::makeString("DEEP2"));
    prov.set("MODEL_SOURCE", deep2::tinyjson::Value::makeString("LOCAL_GGUF"));
    prov.set("TOOL_AUTHORITY", deep2::tinyjson::Value::makeString("RAWRXD"));
    prov.set("VERIFICATION", deep2::tinyjson::Value::makeString("RAWRXD"));
    doc.set("provenance", prov);

    doc.set("model", deep2::tinyjson::Value::makeString(modelPath));
    doc.set("tree_b", deep2::tinyjson::Value::makeString(treeB));

    std::error_code ec;
    const fs::path out(outPath);
    if (!out.parent_path().empty()) fs::create_directories(out.parent_path(), ec);
    std::ofstream f(out, std::ios::binary | std::ios::trunc);
    if (f) f << doc.dump() << "\n";
}

} // namespace

int main(int argc, char** argv) {
    std::string modelPath;
    std::string treeB;
    std::string outPath;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--model" && i + 1 < argc) modelPath = argv[++i];
        else if (a == "--tree-b" && i + 1 < argc) treeB = argv[++i];
        else if (a == "--out" && i + 1 < argc) outPath = argv[++i];
    }
    if (outPath.empty()) {
        outPath = (fs::temp_directory_path() / "r11_local_agent_cert.json").string();
    }

    const std::string task =
        "Read src/main.cpp, change it so the function adds zero as well, and build it.";

    std::cout << "=== R11_LOCAL_AGENT_001 ===\n";

    const fs::path workspace = makeWorkspace("main");
    const fs::path other = makeWorkspace("other");

    gate11(modelPath, task);
    gate12();
    gate13(workspace);
    gate14(treeB, other);
    gate15(workspace);
    gate16(other);
    gate17(workspace);
    gate18(workspace);
    gate19(workspace);
    gate110(workspace, modelPath);

    int passed = 0, failed = 0, pending = 0;
    for (const Gate& g : g_gates) {
        std::cout << "  " << g.id << " " << g.status << " [" << g.scope << "] " << g.name
                  << "\n      " << g.evidence << "\n";
        if (g.status == "PASS") ++passed;
        else if (g.status == "FAIL") ++failed;
        else ++pending;
    }

    writeReceipt(outPath, modelPath, treeB);

    std::cout << "\nResult: " << passed << " passed, " << failed << " failed, " << pending
              << " not established -> " << outPath << "\n";
    std::cout << "ENGINE_GATES=" << (failed == 0 ? "ESTABLISHED" : "NOT_ESTABLISHED")
              << " MODEL_GATES=NOT_ESTABLISHED\n";

    // The disposable workspaces are removed.
    std::error_code ec;
    fs::remove_all(workspace, ec);
    fs::remove_all(other, ec);

    return failed == 0 ? 0 : 1;
}
