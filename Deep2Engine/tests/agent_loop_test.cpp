// Tests for the agent loop's tools.
//
// The agent loop is a model talking to tools. These tests cover the half of
// it that does not need a model: what a reply from the model is read as, and
// what a tool call is done as.
//
// What is covered:
//
//   the reply forms    TOOL:, <tool></tool>, a JSON object, ANSWER:
//   the tools          read, search, list, write, edit, shell, build, test
//   the gate           a refused write, a refused command, a path outside
//                      the workspace
//   the ledger         a write is recorded
//   the undo           a write can be put back the way it was
//
// The output format matches the other suites in this tree so the
// certification harness can parse it:
//
//   RESULTS: <passed> passed, <failed> failed

#include "core/AgentLoop.hpp"
#include "core/AgentLoopInternal.hpp"

#include "agentcore/authorization_gate.hpp"
#include "agentcore/mutation_ledger.hpp"
#include "agentcore/process_runner.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

using deep2::agentloop::DispatchTool;
using deep2::agentloop::ParseReply;
using deep2::agentloop::PendingWrite;
using deep2::agentloop::ToolResult;
using rawrxd::agentcore::MutationLedger;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& what)
{
    if (condition) {
        ++g_passed;
        std::cout << "PASS: " << what << "\n";
    } else {
        ++g_failed;
        std::cout << "FAIL: " << what << "\n";
    }
}

void checkEqual(const std::string& actual, const std::string& expected, const std::string& what)
{
    if (actual == expected) {
        ++g_passed;
        std::cout << "PASS: " << what << "\n";
    } else {
        ++g_failed;
        std::cout << "FAIL: " << what << " (expected '" << expected << "', got '" << actual << "')\n";
    }
}

void writeFile(const fs::path& path, const std::string& content)
{
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << content;
}

// A workspace of its own, so that a test never touches the tree it runs in.
fs::path makeWorkspace(const std::string& name)
{
    const fs::path root = fs::temp_directory_path() / ("rawr_agent_test_" + name);
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "src");
    fs::create_directories(root / "docs");
    writeFile(root / "src" / "main.cpp", "int main() { return 0; }\n");
    writeFile(root / "src" / "calc.cpp", "int add(int a, int b) { return a + b; }\n");
    writeFile(root / "docs" / "notes.md", "the notes\n");
    return root;
}

// ---------------------------------------------------------------------------
// The reply forms
// ---------------------------------------------------------------------------

void testReplyForms()
{
    {
        const auto reply = ParseReply("TOOL:read ARGS:{\"path\": \"src/main.cpp\"}");
        check(reply.isTool, "the TOOL form is a tool call");
        checkEqual(reply.tool, "read", "the TOOL form names the tool");
        check(reply.args.find("src/main.cpp") != std::string::npos,
              "the TOOL form carries its arguments");
    }
    {
        const auto reply = ParseReply("TOOL:write\nARGS:{\"path\": \"a.cpp\",\n\"content\": \"x\"}");
        check(reply.isTool, "a tool call on two lines is a tool call");
        checkEqual(reply.tool, "write", "the two-line form names the tool");
        check(reply.args.find("\"content\"") != std::string::npos,
              "the two-line form carries a multi-line argument");
    }
    {
        const auto reply = ParseReply("<tool>search</tool><args>{\"pattern\": \"add\"}</args>");
        check(reply.isTool, "the tagged form is a tool call");
        checkEqual(reply.tool, "search", "the tagged form names the tool");
        check(reply.args.find("add") != std::string::npos, "the tagged form carries its arguments");
    }
    {
        const auto reply = ParseReply("{\"tool\": \"list\", \"args\": {\"path\": \"src\"}}");
        check(reply.isTool, "the JSON form is a tool call");
        checkEqual(reply.tool, "list", "the JSON form names the tool");
        check(reply.args.find("src") != std::string::npos, "the JSON form carries its arguments");
    }
    {
        const auto reply = ParseReply("ANSWER:the build passed");
        check(reply.isFinal, "the ANSWER form is a final answer");
        checkEqual(reply.text, "the build passed", "the ANSWER form carries the answer");
    }
    {
        const auto reply = ParseReply("I looked at the file and the add function is there.");
        check(!reply.isTool && !reply.isFinal, "prose is neither a call nor an answer");
        check(!reply.text.empty(), "prose is kept as text");
    }
}

// ---------------------------------------------------------------------------
// The tools
// ---------------------------------------------------------------------------

void testTools()
{
    const fs::path workspace = makeWorkspace("tools");
    MutationLedger ledger("");
    std::vector<PendingWrite> pending;

    {
        const ToolResult result = DispatchTool("read", "{\"path\": \"src/calc.cpp\"}", workspace, pending, ledger);
        check(result.success, "the read tool reads a file");
        check(result.output.find("add") != std::string::npos, "the read tool returns the content");
    }
    {
        const ToolResult result = DispatchTool("read", "{\"path\": \"src/missing.cpp\"}", workspace, pending, ledger);
        check(!result.success, "the read tool refuses a file that is not there");
        check(!result.error.empty(), "the read tool says why");
    }
    {
        const ToolResult result = DispatchTool("search", "{\"pattern\": \"add\"}", workspace, pending, ledger);
        check(result.success, "the search tool runs");
        check(result.output.find("calc.cpp") != std::string::npos, "the search tool finds the file");
    }
    {
        const ToolResult result = DispatchTool("list", "{}", workspace, pending, ledger);
        check(result.success, "the list tool runs");
        check(result.output.find("main.cpp") != std::string::npos, "the list tool lists the files");
    }
    {
        const ToolResult result =
            DispatchTool("write", "{\"path\": \"src/new.cpp\", \"content\": \"int x = 1;\\n\"}",
                        workspace, pending, ledger);
        check(result.success, "the write tool writes a file");
        check(pending.size() == 1, "a write is kept aside so that it can be undone");
        check(fs::exists(workspace / "src" / "new.cpp"), "the file is on disk");
    }
    {
        const ToolResult result =
            DispatchTool("edit", "{\"path\": \"src/calc.cpp\", \"old_string\": \"a + b\", "
                                 "\"new_string\": \"a + b + 0\"}",
                        workspace, pending, ledger);
        check(result.success, "the edit tool replaces text");
        std::ifstream in(workspace / "src" / "calc.cpp", std::ios::binary);
        std::ostringstream buffer;
        buffer << in.rdbuf();
        check(buffer.str().find("a + b + 0") != std::string::npos, "the edit is on disk");
        check(pending.size() == 2, "an edit is kept aside as well");
    }
    {
        const ToolResult result =
            DispatchTool("edit", "{\"path\": \"src/calc.cpp\", \"old_string\": \"not there at all\", "
                                 "\"new_string\": \"x\"}",
                        workspace, pending, ledger);
        check(!result.success, "the edit tool refuses text that is not in the file");
    }
    {
        const ToolResult result =
            DispatchTool("shell", "{\"command\": \"cmake\", \"args\": [\"--version\"]}",
                        workspace, pending, ledger);
        check(result.success, "the shell tool runs a command that is on the allowlist");
        check(result.output.find("cmake") != std::string::npos, "the shell tool returns the output");
    }
    {
        const ToolResult result =
            DispatchTool("shell", "{\"command\": \"format\", \"args\": [\"c:\\\\\"]}",
                        workspace, pending, ledger);
        check(!result.success, "the shell tool refuses a command that is not on the allowlist");
    }
    {
        const ToolResult result = DispatchTool("nonsense", "{}", workspace, pending, ledger);
        check(!result.success, "a tool that is not on the list is refused");
        check(result.error.find("read") != std::string::npos, "the refusal names the tools that are");
    }
}

// ---------------------------------------------------------------------------
// The gate
// ---------------------------------------------------------------------------

void testGate()
{
    const fs::path workspace = makeWorkspace("gate");
    MutationLedger ledger("");
    std::vector<PendingWrite> pending;

    {
        const ToolResult result =
            DispatchTool("write", "{\"path\": \"src/run.bat\", \"content\": \"echo hi\"}",
                        workspace, pending, ledger);
        check(!result.success, "the gate refuses a script");
        check(!fs::exists(workspace / "src" / "run.bat"), "the refused file is not on disk");
    }
    {
        const ToolResult result =
            DispatchTool("write", "{\"path\": \"../outside.cpp\", \"content\": \"int x;\"}",
                        workspace, pending, ledger);
        check(!result.success, "the gate refuses a path that escapes the workspace");
    }
    {
        const ToolResult result =
            DispatchTool("read", "{\"path\": \"../outside.cpp\"}", workspace, pending, ledger);
        check(!result.success, "a read outside the workspace is refused");
    }
    {
        const ToolResult result =
            DispatchTool("write", "{\"path\": \"src/ok.cpp\", \"content\": \"int x;\"}",
                        workspace, pending, ledger);
        check(result.success, "the gate allows a source file");
    }
}

// ---------------------------------------------------------------------------
// The ledger and the undo
// ---------------------------------------------------------------------------

void testLedgerAndUndo()
{
    const fs::path workspace = makeWorkspace("ledger");
    const fs::path ledgerPath = workspace / ".rawr" / "mutations.jsonl";
    MutationLedger ledger(ledgerPath.string());
    std::vector<PendingWrite> pending;

    DispatchTool("write", "{\"path\": \"src/added.cpp\", \"content\": \"int added;\\n\"}",
                 workspace, pending, ledger);
    check(ledger.records().size() == 1, "the write is recorded in the ledger");
    check(fs::exists(ledgerPath), "the ledger file is on disk");
    check(ledger.records().size() == 1 ? ledger.records()[0].path == "src/added.cpp" : false,
          "the record names the file that was written");

    // The undo is what the loop does at the end of a run that proved nothing.
    const PendingWrite& write = pending.back();
    if (write.existed) {
        std::ofstream out(write.absolutePath, std::ios::binary | std::ios::trunc);
        out << write.previousContent;
    } else {
        std::error_code ec;
        fs::remove(write.absolutePath, ec);
    }
    check(!fs::exists(workspace / "src" / "added.cpp"), "the undo puts the file back the way it was");
}

// ---------------------------------------------------------------------------
// The loop
// ---------------------------------------------------------------------------
//
// The loop is exercised end to end with the real tools, the real gate, the
// real ledger, the real build and the real rollback. The only thing that is
// supplied is the model's reply, so that the loop can be driven without a
// model and without a GPU.
//
// The story the loop is given is the story of a change that does not
// compile, and the model that is supposed to repair it.
void testLoop() {
    const fs::path workspace = makeWorkspace("loop");
    // A project that builds, so the build tool has something to build.
    writeFile(workspace / "CMakeLists.txt",
              "cmake_minimum_required(VERSION 3.20)\n"
              "project(loop_test LANGUAGES CXX)\n"
              "set(CMAKE_CXX_STANDARD 17)\n"
              "add_executable(loop_test src/main.cpp)\n");
    writeFile(workspace / "src" / "main.cpp", "int main() { return 0; }\n");

    // The build directory is configured before the loop runs, because the
    // build tool builds a configured tree: it does not configure one.
    {
        const rawrxd::agentcore::ProcessResult configured = rawrxd::agentcore::ProcessRunner::run(
            "cmake", {"-S", workspace.string(), "-B", (workspace / "build").string()},
            workspace.string(), 300000);
        check(configured.started && configured.exitCode == 0,
              "the test workspace is configured for the build tool");
    }

    // The model's replies, one per turn.
    //
    //   1. read the file
    //   2. break it, so that the build fails
    //   3. repair it
    //   4. build, and let the build pass
    //   5. answer
    std::vector<std::string> replies;
    replies.push_back("TOOL:read ARGS:{\"path\": \"src/main.cpp\"}");
    replies.push_back("TOOL:edit ARGS:{\"path\": \"src/main.cpp\", "
                      "\"old_string\": \"int main() { return 0; }\", "
                      "\"new_string\": \"int main() { return oops; }\"}");
    replies.push_back("TOOL:build ARGS:{}");
    replies.push_back("TOOL:edit ARGS:{\"path\": \"src/main.cpp\", "
                      "\"old_string\": \"return oops;\", "
                      "\"new_string\": \"return 0;\"}");
    replies.push_back("TOOL:build ARGS:{}");
    replies.push_back("TOOL:test ARGS:{}");
    replies.push_back("ANSWER:the change builds and the tests pass");

    size_t turn = 0;
    deep2::TurnSource source = [&replies, &turn](const std::string&, bool& ok,
                                                 std::string& whyNot) -> std::string {
        if (turn >= replies.size()) {
            ok = false;
            whyNot = "the test has no more replies";
            return "";
        }
        ok = true;
        return replies[turn++];
    };

    deep2::RunOptions options;
    options.workspace = workspace.string();
    options.maxSteps = 10;
    options.quiet = true;

    const int result = deep2::RunAgentLoopWith(options, source);
    check(result == 0, "the loop answers and returns 0");
    check(turn == replies.size(), "the loop used every turn the model gave it");

    // The change is on disk, and it is the repaired one.
    std::ifstream in(workspace / "src" / "main.cpp", std::ios::binary);
    std::ostringstream buffer;
    buffer << in.rdbuf();
    check(buffer.str().find("return 0;") != std::string::npos,
          "the repaired change is the one that is kept");
    check(buffer.str().find("oops") == std::string::npos, "the broken change is gone");

    // The ledger recorded the writes and the rollback of the unproved one.
    const fs::path ledgerPath = workspace / ".rawr" / "agent-mutations.jsonl";
    check(fs::exists(ledgerPath), "the ledger is on disk");
    std::ifstream ledgerIn(ledgerPath, std::ios::binary);
    std::ostringstream ledgerText;
    ledgerText << ledgerIn.rdbuf();
    check(ledgerText.str().find("src/main.cpp") != std::string::npos,
          "the ledger names the file that was changed");
}

// A change that nothing proved is undone when the run ends.
void testLoopRollback() {
    const fs::path workspace = makeWorkspace("rollback");

    std::vector<std::string> replies;
    replies.push_back("TOOL:write ARGS:{\"path\": \"src/calc.cpp\", "
                      "\"content\": \"int add(int a, int b) { return a - b; }\\n\"}");
    replies.push_back("ANSWER:I wrote the file");

    size_t turn = 0;
    deep2::TurnSource source = [&replies, &turn](const std::string&, bool& ok,
                                                 std::string& whyNot) -> std::string {
        if (turn >= replies.size()) {
            ok = false;
            whyNot = "the test has no more replies";
            return "";
        }
        ok = true;
        return replies[turn++];
    };

    deep2::RunOptions options;
    options.workspace = workspace.string();
    options.maxSteps = 4;
    options.quiet = true;

    const int result = deep2::RunAgentLoopWith(options, source);
    check(result == 0, "the loop answers and returns 0");

    std::ifstream in(workspace / "src" / "calc.cpp", std::ios::binary);
    std::ostringstream buffer;
    buffer << in.rdbuf();
    check(buffer.str().find("a + b") != std::string::npos,
          "a change that was never verified is put back the way it was");
    check(buffer.str().find("a - b") == std::string::npos, "the unproved change is not left behind");
}

} // namespace

int main()
{
    std::cout << "agent loop tool tests\n";

    testReplyForms();
    testTools();
    testGate();
    testLedgerAndUndo();
    testLoop();
    testLoopRollback();

    std::cout << "RESULTS: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
