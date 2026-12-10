// Unit tests for the dependency-free agent core.
//
// These cover the parts of the zero-to-EXE pipeline that can be tested without
// a model, a compiler, or a network: the file-block protocol, the plan parser,
// the path guard, the entry-point detector, the build-file renderer, the MSVC
// diagnostic parser (compiler and linker), the failure classifier, the
// diagnostic fingerprint, the process runner, the HTTP client's failure path,
// and the mutation ledger.
//
// The output format matches the other suites in this tree so the certification
// harness can parse it:
//
//   RESULTS: <passed> passed, <failed> failed

#include "agentcore/authorization_gate.hpp"
#include "agentcore/http_client.hpp"
#include "agentcore/mutation_ledger.hpp"
#include "agentcore/process_runner.hpp"
#include "agentcore/tool_contract.hpp"
#include "agentcore/toolchain.hpp"
#include "agentcore/zero_to_exe.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace rawrxd::agentcore;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& what)
{
    if (condition) {
        ++g_passed;
        std::cout << "PASS  " << what << "\n";
    } else {
        ++g_failed;
        std::cout << "FAIL  " << what << "\n";
    }
}

void checkEqual(const std::string& actual, const std::string& expected, const std::string& what)
{
    if (actual == expected) {
        ++g_passed;
        std::cout << "PASS  " << what << "\n";
    } else {
        ++g_failed;
        std::cout << "FAIL  " << what << "\n";
        std::cout << "      expected: [" << expected << "]\n";
        std::cout << "      actual  : [" << actual << "]\n";
    }
}

const char* kTwoBlocks = R"(Here is the project.

=== FILE: src/main.cpp ===
```cpp
#include "app.h"
int main() { return 0; }
```
=== END FILE ===

=== FILE: src/app.h ===
```cpp
#pragma once
int run();
```
=== END FILE ===

That is all.)";

// ---------------------------------------------------------------------------

void testParseFileBlocks()
{
    const auto blocks = parseFileBlocks(kTwoBlocks);
    check(blocks.size() == 2, "two file blocks are parsed");
    if (blocks.size() == 2) {
        checkEqual(blocks[0].first, "src/main.cpp", "first block path");
        checkEqual(blocks[1].first, "src/app.h", "second block path");
        check(blocks[0].second.find("#include \"app.h\"") != std::string::npos, "first block keeps its content");
        check(blocks[0].second.find("```") == std::string::npos, "the code fence is stripped");
    }

    const auto unfenced = parseFileBlocks("=== FILE: src/a.cpp ===\nint x;\n=== END FILE ===");
    check(unfenced.size() == 1, "a block without a fence is parsed");
    if (!unfenced.empty()) {
        check(unfenced[0].second.find("int x;") != std::string::npos, "an unfenced block keeps its content");
    }

    check(parseFileBlocks("no blocks here").empty(), "text without a block yields nothing");

    std::string path;
    std::string content;
    check(extractFirstFileBlock(kTwoBlocks, path, content), "the first block can be extracted");
    checkEqual(path, "src/main.cpp", "the extracted path is the first block's path");
    check(!extractFirstFileBlock("nothing", path, content), "extraction fails when there is no block");
}

void testParseProjectPlan()
{
    const char* good = R"({"project_name":"My App","kind":"gui","window_class":"MyWin","window_title":"My Title",
        "expected_stdout":[],"files":[{"path":"src/main.cpp","purpose":"entry"},{"path":"src/win.cpp","purpose":"window"}]})";
    const ProjectPlan plan = parseProjectPlan(good);
    check(plan.valid, "a well formed plan is accepted");
    checkEqual(plan.projectName, "My_App", "the project name is sanitised into an identifier");
    check(plan.kind == TargetKind::Gui, "the plan kind is gui");
    checkEqual(plan.windowClass, "MyWin", "the window class is read");
    checkEqual(plan.windowTitle, "My Title", "the window title is read");
    check(plan.files.size() == 2, "the plan lists two files");

    const std::string fenced = "```json\n" + std::string(good) + "\n```";
    check(parseProjectPlan(fenced).valid, "a fenced plan is accepted");

    const char* console = R"({"project_name":"P","kind":"console","window_class":"","window_title":"",
        "expected_stdout":["hello world"],"files":[{"path":"src/a.cpp","purpose":"a"},{"path":"src/b.h","purpose":"b"}]})";
    const ProjectPlan consolePlan = parseProjectPlan(console);
    check(consolePlan.valid, "a console plan is accepted");
    check(consolePlan.kind == TargetKind::Console, "the console plan kind is read");
    check(consolePlan.expectedStdout.size() == 1, "the expected stdout is read");

    check(!parseProjectPlan("not json at all").valid, "a plan that is not JSON is rejected");
    check(!parseProjectPlan("{\"files\":[]}").valid, "a plan with no files is rejected");

    const char* oneFile = R"({"project_name":"P","kind":"console","expected_stdout":["x"],
        "files":[{"path":"src/a.cpp","purpose":"a"}]})";
    check(!parseProjectPlan(oneFile).valid, "a plan with a single file is rejected");

    const char* escaping = R"({"project_name":"P","kind":"console","expected_stdout":["x"],
        "files":[{"path":"../../etc/passwd","purpose":"a"},{"path":"src/b.cpp","purpose":"b"}]})";
    check(!parseProjectPlan(escaping).valid, "a plan with an escaping path is rejected");
}

void testPathSafety()
{
    check(isSafeRelativePath("src/main.cpp"), "a normal relative path is allowed");
    check(isSafeRelativePath("src\\win\\main.cpp"), "a windows relative path is allowed");
    check(!isSafeRelativePath("../outside.cpp"), "a parent escape is blocked");
    check(!isSafeRelativePath("src/../../outside.cpp"), "a nested parent escape is blocked");
    check(!isSafeRelativePath("..\\outside.cpp"), "a windows parent escape is blocked");
    check(!isSafeRelativePath("/etc/passwd"), "an absolute path is blocked");
    check(!isSafeRelativePath("C:\\Windows\\system32\\x.cpp"), "a drive letter path is blocked");
    check(!isSafeRelativePath(""), "an empty path is blocked");
}

void testEntryPointDetection()
{
    std::vector<std::pair<std::string, std::string>> files;
    files.emplace_back("src/main.cpp", "int APIENTRY wWinMain(HINSTANCE h, HINSTANCE p, LPWSTR c, int s) { return 0; }");
    check(detectEntryPointKind(files) == EntryPointKind::Gui, "a wWinMain entry point is detected");

    files.clear();
    files.emplace_back("src/main.cpp", "int main() { return 0; }");
    check(detectEntryPointKind(files) == EntryPointKind::Console, "a main entry point is detected");

    files.clear();
    files.emplace_back("src/other.h", "int main();");
    check(detectEntryPointKind(files) == EntryPointKind::Unknown, "a declaration in a header is not an entry point");
}

void testCMakeRenderer()
{
    ProjectPlan plan;
    plan.projectName = "Demo";
    plan.kind = TargetKind::Gui;
    plan.files.push_back({"src/main.cpp", "entry"});
    plan.files.push_back({"src/app.h", "header"});

    const std::string gui = renderCMakeLists(plan, "Demo", EntryPointKind::Gui);
    check(gui.find("add_executable(Demo WIN32") != std::string::npos, "a gui target uses the WIN32 subsystem");
    check(gui.find("src/main.cpp") != std::string::npos, "the source file is listed");
    check(gui.find("src/app.h") == std::string::npos, "a header is not listed as a source");
    check(gui.find("/utf-8") != std::string::npos, "the utf-8 compiler option is emitted for MSVC");

    const std::string console = renderCMakeLists(plan, "Demo", EntryPointKind::Console);
    check(console.find("add_executable(Demo WIN32") == std::string::npos, "a console target does not use WIN32");
    check(console.find("add_executable(Demo\n") != std::string::npos, "a console target is declared without a subsystem");
}

void testDiagnosticParsing()
{
    const char* log = R"(C:\proj\src\main.cpp(12,5): error C2065: 'computeSum': undeclared identifier
C:\proj\src\main.cpp(12,5): warning C4101: 'unused': unreferenced local variable
LINK : error LNK2019: unresolved external symbol main referenced in function "mainCRTStartup"
main.obj : error LNK2001: unresolved external symbol _wWinMain referenced
)";

    const auto errors = parseMsvcErrors(log);
    check(errors.size() == 3, "three errors are found and the warning is ignored");
    if (errors.size() == 3) {
        check(errors[0].kind == DiagnosticKind::Compile, "the first diagnostic is a compile error");
        checkEqual(errors[0].code, "C2065", "the compile error code is read");
        check(errors[0].line == 12, "the compile error line is read");
        check(errors[0].column == 5, "the compile error column is read");
        check(errors[0].file.find("main.cpp") != std::string::npos, "the compile error file is read");

        check(errors[1].kind == DiagnosticKind::Link, "the LINK error is classified as a link error");
        checkEqual(errors[1].code, "LNK2019", "the linker error code is read");
        checkEqual(errors[1].file, "LINK", "the linker reports its own pseudo-file name");

        check(errors[2].kind == DiagnosticKind::Link, "the object file error is classified as a link error");
        checkEqual(errors[2].code, "LNK2001", "the second linker error code is read");
        checkEqual(errors[2].file, "main.obj", "the object file is read");
    }

    check(buildOutputHasErrors(log), "the build output is recognised as failing");
    check(!buildOutputHasErrors("everything is fine"), "a clean log is not a failure");
    check(parseMsvcErrors("").empty(), "an empty log yields no diagnostics");
}

void testFailureClassification()
{
    CompilerError err;
    err.kind = DiagnosticKind::Link;
    err.code = "LNK2019";
    err.message = "unresolved external symbol main referenced";
    check(classifyDiagnostic(err) == FailureClass::UnresolvedExternal, "an unresolved external is classified");

    err.kind = DiagnosticKind::Compile;
    err.code = "C2143";
    err.message = "syntax error: missing ';' before '<'";
    check(classifyDiagnostic(err) == FailureClass::Template, "a missing ';' before '<' is a template error");

    err.code = "C2143";
    err.message = "syntax error: missing ')'";
    check(classifyDiagnostic(err) == FailureClass::Syntax, "a missing ')' is a syntax error");

    err.code = "C3861";
    err.message = "'foo': identifier not found";
    check(classifyDiagnostic(err) == FailureClass::MissingSymbol, "an unknown identifier is a missing symbol");

    err.kind = DiagnosticKind::Link;
    err.code = "LNK1104";
    err.message = "cannot open file 'foo.obj'";
    check(classifyDiagnostic(err) == FailureClass::Configuration, "an unopenable object file is a configuration error");
}

void testFingerprint()
{
    const char* logA = "a.cpp(1,1): error C2065: 'x': undeclared identifier\n";
    const char* logB = "a.cpp(1,1): error C2065: 'x': undeclared identifier\n";
    const char* logC = "a.cpp(2,1): error C2065: 'y': undeclared identifier\n";

    const auto a = parseMsvcErrors(logA);
    const auto b = parseMsvcErrors(logB);
    const auto c = parseMsvcErrors(logC);

    checkEqual(diagnosticsFingerprint(a), diagnosticsFingerprint(b), "identical diagnostics share a fingerprint");
    check(diagnosticsFingerprint(a) != diagnosticsFingerprint(c), "different diagnostics have different fingerprints");
}

void testProcessRunner()
{
    const ProcessResult ok = ProcessRunner::run("cmd.exe", {"/c", "echo RAWRXD_PROBE_OK"}, ".", 30000);
    check(ok.started, "a process starts");
    check(ok.exitCode == 0, "a successful process reports exit code 0");
    check(ok.stdoutText.find("RAWRXD_PROBE_OK") != std::string::npos, "stdout is captured");
    check(!ok.timedOut, "a fast process does not time out");

    const ProcessResult missing = ProcessRunner::run("definitely-not-a-real-command-42.exe", {}, ".", 10000);
    check(!missing.started, "a missing executable is reported as not started");
    check(!missing.error.empty(), "a missing executable reports an error");
    check(missing.exitCode == -1, "a missing executable reports exit code -1");

    const ProcessResult failing = ProcessRunner::run("cmd.exe", {"/c", "exit 3"}, ".", 30000);
    check(failing.started, "a failing process still starts");
    check(failing.exitCode == 3, "the exit code of a failing process is reported");

    const ProcessResult slow = ProcessRunner::run("cmd.exe", {"/c", "ping -n 30 127.0.0.1 > nul"}, ".", 1500);
    check(slow.timedOut, "a process that exceeds its timeout is reported as timed out");
    check(slow.killed, "a timed out process is killed");
}

void testHttpClient()
{
    // Port 9 (discard) is not expected to answer, so the client must report a
    // failure rather than an empty success.
    const HttpResponse response = HttpClient::get("http://127.0.0.1:9/should-fail", 3000);
    check(!response.ok, "a request to a dead port fails");
    check(!response.error.empty(), "a failed request reports an error");

    const HttpResponse bad = HttpClient::get("not-a-url", 3000);
    check(!bad.ok, "a malformed url fails");
}

void testMutationLedger()
{
    const fs::path dir = fs::temp_directory_path() / "rawrxd_agentcore_ledger_test";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    const fs::path ledgerPath = dir / "ledger.jsonl";

    MutationLedger ledger(ledgerPath.string());
    MutationRecord record;
    record.path = "src/main.cpp";
    record.action = "create";
    record.reason = "generated";
    record.sha256After = "abc";
    record.bytesAfter = 42;

    std::string error;
    check(ledger.record(record, error), "a mutation is recorded");
    check(ledger.records().size() == 1, "the ledger keeps the record");

    record.path = "src/win.cpp";
    record.action = "replace";
    check(ledger.record(record, error), "a second mutation is recorded");

    std::ifstream in(ledgerPath, std::ios::binary);
    std::ostringstream buffer;
    buffer << in.rdbuf();
    const std::string contents = buffer.str();

    check(contents.find("src/main.cpp") != std::string::npos, "the ledger file records the path");
    check(contents.find("src/win.cpp") != std::string::npos, "the ledger file records the second path");

    size_t lineCount = 0;
    for (const char c : contents) {
        if (c == '\n') {
            ++lineCount;
        }
    }
    check(lineCount == 2, "the ledger file is append-only, one line per mutation");

    fs::remove_all(dir, ec);
}

void testToolchainDetection()
{
    const Toolchain tc = detectToolchain();
    check(!tc.detail.empty(), "the toolchain reports what it found");
    std::cout << "      toolchain: " << tc.detail << "\n";
}

void testAuthorizationGate()
{
    // A source file in the project is writable.
    check(AuthorizationGate::checkFileWrite("src/main.cpp").allowed, "a C++ source file is writable");
    check(AuthorizationGate::checkFileWrite("src/app.h").allowed, "a C++ header is writable");
    check(AuthorizationGate::checkFileWrite("src/app.hpp").allowed, "a C++ header with an .hpp extension is writable");

    // Anything that escapes the project is refused.
    check(!AuthorizationGate::checkFileWrite("../outside.cpp").allowed, "a parent escape is refused");
    check(!AuthorizationGate::checkFileWrite("src/../../outside.cpp").allowed, "a nested parent escape is refused");
    check(!AuthorizationGate::checkFileWrite("/etc/passwd").allowed, "an absolute path is refused");
    check(!AuthorizationGate::checkFileWrite("C:\\Windows\\system32\\x.cpp").allowed, "a drive letter path is refused");
    check(!AuthorizationGate::checkFileWrite("").allowed, "an empty path is refused");

    // The agent may not introduce something the machine would run.
    check(!AuthorizationGate::checkFileWrite("src/run.bat").allowed, "a batch file is refused");
    check(!AuthorizationGate::checkFileWrite("src/run.ps1").allowed, "a PowerShell script is refused");
    check(!AuthorizationGate::checkFileWrite("src/run.js").allowed, "a script is refused");
    check(!AuthorizationGate::checkFileWrite("payload.exe").allowed, "an executable is refused");
    check(!AuthorizationGate::checkFileWrite("src/payload.dll").allowed, "a library is refused");

    // A file with no extension is refused: it is not source.
    check(!AuthorizationGate::checkFileWrite("src/Makefile").allowed, "a file with no extension is refused");

    // The command allowlist.
    check(AuthorizationGate::checkCommand("cmake.exe").allowed, "cmake is on the command allowlist");
    check(AuthorizationGate::checkCommand("C:\\Program Files\\CMake\\bin\\cmake.exe").allowed,
          "cmake is allowed by its full path");
    check(AuthorizationGate::checkCommand("cl.exe").allowed, "the compiler is on the command allowlist");
    check(!AuthorizationGate::checkCommand("powershell.exe").allowed, "PowerShell is not on the command allowlist");
    check(!AuthorizationGate::checkCommand("cmd.exe /c del").allowed, "a command with arguments is not matched as a name");
    check(!AuthorizationGate::checkCommand("").allowed, "an empty command is refused");
}

void testUnresolvedIncludeDetection()
{
    std::vector<std::pair<std::string, std::string>> files;
    files.emplace_back("src/main.cpp", "#include \"app.h\"\n#include <iostream>\n#include <windows.h>\nint main(){}");
    files.emplace_back("src/app.h", "#pragma once\nint run();");
    check(findUnresolvedIncludes(files).empty(), "resolvable includes are accepted");

    files.emplace_back("src/other.cpp", "#include \"CWindow.h\"\n#include <vector>\n");
    const auto problems = findUnresolvedIncludes(files);
    check(problems.size() == 1, "an include that names no known header is caught");
    if (!problems.empty()) {
        checkEqual(problems[0].header, "CWindow.h", "the offending header is named");
        checkEqual(problems[0].file, "src/other.cpp", "the file that contains it is named");
    }

    files.emplace_back("src/third.cpp", "#include <made_up_header.h>\n");
    const auto angle = findUnresolvedIncludes(files);
    check(angle.size() == 2, "an angle-bracket include of an unknown header is caught too");
}

void testToolContract()
{
    ToolSession session;
    session.sessionId = "session-1";
    session.turnId = "turn-001";
    session.permittedTools = {"write_file", "apply_patch", "build_project"};
    session.policyDigest = policyDigestOf(session.permittedTools);

    // The versioned envelope.
    ToolRequest request;
    ToolDecision decision = parseToolRequest(
        R"({"schema_version":"rawrxd.tool/1","turn_id":"turn-001","tool":"apply_patch","arguments":{"path":"src/main.cpp","diff":"@@"}})",
        request);
    check(decision.accepted(), "the versioned envelope is accepted");
    checkEqual(request.origin, "envelope", "the envelope form is recognised");
    checkEqual(request.tool, "apply_patch", "the tool is read");
    check(request.arguments.size() == 2, "the arguments are read");

    // The legacy flat form.
    ToolRequest flat;
    decision = parseToolRequest(R"({"tool":"read","path":"src/main.cpp"})", flat);
    check(decision.accepted(), "the legacy flat form is accepted");
    checkEqual(flat.origin, "legacy-flat", "the legacy flat form is recognised");
    checkEqual(flat.tool, "read", "the legacy tool is read");
    check(flat.arguments.size() == 1, "the legacy arguments are read");

    // The legacy file-block form.
    ToolRequest block;
    decision = parseToolRequest("=== FILE: src/main.cpp ===\n```cpp\nint main(){return 0;}\n```\n=== END FILE ===", block);
    check(decision.accepted(), "the legacy file block is accepted");
    checkEqual(block.origin, "legacy-fileblock", "the legacy file block is recognised");
    checkEqual(block.tool, "write_file", "the file block becomes a write");

    // Malformed input is refused rather than guessed at.
    ToolRequest broken;
    check(!parseToolRequest("not a request", broken).accepted(), "a request that is neither JSON nor a file block is refused");
    check(!parseToolRequest("{\"path\":\"x\"}", broken).accepted(), "a request that names no tool is refused");
    check(!parseToolRequest(R"({"schema_version":"rawrxd.tool/99","tool":"read"})", broken).accepted(),
          "an unsupported schema version is refused");

    // Authorisation is bound to the session, not to what the model says.
    ToolRequest wrongTurn = request;
    wrongTurn.turnId = "turn-999";
    const ToolDecision turnDecision = authorizeToolRequest(wrongTurn, session);
    check(!turnDecision.accepted(), "a request that claims another turn is refused");
    check(turnDecision.status == ToolRequestStatus::RejectedTurn, "the refusal names the turn");

    ToolRequest wrongPolicy = request;
    wrongPolicy.policyDigest = "not-the-policy";
    const ToolDecision policyDecision = authorizeToolRequest(wrongPolicy, session);
    check(!policyDecision.accepted(), "a request that claims another policy is refused");
    check(policyDecision.status == ToolRequestStatus::RejectedPolicy, "the refusal names the policy");

    ToolRequest unknownTool = request;
    unknownTool.tool = "delete_everything";
    const ToolDecision toolDecision = authorizeToolRequest(unknownTool, session);
    check(!toolDecision.accepted(), "a tool that is not permitted is refused");
    check(toolDecision.status == ToolRequestStatus::RejectedUnknownTool, "the refusal names the tool");

    // A request that states no turn and no policy inherits the session's, and
    // is authorised. It still cannot widen the authority.
    ToolRequest inherited;
    parseToolRequest(R"({"tool":"write_file","arguments":{"path":"src/main.cpp"}})", inherited);
    check(authorizeToolRequest(inherited, session).accepted(), "a request without a turn inherits the session's");

    // The permitted request is authorised.
    check(authorizeToolRequest(request, session).accepted(), "a request that matches the session is authorised");

    // The request hash is stable and distinguishes different requests.
    checkEqual(hashToolRequest(request), hashToolRequest(request), "the request hash is stable");
    ToolRequest different = request;
    different.arguments.front().second = "something else";
    check(hashToolRequest(request) != hashToolRequest(different), "a different request hashes differently");
}

void testToolReceipt()
{
    const fs::path dir = fs::temp_directory_path() / "rawrxd_agentcore_receipt_test";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    const fs::path path = dir / "receipt.json";

    ToolReceipt receipt;
    receipt.sessionId = "session-1";
    receipt.turnId = "turn-001";
    receipt.tool = "write_file";
    receipt.policyDigest = "abc";
    receipt.requestHash = "def";
    receipt.result = "applied";
    receipt.detail = "the write was authorised";
    receipt.executedUtc = "2026-10-20T00:00:00Z";

    std::string error;
    check(writeToolReceiptAtomic(path.string(), receipt, error), "a receipt is written");
    check(fs::exists(path), "the receipt file exists");

    std::ifstream in(path, std::ios::binary);
    std::ostringstream buffer;
    buffer << in.rdbuf();
    const std::string contents = buffer.str();
    check(contents.find("\"schema_version\": \"rawrxd.tool.receipt/1\"") != std::string::npos,
          "the receipt records its schema version");
    check(contents.find("\"turn_id\": \"turn-001\"") != std::string::npos, "the receipt records the turn");
    check(contents.find("\"result\": \"applied\"") != std::string::npos, "the receipt records the result");

    // The temporary file is not left behind.
    check(!fs::exists(fs::path(path.string() + ".tmp")), "the temporary file is not left behind");

    fs::remove_all(dir, ec);
}

} // namespace

int main()
{
    testParseFileBlocks();
    testParseProjectPlan();
    testPathSafety();
    testEntryPointDetection();
    testCMakeRenderer();
    testDiagnosticParsing();
    testFailureClassification();
    testFingerprint();
    testProcessRunner();
    testHttpClient();
    testMutationLedger();
    testToolchainDetection();
    testAuthorizationGate();
    testUnresolvedIncludeDetection();
    testToolContract();
    testToolReceipt();

    std::cout << "\nRESULTS: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
