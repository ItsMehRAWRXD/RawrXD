#pragma once
// The zero-to-EXE pipeline: one prompt in, a launched and verified Windows
// executable out.
//
// The pipeline is deliberately dependency-free (C++20 standard library plus the
// Win32 API). It is the no-Qt form of the pieces that already exist in the
// tree in Qt form:
//
//   * model invocation   -> src/agent/model_invoker.cpp   (ModelInvoker, Qt networking)
//   * plan parsing       -> src/agent/model_invoker.cpp   (ModelInvoker::parsePlan)
//   * action execution   -> src/agent/action_executor.cpp (ActionExecutor, Qt QProcess)
//   * build action       -> src/agent/action_executor.cpp (ActionExecutor::handleRunBuild)
//
// The stages are:
//
//   1. PLAN      the model turns the request into a project plan (files, kind,
//                window identity, expected console output).
//   2. GENERATE  the model writes each file, headers first, then sources with
//                the headers in context so the signatures agree.
//   3. WRITE     the files land on disk and a CMakeLists.txt is synthesised
//                deterministically, so the project is openable in the IDE.
//   4. BUILD     CMake configures and builds the project with the detected
//                MSVC toolchain.
//   5. REPAIR    if the build failed, the compiler and linker diagnostics are
//                handed back to the model, the offending file is regenerated,
//                and the build is retried. Every round is recorded as
//                telemetry, and the loop is trapped so it cannot spin.
//   6. RUN       the produced executable is launched.
//   7. VERIFY    a console target is checked for its expected stdout and exit
//                code; a GUI target is checked for a real top-level window
//                owned by the launched process, which is then closed.

#include "tool_contract.hpp"
#include "toolchain.hpp"

#include <string>
#include <vector>

namespace rawrxd::agentcore {

enum class TargetKind {
    Console,
    Gui
};

struct PlannedFile {
    std::string path;    // project-relative, e.g. "src/main.cpp"
    std::string purpose; // one line from the plan
};

struct ProjectPlan {
    bool valid = false;
    std::string projectName;
    TargetKind kind = TargetKind::Console;
    std::string windowClass;       // GUI only
    std::string windowTitle;       // GUI only
    std::vector<std::string> expectedStdout; // console only
    std::vector<PlannedFile> files;
    std::string error;
};

// What kind of entry point the generated code actually uses. The build file is
// synthesised from this, not from the plan, because a GUI subsystem flag on a
// `main` entry point produces an unlinkable project and a `main` flag on a
// `wWinMain` entry point produces the same.
enum class EntryPointKind {
    Unknown,
    Console,
    Gui
};

EntryPointKind detectEntryPointKind(const std::vector<std::pair<std::string, std::string>>& files);

struct BuildOutcome {
    bool success = false;
    int exitCode = -1;
    std::string output; // combined stdout and stderr
    std::vector<CompilerError> errors;
    std::string executablePath;
    unsigned long long durationMs = 0;
    int repairRounds = 0;
};

// One telemetry record for one repair round.
struct RepairRound {
    int round = 0;
    std::vector<std::string> errorCodes;   // e.g. {"C2065", "LNK2019"}
    std::string fingerprint;                // stable signature of this round's diagnostics
    std::vector<std::string> filesChanged;  // files whose content was replaced
    bool madeProgress = false;              // at least one file's content actually changed
    bool diagnosticsChanged = false;        // the diagnostic fingerprint differs from the previous round
    bool stalled = false;                   // no progress and no change in diagnostics
    bool aborted = false;                   // the loop gave up on this round
    bool repeated = false;                  // the same failure signature came back
    std::size_t patchBytes = 0;             // how much source the round changed
    std::string error;
    unsigned long long durationMs = 0;
    unsigned long long modelCalls = 0;
};

// How a failure was classified. The classification decides which repair
// strategy is used: a file-scoped repair for a compile error, a project-scoped
// repair for a linker error.
enum class FailureClass {
    None,
    Syntax,
    Template,
    MissingSymbol,
    UnresolvedExternal,
    Configuration,
    Runtime
};

const char* failureClassName(FailureClass cls);

// Classifies one diagnostic.
FailureClass classifyDiagnostic(const CompilerError& err);

struct RunOutcome {
    bool launched = false;
    int exitCode = -1;
    bool timedOut = false;
    std::string stdoutText;
    std::string stderrText;
    bool windowFound = false;
    std::string windowClass;
    std::string windowTitle;
    bool closedCleanly = false; // the process exited after its window was closed
    std::string error;
    unsigned long long durationMs = 0;
};

struct StepRecord {
    std::string name;
    bool ok = false;
    unsigned long long durationMs = 0;
    std::string detail;
};

struct PipelineOptions {
    std::string prompt;
    std::string outputDir;
    std::string model = "deepseek-coder-v2:16b";
    std::string ollamaEndpoint = "http://127.0.0.1:11434";
    int maxRepairRounds = 4;
    int modelTimeoutMs = 600000;
    int buildTimeoutMs = 600000;
    int runTimeoutMs = 30000;
    int windowProbeMs = 15000; // how long to wait for a GUI window to appear
    int maxStalledRounds = 2;  // how many rounds without progress end the loop
    int maxRepeatedFailures = 3; // how many times the same failure may repeat
    std::size_t maxPatchBytes = 262144;    // how much source one repair round may change
    bool injectFault = false;  // inject a compile error after generation
    std::string ledgerPath;    // append-only JSON Lines record of every file mutation
    std::string telemetryPath; // append-only JSON Lines record of every repair round
    std::string receiptLogPath; // append-only JSON Lines record of every tool receipt
};

struct PipelineResult {
    bool success = false;
    std::string failedStage;
    std::string error;
    ProjectPlan plan;
    std::vector<std::string> generatedFiles;
    BuildOutcome build;
    RunOutcome run;
    std::vector<RepairRound> repairRounds;
    std::vector<StepRecord> steps;
    std::string executablePath;
    std::string executableSha256;
    unsigned long long executableSize = 0;
    std::string modelUsed;
    unsigned long long modelCalls = 0;
    unsigned long long modelPromptTokens = 0;
    unsigned long long modelEvalTokens = 0;
    EntryPointKind entryPoint = EntryPointKind::Unknown;
    bool planKindMismatch = false;
    std::string toolchainDetail;
    FailureClass failureClass = FailureClass::None;
    std::string mutationLedgerPath;
    bool rollbackPerformed = false;         // the project was restored after an abort
    std::vector<std::string> rolledBackFiles;
    std::vector<std::string> blockedOperations; // operations the authorisation gate refused
    bool repeatedFailureAbort = false;      // the loop stopped because the same failure kept coming back
    std::string toolReceiptLogPath;
    unsigned long long toolRequests = 0;
    unsigned long long toolRequestsRejected = 0;
};

// Renders the run receipt as JSON. The receipt is the authoritative record of
// the run: what was generated, what the compiler said, what the repair loop
// did, what the binary is, and what was verified.
std::string renderReceipt(const PipelineResult& result);

// ---------------------------------------------------------------------------
// Parsing helpers. They are exposed so the unit test can cover them without
// needing a model or a compiler.
// ---------------------------------------------------------------------------

// Parses the plan JSON. Accepts a bare JSON object or one wrapped in a
// ```json fence, which is what models tend to emit.
ProjectPlan parseProjectPlan(const std::string& text);

// Splits a model response into file blocks. The format is:
//
//   === FILE: src/main.cpp ===
//   ```cpp
//   ...content...
//   ```
//   === END FILE ===
//
// A fence is optional. Returns (path, content) pairs in the order they appear.
std::vector<std::pair<std::string, std::string>> parseFileBlocks(const std::string& text);

// Takes the first file block and returns its content. Used by the repair stage,
// where only one file is regenerated.
bool extractFirstFileBlock(const std::string& text, std::string& pathOut, std::string& contentOut);

// Builds the CMakeLists.txt for a plan. Synthesised deterministically so the
// build does not depend on the model getting the file list right.
std::string renderCMakeLists(const ProjectPlan& plan, const std::string& projectName, EntryPointKind entryPoint);

// Rejects paths that escape the output directory or that are absolute.
bool isSafeRelativePath(const std::string& path);

// Produces a stable signature for a set of diagnostics, so two rounds that
// failed the same way can be recognised as a stalled loop.
std::string diagnosticsFingerprint(const std::vector<CompilerError>& errors);

// An include directive that names a header the project does not have and the
// toolchain does not provide.
struct UnresolvedInclude {
    std::string file;    // the file that contains the include
    std::string header;  // the header name, without the angle or quote marks
    bool systemStyle = false;
};

// Finds include directives that cannot resolve.
//
// This is the deterministic pre-build check. A model that writes
// `#include "CWindow.h"` produces a project that cannot compile, and the
// compiler error that comes back is late and vague. Catching it here means
// the repair loop is handed a precise statement of what is wrong instead of
// a generic "cannot open include file" that it has to reason about.
std::vector<UnresolvedInclude> findUnresolvedIncludes(const std::vector<std::pair<std::string, std::string>>& files);

// ---------------------------------------------------------------------------
// The pipeline.
// ---------------------------------------------------------------------------

class ZeroToExePipeline {
public:
    explicit ZeroToExePipeline(PipelineOptions options);

    // Runs every stage. Never throws; a failure is reported in the result.
    PipelineResult run();

private:
    bool planProject(PipelineResult& result);
    bool generateSources(PipelineResult& result);
    bool preflightIncludes(PipelineResult& result);
    bool windowIdentityPresent() const;
    bool writeProject(PipelineResult& result);
    bool buildProject(PipelineResult& result);
    bool repairProject(PipelineResult& result, int round);
    bool runExecutable(PipelineResult& result);
    bool verifyConsole(PipelineResult& result);
    bool verifyGui(PipelineResult& result);

    // Restores every generated file to the content it had when it was first
    // written, and records the restoration in the mutation ledger. This is the
    // rollback that leaves the project pristine after an aborted repair run.
    bool rollbackToGenerated(PipelineResult& result);

    // Calls the model and returns the raw completion text. Empty string on
    // failure, with the reason in `errorOut`.
    std::string callModel(const std::string& systemPrompt, const std::string& userPrompt, std::string& errorOut);

    // Turns a proposed file write into an authorised tool request and records
    // a durable receipt for it. Returns false when the request is refused.
    bool authorizeWrite(const std::string& path, const std::string& content, std::string& reasonOut);

    // Appends one JSON telemetry line per repair round to the telemetry log.
    void appendTelemetry(const RepairRound& round);

    // Appends one tool receipt to the receipt log.
    void appendToolReceipt(const ToolReceipt& receipt);

    PipelineOptions m_options;
    PipelineResult m_result;
    Toolchain m_toolchain;
    ToolSession m_session;
    std::vector<std::pair<std::string, std::string>> m_fileContents; // path -> content
    std::vector<std::pair<std::string, std::string>> m_generatedContents; // path -> content as first written
    std::string m_telemetryPath;
};

} // namespace rawrxd::agentcore
