// The agent loop.
//
// It is the bounded loop that turns a request into tool calls and a final
// answer: the model asks for a tool, the tool runs, the result goes back
// into the context, and the model either asks for another tool or answers.
//
// ---------------------------------------------------------------------------
// What it is built on
// ---------------------------------------------------------------------------
//
// The tools are the ones the tree already has, and the decisions about what
// is allowed are the ones the tree already makes:
//
//   the authorisation gate   rawrxd::agentcore::AuthorizationGate
//   the process runner       rawrxd::agentcore::ProcessRunner
//   the mutation ledger      rawrxd::agentcore::MutationLedger
//   the toolchain            rawrxd::agentcore::detectToolchain
//   the diagnostics parser   rawrxd::agentcore::primaryCompilerErrors
//
// Nothing here decides what is allowed. The gate decides, the ledger
// records, and the runner runs. A tool that is not on the list is not
// implemented rather than refused at runtime, so the model cannot ask for
// something the loop would only say no to.
//
// ---------------------------------------------------------------------------
// The bounds
// ---------------------------------------------------------------------------
//
// A loop that can run forever is a loop that will. The bounds are:
//
//   the steps        --max-steps, and the loop stops there
//   the output       every tool result is truncated before it goes into the
//                     context, so a large file cannot eat the window
//   the files read   a read is capped, and a search returns a capped
//                     number of matches
//   the writes       a write is refused unless the gate allows it, and every
//                     write is recorded in the ledger
//
// ---------------------------------------------------------------------------
// The verification and the rollback
// ---------------------------------------------------------------------------
//
// A write is not a change that is kept because the model asked for it. A
// build or a test that passes is the proof that a change is good, and a
// change that has been proved is kept.
//
// A build or a test that fails does not undo the change, because the model
// has to be able to see the failure and repair it. The obligation to prove
// the change stays open, the change stays in place, and the failure is what
// the model sees next. A change that nothing has proved when the run ends
// is undone: the content that was there before is put back and the ledger
// records the rollback.

#pragma once

#include "core/RunCommand.hpp"

#include <functional>
#include <string>

// The engine and the tokenizer live outside the deep2 namespace.
struct Deep2Engine;
namespace Deep2Rom {
namespace Inference {
class GgufTokenizer;
} // namespace Inference
} // namespace Deep2Rom

namespace deep2 {

// One turn of the model.
//
// The loop asks for the model's next reply and gets one. The reply is the
// text the model wrote, and the two flags say whether the turn produced
// anything at all and why it did not when it did not.
//
// The real turn comes from the engine. A test supplies its own, so that the
// loop can be exercised end to end without a model: the tools, the gate,
// the ledger, the build and the rollback are all the real ones.
using TurnSource = std::function<std::string(const std::string& prompt, bool& ok,
                                              std::string& whyNot)>;

// What one tool call did.
//
// The trace is the evidence that the model actually drove the tools and
// not merely that the run finished.
struct AgentToolTrace {
    std::string tool;
    std::string arguments;
    bool        success = false;
    std::string error;
    std::string output;   // bounded: the receipt carries a prefix, not a dump
    bool        wasVerification = false;   // build or test
    bool        verificationPassed = false;
};

// What the run did.
//
// This is the observable outcome of a run, and it is what the receipt is
// built from. Every field is a fact about the run, not a claim about it.
struct AgentLoopReport {
    uint32_t steps = 0;
    uint32_t toolCalls = 0;
    uint32_t toolFailures = 0;
    uint32_t rollbacks = 0;
    uint32_t failedVerifications = 0;
    uint32_t verificationsPassed = 0;
    uint32_t loopBreaks = 0;   // the run stopped because a call repeated
    bool        finalAnswerSeen = false;
    std::string finalAnswer;
    std::string failureStage;
    std::string failureReason;
    std::string ledgerPath;
    std::vector<AgentToolTrace> trace;
};

// Run the agent loop for one request.
//
// It returns 0 when the model produced a final answer, and 1 when it did
// not: the loop ran out of steps, the model never produced a call it could
// use, or a tool failed in a way the loop could not recover from.
int RunAgentLoop(Deep2Engine& engine,
                 const Deep2Rom::Inference::GgufTokenizer& tokenizer,
                 const RunOptions& options,
                 const std::string& modelPath);

// Run the agent loop with the turn supplied by the caller.
//
// This is the same loop. The only thing that changes is where the model's
// reply comes from.
//
// The report is optional. When it is given, it is filled with what the run
// actually did.
int RunAgentLoopWith(const RunOptions& options, const TurnSource& turn,
                     AgentLoopReport* report = nullptr);

// Write the receipt for an agent run.
//
// The receipt is the run's evidence. It records what the run did, the tools
// it drove, and the provenance of the run as separate claims, so that a
// reader is entitled to believe exactly the parts that are true.
void WriteAgentReceipt(const std::string& receiptPath,
                       const RunOptions& options,
                       const std::string& modelPath,
                       const AgentLoopReport& report);

} // namespace deep2
