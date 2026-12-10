// The agent loop, driven by the engine.
//
// The loop itself is in core/AgentLoop.cpp, and it does not know where the
// model's reply comes from. This file is where the reply comes from: the
// engine, the tokenizer and the same run path the command line uses.
//
// The two are separate so that the loop can be exercised end to end
// without a model, a GPU or an engine: a test supplies its own turns and
// gets the same loop, the same tools, the same gate, the same ledger and
// the same rollback.

#include "core/AgentLoop.hpp"

#include "core/RunCommand.hpp"
#include "Deep2Engine.hpp"

#include <exception>
#include <iostream>
#include <string>

namespace deep2 {

int RunAgentLoop(Deep2Engine& engine, const Deep2Rom::Inference::GgufTokenizer& tokenizer,
                 const RunOptions& options, const std::string& modelPath) {
    // The real turn: the engine, the tokenizer and the same run path the
    // command line uses.
    TurnSource turn = [&engine, &tokenizer, &options](const std::string& prompt, bool& ok,
                                                      std::string& whyNot) -> std::string {
        const TurnOutput output = RunOneTurn(engine, tokenizer, options, prompt, false);
        ok = output.ok;
        whyNot = output.failureReason;
        return output.text;
    };

    AgentLoopReport report;
    const int exitCode = RunAgentLoopWith(options, turn, &report);

    // The receipt is written whether the run succeeded or failed. A run that
    // failed and left no record cannot be audited, and a run that succeeded
    // without one cannot be believed.
    if (!options.receiptPath.empty()) {
        WriteAgentReceipt(options.receiptPath, options, modelPath, report);
        if (!options.quiet) {
            std::cerr << "[AGENT] receipt=" << options.receiptPath << "\n";
        }
    }
    return exitCode;
}

} // namespace deep2
