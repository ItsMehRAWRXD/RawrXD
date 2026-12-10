#pragma once

// The parts of the agent loop that are worth testing on their own.
//
// The loop is a model talking to tools. Two things in it can be wrong
// without a model: the reading of what the model said, and the doing of
// what it asked for. Both are here so that a test can reach them without a
// model, a GPU or a network.
//
// This is not a second implementation of the tools. The functions declared
// here are the ones the loop calls, and the test calls the same ones.

#include "agentcore/mutation_ledger.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace deep2 {
namespace agentloop {

// The result of one tool call.
struct ToolResult {
    bool success = false;
    std::string output;
    std::string error;
};

// A write the loop made, and the content that was there before it.
//
// The list of these is the list of changes that have not been verified yet.
// A change leaves the list when a build or a test has proved it good, and it
// is undone when the run ends without that proof.
struct PendingWrite {
    std::string relativePath;
    std::string absolutePath;
    std::string previousContent;
    bool existed = false;
};

// The tool call inside a model reply.
//
// Several forms are accepted, because a model does not always answer in the
// form the prompt asked for. The tagged form and the element form win over
// the JSON form, and a reply with no call in it is a final answer.
struct ParsedReply {
    bool isTool = false;
    bool isFinal = false;
    std::string tool;
    std::string args;
    std::string text;
};

// The SHA-256 of a string, in the hex form the ledger records.
std::string Sha256Hex(const std::string& data);

// Read what a model said.
//
// The accepted forms are:
//   TOOL:<name> ARGS:<json>
//   <tool>name</tool> <args>{json}</args>
//   {"tool": "name", "args": {...}}
//   ANSWER:<the answer>
//
// A reply with none of these is the model's prose, and is returned as text.
ParsedReply ParseReply(const std::string& raw);

// Run one tool.
//
// The tools are read, search, list, write, edit, shell, build and test. The
// gate decides what may be written and what may be run, the ledger records
// the writes, and a write is kept aside so that a run that ends without a
// proof can undo it.
ToolResult DispatchTool(const std::string& tool,
                         const std::string& argsText,
                         const std::filesystem::path& workspace,
                         std::vector<PendingWrite>& pending,
                         rawrxd::agentcore::MutationLedger& ledger);

} // namespace agentloop
} // namespace deep2
