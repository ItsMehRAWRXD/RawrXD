#pragma once
// Authorisation gate for the agent's tool execution.
//
// The repair loop may only change files inside the project it was given, and
// only files of a kind that are source. The gate is the check that decides
// this, and it is the only thing in the pipeline allowed to say yes to a
// mutation.
//
// Parsing diagnostics never reaches this gate directly: the diagnostics are
// evidence, and the evidence is turned into a proposed change, and the
// proposed change is what gets checked here.

#include <string>

namespace rawrxd::agentcore {

struct AuthorizationDecision {
    bool allowed = false;
    std::string reason; // why it was allowed, or why it was refused
};

class AuthorizationGate {
public:
    // Checks a write of a project-relative path.
    //
    // Refused: absolute paths, paths that escape the project with "..",
    // paths with no extension, and executable or script extensions. A source
    // file is something the compiler reads; a script is something the machine
    // runs, and the agent is not allowed to introduce one.
    static AuthorizationDecision checkFileWrite(const std::string& projectRelativePath);

    // Checks a command the agent wants to run.
    //
    // The allowlist is deliberately tiny: the CMake that drives the build, the
    // MSVC compiler and linker, and the shell that hosts the toolchain's own
    // batch files. Anything else has to be authorised by the caller.
    static AuthorizationDecision checkCommand(const std::string& command);
};

} // namespace rawrxd::agentcore
