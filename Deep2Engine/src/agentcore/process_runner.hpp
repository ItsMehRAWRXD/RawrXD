#pragma once
// Dependency-free process execution.
//
// This is the no-Qt port of the QProcess usage in src/agent/action_executor.cpp
// (ActionExecutor::executeCommand). The Qt version could not be reused by the
// build and certification tooling, which has to run on a machine with no Qt
// installed and no Qt available to link against.
//
// Behaviour preserved from the Qt original:
//   * a command that cannot be started reports an error instead of a fake
//     success,
//   * a command that exceeds its timeout is killed and reported as timed out,
//   * stdout and stderr are captured separately and returned to the caller.

#include <string>
#include <vector>

namespace rawrxd::agentcore {

struct ProcessResult {
    bool started = false;        // false when the process could not be created at all
    int exitCode = -1;           // process exit code; -1 when the process never ran
    bool timedOut = false;       // true when the process was killed for exceeding the timeout
    bool killed = false;         // true when the process tree was force-terminated
    std::string stdoutText;
    std::string stderrText;
    std::string error;           // non-empty only when the process could not be started
    unsigned long long durationMs = 0;
};

class ProcessRunner {
public:
    // Runs `command` with `args` in `workingDirectory`.
    //
    // `command` is either an absolute path to an executable or the bare name of
    // an executable that is resolved through PATH. A .bat/.cmd path is run
    // through cmd.exe, which is what vcvars64.bat requires.
    //
    // `timeoutMs` of 0 means "wait forever".
    static ProcessResult run(const std::string& command,
                             const std::vector<std::string>& args,
                             const std::string& workingDirectory,
                             unsigned timeoutMs);

    // Runs a batch file through cmd.exe and captures its output. The batch file
    // is responsible for any environment setup (for example calling vcvars64.bat)
    // because those environment changes only exist inside the child cmd process.
    static ProcessResult runBatch(const std::string& batchPath,
                                  const std::string& workingDirectory,
                                  unsigned timeoutMs);
};

} // namespace rawrxd::agentcore
