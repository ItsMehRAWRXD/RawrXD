#pragma once
// Toolchain discovery and build-driving, with no Qt.
//
// The IDE's own build path (src/win32app/Win32IDE.cpp) and the agent's build
// action (src/agent/action_executor.cpp, ActionExecutor::handleRunBuild) both
// shell out to CMake. This module does the same thing without Qt so the
// zero-to-EXE pipeline and its certification harness can run on a machine with
// no Qt installed.

#include <string>
#include <vector>

namespace rawrxd::agentcore {

struct Toolchain {
    bool found = false;
    std::string cmakePath;       // absolute path to cmake.exe
    std::string cmakeVersion;    // first line of `cmake --version`
    std::string vswherePath;     // absolute path to vswhere.exe
    std::string vsInstallPath;   // Visual Studio installation directory
    std::string vcvarsPath;      // absolute path to vcvars64.bat
    std::string generator;       // CMake generator to use
    std::string detail;          // human-readable description of what was found
};

// Locates CMake and the MSVC toolchain. Never throws; when nothing is found the
// returned Toolchain has found == false and a `detail` explaining what was
// looked for.
Toolchain detectToolchain();

// What produced a diagnostic. Compile errors name the file they came from;
// linker errors usually do not, and have to be repaired project-wide.
enum class DiagnosticKind {
    Compile,
    Link
};

// One compiler or linker diagnostic extracted from a build log.
struct CompilerError {
    std::string file;    // path as the compiler reported it; empty for linker errors
    int line = 0;
    int column = 0;
    std::string code;    // e.g. "C2065" or "LNK2019"
    std::string message; // human-readable text
    DiagnosticKind kind = DiagnosticKind::Compile;
};

// Extracts MSVC "error" diagnostics from a build log. Warnings are ignored:
// only errors stop a build. Both compiler errors (file(line,col): error Cxxxx)
// and linker errors (error LNKxxxx) are recognised.
//
// The extraction is done by the native MSVC diagnostic parser in
// rawrxd_msvc_diagnostics.hpp, which is the same component the repair state
// machine uses, so the tooling and the loop never disagree about what a
// diagnostic is.
std::vector<CompilerError> parseMsvcErrors(const std::string& buildOutput);

// Returns only the primary diagnostics: the ones most likely to be the cause
// rather than a consequence of it. Warnings and known summary diagnostics
// (LNK1120, C1003) are dropped. The full log is still kept by the caller; this
// is only what gets handed to the model, so a cascade cannot bury the root
// cause.
std::vector<CompilerError> primaryCompilerErrors(const std::string& buildOutput);

// True when the build output contains at least one MSVC error diagnostic.
bool buildOutputHasErrors(const std::string& buildOutput);

} // namespace rawrxd::agentcore
