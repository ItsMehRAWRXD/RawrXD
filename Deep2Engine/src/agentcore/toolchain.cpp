// Toolchain discovery and build-driving, with no Qt. See toolchain.hpp.

#include "toolchain.hpp"

#include "process_runner.hpp"
#include "rawrxd_msvc_diagnostics.hpp"

#include <windows.h>

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace rawrxd::agentcore {
namespace {

namespace fs = std::filesystem;

std::string trim(const std::string& s)
{
    size_t begin = 0;
    while (begin < s.size() && std::isspace(static_cast<unsigned char>(s[begin]))) {
        ++begin;
    }
    size_t end = s.size();
    while (end > begin && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(begin, end - begin);
}

// Locates an executable on PATH.
std::string findOnPath(const std::string& name)
{
    // GetEnvironmentVariable is used instead of getenv so the lookup does not
    // depend on the CRT's environment block, and so the build stays clean
    // under /W4.
    char buffer[32768] = {0};
    const DWORD needed = GetEnvironmentVariableA("PATH", buffer, static_cast<DWORD>(sizeof(buffer)));
    if (needed == 0 || needed >= sizeof(buffer)) {
        return std::string();
    }

    std::stringstream paths(buffer);
    std::string dir;
    const char kSeparator = ';';
    while (std::getline(paths, dir, kSeparator)) {
        if (dir.empty()) {
            continue;
        }
        const fs::path candidate = fs::path(dir) / (name + ".exe");
        std::error_code ec;
        if (fs::exists(candidate, ec) && fs::is_regular_file(candidate, ec)) {
            return candidate.string();
        }
    }
    return std::string();
}

std::string readFirstLine(const std::string& path)
{
    std::ifstream in(path);
    if (!in) {
        return std::string();
    }
    std::string line;
    if (std::getline(in, line)) {
        return trim(line);
    }
    return std::string();
}

} // namespace

Toolchain detectToolchain()
{
    Toolchain tc;

    // --- CMake -------------------------------------------------------------
    const std::string cmakeOnPath = findOnPath("cmake");
    if (!cmakeOnPath.empty()) {
        tc.cmakePath = cmakeOnPath;
        const ProcessResult version = ProcessRunner::run(cmakeOnPath, {"--version"}, ".", 60000);
        if (version.started) {
            std::stringstream ss(version.stdoutText);
            std::string line;
            if (std::getline(ss, line)) {
                tc.cmakeVersion = trim(line);
            }
        }
    }

    // --- Visual Studio -----------------------------------------------------
    const char* kVswhereRelative =
        "C:\\Program Files (x86)\\Microsoft Visual Studio\\Installer\\vswhere.exe";
    if (fs::exists(kVswhereRelative)) {
        tc.vswherePath = kVswhereRelative;
        const ProcessResult result = ProcessRunner::run(
            tc.vswherePath,
            {"-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property",
             "installationPath"},
            ".", 60000);
        if (result.started && result.exitCode == 0) {
            const std::string installPath = trim(result.stdoutText);
            if (!installPath.empty()) {
                tc.vsInstallPath = installPath;
                const fs::path vcvars = fs::path(installPath) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat";
                std::error_code ec;
                if (fs::exists(vcvars, ec)) {
                    tc.vcvarsPath = vcvars.string();
                }
            }
        }
    }

    // --- Generator ---------------------------------------------------------
    // The Visual Studio generator is preferred because it locates the MSVC
    // toolchain on its own, without needing vcvars in the environment. Ninja is
    // the fallback and does need vcvars, which is why the batch driver below
    // exists.
    if (!tc.vsInstallPath.empty()) {
        tc.generator = "Visual Studio 17 2022";
    } else if (!findOnPath("ninja").empty()) {
        tc.generator = "Ninja";
    }

    tc.found = !tc.cmakePath.empty() && !tc.generator.empty();

    std::ostringstream detail;
    detail << "cmake=" << (tc.cmakePath.empty() ? "<not found>" : tc.cmakePath);
    if (!tc.cmakeVersion.empty()) {
        detail << " (" << tc.cmakeVersion << ")";
    }
    detail << "; vswhere=" << (tc.vswherePath.empty() ? "<not found>" : tc.vswherePath);
    detail << "; vs=" << (tc.vsInstallPath.empty() ? "<not found>" : tc.vsInstallPath);
    detail << "; vcvars64=" << (tc.vcvarsPath.empty() ? "<not found>" : tc.vcvarsPath);
    detail << "; generator=" << (tc.generator.empty() ? "<none>" : tc.generator);
    tc.detail = detail.str();

    return tc;
}

std::vector<CompilerError> parseMsvcErrors(const std::string& buildOutput)
{
    // The native MSVC diagnostic parser does the work. It is the component
    // that was written standalone and then integrated here, so the repair
    // loop and the tooling agree on what a diagnostic is.
    const std::vector<rawrxd::build::Diagnostic> parsed = rawrxd::build::parse_msvc_diagnostics(buildOutput);

    std::vector<CompilerError> errors;
    errors.reserve(parsed.size());
    for (const rawrxd::build::Diagnostic& d : parsed) {
        // Only errors stop a build. Warnings are still captured by the parser,
        // but they are not build failures and are not reported as such.
        if (d.severity == "warning") {
            continue;
        }
        CompilerError err;
        err.file = d.file;
        err.line = static_cast<int>(d.line);
        err.column = static_cast<int>(d.column);
        err.code = d.code;
        err.message = d.message;
        err.kind = (d.code.rfind("LNK", 0) == 0) ? DiagnosticKind::Link : DiagnosticKind::Compile;
        errors.push_back(err);
    }
    return errors;
}

std::vector<CompilerError> primaryCompilerErrors(const std::string& buildOutput)
{
    // The primary candidates are the diagnostics most likely to be the cause
    // rather than a consequence of it. The full log is still kept; this is
    // only what is handed to the model, so a cascade does not bury the root
    // cause in the prompt.
    const std::vector<rawrxd::build::Diagnostic> parsed = rawrxd::build::parse_msvc_diagnostics(buildOutput);
    const std::vector<rawrxd::build::Diagnostic> primary = rawrxd::build::primary_candidates(parsed);

    std::vector<CompilerError> errors;
    errors.reserve(primary.size());
    for (const rawrxd::build::Diagnostic& d : primary) {
        CompilerError err;
        err.file = d.file;
        err.line = static_cast<int>(d.line);
        err.column = static_cast<int>(d.column);
        err.code = d.code;
        err.message = d.message;
        err.kind = (d.code.rfind("LNK", 0) == 0) ? DiagnosticKind::Link : DiagnosticKind::Compile;
        errors.push_back(err);
    }
    return errors;
}

bool buildOutputHasErrors(const std::string& buildOutput)
{
    return !parseMsvcErrors(buildOutput).empty();
}

} // namespace rawrxd::agentcore
