// Dependency-free process execution. See process_runner.hpp.
//
// Implementation notes:
//   * stdout and stderr are captured through temporary files rather than pipes.
//     Pipes need a reader thread to avoid deadlocking on a full pipe buffer;
//     files keep this a single-threaded, straightforward implementation.
//   * The command line is assembled with the standard Windows quoting rules
//     (CommandLineToArgvW rules) so arguments containing spaces survive.

#include "process_runner.hpp"

#include <windows.h>

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace rawrxd::agentcore {
namespace {

namespace fs = std::filesystem;

// Quotes one argument using the rules CommandLineToArgvW applies when it
// splits a command line back into arguments.
std::string quoteArg(const std::string& arg)
{
    if (!arg.empty() && arg.find_first_of(" \t\n\v\"") == std::string::npos) {
        return arg;
    }

    std::string out = "\"";
    for (size_t i = 0; i < arg.size(); ++i) {
        size_t backslashes = 0;
        while (i < arg.size() && arg[i] == '\\') {
            ++backslashes;
            ++i;
        }
        if (i == arg.size()) {
            // Trailing backslashes must be doubled so the closing quote is not
            // escaped.
            out.append(backslashes * 2, '\\');
            break;
        }
        if (arg[i] == '"') {
            out.append(backslashes * 2 + 1, '\\');
        } else {
            out.append(backslashes, '\\');
        }
        out.push_back(arg[i]);
    }
    out.push_back('"');
    return out;
}

std::string buildCommandLine(const std::string& command, const std::vector<std::string>& args)
{
    std::string line = quoteArg(command);
    for (const std::string& a : args) {
        line.push_back(' ');
        line += quoteArg(a);
    }
    return line;
}

std::wstring widen(const std::string& s)
{
    if (s.empty()) {
        return std::wstring();
    }
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), needed);
    return out;
}

std::string narrow(const std::wstring& s)
{
    if (s.empty()) {
        return std::string();
    }
    int needed = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::string readWholeFile(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return std::string();
    }
    std::ostringstream buffer;
    buffer << in.rdbuf();
    return buffer.str();
}

std::string tempFilePath(const char* tag)
{
    char buffer[MAX_PATH + 64] = {0};
    DWORD written = GetTempPathA(MAX_PATH, buffer);
    if (written == 0) {
        return std::string();
    }
    std::string dir(buffer, written);
    char name[MAX_PATH] = {0};
    if (GetTempFileNameA(dir.c_str(), tag, 0, name) == 0) {
        return std::string();
    }
    return std::string(name);
}

// Creates a file handle that the child process can inherit as stdout/stderr.
HANDLE createCaptureFile(std::string& path)
{
    path = tempFilePath("rxd");
    if (path.empty()) {
        return INVALID_HANDLE_VALUE;
    }
    HANDLE h = CreateFileA(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_TEMPORARY, nullptr);
    return h;
}

bool isBatchFile(const std::string& path)
{
    std::string ext = fs::path(path).extension().string();
    for (char& c : ext) {
        c = static_cast<char>(::tolower(static_cast<unsigned char>(c)));
    }
    return ext == ".bat" || ext == ".cmd";
}

ProcessResult runInternal(const std::string& commandLine,
                          const std::string& workingDirectory,
                          unsigned timeoutMs,
                          bool viaCmd)
{
    ProcessResult result;

    std::string stdoutPath;
    std::string stderrPath;
    HANDLE stdoutFile = createCaptureFile(stdoutPath);
    HANDLE stderrFile = createCaptureFile(stderrPath);
    if (stdoutFile == INVALID_HANDLE_VALUE || stderrFile == INVALID_HANDLE_VALUE) {
        result.error = "failed to create capture files for the child process";
        if (stdoutFile != INVALID_HANDLE_VALUE) {
            CloseHandle(stdoutFile);
        }
        if (stderrFile != INVALID_HANDLE_VALUE) {
            CloseHandle(stderrFile);
        }
        return result;
    }

    // A child that writes to a handle it cannot inherit fails at startup, so
    // both handles must be inheritable.
    SetHandleInformation(stdoutFile, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    SetHandleInformation(stderrFile, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);

    STARTUPINFOA startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdOutput = stdoutFile;
    startup.hStdError = stderrFile;
    startup.hStdInput = nullptr;

    PROCESS_INFORMATION pi{};

    std::string actualLine = commandLine;
    if (viaCmd) {
        actualLine = "cmd.exe /d /s /c " + quoteArg(commandLine);
    }

    std::vector<char> mutableLine(actualLine.begin(), actualLine.end());
    mutableLine.push_back('\0');

    const auto start = std::chrono::steady_clock::now();

    std::string workDir = workingDirectory;
    if (workDir.empty()) {
        workDir = ".";
    }

    BOOL created = CreateProcessA(nullptr, mutableLine.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr,
                                  workDir.c_str(), &startup, &pi);
    if (!created) {
        DWORD err = GetLastError();
        result.error = "CreateProcess failed for '" + commandLine + "' (Win32 error " + std::to_string(err) + ")";
        CloseHandle(stdoutFile);
        CloseHandle(stderrFile);
        DeleteFileA(stdoutPath.c_str());
        DeleteFileA(stderrPath.c_str());
        return result;
    }

    result.started = true;

    const DWORD waitMs = (timeoutMs == 0) ? INFINITE : static_cast<DWORD>(timeoutMs);
    DWORD waitResult = WaitForSingleObject(pi.hProcess, waitMs);

    if (waitResult == WAIT_TIMEOUT) {
        result.timedOut = true;
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 5000);
        result.killed = true;
    }

    DWORD exitCode = 1;
    if (GetExitCodeProcess(pi.hProcess, &exitCode)) {
        result.exitCode = static_cast<int>(exitCode);
    }

    const auto end = std::chrono::steady_clock::now();
    result.durationMs = static_cast<unsigned long long>(
        std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count());

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    // The child duplicated the inherited handles, so the parent's copies are
    // closed before the capture files are read.
    CloseHandle(stdoutFile);
    CloseHandle(stderrFile);

    result.stdoutText = readWholeFile(stdoutPath);
    result.stderrText = readWholeFile(stderrPath);
    DeleteFileA(stdoutPath.c_str());
    DeleteFileA(stderrPath.c_str());

    return result;
}

} // namespace

ProcessResult ProcessRunner::run(const std::string& command,
                                  const std::vector<std::string>& args,
                                  const std::string& workingDirectory,
                                  unsigned timeoutMs)
{
    if (command.empty()) {
        ProcessResult result;
        result.error = "no command given";
        return result;
    }

    const bool batch = isBatchFile(command);
    const std::string line = buildCommandLine(command, args);
    return runInternal(line, workingDirectory, timeoutMs, batch);
}

ProcessResult ProcessRunner::runBatch(const std::string& batchPath,
                                      const std::string& workingDirectory,
                                      unsigned timeoutMs)
{
    if (batchPath.empty()) {
        ProcessResult result;
        result.error = "no batch file given";
        return result;
    }
    return runInternal(batchPath, workingDirectory, timeoutMs, true);
}

} // namespace rawrxd::agentcore
