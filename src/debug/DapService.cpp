#include "DapService.hpp"
#include "DebugExceptionPolicy.hpp"

#include <atomic>
#include <thread>
#include <vector>

namespace RawrXD {
namespace Debug {

DapService& DapService::instance() {
    static DapService service;
    return service;
}

DapState DapService::state() const { return state_; }
bool DapService::isInitialized() const { return initialized_; }
void DapService::setCallbacks(const Callbacks& cbs) { callbacks_ = cbs; }

void DapService::setState(DapState s) {
    const DapState old = state_;
    state_ = s;
    if (callbacks_.onStateChanged) callbacks_.onStateChanged(old, s);
}

bool DapService::initialize(const LaunchConfig& config) {
    if (initialized_) return true;
    if (config.program.empty()) {
        lastError_ = "no program";
        if (callbacks_.onError) callbacks_.onError(lastError_, false);
        return false;
    }
    config_ = config;
    if (config_.workingDir.empty()) config_.workingDir = config_.workingDirectory;
    if (config_.workingDirectory.empty()) config_.workingDirectory = config_.workingDir;
    lastError_.clear();
    initialized_ = true;
    setState(DapState::Ready);
    return true;
}

bool DapService::launch() {
    if (!initialized_ || hProcess_ || dbgThread_.joinable()) {
        lastError_ = "debug session not ready or already active";
        if (callbacks_.onError) callbacks_.onError(lastError_, false);
        return false;
    }
    std::string cmd = "\"" + config_.program + "\"";
    if (!config_.arguments.empty()) cmd += " " + config_.arguments;
    std::vector<char> buffer(cmd.begin(), cmd.end());
    buffer.push_back('\0');
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    if (!CreateProcessA(config_.program.c_str(), buffer.data(), nullptr, nullptr, FALSE,
                        DEBUG_ONLY_THIS_PROCESS | CREATE_NEW_CONSOLE, nullptr,
                        config_.workingDir.empty() ? nullptr : config_.workingDir.c_str(),
                        &si, &pi_)) {
        lastError_ = "CreateProcess failed";
        if (callbacks_.onError) callbacks_.onError(lastError_, false);
        return false;
    }
    lastError_.clear();
    hProcess_ = pi_.hProcess;
    hThread_ = pi_.hThread;
    running_ = true;
    setState(DapState::Running);
    dbgThread_ = std::thread([this] { runDebugLoop(); });
    return true;
}

bool DapService::attach(uint32_t processId) {
    if (processId == 0 || hProcess_ || running_ || dbgThread_.joinable()) {
        lastError_ = "invalid process or active debug session";
        if (callbacks_.onError) callbacks_.onError(lastError_, false);
        return false;
    }
    if (!DebugActiveProcess(processId)) {
        lastError_ = "DebugActiveProcess failed";
        if (callbacks_.onError) callbacks_.onError(lastError_, false);
        return false;
    }
    hProcess_ = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | SYNCHRONIZE, FALSE, processId);
    if (!hProcess_) {
        lastError_ = "OpenProcess failed";
        DebugActiveProcessStop(processId);
        if (callbacks_.onError) callbacks_.onError(lastError_, false);
        return false;
    }
    lastError_.clear();
    attachedProcessId_ = processId;
    initialized_ = true;
    running_ = true;
    setState(DapState::Running);
    dbgThread_ = std::thread([this] { runDebugLoop(); });
    return true;
}

void DapService::runDebugLoop() {
    DEBUG_EVENT ev{};
    while (running_) {
        if (!WaitForDebugEvent(&ev, 100)) continue;
        DWORD continueStatus = DBG_CONTINUE;
        switch (ev.dwDebugEventCode) {
            case CREATE_PROCESS_DEBUG_EVENT:
                if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
                if (callbacks_.onOutput) callbacks_.onOutput(OutputChannel::Console, "process created\n");
                break;
            case LOAD_DLL_DEBUG_EVENT:
                if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
                break;
            case EXCEPTION_DEBUG_EVENT: {
                const uint32_t exceptionCode = ev.u.Exception.ExceptionRecord.ExceptionCode;
                if (ClassifyDebugException(exceptionCode) == DebugExceptionDisposition::HandleTrap) {
                    setState(DapState::Stopped);
                    if (callbacks_.onStopped)
                        callbacks_.onStopped(exceptionCode == EXCEPTION_SINGLE_STEP ? "step" : "breakpoint",
                                             ev.dwThreadId, "debug trap");
                } else {
                    // DBG_CONTINUE here would swallow the application's actual fault.
                    continueStatus = DBG_EXCEPTION_NOT_HANDLED;
                    if (!ev.u.Exception.dwFirstChance && callbacks_.onError)
                        callbacks_.onError("second-chance debuggee exception", false);
                }
                break;
            }
            case EXIT_PROCESS_DEBUG_EVENT:
                running_ = false;
                setState(DapState::Terminated);
                if (callbacks_.onTerminated) callbacks_.onTerminated();
                break;
            default:
                break;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, continueStatus);
    }
}

void DapService::continueExecution() {
    setState(DapState::Running);
    if (callbacks_.onContinued) callbacks_.onContinued(0);
}
void DapService::stepOver() { setState(DapState::Stopped); if (callbacks_.onStopped) callbacks_.onStopped("step", 0, "step over"); }
void DapService::stepInto() { setState(DapState::Stopped); if (callbacks_.onStopped) callbacks_.onStopped("step", 0, "step in"); }
void DapService::stepOut() { setState(DapState::Stopped); if (callbacks_.onStopped) callbacks_.onStopped("step", 0, "step out"); }
void DapService::pause() { setState(DapState::Stopped); if (callbacks_.onStopped) callbacks_.onStopped("pause", 0, "paused"); }

void DapService::setBreakpoint(const std::string& file, uint32_t line) {
    breakpoints_[file] = line;
}

void DapService::stop() {
    running_ = false;
    // A debugger attachment does not transfer process ownership.
    if (hProcess_ && !attachedProcessId_) TerminateProcess(hProcess_, 0);
    if (dbgThread_.joinable()) dbgThread_.join();
    if (attachedProcessId_) { DebugActiveProcessStop(attachedProcessId_); attachedProcessId_ = 0; }
    if (hThread_) CloseHandle(hThread_);
    if (hProcess_) CloseHandle(hProcess_);
    hProcess_ = nullptr;
    hThread_ = nullptr;
    initialized_ = false;
    setState(DapState::Disconnected);
}

void DapService::terminate() { stop(); }

} // namespace Debug
} // namespace RawrXD