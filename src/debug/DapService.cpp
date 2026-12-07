#include "DapService.hpp"
#include "DebugExceptionPolicy.hpp"
#include "DapBreakpointValidation.hpp"
#include "Win32CommandLine.hpp"

#include <atomic>
#include <future>
#include <thread>
#include <vector>

namespace RawrXD {
namespace Debug {

DapService& DapService::instance() {
    static DapService service;
    return service;
}

DapState DapService::state() const { return state_.load(); }
bool DapService::isInitialized() const { return initialized_; }
void DapService::setCallbacks(const Callbacks& cbs) { callbacks_ = cbs; }

void DapService::setState(DapState s) {
    const DapState old = state_.exchange(s);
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
    std::string cmd = BuildWindowsCommandLine(config_.program, config_.args, config_.arguments);
    std::promise<bool> ready;
    auto result = ready.get_future();
    try {
        dbgThread_ = std::thread([this, cmd = std::move(cmd), ready = std::move(ready)]() mutable {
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
                ready.set_value(false);
                return;
            }
            lastError_.clear();
            hProcess_ = pi_.hProcess;
            hThread_ = pi_.hThread;
            running_ = true;
            setState(DapState::Running);
            ready.set_value(true);
            runDebugLoop();  // Same OS thread that created the debuggee.
        });
    } catch (...) {
        lastError_ = "failed to start native debugger thread";
        if (callbacks_.onError) callbacks_.onError(lastError_, false);
        return false;
    }
    const bool started = result.get();
    if (!started && dbgThread_.joinable()) dbgThread_.join();
    return started;
}

bool DapService::attach(uint32_t processId) {
    if (processId == 0 || hProcess_ || running_ || dbgThread_.joinable()) {
        lastError_ = "invalid process or active debug session";
        if (callbacks_.onError) callbacks_.onError(lastError_, false);
        return false;
    }
    std::promise<bool> ready;
    auto result = ready.get_future();
    try {
        dbgThread_ = std::thread([this, processId, ready = std::move(ready)]() mutable {
            if (!DebugActiveProcess(processId)) {
                lastError_ = "DebugActiveProcess failed";
                if (callbacks_.onError) callbacks_.onError(lastError_, false);
                ready.set_value(false);
                return;
            }
            HANDLE opened = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ |
                                        PROCESS_VM_WRITE | PROCESS_VM_OPERATION | SYNCHRONIZE,
                                        FALSE, processId);
            if (!opened) {
                lastError_ = "OpenProcess failed";
                DebugActiveProcessStop(processId);
                if (callbacks_.onError) callbacks_.onError(lastError_, false);
                ready.set_value(false);
                return;
            }
            hProcess_ = opened;
            lastError_.clear();
            attachedProcessId_ = processId;
            initialized_ = true;
            running_ = true;
            setState(DapState::Running);
            ready.set_value(true);
            runDebugLoop();  // Same OS thread that attached to the debuggee.
            if (attachedProcessId_ == processId) {
                DebugActiveProcessStop(processId);
                attachedProcessId_ = 0;
            }
        });
    } catch (...) {
        lastError_ = "failed to start native debugger attachment thread";
        if (callbacks_.onError) callbacks_.onError(lastError_, false);
        return false;
    }
    const bool started = result.get();
    if (!started && dbgThread_.joinable()) dbgThread_.join();
    return started;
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
                    {
                        std::lock_guard<std::mutex> lk(controlMutex_);
                        eventThreadId_ = ev.dwThreadId;
                        eventPaused_ = true;
                        eventResume_ = false;
                    }
                    setState(DapState::Stopped);
                    if (callbacks_.onStopped)
                        callbacks_.onStopped(exceptionCode == EXCEPTION_SINGLE_STEP ? "step" : "breakpoint",
                                             ev.dwThreadId, "debug trap");
                    // Leave the OS debug event pending until continue/step/stop.
                    // Automatically resuming it would falsely advertise a breakpoint.
                    std::unique_lock<std::mutex> lk(controlMutex_);
                    controlCv_.wait(lk, [this] { return eventResume_ || !running_.load(); });
                    eventPaused_ = false;
                    eventResume_ = false;
                    eventThreadId_ = 0;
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
    uint32_t resumedThread = 0;
    {
        std::lock_guard<std::mutex> lk(controlMutex_);
        if (running_ && eventPaused_) {
            resumedThread = eventThreadId_;
            eventResume_ = true;
        }
    }
    if (!resumedThread) {
        lastError_ = "continue requires an actual stopped debug event";
        if (callbacks_.onError) callbacks_.onError(lastError_, false);
        return;
    }
    controlCv_.notify_all();
    setState(DapState::Running);
    if (callbacks_.onContinued) callbacks_.onContinued(resumedThread);
}
void DapService::stepOver() {
    lastError_ = "source-level step over requires a verified breakpoint mapping";
    if (callbacks_.onError) callbacks_.onError(lastError_, false);
}
void DapService::stepInto() {
    uint32_t threadId = 0;
    {
        std::lock_guard<std::mutex> lk(controlMutex_);
        if (running_ && eventPaused_) threadId = eventThreadId_;
    }
    if (!threadId) {
        lastError_ = "step requires a stopped debug event";
        if (callbacks_.onError) callbacks_.onError(lastError_, false);
        return;
    }
    HANDLE thread = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, threadId);
    CONTEXT context{};
    context.ContextFlags = CONTEXT_CONTROL;
    bool armed = thread && GetThreadContext(thread, &context);
    if (armed) {
        context.EFlags |= 0x100u; // CPU trap flag: one machine instruction
        armed = SetThreadContext(thread, &context) != 0;
    }
    if (thread) CloseHandle(thread);
    if (!armed) {
        lastError_ = "failed to arm single-instruction trap flag";
        if (callbacks_.onError) callbacks_.onError(lastError_, false);
        return;
    }
    continueExecution();
}
void DapService::stepOut() {
    lastError_ = "step out requires stack-frame return-address resolution";
    if (callbacks_.onError) callbacks_.onError(lastError_, false);
}
void DapService::pause() {
    if (!running_ || !hProcess_ || state() != DapState::Running ||
        !DebugBreakProcess(hProcess_)) {
        lastError_ = "unable to request a real debuggee breakpoint";
        if (callbacks_.onError) callbacks_.onError(lastError_, false);
    }
    // No optimistic Stopped event: only the real Win32 debug exception can stop.
}

void DapService::setBreakpoint(const std::string& file, uint32_t line) {
    if (!ValidSourceBreakpoint(file, line)) {
        lastError_ = "invalid source breakpoint location";
        if (callbacks_.onError) callbacks_.onError(lastError_, false);
        return;
    }
    breakpoints_.insert(file, line);
    // File/line is pending until symbols resolve and an actual trap is installed.
    if (callbacks_.onOutput)
        callbacks_.onOutput(OutputChannel::Console,
                            "source breakpoint pending native address resolution");
}

void DapService::stop() {
    running_ = false;
    // Release an outstanding OS debug event before joining the debugger thread.
    controlCv_.notify_all();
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