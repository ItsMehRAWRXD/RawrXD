#include "DapService.hpp"

#include <atomic>
#include <thread>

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
    initialized_ = true;
    setState(DapState::Ready);
    return true;
}

bool DapService::launch() {
    if (!initialized_ || hProcess_) return hProcess_ != nullptr;
    std::string cmd = "\"" + config_.program + "\"";
    if (!config_.arguments.empty()) cmd += " " + config_.arguments;
    std::vector<char> buffer(cmd.begin(), cmd.end());
    buffer.push_back('\0');
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    if (!CreateProcessA(nullptr, buffer.data(), nullptr, nullptr, FALSE,
                        DEBUG_ONLY_THIS_PROCESS | CREATE_NEW_CONSOLE, nullptr,
                        config_.workingDir.empty() ? nullptr : config_.workingDir.c_str(),
                        &si, &pi_)) {
        lastError_ = "CreateProcess failed";
        if (callbacks_.onError) callbacks_.onError(lastError_, false);
        return false;
    }
    hProcess_ = pi_.hProcess;
    hThread_ = pi_.hThread;
    running_ = true;
    setState(DapState::Running);
    dbgThread_ = std::thread([this] { runDebugLoop(); });
    return true;
}

bool DapService::attach(uint32_t processId) {
    hProcess_ = OpenProcess(PROCESS_ALL_ACCESS, FALSE, processId);
    if (!hProcess_) return false;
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
        switch (ev.dwDebugEventCode) {
            case CREATE_PROCESS_DEBUG_EVENT:
                if (callbacks_.onOutput) callbacks_.onOutput(OutputChannel::Console, "process created\n");
                break;
            case EXCEPTION_DEBUG_EVENT: {
                const bool first = ev.u.Exception.dwFirstChance != 0;
                if (first) {
                    setState(DapState::Stopped);
                    if (callbacks_.onStopped)
                        callbacks_.onStopped("entry", ev.dwThreadId, "first-chance breakpoint");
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
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
    }
}

void DapService::continueExecution() {
    setState(DapState::Running);
    if (callbacks_.onContinued) callbacks_.onContinued(0);
}
void DapService::stepOver() {
    if (hThread_) {
        SuspendThread(hThread_);
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (GetThreadContext(hThread_, &ctx)) {
            ctx.EFlags |= 0x100; // trap flag
            SetThreadContext(hThread_, &ctx);
        }
        ResumeThread(hThread_);
    }
    setState(DapState::Stopped);
    if (callbacks_.onStopped) callbacks_.onStopped("step", 0, "step over");
}
void DapService::stepInto() { stepOver(); }
void DapService::stepOut() { stepOver(); }
void DapService::pause() { setState(DapState::Stopped); if (callbacks_.onStopped) callbacks_.onStopped("pause", 0, "paused"); }

void DapService::setBreakpoint(const std::string& file, uint32_t line) {
    breakpoints_[file] = line;
}

void DapService::stop() {
    running_ = false;
    if (hProcess_) TerminateProcess(hProcess_, 0);
    if (dbgThread_.joinable()) dbgThread_.join();
    hProcess_ = nullptr;
    hThread_ = nullptr;
    initialized_ = false;
    setState(DapState::Disconnected);
}

void DapService::terminate() { stop(); }

} // namespace Debug
} // namespace RawrXD