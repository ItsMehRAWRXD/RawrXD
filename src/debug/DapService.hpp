#pragma once

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <thread>
#include <utility>
#include <vector>
#include <windows.h>
#include "PendingSourceBreakpoints.hpp"

namespace RawrXD {
namespace Debug {

enum class DapState { Disconnected, Initializing, Ready, Running, Paused, Stopped, Terminated };
enum class OutputChannel { Stdout, Stderr, Console };

inline DapState StringToState(const std::string& s) {
    if (s == "Ready") return DapState::Ready;
    if (s == "Running") return DapState::Running;
    if (s == "Paused") return DapState::Paused;
    if (s == "Stopped") return DapState::Stopped;
    if (s == "Terminated") return DapState::Terminated;
    if (s == "Initializing") return DapState::Initializing;
    return DapState::Disconnected;
}

inline const char* StateToString(DapState s) {
    switch (s) {
        case DapState::Disconnected: return "Disconnected";
        case DapState::Initializing: return "Initializing";
        case DapState::Ready: return "Ready";
        case DapState::Running: return "Running";
        case DapState::Paused: return "Paused";
        case DapState::Stopped: return "Stopped";
        case DapState::Terminated: return "Terminated";
    }
    return "Unknown";
}

struct LaunchConfig {
    std::string program;
    std::string workingDir;
    std::string workingDirectory;
    std::string arguments;
    std::vector<std::string> args;
    std::vector<std::string> env;
    std::string debuggerType;
    bool stopOnEntry = true;
};

struct StackFrame {
    uint32_t id = 0;
    std::string name;
    std::string source;
    std::string file;
    uint32_t line = 0;
    uint32_t column = 0;
};

struct ThreadInfo { uint32_t id = 0; std::string name; bool isStopped = false; };

struct Variable {
    std::string name;
    std::string value;
    std::string type;
    uint32_t variablesReference = 0;
    bool isExpandable = false;
};

struct Breakpoint {
    uint32_t id = 0;
    std::string source;
    uint32_t line = 0;
    bool verified = false;
};

struct DapResult {
    bool success = false;
    std::string error;
    static DapResult Ok() { return DapResult{true, {}}; }
    static DapResult Fail(const std::string& e) { return DapResult{false, e}; }
    explicit operator bool() const { return success; }
};

class DapService {
public:
    struct Callbacks {
        std::function<void(DapState, DapState)> onStateChanged;
        std::function<void(const std::string&, uint32_t, const std::string&)> onStopped;
        std::function<void(uint32_t)> onContinued;
        std::function<void()> onTerminated;
        std::function<void(OutputChannel, const std::string&)> onOutput;
        std::function<void(const std::string&, bool)> onError;
    };

    static DapService& instance();

    DapState state() const;
    bool isInitialized() const;
    void setCallbacks(const Callbacks& cbs);

    bool initialize(const LaunchConfig& config);
    bool launch();
    bool attach(uint32_t processId);
    void continueExecution();
    void stepOver();
    void stepInto();
    void stepOut();
    void pause();
    void setBreakpoint(const std::string& file, uint32_t line);
    void stop();
    void terminate();

private:
    DapService() = default;
    void setState(DapState s);
    void runDebugLoop();

    Callbacks callbacks_;
    LaunchConfig config_;
    std::atomic<DapState> state_{DapState::Disconnected};
    bool initialized_ = false;
    PROCESS_INFORMATION pi_{};
    HANDLE hProcess_ = nullptr;
    HANDLE hThread_ = nullptr;
    std::thread dbgThread_;
    std::atomic<bool> running_{false};
    // Win32 debug events must remain outstanding until an explicit resume.
    std::mutex controlMutex_;
    std::condition_variable controlCv_;
    bool eventPaused_ = false;
    bool eventResume_ = false;
    uint32_t eventThreadId_ = 0;
    PendingSourceBreakpoints breakpoints_;
    uint32_t attachedProcessId_ = 0;
    std::string lastError_;
};

} // namespace Debug
} // namespace RawrXD