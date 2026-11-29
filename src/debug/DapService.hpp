#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <thread>
#include <vector>
#include <windows.h>

namespace RawrXD {
namespace Debug {

enum class DapState { Disconnected, Initializing, Ready, Running, Stopped, Terminated };
enum class OutputChannel { Stdout, Stderr, Console };

inline const char* StateToString(DapState s) {
    switch (s) {
        case DapState::Disconnected: return "Disconnected";
        case DapState::Initializing: return "Initializing";
        case DapState::Ready: return "Ready";
        case DapState::Running: return "Running";
        case DapState::Stopped: return "Stopped";
        case DapState::Terminated: return "Terminated";
    }
    return "Unknown";
}

struct LaunchConfig {
    std::string program;
    std::string workingDir;
    std::string arguments;
    bool stopOnEntry = true;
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
    DapState state_ = DapState::Disconnected;
    bool initialized_ = false;
    PROCESS_INFORMATION pi_{};
    HANDLE hProcess_ = nullptr;
    HANDLE hThread_ = nullptr;
    std::thread dbgThread_;
    std::atomic<bool> running_{false};
    std::map<std::string, uint32_t> breakpoints_;
    std::string lastError_;
};

} // namespace Debug
} // namespace RawrXD