#pragma once
// Product native debug backend: WaitForDebugEvent + CreateProcess(DEBUG_*).
// Source lines, symbols and locals come from the debuggee's PDB through DbgHelp.

#ifndef RAWRXD_WIN32_NATIVE_DEBUG_BACKEND_H
#define RAWRXD_WIN32_NATIVE_DEBUG_BACKEND_H

#include <windows.h>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace rawrxd {

enum class NativeDebugState : uint32_t {
    Idle = 0,
    Launching,
    Running,
    Paused,
    Stepping,
    Terminated,
    Error
};

struct NativeDebugBp {
    uint64_t address = 0;
    uint8_t original = 0;
    bool enabled = true;
    bool applied = false;
    uint32_t hitCount = 0;
    std::string label;
    bool byExport = false;
    bool source = false;  // bound from a NativeSourceBp
};

// A breakpoint on a source line. It survives restarts of the debuggee.
struct NativeSourceBp {
    std::string file;
    uint32_t line = 0;
    uint32_t boundLine = 0;  // line that actually holds code, 0 while unbound
    uint64_t address = 0;
    uint32_t hitCount = 0;
};

struct NativeDebugFrame {
    uint64_t rip = 0;
    uint64_t rsp = 0;
    std::string module;
    std::string symbol;
    std::string file;      // real source file from debuggee PDB (empty if unresolved)
    uint32_t line = 0;     // real source line from debuggee PDB (0 if unresolved)
};

struct NativeDebugThreadInfo {
    DWORD tid = 0;
    HANDLE handle = nullptr;
    bool alive = true;
};

struct NativeDebugException {
    DWORD code = 0;
    uint64_t address = 0;
    bool firstChance = false;
    std::string name;
    std::string detail;
};

struct NativeDebugSnapshot {
    NativeDebugState state = NativeDebugState::Idle;
    DWORD pid = 0;
    DWORD exitCode = 0;
    uint64_t rip = 0;
    uint64_t rsp = 0;
    uint64_t imageBase = 0;
    std::string stopReason;
    std::vector<NativeDebugFrame> stack;
    std::vector<NativeDebugThreadInfo> threads;
    std::map<std::string, uint64_t> exports;
    std::map<std::string, std::string> variables;
    std::map<std::string, uint64_t> registers;
    NativeDebugException exception;  // code is 0 unless stopped on an exception
    uint64_t stopCount = 0;          // increases with every stop
};

struct NativeDebugSymbols;

class Win32NativeDebugBackend {
public:
    using OutputFn = std::function<void(const std::string&)>;
    using StateFn = std::function<void(const NativeDebugSnapshot&)>;

    Win32NativeDebugBackend();
    ~Win32NativeDebugBackend();

    Win32NativeDebugBackend(const Win32NativeDebugBackend&) = delete;
    Win32NativeDebugBackend& operator=(const Win32NativeDebugBackend&) = delete;

    void setOutputCallback(OutputFn fn);
    void setStateCallback(StateFn fn);

    // Stops at the first line of main on the next launch.
    void setBreakOnEntry(bool enable);

    bool launch(const std::string& exePath,
                const std::string& args = {},
                const std::string& workingDir = {});
    bool stop(bool terminate = true);
    bool restart();
    bool continueExecution();
    bool pauseExecution();
    // Steps move by source line where line information exists and by
    // instruction elsewhere.
    bool stepInto();
    bool stepOver();
    bool stepOut();

    bool addBreakpointExport(const std::string& exportName);
    bool addBreakpointAddress(uint64_t address, const std::string& label = {});
    bool removeBreakpointAddress(uint64_t address);
    bool clearBreakpoints();

    // Before launch the breakpoint is queued. During a session this fails
    // when no code exists at or shortly after the line.
    bool addSourceBreakpoint(const std::string& file, uint32_t line);
    bool removeSourceBreakpoint(const std::string& file, uint32_t line);
    std::vector<NativeSourceBp> sourceBreakpoints() const;

    // D5 memory breakpoints: hardware debug register (DR0) write/read watch.
    bool addDataBreakpointAddress(uint64_t address, uint32_t size = 1,
                                  const std::string& label = {});
    void clearDataBreakpoints();

    bool readMemory(uint64_t address, void* buffer, size_t size) const;
    bool evaluateExpression(const std::string& expression, std::string& outValue) const;
    bool resolveAddress(const std::string& expression, uint64_t& address) const;
    NativeDebugSnapshot snapshot() const;
    NativeDebugState state() const;
    DWORD lastExitCode() const { return m_exitCode; }
    bool isActive() const;

private:
    enum class Step { None, Rearm, Into, Over, Out, Entry };

    void eventThreadMain();
    void handleDebugEvent(const DEBUG_EVENT& ev);
    void handleException(const DEBUG_EVENT& ev);
    void pause(const std::string& reason);
    void publishState(const std::string& reason);
    NativeDebugSnapshot snapshotUnlocked() const;
    void output(const std::string& text) const;
    bool applyBreakpoint(NativeDebugBp& bp);
    bool restoreBreakpoint(NativeDebugBp& bp);
    bool setTrapFlag(bool enable);
    bool armDataBreakpointsUnlocked();
    bool getContext(CONTEXT& ctx) const;
    bool setContext(const CONTEXT& ctx) const;
    bool resolveExportsFromImage();
    void loadModule(HANDLE file, uint64_t base);
    bool bindSource(NativeSourceBp& bp);
    bool walkStackUnlocked(std::vector<NativeDebugFrame>& out) const;
    bool refreshVariablesUnlocked();
    NativeDebugBp* findBpByAddress(uint64_t address);
    bool addBreakpointAddressUnlocked(uint64_t address, const std::string& label);
    bool beginStep(Step kind);
    bool resumeUnlocked(NativeDebugState next, const char* reason);
    bool singleStep();
    bool runTo(uint64_t address, uint64_t minRsp);
    void clearRunTo();
    bool runOut();
    void advanceStep();
    void finishStep();
    void cleanupHandles();

    mutable std::mutex m_mu;
    std::condition_variable m_cv;
    OutputFn m_onOutput;
    StateFn m_onState;

    NativeDebugState m_state = NativeDebugState::Idle;
    std::string m_exePath;
    std::string m_args;
    std::string m_cwd;

    PROCESS_INFORMATION m_pi{};
    DWORD m_exitCode = 0;
    uint64_t m_imageBase = 0;
    HANDLE m_activeThread = nullptr;
    DWORD m_activeTid = 0;
    uint64_t m_currentRip = 0;
    uint64_t m_currentRsp = 0;
    std::string m_stopReason;
    uint64_t m_stopCount = 0;
    NativeDebugException m_exception;

    std::vector<NativeDebugBp> m_bps;
    std::vector<NativeSourceBp> m_sourceBps;
    struct DataBp {
        uint64_t address = 0;
        uint32_t size = 1;
        std::string label;
        bool enabled = true;
    };
    std::vector<DataBp> m_dataBps;
    std::vector<NativeDebugThreadInfo> m_threads;
    std::map<std::string, uint64_t> m_exports;
    std::map<std::string, std::string> m_variables;
    std::map<std::string, uint64_t> m_registers;
    std::unique_ptr<NativeDebugSymbols> m_sym;

    std::thread m_thread;
    bool m_stopRequested = false;
    bool m_detach = false;
    bool m_pendingContinue = false;
    bool m_loaderBreakSeen = false;
    bool m_pauseRequested = false;
    bool m_breakOnEntry = false;
    DWORD m_continueStatus = DBG_CONTINUE;

    Step m_step = Step::None;
    DWORD m_stepTid = 0;
    bool m_inSingleStep = false;
    std::string m_stepFile;
    uint32_t m_stepLine = 0;
    uint64_t m_prevRip = 0, m_prevRsp = 0;
    int m_stepBudget = 0;
    DWORD m_passTid = 0;
    NativeDebugBp m_runTo;
    uint64_t m_runToRsp = 0;
    bool m_runToActive = false;
};

}  // namespace rawrxd

#endif
