#pragma once
// IDE bridge for native Computer Use. Policy default-deny for input/launch.
// Application approval required for mutating actions via AgentAdapter.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "ComputerUse.h"
#include "AgentAdapter.h"
#include "ComputerUseLoop.h"
#include "../agentic/tool_core.hpp"
#include <memory>
#include <mutex>
#include <string>

namespace rawrxd::computer_use {

class ComputerUseBridge {
public:
    static ComputerUseBridge& Instance();

    void EnsureInitialized();
    void Cancel() noexcept;
    void ResetCancel() noexcept;
    bool IsCancelled() const noexcept;
    void AllowOwnProcess();
    // Add an extra allowlisted PID (e.g. parent IDE when CLI is the agent child).
    void AllowProcessId(DWORD pid);
    // Allow own PID plus optional RAWRXD_PARENT_PID / RAWRXD_CU_ALLOW_PIDS.
    void AllowOwnAndConfiguredParents();
    void SetMouseAllowed(bool v);
    void SetTypingAllowed(bool v);
    void SetKeyboardAllowed(bool v);
    void SetLaunchAllowed(bool v);

    // Registers computer_use.* tools on the shared tools::Registry.
    void RegisterTools(rawrxd::tools::Registry& reg);

    ActionResult DispatchApproved(const ComputerAction& action, bool approved);

    void SetGenesisInterpreter(GenesisInterpretFn fn);
    void SetApprovalPrompt(ApprovalPromptFn fn);
    Observation ObserveWindow(HWND window);
    LoopRecord RunControlLoop(const LoopRequest& req);

private:
    ComputerUseBridge() = default;
    mutable std::mutex mutex_;
    std::shared_ptr<ComputerUseEngine> engine_;
    SafetyPolicy policy_{};
    bool cancelled_ = false;
    ComputerUseLoop loop_{};
    void RebuildEngineLocked();

    ComputerAction ParseAction(const rawrxd::tools::Request& r) const;
    rawrxd::tools::Result ToToolResult(const ComputerAction& a, const ActionResult& r) const;
    std::wstring Utf8ToWide(const std::string& s) const;
    std::string WideToUtf8(const std::wstring& s) const;
};

}  // namespace rawrxd::computer_use
