#include "ComputerUseBridge.h"
#include <algorithm>
#include <cstdlib>
#include <functional>
#include <sstream>

namespace rawrxd::computer_use {

ComputerUseBridge& ComputerUseBridge::Instance() {
    static ComputerUseBridge g;
    return g;
}

void ComputerUseBridge::EnsureInitialized() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (engine_) return;
    policy_.allowedProcessIds = {GetCurrentProcessId()};
    policy_.allowScreenshots = true;
    policy_.allowInspection = true;
    policy_.allowMouse = false;
    policy_.allowTyping = false;
    policy_.allowKeyboard = false;
    policy_.allowLaunch = false;
    policy_.requireForeground = true;
    RebuildEngineLocked();
}

void ComputerUseBridge::RebuildEngineLocked() {
    // A dispatch retains its engine while policy changes replace the current
    // one. Cancel that old dispatch before retiring its policy snapshot.
    if (engine_) engine_->Cancel();
    engine_ = std::make_shared<ComputerUseEngine>(policy_);
    if (cancelled_) engine_->Cancel();
}

void ComputerUseBridge::Cancel() noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    cancelled_ = true;
    if (engine_) engine_->Cancel();
}
void ComputerUseBridge::ResetCancel() noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    cancelled_ = false;
    if (engine_) engine_->ResetCancel();
}
bool ComputerUseBridge::IsCancelled() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return cancelled_;
}

void ComputerUseBridge::AllowOwnProcess() {
    EnsureInitialized();
    std::lock_guard<std::mutex> lock(mutex_);
    policy_.allowedProcessIds = {GetCurrentProcessId()};
    RebuildEngineLocked();
}

void ComputerUseBridge::AllowProcessId(DWORD pid) {
    if (!pid) return;
    EnsureInitialized();
    std::lock_guard<std::mutex> lock(mutex_);
    if (std::find(policy_.allowedProcessIds.begin(),
                  policy_.allowedProcessIds.end(),
                  pid) == policy_.allowedProcessIds.end()) {
        policy_.allowedProcessIds.push_back(pid);
    }
    RebuildEngineLocked();
}

void ComputerUseBridge::AllowOwnAndConfiguredParents() {
    EnsureInitialized();
    std::vector<DWORD> extra;
    if (const char* parent = std::getenv("RAWRXD_PARENT_PID")) {
        char* end = nullptr;
        const unsigned long v = std::strtoul(parent, &end, 10);
        if (end != parent && v != 0ul && v <= 0xFFFFFFFFul)
            extra.push_back(static_cast<DWORD>(v));
    }
    if (const char* list = std::getenv("RAWRXD_CU_ALLOW_PIDS")) {
        const char* p = list;
        while (*p) {
            while (*p == ',' || *p == ' ' || *p == ';') ++p;
            if (!*p) break;
            char* end = nullptr;
            const unsigned long v = std::strtoul(p, &end, 10);
            if (end == p) break;
            if (v != 0ul && v <= 0xFFFFFFFFul)
                extra.push_back(static_cast<DWORD>(v));
            p = end;
        }
    }
    std::lock_guard<std::mutex> lock(mutex_);
    policy_.allowedProcessIds = {GetCurrentProcessId()};
    for (DWORD pid : extra) {
        if (std::find(policy_.allowedProcessIds.begin(),
                      policy_.allowedProcessIds.end(),
                      pid) == policy_.allowedProcessIds.end()) {
            policy_.allowedProcessIds.push_back(pid);
        }
    }
    RebuildEngineLocked();
}

void ComputerUseBridge::SetMouseAllowed(bool v) {
    EnsureInitialized();
    std::lock_guard<std::mutex> lock(mutex_);
    policy_.allowMouse = v;
    RebuildEngineLocked();
}
void ComputerUseBridge::SetTypingAllowed(bool v) {
    EnsureInitialized();
    std::lock_guard<std::mutex> lock(mutex_);
    policy_.allowTyping = v;
    RebuildEngineLocked();
}
void ComputerUseBridge::SetKeyboardAllowed(bool v) {
    EnsureInitialized();
    std::lock_guard<std::mutex> lock(mutex_);
    policy_.allowKeyboard = v;
    RebuildEngineLocked();
}
void ComputerUseBridge::SetLaunchAllowed(bool v) {
    EnsureInitialized();
    std::lock_guard<std::mutex> lock(mutex_);
    policy_.allowLaunch = v;
    RebuildEngineLocked();
}

ActionResult ComputerUseBridge::DispatchApproved(
    const ComputerAction& action, bool approved) {
    EnsureInitialized();
    std::shared_ptr<ComputerUseEngine> engine;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        engine = engine_;
    }
    // AgentAdapter is the only execution entry; SafetyPolicy still applies.
    AgentAdapter adapter(*engine,
        [approved](const ComputerAction&) { return approved; });
    return adapter.Dispatch(action);
}

rawrxd::tools::Result ComputerUseBridge::ToToolResult(
    const ComputerAction& a, const ActionResult& r) const {
    std::ostringstream out;
    out << WideToUtf8(FormatReceipt(a, r));
    if (!r.screenshotPath.empty())
        out << " screenshot=" << WideToUtf8(r.screenshotPath);
    if (r.window)
        out << " hwnd=" << reinterpret_cast<uintptr_t>(r.window);
    if (!r.controls.empty()) {
        out << " controls=" << r.controls.size();
        const size_t limit = r.controls.size() < 32 ? r.controls.size() : 32;
        for (size_t i = 0; i < limit; ++i) {
            const auto& c = r.controls[i];
            out << " [" << WideToUtf8(c.className) << "|" << WideToUtf8(c.name) << "]";
        }
    }
    if (r.success) return {true, out.str(), ""};
    return {false, out.str(), WideToUtf8(r.message)};
}

void ComputerUseBridge::RegisterTools(rawrxd::tools::Registry& reg) {
    EnsureInitialized();
    // Registry.call already requires approval for Risk::Execute tools.
    // Invoke only runs after that gate; adapter still receives approved=true.
    // Caller must not register twice into the same Registry (duplicate throws).
    auto self = this;
    auto add = [&](const char* name, const char* desc, rawrxd::tools::Risk risk,
                   std::vector<std::string> req) {
        reg.add({name, desc, risk, std::move(req),
            [self](const rawrxd::tools::Request& r) -> rawrxd::tools::Result {
                const ComputerAction action = self->ParseAction(r);
                const ActionResult result = self->DispatchApproved(action, true);
                return self->ToToolResult(action, result);
            }});
    };
    add("computer_use.screenshot", "BMP capture of allowlisted window",
        rawrxd::tools::Risk::ReadOnly, {"hwnd"});
    add("computer_use.find_window", "Find allowlisted window by title",
        rawrxd::tools::Risk::ReadOnly, {"title"});
    add("computer_use.inspect", "Enumerate child controls",
        rawrxd::tools::Risk::ReadOnly, {"hwnd"});
    add("computer_use.click", "Click client coordinates",
        rawrxd::tools::Risk::Execute, {"hwnd", "x", "y"});
    add("computer_use.type", "Type Unicode text",
        rawrxd::tools::Risk::Execute, {"hwnd", "text"});
    add("computer_use.key", "Send virtual-key",
        rawrxd::tools::Risk::Execute, {"hwnd", "vk"});
    add("computer_use.scroll", "Scroll at client coordinates",
        rawrxd::tools::Risk::Execute, {"hwnd", "x", "y", "delta"});
    add("computer_use.launch", "Launch absolute executable (no shell)",
        rawrxd::tools::Risk::Execute, {"path"});

    auto addLoop = [&](const char* name, const char* desc, rawrxd::tools::Risk risk,
                       std::vector<std::string> req,
                       std::function<rawrxd::tools::Result(const rawrxd::tools::Request&)> fn) {
        reg.add({name, desc, risk, std::move(req), std::move(fn)});
    };
    addLoop("computer_use.observe",
            "Observe allowlisted window: screenshot, inspect, retain perception",
            rawrxd::tools::Risk::ReadOnly, {"hwnd"},
            [self](const rawrxd::tools::Request& r) -> rawrxd::tools::Result {
                const ComputerAction action = self->ParseAction(r);
                const Observation obs = self->ObserveWindow(action.targetWindow);
                std::ostringstream out;
                out << "observe success=" << (obs.success ? 1 : 0)
                    << " screenshot=" << (obs.screenshotOk ? 1 : 0)
                    << " inspect=" << (obs.inspectOk ? 1 : 0)
                    << " controls=" << obs.controls.size()
                    << " title=" << self->WideToUtf8(obs.title);
                if (!obs.screenshotPath.empty())
                    out << " path=" << self->WideToUtf8(obs.screenshotPath);
                if (!obs.success) return {false, out.str(), self->WideToUtf8(obs.message)};
                return {true, out.str(), ""};
            });
    addLoop("computer_use.propose",
            "Interpret observation and propose an action without executing it",
            rawrxd::tools::Risk::ReadOnly, {"hwnd", "goal"},
            [self](const rawrxd::tools::Request& r) -> rawrxd::tools::Result {
                LoopRequest req;
                req.window = self->ParseAction(r).targetWindow;
                auto it = r.args.find("goal");
                if (it != r.args.end()) req.goal = self->Utf8ToWide(it->second);
                req.approved = false;
                const LoopRecord rec = self->RunControlLoop(req);
                const std::string receipt = self->WideToUtf8(rec.receipt);
                if (rec.disposition == LoopDisposition::ProposedPending)
                    return {true, receipt, ""};
                if (rec.disposition == LoopDisposition::Abstained)
                    return {false, receipt, self->WideToUtf8(rec.interpretation.reason.empty()
                        ? rec.proposal.rationale : rec.interpretation.reason)};
                return {false, receipt, receipt};
            });
    addLoop("computer_use.loop",
            "Run observe-interpret-propose-approve-interact-verify-retain; mutating steps require this tool's approval",
            rawrxd::tools::Risk::Execute, {"hwnd", "goal"},
            [self](const rawrxd::tools::Request& r) -> rawrxd::tools::Result {
                LoopRequest req;
                req.window = self->ParseAction(r).targetWindow;
                auto it = r.args.find("goal");
                if (it != r.args.end()) req.goal = self->Utf8ToWide(it->second);
                auto dir = r.args.find("retain_dir");
                if (dir != r.args.end()) req.retainDir = self->Utf8ToWide(dir->second);
                req.approved = true;  // Registry Risk::Execute already required host approval.
                const LoopRecord rec = self->RunControlLoop(req);
                const std::string receipt = self->WideToUtf8(rec.receipt);
                const bool ok = rec.disposition == LoopDisposition::Completed;
                if (ok) return {true, receipt, ""};
                return {false, receipt, receipt};
            });
}

void ComputerUseBridge::SetGenesisInterpreter(GenesisInterpretFn fn) {
    EnsureInitialized();
    std::lock_guard<std::mutex> lock(mutex_);
    loop_.SetGenesisInterpreter(std::move(fn));
}

void ComputerUseBridge::SetApprovalPrompt(ApprovalPromptFn fn) {
    EnsureInitialized();
    std::lock_guard<std::mutex> lock(mutex_);
    loop_.SetApprovalPrompt(std::move(fn));
}

Observation ComputerUseBridge::ObserveWindow(HWND window) {
    EnsureInitialized();
    return loop_.Observe(window);
}

LoopRecord ComputerUseBridge::RunControlLoop(const LoopRequest& req) {
    EnsureInitialized();
    return loop_.Run(req);
}

}  // namespace rawrxd::computer_use
