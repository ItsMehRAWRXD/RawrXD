#pragma once
// User-authorized computer-use control loop on the existing engine/bridge.
// Observe -> interpret -> propose -> approve -> interact -> verify -> retain.
// Genesis may interpret through an optional callback; missing perception abstains.
// Local screenshot OCR/layout may ground observation when Win32 names are absent.
// Screenshot text is observation only and never grants authorization.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "ComputerUse.h"
#include "ScreenshotPerception.h"
#include <functional>
#include <string>
#include <vector>

namespace rawrxd::computer_use {

enum class SurfaceKind { Unknown, Editor, DocumentNavigator, ApplicationInterface };

enum class LoopDisposition {
    Completed,
    ProposedPending,
    Cancelled,
    Rejected,
    Abstained,
    Failed,
    Unauthorized,
    Unverified
};

struct ObservedControl {
    std::wstring name;
    std::wstring className;
    RECT clientBounds{};
    HWND handle = nullptr;
};

struct Observation {
    bool success = false;
    DWORD errorCode = 0;
    std::wstring message;
    HWND window = nullptr;
    std::wstring title;
    std::wstring className;
    std::wstring screenshotPath;
    std::vector<ObservedControl> controls;
    bool screenshotOk = false;
    bool inspectOk = false;
    bool visualOk = false;
    bool screenshotClaimsAuthorization = false;
    std::wstring visibleText;
    std::vector<VisualControl> visualControls;
    bool unexpectedPage = false;
};

struct Interpretation {
    bool abstain = false;
    std::wstring reason;
    SurfaceKind kind = SurfaceKind::Unknown;
    std::wstring summary;
    bool usedGenesis = false;
};

struct Proposal {
    bool valid = false;
    bool requiresApproval = true;
    bool mutating = false;
    ComputerAction action{};
    std::wstring targetName;
    std::wstring rationale;
};

struct LoopRequest {
    HWND window = nullptr;
    std::wstring title;
    std::wstring goal;
    bool approved = false;
    bool policyPreauthorized = false;
    bool screenshotPrimary = false;
    std::wstring expectedPageToken;
    std::wstring retainDir;
};

struct LoopRecord {
    LoopDisposition disposition = LoopDisposition::Failed;
    Observation observation;
    Interpretation interpretation;
    Proposal proposal;
    ActionResult interact{};
    ActionResult verify{};
    std::wstring retainPath;
    std::wstring receipt;
};

using GenesisInterpretFn = std::function<bool(const Observation&, const std::wstring&, Interpretation&)>;
using ApprovalPromptFn = std::function<bool(const Proposal&)>;

class ComputerUseLoop {
public:
    void SetGenesisInterpreter(GenesisInterpretFn fn);
    void SetApprovalPrompt(ApprovalPromptFn fn);

    Observation Observe(HWND window);
    Observation ObserveScreenshotPrimary(HWND window);
    Observation ObserveTitle(const std::wstring& title, DWORD timeoutMs = 5000);
    Interpretation Interpret(const Observation& obs, const std::wstring& goal);
    Proposal Propose(const Observation& obs, const Interpretation& interp, const std::wstring& goal);
    LoopRecord Run(const LoopRequest& req);

    static bool WriteRetain(const LoopRecord& rec, const std::wstring& dir, std::wstring& outPath);
    static const wchar_t* DispositionName(LoopDisposition d);

private:
    GenesisInterpretFn genesisInterpret_;
    ApprovalPromptFn approvalPrompt_;
    bool Cancelled() const;
};

}  // namespace rawrxd::computer_use
