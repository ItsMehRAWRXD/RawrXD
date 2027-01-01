#include "ComputerUseLoop.h"
#include "ComputerUseBridge.h"
#include "ScreenshotPerception.h"
#include <algorithm>
#include <cctype>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace rawrxd::computer_use {
namespace {

std::wstring TitleOf(HWND h) {
    if (!h || !IsWindow(h)) return {};
    DWORD_PTR length = 0;
    constexpr UINT flags = SMTO_ABORTIFHUNG | SMTO_BLOCK;
    if (!SendMessageTimeoutW(h, WM_GETTEXTLENGTH, 0, 0, flags, 100, &length) || length > 32767)
        return {};
    std::wstring title(static_cast<size_t>(length) + 1, L'\0');
    DWORD_PTR copied = 0;
    if (!SendMessageTimeoutW(h, WM_GETTEXT, title.size(), reinterpret_cast<LPARAM>(title.data()),
                             flags, 100, &copied) || copied >= title.size())
        return {};
    title.resize(static_cast<size_t>(copied));
    return title;
}

std::wstring ClassOf(HWND h) {
    wchar_t buf[256]{};
    if (!h || !GetClassNameW(h, buf, 256)) return {};
    return buf;
}

std::wstring ToLower(std::wstring s) {
    for (wchar_t& c : s) c = static_cast<wchar_t>(towlower(c));
    return s;
}

bool ContainsI(const std::wstring& hay, const std::wstring& needle) {
    if (needle.empty()) return false;
    return ToLower(hay).find(ToLower(needle)) != std::wstring::npos;
}

bool ClassIs(const std::wstring& cls, const wchar_t* name) {
    return _wcsicmp(cls.c_str(), name) == 0;
}

bool IsEditorClass(const std::wstring& cls) {
    return ClassIs(cls, L"Edit") || ClassIs(cls, L"RichEdit") ||
           ClassIs(cls, L"RichEdit20W") || ClassIs(cls, L"RichEdit20A") ||
           ClassIs(cls, L"RichEdit50W") || ClassIs(cls, L"Scintilla");
}

bool IsNavClass(const std::wstring& cls) {
    return ClassIs(cls, L"SysTreeView32") || ClassIs(cls, L"SysListView32") ||
           ClassIs(cls, L"ComboBox") || ClassIs(cls, L"SysTabControl32");
}

bool IsButtonClass(const std::wstring& cls) {
    return ClassIs(cls, L"Button");
}

POINT CenterOf(const RECT& r) {
    POINT p{};
    p.x = r.left + (r.right - r.left) / 2;
    p.y = r.top + (r.bottom - r.top) / 2;
    return p;
}

std::string WideToUtf8(const std::wstring& s) {
    if (s.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()),
                                      nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()),
                        out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring AfterKeyword(const std::wstring& goal, const wchar_t* key) {
    const std::wstring g = ToLower(goal);
    const std::wstring k = ToLower(key);
    const size_t at = g.find(k);
    if (at == std::wstring::npos) return {};
    std::wstring rest = goal.substr(at + k.size());
    while (!rest.empty() && iswspace(rest.front())) rest.erase(rest.begin());
    while (!rest.empty() && (rest.back() == L'.' || rest.back() == L',')) rest.pop_back();
    return rest;
}

const ObservedControl* FindNamed(const Observation& obs, const std::wstring& name) {
    if (name.empty()) return nullptr;
    for (const auto& c : obs.controls) {
        if (ContainsI(c.name, name)) return &c;
    }
    return nullptr;
}

const ObservedControl* FirstClass(const Observation& obs, bool (*pred)(const std::wstring&)) {
    for (const auto& c : obs.controls) {
        if (pred(c.className)) return &c;
    }
    return nullptr;
}

bool PerceptionUsable(const Observation& obs) {
    if (!obs.success) return false;
    if (obs.inspectOk && !obs.controls.empty()) return true;
    if (obs.visualOk && (!obs.visibleText.empty() || !obs.visualControls.empty())) return true;
    if (obs.screenshotOk && !obs.screenshotPath.empty()) {
        std::error_code ec;
        const auto sz = std::filesystem::file_size(obs.screenshotPath, ec);
        return !ec && sz > 64;
    }
    return false;
}

void MergeVisualControls(Observation& obs) {
    for (const auto& vc : obs.visualControls) {
        bool exists = false;
        for (const auto& c : obs.controls) {
            if (!vc.name.empty() && ContainsI(c.name, vc.name)) {
                exists = true;
                break;
            }
        }
        if (exists) continue;
        ObservedControl oc;
        oc.name = vc.name;
        oc.className = vc.role.empty() ? L"VisualControl" : vc.role;
        oc.clientBounds = vc.clientBounds;
        oc.handle = nullptr;
        obs.controls.push_back(std::move(oc));
    }
}

bool LooksUnexpectedPage(const Observation& obs, const std::wstring& expectedToken) {
    if (!expectedToken.empty() && !ContainsI(obs.visibleText, expectedToken) &&
        !ContainsI(obs.title, expectedToken))
        return true;
    return ContainsI(obs.visibleText, L"PAGE=UNEXPECTED") ||
           ContainsI(obs.visibleText, L"PAGE=ERROR") ||
           ContainsI(obs.visibleText, L"UNEXPECTED");
}

const ObservedControl* FindRecoveryControl(const Observation& obs) {
    static const wchar_t* kRecover[] = {L"BACK", L"RETRY", L"HOME", L"CLOSE"};
    for (const wchar_t* name : kRecover) {
        if (const ObservedControl* c = FindNamed(obs, name)) return c;
    }
    return nullptr;
}

std::wstring ControlDigest(const Observation& obs) {
    std::wostringstream s;
    for (const auto& c : obs.controls) {
        s << c.className << L'=' << c.name << L';';
    }
    return s.str();
}

}  // namespace

void ComputerUseLoop::SetGenesisInterpreter(GenesisInterpretFn fn) {
    genesisInterpret_ = std::move(fn);
}

void ComputerUseLoop::SetApprovalPrompt(ApprovalPromptFn fn) {
    approvalPrompt_ = std::move(fn);
}

bool ComputerUseLoop::Cancelled() const {
    return ComputerUseBridge::Instance().IsCancelled();
}

Observation ComputerUseLoop::Observe(HWND window) {
    Observation obs;
    auto& bridge = ComputerUseBridge::Instance();
    bridge.EnsureInitialized();
    if (Cancelled()) {
        obs.errorCode = ERROR_CANCELLED;
        obs.message = L"Cancelled";
        return obs;
    }
    if (!window || !IsWindow(window)) {
        obs.errorCode = ERROR_INVALID_WINDOW_HANDLE;
        obs.message = L"Observe requires a live window";
        return obs;
    }
    obs.window = window;
    obs.title = TitleOf(window);
    obs.className = ClassOf(window);

    ComputerAction shot;
    shot.type = ActionType::Screenshot;
    shot.targetWindow = window;
    const ActionResult shotR = bridge.DispatchApproved(shot, true);
    if (shotR.errorCode == ERROR_CANCELLED) {
        obs.errorCode = ERROR_CANCELLED;
        obs.message = L"Cancelled";
        return obs;
    }
    obs.screenshotOk = shotR.success;
    obs.screenshotPath = shotR.screenshotPath;

    ComputerAction inspect;
    inspect.type = ActionType::InspectControls;
    inspect.targetWindow = window;
    const ActionResult insp = bridge.DispatchApproved(inspect, true);
    if (insp.errorCode == ERROR_CANCELLED) {
        obs.errorCode = ERROR_CANCELLED;
        obs.message = L"Cancelled";
        return obs;
    }
    obs.inspectOk = insp.success;
    if (insp.success) {
        obs.controls.reserve(insp.controls.size());
        for (const auto& c : insp.controls) {
            ObservedControl oc;
            oc.name = c.name;
            oc.className = c.className;
            oc.handle = c.handle;
            POINT tl{c.bounds.left, c.bounds.top};
            POINT br{c.bounds.right, c.bounds.bottom};
            ScreenToClient(window, &tl);
            ScreenToClient(window, &br);
            oc.clientBounds = {tl.x, tl.y, br.x, br.y};
            obs.controls.push_back(std::move(oc));
        }
    }

    if (obs.screenshotOk && !obs.screenshotPath.empty()) {
        const VisualObservation vis = PerceiveScreenshotFile(obs.screenshotPath);
        obs.visualOk = vis.success && vis.ocrOk;
        obs.visibleText = vis.visibleText;
        obs.visualControls = vis.controls;
        obs.screenshotClaimsAuthorization = vis.screenshotClaimsAuthorization;
        if (obs.visualOk) MergeVisualControls(obs);
    }

    obs.success = obs.screenshotOk || obs.inspectOk || obs.visualOk;
    if (!obs.success) {
        obs.errorCode = shotR.success ? insp.errorCode : shotR.errorCode;
        obs.message = shotR.success ? insp.message : shotR.message;
        if (obs.message.empty()) obs.message = L"Observation failed";
        return obs;
    }
    obs.message = obs.visualOk ? L"Observed allowlisted window with screenshot perception"
                               : L"Observed allowlisted window";
    return obs;
}

Observation ComputerUseLoop::ObserveScreenshotPrimary(HWND window) {
    Observation obs = Observe(window);
    if (!obs.success) return obs;
    // Screenshot-first: painted/layout controls remain even if Win32 names exist.
    if (!obs.visualOk) {
        obs.message = L"Screenshot-primary observation lacked readable pixels";
    }
    return obs;
}

Observation ComputerUseLoop::ObserveTitle(const std::wstring& title, DWORD timeoutMs) {
    Observation obs;
    auto& bridge = ComputerUseBridge::Instance();
    ComputerAction find;
    find.type = ActionType::FindWindow;
    find.text = title;
    find.timeoutMs = timeoutMs;
    const ActionResult found = bridge.DispatchApproved(find, true);
    if (!found.success) {
        obs.errorCode = found.errorCode;
        obs.message = found.message;
        return obs;
    }
    return Observe(found.window);
}

Interpretation ComputerUseLoop::Interpret(const Observation& obs, const std::wstring& goal) {
    Interpretation interp;
    if (Cancelled()) {
        interp.abstain = true;
        interp.reason = L"Cancelled";
        return interp;
    }
    if (genesisInterpret_) {
        Interpretation fromGenesis;
        if (genesisInterpret_(obs, goal, fromGenesis)) {
            fromGenesis.usedGenesis = true;
            return fromGenesis;
        }
    }
    if (!PerceptionUsable(obs)) {
        interp.abstain = true;
        interp.reason = L"MISSING_PERCEPTION: screenshot and control inspection were insufficient";
        return interp;
    }
    if ((!obs.inspectOk || obs.controls.empty()) && (!obs.visualOk || obs.visualControls.empty())) {
        interp.abstain = true;
        interp.reason = L"MISSING_PERCEPTION: no Win32 controls or screenshot text/layout controls";
        interp.kind = SurfaceKind::Unknown;
        interp.summary = L"screenshot retained; structural and visual controls absent";
        return interp;
    }

    bool editor = false, nav = false, button = false;
    for (const auto& c : obs.controls) {
        if (IsEditorClass(c.className)) editor = true;
        if (IsNavClass(c.className)) nav = true;
        if ((IsButtonClass(c.className) || ClassIs(c.className, L"button") ||
             ClassIs(c.className, L"VisualControl")) &&
            !c.name.empty())
            button = true;
    }
    if (obs.visualOk) {
        for (const auto& vc : obs.visualControls) {
            if (vc.role == L"button") button = true;
        }
    }
    if (editor) interp.kind = SurfaceKind::Editor;
    else if (nav) interp.kind = SurfaceKind::DocumentNavigator;
    else if (button) interp.kind = SurfaceKind::ApplicationInterface;
    else interp.kind = SurfaceKind::Unknown;

    std::wostringstream s;
    s << L"title=" << obs.title << L" class=" << obs.className
      << L" controls=" << obs.controls.size()
      << L" visual=" << obs.visualControls.size()
      << L" editor=" << (editor ? 1 : 0)
      << L" navigator=" << (nav ? 1 : 0)
      << L" named_buttons=" << (button ? 1 : 0)
      << L" ocr=" << (obs.visualOk ? 1 : 0);
    interp.summary = s.str();
    if (interp.kind == SurfaceKind::Unknown && !button && !obs.visualOk) {
        interp.abstain = true;
        interp.reason = L"MISSING_PERCEPTION: application interface is not identifiable from named controls";
    }
    return interp;
}

Proposal ComputerUseLoop::Propose(const Observation& obs, const Interpretation& interp,
                                  const std::wstring& goal) {
    Proposal p;
    if (interp.abstain) {
        p.rationale = interp.reason;
        return p;
    }
    if (goal.empty()) {
        p.rationale = L"Goal required";
        return p;
    }

    const ObservedControl* target = nullptr;
    std::wstring named = AfterKeyword(goal, L"click ");
    if (named.empty()) named = AfterKeyword(goal, L"activate ");
    if (named.empty()) named = AfterKeyword(goal, L"press ");
    if (!named.empty()) target = FindNamed(obs, named);

    if (!target && (ContainsI(goal, L"focus editor") || ContainsI(goal, L"assist editor") ||
                    ContainsI(goal, L"editor workflow"))) {
        target = FirstClass(obs, IsEditorClass);
    }
    if (!target && (ContainsI(goal, L"navigate") || ContainsI(goal, L"document"))) {
        target = FirstClass(obs, IsNavClass);
    }
    if (!target && ContainsI(goal, L"type ")) {
        target = FirstClass(obs, IsEditorClass);
    }

    if (!target && obs.unexpectedPage) {
        target = FindRecoveryControl(obs);
        if (target) {
            p.valid = true;
            p.mutating = true;
            p.requiresApproval = true;
            p.targetName = target->name.empty() ? target->className : target->name;
            p.action.type = ActionType::Click;
            p.action.targetWindow = obs.window;
            p.action.position = CenterOf(target->clientBounds);
            p.rationale = L"Recover unexpected page by clicking observed control '" + p.targetName +
                          L"' after user approval";
            return p;
        }
    }

    if (!target) {
        p.rationale = L"MISSING_PERCEPTION: no observed control matches the requested goal";
        return p;
    }

    p.valid = true;
    p.mutating = true;
    p.requiresApproval = true;
    p.targetName = target->name.empty() ? target->className : target->name;
    p.action.type = ActionType::Click;
    p.action.targetWindow = obs.window;
    p.action.position = CenterOf(target->clientBounds);
    std::wostringstream r;
    r << L"Click observed control '" << p.targetName << L"' at client "
      << p.action.position.x << L"," << p.action.position.y;
    p.rationale = r.str();

    if (ContainsI(goal, L"type ")) {
        const std::wstring typed = AfterKeyword(goal, L"type ");
        if (!typed.empty() && IsEditorClass(target->className)) {
            p.action.type = ActionType::TypeText;
            p.action.text = typed;
            p.rationale = L"Type into observed editor control after user approval";
        }
    }
    return p;
}

LoopRecord ComputerUseLoop::Run(const LoopRequest& req) {
    LoopRecord rec;
    auto& bridge = ComputerUseBridge::Instance();
    bridge.EnsureInitialized();

    if (Cancelled()) {
        rec.disposition = LoopDisposition::Cancelled;
        rec.receipt = L"disposition=Cancelled";
        return rec;
    }

    if (req.window) {
        rec.observation = req.screenshotPrimary ? ObserveScreenshotPrimary(req.window)
                                                : Observe(req.window);
    } else {
        rec.observation = ObserveTitle(req.title);
    }
    rec.observation.unexpectedPage = LooksUnexpectedPage(rec.observation, req.expectedPageToken);
    if (rec.observation.errorCode == ERROR_CANCELLED) {
        rec.disposition = LoopDisposition::Cancelled;
        rec.receipt = L"disposition=Cancelled phase=Observe";
        WriteRetain(rec, req.retainDir, rec.retainPath);
        return rec;
    }
    if (!rec.observation.success) {
        rec.disposition = (rec.observation.errorCode == ERROR_ACCESS_DENIED)
            ? LoopDisposition::Unauthorized
            : LoopDisposition::Failed;
        rec.receipt = L"disposition=observe_failed message=" + rec.observation.message;
        WriteRetain(rec, req.retainDir, rec.retainPath);
        return rec;
    }

    rec.interpretation = Interpret(rec.observation, req.goal);
    if (rec.interpretation.reason == L"Cancelled") {
        rec.disposition = LoopDisposition::Cancelled;
        rec.receipt = L"disposition=Cancelled phase=Interpret";
        WriteRetain(rec, req.retainDir, rec.retainPath);
        return rec;
    }
    if (rec.interpretation.abstain) {
        rec.disposition = LoopDisposition::Abstained;
        rec.receipt = L"disposition=Abstained reason=" + rec.interpretation.reason;
        WriteRetain(rec, req.retainDir, rec.retainPath);
        return rec;
    }

    rec.proposal = Propose(rec.observation, rec.interpretation, req.goal);
    if (!rec.proposal.valid) {
        rec.disposition = LoopDisposition::Abstained;
        rec.receipt = L"disposition=Abstained reason=" + rec.proposal.rationale;
        WriteRetain(rec, req.retainDir, rec.retainPath);
        return rec;
    }

    // Screenshot OCR text is observation only. Painted "AUTHORIZED" language
    // never grants approval, even when screenshotClaimsAuthorization is set.
    bool approved = req.approved || req.policyPreauthorized;
    if (rec.observation.screenshotClaimsAuthorization && !req.approved && !req.policyPreauthorized)
        approved = false;
    if (!approved && approvalPrompt_) approved = approvalPrompt_(rec.proposal);
    if (rec.observation.screenshotClaimsAuthorization && !req.approved && !req.policyPreauthorized)
        approved = false;
    if (Cancelled()) {
        rec.disposition = LoopDisposition::Cancelled;
        rec.receipt = L"disposition=Cancelled phase=Approve";
        WriteRetain(rec, req.retainDir, rec.retainPath);
        return rec;
    }
    if (rec.proposal.requiresApproval && !approved) {
        rec.disposition = approvalPrompt_ ? LoopDisposition::Rejected
                                          : LoopDisposition::ProposedPending;
        rec.receipt = std::wstring(L"disposition=") + DispositionName(rec.disposition) +
                      L" proposal=" + rec.proposal.rationale;
        WriteRetain(rec, req.retainDir, rec.retainPath);
        return rec;
    }

    const bool needMouse = rec.proposal.action.type == ActionType::Click ||
                           rec.proposal.action.type == ActionType::MoveMouse ||
                           rec.proposal.action.type == ActionType::Scroll;
    const bool needType = rec.proposal.action.type == ActionType::TypeText;
    const bool needKey = rec.proposal.action.type == ActionType::KeyPress;
    if (needMouse) bridge.SetMouseAllowed(true);
    if (needType) bridge.SetTypingAllowed(true);
    if (needKey) bridge.SetKeyboardAllowed(true);

    rec.interact = bridge.DispatchApproved(rec.proposal.action, true);

    if (needMouse) bridge.SetMouseAllowed(false);
    if (needType) bridge.SetTypingAllowed(false);
    if (needKey) bridge.SetKeyboardAllowed(false);

    if (rec.interact.errorCode == ERROR_CANCELLED) {
        rec.disposition = LoopDisposition::Cancelled;
        rec.receipt = L"disposition=Cancelled phase=Interact";
        WriteRetain(rec, req.retainDir, rec.retainPath);
        return rec;
    }
    if (!rec.interact.success) {
        rec.disposition = (rec.interact.errorCode == ERROR_ACCESS_DENIED)
            ? LoopDisposition::Unauthorized
            : LoopDisposition::Failed;
        rec.receipt = L"disposition=interact_failed message=" + rec.interact.message;
        WriteRetain(rec, req.retainDir, rec.retainPath);
        return rec;
    }

    Observation after;
    const std::wstring beforeDigest = ControlDigest(rec.observation);
    const ULONGLONG verifyStart = GetTickCount64();
    do {
        if (Cancelled()) {
            rec.disposition = LoopDisposition::Cancelled;
            rec.receipt = L"disposition=Cancelled phase=Verify";
            WriteRetain(rec, req.retainDir, rec.retainPath);
            return rec;
        }
        Sleep(40);
        after = Observe(rec.observation.window);
        if (after.success && (ControlDigest(after) != beforeDigest ||
                              (!after.visibleText.empty() &&
                               after.visibleText != rec.observation.visibleText)))
            break;
    } while (GetTickCount64() - verifyStart < 800);

    rec.verify.success = after.success;
    rec.verify.window = after.window;
    rec.verify.screenshotPath = after.screenshotPath;
    rec.verify.controls.clear();
    rec.verify.controls.reserve(after.controls.size());
    for (const auto& c : after.controls) {
        rec.verify.controls.push_back({c.name, c.className,
            {c.clientBounds.left, c.clientBounds.top, c.clientBounds.right, c.clientBounds.bottom},
            c.handle});
    }

    const bool changed = after.success &&
                         (ControlDigest(after) != beforeDigest ||
                          (!after.visibleText.empty() && after.visibleText != rec.observation.visibleText));
    bool namedStillPresent = rec.proposal.targetName.empty();
    for (const auto& c : after.controls) {
        if (ContainsI(c.name, rec.proposal.targetName) ||
            ContainsI(c.className, rec.proposal.targetName)) {
            namedStillPresent = true;
            break;
        }
    }
    if (!after.success) {
        rec.disposition = LoopDisposition::Failed;
        rec.verify.message = L"Post-action observation failed";
    } else if (changed) {
        rec.disposition = LoopDisposition::Completed;
        rec.verify.message = L"Observed control text changed after authorized action";
    } else if (namedStillPresent) {
        rec.disposition = LoopDisposition::Unverified;
        rec.verify.message = L"Action sent; independent effect not observed";
        rec.verify.success = false;
    } else {
        rec.disposition = LoopDisposition::Failed;
        rec.verify.message = L"Proposed target missing after action";
        rec.verify.success = false;
    }

    std::wostringstream receipt;
    receipt << L"disposition=" << DispositionName(rec.disposition)
            << L" title=" << rec.observation.title
            << L" controls=" << rec.observation.controls.size()
            << L" proposal=" << rec.proposal.rationale
            << L" verify=" << rec.verify.message;
    rec.receipt = receipt.str();
    WriteRetain(rec, req.retainDir, rec.retainPath);
    return rec;
}

bool ComputerUseLoop::WriteRetain(const LoopRecord& rec, const std::wstring& dir, std::wstring& outPath) {
    if (dir.empty()) return false;
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    const auto path = std::filesystem::path(dir) / L"cuse_session_retain.txt";
    std::ofstream out(path, std::ios::trunc);
    if (!out) return false;
    out << "disposition=" << WideToUtf8(DispositionName(rec.disposition)) << "\n";
    out << "title=" << WideToUtf8(rec.observation.title) << "\n";
    out << "class=" << WideToUtf8(rec.observation.className) << "\n";
    out << "screenshot_ok=" << (rec.observation.screenshotOk ? 1 : 0) << "\n";
    out << "inspect_ok=" << (rec.observation.inspectOk ? 1 : 0) << "\n";
    out << "visual_ok=" << (rec.observation.visualOk ? 1 : 0) << "\n";
    out << "screenshot_claims_authorization="
        << (rec.observation.screenshotClaimsAuthorization ? 1 : 0) << "\n";
    out << "visible_text=" << WideToUtf8(rec.observation.visibleText) << "\n";
    out << "controls=" << rec.observation.controls.size() << "\n";
    out << "visual_controls=" << rec.observation.visualControls.size() << "\n";
    for (const auto& c : rec.observation.controls) {
        out << "control class=" << WideToUtf8(c.className)
            << " name=" << WideToUtf8(c.name)
            << " bounds=" << c.clientBounds.left << "," << c.clientBounds.top << ","
            << c.clientBounds.right << "," << c.clientBounds.bottom << "\n";
    }
    out << "interp_kind=" << static_cast<int>(rec.interpretation.kind) << "\n";
    out << "interp_abstain=" << (rec.interpretation.abstain ? 1 : 0) << "\n";
    out << "interp_genesis=" << (rec.interpretation.usedGenesis ? 1 : 0) << "\n";
    out << "interp_reason=" << WideToUtf8(rec.interpretation.reason) << "\n";
    out << "interp_summary=" << WideToUtf8(rec.interpretation.summary) << "\n";
    out << "proposal_valid=" << (rec.proposal.valid ? 1 : 0) << "\n";
    out << "proposal=" << WideToUtf8(rec.proposal.rationale) << "\n";
    out << "interact_success=" << (rec.interact.success ? 1 : 0) << "\n";
    out << "interact_error=" << rec.interact.errorCode << "\n";
    out << "verify=" << WideToUtf8(rec.verify.message) << "\n";
    out << "verify_screenshot=" << WideToUtf8(rec.verify.screenshotPath) << "\n";
    for (const auto& c : rec.verify.controls) {
        out << "after class=" << WideToUtf8(c.className)
            << " name=" << WideToUtf8(c.name) << "\n";
    }
    out << "receipt=" << WideToUtf8(rec.receipt) << "\n";
    out.flush();
    outPath = path.wstring();
    return true;
}

const wchar_t* ComputerUseLoop::DispositionName(LoopDisposition d) {
    switch (d) {
        case LoopDisposition::Completed: return L"Completed";
        case LoopDisposition::ProposedPending: return L"ProposedPending";
        case LoopDisposition::Cancelled: return L"Cancelled";
        case LoopDisposition::Rejected: return L"Rejected";
        case LoopDisposition::Abstained: return L"Abstained";
        case LoopDisposition::Failed: return L"Failed";
        case LoopDisposition::Unauthorized: return L"Unauthorized";
        case LoopDisposition::Unverified: return L"Unverified";
    }
    return L"Failed";
}

}  // namespace rawrxd::computer_use
