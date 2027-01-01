// Local GUI verification for the computer-use control loop.
// Creates an owned fixture window, observes it, proposes, cancels/approves,
// executes one harmless click, verifies the outcome, and rejects unauthorized work.
#include "ComputerUseBridge.h"
#include "ComputerUseLoop.h"
#include <atomic>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>

using namespace rawrxd::computer_use;

namespace {
int g_fails = 0;
std::atomic<int> g_clicks{0};
HWND g_status = nullptr;
HWND g_edit = nullptr;
constexpr int IDC_PROBE = 1001;
constexpr int IDC_STATUS = 1002;
constexpr int IDC_EDIT = 1003;

void expect(bool ok, const char* name) {
    std::cout << (ok ? "PASS " : "FAIL ") << name << "\n";
    if (!ok) ++g_fails;
}

void pump(int rounds = 8) {
    for (int i = 0; i < rounds; ++i) {
        MSG msg{};
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Sleep(10);
    }
}

LRESULT CALLBACK FixtureProc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    switch (message) {
        case WM_COMMAND:
            if (LOWORD(wparam) == IDC_PROBE) {
                const int n = g_clicks.fetch_add(1) + 1;
                if (g_status) {
                    wchar_t buf[64]{};
                    wsprintfW(buf, L"CLICKS=%d", n);
                    SetWindowTextW(g_status, buf);
                }
                return 0;
            }
            break;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(window, &ps);
            RECT rc{};
            GetClientRect(window, &rc);
            HBRUSH brush = CreateSolidBrush(RGB(25, 23, 36));
            FillRect(hdc, &rc, brush);
            DeleteObject(brush);
            EndPaint(window, &ps);
            return 0;
        }
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

HWND CreateFixture() {
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = FixtureProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"RawrXDCuseLoopFixture";
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    RegisterClassExW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"RawrXD CUSE Fixture",
                                WS_OVERLAPPEDWINDOW | WS_VISIBLE, 80, 80, 420, 260,
                                nullptr, nullptr, wc.hInstance, nullptr);
    CreateWindowExW(0, L"STATIC", L"Document: CUSE_DOC_READY",
                    WS_CHILD | WS_VISIBLE, 16, 16, 360, 20, hwnd, nullptr, wc.hInstance, nullptr);
    g_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"editor-buffer",
                             WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 16, 44, 360, 24,
                             hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_EDIT)),
                             wc.hInstance, nullptr);
    CreateWindowExW(0, L"BUTTON", L"CUSE Probe",
                    WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 16, 84, 140, 32,
                    hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_PROBE)),
                    wc.hInstance, nullptr);
    g_status = CreateWindowExW(0, L"STATIC", L"CLICKS=0",
                               WS_CHILD | WS_VISIBLE, 16, 128, 200, 20,
                               hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_STATUS)),
                               wc.hInstance, nullptr);
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);
    pump();
    SetForegroundWindow(hwnd);
    pump(4);
    return hwnd;
}

bool AnswerDialog(const wchar_t* title, int command) {
    for (int i = 0; i < 200; ++i) {
        HWND box = FindWindowW(L"#32770", title);
        if (box) {
            DWORD pid = 0;
            GetWindowThreadProcessId(box, &pid);
            if (pid == GetCurrentProcessId()) {
                PostMessageW(box, WM_COMMAND, static_cast<WPARAM>(command), 0);
                return true;
            }
        }
        Sleep(25);
    }
    return false;
}

std::wstring StatusText() {
    wchar_t buf[64]{};
    if (g_status) GetWindowTextW(g_status, buf, 64);
    return buf;
}

void CopyIfExists(const std::wstring& src, const std::wstring& dst) {
    if (src.empty()) return;
    CopyFileW(src.c_str(), dst.c_str(), FALSE);
}
}  // namespace

int wmain(int argc, wchar_t** argv) {
    std::wstring evidenceDir = L"E:\\rawrxd_build_tmp\\cuse";
    if (argc >= 2 && argv[1] && argv[1][0]) evidenceDir = argv[1];
    CreateDirectoryW(L"E:\\rawrxd_build_tmp", nullptr);
    CreateDirectoryW(evidenceDir.c_str(), nullptr);

    auto& bridge = ComputerUseBridge::Instance();
    bridge.EnsureInitialized();
    bridge.AllowOwnProcess();
    bridge.ResetCancel();

    HWND fixture = CreateFixture();
    expect(fixture != nullptr, "fixture_created");

    ComputerUseLoop loop;
    const Observation obs = loop.Observe(fixture);
    expect(obs.success && obs.screenshotOk, "observe_screenshot");
    expect(obs.inspectOk && obs.controls.size() >= 3, "observe_inspect_controls");
    bool sawProbe = false, sawEdit = false, sawDoc = false;
    for (const auto& c : obs.controls) {
        if (c.name.find(L"CUSE Probe") != std::wstring::npos) sawProbe = true;
        if (c.className == L"Edit") sawEdit = true;
        if (c.name.find(L"CUSE_DOC_READY") != std::wstring::npos) sawDoc = true;
    }
    expect(sawProbe && sawEdit && sawDoc, "interpret_named_controls");
    CopyIfExists(obs.screenshotPath, evidenceDir + L"\\observe_before.bmp");

    const Interpretation interp = loop.Interpret(obs, L"activate CUSE Probe");
    expect(!interp.abstain && interp.kind == SurfaceKind::Editor, "interpret_editor_surface");

    const Proposal proposal = loop.Propose(obs, interp, L"activate CUSE Probe");
    expect(proposal.valid && proposal.mutating && proposal.requiresApproval, "propose_click");
    expect(proposal.targetName.find(L"CUSE Probe") != std::wstring::npos, "propose_named_target");

    LoopRequest pending;
    pending.window = fixture;
    pending.goal = L"activate CUSE Probe";
    pending.approved = false;
    pending.retainDir = evidenceDir;
    const LoopRecord cancelledProposal = loop.Run(pending);
    expect(cancelledProposal.disposition == LoopDisposition::ProposedPending, "proposal_awaits_approval");
    expect(g_clicks.load() == 0 && StatusText() == L"CLICKS=0", "unapproved_action_not_executed");

    bool cancelDialogSeen = false;
    std::thread cancelUi([&] {
        cancelDialogSeen = AnswerDialog(L"CUSE Approval", IDNO);
    });
    const int cancelChoice = MessageBoxW(fixture,
        L"Approve proposed click on CUSE Probe?",
        L"CUSE Approval", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2);
    cancelUi.join();
    expect(cancelDialogSeen && cancelChoice == IDNO, "approval_cancel_path");
    expect(g_clicks.load() == 0, "cancel_left_fixture_unchanged");

    bool approveDialogSeen = false;
    std::thread approveUi([&] {
        approveDialogSeen = AnswerDialog(L"CUSE Approval", IDYES);
    });
    const int approveChoice = MessageBoxW(fixture,
        L"Approve proposed click on CUSE Probe?",
        L"CUSE Approval", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2);
    approveUi.join();
    expect(approveDialogSeen && approveChoice == IDYES, "approval_accept_path");

    SetForegroundWindow(fixture);
    BringWindowToTop(fixture);
    pump(6);
    LoopRequest run;
    run.window = fixture;
    run.goal = L"activate CUSE Probe";
    run.approved = true;
    run.retainDir = evidenceDir;
    LoopRecord done{};
    std::atomic<bool> runDone{false};
    std::thread runner([&] {
        done = loop.Run(run);
        runDone.store(true);
    });
    const ULONGLONG runStart = GetTickCount64();
    while (!runDone.load() && GetTickCount64() - runStart < 8000) {
        pump(2);
    }
    runner.join();
    pump(8);
    expect(done.interact.success, "authorized_click_sent");
    expect(g_clicks.load() == 1 && StatusText() == L"CLICKS=1", "verify_click_outcome");
    expect(done.disposition == LoopDisposition::Completed, "loop_completed_after_verify");
    CopyIfExists(done.verify.screenshotPath, evidenceDir + L"\\observe_after.bmp");
    expect(!done.retainPath.empty(), "retain_written");

    ComputerAction findAbsent;
    findAbsent.type = ActionType::FindWindow;
    findAbsent.text = L"RawrXDCuseAbsentWindowTitle";
    findAbsent.timeoutMs = 8000;
    std::atomic<bool> waitDone{false};
    ActionResult waitResult{};
    std::thread waiter([&] {
        waitResult = bridge.DispatchApproved(findAbsent, true);
        waitDone.store(true);
    });
    Sleep(80);
    const ULONGLONG t0 = GetTickCount64();
    bridge.Cancel();
    waiter.join();
    const ULONGLONG cancelMs = GetTickCount64() - t0;
    expect(waitDone.load() && waitResult.errorCode == ERROR_CANCELLED, "cancellation_works");
    expect(cancelMs < 1500, "cancellation_prompt");
    bridge.ResetCancel();

    ComputerAction foreign;
    foreign.type = ActionType::Click;
    foreign.targetWindow = GetDesktopWindow();
    foreign.position = {4, 4};
    bridge.SetMouseAllowed(true);
    const ActionResult denied = bridge.DispatchApproved(foreign, true);
    bridge.SetMouseAllowed(false);
    expect(!denied.success && denied.errorCode == ERROR_ACCESS_DENIED, "unauthorized_target_rejected");

    ComputerAction launch;
    launch.type = ActionType::LaunchProcess;
    launch.text = L"C:\\Windows\\System32\\notepad.exe";
    const ActionResult launchDenied = bridge.DispatchApproved(launch, true);
    expect(!launchDenied.success, "unauthorized_launch_rejected");

    Observation empty;
    empty.success = true;
    empty.screenshotOk = false;
    empty.inspectOk = false;
    const Interpretation abstain = loop.Interpret(empty, L"activate CUSE Probe");
    expect(abstain.abstain, "missing_perception_abstains");

    rawrxd::tools::Registry reg;
    bridge.RegisterTools(reg);
    rawrxd::tools::Request loopReq;
    loopReq.name = "computer_use.loop";
    loopReq.args["hwnd"] = std::to_string(reinterpret_cast<uintptr_t>(fixture));
    loopReq.args["goal"] = "activate CUSE Probe";
    const auto unapprovedTool = reg.call(loopReq, [](const rawrxd::tools::Tool&,
                                                     const rawrxd::tools::Request&) { return false; });
    expect(!unapprovedTool.ok, "loop_tool_requires_approval");
    expect(reg.names().size() >= 11, "loop_tools_registered");

    const std::wstring receiptPath = evidenceDir + L"\\loop_verify_log.txt";
    std::wofstream log(receiptPath);
    if (log) {
        log << L"observe_controls=" << obs.controls.size() << L"\n";
        log << L"proposal=" << proposal.rationale << L"\n";
        log << L"cancel_dialog=" << cancelChoice << L"\n";
        log << L"approve_dialog=" << approveChoice << L"\n";
        log << L"clicks=" << g_clicks.load() << L"\n";
        log << L"status=" << StatusText() << L"\n";
        log << L"disposition=" << ComputerUseLoop::DispositionName(done.disposition) << L"\n";
        log << L"cancel_ms=" << cancelMs << L"\n";
        log << L"unauthorized=" << denied.errorCode << L"\n";
        log << L"fails=" << g_fails << L"\n";
    }

    DestroyWindow(fixture);
    std::cout << (g_fails ? "LOOP VERIFY FAIL\n" : "LOOP VERIFY PASS\n");
    return g_fails ? 1 : 0;
}
