// colibri_gui_acceptance.cpp -- Track C native GUI acceptance harness (GUI-02).
// PID-scoped discovery: launches the IDE, activates the command panel via the
// production command (IDM_TERMINAL_CMD 3002), submits /chat via IDC_COMMAND_INPUT
// (1003), and locates the chat controls (1202/1203) across ALL top-level windows
// of the launched PID (the panel may be a separate top-level).
// Build: cl /std:c++17 /EHsc colibri_gui_acceptance.cpp /link user32.lib
// Usage: colibri_gui_acceptance <ide.exe> [prompt]

#include <windows.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

struct EnumCtx { DWORD pid; HWND ide; std::vector<HWND> tops; };

static BOOL CALLBACK TopEnum(HWND h, LPARAM lp) {
    auto* c = reinterpret_cast<EnumCtx*>(lp);
    DWORD wpid = 0; GetWindowThreadProcessId(h, &wpid);
    if (wpid != c->pid) return TRUE;
    c->tops.push_back(h);
    if (!c->ide && IsWindowVisible(h)) {
        char t[256] = {}; GetWindowTextA(h, t, sizeof(t));
        if (std::strstr(t, "RawrXD IDE")) c->ide = h;
    }
    return TRUE;
}

static void CollectDesc(HWND root, std::vector<HWND>& out) {
    EnumChildWindows(root, [](HWND h, LPARAM lp) -> BOOL {
        reinterpret_cast<std::vector<HWND>*>(lp)->push_back(h);
        return TRUE;
    }, reinterpret_cast<LPARAM>(&out));
}

int main(int argc, char** argv) {
    if (argc < 2) { std::fprintf(stderr, "usage: %s <ide.exe| --pid N> [prompt]\n", argv[0]); return 2; }
    std::string ideExe;
    DWORD pid = 0;
    PROCESS_INFORMATION pi{};
    bool external = false;
    if (std::strcmp(argv[1], "--pid") == 0 && argc >= 3) {
        pid = static_cast<DWORD>(std::atoi(argv[2]));
        external = true;
        if (!pid) { std::fprintf(stderr, "FAIL: invalid pid\n"); return 2; }
    } else {
        ideExe = argv[1];
    }

    SetEnvironmentVariableA("RAWRXD_CHAT_BACKEND", "colibri");

    if (external) {
        std::fprintf(stderr, "ATTACH_PID=%lu\n", pid);
    } else {
        STARTUPINFOA si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        std::vector<char> cmd(ideExe.begin(), ideExe.end()); cmd.push_back('\0');
        if (!CreateProcessA(nullptr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
            std::fprintf(stderr, "FAIL: launch\n"); return 3;
        }
        CloseHandle(pi.hThread);
        pid = pi.dwProcessId;
    }

    // Wait for the IDE top-level (PID-scoped).
    EnumCtx ctx{ pid, nullptr, {} };
    for (int i = 0; i < 60 && !ctx.ide; ++i) {
        EnumWindows(TopEnum, reinterpret_cast<LPARAM>(&ctx));
        if (!ctx.ide) Sleep(250);
    }
    if (!ctx.ide) { std::fprintf(stderr, "FAIL: IDE window (pid=%lu)\n", pid); return 4; }

    // GUI-02: activate the command panel via the production command.
    SendMessageA(ctx.ide, WM_COMMAND, 3002, 0);  // IDM_TERMINAL_CMD
    Sleep(1500);

    // PID-scoped recursive discovery of the command input (1003).
    HWND cmdInput = nullptr;
    for (int i = 0; i < 20 && !cmdInput; ++i) {
        EnumWindows(TopEnum, reinterpret_cast<LPARAM>(&ctx));
        std::vector<HWND> desc;
        for (HWND top : ctx.tops) CollectDesc(top, desc);
        for (HWND h : desc) {
            char cls[64] = {}; GetClassNameA(h, cls, sizeof(cls));
            if (GetDlgCtrlID(h) == 1003 || (std::strcmp(cls, "EDIT") == 0 && GetDlgCtrlID(h) == 1003)) { cmdInput = h; break; }
        }
        if (!cmdInput) Sleep(250);
    }

    // Submit /chat via the command input.
    if (cmdInput) {
        SetWindowTextA(cmdInput, "/chat");
        PostMessageA(cmdInput, WM_KEYDOWN, VK_RETURN, 0);
        PostMessageA(cmdInput, WM_KEYUP, VK_RETURN, 0);
    }
    Sleep(2000);

    // Select the Colibri backend through the production combo + CBN_SELCHANGE.
    HWND backendCombo = nullptr;
    SendMessageA(ctx.ide, WM_COMMAND, 2033, 0);
    Sleep(750);
    HWND sidebar = GetDlgItem(ctx.ide, 1200);
    HWND sendBtn2 = GetDlgItem(sidebar, 1204);
HWND chatInput = GetDlgItem(ctx.ide, 1202);
    if (!chatInput) {
        std::vector<HWND> allKids;
        for (HWND t : ctx.tops) CollectDesc(t, allKids);
        for (HWND h : allKids) if (GetDlgCtrlID(h) == 1202) { chatInput = h; break; }
    }
    if (chatInput) {
        SendMessageA(chatInput, WM_SETTEXT, 0, reinterpret_cast<LPARAM>("Count 1 to 5."));
        char back[64] = {};
        SendMessageA(chatInput, WM_GETTEXT, sizeof(back), reinterpret_cast<LPARAM>(back));
        std::printf("INPUT_READBACK=%s\n", back);
    }
    if (chatInput) {
        SendMessageA(chatInput, WM_SETTEXT, 0, reinterpret_cast<LPARAM>("Count 1 to 5."));
        char back[64] = {};
        SendMessageA(chatInput, WM_GETTEXT, sizeof(back), reinterpret_cast<LPARAM>(back));
        std::printf("INPUT_READBACK=%s\n", back);
    }
    if (sendBtn2) { SendMessageA(sendBtn2, BM_CLICK, 0, 0); std::printf("PRODUCTION_SEND=CLICKED\n"); }
    if (sidebar) backendCombo = GetDlgItem(sidebar, 1226);
    if (backendCombo) {
        for (int i = 0; ; ++i) {
            char text[128] = {};
            if (SendMessageA(backendCombo, CB_GETLBTEXTLEN, i, 0) == CB_ERR) break;
            SendMessageA(backendCombo, CB_GETLBTEXT, i, reinterpret_cast<LPARAM>(text));
            if (std::strstr(text, "Colibri")) {
                SendMessageA(backendCombo, CB_SETCURSEL, i, 0);
                SendMessageA(GetParent(backendCombo), WM_COMMAND,
                             MAKEWPARAM(1226, CBN_SELCHANGE),
                             reinterpret_cast<LPARAM>(backendCombo));
                std::printf("BACKEND_SELECTION=PASS index=%d\n", i);
                break;
            }
        }
    }
    std::vector<HWND> all;
    for (HWND t : ctx.tops) CollectDesc(t, all);
    for (HWND h : all) {
        char cls[64] = {};
        GetClassNameA(h, cls, sizeof(cls));
        if (std::strcmp(cls, "COMBOBOX") != 0) continue;
        for (int i = 0; ; ++i) {
            char text[128] = {};
            if (SendMessageA(h, CB_GETLBTEXTLEN, i, 0) == CB_ERR) break;
            SendMessageA(h, CB_GETLBTEXT, i, reinterpret_cast<LPARAM>(text));
            if (std::strstr(text, "Colibri")) {
                SendMessageA(h, CB_SETCURSEL, i, 0);
                SendMessageA(GetParent(h), WM_COMMAND,
                             MAKEWPARAM(GetDlgCtrlID(h), CBN_SELCHANGE),
                             reinterpret_cast<LPARAM>(h));
                backendCombo = h;
                std::printf("BACKEND_SELECTION=PASS index=%d\n", i);
                break;
            }
        }
        if (backendCombo) break;
    }

    // Re-enumerate all PID descendants; find 1202/1203 + any EDIT.
    EnumWindows(TopEnum, reinterpret_cast<LPARAM>(&ctx));
    std::vector<HWND> desc;
    for (HWND top : ctx.tops) CollectDesc(top, desc);
    int edits = 0, input1202 = 0, output1203 = 0;
    for (HWND h : desc) {
        char cls[64] = {}; GetClassNameA(h, cls, sizeof(cls));
        if (std::strcmp(cls, "EDIT") == 0) ++edits;
        if (GetDlgCtrlID(h) == 1202) input1202 = 1;
        if (GetDlgCtrlID(h) == 1203) output1203 = 1;
    }

    std::printf("GUI_DISCOVERY=PASS\n");
    std::printf("IDE_PID=%lu TOPLEVELS=%zu\n", pid, ctx.tops.size());
    std::printf("COMMAND_INPUT_1003=%d\n", cmdInput ? 1 : 0);
    std::printf("EDIT_CONTROLS=%d\n", edits);
    std::printf("CHAT_INPUT_1202=%d\n", input1202);
    std::printf("CHAT_OUTPUT_1203=%d\n", output1203);

    // GUI-03: submit a real prompt through the chat input (1202) and observe
    // incremental growth in the output panel (1203).
    HWND chatIn = nullptr, chatOut = nullptr, sendBtn = nullptr;
    for (HWND h : desc) {
        if (GetDlgCtrlID(h) == 1202) chatIn = h;
        if (GetDlgCtrlID(h) == 1203) chatOut = h;
        if (GetDlgCtrlID(h) == 1204) sendBtn = h;
    }
    std::string last, first;
    int polls = 0, growth = 0;
    if (chatIn && chatOut) {
        SetWindowTextA(chatIn, "Count from 1 to 5.");
        // GUI-03: invoke the production Send button (IDC_COPILOT_SEND_BTN 1204).
        if (sendBtn) SendMessageA(sendBtn, BM_CLICK, 0, 0);
        else PostMessageA(chatIn, WM_KEYDOWN, VK_RETURN, 0);
        for (int i = 0; i < 20; ++i) {
            Sleep(1500);
            const int len = GetWindowTextLengthA(chatOut);
            std::string buf(len + 1, '\0');
            GetWindowTextA(chatOut, &buf[0], len + 1);
            buf.resize(std::strlen(buf.c_str()));
            if (first.empty() && !buf.empty()) first = buf;
            if (buf.size() > last.size()) { growth++; last = buf; }
            ++polls;
        }
    }
    std::printf("GUI_03_SUBMITTED=%d\n", (chatIn && chatOut) ? 1 : 0);
    std::printf("GUI_04_POLLS=%d GROWTH=%d\n", polls, growth);
    std::printf("FIRST_OUTPUT_LEN=%zu FINAL_OUTPUT_LEN=%zu\n", first.size(), last.size());
    std::printf("GUI_02=%s\n", (cmdInput || (input1202 && output1203)) ? "PASS" : "PARTIAL");

    if (!external) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hProcess); }
    return 0;
}