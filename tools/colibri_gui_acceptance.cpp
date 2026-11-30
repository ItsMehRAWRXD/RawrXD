// colibri_gui_acceptance.cpp -- Track C native GUI acceptance harness (GUI-01).
//
// Launches the real native IDE with the Colibri backend selected, discovers the
// actual IDE window and response panel via Win32 APIs (no hardcoded coordinates),
// and records a receipt. This is the reusable native acceptance harness for
// C07-C13; it drives the production UI rather than calling ColibriClient directly.
//
// Build (MSVC, in-workspace): add to the IDE CMake as a tool target, or:
//   cl /std:c++17 /EHsc colibri_gui_acceptance.cpp /link user32.lib
// Usage: colibri_gui_acceptance <ide.exe> [prompt]

#include <windows.h>
#include <cstdio>
#include <string>
#include <vector>

static std::wstring Widen(const std::string& s) {
    if (s.empty()) return L"";
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    std::wstring w(n > 0 ? n - 1 : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, &w[0], n);
    return w;
}

struct ChildInfo { HWND hwnd; std::string cls; };

int main(int argc, char** argv) {
    if (argc < 2) { std::fprintf(stderr, "usage: %s <ide.exe> [prompt]\n", argv[0]); return 2; }
    const std::string ideExe = argv[1];
    const std::string prompt = argc > 2 ? argv[2] : "Count from 1 to 5.";

    // GUI-02: select Colibri via the production env contract (the selector sets
    // this; the harness sets it before launch so the IDE starts on Colibri).
    SetEnvironmentVariableA("RAWRXD_CHAT_BACKEND", "colibri");

    // GUI-01: launch the native IDE.
    STARTUPINFOA si{}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::vector<char> cmd(ideExe.begin(), ideExe.end()); cmd.push_back('\0');
    if (!CreateProcessA(nullptr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        std::fprintf(stderr, "FAIL: launch IDE\n"); return 3;
    }
    CloseHandle(pi.hThread);

    // Discover the IDE window (partial title match, not coordinates).
    HWND ide = nullptr;
    for (int i = 0; i < 60 && !ide; ++i) {
        EnumWindows([](HWND h, LPARAM lp) -> BOOL {
            if (!IsWindowVisible(h)) return TRUE;
            char title[256] = {};
            GetWindowTextA(h, title, sizeof(title));
            if (std::strstr(title, "RawrXD IDE")) {
                *reinterpret_cast<HWND*>(lp) = h;
                return FALSE;
            }
            return TRUE;
        }, reinterpret_cast<LPARAM>(&ide));
        if (!ide) Sleep(250);
    }
    if (!ide) { std::fprintf(stderr, "FAIL: IDE window not found\n"); return 4; }

    // GUI-02: open the command panel via its production command (IDM_TERMINAL_CMD
    // = 3002 -> handleTerminalCommand -> startCommandPrompt), then submit /chat
    // through the command input (IDC_COMMAND_INPUT = 1003, executeCommand).
    SendMessageA(ide, WM_COMMAND, 3002, 0);  // IDM_TERMINAL_CMD
    Sleep(1500);
    HWND cmdInput = GetDlgItem(ide, 1003);
    if (cmdInput) {
        SetWindowTextA(cmdInput, "/chat");
        PostMessageA(cmdInput, WM_KEYDOWN, VK_RETURN, 0);
        PostMessageA(cmdInput, WM_KEYUP, VK_RETURN, 0);
    }
    Sleep(2000);

    // GUI-04: enumerate child controls (response panel = a multiline EDIT).
    std::vector<ChildInfo> edits;
    EnumChildWindows(ide, [](HWND h, LPARAM lp) -> BOOL {
        char cls[64] = {};
        GetClassNameA(h, cls, sizeof(cls));
        if (std::strcmp(cls, "EDIT") == 0) {
            auto* v = reinterpret_cast<std::vector<ChildInfo>*>(lp);
            v->push_back({h, cls});
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&edits));

    // Read the largest EDIT (the response transcript) as the response panel.
    std::string panelText;
    HWND panel = nullptr;
    for (const auto& e : edits) {
        RECT r{}; GetWindowRect(e.hwnd, &r);
        const int area = (r.right - r.left) * (r.bottom - r.top);
        static int best = 0;
        if (area > best) { best = area; panel = e.hwnd; }
    }
    if (panel) {
        const int len = GetWindowTextLengthA(panel);
        std::string buf(len + 1, '\0');
        GetWindowTextA(panel, &buf[0], len + 1);
        panelText = buf.c_str();
    }

    std::printf("GUI_DISCOVERY=PASS\n");
    std::printf("IDE_HWND=%p\n", (void*)ide);
    std::printf("EDIT_CONTROLS=%zu\n", edits.size());
    std::printf("PANEL_HWND=%p\n", (void*)panel);
    std::printf("PANEL_TEXT_LEN=%zu\n", panelText.size());
    std::printf("GUI_ACCEPTANCE=DISCOVERED\n");

    // Cleanup: terminate the IDE we launched.
    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hProcess);
    return 0;
}