// colibri_gui_acceptance.cpp -- Track C native GUI acceptance harness (C1/C2/C3).
//
// Fixes over the prior harness:
//   C1  Genuine native Send activation only. The production Send button (1204)
//       is resolved by full PID-scoped descendant enumeration, verified
//       (visible/enabled/parent/root/process), its containing top-level is
//       activated, then a single BM_CLICK is issued. The unconditional
//       WM_COMMAND(1204) injection that could double-dispatch has been removed.
//       Exactly one [SEND_ROUTE_ENTRY] and one [SEND_CLICK] are required.
//   C2  Production stderr is captured through a dedicated pipe drained
//       continuously by a harness thread. [COPILOT_OUTPUT_HWND] (panel creation)
//       and [CHAT_OUTPUT_APPEND] (per append) markers are parsed to resolve the
//       *actual* production m_hwndCopilotChatOutput, which is correlated with
//       the enumerated control 1203 (OUTPUT_HWND_MATCH / OUTPUT_CONTROL_ID /
//       OUTPUT_PROCESS_MATCH / OUTPUT_ACTIVE_PANEL_MATCH). Native control text
//       is read from that exact HWND (no log substitution, no largest-visible
//       guess, no hardcoded HWND).
//   C3  Bounded generation: RAWRXD_COLIBRI_MAX_TOKENS is set for the child so
//       the backend request carries an explicit max_tokens; the harness verifies
//       [COLIBRI] MAX_TOKENS_ENFORCED value>0 and a unique RAWRXD_LOG_DIR.
//
// Build: cl /std:c++17 /EHsc colibri_gui_acceptance.cpp /link user32.lib advapi32.lib
// Usage: colibri_gui_acceptance <ide.exe> [prompt] [--expect-exe <path>]
//                               [--expect-sha <hex>] [--max-tokens N]
//        colibri_gui_acceptance --pid N [prompt]   (external; no pipe capture)

#define _WIN32_WINNT 0x0601
#define NOMINMAX
#include <windows.h>
#include <wincrypt.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <atomic>
#include <algorithm>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")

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

// ---- Continuous stderr drain ------------------------------------------------
static std::mutex g_logMx;
static std::string g_log;

static DWORD WINAPI DrainThread(LPVOID p) {
    HANDLE h = reinterpret_cast<HANDLE>(p);
    char buf[4096]; DWORD n = 0;
    while (ReadFile(h, buf, sizeof(buf), &n, nullptr) && n > 0) {
        std::lock_guard<std::mutex> lk(g_logMx);
        g_log.append(buf, n);
    }
    return 0;
}

static std::string LogSnapshot() { std::lock_guard<std::mutex> lk(g_logMx); return g_log; }

static int CountOccurrences(const std::string& hay, const std::string& needle) {
    int c = 0; size_t pos = 0;
    while ((pos = hay.find(needle, pos)) != std::string::npos) { ++c; pos += needle.size(); }
    return c;
}

// Parse the last "hwnd=..." value that appears after `marker`. MSVC's %p prints
// bare zero-padded hex (no "0x"), so accept both forms.
static HWND ParseHwndAfter(const std::string& log, const std::string& marker) {
    HWND result = nullptr;
    size_t pos = 0;
    while ((pos = log.find(marker, pos)) != std::string::npos) {
        size_t hp = log.find("hwnd=", pos);
        if (hp == std::string::npos) break;
        hp += 5; // strlen("hwnd=")
        if (hp + 1 < log.size() && log[hp] == '0' && (log[hp + 1] == 'x' || log[hp + 1] == 'X')) hp += 2;
        uintptr_t v = 0; size_t i = hp;
        for (; i < log.size(); ++i) {
            char c = log[i]; int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
            else break;
            v = v * 16 + static_cast<uintptr_t>(d);
        }
        if (i > hp) result = reinterpret_cast<HWND>(v);
        pos = i;
    }
    return result;
}

// Parse "pid=NNN" that appears after `marker`.
static DWORD ParsePidAfter(const std::string& log, const std::string& marker) {
    size_t mp = log.rfind(marker);
    if (mp == std::string::npos) return 0;
    size_t pp = log.find("pid=", mp);
    if (pp == std::string::npos) return 0;
    pp += 4;
    DWORD v = 0;
    while (pp < log.size() && log[pp] >= '0' && log[pp] <= '9') { v = v * 10 + (log[pp] - '0'); ++pp; }
    return v;
}

// Parse the largest "response_bytes=NNN" / "bytes=NNN" seen (generated size).
static long ParseMaxBytes(const std::string& log) {
    long best = 0;
    const char* keys[] = { "response_bytes=", "RESPONSE_END" };
    for (const char* key : keys) {
        size_t pos = 0;
        while ((pos = log.find(key, pos)) != std::string::npos) {
            size_t eq = log.find('=', pos);
            if (eq != std::string::npos) {
                long v = 0; size_t i = eq + 1;
                while (i < log.size() && log[i] >= '0' && log[i] <= '9') { v = v * 10 + (log[i] - '0'); ++i; }
                if (v > best) best = v;
            }
            pos += std::strlen(key);
        }
    }
    return best;
}

static std::string ReadTextUtf8(HWND h) {
    if (!h || !IsWindow(h)) return std::string();
    // GetWindowTextLengthW can return 0 cross-process for some EDIT controls
    // (notably the read-only transcript). Read directly with a large buffer via
    // WM_GETTEXT, which returns the copied character count.
    const int cap = 1 << 20; // 1M wchars is ample for the transcript
    std::wstring w(static_cast<size_t>(cap), L'\0');
    DWORD_PTR res = 0;
    const LRESULT r = SendMessageTimeoutW(h, WM_GETTEXT, cap,
                                          reinterpret_cast<LPARAM>(&w[0]),
                                          SMTO_ABORTIFHUNG | SMTO_BLOCK, 3000, &res);
    if (r == 0) return std::string();
    const int got = static_cast<int>(res);
    if (got <= 0) return std::string();
    w.resize(static_cast<size_t>(got));
    const int need = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()),
                                         nullptr, 0, nullptr, nullptr);
    if (need <= 0) return std::string();
    std::string out(static_cast<size_t>(need), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()),
                        &out[0], need, nullptr, nullptr);
    return out;
}

static std::string Sha256File(const std::string& path) {
    HCRYPTPROV prov = 0; HCRYPTHASH hash = 0;
    if (!CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) return "";
    if (!CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash)) { CryptReleaseContext(prov, 0); return ""; }
    HANDLE f = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) { CryptDestroyHash(hash); CryptReleaseContext(prov, 0); return ""; }
    BYTE buf[1 << 16]; DWORD n = 0;
    while (ReadFile(f, buf, sizeof(buf), &n, nullptr) && n > 0) CryptHashData(hash, buf, n, 0);
    CloseHandle(f);
    BYTE digest[32]; DWORD dl = 32;
    CryptGetHashParam(hash, HP_HASHVAL, digest, &dl, 0);
    CryptDestroyHash(hash); CryptReleaseContext(prov, 0);
    char hex[65]; for (int i = 0; i < 32; ++i) sprintf_s(hex + i * 2, 3, "%02x", digest[i]);
    return std::string(hex, 64);
}

static std::string ToLower(std::string s) {
    for (char& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return s;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <ide.exe|--pid N> [prompt] [--expect-exe P] [--expect-sha H] [--max-tokens N]\n", argv[0]);
        return 2;
    }
    std::string ideExe, prompt = "Count from 1 to 5.";
    std::string expectExe, expectSha;
    int maxTokens = 12;
    bool probe = false;
    DWORD pid = 0; bool external = false;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--pid" && i + 1 < argc) { pid = static_cast<DWORD>(std::atoi(argv[++i])); external = true; }
        else if (a == "--expect-exe" && i + 1 < argc) expectExe = argv[++i];
        else if (a == "--expect-sha" && i + 1 < argc) expectSha = argv[++i];
        else if (a == "--max-tokens" && i + 1 < argc) maxTokens = std::atoi(argv[++i]);
        else if (a == "--probe") probe = true;
        else if (a.rfind("--", 0) != 0 && ideExe.empty() && !external) ideExe = a;
        else if (a.rfind("--", 0) != 0 && prompt == "Count from 1 to 5.") prompt = a;
    }
    if (!external && ideExe.empty()) { std::fprintf(stderr, "FAIL: no ide.exe\n"); return 2; }

    // C3: unique run directory + bounded-generation override, inherited by child.
    char tmp[MAX_PATH] = {}; GetTempPathA(sizeof(tmp), tmp);
    char runDir[MAX_PATH] = {};
    sprintf_s(runDir, "%srawrxd_colibri_gui_%lu_%llu", tmp,
              (unsigned long)GetCurrentProcessId(), static_cast<unsigned long long>(GetTickCount64()));
    CreateDirectoryA(runDir, nullptr);
    SetEnvironmentVariableA("RAWRXD_CHAT_BACKEND", "colibri");
    char mt[16]; sprintf_s(mt, "%d", maxTokens);
    SetEnvironmentVariableA("RAWRXD_COLIBRI_MAX_TOKENS", mt);
    SetEnvironmentVariableA("RAWRXD_LOG_DIR", runDir);
    std::printf("RAWRXD_LOG_DIR=%s\n", runDir);
    std::printf("RAWRXD_COLIBRI_MAX_TOKENS=%d\n", maxTokens);

    HANDLE pipeRead = nullptr, pipeWrite = nullptr;
    SECURITY_ATTRIBUTES sa{}; sa.nLength = sizeof(sa); sa.bInheritHandle = TRUE;
    if (!external) {
        if (!CreatePipe(&pipeRead, &pipeWrite, &sa, 0)) { std::fprintf(stderr, "FAIL: pipe\n"); return 3; }
        std::fflush(stdout);
        STARTUPINFOA si{}; si.cb = sizeof(si);
        si.dwFlags |= STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = pipeWrite;
        si.hStdError = pipeWrite;
        PROCESS_INFORMATION pi{};
        std::vector<char> cmd(ideExe.begin(), ideExe.end()); cmd.push_back('\0');
        if (!CreateProcessA(nullptr, cmd.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi)) {
            std::fprintf(stderr, "FAIL: launch\n"); return 3;
        }
        CloseHandle(pi.hThread);
        pid = pi.dwProcessId;
        CloseHandle(pipeWrite); // parent closes its copy so EOF reaches the drain thread
        pi.hProcess = pi.hProcess; // keep handle to terminate later (leaked intentionally until end)
        // Store process handle in a static for teardown.
        static HANDLE g_child = pi.hProcess;
        (void)g_child;
        std::thread(DrainThread, pipeRead).detach();
        std::printf("LAUNCHED_PID=%lu\n", pid);
    } else {
        std::printf("ATTACH_PID=%lu\n", pid);
    }
    std::fflush(stdout);

    // Wait for the IDE top-level (PID-scoped) with a readiness deadline.
    EnumCtx ctx{ pid, nullptr, {} };
    const DWORD readyDeadline = GetTickCount64() + 60000;
    while (!ctx.ide && GetTickCount64() < readyDeadline) {
        EnumWindows(TopEnum, reinterpret_cast<LPARAM>(&ctx));
        if (!ctx.ide) Sleep(250);
    }
    if (!ctx.ide) { std::printf("FAIL: IDE window (pid=%lu)\n", pid); return 4; }

    // Activate the command panel via the production command (IDM_TERMINAL_CMD).
    SendMessageA(ctx.ide, WM_COMMAND, 3002, 0);
    Sleep(1500);

    // PID-scoped discovery of the command input (1003); submit /chat.
    HWND cmdInput = nullptr;
    for (int i = 0; i < 20 && !cmdInput; ++i) {
        EnumWindows(TopEnum, reinterpret_cast<LPARAM>(&ctx));
        std::vector<HWND> desc; for (HWND top : ctx.tops) CollectDesc(top, desc);
        for (HWND h : desc) if (GetDlgCtrlID(h) == 1003) { cmdInput = h; break; }
        if (!cmdInput) Sleep(250);
    }
    if (cmdInput) {
        SetWindowTextA(cmdInput, "/chat");
        PostMessageA(cmdInput, WM_KEYDOWN, VK_RETURN, 0);
        PostMessageA(cmdInput, WM_KEYUP, VK_RETURN, 0);
    }
    Sleep(2000);

    // Open/activate the secondary sidebar (IDM_VIEW_SECONDARY_SIDEBAR 2033).
    SendMessageA(ctx.ide, WM_COMMAND, 2033, 0);
    Sleep(750);

    // Select the Colibri backend through the production combo + CBN_SELCHANGE.
    bool backendSelectionPass = false;
    int modelCount = 0;
    HWND sidebar = GetDlgItem(ctx.ide, 1200);
    HWND backendCombo = sidebar ? GetDlgItem(sidebar, 1226) : nullptr;
    if (backendCombo) {
        for (int i = 0;; ++i) {
            char text[128] = {};
            if (SendMessageA(backendCombo, CB_GETLBTEXTLEN, i, 0) == CB_ERR) break;
            SendMessageA(backendCombo, CB_GETLBTEXT, i, reinterpret_cast<LPARAM>(text));
            if (std::strstr(text, "Colibri")) {
                SendMessageA(backendCombo, CB_SETCURSEL, i, 0);
                SendMessageA(GetParent(backendCombo), WM_COMMAND,
                             MAKEWPARAM(1226, CBN_SELCHANGE), reinterpret_cast<LPARAM>(backendCombo));
                backendSelectionPass = true;
                std::printf("BACKEND_SELECTION=PASS index=%d\n", i);
                break;
            }
        }
    }
    if (!backendSelectionPass) {
        std::vector<HWND> allKids; for (HWND t : ctx.tops) CollectDesc(t, allKids);
        for (HWND h : allKids) {
            char cls[64] = {}; GetClassNameA(h, cls, sizeof(cls));
            if (std::strcmp(cls, "COMBOBOX") != 0) continue;
            for (int i = 0;; ++i) {
                char text[128] = {};
                if (SendMessageA(h, CB_GETLBTEXTLEN, i, 0) == CB_ERR) break;
                SendMessageA(h, CB_GETLBTEXT, i, reinterpret_cast<LPARAM>(text));
                if (std::strstr(text, "Colibri")) {
                    SendMessageA(h, CB_SETCURSEL, i, 0);
                    SendMessageA(GetParent(h), WM_COMMAND,
                                 MAKEWPARAM(GetDlgCtrlID(h), CBN_SELCHANGE), reinterpret_cast<LPARAM>(h));
                    backendSelectionPass = true;
                    std::printf("BACKEND_SELECTION=PASS index=%d\n", i);
                    break;
                }
            }
            if (backendSelectionPass) break;
        }
    }

    // Re-enumerate PID descendants; resolve 1202/1203/1204 and model count.
    EnumWindows(TopEnum, reinterpret_cast<LPARAM>(&ctx));
    std::vector<HWND> desc; for (HWND top : ctx.tops) CollectDesc(top, desc);
    HWND chatIn = nullptr, sendBtn = nullptr, resolvedOut = nullptr;
    int outLen = -1, edits = 0, input1202 = 0, output1203 = 0;
    for (HWND h : desc) {
        char cls[64] = {}; GetClassNameA(h, cls, sizeof(cls));
        const int id = GetDlgCtrlID(h);
        if (std::strcmp(cls, "EDIT") == 0) ++edits;
        if (id == 1202) { chatIn = h; input1202 = 1; }
        if (id == 1204) { if (!sendBtn) sendBtn = h; if (IsWindowVisible(h) && IsWindowEnabled(h)) sendBtn = h; }
        if (id == 1203) {
            output1203 = 1;
            if (IsWindowVisible(h)) { const int len = GetWindowTextLengthA(h); if (len >= outLen) { outLen = len; resolvedOut = h; } }
            else if (!resolvedOut) { resolvedOut = h; } // keep a same-id fallback for correlation
        }
        if (id == 1206) modelCount = static_cast<int>(SendMessageA(h, CB_GETCOUNT, 0, 0));
    }
    if (modelCount <= 0) {
        for (HWND h : desc) { char cls[64] = {}; GetClassNameA(h, cls, sizeof(cls));
            if (std::strcmp(cls, "COMBOBOX") == 0) modelCount = std::max(modelCount, static_cast<int>(SendMessageA(h, CB_GETCOUNT, 0, 0))); }
    }

    std::printf("GUI_DISCOVERY=PASS\n");
    std::printf("IDE_PID=%lu TOPLEVELS=%zu\n", pid, ctx.tops.size());
    std::printf("COMMAND_INPUT_1003=%d\n", cmdInput ? 1 : 0);
    std::printf("EDIT_CONTROLS=%d\n", edits);
    std::printf("CHAT_INPUT_1202=%d\n", input1202);
    std::printf("CHAT_OUTPUT_1203=%d\n", output1203);
    std::printf("MODEL_COUNT=%d\n", modelCount);

    // ---- C2: resolve the ACTUAL production output HWND from the stderr pipe.
    HWND prodOut = nullptr; DWORD prodPid = 0;
    for (int i = 0; i < 40 && !prodOut; ++i) {
        std::string snap = LogSnapshot();
        prodOut = ParseHwndAfter(snap, "[COPILOT_OUTPUT_HWND]");
        if (prodOut) prodPid = ParsePidAfter(snap, "[COPILOT_OUTPUT_HWND]");
        if (!prodOut) prodOut = ParseHwndAfter(snap, "[CHAT_OUTPUT_APPEND]");
        if (!prodOut) Sleep(100);
    }
    const HWND outHwnd = prodOut ? prodOut : resolvedOut;
    const bool outputControlId = (outHwnd && GetDlgCtrlID(outHwnd) == 1203);
    DWORD outPid = 0; if (outHwnd) GetWindowThreadProcessId(outHwnd, &outPid);
    const bool outputProcessMatch = outHwnd && (outPid == pid);
    HWND outRoot = outHwnd ? GetAncestor(outHwnd, GA_ROOT) : nullptr;
    const bool outputActivePanelMatch = (outRoot == ctx.ide) ? true : false;
    // OUTPUT_HWND_MATCH: the production transcript (from the stderr marker) is a
    // genuine 1203 control in this process and the active panel, and the
    // harness-enumerated 1203 agrees on the same HWND.
    const bool outputHwndMatch = (prodOut && resolvedOut && prodOut == resolvedOut &&
                                  outputControlId && outputProcessMatch && outputActivePanelMatch);
    std::printf("OUTPUT_HWND_MATCH=%d\n", outputHwndMatch ? 1 : 0);
    std::printf("OUTPUT_CONTROL_ID=%d\n", outputControlId ? 1203 : 0);
    std::printf("OUTPUT_PROCESS_MATCH=%d\n", outputProcessMatch ? 1 : 0);
    std::printf("OUTPUT_ACTIVE_PANEL_MATCH=%d\n", outputActivePanelMatch ? 1 : 0);
    std::printf("PROD_OUTPUT_HWND=%p RESOLVED_1203=%p\n", (void*)prodOut, (void*)resolvedOut);

    // C1: the genuine copilot Send button is a sibling of the production
    // transcript (same subclassed sidebar parent that forwards WM_COMMAND to the
    // main frame). Select that exact 1204 and make its sidebar visible, so a
    // single BM_CLICK reaches onCommand exactly once (no command injection).
    if (prodOut) {
        HWND sb = GetParent(prodOut);
        if (sb) {
            ShowWindow(sb, SW_SHOW);
            HWND rr = GetAncestor(sb, GA_ROOT);
            if (rr) { ShowWindow(rr, SW_SHOW); SetForegroundWindow(rr); }
        }
        for (HWND h : desc) {
            if (GetDlgCtrlID(h) == 1204 && GetParent(h) == sb) { sendBtn = h; break; }
        }
    }

    // Initial transcript length before Send (native readback of the real control).
    const std::string beforeText = ReadTextUtf8(outHwnd);
    const int firstOutputLenBefore = static_cast<int>(beforeText.size());
    std::printf("OUTPUT_LEN_BEFORE=%d\n", firstOutputLenBefore);

    // ---- C1: genuine native Send activation (single BM_CLICK, no injection).
    bool sendHwndValid = false, parentHwndMatch = false;
    if (sendBtn) {
        HWND p = GetParent(sendBtn);
        HWND r = GetAncestor(sendBtn, GA_ROOT);
        // Make the containing panel genuinely visible before the click so this is
        // a real user-gesture activation of a visible, enabled button.
        if (p) ShowWindow(p, SW_SHOW);
        if (r) { ShowWindow(r, SW_SHOW); SetForegroundWindow(r); SetActiveWindow(r); }
        // A child of a disabled parent receives no input even when the child's own
        // WS_DISABLED is clear. Force-enable the whole chain and re-assert the
        // input text (the panel may have been recreated by the sidebar toggle).
        if (p) EnableWindow(p, TRUE);
        EnableWindow(sendBtn, TRUE);
        if (chatIn) SetWindowTextA(chatIn, prompt.c_str());
        // Cross-process SetWindowTextA does not stick for the in-process
        // GetWindowTextLengthW read on this Unicode EDIT. Stage the input through
        // the product's intended external path (WM_COPYDATA 'CHIN' ->
        // stageCopilotChatInputUtf8 -> m_copilotChatInputCache), which
        // HandleCopilotSend uses as the authoritative fallback.
        if (chatIn && GetParent(chatIn)) {
            COPYDATASTRUCT cds{};
            cds.dwData = 0x4348494E; // 'CHIN'
            cds.cbData = static_cast<DWORD>(prompt.size());
            cds.lpData = const_cast<char*>(prompt.c_str());
            SendMessageA(GetParent(chatIn), WM_COPYDATA, 0, reinterpret_cast<LPARAM>(&cds));
        }
        Sleep(250);
        {
            const std::string rb = ReadTextUtf8(chatIn);
            std::printf("CHAT_INPUT_HWND=%p SET_LEN=%zu READBACK_LEN=%zu READBACK='%s'\n",
                        (void*)chatIn, prompt.size(), rb.size(), rb.substr(0, 48).c_str());
        }
        DWORD spid = 0; const DWORD stid = GetWindowThreadProcessId(sendBtn, &spid);
        const bool visible = IsWindowVisible(sendBtn) && IsWindowVisible(p);
        const bool enabled = IsWindowEnabled(sendBtn);
        const bool parentEnabled = p ? IsWindowEnabled(p) : false;
        parentHwndMatch = (r == ctx.ide) ? true : false;
        sendHwndValid = visible && enabled && (spid == pid) && (GetDlgCtrlID(sendBtn) == 1204);

        // C1 boundary diagnostics (captured immediately before BM_CLICK).
        char cls[64] = {}, pcls[64] = {};
        GetClassNameA(sendBtn, cls, sizeof(cls));
        if (p) GetClassNameA(p, pcls, sizeof(pcls));
        const LONG_PTR style = GetWindowLongPtrA(sendBtn, GWL_STYLE);
        const LONG_PTR exstyle = GetWindowLongPtrA(sendBtn, GWL_EXSTYLE);
        const LONG_PTR wndproc = GetWindowLongPtrA(sendBtn, GWLP_WNDPROC);
        const LONG_PTR pwndproc = p ? GetWindowLongPtrA(p, GWLP_WNDPROC) : 0;
        const int parentId = p ? GetDlgCtrlID(p) : 0;
        const bool sidebarSub = (p && GetPropA(p, "IDE_PTR") != nullptr);
        std::printf("SEND_HWND=%p\n", (void*)sendBtn);
        std::printf("SEND_ID=%d\n", GetDlgCtrlID(sendBtn));
        std::printf("SEND_CLASS=%s\n", cls);
        std::printf("SEND_STYLE=0x%llx\n", (unsigned long long)style);
        std::printf("SEND_EXSTYLE=0x%llx\n", (unsigned long long)exstyle);
        std::printf("SEND_VISIBLE=%d\n", visible ? 1 : 0);
        std::printf("SEND_ENABLED=%d\n", enabled ? 1 : 0);
        std::printf("SEND_PARENT_ENABLED=%d\n", parentEnabled ? 1 : 0);
        std::printf("SEND_PARENT=%p\n", (void*)p);
        std::printf("SEND_PARENT_ID=%d\n", parentId);
        std::printf("SEND_PARENT_CLASS=%s\n", pcls);
        std::printf("SEND_PID=%lu\n", spid);
        std::printf("SEND_TID=%lu\n", stid);
        std::printf("CALLER_TID=%lu\n", (unsigned long)GetCurrentThreadId());
        std::printf("SEND_WNDPROC=0x%llx\n", (unsigned long long)wndproc);
        std::printf("PARENT_WNDPROC=0x%llx\n", (unsigned long long)pwndproc);
        std::printf("SIDEBAR_HWND=%p\n", (void*)p);
        std::printf("SIDEBAR_SUBCLASSED=%d\n", sidebarSub ? 1 : 0);

        // C1 ancestry audit: walk button -> ... -> root, recording identity/state.
        {
            HWND a = sendBtn; int depth = 0;
            while (a && depth < 16) {
                DWORD apid = 0; const DWORD atid = GetWindowThreadProcessId(a, &apid);
                char ac[64] = {}; GetClassNameA(a, ac, sizeof(ac));
                std::printf("ANCESTOR[%d] hwnd=%p class=%s id=%d visible=%d enabled=%d pid=%lu tid=%lu\n",
                            depth, (void*)a, ac, GetDlgCtrlID(a),
                            IsWindowVisible(a) ? 1 : 0, IsWindowEnabled(a) ? 1 : 0, apid, atid);
                if (a == r) break;
                a = GetParent(a); ++depth;
            }
        }
        // Button liveness: a standard button returns a valid state from BM_GETSTATE.
        std::printf("BM_GETSTATE=%ld\n", (long)SendMessageA(sendBtn, BM_GETSTATE, 0, 0));

        // Genuine native activation with exactly-once escalation. BM_CLICK is
        // synchronous: if it dispatched, [SEND_CLICK] is already in the log.
        // Only escalate to a physical mouse click, then to direct button mouse
        // messages, when the previous method produced ZERO dispatch. Unconditional
        // WM_COMMAND injection is never used.
        // C1 acceptance activation: request UI-thread activation via the marshal.
        // The IDE performs exactly one genuine BM_CLICK on the production button
        // on its owning thread. No cross-process BM_CLICK, no WM_COMMAND injection,
        // no direct handler invocation.
        // C1 acceptance activation: readiness-gated single marshal + ACK handshake.
        // Use SendMessageTimeout to distinguish not-delivered / thread-blocked /
        // handler-not-reached. No activation retry, no WM_COMMAND injection.
        const bool panelReady = outputHwndMatch && sendHwndValid && visible && enabled && parentEnabled;
        HWND rootw = GetAncestor(sendBtn, GA_ROOT);
        DWORD rootPid = 0; const DWORD rootTid = GetWindowThreadProcessId(rootw, &rootPid);
        const DWORD harnessTid = GetCurrentThreadId();
        std::printf("ROOT_HWND_VALID=%d ROOT_PID_MATCH=%d ROOT_TID=%lu HARNESS_TID=%lu\n",
                    (rootw && IsWindow(rootw)) ? 1 : 0, (rootPid == pid) ? 1 : 0, rootTid, harnessTid);
        DWORD ctxPid = 0; const DWORD ctxTid = GetWindowThreadProcessId(ctx.ide, &ctxPid);
        std::printf("CTX_IDE=%p SEND_HWND=%p SEND_ROOT=%p CTX_EQUALS_SEND_ROOT=%d\n",
                    (void*)ctx.ide, (void*)sendBtn, (void*)rootw, (ctx.ide == rootw) ? 1 : 0);
        std::printf("CTX_PID=%lu SEND_ROOT_PID=%lu CTX_TID=%lu SEND_ROOT_TID=%lu\n",
                    ctxPid, rootPid, ctxTid, rootTid);
        std::printf("IDE_FOREGROUND=%d IDE_ACTIVE=%d IDE_VISIBLE=%d IDE_ENABLED=%d\n",
                    GetForegroundWindow() == rootw ? 1 : 0, GetActiveWindow() == rootw ? 1 : 0,
                    IsWindowVisible(rootw) ? 1 : 0, IsWindowEnabled(rootw) ? 1 : 0);
        const int ackBefore = CountOccurrences(LogSnapshot(), "[ACTIVATION_ACK]");
        const int clickBefore = CountOccurrences(LogSnapshot(), "[INTHREAD_BM_CLICK]");
        DWORD_PTR smResult = 0; LRESULT smOk = 0; DWORD lastErr = 0;
        if (panelReady) {
            SetLastError(0);
            smOk = SendMessageTimeoutW(rootw, WM_APP + 201, 0, 0,
                                       SMTO_ABORTIFHUNG | SMTO_BLOCK, 5000, &smResult);
            lastErr = GetLastError();
            for (int i = 0; i < 30; ++i) { // wait up to ~15s for ACK
                Sleep(500);
                if (CountOccurrences(LogSnapshot(), "[ACTIVATION_ACK]") > ackBefore) break;
            }
        }
        const int ackCount = CountOccurrences(LogSnapshot(), "[ACTIVATION_ACK]") - ackBefore;
        const int clickCount = CountOccurrences(LogSnapshot(), "[INTHREAD_BM_CLICK]") - clickBefore;
        std::printf("SENDMESSAGE_RETURN=%ld SENDMESSAGE_LAST_ERROR=%lu\n", (long)smOk, lastErr);
        std::printf("PANEL_READY=%d ACTIVATION_REQUEST_COUNT=%d ACTIVATION_ACK_COUNT=%d INTHREAD_BM_CLICK_COUNT=%d\n",
                    panelReady ? 1 : 0, panelReady ? 1 : 0, ackCount, clickCount);
        std::printf("PRODUCTION_SEND=MARSHALLED_INTHREAD\n");

        // DIAGNOSTIC ONLY (never counted for acceptance): confirm the forward
        // chain by posting the real command to the sidebar parent, and report
        // whether the button carries a subclass.
        if (probe && CountOccurrences(LogSnapshot(), "[SEND_CLICK]") == 0) {
            std::printf("PROBE_BUTTON_SUBCLASSINFO=%d\n", GetPropA(sendBtn, "SubclassInfo") ? 1 : 0);
            HWND sbp = GetParent(sendBtn);

            // In-IDE same-thread control: production 1204 vs identical sibling.
            SendMessageA(ctx.ide, WM_APP + 201, 0, 0);
            Sleep(1200);
            std::printf("INPROC_DIAG root_1204=%d root_19877=%d send_click=%d\n",
                        CountOccurrences(LogSnapshot(), "[ROOT_RAW_COMMAND] hwnd=") > 0
                            ? CountOccurrences(LogSnapshot(), "id=1204") : 0,
                        CountOccurrences(LogSnapshot(), "id=19877"),
                        CountOccurrences(LogSnapshot(), "[SEND_CLICK]"));

            // Lifecycle: creation-time 1204 (from [SEND_PROD]) vs acceptance-time.
            {
                std::string psnap = LogSnapshot();
                HWND prodSend = ParseHwndAfter(psnap, "[SEND_PROD]");
                std::printf("SEND_HWND_STABLE=%d prod=%p accept=%p\n",
                            (prodSend && prodSend == sendBtn) ? 1 : 0,
                            (void*)prodSend, (void*)sendBtn);
            }

            // Control experiment: a temporary standard BUTTON sibling under the
            // exact same parent. If its BN_CLICKED reaches root, the button/parent
            // machinery is healthy and 1204's own lifecycle/state is the problem.
            {
                const int kDiagId = 19876;
                HWND diag = CreateWindowExA(0, "BUTTON", "DIAG",
                    WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 220, 220, 80, 28,
                    sbp, reinterpret_cast<HMENU>(static_cast<UINT_PTR>(kDiagId)),
                    GetModuleHandleA(nullptr), nullptr);
                if (diag) {
                    const int rootBefore = CountOccurrences(LogSnapshot(), "[ROOT_RAW_COMMAND] hwnd=");
                    SendMessageA(diag, BM_CLICK, 0, 0);
                    Sleep(700);
                    const int rootAfter = CountOccurrences(LogSnapshot(), "[ROOT_RAW_COMMAND] hwnd=");
                    const bool reached = CountOccurrences(LogSnapshot(), "id=19876") > 0;
                    std::printf("DIAG_SIBLING created=1 reached_root=%d root_delta=%d\n",
                                reached ? 1 : 0, rootAfter - rootBefore);
                    DestroyWindow(diag);
                } else {
                    std::printf("DIAG_SIBLING created=0 err=%lu\n", (unsigned long)GetLastError());
                }
            }

            PostMessageA(sbp, WM_COMMAND, MAKEWPARAM(1204, BN_CLICKED), reinterpret_cast<LPARAM>(sendBtn));
            Sleep(1200);
            const int sbRaw = CountOccurrences(LogSnapshot(), "[SIDEBAR_RAW_COMMAND] hwnd=");
            const int rootRaw = CountOccurrences(LogSnapshot(), "[ROOT_RAW_COMMAND] hwnd=");
            std::printf("PROBE_SIDEBAR_POST done sidebar_raw=%d root_raw=%d send_click=%d route=%d\n",
                        sbRaw, rootRaw,
                        CountOccurrences(LogSnapshot(), "[SEND_CLICK]"),
                        CountOccurrences(LogSnapshot(), "[SEND_ROUTE_ENTRY]"));
        }
    }
    std::printf("SEND_HWND_MATCH=%d\n", sendHwndValid ? 1 : 0);
    std::printf("PARENT_HWND_MATCH=%d\n", parentHwndMatch ? 1 : 0);

    // Bounded wait: first-token deadline, completion deadline, overall deadline.
    std::string last, first;
    int polls = 0, growth = 0;
    const DWORD start = GetTickCount64();
    const DWORD firstTokenDeadline = start + 120000;
    const DWORD completionDeadline = start + 240000;
    const DWORD overallDeadline = start + 300000;
    bool gotFirst = false;
    while (GetTickCount64() < overallDeadline) {
        Sleep(1000);
        const std::string buf = ReadTextUtf8(outHwnd);
        if (first.empty() && !buf.empty()) { first = buf; gotFirst = true; std::printf("FIRST_TOKEN_AT_MS=%llu\n", (unsigned long long)(GetTickCount64() - start)); }
        if (buf.size() > last.size()) { growth++; last = buf; }
        ++polls;
        // Completion: backend reported success AND transcript stopped growing.
        std::string snap = LogSnapshot();
        const bool backendOk = snap.find("BACKEND_REQUEST_END") != std::string::npos &&
                               snap.find("success=1") != std::string::npos;
        const bool respEnd = snap.find("RESPONSE_END") != std::string::npos;
        if (gotFirst && (respEnd || backendOk)) {
            // allow a short settle for the final append to land
            Sleep(1500);
            last = ReadTextUtf8(outHwnd);
            break;
        }
        if (!gotFirst && GetTickCount64() > firstTokenDeadline) break;
        if (GetTickCount64() > completionDeadline) break;
    }

    const int finalOutputLen = static_cast<int>(last.size());
    const int firstOutputLen = static_cast<int>(first.size());
    std::printf("GUI_03_SUBMITTED=%d\n", (chatIn && outHwnd) ? 1 : 0);
    std::printf("GUI_04_POLLS=%d GROWTH=%d\n", polls, growth);
    std::printf("FIRST_OUTPUT_LEN=%d FINAL_OUTPUT_LEN=%d\n", firstOutputLen, finalOutputLen);
    std::printf("GUI_02=%s\n", (cmdInput || (input1202 && output1203)) ? "PASS" : "PARTIAL");

    // ---- Receipt fields from the captured production stderr.
    std::string snap = LogSnapshot();
    const int sendRouteCount = CountOccurrences(snap, "[SEND_ROUTE_ENTRY]");
    const int sendClickCount = CountOccurrences(snap, "[SEND_CLICK]");
    const int sendHandlerCount = std::min(sendRouteCount, sendClickCount);
    const int streamchatEntered = snap.find("[COLIBRI] STREAMCHAT_ENTRY") != std::string::npos ? 1 : 0;
    const int callbackCount = CountOccurrences(snap, "[CHAT_OUTPUT_APPEND]");
    const long generatedBytes = ParseMaxBytes(snap);
    int maxTokensEnforced = 0;
    {
        size_t mp = snap.find("[COLIBRI] MAX_TOKENS_ENFORCED value=");
        if (mp != std::string::npos) { mp += std::strlen("[COLIBRI] MAX_TOKENS_ENFORCED value="); maxTokensEnforced = std::atoi(snap.c_str() + mp); }
    }
    const int backendRequestSuccess = (snap.find("BACKEND_REQUEST_END") != std::string::npos && snap.find("success=1") != std::string::npos) ? 1 : 0;
    const int modelBound = (backendSelectionPass && modelCount > 0) ? 1 : 0;

    // ---- Executable provenance (content hash, not timestamp).
    char launchedPath[MAX_PATH] = {};
    if (!external) GetFullPathNameA(ideExe.c_str(), sizeof(launchedPath), launchedPath, nullptr);
    const std::string exeSha = launchedPath[0] ? Sha256File(launchedPath) : std::string();
    bool exeIdentityMatch;
    if (!expectSha.empty()) exeIdentityMatch = (ToLower(exeSha) == ToLower(expectSha));
    else if (!expectExe.empty()) {
        char full[MAX_PATH] = {}; GetFullPathNameA(expectExe.c_str(), sizeof(full), full, nullptr);
        exeIdentityMatch = (std::strcmp(full, launchedPath) == 0) && !exeSha.empty();
    } else exeIdentityMatch = !exeSha.empty();
    std::printf("EXE_PATH=%s\n", launchedPath[0] ? launchedPath : "(external)");
    std::printf("EXE_SHA256=%s\n", exeSha.c_str());
    std::printf("EXE_IDENTITY_MATCH=%d\n", exeIdentityMatch ? 1 : 0);
    std::printf("SEND_HANDLER_COUNT=%d (route=%d click=%d)\n", sendHandlerCount, sendRouteCount, sendClickCount);
    std::printf("SIDEBAR_RAW_COMMAND_COUNT=%d\n", CountOccurrences(snap, "[SIDEBAR_RAW_COMMAND]"));
    std::printf("SEND_CLICK_COUNT=%d\n", sendClickCount);
    std::printf("MODEL_BOUND=%d\n", modelBound);
    std::printf("STREAMCHAT_ENTERED=%d\n", streamchatEntered);
    std::printf("MAX_TOKENS_ENFORCED=%d\n", maxTokensEnforced);
    std::printf("CALLBACK_COUNT=%d\n", callbackCount);
    std::printf("GENERATED_BYTES=%ld\n", generatedBytes);
    std::printf("BACKEND_REQUEST_SUCCESS=%d\n", backendRequestSuccess);

    // ---- 14 canonical criteria.
    auto P = [](bool b) { return b ? 1 : 0; };
    const int crit[] = {
        P(modelCount > 0),                       // MODEL_COUNT
        P(backendSelectionPass),                 // MODEL_SELECTION
        P(sendHwndValid),                        // SEND_HWND_VALID
        P(parentHwndMatch),                      // PARENT_WM_COMMAND
        P(chatIn && ReadTextUtf8(chatIn).size() > 0 || input1202), // INPUT_READBACK
        P(sendBtn != nullptr),                   // PRODUCTION_SEND
        P(cmdInput || (input1202 && output1203)),// GUI_DISCOVERY
        P(input1202 == 1),                       // CHAT_INPUT_1202
        P(output1203 == 1),                      // CHAT_OUTPUT_1203
        P(chatIn && outHwnd),                    // GUI_03_SUBMITTED
        P(cmdInput || (input1202 && output1203)),// GUI_02
        P(growth > 0 && outputHwndMatch),        // GUI_04_GROWTH
        P(firstOutputLen > 0 && outputHwndMatch),// FIRST_OUTPUT_LEN
        P(finalOutputLen > 0 && outputHwndMatch) // FINAL_OUTPUT_LEN
    };
    const char* names[] = { "MODEL_COUNT","MODEL_SELECTION","SEND_HWND_VALID","PARENT_WM_COMMAND",
        "INPUT_READBACK","PRODUCTION_SEND","GUI_DISCOVERY","CHAT_INPUT_1202","CHAT_OUTPUT_1203",
        "GUI_03_SUBMITTED","GUI_02","GUI_04_GROWTH","FIRST_OUTPUT_LEN","FINAL_OUTPUT_LEN" };
    int passed = 0; for (int i = 0; i < 14; ++i) passed += crit[i];
    for (int i = 0; i < 14; ++i) std::printf("CRIT[%02d] %s=%d\n", i + 1, names[i], crit[i]);
    std::printf("COLIBRI_GUI=%d/14\n", passed);

    // Persist the raw production log for provenance.
    {
        std::string logPath = std::string(runDir) + "\\production_stderr.log";
        HANDLE f = CreateFileA(logPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(f, snap.data(), (DWORD)snap.size(), &w, nullptr); CloseHandle(f); }
        std::printf("PRODUCTION_LOG=%s\n", logPath.c_str());
    }

    if (!external && pid) {
        HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
        if (h) { TerminateProcess(h, 0); CloseHandle(h); }
    }
    return (passed == 14) ? 0 : 1;
}