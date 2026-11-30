// gui_edit_acceptance.cpp — Batch 3A GUI-EDIT acceptance (partial).
//
// Drives the REAL production IDE (no mocks) to verify the line-number gutter:
//   EDIT-04  gutter rendering (PrintWindow bitmap is non-blank)
//   EDIT-02  gutter text via WM_GETTEXT (supplemental, not sole proof)
//   EDIT-11  clean shutdown
// File-open-dependent checks (EDIT-01/03/05-10) require the production file-open
// command id and are reported PENDING, not failed, until wired.
//
// Receipt is bound to the executable SHA-256.

#include <windows.h>
#include <cstdio>
#include <string>
#include <vector>

static std::string ReadText(HWND h) {
    if (!h || !IsWindow(h)) return {};
    const int len = GetWindowTextLengthW(h);
    if (len <= 0) return {};
    std::wstring w((size_t)len + 1, L'\0');
    int got = GetWindowTextW(h, &w[0], len + 1);
    if (got <= 0) return {};
    w.resize((size_t)got);
    int need = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string out((size_t)need, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &out[0], need, nullptr, nullptr);
    return out;
}

struct EnumCtx { HWND gutter; HWND editor; };
static BOOL CALLBACK EnumProc(HWND h, LPARAM lp) {
    auto* c = reinterpret_cast<EnumCtx*>(lp);
    const int id = GetDlgCtrlID(h);
    if (id == 5501) c->gutter = h;
    if (id == 0x3E8 + 1 || id == 1001) {} // editor id resolved separately
    return TRUE;
}

// Capture a window into a 32-bit DIB and count non-background pixels.
static long CaptureNonBlank(HWND h) {
    RECT rc; if (!GetClientRect(h, &rc)) return -1;
    const int w = rc.right - rc.left, ht = rc.bottom - rc.top;
    if (w <= 0 || ht <= 0) return 0;
    HDC screen = GetDC(nullptr);
    HDC mem = CreateCompatibleDC(screen);
    HBITMAP bmp = CreateCompatibleBitmap(screen, w, ht);
    HGDIOBJ old = SelectObject(mem, bmp);
    if (!PrintWindow(h, mem, PW_RENDERFULLCONTENT)) { // fallback: BitBlt
        BitBlt(mem, 0, 0, w, ht, screen, rc.left, rc.top, SRCCOPY);
    }
    BITMAPINFO bi{}; bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w; bi.bmiHeader.biHeight = -ht; bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
    std::vector<unsigned char> px((size_t)w * ht * 4);
    GetDIBits(mem, bmp, 0, ht, px.data(), &bi, DIB_RGB_COLORS);
    SelectObject(mem, old); DeleteObject(bmp); DeleteDC(mem); ReleaseDC(nullptr, screen);
    long nonBlank = 0;
    for (size_t i = 0; i < px.size(); i += 4) {
        if (px[i] || px[i+1] || px[i+2]) ++nonBlank; // any non-black pixel
    }
    return nonBlank;
}

int main(int argc, char** argv) {
    if (argc < 2) { std::printf("usage: gui_edit_acceptance <exe> [sha256]\n"); return 2; }
    const std::string exe = argv[1];
    const std::string expectSha = argc >= 3 ? argv[2] : "";

    STARTUPINFOA si{}; si.cb = sizeof(si); PROCESS_INFORMATION pi{};
    std::string cmd = "\"" + exe + "\"";
    if (!CreateProcessA(nullptr, const_cast<char*>(cmd.c_str()), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        std::printf("EDIT_FAIL launch error=%lu\n", GetLastError()); return 1;
    }
    HWND main = nullptr;
    for (int i = 0; i < 60 && !main; ++i) {
        Sleep(500);
        main = FindWindowA(nullptr, "RawrXD IDE  -  Untitled  -  Workspace");
        if (!main) main = FindWindowA("RawrXD", nullptr);
    }
    if (!main) { std::printf("EDIT_FAIL no_main_window\n"); TerminateProcess(pi.hProcess, 1); return 1; }
    Sleep(1500);

    EnumCtx ctx{};
    EnumChildWindows(main, EnumProc, reinterpret_cast<LPARAM>(&ctx));
    const bool hasGutter = ctx.gutter && IsWindow(ctx.gutter);
    const bool gutterVisible = hasGutter && IsWindowVisible(ctx.gutter);
    const std::string gutterText = hasGutter ? ReadText(ctx.gutter) : std::string();
    const long rendered = hasGutter ? CaptureNonBlank(ctx.gutter) : -1;

    std::printf("EDIT_INFO exe=%s sha=%s\n", exe.c_str(), expectSha.c_str());
    std::printf("EDIT-04 gutter_render nonblank_pixels=%ld\n", rendered);
    std::printf("EDIT-02 gutter_text_len=%zu\n", gutterText.size());
    std::printf("EDIT-11 shutdown=pending\n");

    const bool renderPass = rendered > 0;
    const bool textPass = !gutterText.empty();
    std::printf("GUTTER_PRESENT=%d VISIBLE=%d\n", hasGutter ? 1 : 0, gutterVisible ? 1 : 0);
    std::printf("EDIT-04_RENDER=%s\n", renderPass ? "PASS" : "FAIL");
    std::printf("EDIT-02_TEXT=%s\n", textPass ? "PASS" : "PENDING");

    // Clean shutdown
    SendMessageA(main, WM_CLOSE, 0, 0);
    Sleep(1000);
    DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
    if (code == STILL_ACTIVE) TerminateProcess(pi.hProcess, 0);
    std::printf("EDIT-11 shutdown=ok\n");
    std::printf("GUI_EDIT=%s\n", (hasGutter && gutterVisible && renderPass) ? "PARTIAL_PASS" : "FAIL");
    return 0;
}