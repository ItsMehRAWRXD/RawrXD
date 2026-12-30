#include "DialogBoxWithInput.h"

namespace {
constexpr int kEditId = 1001;
struct State { LPCWSTR prompt; LPWSTR buffer; int capacity; bool accepted; };

LRESULT CALLBACK InputProc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
    auto* s = reinterpret_cast<State*>(GetWindowLongPtrW(w, GWLP_USERDATA));
    if (m == WM_NCCREATE) {
        s = static_cast<State*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        SetWindowLongPtrW(w, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(s));
    }
    if (m == WM_CREATE) {
        HWND label = CreateWindowW(L"STATIC", s->prompt ? s->prompt : L"Input:", WS_CHILD|WS_VISIBLE,
            12, 12, 356, 28, w, nullptr, nullptr, nullptr);
        HWND edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", s->buffer, WS_CHILD|WS_VISIBLE|WS_TABSTOP|ES_AUTOHSCROLL,
            12, 46, 356, 26, w, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kEditId)), nullptr, nullptr);
        HWND ok = CreateWindowW(L"BUTTON", L"OK", WS_CHILD|WS_VISIBLE|WS_TABSTOP|BS_DEFPUSHBUTTON,
            206, 86, 76, 28, w, reinterpret_cast<HMENU>(IDOK), nullptr, nullptr);
        HWND cancel = CreateWindowW(L"BUTTON", L"Cancel", WS_CHILD|WS_VISIBLE|WS_TABSTOP,
            292, 86, 76, 28, w, reinterpret_cast<HMENU>(IDCANCEL), nullptr, nullptr);
        HFONT f = static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
        SendMessageW(label, WM_SETFONT, reinterpret_cast<WPARAM>(f), TRUE);
        SendMessageW(edit, WM_SETFONT, reinterpret_cast<WPARAM>(f), TRUE);
        SendMessageW(ok, WM_SETFONT, reinterpret_cast<WPARAM>(f), TRUE);
        SendMessageW(cancel, WM_SETFONT, reinterpret_cast<WPARAM>(f), TRUE);
        SetFocus(edit);
        return 0;
    }
    if (m == WM_COMMAND && (LOWORD(wp) == IDOK || LOWORD(wp) == IDCANCEL)) {
        if (LOWORD(wp) == IDOK && s && s->buffer && s->capacity > 0) {
            GetDlgItemTextW(w, kEditId, s->buffer, s->capacity);
            s->accepted = true;
        }
        DestroyWindow(w);
        return 0;
    }
    if (m == WM_CLOSE) { DestroyWindow(w); return 0; }
    return DefWindowProcW(w, m, wp, lp);
}
}

bool DialogBoxWithInput(LPCWSTR title, LPCWSTR prompt, LPWSTR buffer, int bufferSize) {
    if (!buffer || bufferSize <= 0) return false;
    buffer[bufferSize - 1] = L'\0';  // Callers may prefill the buffer.
    static const wchar_t cls[] = L"RawrXD.InputDialog";
    static ATOM atom = [] {
        WNDCLASSW wc{}; wc.lpfnWndProc = InputProc; wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512)); wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
        wc.lpszClassName = cls; return RegisterClassW(&wc);
    }();
    if (!atom) return false;
    State state{prompt, buffer, bufferSize, false};
    HWND owner = GetActiveWindow();
    const DWORD style = WS_CAPTION|WS_SYSMENU|WS_POPUP;
    RECT frame{0, 0, 380, 126};
    AdjustWindowRectEx(&frame, style, FALSE, WS_EX_DLGMODALFRAME);
    const int width = frame.right - frame.left, height = frame.bottom - frame.top;
    RECT area{};
    if (owner) GetWindowRect(owner, &area);
    else SystemParametersInfoW(SPI_GETWORKAREA, 0, &area, 0);
    HWND w = CreateWindowExW(WS_EX_DLGMODALFRAME, cls, title ? title : L"Input", style,
        area.left + (area.right - area.left - width) / 2, area.top + (area.bottom - area.top - height) / 2,
        width, height, owner, nullptr, GetModuleHandleW(nullptr), &state);
    if (!w) return false;
    if (owner) EnableWindow(owner, FALSE);
    ShowWindow(w, SW_SHOW); UpdateWindow(w);
    HWND edit = GetDlgItem(w, kEditId);
    SetFocus(edit);
    SendMessageW(edit, EM_SETSEL, 0, -1);
    MSG msg{};
    while (IsWindow(w)) {
        const BOOL got = GetMessageW(&msg, nullptr, 0, 0);
        if (got <= 0) {
            if (got == 0) PostQuitMessage(static_cast<int>(msg.wParam));
            DestroyWindow(w);
            break;
        }
        if (msg.message == WM_KEYDOWN && (msg.hwnd == w || IsChild(w, msg.hwnd)) &&
            (msg.wParam == VK_RETURN || msg.wParam == VK_ESCAPE)) {
            const bool cancel = msg.wParam == VK_ESCAPE || GetDlgCtrlID(msg.hwnd) == IDCANCEL;
            SendMessageW(w, WM_COMMAND, cancel ? IDCANCEL : IDOK, 0);
            continue;
        }
        if (IsDialogMessageW(w, &msg)) continue;
        TranslateMessage(&msg); DispatchMessageW(&msg);
    }
    if (owner) { EnableWindow(owner, TRUE); SetActiveWindow(owner); }
    return state.accepted;
}
