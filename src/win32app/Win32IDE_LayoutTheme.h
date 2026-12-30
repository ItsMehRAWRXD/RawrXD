// Win32IDE_LayoutTheme.h - dark painting for native controls used by the built IDE.
#pragma once
#include <windows.h>
#include <commctrl.h>
#include <cstring>

namespace rawrxd::layout {

struct ThemeColors {
    COLORREF background = RGB(30, 30, 30);
    COLORREF text = RGB(220, 220, 220);
    COLORREF accent = RGB(0, 122, 204);
};

inline ThemeColors& themeColors() {
    static ThemeColors colors;
    return colors;
}

inline COLORREF shade(COLORREF c, int delta) {
    auto f = [delta](int v) { v += delta; return v < 0 ? 0 : (v > 255 ? 255 : v); };
    return RGB(f(GetRValue(c)), f(GetGValue(c)), f(GetBValue(c)));
}

inline void fill(HDC dc, const RECT& r, COLORREF c) {
    SetDCBrushColor(dc, c);
    FillRect(dc, &r, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
}

inline HFONT selectControlFont(HWND h, HDC dc) {
    HFONT font = reinterpret_cast<HFONT>(SendMessageW(h, WM_GETFONT, 0, 0));
    if (!font) font = static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
    return static_cast<HFONT>(SelectObject(dc, font));
}

inline void paintTabs(HWND h, HDC dc) {
    const ThemeColors& t = themeColors();
    RECT rc{};
    GetClientRect(h, &rc);
    fill(dc, rc, shade(t.background, 8));
    HFONT old = selectControlFont(h, dc);
    SetBkMode(dc, TRANSPARENT);
    const int count = TabCtrl_GetItemCount(h);
    const int sel = TabCtrl_GetCurSel(h);
    for (int i = 0; i < count; ++i) {
        RECT r{};
        if (!TabCtrl_GetItemRect(h, i, &r)) continue;
        r.top = rc.top;
        r.bottom = rc.bottom;
        wchar_t text[260]{};
        TCITEMW item{};
        item.mask = TCIF_TEXT;
        item.pszText = text;
        item.cchTextMax = 259;
        SendMessageW(h, TCM_GETITEMW, i, reinterpret_cast<LPARAM>(&item));
        if (i == sel) {
            fill(dc, r, t.background);
            RECT line{r.left, r.bottom - 2, r.right, r.bottom};
            fill(dc, line, t.accent);
        }
        SetTextColor(dc, i == sel ? t.text : shade(t.text, -60));
        DrawTextW(dc, text, -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
    }
    SelectObject(dc, old);
}

inline void paintStatus(HWND h, HDC dc) {
    const ThemeColors& t = themeColors();
    RECT rc{};
    GetClientRect(h, &rc);
    fill(dc, rc, shade(t.background, 12));
    HFONT old = selectControlFont(h, dc);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, t.text);
    const int count = static_cast<int>(SendMessageW(h, SB_GETPARTS, 0, 0));
    for (int i = 0; i < count; ++i) {
        RECT r{};
        if (!SendMessageW(h, SB_GETRECT, i, reinterpret_cast<LPARAM>(&r))) continue;
        const LRESULT len = SendMessageW(h, SB_GETTEXTLENGTHW, i, 0);
        if (HIWORD(len) & SBT_OWNERDRAW) continue;
        wchar_t text[1024]{};
        if (LOWORD(len) < 1023) SendMessageW(h, SB_GETTEXTW, i, reinterpret_cast<LPARAM>(text));
        r.left += 6;
        r.right -= 4;
        DrawTextW(dc, text, -1, &r, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
    }
    SelectObject(dc, old);
}

inline void paintCombo(HWND h, HDC dc) {
    const ThemeColors& t = themeColors();
    RECT rc{};
    GetClientRect(h, &rc);
    fill(dc, rc, GetFocus() == h ? t.accent : shade(t.background, 45));
    RECT in{rc.left + 1, rc.top + 1, rc.right - 1, rc.bottom - 1};
    fill(dc, in, shade(t.background, 14));
    HFONT old = selectControlFont(h, dc);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, IsWindowEnabled(h) ? t.text : shade(t.text, -90));
    wchar_t text[1024]{};
    GetWindowTextW(h, text, 1023);
    RECT tr{in.left + 5, in.top, in.right - 18, in.bottom};
    DrawTextW(dc, text, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
    RECT ar{in.right - 18, in.top, in.right, in.bottom};
    DrawTextW(dc, L"\x25BE", -1, &ar, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(dc, old);
}

inline void paintButton(HWND h, HDC dc) {
    const ThemeColors& t = themeColors();
    RECT rc{};
    GetClientRect(h, &rc);
    const LONG_PTR style = GetWindowLongPtrW(h, GWL_STYLE);
    const int kind = static_cast<int>(style & BS_TYPEMASK);
    const bool enabled = IsWindowEnabled(h) != FALSE;
    const LRESULT state = SendMessageW(h, BM_GETSTATE, 0, 0);
    wchar_t text[256]{};
    GetWindowTextW(h, text, 255);
    HFONT old = selectControlFont(h, dc);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, enabled ? t.text : shade(t.text, -100));
    if (kind == BS_AUTOCHECKBOX || kind == BS_CHECKBOX) {
        fill(dc, rc, t.background);
        const int cy = (rc.top + rc.bottom) / 2;
        RECT box{rc.left + 1, cy - 6, rc.left + 13, cy + 6};
        fill(dc, box, shade(t.background, 70));
        RECT inner{box.left + 1, box.top + 1, box.right - 1, box.bottom - 1};
        fill(dc, inner, SendMessageW(h, BM_GETCHECK, 0, 0) == BST_CHECKED ? t.accent : t.background);
        RECT tr{box.right + 5, rc.top, rc.right, rc.bottom};
        DrawTextW(dc, text, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
    } else {
        fill(dc, rc, (state & BST_PUSHED) ? shade(t.background, 50) : shade(t.background, 26));
        DrawTextW(dc, text, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
    }
    SelectObject(dc, old);
}

inline void paintHeader(HWND h, HDC dc) {
    const ThemeColors& t = themeColors();
    RECT rc{};
    GetClientRect(h, &rc);
    fill(dc, rc, shade(t.background, 16));
    HFONT old = selectControlFont(h, dc);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, t.text);
    const int count = Header_GetItemCount(h);
    for (int i = 0; i < count; ++i) {
        RECT r{};
        Header_GetItemRect(h, i, &r);
        wchar_t text[128]{};
        HDITEMW item{};
        item.mask = HDI_TEXT;
        item.pszText = text;
        item.cchTextMax = 127;
        SendMessageW(h, HDM_GETITEMW, i, reinterpret_cast<LPARAM>(&item));
        r.left += 6;
        DrawTextW(dc, text, -1, &r, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
    }
    SelectObject(dc, old);
}

enum ThemeKind : DWORD_PTR { kTabs = 1, kStatus, kCombo, kButton, kHeader, kHost };

inline LRESULT CALLBACK themeProc(HWND h, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR kind) {
    if (msg == WM_NCDESTROY) {
        RemoveWindowSubclass(h, themeProc, id);
        return DefSubclassProc(h, msg, wp, lp);
    }
    if (kind == kHost) {
        if (msg == WM_CTLCOLORSTATIC || msg == WM_CTLCOLOREDIT || msg == WM_CTLCOLORLISTBOX ||
            msg == WM_CTLCOLORBTN) {
            HWND root = GetAncestor(h, GA_ROOT);
            if (root && root != h) return SendMessageW(root, msg, wp, lp);
        }
        if (msg == WM_ERASEBKGND) {
            RECT rc{};
            GetClientRect(h, &rc);
            fill(reinterpret_cast<HDC>(wp), rc, themeColors().background);
            return 1;
        }
        if (msg == WM_PAINT) {
            PAINTSTRUCT ps{};
            HDC dc = BeginPaint(h, &ps);
            fill(dc, ps.rcPaint, themeColors().background);
            EndPaint(h, &ps);
            return 0;
        }
        return DefSubclassProc(h, msg, wp, lp);
    }
    if (msg == WM_ERASEBKGND) return 1;
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps{};
        HDC dc = BeginPaint(h, &ps);
        RECT rc{};
        GetClientRect(h, &rc);
        HDC mem = CreateCompatibleDC(dc);
        HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right > 0 ? rc.right : 1, rc.bottom > 0 ? rc.bottom : 1);
        HGDIOBJ old = SelectObject(mem, bmp);
        switch (kind) {
        case kTabs: paintTabs(h, mem); break;
        case kStatus: paintStatus(h, mem); break;
        case kCombo: paintCombo(h, mem); break;
        case kButton: paintButton(h, mem); break;
        case kHeader: paintHeader(h, mem); break;
        default: break;
        }
        BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
        SelectObject(mem, old);
        DeleteObject(bmp);
        DeleteDC(mem);
        EndPaint(h, &ps);
        return 0;
    }
    const LRESULT result = DefSubclassProc(h, msg, wp, lp);
    switch (msg) {
    case WM_SETFOCUS: case WM_KILLFOCUS: case WM_ENABLE: case WM_SETTEXT:
    case WM_LBUTTONDOWN: case WM_LBUTTONUP: case WM_KEYDOWN: case WM_KEYUP:
    case WM_MOUSEWHEEL: case BM_SETCHECK: case BM_SETSTATE:
        InvalidateRect(h, nullptr, FALSE);
        break;
    default:
        if (kind == kCombo && (msg == CB_SETCURSEL || msg == CB_RESETCONTENT || msg == CB_SHOWDROPDOWN ||
                               msg == WM_COMMAND || msg == WM_CAPTURECHANGED))
            InvalidateRect(h, nullptr, FALSE);
        if (kind == kTabs && (msg == TCM_SETCURSEL || msg == TCM_INSERTITEMA || msg == TCM_INSERTITEMW ||
                              msg == TCM_SETITEMA || msg == TCM_SETITEMW || msg == TCM_DELETEITEM ||
                              msg == TCM_DELETEALLITEMS || msg == WM_HSCROLL))
            InvalidateRect(h, nullptr, FALSE);
        if (kind == kStatus && (msg == SB_SETTEXTA || msg == SB_SETTEXTW || msg == SB_SETPARTS))
            InvalidateRect(h, nullptr, FALSE);
        break;
    }
    return result;
}

inline void themeControl(HWND h, ThemeKind kind) {
    if (!h || !IsWindow(h)) return;
    SetWindowSubclass(h, themeProc, 0x5258, kind);
    InvalidateRect(h, nullptr, FALSE);
}

inline void themeList(HWND h) {
    if (!h || !IsWindow(h)) return;
    const ThemeColors& t = themeColors();
    ListView_SetBkColor(h, t.background);
    ListView_SetTextBkColor(h, t.background);
    ListView_SetTextColor(h, t.text);
    themeControl(ListView_GetHeader(h), kHeader);
    InvalidateRect(h, nullptr, TRUE);
}

inline void themeTree(HWND h) {
    if (!h || !IsWindow(h)) return;
    const ThemeColors& t = themeColors();
    TreeView_SetBkColor(h, t.background);
    TreeView_SetTextColor(h, t.text);
    TreeView_SetLineColor(h, shade(t.background, 70));
    InvalidateRect(h, nullptr, TRUE);
}

// Replace light 3D client edges with a flat border and darken scrollbars.
inline void flattenFrame(HWND h) {
    if (!h || !IsWindow(h)) return;
    using SetTheme = HRESULT(WINAPI*)(HWND, LPCWSTR, LPCWSTR);
    static const SetTheme setTheme = [] {
        HMODULE ux = LoadLibraryW(L"uxtheme.dll");
        return ux ? reinterpret_cast<SetTheme>(GetProcAddress(ux, "SetWindowTheme")) : nullptr;
    }();
    const LONG_PTR ex = GetWindowLongPtrW(h, GWL_EXSTYLE);
    const LONG_PTR style = GetWindowLongPtrW(h, GWL_STYLE);
    if (ex & WS_EX_CLIENTEDGE) {
        SetWindowLongPtrW(h, GWL_EXSTYLE, ex & ~static_cast<LONG_PTR>(WS_EX_CLIENTEDGE));
        SetWindowLongPtrW(h, GWL_STYLE, style | WS_BORDER);
        SetWindowPos(h, nullptr, 0, 0, 0, 0,
                     SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    }
    if (setTheme) {
        wchar_t cls[64]{};
        GetClassNameW(h, cls, 64);
        if (_wcsicmp(cls, L"Edit") == 0 || _wcsicmp(cls, L"ListBox") == 0 ||
            _wcsicmp(cls, L"SysListView32") == 0 || _wcsicmp(cls, L"SysTreeView32") == 0 ||
            _wcsnicmp(cls, L"RichEdit", 8) == 0) {
            setTheme(h, L"DarkMode_Explorer", nullptr);
        }
    }
}

}  // namespace rawrxd::layout
