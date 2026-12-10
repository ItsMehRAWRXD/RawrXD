#include "platform/win32/win32_window.h"
#include "core/log.h"

#include <windowsx.h>

namespace kartgib {

namespace {

constexpr const wchar_t kWindowClassName[] = L"KartGibWindowClass";

} // namespace

Win32Window::~Win32Window() {
    Destroy();
}

bool Win32Window::Create(const std::string& title, uint32_t width, uint32_t height,
                         bool fullscreen) {
    width_ = width;
    height_ = height;
    fullscreen_ = fullscreen;

    HINSTANCE instance = GetModuleHandleW(nullptr);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW | CS_OWNDC;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = instance;
    wc.hIcon = LoadIconW(nullptr, MAKEINTRESOURCEW(IDI_APPLICATION));
    wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(IDC_ARROW));
    wc.hbrBackground = nullptr;
    wc.lpszClassName = kWindowClassName;
    wc.hIconSm = LoadIconW(nullptr, MAKEINTRESOURCEW(IDI_APPLICATION));

    if (!RegisterClassExW(&wc)) {
        KG_ERROR("Failed to register window class (error {})", GetLastError());
        return false;
    }
    class_registered_ = true;

    DWORD style = WS_OVERLAPPEDWINDOW;
    DWORD ex_style = WS_EX_APPWINDOW;

    RECT rect{0, 0, static_cast<LONG>(width), static_cast<LONG>(height)};
    AdjustWindowRectEx(&rect, style, FALSE, ex_style);

    int window_width = rect.right - rect.left;
    int window_height = rect.bottom - rect.top;

    int x = (GetSystemMetrics(SM_CXSCREEN) - window_width) / 2;
    int y = (GetSystemMetrics(SM_CYSCREEN) - window_height) / 2;

    std::wstring wtitle(title.begin(), title.end());

    hwnd_ = CreateWindowExW(ex_style, kWindowClassName, wtitle.c_str(), style,
                             x, y, window_width, window_height,
                             nullptr, nullptr, instance, this);
    if (!hwnd_) {
        KG_ERROR("Failed to create window (error {})", GetLastError());
        return false;
    }

    ShowWindow(hwnd_, SW_SHOW);
    UpdateWindow(hwnd_);

    if (fullscreen) {
        ToggleFullscreen();
    }

    KG_INFO("Window created: {}x{} {}{}", width, height, title,
            fullscreen ? "(fullscreen)" : "");
    return true;
}

void Win32Window::Destroy() {
    if (hwnd_) {
        DestroyWindow(hwnd_);
        hwnd_ = nullptr;
    }
    if (class_registered_) {
        UnregisterClassW(kWindowClassName, GetModuleHandleW(nullptr));
        class_registered_ = false;
    }
}

void Win32Window::PollEvents() {
    MSG msg;
    while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

void Win32Window::SetTitle(const std::string& title) {
    if (!hwnd_) return;
    std::wstring wtitle(title.begin(), title.end());
    SetWindowTextW(hwnd_, wtitle.c_str());
}

void Win32Window::ToggleFullscreen() {
    if (!hwnd_) return;

    if (fullscreen_) {
        DWORD style = WS_OVERLAPPEDWINDOW;
        SetWindowLongPtrW(hwnd_, GWL_STYLE, style);
        SetWindowPos(hwnd_, nullptr, 100, 100,
                     static_cast<int>(width_), static_cast<int>(height_),
                     SWP_FRAMECHANGED | SWP_NOZORDER);
        fullscreen_ = false;
    } else {
        MONITORINFO mi{};
        mi.cbSize = sizeof(mi);
        GetMonitorInfoW(MonitorFromWindow(hwnd_, MONITOR_DEFAULTTOPRIMARY), &mi);

        DWORD style = WS_POPUP;
        SetWindowLongPtrW(hwnd_, GWL_STYLE, style);
        SetWindowPos(hwnd_, HWND_TOP,
                     mi.rcMonitor.left, mi.rcMonitor.top,
                     mi.rcMonitor.right - mi.rcMonitor.left,
                     mi.rcMonitor.bottom - mi.rcMonitor.top,
                     SWP_FRAMECHANGED);
        fullscreen_ = true;
    }
}

void Win32Window::ApplyCursorMode(bool locked) {
    if (!hwnd_) return;

    if (locked) {
        ShowCursor(FALSE);
        RECT rect{};
        GetClientRect(hwnd_, &rect);
        POINT p{(rect.left + rect.right) / 2, (rect.top + rect.bottom) / 2};
        ClientToScreen(hwnd_, &p);
        SetCursorPos(p.x, p.y);
    } else {
        ShowCursor(TRUE);
    }
}

Key Win32Window::TranslateKey(int vkey) {
    switch (vkey) {
        case 'W':         return Key::Forward;
        case 'S':         return Key::Reverse;
        case 'A':         return Key::Left;
        case 'D':         return Key::Right;
        case VK_SPACE:    return Key::Jump;
        case VK_LSHIFT:
        case VK_RSHIFT:   return Key::Boost;
        case VK_LCONTROL:
        case VK_RCONTROL: return Key::Drift;
        case VK_LBUTTON:  return Key::Fire;
        case 'Q':         return Key::LookBack;
        case VK_ESCAPE:   return Key::Pause;
        case 'R':         return Key::Respawn;
        case VK_F1:       return Key::DebugToggle;
        case VK_F11:      return Key::FullscreenToggle;
        case VK_F5:       return Key::Reset;
        default:          return Key::Unknown;
    }
}

LRESULT CALLBACK Win32Window::WndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    Win32Window* self = nullptr;

    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lparam);
        self = static_cast<Win32Window*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    } else {
        self = reinterpret_cast<Win32Window*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }

    if (self) {
        switch (msg) {
            case WM_SIZE: {
                self->width_ = static_cast<uint32_t>(LOWORD(lparam));
                self->height_ = static_cast<uint32_t>(HIWORD(lparam));
                self->minimized_ = (wparam == SIZE_MINIMIZED);
                return 0;
            }
            case WM_CLOSE:
                self->should_close_ = true;
                return 0;
            case WM_DESTROY:
                self->should_close_ = true;
                PostQuitMessage(0);
                return 0;

            case WM_KEYDOWN:
            case WM_SYSKEYDOWN:
                if (self->input_) {
                    Key k = TranslateKey(static_cast<int>(wparam));
                    if (k != Key::Unknown) self->input_->OnKeyDown(k);
                }
                return 0;

            case WM_KEYUP:
            case WM_SYSKEYUP:
                if (self->input_) {
                    Key k = TranslateKey(static_cast<int>(wparam));
                    if (k != Key::Unknown) self->input_->OnKeyUp(k);
                }
                return 0;

            case WM_LBUTTONDOWN:
            case WM_RBUTTONDOWN:
            case WM_MBUTTONDOWN:
                if (self->input_) {
                    MouseButton b = MouseButton::Left;
                    if (msg == WM_RBUTTONDOWN) b = MouseButton::Right;
                    if (msg == WM_MBUTTONDOWN) b = MouseButton::Middle;
                    self->input_->OnMouseDown(b);
                }
                return 0;

            case WM_LBUTTONUP:
            case WM_RBUTTONUP:
            case WM_MBUTTONUP:
                if (self->input_) {
                    MouseButton b = MouseButton::Left;
                    if (msg == WM_RBUTTONUP) b = MouseButton::Right;
                    if (msg == WM_MBUTTONUP) b = MouseButton::Middle;
                    self->input_->OnMouseUp(b);
                }
                return 0;

            case WM_MOUSEMOVE:
                if (self->input_) {
                    self->input_->OnMouseMove(static_cast<double>(GET_X_LPARAM(lparam)),
                                              static_cast<double>(GET_Y_LPARAM(lparam)));
                }
                return 0;

            case WM_MOUSEWHEEL: {
                if (self->input_) {
                    float delta = static_cast<float>(GET_WHEEL_DELTA_WPARAM(wparam)) / 120.0f;
                    self->input_->OnScroll(0.0, delta);
                }
                return 0;
            }
        }
    }

    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

} // namespace kartgib
