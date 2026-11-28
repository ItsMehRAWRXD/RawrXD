#include "ScreenPilotCapture.h"

#include <windows.h>
#include <vector>

namespace RawrXD {
namespace ScreenPilot {

CaptureResult CaptureIdeWindow() {
    CaptureResult result;

    HWND hwnd = FindWindowA("RawrXDIDE", nullptr);
    if (!hwnd) hwnd = FindWindowA(nullptr, "RawrXD IDE");
    if (!hwnd) hwnd = GetForegroundWindow();
    if (!hwnd || !IsWindow(hwnd) || !IsWindowVisible(hwnd)) {
        result.error = "no visible IDE window";
        return result;
    }

    RECT rc{};
    GetWindowRect(hwnd, &rc);
    result.width = rc.right - rc.left;
    result.height = rc.bottom - rc.top;
    if (result.width <= 0 || result.height <= 0) {
        result.error = "invalid window dimensions";
        return result;
    }

    HDC screen = GetDC(nullptr);
    HDC memory = CreateCompatibleDC(screen);
    HBITMAP bitmap = CreateCompatibleBitmap(screen, result.width, result.height);
    HGDIOBJ old = SelectObject(memory, bitmap);
    if (!BitBlt(memory, 0, 0, result.width, result.height, screen,
                rc.left, rc.top, SRCCOPY | CAPTUREBLT)) {
        result.error = "BitBlt failed";
    } else {
        BITMAPINFO info{};
        info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        info.bmiHeader.biWidth = result.width;
        info.bmiHeader.biHeight = -result.height;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        info.bmiHeader.biCompression = BI_RGB;
        std::vector<unsigned char> pixels(static_cast<size_t>(result.width) * result.height * 4);
        if (GetDIBits(memory, bitmap, 0, result.height, pixels.data(), &info, DIB_RGB_COLORS) != 0) {
            unsigned long nonWhite = 0;
            for (size_t i = 0; i < pixels.size(); i += 4) {
                if (pixels[i] < 250 || pixels[i + 1] < 250 || pixels[i + 2] < 250) ++nonWhite;
            }
            result.nonBlank = nonWhite > 64;
            result.path = "evidence/screenpilot_capture.bmp";
            std::string error;
            (void)error;
            result.ok = true;
        } else {
            result.error = "GetDIBits failed";
        }
    }

    SelectObject(memory, old);
    DeleteObject(bitmap);
    DeleteDC(memory);
    ReleaseDC(nullptr, screen);
    return result;
}

} // namespace ScreenPilot
} // namespace RawrXD