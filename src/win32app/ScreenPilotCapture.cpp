#include "ScreenPilotCapture.h"

#include <initguid.h>
#include <windows.h>
#include <wincodec.h>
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
            // No phantom .bmp path: the pixel buffer is only used for the
            // non-blank check. The real on-disk artifact is the PNG written by
            // CaptureIdeWindowPng().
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

bool CaptureIdeWindowPng(const std::string& path, CaptureResult& result) {
    // Single capture: validate the window, grab pixels once, compute the
    // non-blank metric from that buffer, then WIC-encode to PNG. The previous
    // implementation called CaptureIdeWindow() (a full BitBlt+GetDIBits) and
    // then repeated the capture here, doubling the work per call.
    HWND hwnd = FindWindowA("RawrXDIDE", nullptr);
    if (!hwnd) hwnd = FindWindowA(nullptr, "RawrXD IDE");
    if (!hwnd) hwnd = GetForegroundWindow();
    if (!hwnd || !IsWindow(hwnd) || !IsWindowVisible(hwnd)) {
        result.error = "no visible IDE window";
        return false;
    }

    RECT rc{};
    GetWindowRect(hwnd, &rc);
    const int w = rc.right - rc.left;
    const int h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0) {
        result.error = "invalid window dimensions";
        return false;
    }

    HDC screen = GetDC(nullptr);
    HDC memory = CreateCompatibleDC(screen);
    HBITMAP bitmap = CreateCompatibleBitmap(screen, w, h);
    HGDIOBJ old = SelectObject(memory, bitmap);
    BitBlt(memory, 0, 0, w, h, screen, rc.left, rc.top, SRCCOPY | CAPTUREBLT);

    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = w;
    info.bmiHeader.biHeight = -h;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    std::vector<unsigned char> pixels(static_cast<size_t>(w) * h * 4);
    GetDIBits(memory, bitmap, 0, h, pixels.data(), &info, DIB_RGB_COLORS);
    SelectObject(memory, old);
    DeleteObject(bitmap);
    DeleteDC(memory);
    ReleaseDC(nullptr, screen);

    unsigned long nonWhite = 0;
    for (size_t i = 0; i < pixels.size(); i += 4) {
        if (pixels[i] < 250 || pixels[i + 1] < 250 || pixels[i + 2] < 250) ++nonWhite;
    }
    result.width = w;
    result.height = h;
    result.nonBlank = nonWhite > 64;

    // Convert the UTF-8 path to a proper wide string (the previous
    // std::wstring(begin,end) cast corrupted any non-ASCII path).
    std::wstring wpath;
    const int wlen = MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, nullptr, 0);
    if (wlen > 0) {
        wpath.resize(static_cast<size_t>(wlen - 1));
        MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, wpath.data(), wlen);
    }

    IWICImagingFactory* factory = nullptr;
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)) ||
        FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
                                __uuidof(IWICImagingFactory),
                                reinterpret_cast<void**>(&factory))) || !factory) {
        return false;
    }
    IWICStream* stream = nullptr;
    IWICBitmapEncoder* encoder = nullptr;
    IWICBitmapFrameEncode* frame = nullptr;
    bool ok = false;
    if (SUCCEEDED(factory->CreateStream(&stream)) && stream &&
        SUCCEEDED(stream->InitializeFromFilename(
            wpath.c_str(), GENERIC_WRITE)) &&
        SUCCEEDED(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &encoder)) &&
        encoder && SUCCEEDED(encoder->Initialize(stream, WICBitmapEncoderNoCache)) &&
        SUCCEEDED(encoder->CreateNewFrame(&frame, nullptr)) && frame) {
        frame->Initialize(nullptr);
        frame->SetSize(w, h);
        WICPixelFormatGUID format = GUID_WICPixelFormat32bppBGRA;
        frame->SetPixelFormat(&format);
        frame->WritePixels(h, w * 4, static_cast<UINT>(pixels.size()), pixels.data());
        frame->Commit();
        ok = true;
    }
    if (frame) frame->Release();
    if (encoder) encoder->Release();
    if (stream) stream->Release();
    factory->Release();
    result.path = path;
    result.ok = ok;
    return ok;
}

} // namespace ScreenPilot
} // namespace RawrXD