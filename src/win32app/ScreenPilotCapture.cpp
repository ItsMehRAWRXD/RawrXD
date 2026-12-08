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

    if (!hwnd || !IsWindow(hwnd) || !IsWindowVisible(hwnd)) {
        result.error = "no visible IDE window";
        return result;
    }

    RECT rc{};
    if (!GetWindowRect(hwnd, &rc)) { result.error = "GetWindowRect failed"; return result; }
    result.width = rc.right - rc.left;
    result.height = rc.bottom - rc.top;
    if (result.width <= 0 || result.height <= 0) {
        result.error = "invalid window dimensions";
        return result;
    }

    const int w = result.width, h = result.height;
    // WIC accepts UINT-sized pixel buffers. Reject impossible sizes before GDI allocation.
    const auto pixelBytes = static_cast<unsigned long long>(w) * h * 4ULL;
    if (pixelBytes > 0xffffffffULL) { result.error = "pixel buffer too large"; return result; }
    std::vector<unsigned char> pixels;
    try { pixels.resize(static_cast<size_t>(pixelBytes)); }
    catch (...) { result.error = "pixel allocation failed"; return result; }

    struct CaptureResources {
        HDC screen = nullptr, memory = nullptr;
        HBITMAP bitmap = nullptr;
        HGDIOBJ old = nullptr;
        ~CaptureResources() {
            if (memory && old && old != HGDI_ERROR) SelectObject(memory, old);
            if (memory) DeleteDC(memory);
            if (bitmap) DeleteObject(bitmap);
            if (screen) ReleaseDC(nullptr, screen);
        }
    } gdi;
    gdi.screen = GetDC(nullptr);
    if (!gdi.screen) { result.error = "GetDC failed"; return result; }
    gdi.memory = CreateCompatibleDC(gdi.screen);
    if (!gdi.memory) { result.error = "CreateCompatibleDC failed"; return result; }
    gdi.bitmap = CreateCompatibleBitmap(gdi.screen, w, h);
    if (!gdi.bitmap) { result.error = "CreateCompatibleBitmap failed"; return result; }
    gdi.old = SelectObject(gdi.memory, gdi.bitmap);
    if (!gdi.old || gdi.old == HGDI_ERROR) { result.error = "SelectObject failed"; return result; }
    if (!BitBlt(gdi.memory, 0, 0, w, h, gdi.screen, rc.left, rc.top, SRCCOPY | CAPTUREBLT)) {
        result.error = "BitBlt failed"; return result;
    }
    const auto selected = SelectObject(gdi.memory, gdi.old);
    if (!selected || selected == HGDI_ERROR) { result.error = "bitmap deselection failed"; return result; }
    gdi.old = nullptr;
    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = w;
    info.bmiHeader.biHeight = -h;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    if (GetDIBits(gdi.memory, gdi.bitmap, 0, h, pixels.data(), &info, DIB_RGB_COLORS) != h) {
        result.error = "incomplete pixel read"; return result;
    }

    unsigned long nonWhite = 0;
    for (size_t i = 0; i < pixels.size(); i += 4) {
        if (pixels[i] < 250 || pixels[i + 1] < 250 || pixels[i + 2] < 250) ++nonWhite;
    }
    result.width = w;
    result.height = h;
    result.nonBlank = nonWhite > 64;

    result.ok = true;

    return result;
}

bool CaptureIdeWindowPng(const std::string& path, CaptureResult& result) {
    result = CaptureResult{};
    if (path.empty() || path.find('\0') != std::string::npos) {
        result.error = "invalid output path"; return false;
    }
    // Single capture: validate the window, grab pixels once, compute the
    // non-blank metric from that buffer, then WIC-encode to PNG. The previous
    // implementation called CaptureIdeWindow() (a full BitBlt+GetDIBits) and
    // then repeated the capture here, doubling the work per call.
    HWND hwnd = FindWindowA("RawrXDIDE", nullptr);
    if (!hwnd) hwnd = FindWindowA(nullptr, "RawrXD IDE");

    if (!hwnd || !IsWindow(hwnd) || !IsWindowVisible(hwnd)) {
        result.error = "no visible IDE window";
        return false;
    }

    RECT rc{};
    if (!GetWindowRect(hwnd, &rc)) { result.error = "GetWindowRect failed"; return false; }
    const int w = rc.right - rc.left;
    const int h = rc.bottom - rc.top;
    if (w <= 0 || h <= 0) {
        result.error = "invalid window dimensions";
        return false;
    }

    // WIC accepts UINT-sized pixel buffers. Reject impossible sizes before GDI allocation.
    const auto pixelBytes = static_cast<unsigned long long>(w) * h * 4ULL;
    if (pixelBytes > 0xffffffffULL) { result.error = "pixel buffer too large"; return false; }
    std::vector<unsigned char> pixels;
    try { pixels.resize(static_cast<size_t>(pixelBytes)); }
    catch (...) { result.error = "pixel allocation failed"; return false; }

    struct CaptureResources {
        HDC screen = nullptr, memory = nullptr;
        HBITMAP bitmap = nullptr;
        HGDIOBJ old = nullptr;
        ~CaptureResources() {
            if (memory && old && old != HGDI_ERROR) SelectObject(memory, old);
            if (memory) DeleteDC(memory);
            if (bitmap) DeleteObject(bitmap);
            if (screen) ReleaseDC(nullptr, screen);
        }
    } gdi;
    gdi.screen = GetDC(nullptr);
    if (!gdi.screen) { result.error = "GetDC failed"; return false; }
    gdi.memory = CreateCompatibleDC(gdi.screen);
    if (!gdi.memory) { result.error = "CreateCompatibleDC failed"; return false; }
    gdi.bitmap = CreateCompatibleBitmap(gdi.screen, w, h);
    if (!gdi.bitmap) { result.error = "CreateCompatibleBitmap failed"; return false; }
    gdi.old = SelectObject(gdi.memory, gdi.bitmap);
    if (!gdi.old || gdi.old == HGDI_ERROR) { result.error = "SelectObject failed"; return false; }
    if (!BitBlt(gdi.memory, 0, 0, w, h, gdi.screen, rc.left, rc.top, SRCCOPY | CAPTUREBLT)) {
        result.error = "BitBlt failed"; return false;
    }
    const auto selected = SelectObject(gdi.memory, gdi.old);
    if (!selected || selected == HGDI_ERROR) { result.error = "bitmap deselection failed"; return false; }
    gdi.old = nullptr;
    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = w;
    info.bmiHeader.biHeight = -h;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    if (GetDIBits(gdi.memory, gdi.bitmap, 0, h, pixels.data(), &info, DIB_RGB_COLORS) != h) {
        result.error = "incomplete pixel read"; return false;
    }

    unsigned long nonWhite = 0;
    for (size_t i = 0; i < pixels.size(); i += 4) {
        if (pixels[i] < 250 || pixels[i + 1] < 250 || pixels[i + 2] < 250) ++nonWhite;
    }
    result.width = w;
    result.height = h;
    result.nonBlank = nonWhite > 64;

    // BI_RGB does not define the high byte; WIC BGRA expects explicit alpha.
    for (size_t i = 3; i < pixels.size(); i += 4) pixels[i] = 255;

    // Convert the UTF-8 path to a proper wide string (the previous
    // std::wstring(begin,end) cast corrupted any non-ASCII path).
    std::wstring wpath;
    const int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.c_str(), -1, nullptr, 0);
    if (wlen > 0) {
        wpath.resize(static_cast<size_t>(wlen));
        if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path.c_str(), -1, wpath.data(), wlen)) { result.error = "invalid path"; return false; }
        wpath.pop_back();
    }

    if (wpath.empty()) { result.error = "empty output path"; return false; }
    const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (FAILED(com) && com != RPC_E_CHANGED_MODE) { result.error = "COM initialization failed"; return false; }
    struct ComScope { HRESULT hr; ~ComScope() { if (SUCCEEDED(hr)) CoUninitialize(); } } scope{com};
    IWICImagingFactory* factory = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
                                __uuidof(IWICImagingFactory),
                                reinterpret_cast<void**>(&factory))) || !factory) {
        result.error = "WIC factory creation failed";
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
        WICPixelFormatGUID format = GUID_WICPixelFormat32bppBGRA;
        ok = SUCCEEDED(frame->Initialize(nullptr)) && SUCCEEDED(frame->SetSize(w, h)) &&
             SUCCEEDED(frame->SetPixelFormat(&format)) && IsEqualGUID(format, GUID_WICPixelFormat32bppBGRA) &&
             SUCCEEDED(frame->WritePixels(h, static_cast<UINT>(static_cast<unsigned long long>(w) * 4ULL), static_cast<UINT>(pixels.size()), pixels.data())) &&
             SUCCEEDED(frame->Commit()) && SUCCEEDED(encoder->Commit());
    }
    if (frame) frame->Release();
    if (encoder) encoder->Release();
    if (stream) stream->Release();
    factory->Release();
    if (ok) result.path = path;
    else result.error = "PNG encoding failed";
    result.ok = ok;
    return ok;
}

} // namespace ScreenPilot
} // namespace RawrXD