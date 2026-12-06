#include <windows.h>
#include <string>
#include <sstream>
#include <iomanip>

// Helper to format FILETIME as double seconds
static double FileTimeToSeconds(const FILETIME &ft) {
    ULARGE_INTEGER ui;
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    return ui.QuadPart / 10000000.0; // 100-nanosecond intervals
}

static std::wstring GetCpuUsageString() {
    static FILETIME prevIdle{}, prevKernel{}, prevUser{};
    FILETIME idle{}, kernel{}, user{};
    if (!GetSystemTimes(&idle, &kernel, &user)) {
        return L"CPU: N/A";
    }
    double idleSec = FileTimeToSeconds(idle);
    double kernelSec = FileTimeToSeconds(kernel);
    double userSec = FileTimeToSeconds(user);

    double idleDiff = idleSec - FileTimeToSeconds(prevIdle);
    double kernelDiff = kernelSec - FileTimeToSeconds(prevKernel);
    double userDiff = userSec - FileTimeToSeconds(prevUser);

    double total = kernelDiff + userDiff;
    double cpuPercent = total > 0.0 ? (1.0 - idleDiff / total) * 100.0 : 0.0;

    prevIdle = idle;
    prevKernel = kernel;
    prevUser = user;

    std::wostringstream oss;
    oss << L"CPU: " << std::fixed << std::setprecision(1) << cpuPercent << L"%";
    return oss.str();
}

static std::wstring GetMemoryUsageString() {
    MEMORYSTATUSEX mem;
    mem.dwLength = sizeof(mem);
    if (!GlobalMemoryStatusEx(&mem)) {
        return L"Mem: N/A";
    }
    double used = (mem.ullTotalPhys - mem.ullAvailPhys) / (1024.0 * 1024.0);
    double total = mem.ullTotalPhys / (1024.0 * 1024.0);
    std::wostringstream oss;
    oss << L"Mem: " << std::fixed << std::setprecision(1) << used << L"/" << total << L" MB";
    return oss.str();
}

static std::wstring GetDiskUsageString() {
    ULARGE_INTEGER freeBytesAvailable, totalNumberOfBytes, totalNumberOfFreeBytes;
    if (!GetDiskFreeSpaceExW(L"\\\\.\\C:", &freeBytesAvailable, &totalNumberOfBytes, &totalNumberOfFreeBytes)) {
        return L"Disk: N/A";
    }
    double used = (totalNumberOfBytes.QuadPart - totalNumberOfFreeBytes.QuadPart) / (1024.0 * 1024.0 * 1024.0);
    double total = totalNumberOfBytes.QuadPart / (1024.0 * 1024.0 * 1024.0);
    std::wostringstream oss;
    oss << L"Disk: " << std::fixed << std::setprecision(1) << used << L"/" << total << L" GB";
    return oss.str();
}

static std::wstring GetGpuString() {
    DISPLAY_DEVICEW dd;
    dd.cb = sizeof(dd);
    std::wstring gpuInfo = L"GPU: ";
    if (EnumDisplayDevicesW(NULL, 0, &dd, 0)) {
        gpuInfo += dd.DeviceString;
    } else {
        gpuInfo += L"N/A";
    }
    return gpuInfo;
}

static void UpdateWindowTitle(HWND hwnd) {
    std::wstring title = GetCpuUsageString() + L" | " + GetMemoryUsageString() + L" | " + GetDiskUsageString() + L" | " + GetGpuString();
    SetWindowTextW(hwnd, title.c_str());
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE:
        SetTimer(hwnd, 1, 1000, NULL);
        return 0;
    case WM_TIMER:
        if (wParam == 1) {
            UpdateWindowTitle(hwnd);
        }
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    const wchar_t CLASS_NAME[] = L"SysMonWindow";

    WNDCLASSW wc = {};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = CLASS_NAME;
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(0, CLASS_NAME, L"SysMon", WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 400, 200, NULL, NULL, hInstance, NULL);

    if (!hwnd) return 0;

    ShowWindow(hwnd, nCmdShow);
    UpdateWindowTitle(hwnd);

    MSG msg = {};
    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}
