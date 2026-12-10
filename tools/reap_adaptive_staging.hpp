#pragma once
#include <windows.h>
#include <filesystem>
#include <system_error>
namespace rawrxd::reap {
inline std::filesystem::path SelectStagingRoot(const std::filesystem::path& requested, uintmax_t required, std::error_code& ec) {
    ULARGE_INTEGER free{}, total{}, totalFree{};
    if (GetDiskFreeSpaceExW(requested.root_path().c_str(), &free, &total, &totalFree) && free.QuadPart >= required) return requested;
    DWORD mask = GetLogicalDrives(); std::filesystem::path best; ULONGLONG bestFree = 0;
    for (wchar_t letter = L'A'; letter <= L'Z'; ++letter) if (mask & (1u << (letter - L'A'))) {
        std::filesystem::path root; root += letter; root += L":\\";
        if (!GetDiskFreeSpaceExW(root.c_str(), &free, &total, &totalFree)) continue;
        if (free.QuadPart >= required && free.QuadPart > bestFree) { best = root; bestFree = free.QuadPart; }
    }
    if (best.empty()) { ec = std::make_error_code(std::errc::no_space_on_device); return {}; }
    return best;
}
}
