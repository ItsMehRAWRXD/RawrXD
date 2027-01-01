#pragma once

// Minimap-only helpers. The live window and paint path stay in
// Win32IDE_Minimap.cpp; Win32IDE.h keeps the existing member API.

#include <windows.h>
#include <string>
#include <vector>

namespace rawrxd {
namespace minimap {

constexpr int kDefaultWidth = 80;
constexpr int kCharWidth = 2;
constexpr int kCharHeight = 2;
constexpr int kOverlayStrip = 4;
constexpr UINT_PTR kTimerId = 0x4D4D;
constexpr UINT kDebounceMs = 90;
constexpr UINT kGitDebounceMs = 400;
constexpr UINT kMsgGitReady = WM_APP + 77;
constexpr int kMaxPaintChars = 96;
constexpr int kLargeFileLines = 12000;
constexpr int kHugeFileChars = 8 * 1024 * 1024;

struct ColorRun {
    unsigned short start = 0;
    unsigned short length = 0;
    COLORREF color = 0;
};

struct LineCache {
    std::string text;
    std::vector<ColorRun> runs;
    unsigned char flags = 0;
};

enum LineFlag : unsigned char {
    kFlagSearch = 1 << 0,
    kFlagBookmark = 1 << 1,
    kFlagError = 1 << 2,
    kFlagWarning = 1 << 3,
    kFlagModified = 1 << 4,
    kFlagGitAdd = 1 << 5,
    kFlagGitMod = 1 << 6,
    kFlagGitDel = 1 << 7
};

struct ExtraFlags {
    std::vector<unsigned char> genesis;
    std::vector<unsigned char> ghost;
    std::vector<unsigned char> semantic;
};

struct TabState {
    bool visible = true;
    int firstVisibleLine = 0;
    std::vector<int> bookmarks;
    std::vector<std::string> savedLines;
};

struct GitHunk {
    int startLine = 0; // 0-based
    int count = 0;
    unsigned char kind = 0; // GitAdd/Mod/Del
};

inline COLORREF Dim(COLORREF c, int num = 8, int den = 10) {
    return RGB(GetRValue(c) * num / den,
               GetGValue(c) * num / den,
               GetBValue(c) * num / den);
}

inline COLORREF Blend(COLORREF a, COLORREF b, int bWeight = 1, int total = 3) {
    const int aWeight = total - bWeight;
    return RGB((GetRValue(a) * aWeight + GetRValue(b) * bWeight) / total,
               (GetGValue(a) * aWeight + GetGValue(b) * bWeight) / total,
               (GetBValue(a) * aWeight + GetBValue(b) * bWeight) / total);
}

} // namespace minimap
} // namespace rawrxd
