#pragma once

#include <string>

namespace RawrXD {
namespace ScreenPilot {

struct CaptureResult {
    bool ok = false;
    int width = 0;
    int height = 0;
    std::string path;
    std::string error;
    bool nonBlank = false;
};

// Captures the real native IDE window through GDI (no external dependencies).
CaptureResult CaptureIdeWindow();
bool CaptureIdeWindowPng(const std::string& path, CaptureResult& result);

} // namespace ScreenPilot
} // namespace RawrXD