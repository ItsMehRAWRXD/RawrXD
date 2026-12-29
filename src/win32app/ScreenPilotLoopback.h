#pragma once

#include <string>

namespace RawrXD {
namespace ScreenPilot {

// Runs the production ModelHub WinHTTP transport against a native loopback
// listener. Returns true only when a valid JSON status response is delivered.
bool RunLoopbackAcceptance(std::string& response, std::string& error);

} // namespace ScreenPilot
} // namespace RawrXD