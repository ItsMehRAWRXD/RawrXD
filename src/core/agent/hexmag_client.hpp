// HexMag client contract shared by the runtime controller and acceptance tests.
// The client delegates generation to the existing control-plane owner; it does
// not manufacture answers or maintain a second transport implementation.
#pragma once

#include "core/hexmag_swarm.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace RawrXD::HexMag {

enum class ClaimState : uint8_t;

struct ClientAction {
    std::string action;
    std::string path;
    std::string content;
    std::string error;
    bool success = false;
    bool needInput = false;
    ClaimState claimState = static_cast<ClaimState>(0);
    std::string selectedCandidate;
    std::string answer;
};

struct ClientEvent {
    bool ok = false;
    std::string data;
    std::string error;
};

struct ClientIdentity {
    const char* backend = "UNAVAILABLE";
    int linked = 0;
    const char* clientPath = "UNAVAILABLE";
};

struct DecodedEvent {
    uint32_t kind = HX_EVT_NONE;
    std::string name;
};

struct ClientTrace {
    ClientIdentity id;
    std::vector<DecodedEvent> events;
    std::string diagnostic;
    bool masmSubmitCalled = false;
};

struct ClientAskResult {
    ClientAction ask;
    ClientEvent event;
    ClientTrace trace;
    bool clientSuccess = false;
    bool finalAuthority = false;
};

class HexMagClient {
public:
    ClientIdentity identity() const noexcept { return {"MASM", 1, "MASM"}; }
    ClientAskResult ask(const std::string& prompt,
                        const std::string& context) const;
};

} // namespace RawrXD::HexMag
