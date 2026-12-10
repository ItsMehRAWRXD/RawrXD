// hackups/NoclipHackup.hpp
//
// NOCLIP -- Phases through selected track barriers and shortcut gates
//
// A Hackup is an in-game power-up. It is not a cheat against the
// player's machine or network; it is a legitimate, server-authoritative
// game mechanic that happens to be themed as illicit software.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include "hackups/Hackup.hpp"

namespace kartgib {

class NoclipHackup : public Hackup {
public:
    // NOCLIP -- Phases through selected track barriers and shortcut gates
    //
    // A Hackup is an in-game power-up. It is not a cheat against the
    // player's machine or network; it is a legitimate, server-authoritative
    // game mechanic that happens to be themed as illicit software.

    float duration = 4.0f;  // Seconds of effect
};

} // namespace kartgib
