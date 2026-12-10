// hackups/TeleportHackup.hpp
//
// TELEPORT -- Blinks forward along the validated racing line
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

class TeleportHackup : public Hackup {
public:
    // TELEPORT -- Blinks forward along the validated racing line
    //
    // A Hackup is an in-game power-up. It is not a cheat against the
    // player's machine or network; it is a legitimate, server-authoritative
    // game mechanic that happens to be themed as illicit software.

    float distance = 30.0f;  // Blink distance in metres
    int uses = 3;  // Remaining blinks
};

} // namespace kartgib
