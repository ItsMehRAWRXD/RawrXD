// hackups/AimbotHackup.hpp
//
// AIMBOT -- Snaps the railgun toward the nearest valid enemy in a limited cone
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

class AimbotHackup : public Hackup {
public:
    // AIMBOT -- Snaps the railgun toward the nearest valid enemy in a limited cone
    //
    // A Hackup is an in-game power-up. It is not a cheat against the
    // player's machine or network; it is a legitimate, server-authoritative
    // game mechanic that happens to be themed as illicit software.

    float cone_degrees = 12.0f;  // Maximum acquisition cone
    float lock_time = 0.25f;  // Time to acquire a target
    int shots_remaining = 1;  // Shots the hackup is good for
};

} // namespace kartgib
