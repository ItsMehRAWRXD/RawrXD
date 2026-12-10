// hackups/LagswitchHackup.hpp
//
// LAGSWITCH -- Creates decoy ghosts; the real kart stays authoritative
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

class LagswitchHackup : public Hackup {
public:
    // LAGSWITCH -- Creates decoy ghosts; the real kart stays authoritative
    //
    // A Hackup is an in-game power-up. It is not a cheat against the
    // player's machine or network; it is a legitimate, server-authoritative
    // game mechanic that happens to be themed as illicit software.

    int decoy_count = 3;  // Number of decoys
    float duration = 8.0f;  // Seconds of effect
};

} // namespace kartgib
