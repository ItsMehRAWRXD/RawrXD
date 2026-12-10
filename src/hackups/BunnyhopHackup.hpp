// hackups/BunnyhopHackup.hpp
//
// BUNNYHOP -- Perfect landings preserve momentum and chain boosts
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

class BunnyhopHackup : public Hackup {
public:
    // BUNNYHOP -- Perfect landings preserve momentum and chain boosts
    //
    // A Hackup is an in-game power-up. It is not a cheat against the
    // player's machine or network; it is a legitimate, server-authoritative
    // game mechanic that happens to be themed as illicit software.

    float momentum_retention = 0.95f;  // Momentum kept on a perfect landing
};

} // namespace kartgib
