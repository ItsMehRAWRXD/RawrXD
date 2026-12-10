// hackups/GodmodeHackup.hpp
//
// GODMODE -- Blocks one instagib hit, then the shield visibly breaks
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

class GodmodeHackup : public Hackup {
public:
    // GODMODE -- Blocks one instagib hit, then the shield visibly breaks
    //
    // A Hackup is an in-game power-up. It is not a cheat against the
    // player's machine or network; it is a legitimate, server-authoritative
    // game mechanic that happens to be themed as illicit software.

    int charges = 1;  // Hits that can be absorbed
};

} // namespace kartgib
