// hackups/AdminHackup.hpp
//
// ADMIN -- Rare jackpot that randomly combines two or three hackups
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

class AdminHackup : public Hackup {
public:
    // ADMIN -- Rare jackpot that randomly combines two or three hackups
    //
    // A Hackup is an in-game power-up. It is not a cheat against the
    // player's machine or network; it is a legitimate, server-authoritative
    // game mechanic that happens to be themed as illicit software.

    float duration = 3.0f;  // Seconds of effect
};

} // namespace kartgib
