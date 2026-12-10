// hackups/TriggerbotHackup.hpp
//
// TRIGGERBOT -- Fires automatically when a target crosses the reticle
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

class TriggerbotHackup : public Hackup {
public:
    // TRIGGERBOT -- Fires automatically when a target crosses the reticle
    //
    // A Hackup is an in-game power-up. It is not a cheat against the
    // player's machine or network; it is a legitimate, server-authoritative
    // game mechanic that happens to be themed as illicit software.

    int shots_remaining = 1;  // Shots the hackup is good for
};

} // namespace kartgib
