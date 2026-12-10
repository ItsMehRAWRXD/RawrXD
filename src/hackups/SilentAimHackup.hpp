// hackups/SilentAimHackup.hpp
//
// SILENT_AIM -- Bends the shot slightly without turning the kart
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

class SilentAimHackup : public Hackup {
public:
    // SILENT_AIM -- Bends the shot slightly without turning the kart
    //
    // A Hackup is an in-game power-up. It is not a cheat against the
    // player's machine or network; it is a legitimate, server-authoritative
    // game mechanic that happens to be themed as illicit software.

    float max_bend_degrees = 2.0f;  // Maximum angular correction
};

} // namespace kartgib
