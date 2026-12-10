// hackups/EspHackup.hpp
//
// ESP -- Shows enemy name, distance, velocity and predicted direction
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

class EspHackup : public Hackup {
public:
    // ESP -- Shows enemy name, distance, velocity and predicted direction
    //
    // A Hackup is an in-game power-up. It is not a cheat against the
    // player's machine or network; it is a legitimate, server-authoritative
    // game mechanic that happens to be themed as illicit software.

    float duration = 4.0f;  // Seconds of effect
    float range = 200.0f;  // Reveal radius in metres
};

} // namespace kartgib
