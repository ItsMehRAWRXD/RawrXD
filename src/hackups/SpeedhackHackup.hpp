// hackups/SpeedhackHackup.hpp
//
// SPEEDHACK -- Extreme acceleration and top speed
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

class SpeedhackHackup : public Hackup {
public:
    // SPEEDHACK -- Extreme acceleration and top speed
    //
    // A Hackup is an in-game power-up. It is not a cheat against the
    // player's machine or network; it is a legitimate, server-authoritative
    // game mechanic that happens to be themed as illicit software.

    float acceleration_multiplier = 1.8f;  // Acceleration scale
    float top_speed_multiplier = 1.5f;  // Top speed scale
    float handling_penalty = 0.7f;  // Grip scale while active
};

} // namespace kartgib
