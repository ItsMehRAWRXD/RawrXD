// hackups/AntigravHackup.hpp
//
// ANTIGRAV -- Lowers effective gravity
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

class AntigravHackup : public Hackup {
public:
    // ANTIGRAV -- Lowers effective gravity
    //
    // A Hackup is an in-game power-up. It is not a cheat against the
    // player's machine or network; it is a legitimate, server-authoritative
    // game mechanic that happens to be themed as illicit software.

    float gravity_scale = 0.4f;  // Gravity scale while active
    float duration = 6.0f;  // Seconds of effect
};

} // namespace kartgib
