// hackups/DdosHackup.hpp
//
// DDOS -- Gameplay-safe EMP pulse that disrupts nearby lock-ons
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

class DdosHackup : public Hackup {
public:
    // DDOS -- Gameplay-safe EMP pulse that disrupts nearby lock-ons
    //
    // A Hackup is an in-game power-up. It is not a cheat against the
    // player's machine or network; it is a legitimate, server-authoritative
    // game mechanic that happens to be themed as illicit software.

    float radius = 40.0f;  // Effect radius in metres
    float duration = 2.0f;  // Disruption duration
};

} // namespace kartgib
