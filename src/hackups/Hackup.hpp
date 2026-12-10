// hackups/Hackup.hpp
//
// Base class for every Hackup.
//
// A Hackup is an in-game power-up. It is not a cheat against the
// player's machine or network; it is a legitimate, server-authoritative
// game mechanic themed as illicit software.
//
// Derived classes override Apply and Tick. The base class owns the
// shared lifetime: activation, duration, cooldown and the countdown
// that expires the effect.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <cstdint>
#include "core/kmath.hpp"

namespace kartgib {

class HackupCarrier;

class Hackup {
public:
    // Base class for every Hackup.
    //
    // A Hackup is an in-game power-up. It is not a cheat against the
    // player's machine or network; it is a legitimate, server-authoritative
    // game mechanic themed as illicit software.
    //
    // Derived classes override Apply and Tick. The base class owns the
    // shared lifetime: activation, duration, cooldown and the countdown
    // that expires the effect.

    uint32_t id = 0;  // Stable identifier
    float duration_remaining = 0.0f;  // Seconds of effect left
    float cooldown_remaining = 0.0f;  // Seconds until usable again
    bool active = false;  // Whether the effect is running

    void Apply(HackupCarrier& carrier, float delta);  // Apply this hackup's effect for one tick
    void Tick(HackupCarrier& carrier, float delta);  // Advance the hackup's own timers
    bool IsActive() const;  // True while the hackup is running
    void Activate(float duration);  // Start the effect and reset its duration
    void Deactivate();  // End the effect early
};

} // namespace kartgib
