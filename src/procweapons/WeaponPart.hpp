// procweapons/WeaponPart.hpp
//
// One generated part of a weapon.
//
// A weapon is assembled from parts: chassis, archetype, damage model,
// projectile behaviour, element, modifier, hackup, drawback, rarity and
// a cosmetic seed.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <string>
#include <cstdint>

namespace kartgib {

class WeaponPart {
public:
    // One generated part of a weapon.
    //
    // A weapon is assembled from parts: chassis, archetype, damage model,
    // projectile behaviour, element, modifier, hackup, drawback, rarity and
    // a cosmetic seed.

    uint32_t id = 0;  // Part identifier
    std::string name = "";  // Display name
    float power_cost = 0.0f;  // Power budget consumed
    uint32_t tags = 0;  // Behavioural tags as a bitmask
};

} // namespace kartgib
