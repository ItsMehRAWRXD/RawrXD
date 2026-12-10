// warfare/Faction.hpp
//
// KartGib's own organisations, each with a distinct doctrine.
//
// Doctrine changes economics and bonuses. Equipment is never hard-locked:
// players steal and use enemy hardware.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <cstdint>

namespace kartgib {

enum class Faction : uint32_t {
    Velocity = 0,  // Cars, racing, mobility, rapid deployment
    Aegis = 1,  // Heavy armour, mechs, territorial defence
    Null = 2,  // Infantry mobility, recon, electronic warfare
    Unaligned = 3,  // No faction
};

} // namespace kartgib
