// procweapons/LootEcosystem.hpp
//
// Assigns loot families to geography.
//
// Gothic districts favour railguns and curse-like drawbacks; industrial
// districts favour heavy vehicle weapons; cyber districts favour
// hackups; mountains favour precision; underground favours experimental
// and glitched equipment.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <string>
#include <cstdint>
#include "core/kmath.hpp"
#include "procweapons/GeneratedWeapon.hpp"

namespace kartgib {

class LootEcosystem {
public:
    // Assigns loot families to geography.
    //
    // Gothic districts favour railguns and curse-like drawbacks; industrial
    // districts favour heavy vehicle weapons; cyber districts favour
    // hackups; mountains favour precision; underground favours experimental
    // and glitched equipment.

    std::string FamilyForBiome(const std::string& biome);  // The dominant loot family for a biome
    GeneratedWeapon RollForLocation(uint64_t seed, const std::string& biome, float density);  // Roll a weapon appropriate to a location
};

} // namespace kartgib
