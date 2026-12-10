// procweapons/GeneratedWeapon.hpp
//
// A procedurally generated weapon with a reproducible DNA.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <vector>
#include <string>
#include <cstdint>
#include "procweapons/WeaponPart.hpp"

namespace kartgib {

class GeneratedWeapon {
public:
    // A procedurally generated weapon with a reproducible DNA.

    std::string dna = "";  // Stable DNA string, e.g. KG-7F21-91AE-C044
    uint64_t seed = 0;  // Seed that produced this weapon
    std::vector<WeaponPart> parts = {};  // Assembled parts
    float total_power = 0.0f;  // Power budget consumed
    uint32_t rarity = 0;  // 0 common, 1 rare, 2 epic, 3 legendary, 4 corrupted, 5 glitched
};

} // namespace kartgib
