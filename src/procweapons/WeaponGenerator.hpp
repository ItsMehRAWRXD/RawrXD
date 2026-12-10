// procweapons/WeaponGenerator.hpp
//
// Deterministic procedural weapon generation with a power budget.
//
// Generated does not mean random garbage. Candidates are assembled,
// scored against a power budget, and accepted, mutated or rejected until
// something legal and interesting comes out. Rarity changes behaviour,
// not merely damage.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <string>
#include <cstdint>
#include "core/kmath.hpp"
#include "procweapons/GeneratedWeapon.hpp"
#include "procweapons/WeaponPart.hpp"

namespace kartgib {

struct GeneratedWeapon;

class WeaponGenerator {
public:
    // Deterministic procedural weapon generation with a power budget.
    //
    // Generated does not mean random garbage. Candidates are assembled,
    // scored against a power budget, and accepted, mutated or rejected until
    // something legal and interesting comes out. Rarity changes behaviour,
    // not merely damage.

    GeneratedWeapon Generate(uint64_t seed);  // Generate a weapon from a seed
    GeneratedWeapon GenerateByFamily(uint64_t seed, const std::string& family);  // Generate a weapon restricted to a family (railgun, shotgun, ...)
    std::string Encode(const GeneratedWeapon& weapon);  // Encode the weapon's DNA
    GeneratedWeapon Decode(const std::string& dna);  // Decode a weapon from its DNA
};

} // namespace kartgib
