// mech/MechFactory.hpp
//
// Deterministic procedural mech generation.
//
// MECH = chassis x locomotion x armour x reactor x left weapon x right
// weapon x shoulder system x hackup module x mobility module x drawback.
// The same seed always produces the same mech.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <string>
#include <cstdint>
#include "core/kmath.hpp"
#include "mech/MechConfig.hpp"

namespace kartgib {

struct MechConfig;

class MechFactory {
public:
    // Deterministic procedural mech generation.
    //
    // MECH = chassis x locomotion x armour x reactor x left weapon x right
    // weapon x shoulder system x hackup module x mobility module x drawback.
    // The same seed always produces the same mech.

    MechConfig Generate(uint64_t seed, const std::string& name);  // Generate a mech from a seed
    std::string Encode(const MechConfig& config);  // Encode a mech as a stable DNA string
    MechConfig Decode(const std::string& dna);  // Decode a mech from its DNA string
};

} // namespace kartgib
