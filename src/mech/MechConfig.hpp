// mech/MechConfig.hpp
//
// Configuration for a procedurally generated mech.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <string>
#include <cstdint>

namespace kartgib {

class MechConfig {
public:
    // Configuration for a procedurally generated mech.

    std::string name = "KG-M";  // Generated designation
    uint32_t locomotion = 0;  // Locomotion archetype index
    float armor = 100.0f;  // Armour pool
    float speed = 8.0f;  // Base move speed (m/s)
    float jump_impulse = 0.0f;  // Jump jet impulse
    uint32_t left_weapon = 0;  // Left weapon seed
    uint32_t right_weapon = 0;  // Right weapon seed
    uint32_t shoulder_system = 0;  // Shoulder module seed
    uint32_t hackup_module = 0;  // Installed hackup seed
    uint32_t mobility_module = 0;  // Mobility module seed
};

} // namespace kartgib
