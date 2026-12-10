// cyber/CyberTarget.hpp
//
// Which fictional in-game system a cyber attack is aimed at.
//
// These are abstract game systems, never simulations of real
// vulnerabilities.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <cstdint>

namespace kartgib {

enum class CyberTarget : uint32_t {
    None = 0,  // No target
    Hud = 1,  // The player's HUD
    Radar = 2,  // The player's radar
    Comms = 3,  // The player's comms
    Inventory = 4,  // The player's inventory
    Tracking = 5,  // The player's tracking status
    Navigation = 6,  // Vehicle navigation
    BoostController = 7,  // Vehicle boost
    Targeting = 8,  // Vehicle targeting
    Doors = 9,  // Vehicle doors
    Countermeasures = 10,  // Vehicle countermeasures
    Optics = 11,  // Mech optics
    Weapons = 12,  // Mech weapons
    JumpJets = 13,  // Mech jump jets
    Cooling = 14,  // Mech cooling
    Power = 15,  // Building power
    Logistics = 16,  // Base logistics
    Communications = 17,  // Region communications
};

} // namespace kartgib
