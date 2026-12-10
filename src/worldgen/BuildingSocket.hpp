// worldgen/BuildingSocket.hpp
//
// Kinds of building the generator can place, each with a gameplay purpose.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <cstdint>

namespace kartgib {

enum class BuildingSocket : uint32_t {
    Garage = 0,  // Vehicle storage and repair
    Armory = 1,  // Weapon and hackup vendor
    HackDen = 2,  // Cyber terminal hub
    SniperTower = 3,  // Elevated sightline
    Warehouse = 4,  // Cover and loot
    Castle = 5,  // Multi-level traversal
    ServiceTunnel = 6,  // Underground foot route
    UndergroundStation = 7,  // Transit hub
    ParkingStructure = 8,  // Vertical vehicle access
    BridgeInterior = 9,  // Cover inside a bridge
    Bunker = 10,  // Hardened, contested
};

} // namespace kartgib
