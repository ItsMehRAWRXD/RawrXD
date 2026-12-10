// worldgen/GeneratedBuilding.hpp
//
// A placed building with the metadata the generator reasons about.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <cstdint>
#include "worldgen/BuildingSocket.hpp"
#include "core/kmath.hpp"

namespace kartgib {

class GeneratedBuilding {
public:
    // A placed building with the metadata the generator reasons about.

    BuildingSocket socket = BuildingSocket::Garage;  // Building kind
    Vec3 position = Vec3(0.0f, 0.0f, 0.0f);  // World position
    float rotation = 0.0f;  // Facing in radians
    float footprint = 20.0f;  // Footprint radius in metres
    float height = 8.0f;  // Height in metres
    bool has_vehicle_access = true;  // Vehicles can enter
    bool has_foot_access = true;  // Pilots can enter
    uint32_t loot_sockets = 0;  // Number of loot points
    uint32_t hackup_sockets = 0;  // Number of hackup points
    uint32_t vehicle_spawns = 0;  // Number of vehicle spawns
};

} // namespace kartgib
