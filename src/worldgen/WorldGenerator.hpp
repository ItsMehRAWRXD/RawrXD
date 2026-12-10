// worldgen/WorldGenerator.hpp
//
// Generates the open world: terrain, road network, towns, race network,
// buildings and their interiors, businesses, the hackup network, loot and
// vehicle economies, and the player spawn/relevancy graph.
//
// The same seed always produces the same world.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <vector>
#include <string>
#include <cstdint>
#include "core/kmath.hpp"
#include "worldgen/GeneratedBuilding.hpp"
#include "worldgen/BuildingSocket.hpp"

namespace kartgib {

class Vec3;

class WorldGenerator {
public:
    // Generates the open world: terrain, road network, towns, race network,
    // buildings and their interiors, businesses, the hackup network, loot and
    // vehicle economies, and the player spawn/relevancy graph.
    //
    // The same seed always produces the same world.

    void Generate(uint64_t seed, const std::string& biome);  // Generate the world for a seed
    GeneratedBuilding PlaceBuilding(BuildingSocket socket, const Vec3& position);  // Place a building of a given kind
    std::vector<uint32_t> SelectCourse(const std::string& course_kind);  // Select a race course as a subset of the world's road graph
};

} // namespace kartgib
