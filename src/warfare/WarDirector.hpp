// warfare/WarDirector.hpp
//
// Runs the persistent conflict: territory, fronts, logistics, convoys and
// generated operations.
//
// The front is derived continuously from captured infrastructure and player
// presence, never from a static frontline.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <vector>
#include <string>
#include <map>
#include <cstdint>
#include "core/kmath.hpp"
#include "warfare/Faction.hpp"
#include "warfare/TerritoryNode.hpp"

namespace kartgib {

class WarDirector {
public:
    // Runs the persistent conflict: territory, fronts, logistics, convoys and
    // generated operations.
    //
    // The front is derived continuously from captured infrastructure and player
    // presence, never from a static frontline.

    std::vector<TerritoryNode> nodes = {};  // Capturable locations
    std::vector<uint32_t> convoys = {};  // Active convoys

    void Update(float delta, const std::map<uint32_t, uint32_t>& presence);  // Advance capture, fronts and logistics
    std::vector<uint32_t> DeriveFront();  // Compute the current contested frontier
    std::string GenerateOperation(uint64_t seed);  // Generate an operation around the frontier
    uint32_t StartConvoy(Faction faction, const std::vector<uint32_t>& route);  // Start a convoy along a route
};

} // namespace kartgib
