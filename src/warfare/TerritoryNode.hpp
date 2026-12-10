// warfare/TerritoryNode.hpp
//
// A capturable location in the strategic topology.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <cstdint>
#include "core/kmath.hpp"
#include "warfare/Faction.hpp"

namespace kartgib {

class TerritoryNode {
public:
    // A capturable location in the strategic topology.

    uint32_t id = 0;  // Node identifier
    uint32_t kind = 0;  // What the node provides (power, mine, airfield, ...)
    Vec3 position = Vec3(0.0f, 0.0f, 0.0f);  // World position
    Faction owner = Faction::Unaligned;  // Current owner
    float capture_progress = 0.0f;  // Capture progress, 0 to 1
    bool contested = false;  // Whether players from both sides are present
};

} // namespace kartgib
