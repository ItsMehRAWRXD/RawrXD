// mech/MechDropManager.hpp
//
// Manages drop beacons, inbound pods, impacts and deployment.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <cstdint>
#include "core/kmath.hpp"
#include "mech/MechConfig.hpp"
#include "mech/MechDropEvent.hpp"

namespace kartgib {

class Vec3;

class MechDropManager {
public:
    // Manages drop beacons, inbound pods, impacts and deployment.

    uint32_t CallDrop(uint32_t owner_id, const Vec3& target, uint64_t seed);  // Call a mech drop; returns the event id
    void Update(float delta);  // Advance all drop events
    bool FindDropZone(const Vec3& candidate, Vec3& out);  // Validate a candidate drop zone: sky clearance, ground support, escape routes
};

} // namespace kartgib
