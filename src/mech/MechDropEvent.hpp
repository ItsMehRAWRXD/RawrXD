// mech/MechDropEvent.hpp
//
// A mech drop in progress.
//
// A mech does not simply materialise. The beacon locks a landing vector,
// everyone nearby sees the incoming trajectory, and the pod itself is
// dangerous to stand under.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <cstdint>
#include "core/kmath.hpp"
#include "mech/MechConfig.hpp"

namespace kartgib {

class MechDropEvent {
public:
    // A mech drop in progress.
    //
    // A mech does not simply materialise. The beacon locks a landing vector,
    // everyone nearby sees the incoming trajectory, and the pod itself is
    // dangerous to stand under.

    Vec3 target_position = Vec3(0.0f, 0.0f, 0.0f);  // Where the pod will land
    MechConfig mech_config = MechConfig{};  // The mech being delivered
    float time_to_land = 8.0f;  // Seconds until impact
    uint32_t state = 0;  // 0 beacon, 1 inbound, 2 landed, 3 deployed
    uint32_t owner_id = 0;  // Player who called the drop
};

} // namespace kartgib
