// pilot/PilotState.hpp
//
// The pilot's authoritative state while on foot.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include "core/kmath.hpp"

namespace kartgib {

class PilotState {
public:
    // The pilot's authoritative state while on foot.

    Vec3 position = Vec3(0.0f, 0.0f, 0.0f);  // World position
    Vec3 velocity = Vec3(0.0f, 0.0f, 0.0f);  // World velocity
    bool grounded = false;  // Whether the pilot is on a surface
    Vec3 ground_normal = Vec3(0.0f, 1.0f, 0.0f);  // Surface normal
    int jumps_used = 0;  // Jumps used in the current airtime
    float wall_run_timer = 0.0f;  // Remaining wall run time
    Vec3 wall_normal = Vec3(0.0f, 1.0f, 0.0f);  // Normal of the wall being run
    bool sliding = false;  // Whether the pilot is sliding
    bool mantling = false;  // Whether the pilot is mantling
    bool last_landing_was_perfect = false;  // Perfect landing flag for bunny hopping
    float energy = 100.0f;  // Traversal energy pool
};

} // namespace kartgib
