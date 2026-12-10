// pilot/PilotInput.hpp
//
// Input for the on-foot pilot.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

namespace kartgib {

class PilotInput {
public:
    // Input for the on-foot pilot.

    float move_x = 0.0f;  // Strafe axis
    float move_y = 0.0f;  // Forward axis
    bool jump = false;  // Jump pressed
    bool double_jump = false;  // Double jump pressed
    bool slide = false;  // Slide pressed
    bool sprint = false;  // Sprint held
    bool wall_kick = false;  // Wall kick pressed
    bool mantle = false;  // Mantle pressed
    float yaw = 0.0f;  // Look yaw in radians
};

} // namespace kartgib
