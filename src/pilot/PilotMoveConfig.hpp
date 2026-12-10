// pilot/PilotMoveConfig.hpp
//
// Tuning block for pilot traversal.
//
// There is deliberately no per-frame horizontal velocity cap. Acceleration
// and input contribution are capped; momentum that came from a vehicle, a
// ramp, an explosion or a movement chain is not.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

namespace kartgib {

class PilotMoveConfig {
public:
    // Tuning block for pilot traversal.
    //
    // There is deliberately no per-frame horizontal velocity cap. Acceleration
    // and input contribution are capped; momentum that came from a vehicle, a
    // ramp, an explosion or a movement chain is not.

    float run_speed = 9.0f;  // Walking speed (m/s)
    float sprint_speed = 13.0f;  // Sprint speed (m/s)
    float ground_accel = 55.0f;  // Ground acceleration (m/s^2)
    float air_accel = 18.0f;  // Air acceleration (m/s^2)
    float jump_speed = 7.5f;  // Jump impulse (m/s)
    float double_jump_speed = 7.0f;  // Double jump impulse (m/s)
    float wall_run_speed = 15.0f;  // Wall run target speed (m/s)
    float wall_gravity = 3.0f;  // Gravity scale while wall running
    float wall_kick_speed = 9.0f;  // Wall kick impulse (m/s)
    float slide_friction = 0.7f;  // Slide friction coefficient
    float max_carry_speed = 45.0f;  // Ceiling on carried momentum (m/s)
    float eject_carry = 0.75f;  // Fraction of kart speed kept on eject
    float eject_vertical = 0.35f;  // Vertical kick on eject
    float bhop_window = 0.2f;  // Seconds between jumps that keeps momentum
};

} // namespace kartgib
