// pilot/PilotMovement.hpp
//
// Momentum-preserving pilot traversal.
//
// The central rule: preserve velocity whenever the pilot executes a
// movement correctly. Sprint, slide, slide-jump, jump, double jump,
// wall run, wall kick, mantle, air strafe, bunny hop.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include "core/kmath.hpp"
#include "pilot/PilotState.hpp"
#include "pilot/PilotMoveConfig.hpp"

namespace kartgib {

struct PilotState;
struct PilotInput;
class Vec3;

class PilotMovement {
public:
    // Momentum-preserving pilot traversal.
    //
    // The central rule: preserve velocity whenever the pilot executes a
    // movement correctly. Sprint, slide, slide-jump, jump, double jump,
    // wall run, wall kick, mantle, air strafe, bunny hop.

    PilotMoveConfig config_ = PilotMoveConfig{};  // Tuning
    PilotState state_ = PilotState{};  // Authoritative state

    void Update(PilotState& state, const PilotInput& input, float delta);  // Advance the pilot by one tick
    bool TryJump(PilotState& state);  // Attempt a jump; consumes a jump charge
    bool TryDoubleJump(PilotState& state);  // Attempt a mid-air second jump
    bool TrySlide(PilotState& state);  // Attempt to slide
    bool TrySlideJump(PilotState& state);  // Attempt to slide-jump
    bool TryWallRun(PilotState& state);  // Attempt to latch onto a wall and run along it
    bool TryWallKick(PilotState& state);  // Attempt to kick off the wall being run
    bool TryMantle(PilotState& state);  // Attempt to mantle onto a ledge
    void ApplyAirStrafe(PilotState& state, float yaw);  // Apply an air strafe in the given yaw direction
    void Eject(PilotState& state, const Vec3& kart_velocity, const Vec3& kart_up, const Vec3& aim);  // Eject the pilot from a vehicle, carrying its momentum
    bool RegisterLanding(PilotState& state, float vertical_speed);  // Register a landing; true if the landing was perfect
};

} // namespace kartgib
