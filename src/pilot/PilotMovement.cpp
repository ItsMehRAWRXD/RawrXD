// pilot/PilotMovement.cpp
//
// GENERATED SCAFFOLD. Bodies marked
// TODO(impl) are placeholders and must be implemented.

#include "pilot/PilotMovement.hpp"

namespace kartgib {

void PilotMovement::Update(PilotState& state, const PilotInput& input, float delta) {
    // TODO(impl): Update
    (void)0;
}

bool PilotMovement::TryJump(PilotState& state) {
    // TODO(impl): TryJump
    return false;
}

bool PilotMovement::TryDoubleJump(PilotState& state) {
    // TODO(impl): TryDoubleJump
    return false;
}

bool PilotMovement::TrySlide(PilotState& state) {
    // TODO(impl): TrySlide
    return false;
}

bool PilotMovement::TrySlideJump(PilotState& state) {
    // TODO(impl): TrySlideJump
    return false;
}

bool PilotMovement::TryWallRun(PilotState& state) {
    // TODO(impl): TryWallRun
    return false;
}

bool PilotMovement::TryWallKick(PilotState& state) {
    // TODO(impl): TryWallKick
    return false;
}

bool PilotMovement::TryMantle(PilotState& state) {
    // TODO(impl): TryMantle
    return false;
}

void PilotMovement::ApplyAirStrafe(PilotState& state, float yaw) {
    // TODO(impl): ApplyAirStrafe
    (void)0;
}

void PilotMovement::Eject(PilotState& state, const Vec3& kart_velocity, const Vec3& kart_up, const Vec3& aim) {
    // TODO(impl): Eject
    (void)0;
}

bool PilotMovement::RegisterLanding(PilotState& state, float vertical_speed) {
    // TODO(impl): RegisterLanding
    return false;
}

} // namespace kartgib
