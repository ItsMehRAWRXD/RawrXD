#pragma once

#include "core/kmath.hpp"
#include "track/track_data.h"
#include <vector>

namespace kartgib {

// ============================================================================
// Kart Physics Configuration
//
// KartPhysicsConfig is defined once, in track/track_data.h, so that gameplay,
// combat and rendering all read the same authoritative numbers.
// ============================================================================

// ============================================================================
// Ground Detection Result
// ============================================================================
struct GroundInfo {
    bool grounded = false;
    Vec3 normal = Vec3(0, 1, 0);
    Vec3 point = Vec3(0, 0, 0);
    float distance = 0.0f;
    uint32_t segment_id = UINT32_MAX;
    float surface_grip = 1.0f;         // 0-1 friction multiplier
    TrackSegmentFlags surface_flags = TrackSegmentFlags::None;
};

// ============================================================================
// Physics State (per frame, derived from KartState)
// ============================================================================
struct KartPhysicsState {
    // Current state
    Vec3 position = Vec3(0, 0, 0);
    Vec3 velocity = Vec3(0, 0, 0);
    Vec3 angular_velocity = Vec3(0, 0, 0);
    Quat rotation = IdentityQuat();
    
    // Ground
    GroundInfo ground;
    bool was_grounded = false;
    float time_since_grounded = 0.0f;
    uint32_t ground_segment_hint = UINT32_MAX;  // Last segment the kart was on
    
    // Drift
    bool drifting = false;
    float drift_charge = 0.0f;         // 0-1
    float drift_yaw = 0.0f;            // Accumulated drift yaw
    Vec3 drift_velocity = Vec3(0, 0, 0); // Lateral velocity from drift
    uint8_t drift_tier = 0;
    float mini_turbo_timer = 0.0f;
    float mini_turbo_power = 0.0f;

    // Boost
    float boost_meter = 0.0f;          // 0-1
    bool boosting = false;
    float boost_timer = 0.0f;
    float boost_multiplier = 1.0f;

    // Jump
    float jump_cooldown_timer = 0.0f;
    bool jump_queued = false;

    // Input (smoothed)
    float smoothed_throttle = 0.0f;
    float smoothed_steer = 0.0f;
    bool drift_held = false;
    bool boost_pressed = false;
    bool jump_pressed = false;

    // Collision
    Vec3 last_collision_normal = Vec3(0, 0, 0);
    float last_collision_time = -1.0f;

    // Body
    float mass = 150.0f;

    // Derived
    Vec3 forward() const { return rotation * Vec3(0, 0, 1); }
    Vec3 right() const { return rotation * Vec3(1, 0, 0); }
    Vec3 up() const { return rotation * Vec3(0, 1, 0); }
    float speed() const { return Length(velocity); }
    float forward_speed() const { return Dot(velocity, forward()); }
    float lateral_speed() const { return Dot(velocity, right()); }
};

// ============================================================================
// Kart Physics System
// ============================================================================
class KartPhysics {
public:
    explicit KartPhysics(const KartPhysicsConfig& config = {});
    ~KartPhysics() = default;

    // Main simulation step
    void Step(KartPhysicsState& state, const KartState::InputState& input, 
              float dt, const TrackQuerySystem& track_query);

    // Ground detection
    GroundInfo DetectGround(const Vec3& position, const Quat& rotation,
                            const TrackQuerySystem& track_query,
                            uint32_t hint_segment) const;

    // Keeps the kart on the road by constraining it to the segment width.
    void ApplyRoadEdgeConstraint(KartPhysicsState& state,
                                  const TrackQuerySystem& track_query) const;

    // Drift logic
    void UpdateDrift(KartPhysicsState& state, const KartState::InputState& input, float dt);
    void StartDrift(KartPhysicsState& state, float steer_direction);
    void EndDrift(KartPhysicsState& state, bool apply_mini_turbo);
    void ApplyMiniTurbo(KartPhysicsState& state, uint8_t tier);

    // Boost logic
    void UpdateBoost(KartPhysicsState& state, const KartState::InputState& input, float dt);
    void ActivateBoost(KartPhysicsState& state, float power, float duration);
    void ApplyBoostPad(KartPhysicsState& state);

    // Jump logic
    void UpdateJump(KartPhysicsState& state, const KartState::InputState& input, float dt);
    void TryJump(KartPhysicsState& state);

    // Collision response
    void ResolveKartCollision(KartPhysicsState& a, KartPhysicsState& b);
    void ResolveWallCollision(KartPhysicsState& state, const Vec3& normal, float penetration);

    // Track interaction
    void UpdateTrackPosition(KartPhysicsState& state, KartState& kart_state,
                             const TrackQuerySystem& track_query, float dt);

    // Getters
    const KartPhysicsConfig& GetConfig() const { return config_; }

private:
    KartPhysicsConfig config_;

    // Helpers
    void ApplyEngineForce(KartPhysicsState& state, float dt);
    void ApplySteering(KartPhysicsState& state, float dt);
    void ApplyDragAndGravity(KartPhysicsState& state, float dt);
    void ApplyDriftPhysics(KartPhysicsState& state, float dt);
    void Integrate(KartPhysicsState& state, float dt);
    void SnapToGround(KartPhysicsState& state, const GroundInfo& ground);
    
    float CalculateSteerAngle(float input, float speed) const;
    float GetGripMultiplier(const GroundInfo& ground) const;
};

// ============================================================================
// Physics Query Helpers (for AI, gameplay code)
// ============================================================================
namespace kart_physics {

// Predict position after N seconds
Vec3 PredictPosition(const KartPhysicsState& state, float time);

// Check if kart can make a corner at current speed
bool CanMakeCorner(const KartPhysicsState& state, float corner_radius, float friction);

// Calculate optimal speed for a corner
float CalculateCornerSpeed(float radius, float friction, float downforce);

// Estimate drift entry point for a corner
float EstimateDriftEntryDistance(const KartPhysicsState& state, float corner_radius);

// Check if boost should be used
bool ShouldUseBoost(const KartPhysicsState& state, float distance_to_feature);

} // namespace kart_physics

} // namespace kartgib