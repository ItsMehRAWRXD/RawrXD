#include "core/kmath.hpp"
#include "gameplay/kart_physics.h"
#include "core/log.h"

namespace kartgib {

KartPhysics::KartPhysics(const KartPhysicsConfig& config) : config_(config) {}

// ============================================================================
// Main Simulation Step
// ============================================================================

void KartPhysics::Step(KartPhysicsState& state, const KartState::InputState& input, 
                       float dt, const TrackQuerySystem& track_query) {
    // Clamp dt
    dt = std::min(dt, 1.0f / 60.0f * 4.0f); // Max 4 substeps worth

    // Smooth input
    const float input_smoothing = 15.0f;
    state.smoothed_throttle = Damp(state.smoothed_throttle, input.throttle, input_smoothing, dt);
    state.smoothed_steer = Damp(state.smoothed_steer, input.steer, input_smoothing, dt);
    state.drift_held = input.drift;
    state.boost_pressed = input.boost;
    state.jump_pressed = input.jump;

    // Ground detection
    state.was_grounded = state.ground.grounded;
    state.ground = DetectGround(state.position, state.rotation, track_query,
                                state.ground_segment_hint);
    if (state.ground.segment_id != UINT32_MAX) {
        state.ground_segment_hint = state.ground.segment_id;
    }

    if (state.ground.grounded) {
        state.time_since_grounded = 0.0f;
    } else {
        state.time_since_grounded += dt;
    }

    // Update systems
    UpdateDrift(state, input, dt);
    UpdateBoost(state, input, dt);
    UpdateJump(state, input, dt);

    // Physics forces
    ApplyEngineForce(state, dt);
    ApplySteering(state, dt);
    ApplyDragAndGravity(state, dt);
    ApplyDriftPhysics(state, dt);

    // Integration
    Integrate(state, dt);

    // Snap to ground if very close
    if (state.ground.grounded) {
        SnapToGround(state, state.ground);
    }

    // Soft wall at the road edge.
    //
    // There is no wall geometry yet, so without this a kart that wobbles
    // off the tarmac simply falls and is killed. The constraint is expressed
    // in the track frame: the kart is pushed back onto the road and its
    // outward velocity is cancelled.
    ApplyRoadEdgeConstraint(state, track_query);

    // Hard speed cap.
    //
    // The engine force is the only place that clamps speed, and it is
    // skipped while airborne, so a kart launched off a ramp can exceed the
    // limit and never come back down to it. The cap belongs to the vehicle,
    // not to the engine.
    {
        float limit = config_.max_speed;
        if (state.boosting || state.mini_turbo_timer > 0.0f) {
            limit *= state.boost_multiplier;
        }
        const float speed = state.speed();
        if (speed > limit && speed > EPSILON) {
            state.velocity = state.velocity * (limit / speed);
        }
    }

    // Update track position
    // (Handled by caller via UpdateTrackPosition)
}

void KartPhysics::ApplyRoadEdgeConstraint(KartPhysicsState& state,
                                          const TrackQuerySystem& track_query) const {
    if (!track_query.graph) return;

    // Use the grounded segment when there is one, otherwise fall back to the
    // segment the kart was last on. A kart that is momentarily airborne over
    // a crest still needs the road edge to keep it on the circuit.
    uint32_t segment_id = state.ground.segment_id;
    if (segment_id == UINT32_MAX) segment_id = state.ground_segment_hint;
    if (segment_id == UINT32_MAX) return;
    if (segment_id >= track_query.graph->segments.size()) return;

    const auto& seg = track_query.graph->segments[segment_id];

    // Where is the kart across the road, relative to the segment's node?
    //
    // The origin must be the node position, not the bounding-box centre: for
    // a diagonal segment the AABB centre is nowhere near the road surface,
    // and measuring "across the road" from there puts the wall in the wrong
    // place and lets the kart fall off the side.
    const Vec3 offset = state.position - seg.node_position;
    const float across = Dot(offset, seg.right);
    const float limit = seg.half_width - config_.width * 0.5f;

    if (limit <= 0.0f) return;
    if (std::abs(across) <= limit) return;

    const float side = (across >= 0.0f) ? 1.0f : -1.0f;
    const float overshoot = std::abs(across) - limit;

    // Push back onto the road.
    state.position -= seg.right * (side * overshoot);

    // Cancel the outward velocity component so the kart scrapes the edge
    // rather than being launched off it.
    const float outward = Dot(state.velocity, seg.right) * side;
    if (outward > 0.0f) {
        state.velocity -= seg.right * (side * outward);
    }
}

// ============================================================================
// Ground Detection
// ============================================================================

GroundInfo KartPhysics::DetectGround(const Vec3& position, const Quat& rotation,
                                      const TrackQuerySystem& track_query,
                                      uint32_t hint_segment) const {
    GroundInfo info;
    if (!track_query.graph) return info;

    // Which segment is the kart standing on?
    //
    // This is resolved in the track frame rather than by a raycast against
    // the segment bounds. The bounds are axis-aligned boxes, so a raycast can
    // hit a neighbouring diagonal segment's box and report the kart as
    // airborne while it is in fact on the tarmac.
    const uint32_t segment_id =
        track_query.graph->FindSegmentUnder(position, hint_segment);
    if (segment_id == UINT32_MAX) return info;

    const auto& seg = track_query.graph->segments[segment_id];

    // The road climbs and falls, so the drivable height is interpolated
    // between the segment's two nodes. A constant per-segment height puts a
    // kart metres below the surface on any ramp, and it stops being grounded.
    const float surface_y = track_query.graph->GetSurfaceHeight(segment_id, position);
    const float height_above = position.y - surface_y;

    if (height_above > config_.ground_clearance + 1.0f || height_above < -2.0f) {
        return info;   // too high above the road, or well below it
    }

    info.grounded = true;
    info.point = Vec3(position.x, surface_y, position.z);
    info.normal = Vec3(0.0f, 1.0f, 0.0f);
    info.distance = height_above;
    info.segment_id = segment_id;
    info.surface_flags = seg.flags;

    // Surface grip based on flags
    if (HasFlag(seg.flags, TrackSegmentFlags::BoostPad)) info.surface_grip = 1.2f;
    else if (HasFlag(seg.flags, TrackSegmentFlags::Shortcut)) info.surface_grip = 0.9f;
    else if (HasFlag(seg.flags, TrackSegmentFlags::Hazardous)) info.surface_grip = 0.5f;

    return info;
}

// ============================================================================
// Drift System
// ============================================================================

void KartPhysics::UpdateDrift(KartPhysicsState& state, const KartState::InputState& input, float dt) {
    float steer_input = state.smoothed_steer;
    float forward_speed = state.forward_speed();
    
    // Check drift conditions
    bool can_drift = state.ground.grounded && 
                     forward_speed > config_.min_drift_speed &&
                     std::abs(steer_input) > config_.drift_trigger_angle &&
                     state.drift_held;

    if (can_drift && !state.drifting) {
        // Start drift
        StartDrift(state, steer_input > 0 ? 1.0f : -1.0f);
    } else if (!can_drift && state.drifting) {
        // End drift
        EndDrift(state, state.drift_charge > config_.mini_turbos[0].charge_required);
    }

    if (state.drifting) {
        // Charge drift
        float charge_rate = config_.drift_charge_rate * std::abs(steer_input);
        state.drift_charge = std::min(1.0f, state.drift_charge + charge_rate * dt);
        
        // Accumulate drift yaw for mini-turbo direction
        state.drift_yaw += steer_input * config_.drift_steer_multiplier * dt;
    } else {
        // Decay charge
        state.drift_charge = std::max(0.0f, state.drift_charge - config_.drift_charge_decay * dt);
        state.drift_yaw = Damp(state.drift_yaw, 0.0f, 5.0f, dt);
    }

    // Update drift tier
    if (state.drift_charge >= config_.mini_turbos[2].charge_required) state.drift_tier = 3;
    else if (state.drift_charge >= config_.mini_turbos[1].charge_required) state.drift_tier = 2;
    else if (state.drift_charge >= config_.mini_turbos[0].charge_required) state.drift_tier = 1;
    else state.drift_tier = 0;

    // Mini-turbo timer
    if (state.mini_turbo_timer > 0.0f) {
        state.mini_turbo_timer -= dt;
        if (state.mini_turbo_timer <= 0.0f) {
            state.mini_turbo_power = 0.0f;
        }
    }
}

void KartPhysics::StartDrift(KartPhysicsState& state, float steer_direction) {
    state.drifting = true;
    state.drift_charge = 0.0f;
    state.drift_yaw = 0.0f;
    state.drift_velocity = Vec3(0, 0, 0);
    state.drift_tier = 0;
    
    // Initial lateral velocity kick
    Vec3 right = state.right();
    state.drift_velocity = right * steer_direction * state.forward_speed() * 0.3f;
}

void KartPhysics::EndDrift(KartPhysicsState& state, bool apply_mini_turbo) {
    state.drifting = false;
    
    if (apply_mini_turbo && state.drift_tier > 0) {
        ApplyMiniTurbo(state, state.drift_tier);
    }
    
    state.drift_charge = 0.0f;
    state.drift_velocity = Vec3(0, 0, 0);
}

void KartPhysics::ApplyMiniTurbo(KartPhysicsState& state, uint8_t tier) {
    if (tier == 0 || tier > 3) return;
    
    const auto& turbo = config_.mini_turbos[tier - 1];
    state.mini_turbo_timer = turbo.boost_duration;
    state.mini_turbo_power = turbo.boost_power;
    state.boost_multiplier = turbo.boost_power;
    state.boost_timer = turbo.boost_duration;
    state.boosting = true;
    
    // Visual feedback would be triggered here
}

void KartPhysics::ApplyDriftPhysics(KartPhysicsState& state, float dt) {
    if (!state.drifting && state.mini_turbo_timer <= 0.0f) return;
    
    float forward_spd = state.forward_speed();
    if (forward_spd < 1.0f) return;

    Vec3 forward = state.forward();
    Vec3 right = state.right();

    if (state.drifting) {
        // Drift creates lateral velocity
        float drift_strength = state.drift_charge * config_.drift_steer_multiplier;
        float target_lateral = forward_spd * std::sin(state.drift_yaw) * drift_strength;
        
        // Smooth toward target lateral velocity
        float current_lateral = state.lateral_speed();
        float lateral_accel = (target_lateral - current_lateral) * 8.0f;
        state.velocity += right * lateral_accel * dt;

        // Extra drag while drifting
        float drift_drag = config_.drift_drag * state.drift_charge;
        state.velocity -= forward * forward_spd * drift_drag * dt;
        
        // Drift rotation (yaw)
        float yaw_rate = state.drift_yaw * 3.0f;
        state.angular_velocity.y = yaw_rate;
    }

    // Mini-turbo boost
    if (state.mini_turbo_timer > 0.0f) {
        float boost_factor = 1.0f + (state.mini_turbo_power - 1.0f) * 
                            (state.mini_turbo_timer / config_.mini_turbos[state.drift_tier - 1].boost_duration);
        state.velocity += forward * forward_spd * (boost_factor - 1.0f) * 0.5f * dt;
    }
}

// ============================================================================
// Boost System
// ============================================================================

void KartPhysics::UpdateBoost(KartPhysicsState& state, const KartState::InputState& input, float dt) {
    // Regenerate boost meter
    if (state.boost_meter < 1.0f && !state.boosting) {
        state.boost_meter = std::min(1.0f, state.boost_meter + config_.boost_regen_rate * dt);
    }

    // Active boost timer
    if (state.boosting) {
        state.boost_timer -= dt;
        if (state.boost_timer <= 0.0f) {
            state.boosting = false;
            state.boost_multiplier = 1.0f;
        }
    }

    // Manual boost activation (if we have meter and press boost)
    if (state.boost_pressed && state.boost_meter > 0.2f && !state.boosting && state.ground.grounded) {
        ActivateBoost(state, 1.4f, 1.5f);
        state.boost_meter = 0.0f;
    }
}

void KartPhysics::ActivateBoost(KartPhysicsState& state, float power, float duration) {
    state.boosting = true;
    state.boost_timer = duration;
    state.boost_multiplier = power;
    state.mini_turbo_timer = duration;
    state.mini_turbo_power = power;
}

void KartPhysics::ApplyBoostPad(KartPhysicsState& state) {
    ActivateBoost(state, config_.boost_pad_power, config_.boost_pad_duration);
    state.boost_meter = 1.0f; // Refill meter too
}

void KartPhysics::ApplyEngineForce(KartPhysicsState& state, float dt) {
    if (!state.ground.grounded) return;

    float throttle = state.smoothed_throttle;
    float forward_spd = state.forward_speed();
    float max_spd = config_.max_speed;
    
    // Apply boost multiplier
    if (state.boosting || state.mini_turbo_timer > 0.0f) {
        max_spd *= state.boost_multiplier;
    }

    if (throttle > 0.0f) {
        // Acceleration curve: stronger at low speed, tapers off.
        float speed_ratio = forward_spd / max_spd;
        float accel_mult = 1.0f - speed_ratio * 0.7f; // 30% accel at top speed
        accel_mult = std::max(0.1f, accel_mult);
        
        float force = throttle * config_.acceleration * accel_mult * config_.mass;
        state.velocity += state.forward() * force * dt / config_.mass;
    } else if (throttle < 0.0f) {
        // Braking / reverse
        if (forward_spd > 1.0f) {
            float brake_force = -throttle * config_.brake_force * config_.mass;
            state.velocity -= state.forward() * brake_force * dt / config_.mass;
        } else {
            // Reverse
            float reverse_force = -throttle * config_.acceleration * 0.5f * config_.mass;
            float max_rev = config_.reverse_speed;
            if (forward_spd > -max_rev) {
                state.velocity -= state.forward() * reverse_force * dt / config_.mass;
            }
        }
    }

    // Hard speed cap. The drag model alone settles at a terminal velocity well
    // above the designed top speed, and a kart that can reach 150 m/s cannot
    // be driven on a 12-metre-wide track.
    const float speed = state.speed();
    if (speed > max_spd && speed > EPSILON) {
        state.velocity = state.velocity * (max_spd / speed);
    }
}

void KartPhysics::ApplySteering(KartPhysicsState& state, float dt) {
    if (!state.ground.grounded) {
        // Air control
        if (std::abs(state.smoothed_steer) > 0.01f) {
            float yaw = state.smoothed_steer * config_.max_steer_angle * config_.air_control;
            state.angular_velocity.y = yaw * 5.0f; // Quick response in air
        }
        return;
    }

    float forward_spd = state.forward_speed();
    if (forward_spd < 0.5f) return; // No steering when nearly stopped

    float steer_angle = CalculateSteerAngle(state.smoothed_steer, forward_spd);
    
    // Drift steering override
    if (state.drifting) {
        steer_angle *= config_.drift_steer_multiplier;
    }

    // Apply yaw rotation
    float target_yaw_rate = steer_angle * forward_spd / config_.wheel_base;
    state.angular_velocity.y = Damp(state.angular_velocity.y, target_yaw_rate, 8.0f, dt);

    // Counter-steer assist when drifting
    if (state.drifting) {
        float counter_steer = -state.drift_yaw * 2.0f;
        state.angular_velocity.y += counter_steer * dt;
    }
}

float KartPhysics::CalculateSteerAngle(float input, float speed) const {
    float base_angle = input * config_.max_steer_angle;
    
    // Reduce steering at high speed
    float speed_ratio = speed / config_.max_speed;
    float high_speed_mult = Lerp(1.0f, config_.high_speed_steer_mult, speed_ratio);
    
    return base_angle * high_speed_mult;
}

void KartPhysics::ApplyDragAndGravity(KartPhysicsState& state, float dt) {
    // Gravity
    state.velocity.y -= config_.gravity * config_.gravity_multiplier * dt;

    // Air drag (always applied)
    float speed = state.speed();
    if (speed > 0.01f) {
        Vec3 drag_dir = -Normalize(state.velocity);
        float drag_force = config_.drag_coefficient * speed * speed;
        state.velocity += drag_dir * drag_force * dt / config_.mass;
    }

    // Downforce (increases grip at speed)
    if (state.ground.grounded) {
        const float forward_spd = state.forward_speed();
        const float downforce = config_.downforce_coefficient * forward_spd * forward_spd * 0.01f;
        state.velocity.y -= downforce * dt; // Push into ground
    }

    // Ground friction (when not drifting)
    if (state.ground.grounded && !state.drifting) {
        float lateral = state.lateral_speed();
        if (std::abs(lateral) > 0.1f) {
            float friction = GetGripMultiplier(state.ground) * 15.0f;
            Vec3 right = state.right();
            float friction_force = -std::copysign(std::min(std::abs(lateral) * friction, std::abs(lateral) / dt), lateral);
            state.velocity += right * friction_force * dt;
        }
    }
}

float KartPhysics::GetGripMultiplier(const GroundInfo& ground) const {
    return ground.surface_grip;
}

void KartPhysics::Integrate(KartPhysicsState& state, float dt) {
    // Position integration
    state.position += state.velocity * dt;

    // Rotation integration: apply the angular velocity as a rotation about
    // its own axis, then renormalize to counter drift.
    if (Length(state.angular_velocity) > 0.001f) {
        Vec3 axis = state.angular_velocity;
        const float angle = Length(axis) * dt;
        if (angle > 0.0001f) {
            axis = axis * (1.0f / Length(axis));
            state.rotation = Normalize(AngleAxis(angle, axis) * state.rotation);
        }
    }
}

void KartPhysics::SnapToGround(KartPhysicsState& state, const GroundInfo& ground) {
    if (!ground.grounded) return;

    // The kart rides at ground_clearance above the road surface.
    //
    // The position is corrected unconditionally when the kart is below the
    // surface. A kart that dips slightly under the tarmac and is not pushed
    // back up is no longer "grounded", loses the road-edge constraint, and
    // then falls forever.
    const float target_y = ground.point.y + config_.ground_clearance;

    if (state.position.y < target_y) {
        state.position.y = target_y;
        if (state.velocity.y < 0.0f) state.velocity.y = 0.0f;
    }
}

// ============================================================================
// Jump System
// ============================================================================

void KartPhysics::UpdateJump(KartPhysicsState& state, const KartState::InputState& input, float dt) {
    if (state.jump_cooldown_timer > 0.0f) {
        state.jump_cooldown_timer -= dt;
    }

    if (state.jump_pressed && state.jump_cooldown_timer <= 0.0f && state.ground.grounded) {
        TryJump(state);
    }
}

void KartPhysics::TryJump(KartPhysicsState& state) {
    state.velocity.y = config_.jump_impulse;
    state.jump_cooldown_timer = config_.jump_cooldown;
    state.ground.grounded = false;
    state.time_since_grounded = 0.0f;
}

// ============================================================================
// Collision Response
// ============================================================================

void KartPhysics::ResolveKartCollision(KartPhysicsState& a, KartPhysicsState& b) {
    Vec3 delta = a.position - b.position;
    float dist = Length(delta);
    float min_dist = 2.0f; // Combined radius

    if (dist < min_dist && dist > 0.001f) {
        Vec3 normal = delta / dist;
        float penetration = min_dist - dist;

        // Separate positions
        a.position += normal * penetration * 0.5f;
        b.position -= normal * penetration * 0.5f;

        // Relative velocity
        Vec3 rel_vel = a.velocity - b.velocity;
        float vel_along_normal = Dot(rel_vel, normal);

        if (vel_along_normal > 0) return; // Already separating

        // Impulse
        float restitution = 0.3f;
        float j = -(1.0f + restitution) * vel_along_normal;
        j /= (1.0f / config_.mass) + (1.0f / config_.mass); // Equal mass
        j = std::min(j, config_.bump_force);

        Vec3 impulse = normal * j;
        a.velocity += impulse / config_.mass;
        b.velocity -= impulse / config_.mass;

        a.last_collision_normal = normal;
        b.last_collision_normal = -normal;
        a.last_collision_time = 0.0f;
        b.last_collision_time = 0.0f;
    }
}

void KartPhysics::ResolveWallCollision(KartPhysicsState& state, const Vec3& normal, float penetration) {
    // Push out of wall
    state.position += normal * penetration;

    // Reflect velocity
    float vel_along_normal = Dot(state.velocity, normal);
    if (vel_along_normal < 0) {
        state.velocity -= normal * vel_along_normal * (1.0f + config_.wall_bump_dampening);
    }

    state.last_collision_normal = normal;
    state.last_collision_time = 0.0f;
}

// ============================================================================
// Track Position Update
// ============================================================================

void KartPhysics::UpdateTrackPosition(KartPhysicsState& state, KartState& kart_state,
                                       const TrackQuerySystem& track_query, float dt) {
    if (!track_query.graph) return;
    const auto& segments = track_query.graph->segments;

    uint32_t current_seg = kart_state.current_segment;
    if (current_seg == UINT32_MAX || current_seg >= segments.size()) {
        current_seg = track_query.graph->FindSegmentAt(state.position);
        kart_state.current_segment = current_seg;
        if (current_seg == UINT32_MAX) return;
    }

    // Progress is derived from where the kart actually is, not integrated
    // from forward speed.
    //
    // Integrating progress means a kart that slides, spins or leaves the
    // road stops advancing -- and since the ground and wall queries use the
    // current segment as their search hint, a stale segment means the kart
    // can never find the road again and falls for good.
    auto progress_of = [&](uint32_t seg_id) {
        const auto& seg = segments[seg_id];
        const float length = (seg.segment_length > 0.0f) ? seg.segment_length : 20.0f;
        const Vec3 offset = state.position - seg.node_position;
        return Dot(offset, seg.forward) / length;
    };

    float progress = progress_of(current_seg);

    // Advance while the kart has moved past the end of this segment.
    for (int guard = 0; guard < 4; ++guard) {
        if (progress >= 1.0f) {
            const auto& seg = segments[current_seg];
            if (seg.next_count == 0) break;
            current_seg = seg.next_segments[0];
            kart_state.current_segment = current_seg;
            progress = progress_of(current_seg);
            continue;
        }
        if (progress < 0.0f) {
            const auto& seg = segments[current_seg];
            if (seg.prev_count == 0) break;
            current_seg = seg.prev_segments[0];
            kart_state.current_segment = current_seg;
            progress = progress_of(current_seg);
            continue;
        }
        break;
    }

    kart_state.segment_progress = Clamp(progress, 0.0f, 1.0f);
    (void)dt;

    // Update lap progress
    kart_state.lap_progress = track_query.graph->GetLapProgress(
        kart_state.current_segment, kart_state.segment_progress);

    // Check checkpoint
    //
    // The latch is cleared as soon as the kart leaves the checkpoint
    // segment, so crossing the line again on the next lap registers. Without
    // this the line can only ever be counted once.
    if (kart_state.last_checkpoint != UINT32_MAX &&
        kart_state.current_segment != kart_state.last_checkpoint) {
        kart_state.last_checkpoint = UINT32_MAX;
    }

    if (HasFlag(segments[current_seg].flags, TrackSegmentFlags::Checkpoint) || 
        HasFlag(segments[current_seg].flags, TrackSegmentFlags::StartFinish)) {
        if (current_seg != kart_state.last_checkpoint) {
            // Check if we're crossing in the right direction
            Vec3 cp_forward = segments[current_seg].racing_line_points.size() > 1 ?
                SafeNormalize(segments[current_seg].racing_line_points[1] -
                               segments[current_seg].racing_line_points[0]) :
                state.forward();
            
            if (Dot(state.forward(), cp_forward) > 0.0f) {
                kart_state.last_checkpoint = current_seg;
                
                if (HasFlag(segments[current_seg].flags, TrackSegmentFlags::StartFinish)) {
                    kart_state.current_lap++;
                }
            }
        }
    }
}

// ============================================================================
// Physics Query Helpers
// ============================================================================

namespace kart_physics {

Vec3 PredictPosition(const KartPhysicsState& state, float time) {
    return state.position + state.velocity * time;
}

bool CanMakeCorner(const KartPhysicsState& state, float corner_radius, float friction) {
    float max_speed = std::sqrt(corner_radius * friction * 9.81f);
    return state.forward_speed() <= max_speed * 1.1f; // 10% margin
}

float CalculateCornerSpeed(float radius, float friction, float downforce) {
    float effective_g = 9.81f + downforce;
    return std::sqrt(radius * friction * effective_g);
}

float EstimateDriftEntryDistance(const KartPhysicsState& state, float corner_radius) {
    // Distance needed to initiate drift before corner
    float drift_init_time = 0.3f; // Time to build drift angle
    return state.forward_speed() * drift_init_time + corner_radius * 0.5f;
}

bool ShouldUseBoost(const KartPhysicsState& state, float distance_to_feature) {
    // Use boost if we have it and feature is a straight or boost pad
    float boost_time = distance_to_feature / (state.forward_speed() * 1.5f);
    return state.boost_meter > 0.5f && boost_time < 3.0f;
}

} // namespace kart_physics

} // namespace kartgib