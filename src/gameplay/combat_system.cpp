#include "core/kmath.hpp"
#include "gameplay/combat_system.h"
#include "core/log.h"
#include "gameplay/kart_physics.h"

#include <algorithm>
#include <random>

namespace kartgib {

CombatSystem::CombatSystem(const CombatConfig& config) : config_(config) {}

// ============================================================================
// Main Update
// ============================================================================

void CombatSystem::Update(float dt, const TrackQuerySystem& track_query,
                          std::vector<KartState>& karts) {
    // Update active shots (beam visuals)
    for (auto it = active_shots_.begin(); it != active_shots_.end();) {
        it->beam_timer -= dt;
        if (it->beam_timer <= 0.0f) {
            it = active_shots_.erase(it);
        } else {
            ++it;
        }
    }

    // Update gib effects
    UpdateGibEffects(dt);

    // Update kart combat state
    for (auto& kart : karts) {
        // Respawn timer
        if (!kart.combat.alive) {
            kart.combat.respawn_timer -= dt;
            if (kart.combat.respawn_timer <= 0.0f) {
                // Auto-respawn
                RespawnResult result = RequestRespawn(kart.entity_id, karts, track_query, true);
                ProcessRespawn(kart, result);
            }
        }

        // Invulnerability timer
        if (kart.combat.invulnerable) {
            kart.combat.invulnerable_timer -= dt;
            if (kart.combat.invulnerable_timer <= 0.0f) {
                kart.combat.invulnerable = false;
            }
        }

        // Fire cooldown
        if (kart.combat.fire_cooldown > 0.0f) {
            kart.combat.fire_cooldown -= dt;
        }
    }
}

// ============================================================================
// Firing
// ============================================================================

ShotResult CombatSystem::FireRailgun(uint32_t shooter_id, const Vec3& origin, 
                                                    const Vec3& direction, float timestamp,
                                                    const std::vector<KartState>& karts,
                                                    const TrackQuerySystem& track_query) {
    // Find shooter
    const KartState* shooter = nullptr;
    for (const auto& kart : karts) {
        if (kart.entity_id == shooter_id) {
            shooter = &kart;
            break;
        }
    }
    if (!shooter || !shooter->combat.alive) {
        return ShotResult{};
    }

    // Check cooldown
    if (shooter->combat.fire_cooldown > 0.0f) {
        return ShotResult{};
    }

    // Create shot
    RailgunShot shot;
    shot.shooter_id = shooter_id;
    shot.origin = origin;
    shot.direction = Normalize(direction);
    shot.timestamp = timestamp;
    shot.range = config_.railgun_range;
    shot.shot_id = GetNextShotId();

    // Trace shot
    ShotResult result = TraceShot(shot, karts, track_query);

    // Record shot
    ActiveShot active;
    active.shot = shot;
    active.result = result;
    active.beam_timer = config_.railgun_beam_duration;
    active_shots_.push_back(active);

    // Apply cooldown (to shooter's state - would need mutable reference)
    // Note: In practice, this would be applied via the kart's input handling

    // Trigger callbacks
    if (result.hit && on_kill_) {
        on_kill_(shooter_id, result.victim_id, result.hit_position);
    }

    // Spawn gib effect on hit
    if (result.hit) {
        GibEvent gib_event;
        gib_event.victim_id = result.victim_id;
        gib_event.killer_id = shooter_id;
        gib_event.position = result.hit_position;
        gib_event.shot_direction = shot.direction;
        gib_event.timestamp = timestamp;
        SpawnGibEffect(gib_event);
    }

    return result;
}

// ============================================================================
// Shot Tracing
// ============================================================================

ShotResult CombatSystem::TraceShot(const RailgunShot& shot, 
                                                  const std::vector<KartState>& karts,
                                                  const TrackQuerySystem& track_query) const {
    ShotResult best_result;
    best_result.distance = shot.range;

    Ray ray{shot.origin, shot.direction};

    // 1. Check kart hits first (closest kart)
    for (const auto& kart : karts) {
        if (!kart.combat.alive) continue;
        if (kart.entity_id == shot.shooter_id) continue;
        if (kart.combat.invulnerable) continue;

        // The hit distance is the ray's travel budget, so it must start at
        // the shot range. An uninitialised value here silently rejects every
        // hit that happens to be farther than stack garbage.
        float hit_dist = shot.range;
        Vec3 hit_pos, hit_normal;
        if (CheckKartHit(shot, kart, hit_dist, hit_pos, hit_normal)) {
            if (hit_dist < best_result.distance) {
                best_result.hit = true;
                best_result.victim_id = kart.entity_id;
                best_result.hit_position = hit_pos;
                best_result.hit_normal = hit_normal;
                best_result.distance = hit_dist;
                best_result.headshot = false; // TODO: Headshot detection
            }
        }
    }

    // 2. Check world geometry (if no kart hit, or kart is behind geometry)
    if (!best_result.hit) {
        TrackQuerySystem::RayHit world_hit = track_query.RaycastCombat(ray, shot.range);
        if (world_hit.hit) {
            best_result.hit = false; // Hit world, not a kart
            best_result.distance = world_hit.distance;
            best_result.hit_position = world_hit.position;
            best_result.hit_normal = world_hit.normal;
        }
    }

    return best_result;
}

bool CombatSystem::CheckKartHit(const RailgunShot& shot, const KartState& target,
                                float& out_distance, Vec3& out_hit_pos, Vec3& out_normal) const {
    // Capsule hitbox
    Vec3 center = target.position + Vec3(0, target.physics.height * 0.5f, 0);
    float radius = target.physics.width * 0.5f;
    float half_height = target.physics.height * 0.5f;

    Ray ray{shot.origin, shot.direction};

    // Ray vs capsule intersection
    // Capsule = cylinder + two hemispheres
    
    // Transform ray to capsule local space
    Quat inv_rot = Inverse(target.rotation);
    Vec3 local_origin = inv_rot * (ray.origin - center);
    Vec3 local_dir = inv_rot * ray.direction;

    // Check cylinder (Y-aligned in local space)
    // Project onto XZ plane
    Vec2 origin_xz(local_origin.x, local_origin.z);
    Vec2 dir_xz(local_dir.x, local_dir.z);
    float dir_xz_len = Length(dir_xz);
    
    if (dir_xz_len > 0.0001f) {
        dir_xz /= dir_xz_len;
        
        // Ray-cylinder intersection
        // (origin_xz + t * dir_xz)^2 = radius^2
        float a = Dot(dir_xz, dir_xz);
        float b = 2.0f * Dot(origin_xz, dir_xz);
        float c = Dot(origin_xz, origin_xz) - radius * radius;
        float disc = b * b - 4 * a * c;

        if (disc >= 0) {
            float sqrt_disc = std::sqrt(disc);
            float t1 = (-b - sqrt_disc) / (2 * a);
            float t2 = (-b + sqrt_disc) / (2 * a);

            // Check if hit point is within cylinder height
            for (float t : {t1, t2}) {
                if (t >= 0 && t < out_distance) {
                    float y = local_origin.y + local_dir.y * t;
                    if (y >= -half_height && y <= half_height) {
                        out_distance = t;
                        out_hit_pos = ray.At(t);
                        out_normal = inv_rot * Vec3(local_origin.x + local_dir.x * t, 0, local_origin.z + local_dir.z * t);
                        out_normal = Normalize(out_normal);
                        return true;
                    }
                }
            }
        }
    }

    // Check top/bottom hemispheres
    for (float cap_y : {half_height, -half_height}) {
        Vec3 cap_center(0, cap_y, 0);
        Vec3 oc = local_origin - cap_center;
        float a = Dot(local_dir, local_dir);
        float b = 2.0f * Dot(oc, local_dir);
        float c = Dot(oc, oc) - radius * radius;
        float disc = b * b - 4 * a * c;

        if (disc >= 0) {
            float sqrt_disc = std::sqrt(disc);
            float t = (-b - sqrt_disc) / (2 * a);
            if (t >= 0 && t < out_distance) {
                out_distance = t;
                out_hit_pos = ray.At(t);
                out_normal = inv_rot * (local_origin + local_dir * t - cap_center);
                out_normal = Normalize(out_normal);
                return true;
            }
        }
    }

    return false;
}

// ============================================================================
// Aim Assist
// ============================================================================

Vec3 CombatSystem::ApplyAimAssist(uint32_t shooter_id, const Vec3& raw_aim,
                                   const std::vector<KartState>& karts,
                                   const TrackQuerySystem& track_query) {
    if (!config_.aim_assist_enabled) return raw_aim;

    // Find shooter
    const KartState* shooter = nullptr;
    for (const auto& kart : karts) {
        if (kart.entity_id == shooter_id) {
            shooter = &kart;
            break;
        }
    }
    if (!shooter) return raw_aim;

    Vec3 aim_dir = Normalize(raw_aim);
    Vec3 best_target_dir;
    float best_angle = config_.aim_assist_max_angle;
    float best_dist = config_.aim_assist_falloff;

    // Find nearest target in aim cone
    for (const auto& kart : karts) {
        if (!kart.combat.alive) continue;
        if (kart.entity_id == shooter_id) continue;
        if (kart.combat.invulnerable) continue;

        Vec3 to_target = kart.position - shooter->position;
        float dist = Length(to_target);
        if (dist > config_.railgun_range) continue;

        Vec3 target_dir = to_target / dist;
        float angle = std::acos(std::clamp(Dot(aim_dir, target_dir), -1.0f, 1.0f));

        // Check line of sight
        if (angle < best_angle) {
            TrackQuerySystem::LOSResult los = track_query.CheckLineOfSight(
                shooter->position, kart.position, dist);
            if (!los.blocked) {
                // Score by angle and distance
                float score = angle * (1.0f + dist / config_.aim_assist_falloff);
                float best_score = best_angle * (1.0f + best_dist / config_.aim_assist_falloff);
                if (score < best_score) {
                    best_angle = angle;
                    best_dist = dist;
                    best_target_dir = target_dir;
                }
            }
        }
    }

    if (best_angle < config_.aim_assist_max_angle) {
        // Apply correction
        float t = config_.aim_assist_strength * (1.0f - best_angle / config_.aim_assist_max_angle);
        t *= 1.0f - best_dist / config_.aim_assist_falloff;
        t = std::clamp(t, 0.0f, 1.0f);
        
        Vec3 corrected = Normalize(Mix(aim_dir, best_target_dir, t));
        return corrected;
    }

    return raw_aim;
}

// ============================================================================
// Respawn System
// ============================================================================

RespawnResult CombatSystem::RequestRespawn(uint32_t kart_id,
                                                          const std::vector<KartState>& karts,
                                                          const TrackQuerySystem& track_query,
                                                          bool immediate) {
    RespawnResult result;

    // Find kart
    const KartState* kart = nullptr;
    for (const auto& k : karts) {
        if (k.entity_id == kart_id) {
            kart = &k;
            break;
        }
    }

    if (!kart || !track_query.graph) {
        // Fallback
        result.position = Vec3(0, 5, 0);
        result.rotation = IdentityQuat();
        result.velocity = Vec3(0, 0, 0);
        result.invulnerable = true;
        result.invulnerable_duration = config_.invulnerable_time;
        return result;
    }

    // Collect enemy IDs
    std::vector<uint32_t> enemy_ids;
    for (const auto& k : karts) {
        if (k.entity_id != kart_id && k.combat.alive) {
            enemy_ids.push_back(k.entity_id);
        }
    }

    // Find safe anchor
    result = FindSafeRespawn(kart_id, karts, track_query);

    // If immediate, skip timer
    if (immediate) {
        result.invulnerable_duration = config_.invulnerable_time;
    }

    return result;
}

RespawnResult CombatSystem::FindSafeRespawn(uint32_t kart_id,
                                                           const std::vector<KartState>& karts,
                                                           const TrackQuerySystem& track_query) const {
    RespawnResult result;

    const auto* graph = track_query.graph;
    if (!graph || graph->respawn_anchors.empty()) {
        result.position = Vec3(0, 5, 0);
        result.rotation = IdentityQuat();
        result.velocity = Vec3(0, 0, 0);
        result.invulnerable = true;
        result.invulnerable_duration = config_.invulnerable_time;
        return result;
    }

    // Find kart for position reference
    const KartState* kart = nullptr;
    for (const auto& k : karts) {
        if (k.entity_id == kart_id) { kart = &k; break; }
    }
    Vec3 ref_pos = kart ? kart->position : Vec3(0, 0, 0);

    // Collect enemy positions
    std::vector<Vec3> enemy_positions;
    for (const auto& k : karts) {
        if (k.entity_id != kart_id && k.combat.alive) {
            enemy_positions.push_back(k.position);
        }
    }

    // Score all anchors
    float best_score = -INF;
    const RespawnAnchor* best_anchor = nullptr;

    for (const auto& anchor : graph->respawn_anchors) {
        // Distance from reference (prefer forward progress)
        float dist = Distance(ref_pos, anchor.position);
        
        // Check safety: no enemy in line of sight
        bool safe = true;
        for (const Vec3& enemy_pos : enemy_positions) {
            if (track_query.HasLineOfSight(enemy_pos, anchor.position, 100.0f)) {
                safe = false;
                break;
            }
        }
        if (!safe) continue;

        // Check not in sniper straight kill zone
        if (anchor.track_segment != UINT32_MAX && anchor.track_segment < graph->segments.size()) {
            const auto& seg = graph->segments[anchor.track_segment];
            if (HasFlag(seg.flags, TrackSegmentFlags::SniperStraight)) {
                // Check if any enemy on that straight can see anchor
                // (Simplified - just penalize)
                dist += 50.0f;
            }
        }

        // Score: closer is better, forward progress is better, priority is better
        float progress_bonus = anchor.track_progress * 100.0f;
        float priority_bonus = (10 - anchor.priority) * 10.0f;
        float score = progress_bonus + priority_bonus - dist * 0.1f;

        if (score > best_score) {
            best_score = score;
            best_anchor = &anchor;
        }
    }

    // Fallback to any anchor if none safe
    if (!best_anchor && !graph->respawn_anchors.empty()) {
        best_anchor = &graph->respawn_anchors[0];
    }

    if (best_anchor) {
        result.anchor_id = best_anchor->id;
        result.segment_id = best_anchor->track_segment;
        result.position = best_anchor->position;
        result.rotation = best_anchor->rotation;
        result.velocity = best_anchor->spawn_velocity;
        if (Length(result.velocity) < 0.1f) {
            result.velocity = best_anchor->forward * config_.respawn_launch_speed;
        }
        result.invulnerable = true;
        result.invulnerable_duration = config_.invulnerable_time;
    } else {
        result.position = Vec3(0.0f, 5.0f, 0.0f);
        result.rotation = IdentityQuat();
        result.velocity = Vec3(0.0f, 0.0f, 0.0f);
        result.invulnerable = true;
        result.invulnerable_duration = config_.invulnerable_time;
    }

    return result;
}

void CombatSystem::ProcessRespawn(KartState& kart, const RespawnResult& result) {
    kart.position = result.position;
    kart.rotation = result.rotation;
    kart.velocity = result.velocity;
    kart.angular_velocity = Vec3(0.0f, 0.0f, 0.0f);
    kart.combat.alive = true;
    kart.combat.respawn_timer = 0.0f;
    kart.combat.invulnerable = result.invulnerable;
    kart.combat.invulnerable_timer = result.invulnerable_duration;
    kart.combat.epoch++; // Increment epoch for instant network sync
    kart.driving_state = KartState::DrivingState::Grounded;
    kart.drift = {};
    kart.boost = {};

    // The respawned kart must be told which segment it is on. Without this it
    // keeps the segment it died on, the ground test looks in the wrong place,
    // and the kart falls through the track and dies again immediately.
    if (result.segment_id != UINT32_MAX) {
        kart.current_segment = result.segment_id;
        kart.segment_progress = 0.0f;
        // Latch the checkpoint. A respawn onto the start/finish segment must
        // not count as crossing the line -- otherwise every death inflates
        // the lap counter.
        kart.last_checkpoint = result.segment_id;
    }

    if (on_respawn_) {
        on_respawn_(kart.entity_id, result);
    }
}

// ============================================================================
// Gib Effects
// ============================================================================

void CombatSystem::SpawnGibEffect(const GibEvent& event) {
    CreateGibDebris(event);

    // TODO: Trigger camera shake, sound, etc.
}

void CombatSystem::CreateGibDebris(const GibEvent& event) {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_real_distribution<float> dist(-1.0f, 1.0f);
    std::uniform_real_distribution<float> angle_dist(0, TAU);
    std::uniform_real_distribution<float> speed_dist(5.0f, 25.0f);

    for (uint32_t i = 0; i < config_.gib_particle_count; ++i) {
        GibEffect gib;
        gib.position = event.position;
        
        // Random direction biased along shot direction
        Vec3 rand_dir(dist(gen), dist(gen) * 0.5f + 0.5f, dist(gen));
        rand_dir = Normalize(rand_dir);
        
        // Mix with shot direction
        Vec3 dir = Normalize(rand_dir + event.shot_direction * 0.5f);
        gib.velocity = dir * speed_dist(gen);
        gib.velocity += event.shot_direction * config_.gib_force * 0.1f;
        
        gib.angular_vel = Vec3(dist(gen), dist(gen), dist(gen)) * 10.0f;
        gib.rotation = IdentityQuat();
        gib.lifetime = 2.0f + dist(gen) * 2.0f;
        gib.size = 0.15f + dist(gen) * 0.3f;
        gib.color = 0xFF3333 + (i * 0x111111); // Slight color variation
        gib.emissive = true;
        
        active_gibs_.push_back(gib);
    }
}

void CombatSystem::UpdateGibEffects(float dt) {
    for (auto& gib : active_gibs_) {
        gib.position += gib.velocity * dt;
        gib.velocity.y -= 9.81f * dt; // Gravity
        gib.velocity *= 0.98f; // Air drag
        gib.rotation = Normalize(AngleAxis(Length(gib.angular_vel) * dt, 
                            Normalize(gib.angular_vel)) * gib.rotation);
        gib.lifetime -= dt;
    }

    // Remove dead
    active_gibs_.erase(
        std::remove_if(active_gibs_.begin(), active_gibs_.end(),
            [](const GibEffect& g) { return g.lifetime <= 0.0f; }),
        active_gibs_.end()
    );
}

// ============================================================================
// AimController
// ============================================================================

void AimController::Update(float dt, float mouse_dx, float mouse_dy, bool relative) {
    if (relative) {
        yaw -= mouse_dx * sensitivity;
        pitch -= mouse_dy * sensitivity;
    } else {
        // Absolute positioning (touch/motion)
        yaw = mouse_dx;
        pitch = mouse_dy;
    }
    Clamp();
}

void AimController::UpdateFromStick(float dt, float stick_x, float stick_y) {
    const float stick_sensitivity = 3.0f; // rad/s at full tilt
    float deadzone = 0.15f;
    
    if (std::abs(stick_x) > deadzone) {
        yaw += stick_x * stick_sensitivity * dt;
    }
    if (std::abs(stick_y) > deadzone) {
        pitch -= stick_y * stick_sensitivity * dt; // Inverted Y typical
    }
    Clamp();
}

Vec3 AimController::GetWorldDirection(const Quat& kart_rotation) const {
    // Aim direction in kart local space
    Vec3 local_aim(
        std::sin(yaw) * std::cos(pitch),
        std::sin(pitch),
        std::cos(yaw) * std::cos(pitch)
    );
    return kart_rotation * local_aim;
}

void AimController::Clamp() {
    pitch = std::clamp(pitch, -max_pitch, max_pitch);
    yaw = std::clamp(yaw, -max_yaw, max_yaw);
}

} // namespace kartgib