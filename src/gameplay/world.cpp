#include "core/kmath.hpp"
#include "gameplay/world.h"
#include "track/track_builder.h"
#include "core/log.h"

#include <algorithm>

namespace kartgib {

GameWorld::GameWorld() 
    : kart_physics_(KartPhysicsConfig{})
    , combat_system_(CombatConfig{}) {
}

GameWorld::~GameWorld() {
    Shutdown();
}

bool GameWorld::Initialize(Renderer* renderer, InputSystem* input) {
    KG_INFO("Initializing GameWorld...");

    // Create combat circuit track
    TrackGraph track = preset_tracks::CreateCombatCircuit();
    LoadTrack(track);

    // Build the track geometry and hand it to the renderer. A null renderer
    // means a headless run (certification / simulation), which is a supported
    // mode and not a degraded one.
    if (renderer) {
        BuildTrackMeshes(renderer);
        track_renderer_ = std::make_unique<TrackRenderer>(renderer);
        track_renderer_->BuildFromTrackGraph(*track_);

        // The kart body: one mesh, many instances.
        kart_material_ = renderer->CreateMaterial(Material{
            Vec4(1.0f, 1.0f, 1.0f, 1.0f), 0.15f, 0.4f, 0.0f, UINT32_MAX, SurfaceStyle::Plain});
        kart_mesh_ = renderer->CreateMesh(BuildKartMesh());
        KG_INFO("Kart mesh created ({} vertices)", BuildKartMesh().vertices.size());

        // The world dressing, compiled from the same TrackGraph the physics
        // uses, so the visual props cannot drift from the collision world.
        dress_manifest_ = WorldDressCompiler::Compile(*track_, WorldDressCompiler::kDefaultSeed);
        dress_renderer_ = std::make_unique<WorldDressRenderer>();
        dress_renderer_->Initialise(renderer);
        dress_renderer_->SetManifest(dress_manifest_);
    }

    // Set up combat callbacks
    combat_system_.SetKillCallback([this](uint32_t killer, uint32_t victim, const Vec3& pos) {
        KG_INFO("KILL: {} eliminated {}", killer, victim);

        // A kill is lethal: the victim stops driving and is scheduled to
        // respawn at a safe checkpoint.
        if (KartState* v = GetKart(victim)) {
            v->combat.alive = false;
            v->combat.deaths++;
            v->combat.respawn_timer = combat_system_.GetConfig().respawn_time;
            v->driving_state = KartState::DrivingState::Respawning;
            v->velocity = Vec3(0.0f, 0.0f, 0.0f);
            v->boost = {};
            v->drift = {};
        }
        if (KartState* k = GetKart(killer)) {
            k->combat.kills++;
        }

        race_state_.OnKill(killer, victim);
    });

    combat_system_.SetDeathCallback([this](uint32_t victim, uint32_t killer, const Vec3& pos) {
        if (KartState* v = GetKart(victim)) {
            v->combat.deaths++;
        }
        race_state_.OnDeath(victim);
    });

    combat_system_.SetRespawnCallback([this](uint32_t kart_id, const RespawnResult& result) {
        KG_INFO("Respawn: {} at {:.1f}, {:.1f}, {:.1f}", kart_id, result.position.x, result.position.y, result.position.z);
    });

    // Add player kart
    uint32_t player_id = AddKart();
    camera_target_ = player_id;
    SetCameraTarget(player_id);

    // Add AI karts
    for (int i = 0; i < 7; ++i) {
        AddKart();
    }

    // Initialize race
    race_state_.config.mode = RaceMode::CombatRace;
    race_state_.config.total_laps = 3;
    race_state_.config.max_players = static_cast<uint32_t>(karts_.size());
    race_state_.karts.resize(karts_.size());
    for (size_t i = 0; i < karts_.size(); ++i) {
        race_state_.karts[i].kart_id = karts_[i].entity_id;
    }

    KG_INFO("GameWorld initialized with {} karts", karts_.size());
    return true;
}

void GameWorld::Shutdown() {
    karts_.clear();
    track_renderer_.reset();
    track_.reset();
    KG_INFO("GameWorld shut down");
}

void GameWorld::LoadTrack(const TrackGraph& track) {
    track_ = std::make_unique<TrackGraph>(track);
    track_query_.graph = track_.get();
    track_query_.BuildAccelerationStructures();
    KG_INFO("Loaded track: {} ({} segments)", track_->name, track_->segments.size());
}

uint32_t GameWorld::AddKart(const KartPhysicsConfig& config) {
    KartState kart;
    kart.entity_id = next_entity_id_++;
    kart.physics = config;
    
    // Starting grid.
    //
    // Every kart must start in its own slot. Spawning them all on the same
    // point means they occupy the same space, the railgun resolves a
    // point-blank hit immediately, and the race is over before the first
    // corner.
    const uint32_t grid_index = static_cast<uint32_t>(karts_.size());
    constexpr uint32_t kGridColumns = 4;
    const uint32_t grid_row = grid_index / kGridColumns;
    const uint32_t grid_col = grid_index % kGridColumns;
    const float lateral_slot = (static_cast<float>(grid_col) -
                                (kGridColumns - 1) * 0.5f) * 3.2f;
    const float longitudinal_slot = -static_cast<float>(grid_row) * 4.5f;
    
    // Position at start
    if (track_ && track_->start_segment != UINT32_MAX) {
        const auto& start_seg = track_->segments[track_->start_segment];
        const Vec3 slot = start_seg.node_position + start_seg.right * lateral_slot +
                          start_seg.forward * longitudinal_slot;
        kart.position = Vec3(slot.x, start_seg.surface_y + config.ground_clearance + 0.05f, slot.z);
        kart.rotation = IdentityQuat();
        kart.current_segment = track_->start_segment;
        kart.segment_progress = 0.0f;
    }
    
    kart.combat.alive = true;
    kart.combat.epoch = 0;
    
    // Spawn protection. Without it the first shot of the race is taken
    // during the countdown.
    kart.combat.invulnerable = true;
    kart.combat.invulnerable_timer = 3.0f;
    
    karts_.push_back(kart);
    
    // The physics state must exist before the first step, and must start in
    // sync with the kart.
    KartPhysicsState phys;
    phys.position = kart.position;
    phys.rotation = kart.rotation;
    phys.mass = config.mass;
    phys.ground.grounded = true;
    phys.ground.segment_id = kart.current_segment;
    phys_states_.push_back(phys);
    
    // Resize race state if needed
    if (race_state_.karts.size() < karts_.size()) {
        race_state_.karts.resize(karts_.size());
        race_state_.karts.back().kart_id = kart.entity_id;
    }
    
    return kart.entity_id;
}

void GameWorld::RemoveKart(uint32_t entity_id) {
    const auto it = std::find_if(karts_.begin(), karts_.end(),
        [entity_id](const KartState& k) { return k.entity_id == entity_id; });
    if (it == karts_.end()) return;

    const auto index = static_cast<size_t>(std::distance(karts_.begin(), it));
    karts_.erase(it);
    if (index < phys_states_.size()) {
        phys_states_.erase(phys_states_.begin() + static_cast<std::ptrdiff_t>(index));
    }
}

KartState* GameWorld::GetKart(uint32_t entity_id) {
    for (auto& kart : karts_) {
        if (kart.entity_id == entity_id) return &kart;
    }
    return nullptr;
}

void GameWorld::BuildTrackMeshes(Renderer* renderer) {
    if (!renderer || !track_) return;

    // Generate geometry for the track from the same graph the gameplay uses,
    // so the visible surface and the collision/AI surface cannot drift apart.
    TrackBuilder builder;
    auto meshes = builder.GenerateMeshes(*track_, 2.0f);

    uint32_t road_material = renderer->CreateMaterial(Material{
        Vec4(0.22f, 0.22f, 0.24f, 1.0f), 0.0f, 0.85f, 0.0f, UINT32_MAX,
        SurfaceStyle::Asphalt});

    for (size_t i = 0; i < meshes.size() && i < track_->segments.size(); ++i) {
        MeshData data;
        data.vertices = meshes[i].vertices;
        data.indices = meshes[i].indices;
        data.bounds = meshes[i].bounds;
        data.name = "track_segment_" + std::to_string(i);

        if (data.vertices.empty() || data.indices.empty()) {
            continue;   // nothing to upload for this segment
        }

        const uint32_t mesh_id = renderer->CreateMesh(data);
        track_->segments[i].render_mesh_chunk = mesh_id;
        track_->segments[i].collision_mesh_chunk = mesh_id;
        track_->segments[i].material_id = road_material;
    }

    KG_INFO("Uploaded {} track meshes", meshes.size());
}

MeshData GameWorld::BuildKartMesh() const {
    // A simple wedge-shaped kart body: a box with a tapered nose. The
    // detail model (chassis, driver, wheels, suspension, railgun) is the
    // next milestone; this exists so the draw gate has real geometry with
    // a transform that changes every frame.
    MeshData mesh;
    mesh.name = "kart_body";

    const float half_width = 0.75f;
    const float height = 0.45f;
    const float length = 1.9f;
    const float nose_length = 0.9f;

    // Eight corners: front-left/right (tapered) and rear-left/right.
    struct Corner { Vec3 p; Vec3 n; };
    const std::array<Corner, 8> corners = {{
        // rear (z = -length/2)
        {Vec3(-half_width, 0.0f, -length * 0.5f), Vec3(-1.0f, 0.0f, 0.0f)},
        {Vec3(half_width, 0.0f, -length * 0.5f), Vec3(1.0f, 0.0f, 0.0f)},
        {Vec3(-half_width, height, -length * 0.5f), Vec3(-1.0f, 0.0f, 0.0f)},
        {Vec3(half_width, height, -length * 0.5f), Vec3(1.0f, 0.0f, 0.0f)},
        // front (z = +length/2), narrower
        {Vec3(-half_width * 0.55f, 0.0f, length * 0.5f), Vec3(-1.0f, 0.0f, 0.0f)},
        {Vec3(half_width * 0.55f, 0.0f, length * 0.5f), Vec3(1.0f, 0.0f, 0.0f)},
        {Vec3(-half_width * 0.55f, height * 0.7f, length * 0.5f), Vec3(-1.0f, 0.0f, 0.0f)},
        {Vec3(half_width * 0.55f, height * 0.7f, length * 0.5f), Vec3(1.0f, 0.0f, 0.0f)},
    }};

    auto add_quad = [&](uint32_t a, uint32_t b, uint32_t c, uint32_t d, const Vec3& normal) {
        const uint32_t base = static_cast<uint32_t>(mesh.vertices.size());
        const std::array<uint32_t, 4> idx = {a, b, c, d};
        const std::array<Vec2, 4> uvs = {
            Vec2(0.0f, 0.0f), Vec2(1.0f, 0.0f), Vec2(1.0f, 1.0f), Vec2(0.0f, 1.0f)};

        for (size_t i = 0; i < 4; ++i) {
            Vertex v;
            v.position = corners[idx[i]].p;
            v.normal = normal;
            v.uv = uvs[i];
            v.color = Vec4(1.0f, 1.0f, 1.0f, 1.0f);   // White: the tint carries the kart colour
            mesh.vertices.push_back(v);
        }

        // Two triangles, wound so the face is visible from outside.
        mesh.indices.push_back(base + 0);
        mesh.indices.push_back(base + 1);
        mesh.indices.push_back(base + 2);
        mesh.indices.push_back(base + 0);
        mesh.indices.push_back(base + 2);
        mesh.indices.push_back(base + 3);
    };

    const Vec3 up = Vec3(0.0f, 1.0f, 0.0f);

    // Top face.
    add_quad(2, 3, 7, 6, up);
    // Bottom face.
    add_quad(0, 4, 5, 1, Vec3(0.0f, -1.0f, 0.0f));
    // Left side.
    add_quad(0, 2, 6, 4, Vec3(-1.0f, 0.0f, 0.0f));
    // Right side.
    add_quad(1, 5, 7, 3, Vec3(1.0f, 0.0f, 0.0f));
    // Rear face.
    add_quad(0, 1, 3, 2, Vec3(0.0f, 0.0f, -1.0f));
    // Front face.
    add_quad(4, 6, 7, 5, Vec3(0.0f, 0.0f, 1.0f));

    for (const auto& v : mesh.vertices) mesh.bounds.Expand(v.position);
    return mesh;
}

void GameWorld::Update(float dt) {
    if (!race_active_) return;

    // A pause freezes the simulation but keeps the camera and the rendering
    // running, so a capture can be repeated from an identical state.
    if (!paused_) {
        sim_time_ += dt;

        UpdateKarts(dt);
        CheckCollisions();
        CheckTrackBoundaries();
        UpdateRace(dt);

        // Combat update
        combat_system_.Update(dt, track_query_, karts_);
    }

    // Camera
    UpdateCamera(dt);
}
void GameWorld::UpdateKarts(float dt) {
    for (size_t ki = 0; ki < karts_.size(); ++ki) {
        auto& kart = karts_[ki];
        if (!kart.combat.alive) continue;
        if (kart.driving_state == KartState::DrivingState::Respawning) continue;

        // Build input state
        KartState::InputState input = {};

        // The player kart uses the authoritative input state, which
        // HandleInput (or a headless harness) fills in. Every other kart is
        // driven by the AI.
        if (ki == 0) {
            input = kart.input;
        } else {
            GenerateAIInput(kart, input, dt);
        }

        // Physics state persists between frames: it carries the smoothed
        // inputs, the drift charge, the boost timer and the ground contact.
        KartPhysicsState& phys_state = phys_states_[ki];

        // Seed the ground query with the segment the kart is tracked on, so
        // the search stays local and picks the road the kart is really on.
        phys_state.ground_segment_hint = kart.current_segment;

        // Step physics
        kart_physics_.Step(phys_state, input, dt, track_query_);

        // Telemetry
        ++debug_counters_.frames_simulated;
        if (phys_state.ground.grounded) ++debug_counters_.frames_grounded;
        if (input.drift) ++debug_counters_.drift_requested;
        if (phys_state.drifting) ++debug_counters_.drift_active;
        if (input.boost) ++debug_counters_.boost_requested;
        if (phys_state.boosting) ++debug_counters_.boost_active;
        if (input.fire) ++debug_counters_.fire_requested;
        if (kart.current_segment < track_->segments.size()) {
            const auto t = static_cast<size_t>(track_->segments[kart.current_segment].type);
            if (t < 8) ++debug_counters_.segment_type_counts[t];
        }

        // Update kart from physics
        kart.position = phys_state.position;
        kart.velocity = phys_state.velocity;
        kart.rotation = phys_state.rotation;
        kart.angular_velocity = phys_state.angular_velocity;
        kart.driving_state = phys_state.drifting ? KartState::DrivingState::Drifting :
                             phys_state.boosting ? KartState::DrivingState::Boosting :
                             phys_state.ground.grounded ? KartState::DrivingState::Grounded :
                             KartState::DrivingState::Airborne;
        kart.drift.active = phys_state.drifting;
        kart.drift.charge = phys_state.drift_charge;
        kart.drift.drift_tier = phys_state.drift_tier;
        kart.boost.boost_meter = phys_state.boost_meter;
        kart.boost.boosting = phys_state.boosting;
        kart.boost.boost_time_remaining = phys_state.boost_timer;
        kart.boost.boost_multiplier = phys_state.boost_multiplier;

        // Update track position
        kart_physics_.UpdateTrackPosition(phys_state, kart, track_query_, dt);

        // Weapon fire. The railgun is deterministic hitscan: one accurate
        // shot eliminates the target.
        if (input.fire && kart.combat.fire_cooldown <= 0.0f) {
            Vec3 muzzle = kart.position + Vec3(0.0f, 0.8f, 0.0f);
            Vec3 aim = kart.aim.aim_direction;
            if (Length(aim) < 0.01f) aim = kart.GetForward();
            aim = combat_system_.ApplyAimAssist(kart.entity_id, aim, karts_, track_query_);

            const auto& cfg = combat_system_.GetConfig();
            const ShotResult result = combat_system_.FireRailgun(
                kart.entity_id, muzzle, aim, sim_time_, karts_, track_query_);

            kart.combat.fire_cooldown = cfg.railgun_cooldown;
            kart.combat.last_shot_direction = aim;
            kart.combat.last_shot_time = sim_time_;
            kart.aim.aim_direction = aim;
        }
    }
}

void GameWorld::GenerateAIInput(KartState& kart, KartState::InputState& input, float dt) {
    if (!track_ || kart.current_segment >= track_->segments.size()) return;
    
    const auto& seg = track_->segments[kart.current_segment];
    if (seg.racing_line_points.empty()) return;
    
    // Look ahead several segments along the track graph.
    //
    // Aiming at the very next node makes the AI chase a target that jumps
    // from segment to segment. That oscillates the steering and walks the
    // kart off the road. A multi-segment lookahead gives a stable target.
    uint32_t look_seg = kart.current_segment;
    for (int i = 0; i < 3; ++i) {
        if (look_seg < track_->segments.size() && track_->segments[look_seg].next_count > 0) {
            look_seg = track_->segments[look_seg].next_segments[0];
        }
    }
    if (look_seg >= track_->segments.size()) return;

    const auto& target_seg = track_->segments[look_seg];
    Vec3 target = target_seg.racing_line_points[0];

    Vec3 to_target = target - kart.position;
    to_target.y = 0.0f;
    float dist = Length(to_target);
    
    if (dist < 0.1f) return;
    
    Vec3 target_dir = to_target / dist;
    Vec3 forward = kart.GetForward();
    Vec3 right = kart.GetRight();
    
    // Steer toward target.
    //
    // In this codebase's basis (forward = +Z, right = +X, up = +Y) the signed
    // angle to the right is forward.z * dir.x - forward.x * dir.z. The naive
    // forward.x * dir.z - forward.z * dir.x is the negation of it and steers
    // away from the target, which makes the AI spiral off the racing line.
    const float cross_z = forward.z * target_dir.x - forward.x * target_dir.z;
    input.steer = std::clamp(cross_z * 1.8f, -1.0f, 1.0f);

    // Speed control.
    //
    // Full throttle into a hairpin just runs the kart wide off the road.
    // The AI targets the recommended speed for the segment ahead and eases
    // off when it is going faster than that.
    const float target_speed = target_seg.recommended_speed;
    const float current_speed = kart.GetSpeed();
    if (current_speed > target_speed) {
        input.throttle = -0.4f;   // brake
    } else if (current_speed > target_speed * 0.9f) {
        input.throttle = 0.35f;   // ease
    } else {
        input.throttle = 1.0f;
    }
    
    // Drift on sharp corners.
    //
    // A drift needs a committed steering input, so the AI biases the steer
    // toward the turn direction when it decides the corner warrants one.
    // The decision is made on the segment AHEAD, not the current one, so the
    // drift is set up before the turn is reached.
    const bool tight_corner = (target_seg.type == TrackSegment::Type::Corner ||
                               target_seg.type == TrackSegment::Type::Hairpin ||
                               target_seg.type == TrackSegment::Type::Chicane);
    if (tight_corner) {
        input.drift = true;
        if (std::abs(input.steer) < 0.5f) {
            input.steer = (input.steer >= 0.0f) ? 0.5f : -0.5f;
        }
    }
    
    // Boost on straights (decided on the segment ahead, so the boost is
    // ready when the straight begins).
    if (HasFlag(target_seg.flags, TrackSegmentFlags::SniperStraight) &&
        kart.boost.boost_meter > 0.5f) {
        input.boost = true;
    }
    
    // Jump on ramps
    if (HasFlag(target_seg.flags, TrackSegmentFlags::JumpRamp) &&
        kart.driving_state == KartState::DrivingState::Grounded) {
        input.jump = true;
    }
    
    // Combat: shoot at the nearest enemy.
    //
    // The engagement range has a floor. Firing at a kart three metres away
    // is not combat, it is a ram with extra steps -- and on a grid start it
    // deletes the whole field before the first corner.
    constexpr float kMinEngagementRange = 14.0f;
    float best_dist = 150.0f;
    uint32_t target_id = UINT32_MAX;
    for (const auto& other : karts_) {
        if (other.entity_id == kart.entity_id) continue;
        if (!other.combat.alive) continue;
        if (other.combat.invulnerable) continue;
        
        float d = Distance(kart.position, other.position);
        if (d < kMinEngagementRange) continue;
        if (d < best_dist) {
            // Check line of sight
            if (track_query_.HasLineOfSight(kart.position + Vec3(0, 1, 0), other.position + Vec3(0, 1, 0), d)) {
                best_dist = d;
                target_id = other.entity_id;
            }
        }
    }
    
    if (target_id != UINT32_MAX && kart.combat.fire_cooldown <= 0.0f) {
        const auto* target = GetKart(target_id);
        if (target) {
            Vec3 aim_dir = Normalize(target->position - kart.position);
            // Lead the target.
            aim_dir += target->velocity * 0.1f;
            aim_dir = Normalize(aim_dir);

            input.fire = true;
            input.aim_pitch = std::asin(std::clamp(aim_dir.y, -1.0f, 1.0f));
            input.aim_yaw = std::atan2(aim_dir.x, aim_dir.z);
            // The aim direction lives on the kart so the firing code has a
            // single source of truth for where the barrel points.
            kart.aim.aim_direction = aim_dir;
        }
    }
}

void GameWorld::CheckCollisions() {
    // Kart-kart collisions
    for (size_t i = 0; i < karts_.size(); ++i) {
        if (!karts_[i].combat.alive) continue;
        for (size_t j = i + 1; j < karts_.size(); ++j) {
            if (!karts_[j].combat.alive) continue;
            
            Vec3 delta = karts_[i].position - karts_[j].position;
            float dist = Length(delta);
            float min_dist = karts_[i].physics.width * 0.5f + karts_[j].physics.width * 0.5f;
            
            if (dist < min_dist && dist > 0.001f) {
                // Create physics states for collision resolution
                KartPhysicsState phys_a, phys_b;
                phys_a.position = karts_[i].position;
                phys_a.velocity = karts_[i].velocity;
                phys_a.rotation = karts_[i].rotation;
                phys_a.mass = karts_[i].physics.mass;
                
                phys_b.position = karts_[j].position;
                phys_b.velocity = karts_[j].velocity;
                phys_b.rotation = karts_[j].rotation;
                phys_b.mass = karts_[j].physics.mass;
                
                kart_physics_.ResolveKartCollision(phys_a, phys_b);
                
                karts_[i].position = phys_a.position;
                karts_[i].velocity = phys_a.velocity;
                karts_[j].position = phys_b.position;
                karts_[j].velocity = phys_b.velocity;
            }
        }
    }
}

void GameWorld::CheckTrackBoundaries() {
    if (!track_) return;
    
    for (auto& kart : karts_) {
        if (!kart.combat.alive) continue;
        
        // Off-track recovery.
        //
        // There is no wall geometry yet, so a kart that leaves the road
        // simply falls. Falling below the road surface (or below the world)
        // schedules a respawn at the last safe checkpoint, which is the
        // standard kart-racer behaviour and keeps the race running.
        float floor_y = -50.0f;
        if (kart.current_segment != UINT32_MAX && kart.current_segment < track_->segments.size()) {
            floor_y = track_->segments[kart.current_segment].surface_y - 3.0f;
        }

        if (kart.position.y < floor_y) {
            kart.combat.alive = false;
            kart.combat.respawn_timer = 0.5f; // Quick respawn for a fall
            kart.driving_state = KartState::DrivingState::Respawning;
            kart.velocity = Vec3(0.0f, 0.0f, 0.0f);
            race_state_.OnDeath(kart.entity_id);
            ++debug_counters_.offtrack_respawns;
            continue;
        }
        
        // Soft guidance back toward the track centre when the kart strays
        // beyond the road width.
        if (kart.current_segment != UINT32_MAX && kart.current_segment < track_->segments.size()) {
            const auto& seg = track_->segments[kart.current_segment];
            const Vec3 local_pos = Inverse(kart.rotation) * (kart.position - seg.bounds.Center());
            const float half_width = seg.bounds.Extents().x * 1.5f;
            
            if (std::abs(local_pos.x) > half_width) {
                Vec3 to_center = seg.bounds.Center() - kart.position;
                to_center.y = 0.0f;
                if (Length(to_center) > 0.1f) {
                    kart.velocity += Normalize(to_center) * 10.0f;
                }
            }
        }
    }
}

void GameWorld::UpdateRace(float dt) {
    race_state_.race_timer += dt;
    
    // Update positions
    race_state_.UpdatePositions(*track_);
    
    // Lap progression and finish.
    //
    // The kart's own lap counter is authoritative; the race state follows it
    // rather than trying to re-derive a crossing from the checkpoint
    // segment, which double-counts respawns.
    for (size_t i = 0; i < karts_.size() && i < race_state_.karts.size(); ++i) {
        const auto& kart = karts_[i];
        auto& rd = race_state_.karts[i];

        if (kart.current_lap > rd.laps_completed) {
            rd.laps_completed = kart.current_lap;

            if (rd.laps_completed >= race_state_.config.total_laps &&
                std::find(race_state_.finish_order.begin(), race_state_.finish_order.end(),
                          kart.entity_id) == race_state_.finish_order.end()) {
                race_state_.OnKartFinish(kart.entity_id, race_state_.race_timer);
            }
        }
    }
    
    // Time limit
    if (race_state_.race_timer >= race_state_.config.race_time_limit) {
        race_state_.race_finished = true;
    }
}

void GameWorld::Render(Renderer* renderer) {
    if (!renderer) return;

    // Camera.
    //
    // The pose and the matrices both come from the camera controller, so what
    // the renderer draws and what the certification gate measures are the same
    // thing. The camera is a consumer of simulation state and never alters it.
    // The projection needs the viewport aspect, which only the renderer
    // knows, so it is built here and the controller supplies the pose.
    camera_state_.Recompute(renderer->GetAspectRatio());
    const Mat4 view = camera_state_.view;
    const Mat4 proj = camera_state_.proj;
    renderer->SetCamera(view, proj, camera_state_.position);

    // The camera basis travels with the global uniform block so the sky
    // shader reconstructs the view ray from exactly the basis the camera
    // used. Deriving it from the view matrix rather than recomputing it
    // keeps the two from ever disagreeing.
    {
        const Vec3 f = camera_state_.Forward();
        const Vec3 r = camera_state_.Right();
        const Vec3 up = Cross(f, r);
        const float tan_half_fov = std::tan(camera_state_.fov_degrees * DEG2RAD * 0.5f);
        renderer->SetCameraBasis(f, r, up, tan_half_fov, renderer->GetAspectRatio());
    }

    // Lighting. The sun is a low, warm late-afternoon key and the sky is a
    // cool fill, which is the target lighting preset for the concept art.
    renderer->SetDirectionalLight(Vec3(-0.45f, -0.75f, -0.35f), Vec3(1.0f, 0.92f, 0.80f), 1.5f);
    renderer->SetAmbientLight(Vec3(0.30f, 0.38f, 0.52f), 0.55f);

    // Track (frustum culled)
    if (track_renderer_ && track_) {
        // The frustum comes from the camera basis, not from extracting planes
        // out of the view-projection matrix. Extraction depends on the clip
        // space convention; the basis does not.
        std::array<Plane, 6> frustum{};
        camera_state_.BuildFrustum(renderer->GetAspectRatio(), frustum);
        track_renderer_->Render(frustum);
        ++debug_counters_.frames_rendered;
        debug_counters_.visible_track_segments =
            static_cast<uint32_t>(track_renderer_->GetVisibleChunkCount());
    }

    // World dressing: static visual props derived from the TrackGraph.
    if (dress_renderer_) {
        dress_renderer_->Render();
    }

    // Karts. One mesh, one draw, many instances: each instance carries its
    // own transform and tint, so the whole field is a single indexed draw.
    //
    // The player is a saturated yellow and the field is red. The camera gate
    // counts saturated pixels to prove a kart is actually on screen, which
    // needs the player to be distinguishable from the asphalt.
    if (kart_mesh_ != UINT32_MAX) {
        for (size_t i = 0; i < karts_.size(); ++i) {
            const auto& kart = karts_[i];
            if (!kart.combat.alive) continue;

            MeshInstance inst;
            inst.mesh_id = kart_mesh_;
            inst.material_id = kart_material_;
            inst.transform = TRS(kart.position, kart.rotation);
            inst.flags = 0;
            inst.tint = (i == 0) ? Vec4(1.00f, 0.78f, 0.10f, 1.0f)   // player: yellow
                                 : Vec4(0.85f, 0.13f, 0.10f, 1.0f);  // field: red
            renderer->SubmitMesh(inst);
        }
    }

    // Debug draw
    if (debug_draw_) {
        // Track bounds
        if (track_) {
            for (const auto& seg : track_->segments) {
                Vec4 color = HasFlag(seg.flags, TrackSegmentFlags::SniperStraight) ? Vec4(1, 0, 0, 1) :
                            HasFlag(seg.flags, TrackSegmentFlags::Shortcut) ? Vec4(0, 1, 1, 1) :
                            HasFlag(seg.flags, TrackSegmentFlags::Tunnel) ? Vec4(1, 0.5f, 0, 1) :
                            HasFlag(seg.flags, TrackSegmentFlags::BoostPad) ? Vec4(0, 1, 0, 1) :
                            Vec4(0.5f, 0.5f, 0.5f, 1);
                renderer->DrawBox(seg.bounds, color);
            }
        }
        
        // Respawn anchors
        if (track_) {
            for (const auto& anchor : track_->respawn_anchors) {
                renderer->DrawSphere(anchor.position, 1.0f, Vec4(0, 1, 0, 1));
            }
        }
        
        // Combat debug: sightlines
        for (const auto& kart : karts_) {
            if (!kart.combat.alive) continue;
            Vec3 aim = kart.GetForward();
            renderer->DrawLine(kart.position + Vec3(0, 1, 0), kart.position + Vec3(0, 1, 0) + aim * 50.0f, Vec4(1, 1, 0, 1));
        }
    }
}

void GameWorld::HandleInput(InputSystem* input, float dt) {
    if (!input) return;
    
    auto mapped = input->GetMappedInput();
    
    // Pause
    if (mapped.pause) {
        // Toggle pause
    }
    
    // Apply to player kart
    if (!karts_.empty()) {
        auto& player = karts_[0];
        if (player.combat.alive) {
            player.input.throttle = mapped.move_y;
            player.input.steer = mapped.move_x;
            player.input.drift = mapped.drift;
            player.input.boost = mapped.boost;
            player.input.jump = mapped.jump;
            player.input.fire = mapped.fire;
        }
    }
    
    // Camera controls (when not locked)
    if (!input->IsCursorLocked()) {
        if (input->IsMouseDown(MouseButton::Right)) {
            Vec2 delta = input->GetMouseDelta();
            camera_yaw_ -= delta.x * 0.005f;
            camera_pitch_ = std::clamp(camera_pitch_ - delta.y * 0.005f, -1.5f, 0.5f);
        }
        camera_distance_ -= input->GetScrollDelta() * 0.5f;
        camera_distance_ = std::clamp(camera_distance_, 3.0f, 30.0f);
    }
}

void GameWorld::SetCameraTarget(uint32_t kart_id) {
    camera_target_ = kart_id;
    camera_.SetSubject(kart_id);
}

void GameWorld::UpdateCamera(float dt) {
    // The camera is a pure consumer of simulation state. It reads the karts
    // and the track and produces a pose; it never writes back.
    if (!track_) return;

    camera_state_ = camera_.Update(karts_, *track_, dt);
    camera_position_ = camera_state_.position;
    camera_target_pos_ = camera_state_.target;
}

void GameWorld::StartRace() {
    race_active_ = true;
    race_state_.race_started = true;
    race_state_.race_timer = 0.0f;
    race_state_.race_finished = false;
    race_state_.winner_id = UINT32_MAX;
    race_state_.finish_order.clear();
    
    // Reset all karts
    for (auto& kart : karts_) {
        kart.combat.alive = true;
        kart.combat.kills = 0;
        kart.combat.deaths = 0;
        kart.current_lap = 0;
        kart.lap_progress = 0.0f;
        kart.last_checkpoint = track_->start_segment;
    }
    
    KG_INFO("Race started!");
}

void GameWorld::EndRace() {
    race_active_ = false;
    race_state_.race_finished = true;
    KG_INFO("Race ended!");
}

} // namespace kartgib