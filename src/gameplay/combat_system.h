#pragma once

#include "core/kmath.hpp"
#include "track/track_data.h"
#include <vector>
#include <functional>

namespace kartgib {

// ============================================================================
// Combat Configuration
// ============================================================================
struct CombatConfig {
    // Railgun
    float railgun_range = 500.0f;         // Max range (meters)
    float railgun_damage = 1.0f;          // Instagib = 1.0 (full health)
    float railgun_cooldown = 0.8f;        // Seconds between shots
    float railgun_charge_time = 0.0f;     // No charge - instant fire
    float railgun_beam_duration = 0.1f;   // Visual beam time
    float railgun_beam_width = 0.05f;     // Beam thickness
    
    // Aim assist
    float aim_assist_max_angle = 5.0f * DEG2RAD;  // Max correction angle
    float aim_assist_falloff = 50.0f;   // Distance where assist fades
    float aim_assist_strength = 0.3f;   // 0-1 correction strength
    bool aim_assist_enabled = true;

    // Hit detection
    float kart_hitbox_radius = 1.2f;    // Capsule radius
    float kart_hitbox_height = 1.8f;    // Capsule height
    bool hit_registration_server_side = true;

    // Gib / respawn
    float respawn_time = 2.0f;          // Auto-respawn delay
    float invulnerable_time = 1.5f;     // Post-respawn invulnerability
    float respawn_launch_speed = 25.0f; // Speed the kart launches at
    float gib_force = 500.0f;           // Explosion force on gib
    uint32_t gib_particle_count = 32;   // Number of debris pieces

    // Camera shake
    float hit_camera_shake = 0.5f;
    float gib_camera_shake = 1.0f;

    // Scoring
    int points_per_kill = 100;
    int points_per_assist = 25;
    int points_per_self_destruct = -50;
};

// ============================================================================
// Railgun Shot
// ============================================================================
struct RailgunShot {
    uint32_t shooter_id = UINT32_MAX;
    Vec3 origin = Vec3(0.0f);
    Vec3 direction = Vec3(0.0f, 0.0f, 1.0f);
    float timestamp = 0.0f;
    float range = 500.0f;
    uint64_t shot_id = 0; // Unique for networking/replay
};

struct ShotResult {
    bool hit = false;
    uint32_t victim_id = UINT32_MAX;
    Vec3 hit_position = Vec3(0.0f);
    Vec3 hit_normal = Vec3(0.0f, 1.0f, 0.0f);
    float distance = 0.0f;
    bool headshot = false; // For future: weak points
};

// ============================================================================
// Gib Effect
// ============================================================================
struct GibEffect {
    Vec3 position = Vec3(0.0f);
    Vec3 velocity = Vec3(0.0f);
    Vec3 angular_vel = Vec3(0.0f);
    Quat rotation = IdentityQuat();
    float lifetime = 3.0f;
    float size = 0.3f;
    uint32_t color = 0xFF4444; // Red debris
    bool emissive = true;
};

struct GibEvent {
    uint32_t victim_id = UINT32_MAX;
    uint32_t killer_id = UINT32_MAX;
    Vec3 position = Vec3(0.0f);
    Vec3 shot_direction = Vec3(0.0f);
    std::vector<GibEffect> debris;
    float timestamp = 0.0f;
};

// ============================================================================
// Respawn Request
// ============================================================================
struct RespawnRequest {
    uint32_t kart_id = UINT32_MAX;
    uint32_t preferred_anchor = UINT32_MAX;
    float requested_time = 0.0f;
    bool force = false; // Immediate respawn (e.g., fall off track)
};

struct RespawnResult {
    uint32_t anchor_id = UINT32_MAX;
    uint32_t segment_id = UINT32_MAX;   // Track segment the kart respawns on
    Vec3 position = Vec3(0.0f, 0.0f, 0.0f);
    Quat rotation = IdentityQuat();
    Vec3 velocity = Vec3(0.0f, 0.0f, 0.0f);
    bool invulnerable = true;
    float invulnerable_duration = 1.5f;
};

// ============================================================================
// Combat System
// ============================================================================
class CombatSystem {
public:
    explicit CombatSystem(const CombatConfig& config = {});
    ~CombatSystem() = default;

    // Main update
    void Update(float dt, const TrackQuerySystem& track_query,
                std::vector<KartState>& karts);

    // Firing
    ShotResult FireRailgun(uint32_t shooter_id, const Vec3& origin, 
                           const Vec3& direction, float timestamp,
                           const std::vector<KartState>& karts,
                           const TrackQuerySystem& track_query);

    // Aim assist
    Vec3 ApplyAimAssist(uint32_t shooter_id, const Vec3& raw_aim,
                        const std::vector<KartState>& karts,
                        const TrackQuerySystem& track_query);

    // Respawn
    RespawnResult RequestRespawn(uint32_t kart_id, 
                                  const std::vector<KartState>& karts,
                                  const TrackQuerySystem& track_query,
                                  bool immediate = false);

    void ProcessRespawn(KartState& kart, const RespawnResult& result);

    // Gib effects
    void SpawnGibEffect(const GibEvent& event);
    void UpdateGibEffects(float dt);
    const std::vector<GibEffect>& GetActiveGibs() const { return active_gibs_; }

    // Callbacks
    using KillCallback = std::function<void(uint32_t killer, uint32_t victim, const Vec3& pos)>;
    using DeathCallback = std::function<void(uint32_t victim, uint32_t killer, const Vec3& pos)>;
    using RespawnCallback = std::function<void(uint32_t kart_id, const RespawnResult& result)>;

    void SetKillCallback(KillCallback cb) { on_kill_ = std::move(cb); }
    void SetDeathCallback(DeathCallback cb) { on_death_ = std::move(cb); }
    void SetRespawnCallback(RespawnCallback cb) { on_respawn_ = std::move(cb); }

    // State
    const CombatConfig& GetConfig() const { return config_; }
    uint64_t GetNextShotId() { return next_shot_id_++; }

private:
    CombatConfig config_;

    // Shot tracking
    uint64_t next_shot_id_ = 1;
    struct ActiveShot {
        RailgunShot shot;
        ShotResult result;
        float beam_timer = 0.0f;
    };
    std::vector<ActiveShot> active_shots_;

    // Gib effects
    std::vector<GibEffect> active_gibs_;

    // Callbacks
    KillCallback on_kill_;
    DeathCallback on_death_;
    RespawnCallback on_respawn_;

    // Helpers
    ShotResult TraceShot(const RailgunShot& shot, 
                         const std::vector<KartState>& karts,
                         const TrackQuerySystem& track_query) const;

    bool CheckKartHit(const RailgunShot& shot, const KartState& target,
                      float& out_distance, Vec3& out_hit_pos, Vec3& out_normal) const;

    RespawnResult FindSafeRespawn(uint32_t kart_id,
                                   const std::vector<KartState>& karts,
                                   const TrackQuerySystem& track_query) const;

    void CreateGibDebris(const GibEvent& event);
};

// ============================================================================
// Aiming Helper (for input system)
// ============================================================================
struct AimController {
    Vec3 aim_direction = Vec3(0, 0, 1);
    float pitch = 0.0f;
    float yaw = 0.0f;
    float max_pitch = 45.0f * DEG2RAD;
    float max_yaw = 90.0f * DEG2RAD;
    float sensitivity = 0.002f; // Rad per pixel
    float smoothing = 15.0f;

    void Update(float dt, float mouse_dx, float mouse_dy, bool relative = true);
    void UpdateFromStick(float dt, float stick_x, float stick_y);
    Vec3 GetWorldDirection(const Quat& kart_rotation) const;
    void Clamp();
};

} // namespace kartgib