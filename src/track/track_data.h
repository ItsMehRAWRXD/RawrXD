#pragma once

#include "core/kmath.hpp"
#include <vector>
#include <array>
#include <cstdint>
#include <string>

namespace kartgib {

// Forward declarations
struct TrackSegment;
struct RespawnAnchor;
struct TrackGraph;
struct TrackQuerySystem;

// ============================================================================
// Track Flags
// ============================================================================
enum class TrackSegmentFlags : uint32_t {
    None                = 0,
    StartFinish         = 1 << 0,  // Start/finish line
    Shortcut            = 1 << 1,  // Optional alternate route
    ShortcutEntrance    = 1 << 2,  // Entry point to shortcut
    ShortcutExit        = 1 << 3,  // Exit point from shortcut
    BoostPad            = 1 << 4,  // Speed boost area
    JumpRamp            = 1 << 5,  // Ramp for aerial sections
    SniperStraight      = 1 << 6,  // Long sightline for railgun
    BlindCorner         = 1 << 7,  // Limited visibility
    Tunnel              = 1 << 8,  // Enclosed section (kill zone)
    VerticalSection     = 1 << 9,  // Significant elevation change
    RespawnZone         = 1 << 10, // Safe respawn area
    NoRespawn           = 1 << 11, // Never respawn here
    Checkpoint          = 1 << 12, // Lap progress checkpoint
    AlternateRoute      = 1 << 13, // Branching path
    RequiresDrift       = 1 << 14, // Optimal line requires drift
    Hazardous           = 1 << 15, // Environmental hazard
    Straight            = 1 << 16, // Straight section
    Corner              = 1 << 17, // Constant-radius corner
    Chicane             = 1 << 18, // S-curve
    Hairpin             = 1 << 19, // Very tight turn
};

inline TrackSegmentFlags operator|(TrackSegmentFlags a, TrackSegmentFlags b) {
    return TrackSegmentFlags(uint32_t(a) | uint32_t(b));
}

inline TrackSegmentFlags operator&(TrackSegmentFlags a, TrackSegmentFlags b) {
    return TrackSegmentFlags(uint32_t(a) & uint32_t(b));
}

inline TrackSegmentFlags& operator|=(TrackSegmentFlags& a, TrackSegmentFlags b) {
    a = a | b; return a;
}

inline bool HasFlag(TrackSegmentFlags flags, TrackSegmentFlags flag) {
    return (flags & flag) != TrackSegmentFlags::None;
}

// ============================================================================
// Bounding Volumes - Defined in core/kmath.hpp
// ============================================================================
// AABB, Sphere, OBB, Ray, Plane are defined in core/kmath.hpp

// ============================================================================
// Track Segment - The atomic unit of track topology
// ============================================================================
struct TrackSegment {
    uint32_t id = UINT32_MAX;

    // Spatial bounds for culling/queries
    AABB bounds;
    Sphere bounding_sphere;

    // Geometry references (indices into chunk arrays)
    uint32_t render_mesh_chunk = UINT32_MAX;
    uint32_t collision_mesh_chunk = UINT32_MAX;
    uint32_t material_id = 0;

    // Track graph connectivity (max 4 outgoing edges)
    std::array<uint32_t, 4> next_segments{};
    uint8_t next_count = 0;

    // For shortcuts/alternate routes - incoming edges
    std::array<uint32_t, 4> prev_segments{};
    uint8_t prev_count = 0;

    // Lap progress
    float distance_from_start = 0.0f;  // Meters along optimal racing line
    float segment_length = 0.0f;       // Length of this segment

    // Road surface height at this segment. The segment bounds are a thin
    // slab used for occlusion; this is the authoritative drivable height
    // that the ground constraint snaps the kart to.
    float surface_y = 0.0f;

    // Track frame at this segment. The soft wall at the road edge is
    // expressed in this frame, and the AI steers relative to it.
    Vec3 node_position = Vec3(0.0f, 0.0f, 0.0f);
    Vec3 next_position = Vec3(0.0f, 0.0f, 0.0f);
    Vec3 forward = Vec3(0.0f, 0.0f, 1.0f);
    Vec3 up = Vec3(0.0f, 1.0f, 0.0f);
    Vec3 right = Vec3(1.0f, 0.0f, 0.0f);
    float half_width = 6.0f;      // Half the drivable width
    float node_y = 0.0f;           // Node origin height

    // Recommended speed for this segment (for AI/difficulty)
    float recommended_speed = 30.0f;   // m/s

    // Respawn anchors belonging to this segment
    uint32_t respawn_anchor_begin = UINT32_MAX;
    uint16_t respawn_anchor_count = 0;

    // Visibility set index (for occlusion culling / PVS)
    uint32_t visibility_set = UINT32_MAX;

    // Flags
    TrackSegmentFlags flags = TrackSegmentFlags::None;

    // Segment type classification
    enum class Type : uint8_t {
        Straight,
        Corner,
        Chicane,
        Hairpin,
        Ramp,
        Tunnel,
        Bridge,
        Shortcut,
        StartFinish,
    } type = Type::Straight;

    // Driving line data (for AI and optimal path visualization)
    std::vector<Vec3> racing_line_points;  // Sampled centerline
    std::vector<float> racing_line_speeds; // Target speeds at each point

    // Methods
    void AddNext(uint32_t segment_id) {
        if (next_count < 4) {
            next_segments[next_count++] = segment_id;
        }
    }

    void AddPrev(uint32_t segment_id) {
        if (prev_count < 4) {
            prev_segments[prev_count++] = segment_id;
        }
    }

    bool HasNext(uint32_t segment_id) const {
        for (uint8_t i = 0; i < next_count; ++i) {
            if (next_segments[i] == segment_id) return true;
        }
        return false;
    }

    bool IsShortcut() const { return HasFlag(flags, TrackSegmentFlags::Shortcut); }
    bool IsStartFinish() const { return HasFlag(flags, TrackSegmentFlags::StartFinish); }
    bool IsCheckpoint() const { return HasFlag(flags, TrackSegmentFlags::Checkpoint); }
    bool IsRespawnZone() const { return HasFlag(flags, TrackSegmentFlags::RespawnZone); }
    bool IsSniperStraight() const { return HasFlag(flags, TrackSegmentFlags::SniperStraight); }
    bool IsTunnel() const { return HasFlag(flags, TrackSegmentFlags::Tunnel); }
};

// ============================================================================
// Respawn Anchor - Rich checkpoint data for instant, safe respawns
// ============================================================================
struct RespawnAnchor {
    uint32_t id = UINT32_MAX;

    // Transform: where and how the kart spawns
    Vec3 position = Vec3(0.0f, 0.0f, 0.0f);
    Quat rotation = IdentityQuat();
    Vec3 forward = Vec3(0.0f, 0.0f, 1.0f);
    Vec3 up = Vec3(0.0f, 1.0f, 0.0f);

    // Track context
    uint32_t track_segment = UINT32_MAX;
    float track_progress = 0.0f;  // 0-1 along segment

    // Safe region: kart can spawn anywhere in this box
    AABB safe_region;

    // Spawn velocity (for momentum preservation feel)
    Vec3 spawn_velocity = Vec3(0.0f, 0.0f, 0.0f);
    float spawn_speed = 0.0f;

    // Visibility: which PVS set this anchor belongs to
    uint32_t visibility_set = UINT32_MAX;

    // Alternate anchor if this one is unsafe (e.g., occupied, in sightline)
    uint32_t alternate_anchor = UINT32_MAX;

    // Priority: lower = preferred (used when multiple anchors valid)
    uint8_t priority = 0;

    // Flags
    enum class Flags : uint8_t {
        None = 0,
        Primary = 1 << 0,       // Main checkpoint respawn
        Shortcut = 1 << 1,      // Shortcut-specific
        Airborne = 1 << 2,      // Mid-air spawn (after big jump)
        Shielded = 1 << 3,      // Protected spawn (invulnerable briefly)
        NoCombat = 1 << 4,      // Cannot shoot/be shot for N seconds
    } flags = Flags::None;

    // Get world transform matrix
    Mat4 GetTransform() const {
        return TRS(position, rotation);
    }

    // Check if anchor is in line of sight from a position
    bool IsVisibleFrom(const Vec3& observer_pos, const TrackQuerySystem& query) const;

    // Check if anchor is safe (no enemies in sightline, not in kill zone)
    bool IsSafe(const Vec3& observer_pos, const TrackQuerySystem& query, 
                const std::vector<uint32_t>& enemy_kart_ids) const;
};

inline RespawnAnchor::Flags operator&(RespawnAnchor::Flags a, RespawnAnchor::Flags b) {
    return RespawnAnchor::Flags(uint8_t(a) & uint8_t(b));
}

inline RespawnAnchor::Flags operator|(RespawnAnchor::Flags a, RespawnAnchor::Flags b) {
    return RespawnAnchor::Flags(uint8_t(a) | uint8_t(b));
}

// ============================================================================
// Track Graph - Complete track topology
// ============================================================================
struct TrackGraph {
    std::string name;
    std::string author;
    std::string version;

    // All segments
    std::vector<TrackSegment> segments;

    // All respawn anchors
    std::vector<RespawnAnchor> respawn_anchors;

    // Start/finish segment
    uint32_t start_segment = UINT32_MAX;

    // Checkpoint segments (in lap order)
    std::vector<uint32_t> checkpoint_segments;

    // Total track length
    float total_length = 0.0f;

    // Bounding volume of entire track
    AABB world_bounds;

    // Spatial acceleration structure (built after loading)
    struct BVHNode {
        AABB bounds;
        uint32_t left = UINT32_MAX;
        uint32_t right = UINT32_MAX;
        uint32_t first_segment = UINT32_MAX;
        uint32_t segment_count = 0;
        uint32_t depth = 0;
        bool is_leaf = false;
    };
    std::vector<BVHNode> bvh_nodes;
    uint32_t bvh_root = UINT32_MAX;

    // Segment index permutation. A BVH leaf references a contiguous range of
    // this array, so the leaf test is a simple range walk. (Storing the first
    // segment id in the node and assuming contiguity is wrong: the SAH build
    // reorders segments.)
    std::vector<uint32_t> bvh_indices;

    // PVS (Potentially Visible Sets) for occlusion culling
    // Each segment has a visibility set index into this array
    std::vector<std::vector<uint32_t>> visibility_sets;

    // Shortcut definitions
    struct Shortcut {
        uint32_t entrance_segment = UINT32_MAX;
        uint32_t exit_segment = UINT32_MAX;
        float time_save_estimate = 0.0f; // Seconds saved vs main route
        float difficulty = 0.0f;         // 0-1, higher = harder to execute
        bool requires_boost = false;
        bool requires_jump = false;
    };
    std::vector<Shortcut> shortcuts;

    // Methods
    const TrackSegment* GetSegment(uint32_t id) const {
        if (id < segments.size()) return &segments[id];
        return nullptr;
    }

    TrackSegment* GetSegment(uint32_t id) {
        if (id < segments.size()) return &segments[id];
        return nullptr;
    }

    const RespawnAnchor* GetAnchor(uint32_t id) const {
        if (id < respawn_anchors.size()) return &respawn_anchors[id];
        return nullptr;
    }

    // Find segment containing a world position (broad phase + narrow)
    uint32_t FindSegmentAt(const Vec3& position) const;

    // Find the segment the kart is actually standing on.
    //
    // The segment bounds are axis-aligned boxes, so a raycast against them
    // can hit a neighbouring diagonal segment's box instead of the road the
    // kart is on. This searches the track frame directly and is exact.
    uint32_t FindSegmentUnder(const Vec3& position, uint32_t hint_segment) const;

    // Interpolated road height at a position on a segment. The road climbs
    // and falls, so a single per-segment height is wrong on any ramp.
    float GetSurfaceHeight(uint32_t segment_id, const Vec3& position) const;

    // Find nearest respawn anchor to a position (with safety check)
    uint32_t FindNearestSafeAnchor(const Vec3& position, 
                                    const TrackQuerySystem& query,
                                    const std::vector<uint32_t>& enemy_ids) const;

    // Get next checkpoint segment after given segment
    uint32_t GetNextCheckpoint(uint32_t current_segment) const;

    // Calculate lap progress (0-1) from segment + progress along segment
    float GetLapProgress(uint32_t segment_id, float segment_progress) const;
};

// ============================================================================
// Track Query System - Unified spatial queries for racing + combat
// ============================================================================
struct TrackQuerySystem {
    // Non-const: the query system owns the acceleration structures and builds
    // them in place (BVH, visibility sets).
    TrackGraph* graph = nullptr;

    // Raycast against track collision geometry
    // Returns: hit distance, segment ID, hit normal, hit position
    struct RayHit {
        float distance = INF;
        uint32_t segment_id = UINT32_MAX;
        Vec3 normal = Vec3(0.0f, 1.0f, 0.0f);
        Vec3 position = Vec3(0.0f, 0.0f, 0.0f);
        bool hit = false;
    };

    // Main raycast entry point (uses BVH for broad phase)
    RayHit Raycast(const Ray& ray, float max_distance = INF) const;

    // Raycast for railgun: ignores triggers, hits karts + static geometry
    RayHit RaycastCombat(const Ray& ray, float max_distance = INF,
                         const std::vector<uint32_t>& ignore_kart_ids = {}) const;

    // Find all segments within a sphere (for proximity queries)
    void QuerySegmentsInSphere(const Sphere& sphere, 
                               std::vector<uint32_t>& out_segments) const;

    // Find all segments within a frustum (for frustum culling)
    void QuerySegmentsInFrustum(const std::array<Plane, 6>& frustum,
                                std::vector<uint32_t>& out_segments) const;

    // Check line of sight between two points (for combat sightlines)
    // Returns true if unobstructed
    bool HasLineOfSight(const Vec3& from, const Vec3& to, 
                        float max_distance = INF) const;

    // Check line of sight with segment detail
    struct LOSResult {
        bool blocked = false;
        float block_distance = INF;
        uint32_t blocking_segment = UINT32_MAX;
        Vec3 block_point = Vec3(0.0f, 0.0f, 0.0f);
    };
    LOSResult CheckLineOfSight(const Vec3& from, const Vec3& to, 
                               float max_distance = INF) const;

    // Get visibility set for a segment
    const std::vector<uint32_t>* GetVisibilitySet(uint32_t segment_id) const;

    // Check if segment A can see segment B (using PVS)
    bool CanSeeSegment(uint32_t from_segment, uint32_t to_segment) const;

    // Get all segments visible from a segment (for AI/combat)
    void GetVisibleSegments(uint32_t from_segment, 
                           std::vector<uint32_t>& out_segments) const;

    // Build acceleration structures (call after loading track)
    void BuildAccelerationStructures();
};

// ============================================================================
// Kart Physics Configuration
//
// This lives in the core data model so that gameplay, combat and rendering
// all read the same authoritative numbers. There is exactly one definition:
// a second copy in the physics module silently drifted from this one.
// ============================================================================
struct KartPhysicsConfig {
    // Mass and dimensions
    float mass = 150.0f;
    float width = 1.5f;
    float length = 3.0f;
    float height = 1.0f;
    float wheel_base = 2.0f;
    float track_width = 1.2f;
    float ground_clearance = 0.15f;

    // Engine
    float max_speed = 55.0f;             // m/s (~200 km/h top speed)
    float acceleration = 18.0f;          // m/s^2
    float brake_force = 30.0f;           // m/s^2
    float reverse_speed = 15.0f;         // m/s
    float drag_coefficient = 0.35f;      // Air resistance
    float downforce_coefficient = 0.8f;  // Downforce at speed
    float gravity = 9.81f;               // m/s^2
    float boost_regen_rate = 0.15f;      // Boost meter refill per second

    // Steering
    float max_steer_angle = 0.6f;        // rad (~34 deg)
    float steer_speed = 3.0f;            // rad/s at low speed
    float high_speed_steer_mult = 0.4f;  // Steering reduction at max speed
    float steer_return_speed = 5.0f;     // Auto-center speed

    // Drift
    float drift_trigger_angle = 0.35f;   // rad (20 deg) - steer input to start drift
    float drift_steer_multiplier = 2.5f; // Steering boost while drifting
    float drift_charge_rate = 0.6f;      // Charge per second
    float drift_charge_decay = 0.3f;     // Decay when not drifting
    float min_drift_speed = 15.0f;       // Minimum speed to drift
    float drift_drag = 0.15f;            // Extra drag while drifting
    float drift_angle_limit = 0.785f;    // Max drift angle (45 deg)

    // Mini-turbo tiers
    struct MiniTurboTier {
        float charge_required = 0.0f;    // 0-1
        float boost_power = 1.0f;        // Velocity multiplier
        float boost_duration = 0.0f;     // Seconds
        uint32_t color = 0;              // Visual tier indicator
    };
    std::array<MiniTurboTier, 3> mini_turbos = {{
        {0.33f, 1.15f, 1.5f, 0x00FFFF},  // Blue
        {0.66f, 1.30f, 2.0f, 0xFF8800},  // Orange
        {1.00f, 1.50f, 3.0f, 0xFF00FF},  // Pink / Ultra
    }};

    // Jump
    float jump_impulse = 14.0f;          // Upward velocity
    float jump_cooldown = 0.3f;          // Seconds between jumps
    float air_control = 0.25f;           // Steering effectiveness in air
    float air_drag = 0.02f;              // Air drag
    float gravity_multiplier = 1.0f;     // Gravity scale

    // Bumping / collision
    float bump_force = 8000.0f;          // Impulse on kart-kart collision
    float wall_bump_dampening = 0.3f;    // Velocity retention on wall hit
    float min_bump_speed = 5.0f;         // Min relative speed for bump

    // Boost pads
    float boost_pad_power = 1.8f;        // Speed multiplier
    float boost_pad_duration = 2.5f;     // Seconds

    // Respawn
    float respawn_invulnerable_time = 1.5f;
    float respawn_launch_speed = 25.0f;
};

// ============================================================================
// Kart State - Authoritative gameplay state per kart
// ============================================================================
struct KartState {
    // Identity
    uint32_t entity_id = UINT32_MAX;
    uint32_t player_id = UINT32_MAX; // For multiplayer

    // Transform
    Vec3 position = Vec3(0.0f, 0.0f, 0.0f);
    Quat rotation = IdentityQuat();
    Vec3 velocity = Vec3(0.0f, 0.0f, 0.0f);
    Vec3 angular_velocity = Vec3(0.0f, 0.0f, 0.0f);

    // Track position
    uint32_t current_segment = UINT32_MAX;
    float segment_progress = 0.0f;  // 0-1 along current segment
    float lap_progress = 0.0f;      // 0-1 around track
    uint32_t current_lap = 0;
    uint32_t last_checkpoint = UINT32_MAX;

    // Driving state
    enum class DrivingState : uint8_t {
        Grounded,
        Drifting,
        Boosting,
        Airborne,
        Respawning,
        Stunned,
    } driving_state = DrivingState::Grounded;

    // Drift system
    struct DriftState {
        bool active = false;
        float charge = 0.0f;        // 0-1 drift charge
        float max_charge = 1.0f;
        float charge_rate = 0.5f;   // Per second
        float release_boost = 0.0f; // Boost power on release
        Vec3 drift_direction = Vec3(0.0f, 0.0f, 0.0f);
        float drift_angle = 0.0f;   // Current drift angle (deg)
        float max_drift_angle = 45.0f;
        uint32_t drift_tier = 0;    // 0=none, 1=blue, 2=orange, 3=pink
    } drift;

    // Boost system
    struct BoostState {
        float boost_meter = 0.0f;     // 0-1
        float max_boost = 1.0f;
        float regen_rate = 0.15f;     // Per second
        bool boosting = false;
        float boost_time_remaining = 0.0f;
        float boost_multiplier = 1.5f;
    } boost;

    // Combat state
    struct CombatState {
        bool alive = true;
        uint32_t kills = 0;
        uint32_t deaths = 0;
        float respawn_timer = 0.0f;
        uint32_t respawn_anchor = UINT32_MAX;
        uint64_t epoch = 0;           // Incremented on respawn for instant sync
        bool invulnerable = false;
        float invulnerable_timer = 0.0f;
        Vec3 last_shot_direction = Vec3(0.0f, 0.0f, 0.0f);
        float last_shot_time = -INF;
        float fire_cooldown = 0.0f;
    } combat;

    // Aiming (for combat while driving)
    struct AimState {
        Vec3 aim_direction = Vec3(0.0f, 0.0f, 1.0f); // World space
        float pitch = 0.0f;   // Up/down from forward
        float yaw = 0.0f;     // Left/right from forward
        float max_pitch = 45.0f * DEG2RAD;
        float max_yaw = 90.0f * DEG2RAD;
        bool aiming = false;
        float aim_assist_strength = 0.0f;
    } aim;

    // Input state (authoritative)
    struct InputState {
        float throttle = 0.0f;      // -1 to 1
        float steer = 0.0f;         // -1 to 1
        bool drift = false;
        bool boost = false;
        bool jump = false;
        bool fire = false;
        float aim_pitch = 0.0f;
        float aim_yaw = 0.0f;
    } input;

    // Physics config (per-kart customization)
    KartPhysicsConfig physics;

    // Methods
    Vec3 GetForward() const { return rotation * Vec3(0, 0, 1); }
    Vec3 GetRight() const { return rotation * Vec3(1, 0, 0); }
    Vec3 GetUp() const { return rotation * Vec3(0, 1, 0); }

    float GetSpeed() const { return Length(velocity); }
    float GetSpeedKPH() const { return GetSpeed() * 3.6f; }

    bool IsGrounded() const { return driving_state == DrivingState::Grounded || driving_state == DrivingState::Drifting; }
    bool IsAirborne() const { return driving_state == DrivingState::Airborne; }
    bool IsDrifting() const { return driving_state == DrivingState::Drifting; }
    bool IsBoosting() const { return driving_state == DrivingState::Boosting; }
    bool IsRespawning() const { return driving_state == DrivingState::Respawning; }
    bool IsAlive() const { return combat.alive; }

    // Serialize for network (compact)
    struct NetworkSnapshot {
        Vec3 position;
        Quat rotation;
        Vec3 velocity;
        uint32_t segment;
        float segment_progress;
        uint32_t lap;
        uint8_t driving_state;
        uint8_t drift_tier;
        float boost_meter;
        bool alive;
        uint64_t epoch;
    };
    NetworkSnapshot ToSnapshot() const;
};

// ============================================================================
// Race Manager - Race state, scoring, mode logic
// ============================================================================
enum class RaceMode : uint8_t {
    StandardRace,       // Finish position only
    CombatRace,         // Position + kills
    PureCombat,         // Kills only (deathmatch on track)
    TimeTrial,          // Single player, no combat
    Elimination,        // Last place eliminated each lap
    TeamCombat,         // Team kills + position
};

struct RaceConfig {
    RaceMode mode = RaceMode::CombatRace;
    uint32_t total_laps = 3;
    uint32_t max_players = 8;
    float respawn_time = 2.0f;          // Seconds before auto-respawn
    float invulnerable_time = 1.5f;     // Seconds after respawn
    bool friendly_fire = false;
    int points_per_kill = 100;
    int points_per_position[8] = {100, 75, 60, 50, 40, 30, 20, 10};
    float race_time_limit = 300.0f;     // 5 minutes max
};

struct RaceState {
    RaceConfig config;
    float race_timer = 0.0f;
    bool race_started = false;
    bool race_finished = false;
    uint32_t winner_id = UINT32_MAX;
    std::vector<uint32_t> finish_order;

    // Per-kart race data
    struct KartRaceData {
        uint32_t kart_id = UINT32_MAX;
        uint32_t position = 0;       // 1-based race position
        uint32_t laps_completed = 0;
        float lap_progress = 0.0f;
        float best_lap_time = INF;
        float current_lap_time = 0.0f;
        int score = 0;
        uint32_t kills = 0;
        uint32_t deaths = 0;
    };
    std::vector<KartRaceData> karts;

    // Methods
    void UpdatePositions(const TrackGraph& track);
    void OnKartFinish(uint32_t kart_id, float finish_time);
    void OnKill(uint32_t killer_id, uint32_t victim_id);
    void OnDeath(uint32_t victim_id);
    bool IsRaceOver() const;
};

} // namespace kartgib