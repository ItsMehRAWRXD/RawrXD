#pragma once

// Game world.
//
// This header depends only on the abstract Renderer and the platform-agnostic
// InputSystem. It contains no Win32 or Vulkan types, so the gameplay layer can
// be hosted by any backend.

#include "core/input.h"
#include "core/kmath.hpp"
#include "gameplay/camera.h"
#include "gameplay/combat_system.h"
#include "gameplay/kart_physics.h"
#include "renderer/renderer.h"
#include "renderer/track_renderer.h"
#include "renderer/world_dress_renderer.h"
#include "track/track_data.h"

#include <memory>
#include <vector>

namespace kartgib {

class GameWorld {
public:
    GameWorld();
    ~GameWorld();

    GameWorld(const GameWorld&) = delete;
    GameWorld& operator=(const GameWorld&) = delete;

    bool Initialize(Renderer* renderer, InputSystem* input);
    void Shutdown();

    void Update(float dt);
    void Render(Renderer* renderer);
    void HandleInput(InputSystem* input, float dt);

    // ---------------------------------------------------------------------
    // Kart management
    // ---------------------------------------------------------------------
    uint32_t AddKart(const KartPhysicsConfig& config = {});
    void RemoveKart(uint32_t entity_id);
    KartState* GetKart(uint32_t entity_id);
    const std::vector<KartState>& GetKarts() const { return karts_; }
    std::vector<KartState>& GetKarts() { return karts_; }

    // ---------------------------------------------------------------------
    // Track
    // ---------------------------------------------------------------------
    void LoadTrack(const TrackGraph& track);
    const TrackGraph* GetTrack() const { return track_.get(); }
    TrackGraph* GetTrack() { return track_.get(); }

    // ---------------------------------------------------------------------
    // Race
    // ---------------------------------------------------------------------
    void StartRace();
    void EndRace();
    const RaceState& GetRaceState() const { return race_state_; }

    // Pause freezes the simulation but keeps rendering. It exists so the
    // certification gates can capture the same state twice and prove the
    // renderer is deterministic.
    void SetPaused(bool paused) { paused_ = paused; }
    bool IsPaused() const { return paused_; }

    // ---------------------------------------------------------------------
    // Camera
    // ---------------------------------------------------------------------
    void SetCameraTarget(uint32_t kart_id);
    void SetCameraMode(CameraMode mode) { camera_.SetMode(mode); }
    CameraMode GetCameraMode() const { return camera_.GetMode(); }
    const Camera& GetCamera() const { return camera_state_; }
    void UpdateCamera(float dt);

    // ---------------------------------------------------------------------
    // Debug
    // ---------------------------------------------------------------------
    void ToggleDebugDraw() { debug_draw_ = !debug_draw_; }
    bool IsDebugDrawEnabled() const { return debug_draw_; }

    // Telemetry counters. These are what the certification gate reports on,
    // so a failing check says WHY it failed rather than just that it did.
    struct DebugCounters {
        uint32_t frames_simulated = 0;
        uint32_t frames_grounded = 0;
        uint32_t drift_requested = 0;
        uint32_t drift_active = 0;
        uint32_t boost_requested = 0;
        uint32_t boost_active = 0;
        uint32_t fire_requested = 0;
        uint32_t offtrack_respawns = 0;
        uint32_t frames_rendered = 0;
        uint32_t visible_track_segments = 0;
        uint32_t segment_type_counts[8] = {0};
    };
    const DebugCounters& GetDebugCounters() const { return debug_counters_; }
    void ResetDebugCounters() { debug_counters_ = DebugCounters(); }

private:
    std::unique_ptr<TrackGraph> track_;
    TrackQuerySystem track_query_;
    KartPhysics kart_physics_;
    CombatSystem combat_system_;

    std::vector<KartState> karts_;

    // Physics state is per-kart and must persist across frames. Rebuilding it
    // from scratch every frame throws away the smoothed inputs, the drift
    // charge and the ground contact, and the kart never actually accelerates.
    std::vector<KartPhysicsState> phys_states_;

    uint32_t next_entity_id_ = 1;
    uint32_t camera_target_ = UINT32_MAX;

    std::unique_ptr<TrackRenderer> track_renderer_;

    // World dressing: static visual geometry derived from the TrackGraph.
    // It is a separate layer from the gameplay effects, and it never touches
    // simulation state.
    std::unique_ptr<WorldDressRenderer> dress_renderer_;
    DressManifest dress_manifest_;

    // The kart body: one mesh, drawn as many instances.
    uint32_t kart_mesh_ = UINT32_MAX;
    uint32_t kart_material_ = 0;

    RaceState race_state_;
    bool race_active_ = false;
    bool paused_ = false;
    float sim_time_ = 0.0f;

    Vec3 camera_position_ = Vec3(0.0f, 10.0f, 20.0f);
    Vec3 camera_target_pos_ = Vec3(0.0f, 0.0f, 0.0f);
    CameraController camera_;
    Camera camera_state_;
    float camera_distance_ = 8.0f;
    float camera_height_ = 3.0f;
    float camera_yaw_ = 0.0f;
    float camera_pitch_ = -0.3f;

    bool debug_draw_ = false;
    DebugCounters debug_counters_;

    // Helpers
    void BuildTrackMeshes(Renderer* renderer);
    MeshData BuildKartMesh() const;
    void UpdateKarts(float dt);
    void CheckCollisions();
    void CheckTrackBoundaries();
    void UpdateRace(float dt);
    void GenerateAIInput(KartState& kart, KartState::InputState& input, float dt);
};

} // namespace kartgib
