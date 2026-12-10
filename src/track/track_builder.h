#pragma once

#include "core/kmath.hpp"
#include "renderer/types.h"
#include "track/track_data.h"

#include <string>
#include <vector>

namespace kartgib {

// ============================================================================
// Track Builder - Procedural track generation for testing
// ============================================================================

class TrackBuilder {
public:
    struct Node {
        Vec3 position;
        Vec3 forward;
        Vec3 up = Vec3(0, 1, 0);
        float width = 12.0f;        // Track width
        float banking = 0.0f;       // Banking angle (radians)
        TrackSegmentFlags flags = TrackSegmentFlags::None;
    };

    TrackBuilder() = default;

    // Add a straight segment
    TrackBuilder& Straight(float length, float width = 12.0f);
    
    // Add a corner (constant radius)
    TrackBuilder& Corner(float radius, float angle_deg, float width = 12.0f, float banking = 0.0f);
    
    // Add a chicane (S-curve)
    TrackBuilder& Chicane(float radius, float separation, float width = 12.0f);
    
    // Add a hairpin turn
    TrackBuilder& Hairpin(float radius, float width = 12.0f, float banking = 0.0f);
    
    // Add a ramp/jump
    TrackBuilder& Ramp(float length, float height, float width = 12.0f);
    
    // Add a tunnel section
    TrackBuilder& Tunnel(float length, float width = 12.0f, float height = 6.0f);
    
    // Add a shortcut branch
    TrackBuilder& ShortcutEntrance();
    TrackBuilder& ShortcutExit();
    TrackBuilder& ShortcutSegment(float length, float width = 8.0f, float difficulty = 0.5f);

    // Add sniper straight (long sightline)
    TrackBuilder& SniperStraight(float length, float width = 14.0f);

    // Add boost pad
    TrackBuilder& BoostPad(float length = 10.0f);

    // Add checkpoint
    TrackBuilder& Checkpoint();

    // Close the circuit geometrically.
    //
    // The track graph always loops the last segment back to the first, but
    // that only means something if the geometry does too. Without this the
    // kart drives off the end of the last node into empty space while the
    // graph insists it is back at the start line.
    TrackBuilder& CloseLoop(float radius = 45.0f);

    // Build the track graph
    TrackGraph Build(const std::string& name = "Test Track");

    // Mesh generation
    //
    // MeshData lives in renderer/types.h, which is graphics-API agnostic: it
    // only describes vertices, indices and bounds. The track builder can
    // therefore emit geometry without depending on any renderer backend.
    struct MeshOutput {
        std::vector<Vertex> vertices;
        std::vector<uint32_t> indices;
        AABB bounds;
    };
    std::vector<MeshOutput> GenerateMeshes(const TrackGraph& graph, float tessellation = 1.0f);

private:
    std::vector<Node> nodes_;
    Vec3 current_pos_ = Vec3(0, 0, 0);
    Vec3 current_forward_ = Vec3(0, 0, 1);
    Vec3 current_up_ = Vec3(0, 1, 0);
    float current_width_ = 12.0f;
    float track_length_ = 0.0f;

    void AddNode(const Node& node);
    void Advance(float distance);
    void Turn(float angle_rad);
    void Bank(float angle_rad);
    void Elevate(float height);
    
    Mat4 GetNodeTransform(const Node& node) const;
};

// ============================================================================
// Preset Tracks
// ============================================================================

namespace preset_tracks {

// Simple oval for testing basics
TrackGraph CreateOvalTrack();

// Figure-8 with crossover
TrackGraph CreateFigure8Track();

// Combat-focused track with all features
TrackGraph CreateCombatCircuit();

// Technical track with tight corners
TrackGraph CreateTechnicalTrack();

// Long high-speed track
TrackGraph CreateSpeedwayTrack();

} // namespace preset_tracks

} // namespace kartgib