#include "core/kmath.hpp"
#include "track/track_builder.h"
#include "track/track_data.h"
#include "core/log.h"

#include <algorithm>

namespace kartgib {

// ============================================================================
// TrackBuilder Implementation
// ============================================================================

TrackBuilder& TrackBuilder::Straight(float length, float width) {
    int segments = std::max(1, static_cast<int>(length / 20.0f)); // 20m per segment
    float seg_len = length / segments;
    
    for (int i = 0; i < segments; ++i) {
        Node node;
        node.position = current_pos_;
        node.forward = current_forward_;
        node.up = current_up_;
        node.width = width;
        node.banking = 0.0f;
        node.flags = TrackSegmentFlags::None;
        if (i == 0 && nodes_.empty()) node.flags |= TrackSegmentFlags::StartFinish;
        AddNode(node);
        Advance(seg_len);
    }
    return *this;
}

TrackBuilder& TrackBuilder::Corner(float radius, float angle_deg, float width, float banking) {
    float angle_rad = angle_deg * DEG2RAD;
    int segments = std::max(2, static_cast<int>(std::abs(angle_rad) * radius / 10.0f));
    float seg_angle = angle_rad / segments;
    float seg_len = radius * std::abs(seg_angle);
    
    for (int i = 0; i < segments; ++i) {
        Node node;
        node.position = current_pos_;
        node.forward = current_forward_;
        node.up = current_up_;
        node.width = width;
        node.banking = banking;
        node.flags = TrackSegmentFlags::Corner;
        
        if (std::abs(angle_deg) >= 150.0f) node.flags |= TrackSegmentFlags::Hairpin;
        else if (std::abs(angle_deg) >= 90.0f) node.flags |= TrackSegmentFlags::Corner;
        else node.flags |= TrackSegmentFlags::Chicane;
        
        AddNode(node);
        
        // Turn
        Vec3 right = Cross(current_forward_, current_up_);
        current_forward_ = RotateVector(current_forward_, current_up_, seg_angle);
        current_forward_ = Normalize(current_forward_);
        current_up_ = RotateVector(current_up_, current_up_, seg_angle);
        current_up_ = Normalize(current_up_);
        
        Advance(seg_len);
    }
    return *this;
}

TrackBuilder& TrackBuilder::Chicane(float radius, float separation, float width) {
    // Left-right-left chicane
    Corner(radius, 45.0f, width, 0.0f);
    Straight(separation, width);
    Corner(radius, -90.0f, width, 0.0f);
    Straight(separation, width);
    Corner(radius, 45.0f, width, 0.0f);
    return *this;
}

TrackBuilder& TrackBuilder::Hairpin(float radius, float width, float banking) {
    return Corner(radius, 180.0f, width, banking);
}

TrackBuilder& TrackBuilder::Ramp(float length, float height, float width) {
    int segments = std::max(2, static_cast<int>(length / 10.0f));
    float seg_len = length / segments;
    float height_per_seg = height / segments;
    
    for (int i = 0; i < segments; ++i) {
        Node node;
        node.position = current_pos_;
        node.forward = current_forward_;
        node.up = current_up_;
        node.width = width;
        node.banking = 0.0f;
        node.flags = TrackSegmentFlags::JumpRamp;
        AddNode(node);
        
        // Elevate
        current_pos_ += current_up_ * height_per_seg;
        Advance(seg_len);
    }
    return *this;
}

TrackBuilder& TrackBuilder::Tunnel(float length, float width, float height) {
    int segments = std::max(1, static_cast<int>(length / 20.0f));
    float seg_len = length / segments;
    
    for (int i = 0; i < segments; ++i) {
        Node node;
        node.position = current_pos_;
        node.forward = current_forward_;
        node.up = current_up_;
        node.width = width;
        node.banking = 0.0f;
        node.flags = TrackSegmentFlags::Tunnel;
        AddNode(node);
        Advance(seg_len);
    }
    return *this;
}

TrackBuilder& TrackBuilder::ShortcutEntrance() {
    if (!nodes_.empty()) {
        nodes_.back().flags |= TrackSegmentFlags::ShortcutEntrance;
    }
    return *this;
}

TrackBuilder& TrackBuilder::ShortcutExit() {
    if (!nodes_.empty()) {
        nodes_.back().flags |= TrackSegmentFlags::ShortcutExit;
    }
    return *this;
}

TrackBuilder& TrackBuilder::ShortcutSegment(float length, float width, float difficulty) {
    int segments = std::max(1, static_cast<int>(length / 15.0f));
    float seg_len = length / segments;
    
    for (int i = 0; i < segments; ++i) {
        Node node;
        node.position = current_pos_;
        node.forward = current_forward_;
        node.up = current_up_;
        node.width = width;
        node.banking = 0.0f;
        node.flags = TrackSegmentFlags::Shortcut | TrackSegmentFlags::AlternateRoute;
        if (difficulty > 0.7f) node.flags |= TrackSegmentFlags::Hazardous;
        if (difficulty > 0.5f) node.flags |= TrackSegmentFlags::RequiresDrift;
        AddNode(node);
        Advance(seg_len);
    }
    return *this;
}

TrackBuilder& TrackBuilder::SniperStraight(float length, float width) {
    int segments = std::max(2, static_cast<int>(length / 25.0f));
    float seg_len = length / segments;
    
    for (int i = 0; i < segments; ++i) {
        Node node;
        node.position = current_pos_;
        node.forward = current_forward_;
        node.up = current_up_;
        node.width = width;
        node.banking = 0.0f;
        node.flags = TrackSegmentFlags::SniperStraight | TrackSegmentFlags::Straight;
        AddNode(node);
        Advance(seg_len);
    }
    return *this;
}

TrackBuilder& TrackBuilder::BoostPad(float length) {
    int segments = std::max(1, static_cast<int>(length / 10.0f));
    float seg_len = length / segments;
    
    for (int i = 0; i < segments; ++i) {
        Node node;
        node.position = current_pos_;
        node.forward = current_forward_;
        node.up = current_up_;
        node.width = current_width_;
        node.banking = 0.0f;
        node.flags = TrackSegmentFlags::BoostPad;
        AddNode(node);
        Advance(seg_len);
    }
    return *this;
}

TrackBuilder& TrackBuilder::Checkpoint() {
    if (!nodes_.empty()) {
        nodes_.back().flags |= TrackSegmentFlags::Checkpoint;
    }
    return *this;
}

TrackBuilder& TrackBuilder::CloseLoop(float radius) {
    if (nodes_.empty()) return *this;

    const Vec3 start_forward = nodes_.front().forward;
    const Vec3 start_position = nodes_.front().position;

    // Signed angle from the current heading to a target heading, in this
    // basis (forward = +Z, right = +X).
    auto heading_delta_to = [&](const Vec3& target) {
        const float d = Dot(current_forward_, target);
        const float c = current_forward_.z * target.x - current_forward_.x * target.z;
        return std::atan2(c, d) * RAD2DEG;
    };

    // 1. Turn to face the start point.
    const Vec3 to_start = start_position - current_pos_;
    if (Length(to_start) > 1.0f) {
        const float face = heading_delta_to(Normalize(to_start));
        if (std::abs(face) > 1.0f) {
            Corner(radius, face, current_width_, 0.15f);
        }
    }

    // 2. Straight to the start point, distance recomputed after the turn.
    const float gap = Length(start_position - current_pos_);
    if (gap > 1.0f) {
        Straight(gap, current_width_);
    }

    // 3. Final alignment with the start heading.
    const float final_turn = heading_delta_to(start_forward);
    if (std::abs(final_turn) > 1.0f) {
        Corner(radius, final_turn, current_width_, 0.15f);
    }

    // 4. Final positional correction.
    const float residual_gap = Length(start_position - current_pos_);
    if (residual_gap > 1.0f) {
        const Vec3 correction = start_position - current_pos_;
        if (Length(correction) > 1.0f) {
            const float face = heading_delta_to(Normalize(correction));
            if (std::abs(face) > 1.0f) {
                Corner(radius, face, current_width_, 0.1f);
            }
            const float gap2 = Length(start_position - current_pos_);
            if (gap2 > 1.0f) {
                Straight(gap2, current_width_);
            }
        }
    }

    const float residual = Length(start_position - current_pos_);
    const float heading_error = heading_delta_to(start_forward);
    KG_INFO("Track loop closed: residual {:.2f}m, heading error {:.2f} deg",
            residual, heading_error);
    if (residual > 50.0f) {
        KG_WARN("Loop closure residual is large ({:.1f}m) - the layout spirals "
                "away from its start and should be reshaped", residual);
    }
    return *this;
}

void TrackBuilder::AddNode(const Node& node) {
    nodes_.push_back(node);
}

void TrackBuilder::Advance(float distance) {
    current_pos_ += current_forward_ * distance;
    track_length_ += distance;
}

void TrackBuilder::Turn(float angle_rad) {
    Vec3 right = Cross(current_forward_, current_up_);
    current_forward_ = RotateVector(current_forward_, current_up_, angle_rad);
    current_forward_ = Normalize(current_forward_);
    current_up_ = RotateVector(current_up_, current_up_, angle_rad);
    current_up_ = Normalize(current_up_);
}

void TrackBuilder::Bank(float angle_rad) {
    Vec3 right = Cross(current_forward_, current_up_);
    current_up_ = RotateVector(current_up_, current_forward_, angle_rad);
    current_up_ = Normalize(current_up_);
}

void TrackBuilder::Elevate(float height) {
    current_pos_ += current_up_ * height;
}

Mat4 TrackBuilder::GetNodeTransform(const Node& node) const {
    Vec3 right = Cross(node.forward, node.up);
    right = Normalize(right);
    Vec3 corrected_up = Cross(right, node.forward);
    
    Mat4 m(1.0f);
    m[0][0] = right.x;     m[0][1] = right.y;     m[0][2] = right.z;     m[0][3] = 0;
    m[1][0] = corrected_up.x; m[1][1] = corrected_up.y; m[1][2] = corrected_up.z; m[1][3] = 0;
    m[2][0] = node.forward.x; m[2][1] = node.forward.y; m[2][2] = node.forward.z; m[2][3] = 0;
    m[3][0] = node.position.x; m[3][1] = node.position.y; m[3][2] = node.position.z; m[3][3] = 1;
    return m;
}

// ============================================================================
// Build Track Graph
// ============================================================================

TrackGraph TrackBuilder::Build(const std::string& name) {
    TrackGraph graph;
    graph.name = name;
    graph.segments.reserve(nodes_.size());
    
    float accumulated_dist = 0.0f;
    
    for (size_t i = 0; i < nodes_.size(); ++i) {
        TrackSegment seg;
        seg.id = static_cast<uint32_t>(i);
        seg.flags = nodes_[i].flags;
        seg.segment_length = 20.0f; // Default, will be refined
        
        // Set type based on flags
        if (HasFlag(seg.flags, TrackSegmentFlags::StartFinish)) seg.type = TrackSegment::Type::StartFinish;
        else if (HasFlag(seg.flags, TrackSegmentFlags::Shortcut)) seg.type = TrackSegment::Type::Shortcut;
        else if (HasFlag(seg.flags, TrackSegmentFlags::JumpRamp)) seg.type = TrackSegment::Type::Ramp;
        else if (HasFlag(seg.flags, TrackSegmentFlags::Tunnel)) seg.type = TrackSegment::Type::Tunnel;
        else if (HasFlag(seg.flags, TrackSegmentFlags::SniperStraight)) seg.type = TrackSegment::Type::Straight;
        else if (HasFlag(seg.flags, TrackSegmentFlags::Hairpin)) seg.type = TrackSegment::Type::Hairpin;
        else if (HasFlag(seg.flags, TrackSegmentFlags::Corner)) seg.type = TrackSegment::Type::Corner;
        else if (HasFlag(seg.flags, TrackSegmentFlags::Chicane)) seg.type = TrackSegment::Type::Chicane;
        else seg.type = TrackSegment::Type::Straight;
        
        // Connectivity
        if (i > 0) seg.AddPrev(static_cast<uint32_t>(i - 1));
        if (i + 1 < nodes_.size()) seg.AddNext(static_cast<uint32_t>(i + 1));
        
        // Loop back for circuit
        if (i == nodes_.size() - 1 && nodes_.size() > 2) {
            seg.AddNext(0);
        }
        
        // Distance from start
        seg.distance_from_start = accumulated_dist;
        
        // Real node spacing, so the ground query can tell where along the
        // segment the kart is.
        seg.segment_length = (i + 1 < nodes_.size())
                                 ? Length(nodes_[i + 1].position - nodes_[i].position)
                                 : 20.0f;
        accumulated_dist += seg.segment_length;
        
        // Bounds for the drivable surface.
        //
        // These are deliberately a thin slab around the road, not a tall box.
        // A tall box would occlude every horizontal railgun shot with the
        // shooter's own segment, and would make ground detection meaningless.
        float half_w = nodes_[i].width * 0.5f;
        Vec3 right = Cross(nodes_[i].forward, nodes_[i].up);
        right = Normalize(right) * half_w;

        const Vec3 node_pos = nodes_[i].position;
        const Vec3 next_pos = node_pos + nodes_[i].forward * seg.segment_length;
        const float road_half_height = 0.5f;

        seg.bounds = AABB(
            node_pos - right - Vec3(0.0f, road_half_height, 0.0f),
            node_pos + right + Vec3(0.0f, road_half_height, 0.0f));
        seg.bounds.Expand(next_pos - right - Vec3(0.0f, road_half_height, 0.0f));
        seg.bounds.Expand(next_pos + right + Vec3(0.0f, road_half_height, 0.0f));
        seg.bounding_sphere.center = seg.bounds.Center();
        seg.bounding_sphere.radius = Length(seg.bounds.Extents());
        
        // Authoritative drivable height for this segment.
        seg.surface_y = nodes_[i].position.y;
        seg.node_y = nodes_[i].position.y;
        seg.forward = nodes_[i].forward;
        seg.up = nodes_[i].up;
        seg.right = Normalize(Cross(nodes_[i].forward, nodes_[i].up));
        seg.half_width = nodes_[i].width * 0.5f;
        seg.node_position = nodes_[i].position;
        seg.next_position = (i + 1 < nodes_.size()) ? nodes_[i + 1].position : nodes_[i].position;
        
        // Racing line: the node position plus a lookahead along the segment.
        // Bots steer toward these points, so an empty racing line means bots
        // never actually drive.
        seg.racing_line_points.push_back(nodes_[i].position);
        seg.racing_line_points.push_back(nodes_[i].position + nodes_[i].forward * seg.segment_length);
        
        // Target speed: slower through tight corners, flat out on straights.
        float target_speed = 48.0f;
        if (seg.type == TrackSegment::Type::Hairpin) target_speed = 24.0f;
        else if (seg.type == TrackSegment::Type::Corner) target_speed = 36.0f;
        else if (seg.type == TrackSegment::Type::Chicane) target_speed = 30.0f;
        else if (seg.type == TrackSegment::Type::Ramp) target_speed = 40.0f;
        else if (seg.type == TrackSegment::Type::Tunnel) target_speed = 44.0f;
        seg.recommended_speed = target_speed;
        seg.racing_line_speeds.push_back(target_speed);
        seg.racing_line_speeds.push_back(target_speed);
        
        graph.segments.push_back(seg);
    }
    
    // Connect last to first for circuit
    if (graph.segments.size() > 2) {
        graph.segments[0].AddPrev(static_cast<uint32_t>(graph.segments.size() - 1));
    }
    
    // Find start/finish
    for (size_t i = 0; i < graph.segments.size(); ++i) {
        if (HasFlag(graph.segments[i].flags, TrackSegmentFlags::StartFinish)) {
            graph.start_segment = static_cast<uint32_t>(i);
            break;
        }
    }
    if (graph.start_segment == UINT32_MAX && !graph.segments.empty()) {
        graph.start_segment = 0;
        graph.segments[0].flags |= TrackSegmentFlags::StartFinish;
    }
    
    // Collect checkpoints
    for (size_t i = 0; i < graph.segments.size(); ++i) {
        if (HasFlag(graph.segments[i].flags, TrackSegmentFlags::Checkpoint) ||
            HasFlag(graph.segments[i].flags, TrackSegmentFlags::StartFinish)) {
            graph.checkpoint_segments.push_back(static_cast<uint32_t>(i));
        }
    }
    
    // Total length
    graph.total_length = accumulated_dist;
    
    // World bounds
    for (const auto& seg : graph.segments) {
        graph.world_bounds.Expand(seg.bounds);
    }
    
    // Create respawn anchors at checkpoints
    for (uint32_t cp_id : graph.checkpoint_segments) {
        const auto& seg = graph.segments[cp_id];
        RespawnAnchor anchor;
        anchor.id = static_cast<uint32_t>(graph.respawn_anchors.size());
        
        // The anchor sits on the road surface and faces along the track, so
        // a respawned kart resumes driving forward instead of being dropped
        // in and immediately falling off.
        const Vec3 forward = (seg.racing_line_points.size() > 1)
                                 ? Normalize(seg.racing_line_points[1] - seg.racing_line_points[0])
                                 : Vec3(0.0f, 0.0f, 1.0f);
        anchor.forward = forward;
        anchor.up = Vec3(0.0f, 1.0f, 0.0f);
        anchor.position = Vec3(seg.bounds.Center().x,
                                seg.surface_y + 0.2f,
                                seg.bounds.Center().z);
        anchor.rotation = IdentityQuat();
        anchor.track_segment = cp_id;
        anchor.track_progress = 0.5f;
        anchor.safe_region = AABB(
            seg.bounds.min + Vec3(2.0f, 0.0f, 2.0f),
            seg.bounds.max - Vec3(2.0f, 0.0f, 2.0f));
        anchor.spawn_velocity = forward * 25.0f;
        anchor.spawn_speed = 25.0f;
        anchor.visibility_set = seg.visibility_set;
        anchor.priority = (HasFlag(seg.flags, TrackSegmentFlags::StartFinish)) ? 0 : 5;
        anchor.flags = RespawnAnchor::Flags::Primary | RespawnAnchor::Flags::Shielded;
        
        graph.respawn_anchors.push_back(anchor);
    }
    
    // Link respawn anchors to segments
    for (size_t i = 0; i < graph.segments.size(); ++i) {
        auto& seg = graph.segments[i];
        seg.respawn_anchor_begin = UINT32_MAX;
        seg.respawn_anchor_count = 0;
        
        for (size_t j = 0; j < graph.respawn_anchors.size(); ++j) {
            if (graph.respawn_anchors[j].track_segment == static_cast<uint32_t>(i)) {
                if (seg.respawn_anchor_begin == UINT32_MAX) {
                    seg.respawn_anchor_begin = static_cast<uint32_t>(j);
                }
                seg.respawn_anchor_count++;
            }
        }
    }
    
    // Build acceleration structures
    TrackQuerySystem query_system;
    query_system.graph = &graph;
    query_system.BuildAccelerationStructures();
    
    KG_INFO("Built track '{}': {} segments, {} checkpoints, {} respawn anchors, {:.0f}m length",
            name, graph.segments.size(), graph.checkpoint_segments.size(), 
            graph.respawn_anchors.size(), graph.total_length);
    
    return graph;
}

// ============================================================================
// Mesh Generation
// ============================================================================

std::vector<TrackBuilder::MeshOutput> TrackBuilder::GenerateMeshes(const TrackGraph& graph, float tessellation) {
    std::vector<MeshOutput> outputs;
    outputs.reserve(graph.segments.size());

    // The geometry is derived from the graph, not from this builder's node
    // list. The builder is routinely constructed empty and handed a
    // finished graph, so reading its own nodes here would index an empty
    // vector.
    const int res = std::max(2, static_cast<int>(4 * tessellation));
    const int ring = res + 1;   // vertices per cross-section

    for (size_t i = 0; i < graph.segments.size(); ++i) {
        const auto& seg = graph.segments[i];

        // The far end of this segment's cross-section. For the last segment
        // it is extrapolated along the tangent.
        Vec3 far_origin;
        Vec3 far_forward;
        Vec3 far_right;
        Vec3 far_up;
        float far_half_width;

        if (i + 1 < graph.segments.size()) {
            const auto& next = graph.segments[i + 1];
            far_origin = next.node_position;
            far_forward = next.forward;
            far_right = next.right;
            far_up = next.up;
            far_half_width = next.half_width;
        } else {
            const float length = (seg.segment_length > 0.0f) ? seg.segment_length : 20.0f;
            far_origin = seg.node_position + seg.forward * length;
            far_forward = seg.forward;
            far_right = seg.right;
            far_up = seg.up;
            far_half_width = seg.half_width;
        }

        MeshOutput mesh;
        mesh.bounds = seg.bounds;

        // Two cross-sections: at the segment's node and at its far end.
        for (int c = 0; c <= 1; ++c) {
            const Vec3& origin = (c == 0) ? seg.node_position : far_origin;
            const Vec3& right = (c == 0) ? seg.right : far_right;
            const Vec3& up = (c == 0) ? seg.up : far_up;
            const float half_width = (c == 0) ? seg.half_width : far_half_width;

            for (int r = -res / 2; r <= res / 2; ++r) {
                const float t = static_cast<float>(r) / (res / 2);
                const Vec3 pos = origin + right * (t * half_width);

                Vertex v;
                v.position = pos;
                v.normal = up;
                v.uv = Vec2(t * 0.5f + 0.5f, static_cast<float>(c));
                // White, so the material supplies the asphalt colour. The
                // shader multiplies the material colour by the vertex colour,
                // and tinting both would square the albedo.
                v.color = Vec4(1.0f, 1.0f, 1.0f, 1.0f);
                mesh.vertices.push_back(v);
            }
        }

        // Indices: a quad strip between the two cross-sections.
        for (int r = 0; r < res; ++r) {
            const uint32_t a = static_cast<uint32_t>(r);
            const uint32_t b = static_cast<uint32_t>(r + 1);
            const uint32_t cc = static_cast<uint32_t>(r + ring);
            const uint32_t d = static_cast<uint32_t>(r + 1 + ring);

            mesh.indices.push_back(a);
            mesh.indices.push_back(cc);
            mesh.indices.push_back(b);

            mesh.indices.push_back(b);
            mesh.indices.push_back(cc);
            mesh.indices.push_back(d);
        }

        outputs.push_back(std::move(mesh));
    }
    
    return outputs;
}

// ============================================================================
// Preset Tracks
// ============================================================================

namespace preset_tracks {

TrackGraph CreateOvalTrack() {
    TrackBuilder builder;
    
    // Simple oval: two straights, two 180-degree turns
    builder.Straight(200.0f).Checkpoint();           // Start/finish straight
    builder.Corner(50.0f, 180.0f, 14.0f, 0.3f);     // Banked turn 1
    builder.Straight(200.0f).Checkpoint();           // Back straight
    builder.Corner(50.0f, 180.0f, 14.0f, 0.3f);     // Banked turn 2
    
    return builder.Build("Oval Test Track");
}

TrackGraph CreateFigure8Track() {
    TrackBuilder builder;
    
    builder.Straight(100.0f).Checkpoint();           // Start
    builder.Corner(40.0f, 90.0f, 12.0f, 0.2f);
    builder.Straight(80.0f);
    builder.Corner(30.0f, 180.0f, 12.0f, 0.1f);     // Loop 1
    builder.Straight(80.0f);
    builder.Corner(40.0f, -90.0f, 12.0f, 0.2f);     // Crossover
    builder.Straight(100.0f);
    builder.Corner(40.0f, -90.0f, 12.0f, 0.2f);
    builder.Straight(80.0f);
    builder.Corner(30.0f, -180.0f, 12.0f, 0.1f);    // Loop 2
    builder.Straight(80.0f);
    builder.Corner(40.0f, 90.0f, 12.0f, 0.2f);      // Back to start
    
    return builder.Build("Figure-8 Circuit");
}

TrackGraph CreateCombatCircuit() {
    TrackBuilder builder;
    
    // The circuit is laid out as a rounded rectangle: four right-hand turns
    // joined by straights. A layout that spirals away from its own start
    // needs a kilometre-long closing straight, which is not a racecourse.
    //
    // Sector lengths are paired so the loop closes geometrically:
    //   north (+Z) == south (-Z), east (+X) == west (-X)
    
    // === SECTOR A: start/finish straight, running +Z ===
    builder.Straight(100.0f).Checkpoint();            // Start line
    builder.BoostPad(40.0f);                           // Launch boost
    builder.Straight(60.0f);
    builder.SniperStraight(120.0f);                    // Sniper alley
    
    // === TURN 1: onto the east straight ===
    builder.Corner(50.0f, 90.0f, 14.0f, 0.35f);
    
    // === SECTOR B: east straight, running +X ===
    builder.Straight(70.0f);
    builder.Chicane(32.0f, 55.0f, 11.0f);            // Technical S-curve
    builder.Straight(60.0f);
    builder.Tunnel(110.0f, 12.0f, 7.0f);              // Enclosed kill zone
    
    // === TURN 2: onto the south straight ===
    builder.Corner(50.0f, 90.0f, 14.0f, 0.35f);
    
    // === SECTOR C: south straight, running -Z ===
    builder.Straight(80.0f);
    builder.Ramp(70.0f, 6.0f, 14.0f);                 // Jump
    builder.BoostPad(30.0f);                           // Boost on landing
    builder.Straight(40.0f);
    builder.SniperStraight(120.0f);                    // Second sniper alley
    
    // === TURN 3: onto the west straight ===
    builder.Corner(50.0f, 90.0f, 14.0f, 0.35f);
    
    // === SECTOR D: west straight, running -X ===
    builder.Straight(60.0f);
    builder.Corner(26.0f, 90.0f, 11.0f, 0.2f);       // Tight technical corner
    builder.Straight(40.0f);
    builder.BoostPad(30.0f);
    
    // === TURN 4: back onto the start straight ===
    builder.Corner(50.0f, 90.0f, 14.0f, 0.35f);
    
    // === FINAL APPROACH ===
    builder.Straight(40.0f);
    
    // Close the loop geometrically. With a balanced layout this is a short
    // correction, not a kilometre of straight.
    builder.CloseLoop(60.0f);
    
    return builder.Build("Combat Circuit");
}

TrackGraph CreateTechnicalTrack() {
    TrackBuilder builder;
    
    builder.Straight(80.0f).Checkpoint();
    builder.Corner(25.0f, 90.0f, 10.0f, 0.1f);
    builder.Straight(40.0f);
    builder.Corner(20.0f, -90.0f, 10.0f, 0.0f);
    builder.Straight(30.0f);
    builder.Chicane(18.0f, 30.0f, 9.0f);
    builder.Straight(40.0f);
    builder.Hairpin(15.0f, 10.0f, 0.0f);
    builder.Straight(50.0f);
    builder.Corner(30.0f, 90.0f, 11.0f, 0.15f);
    builder.Straight(60.0f);
    builder.Corner(28.0f, -90.0f, 11.0f, 0.15f);
    builder.Straight(80.0f);
    builder.CloseLoop(40.0f);
    
    return builder.Build("Technical Circuit");
}

TrackGraph CreateSpeedwayTrack() {
    TrackBuilder builder;
    
    builder.Straight(300.0f).Checkpoint().BoostPad(50.0f).SniperStraight(200.0f);  // Massive straight
    builder.Corner(120.0f, 60.0f, 18.0f, 0.5f);     // High-speed banked
    builder.Straight(200.0f).SniperStraight(200.0f);
    builder.Corner(100.0f, -90.0f, 16.0f, 0.4f);
    builder.Straight(250.0f).BoostPad(40.0f).SniperStraight(250.0f);
    builder.Corner(150.0f, -60.0f, 18.0f, 0.5f);
    builder.Straight(150.0f);
    builder.CloseLoop(80.0f);
    
    return builder.Build("Speedway");
}

} // namespace preset_tracks

} // namespace kartgib