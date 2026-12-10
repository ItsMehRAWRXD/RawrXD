#include "core/kmath.hpp"
#include "track/track_data.h"
#include "core/log.h"

#include <algorithm>
#include <functional>
#include <queue>
#include <stack>

namespace kartgib {

// ============================================================================
// BVH Construction
// ============================================================================

struct BVHBuildNode {
    AABB bounds;
    uint32_t left = UINT32_MAX;
    uint32_t right = UINT32_MAX;
    uint32_t first_segment = UINT32_MAX;
    uint32_t segment_count = 0;
    uint32_t depth = 0;
    bool is_leaf = false;
};

void TrackQuerySystem::BuildAccelerationStructures() {
    if (!graph || graph->segments.empty()) {
        KG_WARN("Cannot build acceleration structures: empty track graph");
        return;
    }

    KG_INFO("Building BVH for {} segments...", graph->segments.size());

    // The BVH partitions a permutation of the segment indices. Leaves hold a
    // contiguous range of that permutation, so a leaf test is a range walk.
    //
    // (The previous implementation stored the first segment id in the node
    // and assumed the following ids were contiguous. The SAH build reorders
    // segments, so that assumption silently returned the wrong segments --
    // which corrupted both ground detection and every line-of-sight test.)
    std::vector<uint32_t> indices;
    indices.reserve(graph->segments.size());
    for (uint32_t i = 0; i < graph->segments.size(); ++i) {
        if (graph->segments[i].bounds.IsValid()) indices.push_back(i);
    }

    if (indices.empty()) {
        KG_WARN("No segment has valid bounds; BVH not built");
        return;
    }

    std::vector<BVHBuildNode> build_nodes;
    build_nodes.reserve(indices.size() * 2);

    // Recursive SAH build over a range of `indices`.
    std::function<uint32_t(uint32_t, uint32_t, uint32_t)> build =
        [&](uint32_t first, uint32_t count, uint32_t depth) -> uint32_t {
            BVHBuildNode node;
            node.depth = depth;

            if (count <= 4) {
                node.is_leaf = true;
                node.first_segment = first;
                node.segment_count = count;
                for (uint32_t i = 0; i < count; ++i) {
                    node.bounds.Expand(graph->segments[indices[first + i]].bounds);
                }
                const uint32_t node_idx = static_cast<uint32_t>(build_nodes.size());
                build_nodes.push_back(node);
                return node_idx;
            }

            // Find the best SAH split along the widest axis.
            AABB centroid_bounds;
            for (uint32_t i = 0; i < count; ++i) {
                centroid_bounds.Expand(graph->segments[indices[first + i]].bounds.Center());
            }
            const Vec3 extent = centroid_bounds.Extents();
            const int axis = (extent.x > extent.y)
                                 ? ((extent.x > extent.z) ? 0 : 2)
                                 : ((extent.y > extent.z) ? 1 : 2);

            std::sort(indices.begin() + first, indices.begin() + first + count,
                      [&](uint32_t a, uint32_t b) {
                          return graph->segments[a].bounds.Center()[axis] <
                                 graph->segments[b].bounds.Center()[axis];
                      });

            // Evaluate the split cost, then fall back to a median split.
            float best_cost = INF;
            uint32_t best_mid = first + count / 2;

            AABB left_bounds;
            for (uint32_t i = first; i < first + count; ++i) {
                left_bounds.Expand(graph->segments[indices[i]].bounds);
            }
            const float parent_area = left_bounds.SurfaceArea();

            AABB running;
            for (uint32_t i = first; i < first + count - 1; ++i) {
                running.Expand(graph->segments[indices[i]].bounds);
                const uint32_t left_n = i - first + 1;
                const uint32_t right_n = count - left_n;

                AABB right_bounds;
                for (uint32_t j = i + 1; j < first + count; ++j) {
                    right_bounds.Expand(graph->segments[indices[j]].bounds);
                }

                const float area = running.SurfaceArea() + right_bounds.SurfaceArea();
                if (area <= EPSILON) continue;
                const float cost = (running.SurfaceArea() * left_n + right_bounds.SurfaceArea() * right_n) / area;
                if (cost < best_cost) {
                    best_cost = cost;
                    best_mid = i + 1;
                }
            }
            (void)parent_area;

            const uint32_t left_count = best_mid - first;
            const uint32_t right_count = count - left_count;
            if (left_count == 0 || right_count == 0) {
                const uint32_t mid = first + count / 2;
                const uint32_t l = build(first, mid - first, depth + 1);
                const uint32_t r = build(mid, count - (mid - first), depth + 1);
                node.left = l;
                node.right = r;
                node.bounds = build_nodes[l].bounds;
                node.bounds.Expand(build_nodes[r].bounds);
                const uint32_t node_idx = static_cast<uint32_t>(build_nodes.size());
                build_nodes.push_back(node);
                return node_idx;
            }

            const uint32_t l = build(first, left_count, depth + 1);
            const uint32_t r = build(best_mid, right_count, depth + 1);
            node.left = l;
            node.right = r;
            node.bounds = build_nodes[l].bounds;
            node.bounds.Expand(build_nodes[r].bounds);

            const uint32_t node_idx = static_cast<uint32_t>(build_nodes.size());
            build_nodes.push_back(node);
            return node_idx;
        };

    graph->bvh_root = build(0, static_cast<uint32_t>(indices.size()), 0);

    // Publish the permutation and the node array.
    graph->bvh_indices = indices;
    graph->bvh_nodes.resize(build_nodes.size());

    uint32_t max_depth = 0;
    uint32_t leaf_count = 0;
    for (size_t i = 0; i < build_nodes.size(); ++i) {
        TrackGraph::BVHNode& dst = graph->bvh_nodes[i];
        const BVHBuildNode& src = build_nodes[i];
        dst.bounds = src.bounds;
        dst.left = src.left;
        dst.right = src.right;
        dst.first_segment = src.first_segment;
        dst.segment_count = src.segment_count;
        dst.depth = src.depth;
        dst.is_leaf = src.is_leaf;

        max_depth = (src.depth > max_depth) ? src.depth : max_depth;
        if (src.is_leaf) ++leaf_count;
    }

    KG_INFO("BVH built: {} nodes, {} leaves, {} segments, height {}",
            graph->bvh_nodes.size(), leaf_count, indices.size(), max_depth);
}

// ============================================================================
// Raycasting
// ============================================================================

TrackQuerySystem::RayHit TrackQuerySystem::Raycast(const Ray& ray, float max_distance) const {
    RayHit best_hit;
    best_hit.distance = max_distance;

    if (!graph || graph->bvh_root == UINT32_MAX) return best_hit;

    std::stack<uint32_t> stack;
    stack.push(graph->bvh_root);

    while (!stack.empty()) {
        uint32_t node_idx = stack.top();
        stack.pop();

        const auto& node = graph->bvh_nodes[node_idx];

        float t_min, t_max;
        if (!node.bounds.RayIntersect(ray, t_min, t_max)) continue;
        if (t_min > max_distance) continue;

        if (node.is_leaf) {
            // Test segments in this leaf. The leaf references a contiguous
            // range of the BVH index permutation.
            for (uint32_t i = 0; i < node.segment_count; ++i) {
                const uint32_t perm_idx = node.first_segment + i;
                if (perm_idx >= graph->bvh_indices.size()) continue;
                const uint32_t seg_idx = graph->bvh_indices[perm_idx];
                if (seg_idx >= graph->segments.size()) continue;

                const auto& seg = graph->segments[seg_idx];
                
                // Test against segment bounds first
                float seg_t_min, seg_t_max;
                if (!seg.bounds.RayIntersect(ray, seg_t_min, seg_t_max)) continue;
                if (seg_t_min < 0.0f) seg_t_min = 0.0f;
                if (seg_t_min > best_hit.distance) continue;

                // TODO: Narrow phase against collision mesh
                // For now, use bounds as proxy
                if (seg_t_min < best_hit.distance) {
                    best_hit.distance = seg_t_min;
                    best_hit.segment_id = seg_idx;
                    best_hit.position = ray.At(seg_t_min);
                    best_hit.normal = Vec3(0, 1, 0); // Placeholder
                    best_hit.hit = true;
                }
            }
        } else {
            // Traverse children - closer first
            float t_left_min, t_left_max, t_right_min, t_right_max;
            bool hit_left = graph->bvh_nodes[node.left].bounds.RayIntersect(ray, t_left_min, t_left_max);
            bool hit_right = graph->bvh_nodes[node.right].bounds.RayIntersect(ray, t_right_min, t_right_max);

            if (hit_left && hit_right) {
                if (t_left_min < t_right_min) {
                    stack.push(node.right);
                    stack.push(node.left);
                } else {
                    stack.push(node.left);
                    stack.push(node.right);
                }
            } else if (hit_left) {
                stack.push(node.left);
            } else if (hit_right) {
                stack.push(node.right);
            }
        }
    }

    return best_hit;
}

TrackQuerySystem::RayHit TrackQuerySystem::RaycastCombat(const Ray& ray, float max_distance,
                                                          const std::vector<uint32_t>& ignore_kart_ids) const {
    // For now, same as regular raycast
    // TODO: Add kart hitboxes
    return Raycast(ray, max_distance);
}

// ============================================================================
// Spatial Queries
// ============================================================================

void TrackQuerySystem::QuerySegmentsInSphere(const Sphere& sphere, 
                                              std::vector<uint32_t>& out_segments) const {
    if (!graph || graph->bvh_root == UINT32_MAX) return;

    std::stack<uint32_t> stack;
    stack.push(graph->bvh_root);

    while (!stack.empty()) {
        uint32_t node_idx = stack.top();
        stack.pop();

        const auto& node = graph->bvh_nodes[node_idx];

        if (!sphere.Intersects(node.bounds)) continue;

        if (node.is_leaf) {
            for (uint32_t i = 0; i < node.segment_count; ++i) {
                const uint32_t perm_idx = node.first_segment + i;
                if (perm_idx >= graph->bvh_indices.size()) continue;
                const uint32_t seg_idx = graph->bvh_indices[perm_idx];
                if (seg_idx < graph->segments.size() &&
                    sphere.Intersects(graph->segments[seg_idx].bounds)) {
                    out_segments.push_back(seg_idx);
                }
            }
        } else {
            stack.push(node.left);
            stack.push(node.right);
        }
    }
}

void TrackQuerySystem::QuerySegmentsInFrustum(const std::array<Plane, 6>& frustum,
                                               std::vector<uint32_t>& out_segments) const {
    if (!graph || graph->bvh_root == UINT32_MAX) return;

    auto box_in_frustum = [&](const AABB& box) -> bool {
        for (const auto& plane : frustum) {
            Vec3 p = box.min;
            if (plane.normal.x >= 0) p.x = box.max.x;
            if (plane.normal.y >= 0) p.y = box.max.y;
            if (plane.normal.z >= 0) p.z = box.max.z;
            if (plane.GetDistance(p) < 0) return false;
        }
        return true;
    };

    std::stack<uint32_t> stack;
    stack.push(graph->bvh_root);

    while (!stack.empty()) {
        uint32_t node_idx = stack.top();
        stack.pop();

        const auto& node = graph->bvh_nodes[node_idx];

        if (!box_in_frustum(node.bounds)) continue;

        if (node.is_leaf) {
            for (uint32_t i = 0; i < node.segment_count; ++i) {
                const uint32_t perm_idx = node.first_segment + i;
                if (perm_idx >= graph->bvh_indices.size()) continue;
                const uint32_t seg_idx = graph->bvh_indices[perm_idx];
                if (seg_idx < graph->segments.size() &&
                    box_in_frustum(graph->segments[seg_idx].bounds)) {
                    out_segments.push_back(seg_idx);
                }
            }
        } else {
            stack.push(node.left);
            stack.push(node.right);
        }
    }
}

// ============================================================================
// Line of Sight / Sightlines
// ============================================================================

bool TrackQuerySystem::HasLineOfSight(const Vec3& from, const Vec3& to, float max_distance) const {
    Ray ray{from, SafeNormalize(to - from)};
    float dist = Distance(from, to);
    if (dist > max_distance) return false;

    RayHit hit = Raycast(ray, dist - 0.1f); // Small epsilon
    return !hit.hit;
}

TrackQuerySystem::LOSResult TrackQuerySystem::CheckLineOfSight(const Vec3& from, const Vec3& to, 
                                                                float max_distance) const {
    LOSResult result;
    Ray ray{from, SafeNormalize(to - from)};
    float dist = Distance(from, to);
    if (dist > max_distance) {
        result.blocked = true;
        result.block_distance = max_distance;
        return result;
    }

    RayHit hit = Raycast(ray, dist - 0.1f);
    result.blocked = hit.hit;
    result.block_distance = hit.distance;
    result.blocking_segment = hit.segment_id;
    result.block_point = hit.position;
    return result;
}

// ============================================================================
// Visibility Sets (PVS)
// ============================================================================

const std::vector<uint32_t>* TrackQuerySystem::GetVisibilitySet(uint32_t segment_id) const {
    if (!graph || segment_id >= graph->segments.size()) return nullptr;
    uint32_t vs_idx = graph->segments[segment_id].visibility_set;
    if (vs_idx >= graph->visibility_sets.size()) return nullptr;
    return &graph->visibility_sets[vs_idx];
}

bool TrackQuerySystem::CanSeeSegment(uint32_t from_segment, uint32_t to_segment) const {
    const auto* vs = GetVisibilitySet(from_segment);
    if (!vs) return false;
    return std::find(vs->begin(), vs->end(), to_segment) != vs->end();
}

void TrackQuerySystem::GetVisibleSegments(uint32_t from_segment, 
                                           std::vector<uint32_t>& out_segments) const {
    const auto* vs = GetVisibilitySet(from_segment);
    if (vs) {
        out_segments.insert(out_segments.end(), vs->begin(), vs->end());
    }
}

// ============================================================================
// TrackGraph Methods
// ============================================================================

uint32_t TrackGraph::FindSegmentAt(const Vec3& position) const {
    if (!bvh_nodes.empty() && bvh_root != UINT32_MAX) {
        Sphere query_sphere{position, 5.0f}; // 5m radius
        std::vector<uint32_t> candidates;
        
        // Use a temporary query system
        TrackQuerySystem query{const_cast<TrackGraph*>(this)};
        query.QuerySegmentsInSphere(query_sphere, candidates);

        // Find closest by distance to segment center
        float best_dist = INF;
        uint32_t best_seg = UINT32_MAX;
        for (uint32_t seg_id : candidates) {
            const auto& seg = segments[seg_id];
            float dist = Distance(position, seg.bounds.Center());
            if (dist < best_dist) {
                best_dist = dist;
                best_seg = seg_id;
            }
        }
        return best_seg;
    }
    return UINT32_MAX;
}

uint32_t TrackGraph::FindSegmentUnder(const Vec3& position, uint32_t hint_segment) const {
    if (segments.empty()) return UINT32_MAX;

    // The hint is the segment the kart was last on, so the search stays
    // local. A kart moves at most a segment or two between frames.
    const uint32_t kSearchRadius = 3;

    uint32_t best = UINT32_MAX;
    float best_score = INF;

    const uint32_t hint = (hint_segment < segments.size()) ? hint_segment : 0;
    const uint32_t lo = (hint > kSearchRadius) ? (hint - kSearchRadius) : 0;
    const uint32_t hi = std::min<uint32_t>(static_cast<uint32_t>(segments.size()),
                                            hint + kSearchRadius + 1);

    for (uint32_t i = lo; i < hi; ++i) {
        const auto& seg = segments[i];

        const Vec3 offset = position - seg.node_position;
        const float along = Dot(offset, seg.forward);
        const float across = Dot(offset, seg.right);

        if (std::abs(across) > seg.half_width) continue;

        // The segment covers the road from its node to the next one.
        const float length = (seg.segment_length > 0.0f) ? seg.segment_length : 20.0f;
        if (along < -length * 0.5f || along > length * 1.5f) continue;

        // The road climbs and falls, so the drivable height is interpolated
        // between the two nodes. Scoring against the interpolated height
        // picks the right segment on a ramp instead of the one the kart has
        // already left.
        const float t = Clamp(along / length, 0.0f, 1.0f);
        const float surface = Lerp(seg.node_position.y, seg.next_position.y, t);
        const float height_error = std::abs(position.y - surface);

        // Prefer the segment whose road centre the kart is closest to.
        const float score = std::abs(across) + height_error * 2.0f;
        if (score < best_score) {
            best_score = score;
            best = i;
        }
    }

    return best;
}

float TrackGraph::GetSurfaceHeight(uint32_t segment_id, const Vec3& position) const {
    if (segment_id >= segments.size()) return 0.0f;
    const auto& seg = segments[segment_id];

    const Vec3 offset = position - seg.node_position;
    const float along = Dot(offset, seg.forward);
    const float length = (seg.segment_length > 0.0f) ? seg.segment_length : 20.0f;
    const float t = Clamp(along / length, 0.0f, 1.0f);

    return Lerp(seg.node_position.y, seg.next_position.y, t);
}

uint32_t TrackGraph::FindNearestSafeAnchor(const Vec3& position,
                                            const TrackQuerySystem& query,
                                            const std::vector<uint32_t>& enemy_ids) const {
    float best_score = -INF;
    uint32_t best_anchor = UINT32_MAX;

    for (uint32_t i = 0; i < respawn_anchors.size(); ++i) {
        const auto& anchor = respawn_anchors[i];
        
        // Distance score (closer is better)
        float dist = Distance(position, anchor.position);
        float dist_score = 1.0f / (1.0f + dist * 0.1f);

        // Safety check
        bool safe = anchor.IsSafe(position, query, enemy_ids);
        if (!safe) continue;

        // Priority bonus
        float priority_score = (10 - anchor.priority) * 0.1f;

        // Progress bonus (prefer forward progress)
        float progress_score = anchor.track_progress * 0.5f;

        float total_score = dist_score + priority_score + progress_score;

        if (total_score > best_score) {
            best_score = total_score;
            best_anchor = i;
        }
    }

    // Fallback to alternate anchors if primary fails
    if (best_anchor == UINT32_MAX) {
        for (const auto& anchor : respawn_anchors) {
            if (anchor.alternate_anchor != UINT32_MAX) {
                const auto& alt = respawn_anchors[anchor.alternate_anchor];
                if (alt.IsSafe(position, query, enemy_ids)) {
                    return anchor.alternate_anchor;
                }
            }
        }
    }

    return best_anchor;
}

uint32_t TrackGraph::GetNextCheckpoint(uint32_t current_segment) const {
    for (uint32_t cp : checkpoint_segments) {
        const auto& seg = segments[cp];
        if (seg.distance_from_start > segments[current_segment].distance_from_start) {
            return cp;
        }
    }
    // Wrap to first checkpoint (start/finish)
    return checkpoint_segments.empty() ? start_segment : checkpoint_segments[0];
}

float TrackGraph::GetLapProgress(uint32_t segment_id, float segment_progress) const {
    if (segment_id >= segments.size()) return 0.0f;
    const auto& seg = segments[segment_id];
    float dist = seg.distance_from_start + seg.segment_length * segment_progress;
    return total_length > 0.0f ? dist / total_length : 0.0f;
}

// ============================================================================
// RespawnAnchor Methods
// ============================================================================

bool RespawnAnchor::IsVisibleFrom(const Vec3& observer_pos, 
                                   const TrackQuerySystem& query) const {
    return query.HasLineOfSight(observer_pos, position);
}

bool RespawnAnchor::IsSafe(const Vec3& observer_pos,
                            const TrackQuerySystem& query,
                            const std::vector<uint32_t>& enemy_kart_ids) const {
    // Check if any enemy can see this anchor
    for (uint32_t enemy_id : enemy_kart_ids) {
        // TODO: Get enemy position from kart state
        // For now, just check observer position
        if (IsVisibleFrom(observer_pos, query)) {
            return false;
        }
    }

    // Check if in kill zone (sniper straight, tunnel with line of sight)
    // This would need segment flags
    return true;
}

// ============================================================================
// KartState Methods
// ============================================================================

KartState::NetworkSnapshot KartState::ToSnapshot() const {
    NetworkSnapshot snap;
    snap.position = position;
    snap.rotation = rotation;
    snap.velocity = velocity;
    snap.segment = current_segment;
    snap.segment_progress = segment_progress;
    snap.lap = current_lap;
    snap.driving_state = static_cast<uint8_t>(driving_state);
    snap.drift_tier = drift.drift_tier;
    snap.boost_meter = boost.boost_meter;
    snap.alive = combat.alive;
    snap.epoch = combat.epoch;
    return snap;
}

// ============================================================================
// RaceState Methods
// ============================================================================

void RaceState::UpdatePositions(const TrackGraph& track) {
    // Sort by laps completed, then lap progress
    std::sort(karts.begin(), karts.end(), [&](const KartRaceData& a, const KartRaceData& b) {
        if (a.laps_completed != b.laps_completed) {
            return a.laps_completed > b.laps_completed;
        }
        return a.lap_progress > b.lap_progress;
    });

    // Update position numbers
    for (size_t i = 0; i < karts.size(); ++i) {
        karts[i].position = static_cast<uint32_t>(i + 1);
    }
}

void RaceState::OnKartFinish(uint32_t kart_id, float finish_time) {
    auto it = std::find_if(karts.begin(), karts.end(),
        [kart_id](const KartRaceData& k) { return k.kart_id == kart_id; });
    
    if (it != karts.end()) {
        // The lap count is maintained by the caller, which derives it from
        // the kart's own crossing counter. This records the finish order and
        // picks the winner.
        it->best_lap_time = std::min(it->best_lap_time, finish_time);
        it->current_lap_time = 0.0f;

        if (std::find(finish_order.begin(), finish_order.end(), kart_id) == finish_order.end()) {
            finish_order.push_back(kart_id);
        }
        if (winner_id == UINT32_MAX) {
            winner_id = kart_id;
        }
        race_finished = true;
    }
}

void RaceState::OnKill(uint32_t killer_id, uint32_t victim_id) {
    auto killer_it = std::find_if(karts.begin(), karts.end(),
        [killer_id](const KartRaceData& k) { return k.kart_id == killer_id; });
    if (killer_it != karts.end()) {
        killer_it->kills++;
        killer_it->score += config.points_per_kill;
    }
}

void RaceState::OnDeath(uint32_t victim_id) {
    auto victim_it = std::find_if(karts.begin(), karts.end(),
        [victim_id](const KartRaceData& k) { return k.kart_id == victim_id; });
    if (victim_it != karts.end()) {
        victim_it->deaths++;
    }
}

bool RaceState::IsRaceOver() const {
    return race_finished || race_timer >= config.race_time_limit;
}

} // namespace kartgib