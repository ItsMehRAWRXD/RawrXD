#pragma once

// Track chunk renderer.
//
// Works against the abstract Renderer so it is independent of the graphics
// backend. Chunks are grouped by visibility set and frustum-culled per frame.

#include "renderer/renderer.h"
#include "track/track_data.h"

#include <array>
#include <cstdint>
#include <vector>

namespace kartgib {

class TrackRenderer {
public:
    struct TrackChunk {
        AABB bounds;
        uint32_t mesh_id = UINT32_MAX;
        uint32_t material_id = 0;
        uint32_t visibility_set = UINT32_MAX;
    };

    explicit TrackRenderer(Renderer* renderer) : renderer_(renderer) {}
    ~TrackRenderer() = default;

    void BuildFromTrackGraph(const TrackGraph& graph);
    void Render(const std::array<Plane, 6>& frustum);
    void RenderAll();

    uint32_t GetVisibleChunkCount() const { return static_cast<uint32_t>(visible_chunks_.size()); }
    uint32_t GetChunkCount() const { return static_cast<uint32_t>(segment_draws_.size()); }

private:
    Renderer* renderer_ = nullptr;

    // One entry per segment that has geometry. The segment's own bounds are
    // used for culling, and the mesh is drawn with an identity transform
    // because the mesh already carries world-space positions.
    struct SegmentDraw {
        AABB bounds;
        uint32_t mesh_id = UINT32_MAX;
        uint32_t material_id = 0;
    };
    std::vector<SegmentDraw> segment_draws_;
    std::vector<uint32_t> visible_chunks_;
};

} // namespace kartgib
