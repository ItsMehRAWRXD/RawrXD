#include "renderer/track_renderer.h"
#include "core/log.h"

namespace kartgib {

void TrackRenderer::BuildFromTrackGraph(const TrackGraph& graph) {
    segment_draws_.clear();

    // One draw entry per segment that has geometry. The meshes carry
    // world-space positions already, so each is drawn with an identity
    // transform.
    for (size_t i = 0; i < graph.segments.size(); ++i) {
        const auto& seg = graph.segments[i];
        if (seg.render_mesh_chunk == UINT32_MAX) continue;

        SegmentDraw draw;
        draw.bounds = seg.bounds;
        draw.mesh_id = seg.render_mesh_chunk;
        draw.material_id = seg.material_id;
        segment_draws_.push_back(draw);
    }

    KG_INFO("Built {} track draw entries from {} segments",
            segment_draws_.size(), graph.segments.size());
}

void TrackRenderer::Render(const std::array<Plane, 6>& frustum) {
    visible_chunks_.clear();
    if (!renderer_) return;

    for (uint32_t i = 0; i < segment_draws_.size(); ++i) {
        const auto& draw = segment_draws_[i];

        // Frustum test: a box is visible if the positive vertex of every
        // plane is on the inside.
        bool visible = true;
        for (const auto& plane : frustum) {
            Vec3 p = draw.bounds.min;
            if (plane.normal.x >= 0.0f) p.x = draw.bounds.max.x;
            if (plane.normal.y >= 0.0f) p.y = draw.bounds.max.y;
            if (plane.normal.z >= 0.0f) p.z = draw.bounds.max.z;
            if (plane.GetDistance(p) < 0.0f) {
                visible = false;
                break;
            }
        }

        if (!visible) continue;

        visible_chunks_.push_back(i);

        MeshInstance inst;
        inst.mesh_id = draw.mesh_id;
        inst.material_id = draw.material_id;
        inst.transform = Mat4();
        inst.flags = static_cast<uint32_t>(MeshFlags::Static);
        renderer_->SubmitMesh(inst);
    }
}

void TrackRenderer::RenderAll() {
    if (!renderer_) return;

    for (const auto& draw : segment_draws_) {
        MeshInstance inst;
        inst.mesh_id = draw.mesh_id;
        inst.material_id = draw.material_id;
        inst.transform = Mat4();
        inst.flags = static_cast<uint32_t>(MeshFlags::Static);
        renderer_->SubmitMesh(inst);
    }
}

} // namespace kartgib
