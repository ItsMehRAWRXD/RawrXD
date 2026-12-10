#include "renderer/world_dress_renderer.h"
#include "core/log.h"

namespace kartgib {

namespace {

// A unit box: one metre on a side, centred on the origin. Every dressing
// prop is an instance of this, sized by its transform's scale. One mesh
// means the whole dressing is a single indexed draw.
MeshData MakeUnitBox() {
    MeshData mesh;
    mesh.name = "unit_box";

    const Vec3 h(0.5f, 0.5f, 0.5f);
    const Vec3 n[6] = {
        Vec3(0.0f, 0.0f, 1.0f),   // +Z
        Vec3(0.0f, 0.0f, -1.0f),  // -Z
        Vec3(1.0f, 0.0f, 0.0f),   // +X
        Vec3(-1.0f, 0.0f, 0.0f),  // -X
        Vec3(0.0f, 1.0f, 0.0f),   // +Y
        Vec3(0.0f, -1.0f, 0.0f),  // -Y
    };

    // The corners, wound so the front face is counter-clockwise when seen
    // from outside, which is the pipeline's front-face convention.
    const Vec3 corners[8] = {
        Vec3(-h.x, -h.y, -h.z),
        Vec3(h.x, -h.y, -h.z),
        Vec3(h.x, h.y, -h.z),
        Vec3(-h.x, h.y, -h.z),
        Vec3(-h.x, -h.y, h.z),
        Vec3(h.x, -h.y, h.z),
        Vec3(h.x, h.y, h.z),
        Vec3(-h.x, h.y, h.z),
    };

    // Six faces, each four corners and one normal.
    const int faces[6][4] = {
        {4, 5, 6, 7},   // +Z
        {1, 0, 3, 2},   // -Z
        {5, 1, 2, 6},   // +X
        {0, 4, 7, 3},   // -X
        {3, 7, 6, 2},   // +Y
        {0, 1, 5, 4},   // -Y
    };

    for (int f = 0; f < 6; ++f) {
        const uint32_t base = static_cast<uint32_t>(mesh.vertices.size());
        const Vec2 uvs[4] = {Vec2(0, 0), Vec2(1, 0), Vec2(1, 1), Vec2(0, 1)};

        for (int c = 0; c < 4; ++c) {
            Vertex v;
            v.position = corners[faces[f][c]];
            v.normal = n[f];
            v.uv = uvs[c];
            v.color = Vec4(1.0f, 1.0f, 1.0f, 1.0f);
            mesh.vertices.push_back(v);
        }

        mesh.indices.push_back(base + 0);
        mesh.indices.push_back(base + 1);
        mesh.indices.push_back(base + 2);
        mesh.indices.push_back(base + 0);
        mesh.indices.push_back(base + 2);
        mesh.indices.push_back(base + 3);
    }

    for (const auto& v : mesh.vertices) mesh.bounds.Expand(v.position);
    return mesh;
}

// The material for a prop type. The colour comes from the prop's tint, so
// the materials differ only in their surface treatment.
uint32_t MaterialForType(DressPropType type) {
    switch (type) {
        case DressPropType::KerbRed:
        case DressPropType::KerbWhite:
            return WorldDressRenderer::kMaterialKerb;
        case DressPropType::CentreDash:
        case DressPropType::EdgeLine:
            return WorldDressRenderer::kMaterialLine;
        default:
            return WorldDressRenderer::kMaterialDressing;
    }
}

} // namespace

bool WorldDressRenderer::Initialise(Renderer* renderer) {
    if (!renderer) return false;
    renderer_ = renderer;

    unit_box_mesh_ = renderer_->CreateMesh(MakeUnitBox());
    meshes_.push_back(unit_box_mesh_);

    // White base colours: the per-prop tint supplies the actual colour, and
    // the material supplies the surface treatment.
    materials_.push_back(renderer_->CreateMaterial(Material{
        Vec4(1.0f, 1.0f, 1.0f, 1.0f), 0.0f, 0.70f, 0.0f, UINT32_MAX, SurfaceStyle::Plain}));
    materials_.push_back(renderer_->CreateMaterial(Material{
        Vec4(1.0f, 1.0f, 1.0f, 1.0f), 0.0f, 0.60f, 0.0f, UINT32_MAX, SurfaceStyle::Kerb}));
    materials_.push_back(renderer_->CreateMaterial(Material{
        Vec4(1.0f, 1.0f, 1.0f, 1.0f), 0.0f, 0.55f, 0.0f, UINT32_MAX, SurfaceStyle::PaintedLine}));

    KG_INFO("World dress renderer ready: {} meshes, {} materials", meshes_.size(), materials_.size());
    return true;
}

void WorldDressRenderer::Render() {
    if (!renderer_ || manifest_.props.empty()) return;

    // The dressing is grouped by material, because the material is part of
    // the draw: a change of material is a change of descriptor set.
    for (uint32_t m = 0; m < kMaterialCount; ++m) {
        for (const auto& prop : manifest_.props) {
            if (MaterialForType(prop.type) != m) continue;

            MeshInstance inst;
            inst.mesh_id = (prop.mesh_id != UINT32_MAX) ? prop.mesh_id : unit_box_mesh_;
            inst.material_id = m;
            inst.transform = prop.transform;
            inst.flags = 0;
            inst.tint = prop.tint;
            renderer_->SubmitMesh(inst);
        }
    }
}

} // namespace kartgib
