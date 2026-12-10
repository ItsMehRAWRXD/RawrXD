#pragma once

// Renderer-facing data types.
//
// These describe geometry and shading state without naming any graphics API.
// The abstract Renderer in renderer/renderer.h consumes them; the Vulkan
// implementation maps them onto VkBuffers and descriptor sets.

#include "core/kmath.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace kartgib {

struct Vertex {
    Vec3 position;
    Vec3 normal;
    Vec2 uv;
    Vec4 color = Vec4(1.0f, 1.0f, 1.0f, 1.0f);
};

struct MeshData {
    std::vector<Vertex> vertices;
    std::vector<uint32_t> indices;
    AABB bounds;
    std::string name;
};

// Surface styles. The procedural detail in the fragment shader is selected
// by this, so a material can look like asphalt, a painted line or a scuffed
// kerb without any texture upload.
enum class SurfaceStyle : uint32_t {
    Plain = 0,
    Asphalt = 1,
    PaintedLine = 2,
    Kerb = 3,
};

struct Material {
    Vec4 base_color = Vec4(1.0f, 1.0f, 1.0f, 1.0f);
    float metallic = 0.0f;
    float roughness = 0.5f;
    float emissive = 0.0f;
    uint32_t texture_id = UINT32_MAX;
    SurfaceStyle surface_style = SurfaceStyle::Plain;
};

enum class MeshFlags : uint32_t {
    None = 0,
    Static = 1 << 0,
    Dynamic = 1 << 1,
    Transparent = 1 << 2,
    Emissive = 1 << 3,
    NoCull = 1 << 4,
    Wireframe = 1 << 5,
};

inline MeshFlags operator|(MeshFlags a, MeshFlags b) {
    return static_cast<MeshFlags>(static_cast<uint32_t>(a) | static_cast<uint32_t>(b));
}

inline bool HasFlag(MeshFlags flags, MeshFlags flag) {
    return (static_cast<uint32_t>(flags) & static_cast<uint32_t>(flag)) != 0;
}

struct MeshInstance {
    uint32_t mesh_id = UINT32_MAX;
    uint32_t material_id = UINT32_MAX;
    Mat4 transform;
    uint32_t flags = 0;
    // Per-instance tint, multiplied with the vertex colour. This is how the
    // player kart is made visually distinct from the field.
    Vec4 tint = Vec4(1.0f, 1.0f, 1.0f, 1.0f);
};

// Per-instance vertex data.
//
// This is delivered through a second vertex buffer with an instance step
// rate, which is the standard Vulkan way to instance. The alternative -- a
// storage buffer indexed by gl_InstanceIndex -- requires the
// vertexPipelineStoresAndAtomics feature, which is not available everywhere.
struct InstanceVertex {
    Vec4 model0;   // model matrix, row 0
    Vec4 model1;   // model matrix, row 1
    Vec4 model2;   // model matrix, row 2
    Vec4 model3;   // model matrix, row 3
    Vec4 color;    // per-instance tint
};

struct FrameStats {
    uint32_t draw_calls = 0;
    uint32_t triangles = 0;
    uint32_t instances = 0;
    uint32_t pipeline_binds = 0;
    uint32_t vertex_buffer_binds = 0;
    uint32_t index_buffer_binds = 0;
    uint32_t descriptor_set_binds = 0;
    uint32_t sky_draws = 0;
    float gpu_time_ms = 0.0f;
    float cpu_time_ms = 0.0f;
};

} // namespace kartgib
