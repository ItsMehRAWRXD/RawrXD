#version 450

// KartGib surface vertex shader.
//
// The vertex ABI is 16-byte aligned:
//   offset  0  position  R32G32B32_SFLOAT   (12)
//   offset 12  normal    R32G32B32_SFLOAT   (12)
//   offset 24  uv        R32G32_SFLOAT      (8)
//   offset 32  color     R32G32B32A32_SFLOAT (16)
//   stride   48
//
// Instance data arrives through a second vertex buffer with an instance step
// rate, which is how Vulkan instances geometry. Using a storage buffer
// indexed by gl_InstanceIndex instead would require the
// vertexPipelineStoresAndAtomics feature, which is not available everywhere.

#define PI 3.14159265359

struct GlobalUniforms {
    mat4 view;
    mat4 proj;
    mat4 view_proj;
    vec4 camera_pos_time;          // xyz = camera position, w = time
    vec4 sun_direction_intensity;  // xyz = sun direction, w = intensity
    vec4 ambient_color_intensity;  // rgb = ambient colour, w = intensity
    vec4 point_light_positions[16];// xyz = position, w = range
    vec4 point_light_colors[16];   // rgb = colour, a = intensity
    int point_light_count;
    // The camera basis, so the sky shader can reconstruct the view ray.
    vec4 camera_basis0;            // xyz = forward, w = tan(fov/2)
    vec4 camera_basis1;            // xyz = right,   w = aspect
    vec4 camera_basis2;            // xyz = up,      w = unused
};

struct MaterialUniforms {
    vec4 base_color;
    float metallic;
    float roughness;
    float emissive;
    int texture_id;
};

layout(set = 0, binding = 0) uniform GlobalBlock { GlobalUniforms globals; };
layout(set = 1, binding = 0) uniform MaterialBlock { MaterialUniforms material; };

// Per-vertex.
layout(location = 0) in vec3 in_position;
layout(location = 1) in vec3 in_normal;
layout(location = 2) in vec2 in_uv;
layout(location = 3) in vec4 in_color;

// Per-instance: the model matrix as four rows, then the tint.
layout(location = 4) in vec4 in_model0;
layout(location = 5) in vec4 in_model1;
layout(location = 6) in vec4 in_model2;
layout(location = 7) in vec4 in_model3;
layout(location = 8) in vec4 in_instance_color;

layout(location = 0) out vec3 world_pos;
layout(location = 1) out vec3 world_normal;
layout(location = 2) out vec2 uv;
layout(location = 3) out vec4 vertex_color;
layout(location = 4) out float material_id;

void main() {
    // The model matrix arrives as four rows of a column-major matrix, so it is
    // rebuilt in the same order the CPU writes it.
    mat4 model = mat4(
        vec4(in_model0.x, in_model1.x, in_model2.x, in_model3.x),
        vec4(in_model0.y, in_model1.y, in_model2.y, in_model3.y),
        vec4(in_model0.z, in_model1.z, in_model2.z, in_model3.z),
        vec4(in_model0.w, in_model1.w, in_model2.w, in_model3.w));

    vec4 world_position = model * vec4(in_position, 1.0);
    vec3 world_norm = normalize(mat3(model) * in_normal);

    gl_Position = globals.view_proj * world_position;

    world_pos = world_position.xyz;
    world_normal = world_norm;
    uv = in_uv;
    vertex_color = in_color * in_instance_color;
    material_id = 0.0;
}
