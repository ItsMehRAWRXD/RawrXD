#version 450

#define PI 3.14159265359

struct GlobalUniforms {
    mat4 view;
    mat4 proj;
    mat4 view_proj;
    vec3 camera_pos;
    float time;
    vec3 sun_direction;
    float sun_intensity;
    vec3 ambient_color;
    float ambient_intensity;
    vec3 point_light_positions[16];
    vec4 point_light_colors[16];
    float point_light_ranges[16];
    int point_light_count;
};

layout(set = 0, binding = 0) uniform GlobalBlock { GlobalUniforms globals; };

layout(location = 0) in vec3 world_pos;
layout(location = 1) in vec3 world_normal;
layout(location = 2) in vec2 uv;
layout(location = 3) in vec4 vertex_color;
layout(location = 4) in float material_id;

layout(location = 0) out vec4 out_color;

vec3 ACESFilm(vec3 x) {
    float a = 2.51, b = 0.03, c = 2.43, d = 0.59, e = 0.14;
    return clamp((x * (a * x + b)) / (x * (c * x + d) + e), 0.0, 1.0);
}

vec3 GammaCorrect(vec3 color) { return pow(color, vec3(1.0 / 2.2)); }

void main() {
    vec3 color = vec3(0.0, 1.0, 1.0);
    color = ACESFilm(color);
    color = GammaCorrect(color);
    out_color = vec4(color, 1.0);
}