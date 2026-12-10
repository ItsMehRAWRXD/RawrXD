#version 450

// KartGib sky fragment shader.
//
// A procedural gradient with a hazy horizon band and a sun disc. No texture
// and no render target: the sky is a function of the view direction.
//
// The camera basis arrives in the global uniform block, so the ray is
// reconstructed from the same basis the camera used, which keeps the sky
// locked to the view even when the projection changes.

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
    // Camera basis for reconstructing the view ray.
    vec4 camera_basis0;            // xyz = forward, w = tan(fov/2)
    vec4 camera_basis1;            // xyz = right,   w = aspect
    vec4 camera_basis2;            // xyz = up,      w = unused
};

layout(set = 0, binding = 0) uniform GlobalBlock { GlobalUniforms globals; };

layout(location = 0) in vec2 v_ndc;
layout(location = 0) out vec4 out_color;

void main() {
    const vec3 forward = globals.camera_basis0.xyz;
    const vec3 right   = globals.camera_basis1.xyz;
    const vec3 up      = globals.camera_basis2.xyz;
    const float tan_half_fov = globals.camera_basis0.w;
    const float aspect      = globals.camera_basis1.w;

    // Vulkan's NDC has -1 at the top of the screen, so the vertical term is
    // negated relative to the world up vector.
    vec2 ndc = v_ndc;
    vec3 dir = normalize(forward
                       + right * (ndc.x * tan_half_fov * aspect)
                       + up   * (-ndc.y * tan_half_fov));

    const float height = clamp(dir.y, -1.0, 1.0);

    // Zenith to horizon gradient.
    const vec3 zenith  = vec3(0.09, 0.16, 0.34);
    const vec3 mid     = vec3(0.30, 0.42, 0.60);
    const vec3 horizon = vec3(0.66, 0.70, 0.76);

    float t = pow(clamp(height, 0.0, 1.0), 0.55);
    vec3 color = mix(mix(horizon, mid, smoothstep(0.0, 0.35, t)), zenith, smoothstep(0.25, 1.0, t));

    // Atmospheric haze: a bright band that hugs the horizon, which is what
    // gives the scene a sense of distance.
    float haze = 1.0 - clamp(abs(height) * 5.0, 0.0, 1.0);
    color = mix(color, vec3(0.72, 0.75, 0.80), haze * 0.65);

    // Below the horizon the sky darkens into the ground haze.
    color = mix(color, vec3(0.16, 0.17, 0.20), clamp(-height * 3.0, 0.0, 1.0));

    // The sun: a tight disc plus a broad glow, in the key light's direction.
    vec3 sun_dir = normalize(globals.sun_direction_intensity.xyz);
    float sun_dot = max(dot(dir, -sun_dir), 0.0);
    color += vec3(1.0, 0.88, 0.70) * pow(sun_dot, 900.0) * 6.0;
    color += vec3(1.0, 0.82, 0.60) * pow(sun_dot, 12.0) * 0.14;

    // The swapchain is an sRGB format, so the hardware does the linear to
    // sRGB encoding. No gamma correction here.
    out_color = vec4(color, 1.0);
}
