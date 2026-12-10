#version 450

// Common definitions shared between shaders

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

struct MaterialUniforms {
    vec4 base_color;
    float metallic;
    float roughness;
    float emissive;
    int texture_id;
};

struct InstanceData {
    mat4 model;
    vec4 color;
    uint material_id;
    uint flags;
    vec2 pad;
};

#define PI 3.14159265359

// BRDF functions
vec3 F_Schlick(vec3 f0, float f) {
    return f0 + (1.0 - f0) * pow(1.0 - f, 5.0);
}

float D_GGX(float NdotH, float roughness) {
    float a = roughness * roughness;
    float a2 = a * a;
    float denom = NdotH * NdotH * (a2 - 1.0) + 1.0;
    return a2 / (PI * denom * denom);
}

float V_SmithGGX(float NdotV, float NdotL, float roughness) {
    float k = (roughness + 1.0) * (roughness + 1.0) / 8.0;
    float vis_v = NdotV / (NdotV * (1.0 - k) + k);
    float vis_l = NdotL / (NdotL * (1.0 - k) + k);
    return vis_v * vis_l;
}

vec3 BRDF(vec3 N, vec3 V, vec3 L, vec3 f0, float roughness, float metallic) {
    vec3 H = normalize(V + L);
    float NdotH = max(dot(N, H), 0.0);
    float NdotV = max(dot(N, V), 0.0);
    float NdotL = max(dot(N, L), 0.0);
    
    vec3 F = F_Schlick(f0, NdotH);
    float D = D_GGX(NdotH, roughness);
    float V_term = V_SmithGGX(NdotV, NdotL, roughness);
    
    vec3 specular = F * D * V_term * (1.0 / max(4.0 * NdotV * NdotL, 0.001));
    vec3 diffuse = (1.0 - F) * (1.0 - metallic) / PI;
    
    return (diffuse + specular) * NdotL;
}

// Lighting
vec3 CalculateLighting(vec3 world_pos, vec3 normal, vec3 view_dir, MaterialUniforms mat) {
    vec3 f0 = mix(vec3(0.04), mat.base_color.rgb, mat.metallic);
    vec3 color = vec3(0.0);
    
    // Sun light
    vec3 L = normalize(-globals.sun_direction);
    float NdotL = max(dot(normal, L), 0.0);
    if (NdotL > 0.0) {
        color += BRDF(normal, view_dir, L, f0, mat.roughness, mat.metallic) * globals.sun_intensity;
    }
    
    // Point lights
    for (int i = 0; i < globals.point_light_count; ++i) {
        vec3 light_pos = globals.point_light_positions[i];
        vec3 light_color = globals.point_light_colors[i].rgb;
        float intensity = globals.point_light_colors[i].a;
        float range = globals.point_light_ranges[i];
        
        vec3 to_light = light_pos - world_pos;
        float dist = length(to_light);
        if (dist > range) continue;
        
        vec3 L_point = to_light / dist;
        float attenuation = 1.0 / (1.0 + dist * dist * 0.01);
        float NdotL_point = max(dot(normal, L_point), 0.0);
        
        if (NdotL_point > 0.0) {
            color += BRDF(normal, view_dir, L_point, f0, mat.roughness, mat.metallic) * light_color * intensity * attenuation;
        }
    }
    
    // Ambient
    color += mat.base_color.rgb * globals.ambient_color * globals.ambient_intensity * (1.0 - mat.metallic);
    
    // Emissive
    color += mat.base_color.rgb * mat.emissive;
    
    return color;
}

// Tonemapping
vec3 ACESFilm(vec3 x) {
    float a = 2.51;
    float b = 0.03;
    float c = 2.43;
    float d = 0.59;
    float e = 0.14;
    return clamp((x * (a * x + b)) / (x * (c * x + d) + e), 0.0, 1.0);
}

vec3 GammaCorrect(vec3 color) {
    return pow(color, vec3(1.0 / 2.2));
}