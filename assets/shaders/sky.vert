#version 450

// KartGib sky.
//
// A fullscreen triangle with no vertex buffer: the sky is a direction, not
// geometry. The vertex index expands to the clip-space triangle directly,
// and the fragment shader reconstructs the view ray from the camera basis.

layout(location = 0) out vec2 v_ndc;

void main() {
    // Three vertices cover the screen: (-1,-1), (3,-1), (-1,3).
    vec2 p = vec2(float((gl_VertexIndex << 1) & 2), float(gl_VertexIndex & 2));
    v_ndc = p * 2.0 - 1.0;

    // Depth 1 with w = 1 puts the sky at the far plane, and the pipeline
    // disables depth writes, so it never occludes anything.
    gl_Position = vec4(v_ndc, 1.0, 1.0);
}
