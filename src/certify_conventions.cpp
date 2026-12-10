// KARTGIB_RENDER_CONVENTIONS_001
//
// The permanent invariants behind the rendering.
//
// Defects #24-#29 in the vertical slice were all convention errors, and
// every one of them produced plausible-looking output rather than an error.
// A transposed matrix still returns numbers. A mirrored camera still renders
// a scene. A draw with the wrong firstInstance still issues a draw call.
//
// So the conventions are tested explicitly, once, and the tests stay.
//
//   * left-handed world and body coordinates
//   * the Vulkan NDC depth convention, tested explicitly
//   * the matrix storage and multiplication conventions, documented
//   * oblique transforms in every regression suite
//   * front-face winding and culling tested together
//   * per-instance buffer offsets verified with distinct instances
//   * image-based checks on SPATIAL RELATIONSHIPS, not just colour counts

#include "core/kmath.hpp"
#include "core/log.h"
#include "core/window.h"
#include "platform/win32/win32_window.h"
#include "renderer/renderer.h"
#include "renderer/types.h"
#include "renderer/vulkan_renderer.h"

#include <cstdio>
#include <filesystem>
#include <string>
#include <vector>

using namespace kartgib;

namespace {

struct Check {
    std::string name;
    bool passed = false;
    std::string detail;
};

std::vector<Check> g_checks;

bool Near(float a, float b, float tol = 1e-4f) {
    return std::abs(a - b) <= tol;
}

bool Near(const Vec3& a, const Vec3& b, float tol = 1e-4f) {
    return Near(a.x, b.x, tol) && Near(a.y, b.y, tol) && Near(a.z, b.z, tol);
}

void Record(const std::string& name, bool passed, const std::string& detail = {}) {
    g_checks.push_back(Check{name, passed, detail});
    std::printf("  [%s] %-36s %s\n", passed ? "PASS" : "FAIL", name.c_str(), detail.c_str());
}

// A camera basis, matching the body convention.
struct Basis {
    Vec3 forward = Vec3(0.0f, 0.0f, 1.0f);
    Vec3 right = Vec3(1.0f, 0.0f, 0.0f);
    Vec3 up = Vec3(0.0f, 1.0f, 0.0f);
};

Basis MakeBasis(const Vec3& forward, const Vec3& up_hint) {
    Basis b;
    b.forward = Normalize(forward);
    b.right = Normalize(Cross(up_hint, b.forward));
    b.up = Cross(b.forward, b.right);
    return b;
}

// Build a single quad facing -Z, with the same winding the unit box uses for
// its -Z face. If the winding is wrong the quad is culled and the test
// fails, which is the point.
MeshData MakeTestQuad(float half_size = 0.5f) {
    MeshData mesh;
    mesh.name = "test_quad";

    const Vec3 corners[4] = {
        Vec3(half_size, -half_size, 0.0f),
        Vec3(-half_size, -half_size, 0.0f),
        Vec3(-half_size, half_size, 0.0f),
        Vec3(half_size, half_size, 0.0f),
    };

    for (int c = 0; c < 4; ++c) {
        Vertex v;
        v.position = corners[c];
        v.normal = Vec3(0.0f, 0.0f, -1.0f);
        v.uv = Vec2(float(c == 1 || c == 2), float(c >= 2));
        v.color = Vec4(1.0f, 1.0f, 1.0f, 1.0f);
        mesh.vertices.push_back(v);
    }

    // The winding has to match the pipeline's front-face convention, or the
    // quad is back-face culled and the frame comes out empty. The unit box
    // in the renderer uses the opposite order, because a negative
    // determinant mirrors the winding.
    mesh.indices.push_back(0);
    mesh.indices.push_back(2);
    mesh.indices.push_back(1);
    mesh.indices.push_back(0);
    mesh.indices.push_back(3);
    mesh.indices.push_back(2);

    for (const auto& v : mesh.vertices) mesh.bounds.Expand(v.position);
    return mesh;
}

// A transform for a world-space oriented quad: local +Z is the facing
// direction, local +X is right, local +Y is up.
Mat4 MakeOrientedTransform(const Vec3& right, const Vec3& up, const Vec3& forward,
                           const Vec3& translation, const Vec3& scale) {
    Mat4 m(1.0f);
    m[0][0] = right.x * scale.x;   m[0][1] = up.x * scale.y;    m[0][2] = forward.x * scale.z;  m[0][3] = 0.0f;
    m[1][0] = right.y * scale.x;   m[1][1] = up.y * scale.y;    m[1][2] = forward.y * scale.z;  m[1][3] = 0.0f;
    m[2][0] = right.z * scale.x;   m[2][1] = up.z * scale.y;    m[2][2] = forward.z * scale.z;  m[2][3] = 0.0f;
    m[3][0] = translation.x;       m[3][1] = translation.y;    m[3][2] = translation.z;       m[3][3] = 1.0f;
    return m;
}

struct Ppm {
    uint32_t width = 0;
    uint32_t height = 0;
    std::vector<uint8_t> pixels;

    bool Load(const std::string& path) {
        std::FILE* f = std::fopen(path.c_str(), "rb");
        if (!f) return false;
        char magic[3] = {0};
        int w = 0, h = 0, maxval = 0;
        if (std::fscanf(f, "%2s %d %d %d", magic, &w, &h, &maxval) != 4) {
            std::fclose(f);
            return false;
        }
        int c;
        do { c = std::fgetc(f); } while (c == ' ' || c == '\t' || c == '\n' || c == '\r');
        if (c != EOF) std::ungetc(c, f);
        width = static_cast<uint32_t>(w);
        height = static_cast<uint32_t>(h);
        pixels.resize(static_cast<size_t>(width) * height * 3);
        const size_t read = std::fread(pixels.data(), 1, pixels.size(), f);
        std::fclose(f);
        return read == pixels.size();
    }

    void Sample(uint32_t x, uint32_t y, int& r, int& g, int& b) const {
        const size_t i = (static_cast<size_t>(y) * width + x) * 3;
        if (i + 2 >= pixels.size()) { r = g = b = -1; return; }
        r = pixels[i];
        g = pixels[i + 1];
        b = pixels[i + 2];
    }
};

} // namespace

int main(int argc, char* argv[]) {
    const std::string evidence_dir =
        (argc > 1) ? argv[1] : "certification/evidence";

    std::error_code ec;
    std::filesystem::create_directories(evidence_dir, ec);

    Log::Init(LogLevel::Warn);

    std::printf("==================================================\n");
    std::printf(" KARTGIB_RENDER_CONVENTIONS_001\n");
    std::printf("==================================================\n\n");

    // =====================================================================
    // 1. The body basis is left-handed
    //
    //     forward = +Z, right = +X, up = +Y
    //
    // The right vector is cross(up, forward), NOT cross(forward, up). The
    // two differ in sign, and picking the wrong one mirrors the world.
    // =====================================================================
    {
        const Basis b = MakeBasis(Vec3(0.0f, 0.0f, 1.0f), Vec3(0.0f, 1.0f, 0.0f));

        Record("body_is_left_handed",
               Near(b.right, Vec3(1.0f, 0.0f, 0.0f), 1e-5f) &&
                   Near(b.up, Vec3(0.0f, 1.0f, 0.0f), 1e-5f),
               "right = cross(up, forward) = +X");

        // The wrong order gives the opposite vector, which is the bug.
        const Vec3 wrong = Normalize(Cross(b.forward, b.up));
        Record("wrong_handedness_is_detectable",
               Dot(wrong, b.right) < -0.99f,
               "cross(forward, up) = -X, which is the mirror bug");
    }

    // =====================================================================
    // 2. Matrix storage and multiplication
    //
    // Storage is m[column][row]. The product is
    //     (M*v)[r] = sum_c m[c][r] * v[c]
    // so the ROWS of the matrix are the basis vectors, and a translation
    // lives in the last COLUMN (m[3][0..2]).
    // =====================================================================
    {
        // A translation matrix: the translation is in the last column.
        Mat4 t(1.0f);
        t[3][0] = 10.0f;
        t[3][1] = 20.0f;
        t[3][2] = 30.0f;

        const Vec3 moved = t * Vec3(1.0f, 2.0f, 3.0f);
        Record("translation_is_in_the_last_column",
               Near(moved, Vec3(11.0f, 22.0f, 33.0f), 1e-4f),
               "point + translation");

        // The basis rows: row r is (m[0][r], m[1][r], m[2][r]).
        Mat4 basis(1.0f);
        basis[0][0] = 1.0f; basis[1][1] = 2.0f; basis[2][2] = 3.0f;
        const Vec3 scaled = basis * Vec3(1.0f, 1.0f, 1.0f);
        Record("basis_is_in_the_rows",
               Near(scaled, Vec3(1.0f, 2.0f, 3.0f), 1e-4f),
               "rows scale the axes");
    }

    // =====================================================================
    // 3. Oblique transforms
    //
    // Every off-diagonal term of an axis-aligned rotation is zero, so an
    // axis-aligned test cannot tell a transposed matrix from a correct one.
    // =====================================================================
    {
        const Vec3 axis = Normalize(Vec3(1.0f, 2.0f, 3.0f));
        const Quat q = AngleAxis(0.83f, axis);

        const Vec3 v(0.3f, -0.7f, 1.1f);
        const Vec3 rotated = q * v;
        Record("oblique_rotation_preserves_length",
               Near(Length(rotated), Length(v), 1e-4f),
               "rotating about an oblique axis");

        // The matrix form has to agree with the quaternion form.
        const Mat4 m = Mat4Cast(q);
        Record("oblique_matrix_matches_quaternion",
               Near(m * v, rotated, 1e-4f),
               "Mat4Cast agrees on an oblique axis");

        // A composite rotation, where the terms fill in.
        const Quat composite = AngleAxis(0.7f, Normalize(Vec3(1.0f, 1.0f, 0.0f))) *
                               AngleAxis(-1.2f, Normalize(Vec3(0.0f, 1.0f, 1.0f)));
        Record("composite_matrix_matches_quaternion",
               Near(Mat4Cast(composite) * v, composite * v, 1e-4f),
               "two rotations composed");
    }

    // =====================================================================
    // 4. Vulkan NDC conventions
    //
    //     depth: 0 at the near plane, 1 at the far plane
    //     x:    -1 left,  +1 right
    //     y:    -1 top,   +1 bottom   (framebuffer y runs down)
    // =====================================================================
    {
        // The camera: at the origin, looking down +Z, up +Y.
        const Basis basis = MakeBasis(Vec3(0.0f, 0.0f, 1.0f), Vec3(0.0f, 1.0f, 0.0f));

        const float near_z = 0.1f;
        const float far_z = 100.0f;
        const float f = 1.0f / std::tan(60.0f * DEG2RAD * 0.5f);
        const float aspect = 16.0f / 9.0f;

        Mat4 view(1.0f);
        view[0][0] = basis.right.x;  view[0][1] = basis.up.x;  view[0][2] = basis.forward.x;  view[0][3] = 0.0f;
        view[1][0] = basis.right.y;  view[1][1] = basis.up.y;  view[1][2] = basis.forward.y;  view[1][3] = 0.0f;
        view[2][0] = basis.right.z;  view[2][1] = basis.up.z;  view[2][2] = basis.forward.z;  view[2][3] = 0.0f;
        view[3][0] = 0.0f;          view[3][1] = 0.0f;        view[3][2] = 0.0f;            view[3][3] = 1.0f;

        Mat4 proj(0.0f);
        proj[0][0] = f / aspect;
        proj[1][1] = -f;
        proj[2][2] = far_z / (far_z - near_z);
        proj[2][3] = 1.0f;
        proj[3][2] = -(near_z * far_z) / (far_z - near_z);
        proj[3][3] = 0.0f;

        const Mat4 vp = proj * view;

        auto project = [&](const Vec3& p) {
            const Vec4 clip = vp * Vec4(p, 1.0f);
            return Vec3(clip.x / clip.w, clip.y / clip.w, clip.z / clip.w);
        };

        // Depth: 0 at the near plane, 1 at the far plane.
        const Vec3 at_near = project(basis.forward * near_z);
        const Vec3 at_far = project(basis.forward * far_z);
        Record("ndc_depth_is_zero_to_one",
               Near(at_near.z, 0.0f, 1e-3f) && Near(at_far.z, 1.0f, 1e-3f),
               "near z=" + std::to_string(at_near.z) + ", far z=" + std::to_string(at_far.z));

        // X: -1 left, +1 right.
        const Vec3 to_right = project(basis.forward * 10.0f + basis.right * 1.0f);
        const Vec3 to_left = project(basis.forward * 10.0f - basis.right * 1.0f);
        Record("ndc_x_is_left_negative_right_positive",
               to_right.x > 0.01f && to_left.x < -0.01f,
               "right ndc x=" + std::to_string(to_right.x));

        // Y: -1 top, +1 bottom.
        const Vec3 above = project(basis.forward * 10.0f + basis.up * 1.0f);
        const Vec3 below = project(basis.forward * 10.0f - basis.up * 1.0f);
        Record("ndc_y_is_top_negative",
               above.y < -0.01f && below.y > 0.01f,
               "above ndc y=" + std::to_string(above.y));
    }

    // =====================================================================
    // 5-8. Image-based checks
    //
    // These need the GPU, so they run after the analytic ones.
    // =====================================================================
    {
        Win32Window window;
        if (!window.Create("KartGib Render Conventions", 1280, 720, false)) {
            std::printf("FATAL: could not create the window\n");
            return 2;
        }

        VulkanRenderer renderer;
        VulkanRenderer::Config config;
        config.validation_layers = true;
        if (!renderer.Initialize(window.GetHandle(), config)) {
            std::printf("FATAL: could not initialize the renderer\n");
            window.Destroy();
            return 2;
        }
        renderer.SetCaptureEnabled(true);

        const uint32_t quad_mesh = renderer.CreateMesh(MakeTestQuad(0.6f));
        const uint32_t plain_mat = renderer.CreateMaterial(Material{
            Vec4(1.0f, 1.0f, 1.0f, 1.0f), 0.0f, 0.7f, 0.0f, UINT32_MAX, SurfaceStyle::Plain});

        // The camera: at the origin looking down +Z.
        const Basis basis = MakeBasis(Vec3(0.0f, 0.0f, 1.0f), Vec3(0.0f, 1.0f, 0.0f));
        const float near_z = 0.1f;
        const float far_z = 100.0f;
        const float f = 1.0f / std::tan(60.0f * DEG2RAD * 0.5f);
        const float aspect = renderer.GetAspectRatio();

        Mat4 view(1.0f);
        view[0][0] = basis.right.x;  view[0][1] = basis.up.x;  view[0][2] = basis.forward.x;  view[0][3] = 0.0f;
        view[1][0] = basis.right.y;  view[1][1] = basis.up.y;  view[1][2] = basis.forward.y;  view[1][3] = 0.0f;
        view[2][0] = basis.right.z;  view[2][1] = basis.up.z;  view[2][2] = basis.forward.z;  view[2][3] = 0.0f;
        view[3][0] = 0.0f;          view[3][1] = 0.0f;        view[3][2] = 0.0f;            view[3][3] = 1.0f;

        Mat4 proj(0.0f);
        proj[0][0] = f / aspect;
        proj[1][1] = -f;
        proj[2][2] = far_z / (far_z - near_z);
        proj[2][3] = 1.0f;
        proj[3][2] = -(near_z * far_z) / (far_z - near_z);
        proj[3][3] = 0.0f;

        // Two quads of the same mesh, at different places and with different
        // tints. The per-instance offsets are what is under test: a draw
        // with the wrong firstInstance would put both quads in the same
        // place, or give them the same colour.
        struct Instance { Vec3 position; Vec4 tint; const char* name; };
        const Instance instances[2] = {
            {Vec3(2.0f, 0.0f, 6.0f), Vec4(1.0f, 0.1f, 0.1f, 1.0f), "red"},
            {Vec3(-2.0f, 0.0f, 6.0f), Vec4(0.1f, 1.0f, 0.1f, 1.0f), "green"},
        };

        for (int i = 0; i < 4; ++i) {
            renderer.BeginFrame();

            // The scene needs light. Without it the quads render as black
            // silhouettes, which is still the right geometry but not a
            // useful colour check.
            renderer.SetDirectionalLight(Vec3(-0.45f, -0.75f, -0.35f),
                                       Vec3(1.0f, 0.92f, 0.80f), 1.5f);
            renderer.SetAmbientLight(Vec3(0.30f, 0.38f, 0.52f), 0.55f);

            // The instances are submitted INSIDE the frame. BeginFrame clears
            // the pending list, so a scene submitted before it is discarded.
            for (int k = 0; k < 2; ++k) {
                MeshInstance inst;
                inst.mesh_id = quad_mesh;
                inst.material_id = plain_mat;
                // The quad's normal is local -Z, so the transform's forward
                // has to point AWAY from the camera for the quad to face
                // it: local -Z maps to world -forward. A forward of -Z here
                // would turn the quad away from the camera and mirror its
                // winding, which culls it.
                inst.transform = MakeOrientedTransform(
                    basis.right, basis.up, basis.forward,
                    instances[k].position, Vec3(1.0f, 1.0f, 1.0f));
                inst.tint = instances[k].tint;
                renderer.SubmitMesh(inst);
            }

            renderer.SetCamera(view, proj, Vec3(0.0f, 0.0f, 0.0f));
            renderer.SetCameraBasis(basis.forward, basis.right, basis.up,
                                   1.0f / std::tan(60.0f * DEG2RAD * 0.5f), aspect);
            renderer.EndFrame();
        }

        const std::string path = evidence_dir + "/kartgib-render-conventions-001.ppm";
        renderer.CaptureFrame(path);

        {
            const auto& st = renderer.GetFrameStats();
            std::printf("  [test] draws=%u instances=%u tris=%u sky=%u\n",
                        st.draw_calls, st.instances, st.triangles, st.sky_draws);
        }

        Ppm image;
        const bool loaded = image.Load(path);

        // ---- Front-face winding and culling -----------------------------
        //
        // The quads are visible only if their winding matches the
        // pipeline's front-face convention. A wrong convention culls them
        // and the frame is empty.
        int red_pixels = 0, green_pixels = 0;
        uint32_t red_x_sum = 0, green_x_sum = 0;

        for (uint32_t y = 0; y < image.height; ++y) {
            for (uint32_t x = 0; x < image.width; ++x) {
                int r, g, b;
                image.Sample(x, y, r, g, b);
                if (r > 90 && g < 80 && b < 80) { ++red_pixels; red_x_sum += x; }
                if (g > 90 && r < 80 && b < 80) { ++green_pixels; green_x_sum += x; }
            }
        }

        Record("front_face_winding_survives_culling",
               red_pixels > 100 && green_pixels > 100,
               std::to_string(red_pixels) + " red, " + std::to_string(green_pixels) +
                   " green pixels visible");

        // ---- Spatial relationships ---------------------------------------
        //
        // Not colour counts: the RED quad is at +X, so it must appear on the
        // RIGHT of the image, and the GREEN quad on the LEFT. A mirrored
        // camera would put them the other way round.
        const float red_centre_x = red_pixels ? static_cast<float>(red_x_sum) / red_pixels : 0.0f;
        const float green_centre_x = green_pixels ? static_cast<float>(green_x_sum) / green_pixels : 0.0f;

        Record("world_right_appears_on_screen_right",
               red_pixels > 0 && red_centre_x > static_cast<float>(image.width) * 0.5f,
               "red quad centre x=" + std::to_string(static_cast<int>(red_centre_x)) +
                   " of " + std::to_string(image.width));

        Record("world_left_appears_on_screen_left",
               green_pixels > 0 && green_centre_x < static_cast<float>(image.width) * 0.5f,
               "green quad centre x=" + std::to_string(static_cast<int>(green_centre_x)));

        // ---- Per-instance offsets ---------------------------------------
        //
        // Two instances of the SAME mesh, with different tints, must appear
        // in two different places with two different colours. A draw with
        // the wrong firstInstance would collapse them onto one another.
        Record("per_instance_offsets_are_distinct",
               red_pixels > 100 && green_pixels > 100 &&
                   Abs(red_centre_x - green_centre_x) > static_cast<float>(image.width) * 0.15f,
               std::to_string(static_cast<int>(Abs(red_centre_x - green_centre_x))) +
                   "px apart");

        Record("validation_clean", renderer.GetValidationStats().errors == 0,
               std::to_string(renderer.GetValidationStats().errors) + " errors");

        renderer.Shutdown();
        window.Destroy();
    }

    int passed = 0;
    for (const auto& c : g_checks) {
        if (c.passed) ++passed;
    }
    const int total = static_cast<int>(g_checks.size());

    std::printf("\n==================================================\n");
    std::printf(" RESULT: %d/%d checks passed\n", passed, total);
    std::printf("==================================================\n");
    for (const auto& c : g_checks) {
        if (!c.passed) std::printf(" FAILED: %s\n", c.name.c_str());
    }
    return (passed == total) ? 0 : 1;
}
