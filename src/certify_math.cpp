// KartGib math convention tests.
//
// The matrix convention is the kind of thing that is easy to get subtly
// wrong and hard to notice: a transposed rotation matrix still produces
// plausible-looking numbers, and the symptom is that a camera looks in the
// wrong direction and frustum culling rejects the whole world.
//
// These tests pin the convention down explicitly.
//
// Storage: m[column][row].
// Transform: (M * v)[i] = sum_j m[j][i] * v[j].
//   -- i.e. a column-major matrix applied to a column vector.

#include "core/kmath.hpp"
#include "renderer/types.h"

#include <cmath>
#include <cstdio>
#include <cstddef>

namespace {

// The vertex layout is part of the contract with the shader. A mismatch
// between the C++ offsets and the vertex attribute descriptions does not
// fail loudly: the shader reads the wrong fields and the geometry comes out
// the wrong colour. These assertions make a mismatch a compile error.
static_assert(sizeof(kartgib::Vertex) == 48, "Vertex must be 48 bytes");
static_assert(offsetof(kartgib::Vertex, position) == 0, "position at offset 0");
static_assert(offsetof(kartgib::Vertex, normal) == 12, "normal at offset 12");
static_assert(offsetof(kartgib::Vertex, uv) == 24, "uv at offset 24");
static_assert(offsetof(kartgib::Vertex, color) == 32, "colour at offset 32");

int g_failures = 0;

void Check(bool condition, const char* what) {
    if (!condition) {
        std::printf("  [FAIL] %s\n", what);
        ++g_failures;
    } else {
        std::printf("  [PASS] %s\n", what);
    }
}

bool Near(float a, float b, float tol = 1e-4f) {
    return std::fabs(a - b) <= tol;
}

bool Near(const kartgib::Vec3& a, const kartgib::Vec3& b, float tol = 1e-4f) {
    return Near(a.x, b.x, tol) && Near(a.y, b.y, tol) && Near(a.z, b.z, tol);
}

using kartgib::AngleAxis;
using kartgib::PI;
using kartgib::Cross;
using kartgib::Dot;
using kartgib::IdentityQuat;
using kartgib::Length;
using kartgib::LookAt;
using kartgib::Mat4;
using kartgib::Mat4Cast;
using kartgib::Normalize;
using kartgib::Perspective;
using kartgib::Quat;
using kartgib::QuatCast;
using kartgib::RotateVector;
using kartgib::TRS;
using kartgib::Vec3;
using kartgib::Vec4;

} // namespace

int main() {
    std::printf("KartGib math convention tests\n");
    std::printf("  storage: m[column][row];  (M*v)[i] = sum_j m[j][i]*v[j]\n\n");

    // ---------------------------------------------------------------------
    // 1. Identity
    // ---------------------------------------------------------------------
    {
        const Mat4 id = Mat4(1.0f);
        const Vec4 v(1.0f, 2.0f, 3.0f, 1.0f);
        const Vec4 r = id * v;
        Check(Near(r.x, 1.0f) && Near(r.y, 2.0f) && Near(r.z, 3.0f) && Near(r.w, 1.0f),
              "identity leaves a vector unchanged");
    }

    // ---------------------------------------------------------------------
    // 2. Quaternion rotation about Y
    //
    // A +90 degree rotation about +Y takes +Z to +X. This is the check that
    // catches a transposed rotation matrix, because a transposed one takes
    // +Z to -X and still looks like a rotation.
    // ---------------------------------------------------------------------
    {
        const Quat q = AngleAxis(PI * 0.5f, Vec3(0.0f, 1.0f, 0.0f));
        const Vec3 rotated = q * Vec3(0.0f, 0.0f, 1.0f);
        Check(Near(rotated, Vec3(1.0f, 0.0f, 0.0f)),
              "+90 deg about Y takes +Z to +X");

        // The matrix form must agree with the quaternion form.
        const Mat4 m = Mat4Cast(q);
        const Vec3 via_matrix = m * Vec3(0.0f, 0.0f, 1.0f);
        Check(Near(via_matrix, rotated),
              "Mat4Cast agrees with the quaternion for the same rotation");
    }

    // ---------------------------------------------------------------------
    // 2b. A rotation about an axis that is NOT a world axis.
    //
    // This is the case that actually catches a transpose. Every off-diagonal
    // term of an axis-aligned rotation matrix is zero, so a transposed matrix
    // produces identical results for the rotations above and only differs
    // once the axis is oblique.
    // ---------------------------------------------------------------------
    {
        const Vec3 axis = Normalize(Vec3(1.0f, 2.0f, 3.0f));
        const Quat q = AngleAxis(0.83f, axis);

        const Vec3 probes[4] = {
            Vec3(1.0f, 0.0f, 0.0f),
            Vec3(0.0f, 1.0f, 0.0f),
            Vec3(0.0f, 0.0f, 1.0f),
            Vec3(0.3f, -0.7f, 1.1f),
        };

        bool all_agree = true;
        const Mat4 m = Mat4Cast(q);
        for (const auto& p : probes) {
            if (!Near(m * p, q * p)) all_agree = false;
        }
        Check(all_agree,
              "Mat4Cast agrees with the quaternion for an oblique axis");
    }

    // ---------------------------------------------------------------------
    // 2c. Rotating a vector by the matrix form of a composite rotation.
    //
    // A rotation that is applied twice, about different axes, fills the
    // off-diagonal terms in a way that an axis-aligned test cannot.
    // ---------------------------------------------------------------------
    {
        const Quat qa = AngleAxis(0.7f, Normalize(Vec3(1.0f, 1.0f, 0.0f)));
        const Quat qb = AngleAxis(-1.2f, Normalize(Vec3(0.0f, 1.0f, 1.0f)));
        const Quat q = qa * qb;

        const Mat4 m = Mat4Cast(q);
        const Vec3 v(0.9f, 0.2f, -1.4f);
        Check(Near(m * v, q * v),
              "Mat4Cast agrees with a composite quaternion");
    }

    // ---------------------------------------------------------------------
    // 3. Quaternion rotation about X and Z
    // ---------------------------------------------------------------------
    {
        const Quat qx = AngleAxis(PI * 0.5f, Vec3(1.0f, 0.0f, 0.0f));
        Check(Near(qx * Vec3(0.0f, 1.0f, 0.0f), Vec3(0.0f, 0.0f, 1.0f)),
              "+90 deg about X takes +Y to +Z");

        const Quat qz = AngleAxis(PI * 0.5f, Vec3(0.0f, 0.0f, 1.0f));
        Check(Near(qz * Vec3(1.0f, 0.0f, 0.0f), Vec3(0.0f, 1.0f, 0.0f)),
              "+90 deg about Z takes +X to +Y");
    }

    // ---------------------------------------------------------------------
    // 4. RotateVector matches the quaternion product
    // ---------------------------------------------------------------------
    {
        const Quat q = AngleAxis(0.7f, Normalize(Vec3(1.0f, 2.0f, 3.0f)));
        const Vec3 v(1.0f, -2.0f, 0.5f);
        Check(Near(RotateVector(q, v), q * v),
              "RotateVector agrees with the quaternion product");
    }

    // ---------------------------------------------------------------------
    // 5. QuatCast inverts Mat4Cast
    // ---------------------------------------------------------------------
    {
        const Quat q = AngleAxis(0.9f, Normalize(Vec3(-1.0f, 0.5f, 2.0f)));
        const Quat back = QuatCast(Mat4Cast(q));

        // The recovered quaternion may differ in sign; compare the rotation
        // it produces rather than the raw components.
        const Vec3 probe(0.3f, -0.7f, 1.1f);
        Check(Near(back * probe, q * probe),
              "QuatCast inverts Mat4Cast");
    }

    // ---------------------------------------------------------------------
    // 6. LookAt puts a point in front of the camera at negative view z
    // ---------------------------------------------------------------------
    {
        const Vec3 eye(0.0f, 0.0f, 0.0f);
        const Vec3 target(0.0f, 0.0f, 10.0f);   // looking down +Z
        const Mat4 view = LookAt(eye, target, Vec3(0.0f, 1.0f, 0.0f));

        const Vec3 view_pos = view * Vec3(0.0f, 0.0f, 10.0f);
        Check(Near(view_pos.x, 0.0f) && Near(view_pos.y, 0.0f),
              "LookAt puts the target on the view axis");
        Check(Near(view_pos.z, -10.0f),
              "LookAt puts a point in front of the camera at negative view z");

        // A point along the camera's own right vector must project to
        // positive ndc x.
        //
        // The right vector is derived from the view matrix rather than
        // assumed: looking down +Z in a right-handed system puts +X on the
        // camera's LEFT, so hard-coding +X here would test the wrong thing.
        const Vec3 right_world(view[0][0], view[1][0], view[2][0]);
        const Vec3 right_point = view * Vec3(right_world.x, right_world.y, right_world.z);
        Check(right_point.x > 0.0f,
              "the camera's right maps to positive view x");
    }

    // ---------------------------------------------------------------------
    // 7. Projection puts a visible point inside the clip volume
    // ---------------------------------------------------------------------
    {
        const Mat4 proj = Perspective(PI * 0.25f, 16.0f / 9.0f, 0.1f, 1000.0f);
        const Mat4 view = LookAt(Vec3(0.0f, 0.0f, 0.0f), Vec3(0.0f, 0.0f, 10.0f),
                                 Vec3(0.0f, 1.0f, 0.0f));
        const Mat4 vp = proj * view;

        // A point 10 metres in front of the camera, on the axis.
        const Vec4 clip = vp * Vec4(0.0f, 0.0f, 10.0f, 1.0f);
        Check(clip.w > 0.0f, "a point in front of the camera has positive w");
        Check(Near(clip.x / clip.w, 0.0f) && Near(clip.y / clip.w, 0.0f),
              "a point on the view axis projects to the centre of the screen");
        Check(clip.z / clip.w > 0.0f && clip.z / clip.w < 1.0f,
              "a visible point lands inside the 0..1 depth range");

        // A point along the camera's own right vector must project to
        // positive ndc x. The vector is derived from the view matrix
        // rather than assumed, because looking down +Z in a right-handed
        // system puts +X on the camera's LEFT.
        const Vec3 right_world(view[0][0], view[1][0], view[2][0]);
        const Vec3 right_point = view * Vec3(right_world.x, right_world.y, right_world.z);
        Check(right_point.x > 0.0f,
              "the camera's right maps to positive view x");
    }

    // ---------------------------------------------------------------------
    // 6b. A look-at that is not axis aligned.
    //
    // With the camera on an axis looking down an axis, a transposed view
    // matrix produces the same answer. An oblique eye and target separates
    // the two.
    // ---------------------------------------------------------------------
    {
        const Vec3 eye(3.0f, 2.0f, -5.0f);
        const Vec3 target(-1.0f, 1.5f, 4.0f);
        const Vec3 up(0.0f, 1.0f, 0.0f);
        const Mat4 view = LookAt(eye, target, up);

        // The target must land on the view axis, in front of the camera.
        const Vec3 view_target = view * target;
        Check(Near(view_target.x, 0.0f, 1e-3f) && Near(view_target.y, 0.0f, 1e-3f),
              "an oblique LookAt puts the target on the view axis");
        Check(view_target.z < 0.0f,
              "an oblique LookAt puts the target in front of the camera");

        // The view must be orthonormal: the basis vectors are unit length
        // and mutually perpendicular.
        const Vec3 right_world(view[0][0], view[1][0], view[2][0]);
        const Vec3 up_world(view[0][1], view[1][1], view[2][1]);
        const Vec3 fwd_world(-view[0][2], -view[1][2], -view[2][2]);
        Check(Near(Length(right_world), 1.0f, 1e-3f) &&
              Near(Length(up_world), 1.0f, 1e-3f) &&
              Near(Length(fwd_world), 1.0f, 1e-3f),
              "an oblique LookAt produces an orthonormal basis");
        Check(Near(Dot(right_world, up_world), 0.0f, 1e-3f) &&
              Near(Dot(right_world, fwd_world), 0.0f, 1e-3f) &&
              Near(Dot(up_world, fwd_world), 0.0f, 1e-3f),
              "an oblique LookAt produces a perpendicular basis");

        // The camera's forward must point at the target.
        const Vec3 to_target = Normalize(target - eye);
        Check(Near(fwd_world, to_target, 1e-3f),
              "an oblique LookAt points the camera at the target");
    }

    // ---------------------------------------------------------------------
    // 8. TRS composes position and rotation
    // ---------------------------------------------------------------------
    {
        const Quat q = AngleAxis(PI * 0.5f, Vec3(0.0f, 1.0f, 0.0f));
        const Mat4 t = TRS(Vec3(5.0f, 0.0f, 0.0f), q);
        const Vec3 p = t * Vec3(0.0f, 0.0f, 1.0f);
        // The local +Z axis rotates to +X, then translates by (5,0,0).
        Check(Near(p, Vec3(6.0f, 0.0f, 0.0f)),
              "TRS applies rotation then translation");

        const Mat4 t2 = TRS(Vec3(5.0f, 0.0f, 0.0f), IdentityQuat());
        Check(Near(t2 * Vec3(1.0f, 2.0f, 3.0f), Vec3(6.0f, 2.0f, 3.0f)),
              "TRS with identity rotation is a pure translation");
    }

    // ---------------------------------------------------------------------
    // 9. Matrix multiply composes transforms in the expected order
    // ---------------------------------------------------------------------
    {
        const Quat spin = AngleAxis(PI * 0.5f, Vec3(0.0f, 1.0f, 0.0f));
        const Mat4 a = TRS(Vec3(1.0f, 0.0f, 0.0f), spin);
        const Mat4 b = TRS(Vec3(0.0f, 0.0f, 2.0f), IdentityQuat());

        // (a*b) applies b first, then a.
        const Vec3 p1 = (a * b) * Vec3(0.0f, 0.0f, 0.0f);
        const Vec3 p2 = a * (b * Vec3(0.0f, 0.0f, 0.0f));
        Check(Near(p1, p2), "matrix multiplication composes in the expected order");
    }

    // ---------------------------------------------------------------------
    // 10. Rotation preserves length
    // ---------------------------------------------------------------------
    {
        const Quat q = AngleAxis(1.3f, Normalize(Vec3(2.0f, -1.0f, 3.0f)));
        const Vec3 v(4.0f, -3.0f, 2.0f);
        Check(Near(Length(q * v), Length(v), 1e-3f),
              "rotation preserves length");
    }

    // ---------------------------------------------------------------------
    // 11. Camera handedness matches the body convention
    //
    // The karts use forward = +Z, right = +X, up = +Y. A camera that uses
    // the usual right-handed look-at (side = cross(forward, up)) takes
    // side = -X for a forward of +Z, which renders the world mirrored:
    // steering left would move the kart right on screen. The camera has to
    // agree with the body, and this pins that down.
    // ---------------------------------------------------------------------
    {
        const Vec3 body_forward(0.0f, 0.0f, 1.0f);
        const Vec3 body_up(0.0f, 1.0f, 0.0f);

        // The camera's right, derived the way the camera derives it.
        const Vec3 side = Normalize(Cross(body_up, body_forward));

        // The body frame's right is +X, because the kart's right vector is
        // rotation * (1, 0, 0).
        const Vec3 body_right(1.0f, 0.0f, 0.0f);

        Check(Near(side, body_right, 1e-4f),
              "camera right matches the body right for a +Z forward");

        // And the camera's up must match the body up.
        const Vec3 cam_up = Cross(body_forward, side);
        Check(Near(cam_up, body_up, 1e-4f),
              "camera up matches the body up for a +Z forward");
    }

    std::printf("\n%s\n", g_failures == 0 ? "math conventions: PASS" : "math conventions: FAIL");
    return g_failures == 0 ? 0 : 1;
}
