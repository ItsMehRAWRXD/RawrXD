#pragma once

// KartGib core math.
//
// IMPORTANT: this header is deliberately NOT named "math.h". The project puts
// src/core on the include path, and a file called math.h there would shadow the
// CRT's <math.h> for every translation unit that includes <cmath>/<cstdlib>.
// That silently removes the global C math declarations (acosf, expf, ...) that
// the MSVC standard library headers reference via _CSTD, breaking the build in
// a way that looks like a C++23 namespace change but is not.
//
// This header owns <cmath>, <algorithm> and <limits> and qualifies every
// standard call with std::.

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>

namespace kartgib {

// ============================================================================
// Constants
// ============================================================================
constexpr float PI = 3.14159265358979323846f;
constexpr float TAU = 2.0f * PI;
constexpr float DEG2RAD = PI / 180.0f;
constexpr float RAD2DEG = 180.0f / PI;
constexpr float EPSILON = 1e-6f;
constexpr float INF = 1e30f;

// ============================================================================
// Scalar helpers (std:: backed)
// ============================================================================
inline float Sqrt(float x) { return std::sqrt(x); }
inline float Sin(float x) { return std::sin(x); }
inline float Cos(float x) { return std::cos(x); }
inline float Tan(float x) { return std::tan(x); }
inline float Asin(float x) { return std::asin(x); }
inline float Acos(float x) { return std::acos(x); }
inline float Atan(float x) { return std::atan(x); }
inline float Atan2(float y, float x) { return std::atan2(y, x); }
inline float Pow(float x, float y) { return std::pow(x, y); }
inline float Floor(float x) { return std::floor(x); }
inline float Ceil(float x) { return std::ceil(x); }
inline float Abs(float x) { return std::fabs(x); }
inline bool IsFinite(float x) { return std::isfinite(x); }

inline float Min(float a, float b) { return std::min(a, b); }
inline float Max(float a, float b) { return std::max(a, b); }
inline float Clamp(float v, float lo, float hi) { return std::clamp(v, lo, hi); }
inline float Saturate(float v) { return std::clamp(v, 0.0f, 1.0f); }
inline float Lerp(float a, float b, float t) { return a + (b - a) * t; }

inline float SmoothStep(float a, float b, float t) {
    t = Saturate((t - a) / (b - a));
    return t * t * (3.0f - 2.0f * t);
}

inline float Approach(float current, float target, float max_delta) {
    if (current < target) return Min(current + max_delta, target);
    if (current > target) return Max(current - max_delta, target);
    return current;
}

inline float Damp(float current, float target, float lambda, float dt) {
    return target + (current - target) * std::exp(-lambda * dt);
}

inline float NormalizeAngle(float angle) {
    angle = std::fmod(angle + PI, TAU);
    if (angle < 0.0f) angle += TAU;
    return angle - PI;
}

inline float AngleDiff(float from, float to) { return NormalizeAngle(to - from); }
inline float AngleLerp(float from, float to, float t) { return from + AngleDiff(from, to) * t; }

// ============================================================================
// Vec2
// ============================================================================
struct Vec2 {
    float x = 0.0f;
    float y = 0.0f;

    Vec2() = default;
    constexpr Vec2(float x_, float y_) : x(x_), y(y_) {}

    Vec2 operator+(const Vec2& o) const { return Vec2(x + o.x, y + o.y); }
    Vec2 operator-(const Vec2& o) const { return Vec2(x - o.x, y - o.y); }
    Vec2 operator*(float s) const { return Vec2(x * s, y * s); }
    Vec2 operator/(float s) const { return Vec2(x / s, y / s); }
    Vec2& operator+=(const Vec2& o) { x += o.x; y += o.y; return *this; }
    Vec2& operator-=(const Vec2& o) { x -= o.x; y -= o.y; return *this; }
    Vec2& operator*=(float s) { x *= s; y *= s; return *this; }
    Vec2& operator/=(float s) { x /= s; y /= s; return *this; }
};

inline float Dot(const Vec2& a, const Vec2& b) { return a.x * b.x + a.y * b.y; }
inline float Length(const Vec2& v) { return std::sqrt(Dot(v, v)); }
inline float Length2(const Vec2& v) { return Dot(v, v); }
inline Vec2 Normalize(const Vec2& v) {
    float l = Length(v);
    return l > EPSILON ? v * (1.0f / l) : Vec2();
}
inline Vec2 Lerp(const Vec2& a, const Vec2& b, float t) { return a + (b - a) * t; }
inline Vec2 Min(const Vec2& a, const Vec2& b) { return Vec2(std::min(a.x, b.x), std::min(a.y, b.y)); }
inline Vec2 Max(const Vec2& a, const Vec2& b) { return Vec2(std::max(a.x, b.x), std::max(a.y, b.y)); }
inline Vec2 Clamp(const Vec2& v, const Vec2& lo, const Vec2& hi) { return Max(lo, Min(hi, v)); }
inline Vec2 Abs(const Vec2& v) { return Vec2(std::fabs(v.x), std::fabs(v.y)); }

// ============================================================================
// Vec3
//
// NOTE: the scalar constructor is explicit and the component constructor takes
// exactly three arguments. A single-argument-callable component constructor
// (via default arguments) makes Vec3(1.0f) ambiguous with Vec3(1.0f, 2.0f, 3.0f).
// ============================================================================
struct Vec3 {
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;

    Vec3() = default;
    constexpr Vec3(float x_, float y_, float z_) : x(x_), y(y_), z(z_) {}
    constexpr Vec3(float x_, float y_) : x(x_), y(y_), z(0.0f) {}
    explicit constexpr Vec3(float s) : x(s), y(s), z(s) {}

    float& operator[](int i) { return (&x)[i]; }
    const float& operator[](int i) const { return (&x)[i]; }

    Vec3 operator+(const Vec3& o) const { return Vec3(x + o.x, y + o.y, z + o.z); }
    Vec3 operator-(const Vec3& o) const { return Vec3(x - o.x, y - o.y, z - o.z); }
    Vec3 operator*(float s) const { return Vec3(x * s, y * s, z * s); }
    Vec3 operator/(float s) const { return Vec3(x / s, y / s, z / s); }
    Vec3 operator-() const { return Vec3(-x, -y, -z); }
    Vec3& operator+=(const Vec3& o) { x += o.x; y += o.y; z += o.z; return *this; }
    Vec3& operator-=(const Vec3& o) { x -= o.x; y -= o.y; z -= o.z; return *this; }
    Vec3& operator*=(float s) { x *= s; y *= s; z *= s; return *this; }
    Vec3& operator/=(float s) { x /= s; y /= s; z /= s; return *this; }
};

// Component-wise product
inline Vec3 operator*(const Vec3& a, const Vec3& b) { return Vec3(a.x * b.x, a.y * b.y, a.z * b.z); }
inline Vec3 operator/(const Vec3& a, const Vec3& b) { return Vec3(a.x / b.x, a.y / b.y, a.z / b.z); }

inline float Dot(const Vec3& a, const Vec3& b) { return a.x * b.x + a.y * b.y + a.z * b.z; }

inline Vec3 Cross(const Vec3& a, const Vec3& b) {
    return Vec3(a.y * b.z - a.z * b.y,
                a.z * b.x - a.x * b.z,
                a.x * b.y - a.y * b.x);
}

inline float Length(const Vec3& v) { return std::sqrt(Dot(v, v)); }
inline float Length2(const Vec3& v) { return Dot(v, v); }

inline Vec3 Normalize(const Vec3& v) {
    float l = Length(v);
    return l > EPSILON ? v * (1.0f / l) : Vec3();
}

inline Vec3 Lerp(const Vec3& a, const Vec3& b, float t) { return a + (b - a) * t; }
inline Vec3 Mix(const Vec3& a, const Vec3& b, float t) { return a + (b - a) * t; }
inline float Distance(const Vec3& a, const Vec3& b) { return Length(a - b); }
inline Vec3 Min(const Vec3& a, const Vec3& b) {
    return Vec3(std::min(a.x, b.x), std::min(a.y, b.y), std::min(a.z, b.z));
}
inline Vec3 Max(const Vec3& a, const Vec3& b) {
    return Vec3(std::max(a.x, b.x), std::max(a.y, b.y), std::max(a.z, b.z));
}
inline Vec3 Clamp(const Vec3& v, const Vec3& lo, const Vec3& hi) { return Max(lo, Min(hi, v)); }
inline Vec3 Abs(const Vec3& v) { return Vec3(std::fabs(v.x), std::fabs(v.y), std::fabs(v.z)); }
inline Vec3 Reflect(const Vec3& v, const Vec3& n) { return v - n * (2.0f * Dot(v, n)); }
inline Vec3 ProjectOnPlane(const Vec3& v, const Vec3& plane_normal) {
    return v - plane_normal * Dot(v, plane_normal);
}

// Normalize with a fallback for degenerate input.
inline Vec3 SafeNormalize(const Vec3& v, const Vec3& fallback = Vec3(0.0f, 1.0f, 0.0f)) {
    const float l = Length(v);
    return l > EPSILON ? v * (1.0f / l) : fallback;
}

inline Vec3 Damp(const Vec3& current, const Vec3& target, float lambda, float dt) {
    const float t = std::exp(-lambda * dt);
    return target + (current - target) * t;
}

// ============================================================================
// Vec4
// ============================================================================
struct Vec4 {
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    float w = 1.0f;

    Vec4() = default;
    constexpr Vec4(float x_, float y_, float z_, float w_) : x(x_), y(y_), z(z_), w(w_) {}
    constexpr Vec4(const Vec3& v, float w_ = 1.0f) : x(v.x), y(v.y), z(v.z), w(w_) {}

    Vec4 operator+(const Vec4& o) const { return Vec4(x + o.x, y + o.y, z + o.z, w + o.w); }
    Vec4 operator-(const Vec4& o) const { return Vec4(x - o.x, y - o.y, z - o.z, w - o.w); }
    Vec4 operator*(float s) const { return Vec4(x * s, y * s, z * s, w * s); }
};

// ============================================================================
// Mat3
// ============================================================================
struct Mat3 {
    float m[3][3] = {{1, 0, 0}, {0, 1, 0}, {0, 0, 1}};

    Mat3() = default;
    explicit constexpr Mat3(float d) {
        for (int i = 0; i < 3; ++i)
            for (int j = 0; j < 3; ++j) m[i][j] = (i == j) ? d : 0.0f;
    }

    float* operator[](int i) { return m[i]; }
    const float* operator[](int i) const { return m[i]; }
};

inline Vec3 operator*(const Mat3& m, const Vec3& v) {
    return Vec3(m[0][0] * v.x + m[1][0] * v.y + m[2][0] * v.z,
                m[0][1] * v.x + m[1][1] * v.y + m[2][1] * v.z,
                m[0][2] * v.x + m[1][2] * v.y + m[2][2] * v.z);
}

// ============================================================================
// Mat4 (column-major)
//
// Storage is m[column][row]. A transform is applied as
//     (M * v)[i] = sum_j m[j][i] * v[j]
// which is the standard column-vector convention. Every matrix built here
// follows that convention, and `math_conventions_test` proves it.
// ============================================================================
struct Mat4 {
    float m[4][4] = {{1, 0, 0, 0}, {0, 1, 0, 0}, {0, 0, 1, 0}, {0, 0, 0, 1}};

    Mat4() = default;
    explicit constexpr Mat4(float d) {
        for (int i = 0; i < 4; ++i)
            for (int j = 0; j < 4; ++j) m[i][j] = (i == j) ? d : 0.0f;
    }

    float* operator[](int i) { return m[i]; }
    const float* operator[](int i) const { return m[i]; }
};

// Matrix product for column-major storage.
//
// For column-major matrices A and B, the product is
//     (AB)[r][c] = sum_k A[r][k] * B[k][c]
// which, in m[column][row] storage, is
//     out[c][r] = sum_k a[k][r] * b[c][k].
// Using the row-major formula here silently transposes every composed
// transform, which shows up as a camera looking the wrong way and frustum
// culling rejecting the whole world.
inline Mat4 operator*(const Mat4& a, const Mat4& b) {
    Mat4 r;
    for (int c = 0; c < 4; ++c) {
        for (int row = 0; row < 4; ++row) {
            float sum = 0.0f;
            for (int k = 0; k < 4; ++k) {
                sum += a[k][row] * b[c][k];
            }
            r[c][row] = sum;
        }
    }
    return r;
}

inline Vec4 operator*(const Mat4& m, const Vec4& v) {
    return Vec4(m[0][0] * v.x + m[1][0] * v.y + m[2][0] * v.z + m[3][0] * v.w,
                m[0][1] * v.x + m[1][1] * v.y + m[2][1] * v.z + m[3][1] * v.w,
                m[0][2] * v.x + m[1][2] * v.y + m[2][2] * v.z + m[3][2] * v.w,
                m[0][3] * v.x + m[1][3] * v.y + m[2][3] * v.z + m[3][3] * v.w);
}

inline Vec3 operator*(const Mat4& m, const Vec3& v) {
    Vec4 r = m * Vec4(v, 1.0f);
    float inv_w = (r.w != 0.0f) ? (1.0f / r.w) : 1.0f;
    return Vec3(r.x * inv_w, r.y * inv_w, r.z * inv_w);
}

inline Mat4 Translate(const Mat4& m, const Vec3& v) {
    Mat4 r = m;
    r[3][0] += m[0][0] * v.x + m[1][0] * v.y + m[2][0] * v.z;
    r[3][1] += m[0][1] * v.x + m[1][1] * v.y + m[2][1] * v.z;
    r[3][2] += m[0][2] * v.x + m[1][2] * v.y + m[2][2] * v.z;
    return r;
}

// Right-handed look-at (camera looks down -Z in view space).
//
// The view matrix transforms world space to view space:
//     view.x = dot(s, world - eye)
//     view.y = dot(u, world - eye)
//     view.z = dot(-f, world - eye)
// Stored column-major, so m[c][r] = V[r][c]: the camera's basis vectors are
// the COLUMNS, not the rows.
inline Mat4 LookAt(const Vec3& eye, const Vec3& target, const Vec3& up) {
    Vec3 f = Normalize(target - eye);
    Vec3 s = Normalize(Cross(f, up));
    Vec3 u = Cross(s, f);

    Mat4 r(1.0f);
    r[0][0] = s.x;   r[0][1] = u.x;   r[0][2] = -f.x;  r[0][3] = 0.0f;
    r[1][0] = s.y;   r[1][1] = u.y;   r[1][2] = -f.y;  r[1][3] = 0.0f;
    r[2][0] = s.z;   r[2][1] = u.z;   r[2][2] = -f.z;  r[2][3] = 0.0f;
    r[3][0] = -Dot(s, eye);
    r[3][1] = -Dot(u, eye);
    r[3][2] = Dot(f, eye);
    r[3][3] = 1.0f;
    return r;
}

// Vulkan-compatible perspective: clip depth in [0, 1], Y flipped so that
// screen space runs top-down.
inline Mat4 Perspective(float fov_y, float aspect, float near_z, float far_z) {
    float f = 1.0f / std::tan(fov_y * 0.5f);
    Mat4 r(0.0f);
    r[0][0] = f / aspect;
    r[1][1] = -f;
    r[2][2] = far_z / (near_z - far_z);
    r[2][3] = -1.0f;
    r[3][2] = (near_z * far_z) / (near_z - far_z);
    return r;
}

inline Mat4 Scale(const Mat4& m, const Vec3& v) {
    Mat4 r;
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 4; ++j) r[i][j] = m[i][j] * v[i];
    r[3][0] = m[3][0]; r[3][1] = m[3][1]; r[3][2] = m[3][2]; r[3][3] = m[3][3];
    return r;
}

// ============================================================================
// Quat
// ============================================================================
struct Quat {
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    float w = 1.0f;

    Quat() = default;
    constexpr Quat(float x_, float y_, float z_, float w_) : x(x_), y(y_), z(z_), w(w_) {}

    Quat operator*(const Quat& o) const {
        return Quat(w * o.x + x * o.w + y * o.z - z * o.y,
                    w * o.y - x * o.z + y * o.w + z * o.x,
                    w * o.z + x * o.y - y * o.x + z * o.w,
                    w * o.w - x * o.x - y * o.y - z * o.z);
    }
    Quat& operator*=(const Quat& o) { return *this = *this * o; }

    Quat operator*(float s) const { return Quat(x * s, y * s, z * s, w * s); }
    Quat& operator*=(float s) { x *= s; y *= s; z *= s; w *= s; return *this; }

    Quat operator+(const Quat& o) const { return Quat(x + o.x, y + o.y, z + o.z, w + o.w); }
    Quat operator-(const Quat& o) const { return Quat(x - o.x, y - o.y, z - o.z, w - o.w); }
};

inline float Dot(const Quat& a, const Quat& b) { return a.x * b.x + a.y * b.y + a.z * b.z + a.w * b.w; }

inline float Length(const Quat& q) { return std::sqrt(Dot(q, q)); }

inline Quat Normalize(const Quat& q) {
    float l = Length(q);
    return l > EPSILON ? Quat(q.x / l, q.y / l, q.z / l, q.w / l) : Quat(0, 0, 0, 1);
}

inline Quat Conjugate(const Quat& q) { return Quat(-q.x, -q.y, -q.z, q.w); }

inline Quat Inverse(const Quat& q) {
    float l2 = Dot(q, q);
    return l2 > EPSILON ? Conjugate(q) * (1.0f / l2) : Quat(0, 0, 0, 1);
}

inline Quat AngleAxis(float angle, const Vec3& axis) {
    float half = angle * 0.5f;
    float s = std::sin(half);
    Vec3 a = Normalize(axis) * s;
    return Quat(a.x, a.y, a.z, std::cos(half));
}

// The identity rotation.
//
// NOTE: the Quat constructor takes (x, y, z, w), so the literal (1, 0, 0, 0)
// is a 180-degree rotation about X, not the identity. Writing it by hand is an
// easy mistake that silently flips a kart's forward vector, so use this.
inline Quat IdentityQuat() { return Quat(0.0f, 0.0f, 0.0f, 1.0f); }

// Convert a rotation quaternion to a matrix.
//
// The standard rotation matrix (row-major, M[r][c]) is
//     M00 = 1-2(yy+zz)   M01 = 2(xy-wz)     M02 = 2(xz+wy)
//     M10 = 2(xy+wz)     M11 = 1-2(xx+zz)   M12 = 2(yz-wx)
//     M20 = 2(xz-wy)     M21 = 2(yz+wx)     M22 = 1-2(xx+yy)
// and this stores it column-major, so m[c][r] = M[r][c].
inline Mat4 Mat4Cast(const Quat& q) {
    Mat4 r(1.0f);
    float xx = q.x * q.x, yy = q.y * q.y, zz = q.z * q.z;
    float xy = q.x * q.y, xz = q.x * q.z, yz = q.y * q.z;
    float wx = q.w * q.x, wy = q.w * q.y, wz = q.w * q.z;

    r[0][0] = 1 - 2 * (yy + zz);
    r[0][1] = 2 * (xy + wz);
    r[0][2] = 2 * (xz - wy);

    r[1][0] = 2 * (xy - wz);
    r[1][1] = 1 - 2 * (xx + zz);
    r[1][2] = 2 * (yz + wx);

    r[2][0] = 2 * (xz + wy);
    r[2][1] = 2 * (yz - wx);
    r[2][2] = 1 - 2 * (xx + yy);
    return r;
}

// Extract a rotation quaternion from a matrix.
//
// Uses the same column-major storage as Mat4Cast: M[r][c] is m[c][r].
inline Quat QuatCast(const Mat4& m) {
    float m00 = m[0][0], m01 = m[1][0], m02 = m[2][0];
    float m10 = m[0][1], m11 = m[1][1], m12 = m[2][1];
    float m20 = m[0][2], m21 = m[1][2], m22 = m[2][2];

    const float trace = m00 + m11 + m22;
    Quat q;

    if (trace > 0.0f) {
        float s = std::sqrt(trace + 1.0f) * 2.0f;
        q.w = 0.25f * s;
        q.x = (m21 - m12) / s;
        q.y = (m02 - m20) / s;
        q.z = (m10 - m01) / s;
    } else if (m00 > m11 && m00 > m22) {
        float s = std::sqrt(1.0f + m00 - m11 - m22) * 2.0f;
        q.w = (m21 - m12) / s;
        q.x = 0.25f * s;
        q.y = (m01 + m10) / s;
        q.z = (m02 + m20) / s;
    } else if (m11 > m22) {
        float s = std::sqrt(1.0f + m11 - m00 - m22) * 2.0f;
        q.w = (m02 - m20) / s;
        q.x = (m01 + m10) / s;
        q.y = 0.25f * s;
        q.z = (m12 + m21) / s;
    } else {
        float s = std::sqrt(1.0f + m22 - m00 - m11) * 2.0f;
        q.w = (m10 - m01) / s;
        q.x = (m02 + m20) / s;
        q.y = (m12 + m21) / s;
        q.z = 0.25f * s;
    }
    return Normalize(q);
}

// Rotate a vector by a quaternion (q * v * q^-1)
inline Vec3 operator*(const Quat& q, const Vec3& v) {
    // A pure quaternion representing the vector is (v.x, v.y, v.z, 0).
    // Placing the components in (y, z, w) instead silently maps every
    // direction onto the wrong axis -- forward() would return the zero
    // vector and the kart would never accelerate.
    const Quat p(v.x, v.y, v.z, 0.0f);
    const Quat r = q * p * Inverse(q);
    return Vec3(r.x, r.y, r.z);
}

inline Vec3 RotateVector(const Quat& q, const Vec3& v) {
    return q * v;
}

// Rotate a vector about an axis by an angle (radians).
inline Vec3 RotateVector(const Vec3& v, const Vec3& axis, float angle) {
    return AngleAxis(angle, axis) * v;
}

// ============================================================================
// Transform helpers
// ============================================================================
inline Mat4 TRS(const Vec3& translation, const Quat& rotation) {
    Mat4 r = Mat4Cast(rotation);
    r[3][0] = translation.x;
    r[3][1] = translation.y;
    r[3][2] = translation.z;
    return r;
}

inline Mat4 TRS(const Vec3& translation, const Quat& rotation, const Vec3& scale) {
    Mat4 r = Scale(Mat4Cast(rotation), scale);
    r[3][0] = translation.x;
    r[3][1] = translation.y;
    r[3][2] = translation.z;
    return r;
}

inline void DecomposeTRS(const Mat4& m, Vec3& translation, Quat& rotation, Vec3& scale) {
    translation = Vec3(m[3][0], m[3][1], m[3][2]);
    scale.x = Length(Vec3(m[0][0], m[0][1], m[0][2]));
    scale.y = Length(Vec3(m[1][0], m[1][1], m[1][2]));
    scale.z = Length(Vec3(m[2][0], m[2][1], m[2][2]));

    float sx = scale.x > EPSILON ? scale.x : 1.0f;
    float sy = scale.y > EPSILON ? scale.y : 1.0f;
    float sz = scale.z > EPSILON ? scale.z : 1.0f;

    float r00 = m[0][0] / sx, r01 = m[0][1] / sy, r02 = m[0][2] / sz;
    float r10 = m[1][0] / sx, r11 = m[1][1] / sy, r12 = m[1][2] / sz;
    float r20 = m[2][0] / sx, r21 = m[2][1] / sy, r22 = m[2][2] / sz;

    float trace = r00 + r11 + r22;
    Quat q;
    if (trace > 0.0f) {
        float s = std::sqrt(trace + 1.0f) * 2.0f;
        q.w = 0.25f * s;
        q.x = (r21 - r12) / s;
        q.y = (r02 - r20) / s;
        q.z = (r10 - r01) / s;
    } else if (r00 > r11 && r00 > r22) {
        float s = std::sqrt(1.0f + r00 - r11 - r22) * 2.0f;
        q.w = (r21 - r12) / s;
        q.x = 0.25f * s;
        q.y = (r01 + r10) / s;
        q.z = (r02 + r20) / s;
    } else if (r11 > r22) {
        float s = std::sqrt(1.0f + r11 - r00 - r22) * 2.0f;
        q.w = (r02 - r20) / s;
        q.x = (r01 + r10) / s;
        q.y = 0.25f * s;
        q.z = (r12 + r21) / s;
    } else {
        float s = std::sqrt(1.0f + r22 - r00 - r11) * 2.0f;
        q.w = (r10 - r01) / s;
        q.x = (r02 + r20) / s;
        q.y = (r12 + r21) / s;
        q.z = 0.25f * s;
    }
    rotation = Normalize(q);
}

// ============================================================================
// Geometry primitives
// ============================================================================
struct Ray {
    Vec3 origin;
    Vec3 direction;
    Vec3 At(float t) const { return origin + direction * t; }
};

struct Plane {
    Vec3 normal;
    float distance = 0.0f;
    float GetDistance(const Vec3& point) const { return Dot(normal, point) + distance; }
};

inline bool RayPlane(const Ray& ray, const Plane& plane, float& out_t) {
    float denom = Dot(plane.normal, ray.direction);
    if (std::fabs(denom) < EPSILON) return false;
    out_t = -plane.GetDistance(ray.origin) / denom;
    return out_t >= 0.0f;
}

inline bool RaySphere(const Ray& ray, const Vec3& center, float radius, float& out_t) {
    Vec3 oc = ray.origin - center;
    float a = Dot(ray.direction, ray.direction);
    float b = 2.0f * Dot(oc, ray.direction);
    float c = Dot(oc, oc) - radius * radius;
    float discriminant = b * b - 4.0f * a * c;
    if (discriminant < 0.0f) return false;
    float sqrt_d = std::sqrt(discriminant);
    float t1 = (-b - sqrt_d) / (2.0f * a);
    float t2 = (-b + sqrt_d) / (2.0f * a);
    if (t1 >= 0.0f) { out_t = t1; return true; }
    if (t2 >= 0.0f) { out_t = t2; return true; }
    return false;
}

struct AABB {
    Vec3 min = Vec3(INF, INF, INF);
    Vec3 max = Vec3(-INF, -INF, -INF);

    AABB() = default;
    AABB(const Vec3& min_, const Vec3& max_) : min(min_), max(max_) {}

    bool IsValid() const { return min.x <= max.x && min.y <= max.y && min.z <= max.z; }
    Vec3 Center() const { return (min + max) * 0.5f; }
    Vec3 Extents() const { return (max - min) * 0.5f; }

    float Volume() const {
        const Vec3 e = Extents();
        return e.x * e.y * e.z * 8.0f;
    }

    float SurfaceArea() const {
        const Vec3 e = Extents();
        return 8.0f * (e.x * e.y + e.y * e.z + e.z * e.x);
    }

    void Expand(const Vec3& point) { min = Min(min, point); max = Max(max, point); }
    void Expand(const AABB& other) { min = Min(min, other.min); max = Max(max, other.max); }

    bool Contains(const Vec3& point) const {
        return point.x >= min.x && point.x <= max.x &&
               point.y >= min.y && point.y <= max.y &&
               point.z >= min.z && point.z <= max.z;
    }

    bool Intersects(const AABB& other) const {
        return min.x <= other.max.x && max.x >= other.min.x &&
               min.y <= other.max.y && max.y >= other.min.y &&
               min.z <= other.max.z && max.z >= other.min.z;
    }

    bool RayIntersect(const Ray& ray, float& t_min, float& t_max) const {
        Vec3 inv_dir(1.0f / ray.direction.x, 1.0f / ray.direction.y, 1.0f / ray.direction.z);
        Vec3 t1 = (min - ray.origin) * inv_dir;
        Vec3 t2 = (max - ray.origin) * inv_dir;
        Vec3 t_near = Min(t1, t2);
        Vec3 t_far = Max(t1, t2);
        t_min = Max(t_near.x, Max(t_near.y, t_near.z));
        t_max = Min(t_far.x, Min(t_far.y, t_far.z));
        return t_max >= t_min && t_max >= 0.0f;
    }
};

struct Sphere {
    Vec3 center;
    float radius = 0.0f;

    bool Contains(const Vec3& p) const { return Length2(p - center) <= radius * radius; }

    bool Intersects(const Sphere& o) const {
        float r = radius + o.radius;
        return Length2(center - o.center) <= r * r;
    }

    bool Intersects(const AABB& box) const {
        Vec3 closest = Clamp(center, box.min, box.max);
        return Length2(center - closest) <= radius * radius;
    }
};

// ============================================================================
// Color
// ============================================================================
struct Color {
    float r = 1.0f, g = 1.0f, b = 1.0f, a = 1.0f;

    Color() = default;
    constexpr Color(float r_, float g_, float b_, float a_ = 1.0f) : r(r_), g(g_), b(b_), a(a_) {}

    explicit Color(uint32_t hex) {
        r = static_cast<float>((hex >> 24) & 0xFF) / 255.0f;
        g = static_cast<float>((hex >> 16) & 0xFF) / 255.0f;
        b = static_cast<float>((hex >> 8) & 0xFF) / 255.0f;
        a = static_cast<float>(hex & 0xFF) / 255.0f;
    }

    Vec3 ToVec3() const { return Vec3(r, g, b); }
    Vec4 ToVec4() const { return Vec4(r, g, b, a); }

    static Color HSV(float h, float s, float v) {
        float c = v * s;
        float x = c * (1.0f - std::fabs(std::fmod(h * 6.0f, 2.0f) - 1.0f));
        float m = v - c;
        float r, g, b;
        if (h < 1.0f / 6.0f) { r = c; g = x; b = 0; }
        else if (h < 2.0f / 6.0f) { r = x; g = c; b = 0; }
        else if (h < 3.0f / 6.0f) { r = 0; g = c; b = x; }
        else if (h < 4.0f / 6.0f) { r = 0; g = x; b = c; }
        else if (h < 5.0f / 6.0f) { r = x; g = 0; b = c; }
        else { r = c; g = 0; b = x; }
        return Color(r + m, g + m, b + m, 1.0f);
    }
};

} // namespace kartgib
