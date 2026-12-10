#include "gameplay/camera.h"

namespace kartgib {

void Camera::Recompute(float aspect) {
    if (aspect <= 0.0f) aspect = 1.0f;

    const Vec3 forward = Normalize(target - position);

    // The camera uses a LEFT-handed basis, because the karts do.
    //
    // A kart's body frame is forward = +Z, right = +X, up = +Y. The usual
    // right-handed look-at takes side = cross(forward, up), which for a
    // forward of +Z gives -X: the opposite of the kart's right. Using it
    // renders the world mirrored, so steering left moves the kart right on
    // screen. Taking side = cross(up, forward) gives +X and matches.
    const Vec3 side = Normalize(Cross(up, forward));
    const Vec3 true_up = Cross(forward, side);

    // View matrix: the camera looks down +Z in view space.
    //     view.x = dot(side, world - eye)
    //     view.y = dot(true_up, world - eye)
    //     view.z = dot(forward, world - eye)
    //
    // In column-major storage the product is
    //     (M*v)[r] = sum_c m[c][r] * v[c]
    // so ROW r of the matrix is m[0][r], m[1][r], m[2][r], m[3][r]. The rows
    // are therefore the basis vectors, and the columns are NOT. Writing the
    // basis vectors as columns transposes the matrix, which tilts the camera
    // and sends the scene off the sides of the frame.
    Mat4 v(1.0f);
    v[0][0] = side.x;      v[0][1] = true_up.x;  v[0][2] = forward.x;  v[0][3] = 0.0f;
    v[1][0] = side.y;      v[1][1] = true_up.y;  v[1][2] = forward.y;  v[1][3] = 0.0f;
    v[2][0] = side.z;      v[2][1] = true_up.z;  v[2][2] = forward.z;  v[2][3] = 0.0f;
    v[3][0] = -Dot(side, position);
    v[3][1] = -Dot(true_up, position);
    v[3][2] = -Dot(forward, position);
    v[3][3] = 1.0f;

    view = v;

    // Left-handed perspective with a 0..1 depth range.
    const float f = 1.0f / std::tan(fov_degrees * DEG2RAD * 0.5f);
    Mat4 p(0.0f);
    p[0][0] = f / aspect;
    p[1][1] = -f;                     // Y flip: the swapchain is top-down
    p[2][2] = far_plane / (far_plane - near_plane);
    p[2][3] = 1.0f;                   // w = +z
    p[3][2] = -(near_plane * far_plane) / (far_plane - near_plane);
    p[3][3] = 0.0f;

    proj = p;
}

Vec3 Camera::Forward() const { return Normalize(target - position); }
Vec3 Camera::Right() const { return Normalize(Cross(up, Forward())); }

void Camera::BuildFrustum(float aspect, std::array<Plane, 6>& out) const {
    if (aspect <= 0.0f) aspect = 1.0f;

    const Vec3 f = Normalize(target - position);
    const Vec3 s = Normalize(Cross(up, f));
    const Vec3 u = Cross(f, s);

    const float half_h = std::tan(fov_degrees * DEG2RAD * 0.5f);
    const float half_w = half_h * aspect;

    // The four side planes, each through the eye, with inward normals.
    // The inward normal of a side plane is the forward direction scaled by the
    // half-width plus the side direction scaled by the half-height: it is
    // perpendicular to that side's edge ray.
    const Vec3 n_left   = Normalize(f * half_w + s * half_h);
    const Vec3 n_right  = Normalize(f * half_w - s * half_h);
    const Vec3 n_bottom = Normalize(f * half_w + u * half_h);
    const Vec3 n_top    = Normalize(f * half_w - u * half_h);

    out[0] = Plane{n_left,   -Dot(n_left, position)};
    out[1] = Plane{n_right,  -Dot(n_right, position)};
    out[2] = Plane{n_bottom, -Dot(n_bottom, position)};
    out[3] = Plane{n_top,    -Dot(n_top, position)};

    // Near and far, measured along the forward axis.
    out[4] = Plane{f,  -Dot(f, position) - near_plane};
    out[5] = Plane{-f,  Dot(f, position) + far_plane};
}

void CameraController::ComputeCertificationPose(const TrackGraph& track, Vec3& position, Vec3& target) {
    // Frame the starting grid from behind and above the start line, looking
    // down the track. Derived from the graph so it works on any track.
    if (track.segments.empty() || track.start_segment == UINT32_MAX) {
        position = Vec3(0.0f, 12.0f, -24.0f);
        target = Vec3(0.0f, 1.0f, 8.0f);
        return;
    }

    const auto& start = track.segments[track.start_segment];
    const Vec3 node = start.node_position;
    const Vec3 forward = start.forward;
    const Vec3 right = start.right;

    // Behind the line, offset to one side so the grid is seen at an angle
    // rather than dead-on, and high enough to see across it.
    position = node - forward * 26.0f + right * 9.0f + Vec3(0.0f, 11.0f, 0.0f);

    // Aim a little way along the track so the road recedes into the distance.
    target = node + forward * 22.0f + Vec3(0.0f, 1.0f, 0.0f);
}

Camera CameraController::Update(const std::vector<KartState>& karts, const TrackGraph& track, float dt) {
    Camera cam;
    cam.near_plane = config_.near_plane;
    cam.far_plane = config_.far_plane;
    cam.up = Vec3(0.0f, 1.0f, 0.0f);
    cam.fov_degrees = config_.fov_degrees;

    if (mode_ == CameraMode::FixedCertification) {
        // Fully deterministic: the pose comes from the track alone.
        ComputeCertificationPose(track, cam.position, cam.target);
        cam.fov_degrees = 55.0f;
        return cam;
    }

    // Find the subject kart.
    const KartState* subject = nullptr;
    for (const auto& kart : karts) {
        if (kart.entity_id == subject_) { subject = &kart; break; }
    }
    if (!subject && !karts.empty()) subject = &karts.front();
    if (!subject) {
        cam.position = Vec3(0.0f, 10.0f, -20.0f);
        cam.target = Vec3(0.0f, 0.0f, 0.0f);
        return cam;
    }

    const bool spectator = (mode_ == CameraMode::Spectator);
    const float distance = spectator ? config_.spectator_distance : config_.chase_distance;
    const float height = spectator ? config_.spectator_height : config_.chase_height;
    const float look_ahead = spectator ? config_.spectator_look_ahead : config_.chase_look_ahead;

    const Vec3 subject_forward = subject->GetForward();
    const Vec3 subject_position = subject->position;

    // The camera sits behind the kart along its heading, but the heading is
    // flattened so a kart on a banked or tilted section does not roll the
    // camera.
    Vec3 flat_forward = subject_forward;
    flat_forward.y = 0.0f;
    if (Length(flat_forward) < 0.01f) flat_forward = Vec3(0.0f, 0.0f, 1.0f);
    flat_forward = Normalize(flat_forward);

    const Vec3 desired_position =
        subject_position - flat_forward * distance + Vec3(0.0f, height, 0.0f);
    const Vec3 desired_target =
        subject_position + flat_forward * look_ahead + Vec3(0.0f, 1.0f, 0.0f);

    if (!initialised_) {
        smoothed_position_ = desired_position;
        smoothed_target_ = desired_target;
        initialised_ = true;
    } else {
        // A critically damped spring: the camera trails the kart instead of
        // being welded to it, which is what makes speed readable.
        smoothed_position_ = Damp(smoothed_position_, desired_position,
                                  config_.position_stiffness, dt);
        smoothed_target_ = Damp(smoothed_target_, desired_target,
                                config_.target_stiffness, dt);
    }

    cam.position = smoothed_position_;
    cam.target = smoothed_target_;

    // Open the field of view with speed.
    const float speed = subject->GetSpeed();
    const float t = Clamp(speed / config_.speed_fov_reference, 0.0f, 1.5f);
    cam.fov_degrees = config_.fov_degrees + config_.speed_fov_gain * t;

    return cam;
}

} // namespace kartgib
