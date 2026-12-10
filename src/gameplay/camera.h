#pragma once

// Camera system.
//
// The camera is a CONSUMER of simulation state. It never changes where a
// kart is, and it never feeds back into the physics. Three explicit modes:
//
//   Chase             follows a subject kart from behind
//   Spectator         follows a subject kart from further back and higher
//   FixedCertification  a fixed vantage derived from the track, used by the
//                     certification gates so a frame is reproducible
//
// The fixed mode is derived from the TrackGraph rather than hard-coded, so
// it frames the starting grid on any track rather than one hard-coded
// layout.

#include "core/kmath.hpp"
#include "track/track_data.h"

#include <array>
#include <cstdint>
#include <vector>

namespace kartgib {

enum class CameraMode : uint8_t {
    Chase = 0,
    Spectator = 1,
    FixedCertification = 2,
};

struct CameraConfig {
    // Chase.
    float chase_distance = 8.5f;
    float chase_height = 3.2f;
    float chase_look_ahead = 7.0f;

    // Spectator.
    float spectator_distance = 16.0f;
    float spectator_height = 8.0f;
    float spectator_look_ahead = 10.0f;

    // Spring.
    float position_stiffness = 9.0f;    // How fast the camera catches up
    float target_stiffness = 12.0f;     // How fast the aim point settles
    float fov_degrees = 68.0f;

    // Speed FOV: the field of view opens up with speed, which is most of
    // what makes 100 mph look like 100 mph.
    float speed_fov_gain = 10.0f;       // Extra degrees at top speed
    float speed_fov_reference = 50.0f;  // Speed (m/s) the gain is measured against

    float near_plane = 0.1f;
    float far_plane = 1200.0f;
};

struct Camera {
    Vec3 position;
    Vec3 target;
    Vec3 up = Vec3(0.0f, 1.0f, 0.0f);
    float fov_degrees = 68.0f;
    float near_plane = 0.1f;
    float far_plane = 1200.0f;

    Mat4 view;
    Mat4 proj;

    void Recompute(float aspect);
    Vec3 Forward() const;
    Vec3 Right() const;

    // Build the frustum planes directly from the camera basis.
    //
    // Extracting planes from a view-projection matrix depends on the clip
    // space convention -- a left-handed camera with a 0..1 depth range has
    // different near and far planes from a right-handed one. Deriving them
    // from the basis removes that dependency entirely.
    void BuildFrustum(float aspect, std::array<Plane, 6>& out) const;
};

class CameraController {
public:
    CameraController() = default;

    void SetMode(CameraMode mode) { mode_ = mode; initialised_ = false; }
    CameraMode GetMode() const { return mode_; }

    // The kart the camera follows. Ignored in FixedCertification mode.
    void SetSubject(uint32_t kart_id) { subject_ = kart_id; }

    void SetConfig(const CameraConfig& config) { config_ = config; }
    const CameraConfig& GetConfig() const { return config_; }

    // Compute the camera for this frame.
    //
    // `karts` is read-only input. `track` is read-only input.
    Camera Update(const std::vector<KartState>& karts, const TrackGraph& track, float dt);

    // The pose the fixed certification camera uses for a given track. This is
    // derived from the start segment so it frames the starting grid on any
    // track.
    static void ComputeCertificationPose(const TrackGraph& track, Vec3& position, Vec3& target);

private:
    CameraMode mode_ = CameraMode::Chase;
    uint32_t subject_ = UINT32_MAX;
    CameraConfig config_;

    // Smoothed chase state, so the camera lags the kart rather than being
    // welded to it.
    Vec3 smoothed_position_;
    Vec3 smoothed_target_;
    bool initialised_ = false;
};

} // namespace kartgib
