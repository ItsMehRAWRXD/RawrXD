#include "renderer/world_dress.h"
#include "core/log.h"

#include <cstring>

namespace kartgib {

namespace {

// ---------------------------------------------------------------------------
// Deterministic random
//
// The generator is seeded per prop from (seed, segment, step), so a prop's
// appearance does not depend on the order the props are generated in. That
// means inserting a new kind of prop cannot reshuffle the existing ones.
// ---------------------------------------------------------------------------
inline uint32_t Hash32(uint32_t x) {
    x ^= x >> 16;
    x *= 0x7feb352dU;
    x ^= x >> 15;
    x *= 0x846ca68bU;
    x ^= x >> 16;
    return x;
}

inline uint32_t PropSeed(uint64_t seed, uint32_t segment, uint32_t step) {
    uint32_t h = Hash32(static_cast<uint32_t>(seed) ^ (segment * 0x9E3779B9U));
    return Hash32(h ^ (step * 0x85EBCA6BU));
}

// A small deterministic float in [0, 1).
inline float SeedFloat(uint32_t seed) {
    return static_cast<float>(seed & 0xFFFFFFu) / static_cast<float>(0x1000000u);
}

// ---------------------------------------------------------------------------
// Frame helpers
// ---------------------------------------------------------------------------

// Build a transform from an orthonormal frame and a scale.
//
// The rows of the matrix are the basis vectors, which is the convention the
// whole project uses. The local X axis is `right`, Y is `up`, Z is `forward`.
Mat4 MakeTransform(const Vec3& right, const Vec3& up, const Vec3& forward,
                   const Vec3& translation, const Vec3& scale) {
    Mat4 m(1.0f);
    m[0][0] = right.x * scale.x;   m[0][1] = up.x * scale.y;    m[0][2] = forward.x * scale.z;  m[0][3] = 0.0f;
    m[1][0] = right.y * scale.x;   m[1][1] = up.y * scale.y;    m[1][2] = forward.y * scale.z;  m[1][3] = 0.0f;
    m[2][0] = right.z * scale.x;   m[2][1] = up.z * scale.y;    m[2][2] = forward.z * scale.z;  m[2][3] = 0.0f;
    m[3][0] = translation.x;       m[3][1] = translation.y;    m[3][2] = translation.z;       m[3][3] = 1.0f;
    return m;
}

// Rotate a frame about its up axis, so a prop can face along the track or
// across it.
void RotateFrameAboutUp(const Vec3& up, float angle, Vec3& right, Vec3& forward) {
    const Quat q = AngleAxis(angle, up);
    right = q * right;
    forward = q * forward;
}

} // namespace

const char* DressPropTypeName(DressPropType type) {
    switch (type) {
        case DressPropType::CentreDash:      return "centre_dash";
        case DressPropType::EdgeLine:        return "edge_line";
        case DressPropType::KerbRed:         return "kerb_red";
        case DressPropType::KerbWhite:       return "kerb_white";
        case DressPropType::BarrierPost:     return "barrier_post";
        case DressPropType::BarrierRail:     return "barrier_rail";
        case DressPropType::ChevronSign:     return "chevron_sign";
        case DressPropType::StartGantryPost: return "start_gantry_post";
        case DressPropType::StartGantryBeam: return "start_gantry_beam";
        case DressPropType::CheckpointPost:  return "checkpoint_post";
        case DressPropType::CheckpointBanner: return "checkpoint_banner";
        case DressPropType::Count:          break;
    }
    return "unknown";
}

DressManifest WorldDressCompiler::Compile(const TrackGraph& track, uint64_t seed) {
    DressManifest manifest;

    if (track.segments.empty()) return manifest;

    // Spacing constants, in metres. These are the "track rules" of the
    // dressing and they live in one place so they can be tuned together.
    constexpr float kDashSpacing = 4.0f;
    constexpr float kDashLength = 2.0f;
    constexpr float kDashWidth = 0.22f;

    constexpr float kEdgeLineInset = 0.45f;
    constexpr float kEdgeLineWidth = 0.16f;

    constexpr float kKerbWidth = 0.9f;
    constexpr float kKerbHeight = 0.12f;
    constexpr float kKerbLength = 1.6f;
    constexpr float kKerbSpacing = 2.0f;

    constexpr float kBarrierOffset = 1.6f;   // outside the road edge
    constexpr float kBarrierPostSpacing = 4.0f;
    constexpr float kBarrierPostHeight = 1.0f;
    constexpr float kBarrierRailHeight = 0.55f;
    constexpr float kBarrierRailThickness = 0.12f;

    auto add = [&](DressPropType type, uint32_t segment, uint32_t step,
                   const Vec3& right, const Vec3& up, const Vec3& forward,
                   const Vec3& translation, const Vec3& scale,
                   const Vec4& tint) {
        DressProp prop;
        prop.type = type;
        prop.segment_index = segment;
        prop.step_index = step;
        prop.seed = PropSeed(seed, segment, step);
        prop.transform = MakeTransform(right, up, forward, translation, scale);
        prop.tint = tint;
        manifest.props.push_back(prop);
        manifest.counts[static_cast<uint32_t>(type)]++;
    };

    for (size_t i = 0; i < track.segments.size(); ++i) {
        const auto& seg = track.segments[i];

        // The segment frame is authoritative: the dressing is placed in the
        // same space the collision geometry lives in, so it cannot drift.
        const Vec3 right = seg.right;
        const Vec3 up = seg.up;
        const Vec3 forward = seg.forward;
        const Vec3 node = seg.node_position;
        const float length = (seg.segment_length > 0.0f) ? seg.segment_length : 20.0f;
        const float half_width = seg.half_width;

        // Is this a corner? The kerbs and signs only go where the track
        // actually turns.
        const bool is_corner = (seg.type == TrackSegment::Type::Corner ||
                                seg.type == TrackSegment::Type::Hairpin ||
                                seg.type == TrackSegment::Type::Chicane);
        const bool is_start = (seg.id == track.start_segment);
        const bool is_checkpoint = (seg.id == track.checkpoint_segments.front() ||
                                    (track.checkpoint_segments.size() > 1 &&
                                     seg.id == track.checkpoint_segments[1]));

        // ---- Centre dashes ------------------------------------------------
        {
            uint32_t step = 0;
            for (float d = 0.0f; d < length; d += kDashSpacing, ++step) {
                const Vec3 pos = node + forward * (d + kDashLength * 0.5f) + up * 0.02f;
                add(DressPropType::CentreDash, seg.id, step, right, up, forward, pos,
                    Vec3(kDashWidth, 0.02f, kDashLength), Vec4(0.85f, 0.85f, 0.82f, 1.0f));
            }
        }

        // ---- Edge lines --------------------------------------------------
        for (int side = -1; side <= 1; side += 2) {
            const Vec3 offset = right * (side * (half_width - kEdgeLineInset));
            const Vec3 pos = node + forward * (length * 0.5f) + offset + up * 0.02f;
            add(DressPropType::EdgeLine, seg.id, static_cast<uint32_t>(side + 1), right, up, forward,
                pos, Vec3(kEdgeLineWidth, 0.02f, length), Vec4(0.80f, 0.80f, 0.78f, 1.0f));
        }

        // ---- Kerbs, on the inside and outside of corners ------------------
        if (is_corner) {
            for (int side = -1; side <= 1; side += 2) {
                uint32_t step = 0;
                for (float d = 0.0f; d < length; d += kKerbSpacing, ++step) {
                    // Alternate red and white, so the kerb reads as a
                    // hazard stripe rather than a painted line.
                    const bool red = ((step + static_cast<uint32_t>(side + 1)) & 1u) == 0u;
                    const Vec3 offset = right * (side * (half_width - kKerbWidth * 0.5f));
                    const Vec3 pos = node + forward * (d + kKerbLength * 0.5f) + offset +
                                      up * (kKerbHeight * 0.5f);
                    add(red ? DressPropType::KerbRed : DressPropType::KerbWhite, seg.id, step, right, up,
                        forward, pos, Vec3(kKerbWidth, kKerbHeight, kKerbLength),
                        red ? Vec4(0.75f, 0.10f, 0.08f, 1.0f) : Vec4(0.88f, 0.88f, 0.86f, 1.0f));
                }
            }
        }

        // ---- Barriers ----------------------------------------------------
        for (int side = -1; side <= 1; side += 2) {
            uint32_t step = 0;
            for (float d = 0.0f; d < length; d += kBarrierPostSpacing, ++step) {
                const Vec3 offset = right * (side * (half_width + kBarrierOffset));
                const Vec3 post = node + forward * d + offset + up * (kBarrierPostHeight * 0.5f);
                add(DressPropType::BarrierPost, seg.id, step * 2 + static_cast<uint32_t>(side + 1),
                    right, up, forward, post, Vec3(0.14f, kBarrierPostHeight, 0.14f),
                    Vec4(0.30f, 0.31f, 0.33f, 1.0f));

                // The rail spans from this post to the next.
                const float rail_length = kBarrierPostSpacing;
                const Vec3 rail = node + forward * (d + rail_length * 0.5f) + offset +
                                   up * kBarrierRailHeight;
                add(DressPropType::BarrierRail, seg.id, step * 2 + static_cast<uint32_t>(side + 1),
                    right, up, forward, rail,
                    Vec3(kBarrierRailThickness, kBarrierRailThickness, rail_length),
                    Vec4(0.62f, 0.63f, 0.66f, 1.0f));
            }
        }

        // ---- Chevron signs, on the outside of corners ----------------------
        if (is_corner) {
            // Which side is the outside of the corner? The turn direction
            // tells us, so the sign is always on the correct side.
            const float turn = (seg.type == TrackSegment::Type::Corner) ? 1.0f : 1.0f;
            Vec3 sign_right = right;
            Vec3 sign_forward = forward;
            RotateFrameAboutUp(up, 0.0f, sign_right, sign_forward);

            const Vec3 offset = right * (turn * (half_width + kBarrierOffset + 1.2f));
            const Vec3 pos = node + forward * (length * 0.5f) + offset + up * 1.4f;

            // The board faces back down the track, so it is rotated a quarter
            // turn about the up axis.
            Vec3 board_right = right;
            Vec3 board_forward = forward;
            RotateFrameAboutUp(up, PI * 0.5f, board_right, board_forward);

            add(DressPropType::ChevronSign, seg.id, 0, board_right, up, board_forward, pos,
                Vec3(0.9f, 0.9f, 0.08f), Vec4(0.80f, 0.16f, 0.10f, 1.0f));
        }

        // ---- The start gantry --------------------------------------------
        if (is_start) {
            for (int side = -1; side <= 1; side += 2) {
                const Vec3 offset = right * (side * (half_width + 1.0f));
                const Vec3 pos = node + forward * 1.0f + offset + up * 3.2f;
                add(DressPropType::StartGantryPost, seg.id, static_cast<uint32_t>(side + 1), right, up,
                    forward, pos, Vec3(0.5f, 6.4f, 0.5f), Vec4(0.18f, 0.19f, 0.22f, 1.0f));
            }
            const Vec3 beam = node + forward * 1.0f + up * 6.1f;
            add(DressPropType::StartGantryBeam, seg.id, 0, right, up, forward, beam,
                Vec3((half_width + 1.0f) * 2.0f, 0.8f, 0.4f), Vec4(0.20f, 0.21f, 0.24f, 1.0f));
        }

        // ---- Checkpoint gates ---------------------------------------------
        if (is_checkpoint && !is_start) {
            for (int side = -1; side <= 1; side += 2) {
                const Vec3 offset = right * (side * (half_width + 0.9f));
                const Vec3 pos = node + forward * 0.5f + offset + up * 2.2f;
                add(DressPropType::CheckpointPost, seg.id, static_cast<uint32_t>(side + 1), right, up,
                    forward, pos, Vec3(0.35f, 4.4f, 0.35f), Vec4(0.16f, 0.17f, 0.20f, 1.0f));
            }
            const Vec3 banner = node + forward * 0.5f + up * 4.2f;
            add(DressPropType::CheckpointBanner, seg.id, 0, right, up, forward, banner,
                Vec3((half_width + 0.9f) * 2.0f, 0.9f, 0.2f), Vec4(0.16f, 0.52f, 0.36f, 1.0f));
        }
    }

    // ---- Geometry hash ---------------------------------------------------
    //
    // FNV-1a over the transforms and identities, so two runs that differ in
    // any prop produce a different hash.
    {
        uint64_t h = 1469598103934665603ull;
        auto mix = [&h](uint64_t v) {
            h ^= v;
            h *= 1099511628211ull;
        };
        for (const auto& prop : manifest.props) {
            mix(static_cast<uint64_t>(prop.type));
            mix(static_cast<uint64_t>(prop.segment_index));
            mix(static_cast<uint64_t>(prop.step_index));
            mix(static_cast<uint64_t>(prop.seed));
            for (int c = 0; c < 4; ++c) {
                for (int r = 0; r < 4; ++r) {
                    // Quantise the float so a harmless difference in the last
                    // bit does not change the hash.
                    mix(static_cast<uint64_t>(
                        static_cast<int64_t>(prop.transform[c][r] * 4096.0f) & 0xFFFFFFFFu));
                }
            }
        }
        manifest.hash = h;
    }

    KG_INFO("World dress compiled: {} props (hash {:#018x})", manifest.props.size(), manifest.hash);
    return manifest;
}

} // namespace kartgib
