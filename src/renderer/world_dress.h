#pragma once

// World dressing compiler.
//
// THREE DISTINCT LAYERS, and they must not blur together:
//
//   TrackGraph            authoritative physical geometry and collision
//   WorldDressCompiler    deterministic STATIC visual geometry derived from
//                         the TrackGraph
//   GameplayEffectRenderer dynamic presentation of Hackups and other
//                         temporary effects
//
// The dressing compiler never writes to the TrackGraph and never touches
// simulation state. It reads the graph and produces a manifest, and that
// manifest is the only thing the renderer consumes.
//
// Every prop records the segment it came from and a per-prop seed, so the
// dressing can be regenerated exactly and cannot drift away from the
// collision geometry it was derived from.

#include "core/kmath.hpp"
#include "track/track_data.h"

#include <cstdint>
#include <vector>

namespace kartgib {

enum class DressPropType : uint32_t {
    CentreDash = 0,
    EdgeLine,
    KerbRed,
    KerbWhite,
    BarrierPost,
    BarrierRail,
    ChevronSign,
    StartGantryPost,
    StartGantryBeam,
    CheckpointPost,
    CheckpointBanner,
    Count
};

inline constexpr uint32_t kDressPropTypeCount = static_cast<uint32_t>(DressPropType::Count);

const char* DressPropTypeName(DressPropType type);

struct DressProp {
    DressPropType type = DressPropType::CentreDash;

    // The segment this prop was generated from. Every prop must reference a
    // valid segment; the certification gate checks it.
    uint32_t segment_index = UINT32_MAX;

    // The step along the segment, so a prop can be located exactly.
    uint32_t step_index = 0;

    // The per-prop seed. Any choice that could vary is derived from this,
    // so the same seed always produces the same prop.
    uint32_t seed = 0;

    Mat4 transform;
    uint32_t mesh_id = UINT32_MAX;
    uint32_t material_id = 0;
    Vec4 tint = Vec4(1.0f, 1.0f, 1.0f, 1.0f);
};

struct DressManifest {
    std::vector<DressProp> props;
    uint32_t counts[kDressPropTypeCount] = {0};

    // A hash of the generated geometry. Two runs over the same track and
    // seed must produce the same hash.
    uint64_t hash = 0;

    uint32_t CountOf(DressPropType type) const {
        return counts[static_cast<uint32_t>(type)];
    }
};

class WorldDressCompiler {
public:
    // Compile the dressing for a track.
    //
    // Deterministic: the same track and seed always produce the same
    // manifest, byte for byte.
    static DressManifest Compile(const TrackGraph& track, uint64_t seed);

    // The seed the world was generated with, if it recorded one.
    static constexpr uint64_t kDefaultSeed = 0x9E3779B97F4A7C15ull;
};

} // namespace kartgib
