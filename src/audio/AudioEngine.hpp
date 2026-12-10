// audio/AudioEngine.hpp
//
// Engine RPM synthesis, tyre slip, boost, wind, impacts, the railgun
// crack, distant explosions, environment reverb and dynamic music intensity.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <vector>
#include <string>
#include <cstdint>
#include "core/kmath.hpp"

namespace kartgib {

class Vec3;

class AudioEngine {
public:
    // Engine RPM synthesis, tyre slip, boost, wind, impacts, the railgun
    // crack, distant explosions, environment reverb and dynamic music intensity.

    bool Initialize(uint32_t sample_rate);  // Open the output device
    void Update(float delta, const std::vector<uint32_t>& listeners);  // Advance mixing and parameter automation
    uint32_t PlayOneShot(const std::string& asset, const Vec3& position);  // Fire a one-shot and return its handle
    void SetMusicIntensity(float intensity);  // Drive the music layer mix
};

} // namespace kartgib
