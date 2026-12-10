// replay/ReplayRecorder.hpp
//
// Records inputs and events rather than video, so an entire race can be
// replayed from arbitrary cameras.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <string>
#include <cstdint>
#include "core/kmath.hpp"
#include "track/track_data.h"

namespace kartgib {

class KartState;

class ReplayRecorder {
public:
    // Records inputs and events rather than video, so an entire race can be
    // replayed from arbitrary cameras.

    void Start(uint64_t world_seed);  // Begin recording a race
    void RecordInput(uint32_t kart_id, uint32_t frame, const KartState::InputState& input);  // Record one kart's input for a frame
    void RecordEvent(const std::string& kind, const std::string& payload);  // Record a discrete event such as a kill or a hackup pickup
    std::string Stop();  // Stop recording and return the replay blob
};

} // namespace kartgib
