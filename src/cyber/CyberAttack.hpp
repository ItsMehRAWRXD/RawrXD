// cyber/CyberAttack.hpp
//
// An in-flight cyber attack: trace, exploit, payload, alert.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <cstdint>
#include "cyber/CyberTarget.hpp"

namespace kartgib {

class CyberAttack {
public:
    // An in-flight cyber attack: trace, exploit, payload, alert.

    uint32_t attacker_id = 0;  // Who is attacking
    uint32_t target_id = 0;  // Who is being attacked
    CyberTarget system = CyberTarget::None;  // Which system is targeted
    float bandwidth_cost = 20.0f;  // Bandwidth consumed
    float duration = 3.0f;  // Seconds the payload lasts
    float alert_level = 0.0f;  // How aware the target is
    bool quarantined = false;  // Whether the target has isolated it
    bool landed = false;  // Whether the payload has applied
};

} // namespace kartgib
