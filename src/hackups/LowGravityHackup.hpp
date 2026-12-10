// hackups/LowGravityHackup.hpp
//
// LowGravity.cfg -- Huge jumps and aerial control
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include "hackups/Hackup.hpp"

namespace kartgib {

class LowGravityHackup : public Hackup {
public:
    // LowGravity.cfg -- Huge jumps and aerial control

    float gravity_scale = 0.35f;  // Gravity scale while active
};

} // namespace kartgib
