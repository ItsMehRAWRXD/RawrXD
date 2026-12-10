// hackups/GhostHackup.hpp
//
// Ghost.exe -- Briefly hides you from ESP and radar
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include "hackups/Hackup.hpp"

namespace kartgib {

class GhostHackup : public Hackup {
public:
    // Ghost.exe -- Briefly hides you from ESP and radar

    float duration = 6.0f;  // Seconds of effect
};

} // namespace kartgib
