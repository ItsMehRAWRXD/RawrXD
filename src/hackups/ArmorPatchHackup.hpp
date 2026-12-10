// hackups/ArmorPatchHackup.hpp
//
// ArmorPatch -- Survive one normally lethal hit
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include "hackups/Hackup.hpp"

namespace kartgib {

class ArmorPatchHackup : public Hackup {
public:
    // ArmorPatch -- Survive one normally lethal hit

    int charges = 1;  // Hits that can be absorbed
};

} // namespace kartgib
