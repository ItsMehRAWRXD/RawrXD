// hackups/EmpFootHackup.hpp
//
// EMP -- Temporarily disables nearby vehicle hackups
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include "hackups/Hackup.hpp"

namespace kartgib {

class EmpFootHackup : public Hackup {
public:
    // EMP -- Temporarily disables nearby vehicle hackups

    float radius = 30.0f;  // Effect radius in metres
};

} // namespace kartgib
