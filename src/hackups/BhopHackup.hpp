// hackups/BhopHackup.hpp
//
// BHop.exe -- Chained jumps preserve and increase momentum
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include "hackups/Hackup.hpp"

namespace kartgib {

class BhopHackup : public Hackup {
public:
    // BHop.exe -- Chained jumps preserve and increase momentum

    float chain_window = 0.25f;  // Seconds between jumps that keeps the chain
};

} // namespace kartgib
