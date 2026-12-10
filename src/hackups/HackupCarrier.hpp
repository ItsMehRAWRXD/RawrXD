// hackups/HackupCarrier.hpp
//
// Holds the hackups a player is carrying and ticks them.
//
// A carrier can be a vehicle or an on-foot pilot. Hackups transfer
// between them: find Aimbot.exe on foot, get back in a kart, and the
// kart's railgun inherits it until it is consumed.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <vector>
#include <memory>
#include <cstdint>
#include "core/kmath.hpp"
#include "hackups/Hackup.hpp"

namespace kartgib {

class HackupCarrier {
public:
    // Holds the hackups a player is carrying and ticks them.
    //
    // A carrier can be a vehicle or an on-foot pilot. Hackups transfer
    // between them: find Aimbot.exe on foot, get back in a kart, and the
    // kart's railgun inherits it until it is consumed.

    std::vector<std::shared_ptr<Hackup>> owned = {};  // Owned hackups
    std::vector<std::shared_ptr<Hackup>> active = {};  // Currently running hackups
    float bandwidth = 100.0f;  // Cyber bandwidth pool

    bool Add(std::shared_ptr<Hackup> hackup);  // Take ownership of a hackup
    bool Remove(uint32_t id);  // Drop a hackup by id
    bool Activate(uint32_t id);  // Activate a carried hackup
    void DeactivateAll();  // End every running hackup
    void Tick(float delta);  // Tick every owned and active hackup
    int TransferTo(HackupCarrier& other);  // Move hackups to another carrier; returns how many moved
};

} // namespace kartgib
