// ui/HudModel.hpp
//
// The state the HUD renders from.
//
// Derived directly from the concept sheet: LAP n/3, POS n/100, shield and
// health, railgun ammunition, speedometer with gear, kill feed, minimap
// legend entries, and hackup state.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <vector>
#include <string>
#include <cstdint>

namespace kartgib {

class HudModel {
public:
    // The state the HUD renders from.
    //
    // Derived directly from the concept sheet: LAP n/3, POS n/100, shield and
    // health, railgun ammunition, speedometer with gear, kill feed, minimap
    // legend entries, and hackup state.

    uint32_t lap = 1;  // Current lap
    uint32_t total_laps = 3;  // Total laps
    uint32_t position = 1;  // Race position
    uint32_t total_racers = 100;  // Racer count
    float shield = 100.0f;  // Shield value
    float health = 100.0f;  // Health value
    uint32_t railgun_ammo = 0;  // Railgun charges
    uint32_t railgun_reserve = 0;  // Reserve charges
    float speed_kph = 0.0f;  // Speedometer reading
    uint32_t gear = 1;  // Displayed gear
    std::vector<std::string> kill_feed = {};  // Recent eliminations
    std::vector<std::string> hackups = {};  // Active hackups
    std::vector<uint32_t> minimap_markers = {};  // Minimap marker ids
};

} // namespace kartgib
