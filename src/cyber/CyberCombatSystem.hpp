// cyber/CyberCombatSystem.hpp
//
// Player-versus-player cyber combat.
//
// Both players have agency: the attacker traces, exploits and delivers
// a payload; the target either counters (quarantine, counter-hack) or
// ignores it and takes the hit. Bandwidth is the shared resource that
// makes attacking a choice against shooting and racing.
//
// GENERATED SCAFFOLD. The structure is real; the bodies marked
// TODO(impl) are not. See tools/scaffold.py --status.

#pragma once

#include <vector>
#include <cstdint>
#include "core/kmath.hpp"
#include "cyber/CyberAttack.hpp"
#include "cyber/CyberTarget.hpp"

namespace kartgib {

struct CyberAttack;

class CyberCombatSystem {
public:
    // Player-versus-player cyber combat.
    //
    // Both players have agency: the attacker traces, exploits and delivers
    // a payload; the target either counters (quarantine, counter-hack) or
    // ignores it and takes the hit. Bandwidth is the shared resource that
    // makes attacking a choice against shooting and racing.

    float bandwidth = 100.0f;  // Attacker's remaining bandwidth
    float regen_rate = 5.0f;  // Bandwidth regenerated per second
    std::vector<CyberAttack> active_attacks = {};  // Attacks in flight

    void Update(float delta, std::vector<uint32_t>& players);  // Advance cyber combat, regen bandwidth, apply landed payloads
    bool Launch(uint32_t attacker_id, uint32_t target_id, CyberTarget system);  // Attempt to launch a cyber attack
    bool Counter(uint32_t target_id, size_t attack_index);  // Attempt to counter an incoming attack
    void ApplyPayload(CyberAttack& attack, uint32_t target_id);  // Apply a landed payload to its target
};

} // namespace kartgib
