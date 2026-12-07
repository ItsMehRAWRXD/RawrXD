// Standalone production-header contract: no mocked scheduler or GPU claims.
// Build: c++ -std=c++17 -Wall -Wextra -pedantic -I. tests/closure_wave/beaconism_generation_contract.cpp -o beaconism_generation_contract
#include "src/deep2/BeaconismResidency.h"
#include <cstdlib>
#include <iostream>
using Deep2::Beaconism::BlockId;
using Deep2::Beaconism::ResidencyScheduler;
static void require(bool ok, const char* why) {
    if (!ok) { std::cerr << "BEACONISM_CONTRACT_FAIL: " << why << '\n'; std::exit(1); }
}
int main() {
    ResidencyScheduler s;
    require(s.configureHostBudget(64), "host budget");
    const BlockId id{0x1234, 7};
    uint64_t first = 0;
    require(s.admit(id, 32, -1, &first, true) == -1 && first != 0,
            "host-only allocation returns a generation-qualified reservation");
    require(s.hostResidentBytes() == 32, "first allocation charged once");
    require(!s.retireGeneration(id, first), "pinned reservation cannot retire");

    // Two consumers of the same package block must share one allocation.
    uint64_t coalesced = 0;
    require(s.admit(id, 32, -1, &coalesced, true) == -1 && coalesced == first,
            "identical concurrent-style acquisitions share generation");
    require(s.hostResidentBytes() == 32, "shared acquisition cannot double-charge RAM");
    require(s.releaseGeneration(id, first), "first lease release");
    require(!s.retireGeneration(id, first), "remaining lease protects block");
    require(s.releaseGeneration(id, first), "second lease release");
    require(!s.releaseGeneration(id, first), "double release rejected");
    require(s.retireGeneration(id, first), "retire after all leases drained");
    require(s.hostResidentBytes() == 0, "retirement refunds RAM");

    // A delayed release/retirement from an old owner must not touch replacement bytes.
    uint64_t second = 0;
    require(s.admit(id, 32, -1, &second, true) == -1 && second > first,
            "replacement gets a fresh generation");
    require(!s.releaseGeneration(id, first), "stale release rejected");
    require(!s.retireGeneration(id, first), "stale retirement rejected");
    require(s.hostResidentBytes() == 32, "stale acknowledgments preserve new charge");

    // GPU completion semantics are modeled here as the scheduler's pending flag;
    // actual GPU fence/physical device certification is intentionally out of scope.
    require(s.setPendingGeneration(id, second), "mark pending work");
    require(!s.retireGeneration(id, second), "pending work cannot retire");
    require(s.releaseGeneration(id, second), "release consumer while pending");
    require(!s.retireGeneration(id, second), "pending work protects zero-ref allocation");
    require(!s.completeGeneration(id, first), "stale GPU completion rejected");
    require(s.completeGeneration(id, second), "current generation completes");
    require(s.retireGeneration(id, second), "completed idle allocation retires");
    require(s.hostResidentBytes() == 0, "pending completion refunds RAM after retirement");

    s.setMemorylessAccessTracking(true);
    require(s.memorylessAccessTracking(), "memoryless mode enabled");
    require(s.recordAccess(id) == 0, "memoryless mode disables predictions");
    require(s.speculativeHistoryEntries() == 0, "memoryless mode keeps no prediction history");
    std::cout << "BEACONISM_GENERATION_CONTRACT_PASS\n";
    return 0;
}
