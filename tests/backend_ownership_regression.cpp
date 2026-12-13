#include "deep2/vwa/VirtualTensor.hpp"
#include "deep2/vwa/VwaPhysical.hpp"
#include "deep2/BeaconismResidency.h"
#include "reap/ReapMemoryBudget.hpp"

#include <cstdio>
#include <cstring>
#include <vector>

namespace {
bool check(bool value, const char* label) {
    if (!value) std::fprintf(stderr, "FAIL: %s\n", label);
    return value;
}
}

int main() {
    using namespace Deep2::vwa;

    // Backend-aware logical addressing: shard identity is part of the read,
    // and a valid offset in another shard must never alias shard zero.
    MemoryBackend memory;
    const unsigned char shard0[] = {1, 2, 3, 4};
    const unsigned char shard1[] = {9, 8, 7, 6};
    memory.MapShard(0, shard0, sizeof(shard0));
    memory.MapShard(1, shard1, sizeof(shard1));
    unsigned char out[2]{};
    if (!check(memory.Read(1, 1, 2, out) && out[0] == 8 && out[1] == 7,
               "logical address preserves shard identity")) return 1;
    if (!check(!memory.Read(2, 0, 1, out), "unknown backend shard rejected")) return 1;
    if (!check(!memory.Read(1, 3, 2, out), "cross-boundary logical range rejected")) return 1;

    // Scratch pressure: the aggregate ticket is held while the scratch owner
    // is live, and a rejected admission leaves no pending charge behind.
    RawrXD::Reap::ReapMemoryBudget budget(1024);
    RawrXD::Reap::ReapAllocationTicket first{}, denied{}, retry{};
    if (!check(budget.reserve(800, RawrXD::Reap::ReapMemoryDomain::Host,
                              RawrXD::Reap::ReapAllocationClass::Scratch, first),
               "scratch reservation admitted")) return 1;
    if (!check(!budget.reserve(300, RawrXD::Reap::ReapMemoryDomain::Host,
                               RawrXD::Reap::ReapAllocationClass::Scratch, denied),
               "scratch pressure rejects oversubscription")) return 1;
    if (!check(budget.cancel(first) && budget.snapshot().pending_reservation_bytes == 0,
               "scratch cancellation releases reservation")) return 1;
    if (!check(budget.reserve(300, RawrXD::Reap::ReapMemoryDomain::Host,
                              RawrXD::Reap::ReapAllocationClass::Scratch, retry) &&
                   budget.commit(retry) && budget.retire(retry),
               "scratch retry succeeds after release")) return 1;

    // Pinned and in-flight physical owners are never evictable, even when no
    // ordinary compute lease is held.
    VirtualTensor tensor;
    tensor.tier.store(ResidencyTier::Warm);
    if (!check(tensor.CanEvict(), "unreferenced warm tensor is evictable")) return 1;
    tensor.pinned.store(true);
    if (!check(!tensor.CanEvict(), "pinned tensor is protected")) return 1;
    tensor.pinned.store(false);
    tensor.inFlight.store(true);
    if (!check(!tensor.CanEvict(), "in-flight tensor is protected")) return 1;
    tensor.inFlight.store(false);
    tensor.refCount.store(1);
    if (!check(!tensor.CanEvict(), "referenced tensor is protected")) return 1;

    // Residency ownership: a pending block cannot be reclaimed until the
    // backend completion boundary clears the pending state.
    Deep2::Beaconism::ResidencyScheduler residency;
    residency.configureHostBudget(1024);
    Deep2::Beaconism::BlockId block{3, 4};
    uint64_t generation = 0;
    if (!check(residency.admit(block, 256, -1, &generation, true) == -1,
               "host ownership admitted")) return 1;
    if (!check(residency.setPendingGeneration(block, generation),
               "pending ownership marked")) return 1;
    if (!check(!residency.releasePhysical(block, generation),
               "pending ownership cannot release physically")) return 1;
    residency.completeGeneration(block, generation);
    if (!check(residency.releaseGeneration(block, generation),
               "consumer lease released after completion")) return 1;
    if (!check(residency.releasePhysical(block, generation),
               "completed ownership can release physically")) return 1;
    if (!check(residency.retireGeneration(block, generation),
               "retired ownership removes resident charge")) return 1;

    std::puts("BACKEND_OWNERSHIP_REGRESSION=PASS");
    return 0;
}
