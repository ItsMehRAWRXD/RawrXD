#include "deep2/BeaconismResidency.h"
#include "reap/ReapMemoryBudget.hpp"

#include <cassert>

int main() {
    using namespace Deep2::Beaconism;
    using namespace RawrXD::Reap;
    ResidencyScheduler scheduler;
    scheduler.addDevice("GPU0", 1024, 0);
    ReapMemoryBudget aggregate(1024);
    assert(scheduler.bindAggregateBudget(&aggregate));

    int calls = 0;
    scheduler.bindAggregatePhysicalAdmission(
        [&](const ReapAllocationTicket&) { ++calls; return false; });
    BlockId rejected{7, 1};
    uint64_t generation = 0;
    assert(scheduler.admitExactDevice(rejected, 512, 0, &generation) == -2);
    assert(calls == 1 && generation == 0);
    auto rolledBack = aggregate.snapshot();
    assert(rolledBack.host_resident_bytes == 0 && rolledBack.gpu_resident_bytes == 0);
    assert(rolledBack.pending_reservation_bytes == 0);

    scheduler.bindAggregatePhysicalAdmission(
        [&](const ReapAllocationTicket&) { ++calls; return true; });
    BlockId accepted{7, 2};
    assert(scheduler.admitExactDevice(accepted, 512, 0, &generation) == 0);
    auto committed = aggregate.snapshot();
    assert(committed.gpu_resident_bytes == 512 && committed.pending_reservation_bytes == 0);
    assert(scheduler.releaseGeneration(accepted, generation));
    int releaseCalls = 0;
    scheduler.bindAggregatePhysicalRelease(
        [&](const ReapAllocationTicket&) { ++releaseCalls; return false; });
    assert(!scheduler.releasePhysical(accepted, generation));
    assert(scheduler.vegetate(accepted) == false);
    auto held = aggregate.snapshot();
    assert(held.gpu_resident_bytes == 512);
    scheduler.bindAggregatePhysicalRelease(
        [&](const ReapAllocationTicket&) { ++releaseCalls; return true; });
    assert(scheduler.releasePhysical(accepted, generation));
    assert(scheduler.vegetate(accepted));
    auto retired = aggregate.snapshot();
    assert(retired.gpu_resident_bytes == 0 && releaseCalls == 2 && aggregate.validate());
    return 0;
}
