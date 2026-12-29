#include "reap/ReapPhysicalOwnership.hpp"
#include "deep2/BeaconismResidency.h"
#include "reap/ReapMemoryBudget.hpp"
#define CHECK(condition) do { if (!(condition)) return 1; } while (false)

int main() {
    using namespace RawrXD::Reap;
    ReapPhysicalOwnership owner(1000);
    ReapAllocationTicket host{}, gpu{};
    int physicalAcquires = 0, physicalReleases = 0;
    CHECK(owner.acquire(600, ReapMemoryDomain::Host, ReapAllocationClass::Shared,
        [&](const ReapAllocationTicket&) { ++physicalAcquires; return true; }, host));
    CHECK(owner.acquire(400, ReapMemoryDomain::GPU, ReapAllocationClass::Expert,
        [&](const ReapAllocationTicket&) { ++physicalAcquires; return true; }, gpu));
    ReapAllocationTicket denied{};
    CHECK(!owner.acquire(1, ReapMemoryDomain::Host, ReapAllocationClass::KV,
        [&](const ReapAllocationTicket&) { return true; }, denied));
    CHECK(!owner.release(host, [&](const ReapAllocationTicket&) { return false; }));
    auto held = owner.snapshot();
    CHECK(held.host_resident_bytes == 600 && held.gpu_resident_bytes == 400);
    CHECK(owner.release(host, [&](const ReapAllocationTicket&) { ++physicalReleases; return true; }));
    CHECK(owner.release(gpu, [&](const ReapAllocationTicket&) { ++physicalReleases; return true; }));
    CHECK(!owner.release(gpu, [&](const ReapAllocationTicket&) { return true; }));
    auto done = owner.snapshot();
    CHECK(physicalAcquires == 2 && physicalReleases == 2);
    CHECK(done.host_resident_bytes == 0 && done.gpu_resident_bytes == 0);
    CHECK(done.rejected_allocations == 1 && owner.validate());

    using namespace Deep2::Beaconism;
    ReapMemoryBudget budget(100);
    ResidencyScheduler scheduler;
    CHECK(scheduler.configureHostBudget(100));
    CHECK(scheduler.bindAggregateBudget(&budget));
    const BlockId id{1, 7};
    uint64_t generation = 0;
    CHECK(scheduler.admit(id, 60, -1, &generation, true) == -1);
    CHECK(budget.snapshot().host_resident_bytes == 60);
    CHECK(scheduler.setPendingGeneration(id, generation));
    scheduler.release(id);
    CHECK(budget.snapshot().host_resident_bytes == 60);
    CHECK(!scheduler.releaseTemporaryHost(id, generation));
    CHECK(scheduler.completeGeneration(id, generation));
    scheduler.release(id);
    CHECK(scheduler.vegetate(id));
    CHECK(budget.snapshot().host_resident_bytes == 0 && budget.validate());
    const BlockId oversized{1, 8};
    CHECK(scheduler.admit(oversized, 101, -1, nullptr, true) == -2);
    CHECK(scheduler.residentBytes() == 0);
    return 0;
}
