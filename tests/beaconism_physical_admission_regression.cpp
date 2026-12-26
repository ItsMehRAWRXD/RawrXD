#include <cstdio>
static int g_check_fails = 0;
static void check_release(bool ok, const char* expr, int line) {
    if (!ok) {
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, line, expr);
        ++g_check_fails;
    }
}
#define CHECK(expr) check_release(static_cast<bool>(expr), #expr, __LINE__)
#include "deep2/BeaconismResidency.h"
#include "reap/ReapMemoryBudget.hpp"

#include <cstdio>

int main() {
    using namespace Deep2::Beaconism;
    using namespace RawrXD::Reap;
    ResidencyScheduler scheduler;
    scheduler.addDevice("GPU0", 1024, 0);
    ReapMemoryBudget aggregate(1024);
    CHECK(scheduler.bindAggregateBudget(&aggregate));

    int calls = 0;
    scheduler.bindAggregatePhysicalAdmission(
        [&](const ReapAllocationTicket&) { ++calls; return false; });
    BlockId rejected{7, 1};
    uint64_t generation = 0;
    CHECK(scheduler.admitExactDevice(rejected, 512, 0, &generation) == -2);
    CHECK(calls == 1 && generation == 0);
    auto rolledBack = aggregate.snapshot();
    CHECK(rolledBack.host_resident_bytes == 0 && rolledBack.gpu_resident_bytes == 0);
    CHECK(rolledBack.pending_reservation_bytes == 0);

    scheduler.bindAggregatePhysicalAdmission(
        [&](const ReapAllocationTicket&) { ++calls; return true; });
    BlockId accepted{7, 2};
    CHECK(scheduler.admitExactDevice(accepted, 512, 0, &generation) == 0);
    auto committed = aggregate.snapshot();
    CHECK(committed.gpu_resident_bytes == 512 && committed.pending_reservation_bytes == 0);
    CHECK(scheduler.releaseGeneration(accepted, generation));
    int releaseCalls = 0;
    scheduler.bindAggregatePhysicalRelease(
        [&](const ReapAllocationTicket&) { ++releaseCalls; return false; });
    CHECK(!scheduler.releasePhysical(accepted, generation));
    CHECK(scheduler.vegetate(accepted) == false);
    auto held = aggregate.snapshot();
    CHECK(held.gpu_resident_bytes == 512);
    scheduler.bindAggregatePhysicalRelease(
        [&](const ReapAllocationTicket&) { ++releaseCalls; return true; });
    CHECK(scheduler.releasePhysical(accepted, generation));
    CHECK(scheduler.vegetate(accepted));
    auto retired = aggregate.snapshot();
    CHECK(retired.gpu_resident_bytes == 0 && releaseCalls == 2 && aggregate.validate());
    return g_check_fails ? 1 : 0;
}
