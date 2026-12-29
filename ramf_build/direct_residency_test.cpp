// Minimal direct test of ResidencyScheduler (bypasses MASM bridge)
// Build: cl /nologo /O2 /W3 /WX /EHsc /std:c++17 /I src direct_residency_test.cpp
#include "BeaconismResidency.h"
#include <cstdio>
#include <cstdint>
#include <cstddef>

using Deep2::Beaconism::ResidencyScheduler;
using Deep2::Beaconism::BlockId;

int main() {
    printf("Direct ResidencyScheduler test\n");

    ResidencyScheduler sched;
    printf("  scheduler constructed\n");

    sched.addDevice("host", 0, 1024ull*1024*1024);
    printf("  addDevice host OK\n");

    sched.addDevice("gpu0", 8ull*1024*1024*1024, 0);
    printf("  addDevice gpu0 OK\n");

    sched.configureHostBudget(512ull*1024*1024);
    printf("  configureHostBudget OK\n");

    sched.configureDeviceBudget(1, 4ull*1024*1024*1024);
    printf("  configureDeviceBudget OK\n");

    uint64_t gen = 0;
    int dev = sched.admit(BlockId{42, 7}, 4096, 0, &gen);
    printf("  admit: dev=%d gen=%llu\n", dev, (unsigned long long)gen);

    sched.retain(BlockId{42, 7});
    printf("  retain OK\n");

    sched.release(BlockId{42, 7});
    printf("  release OK\n");

    printf("  evictions=%llu\n", (unsigned long long)sched.evictions());
    printf("  residentBytes=%zu\n", sched.residentBytes());

    size_t hb = sched.hostResidentBytes();
    printf("  hostResidentBytes=%zu\n", hb);

    sched.setPending(BlockId{43, 1}, true);
    printf("  setPending OK\n");
    sched.complete(BlockId{43, 1});
    printf("  complete OK\n");

    printf("Direct test: PASS\n");
    return 0;
}
