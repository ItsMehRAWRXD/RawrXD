// Direct C ABI test (bypasses MASM bridge)
// Build: cl /nologo /O2 /W3 /WX /EHsc /std:c++17 /I src /I src/deep2 direct_abi_test.cpp
//          ramf_build\beaconism_residency.obj
#include "beaconism_residency_abi.h"
#include <cstdio>
#include <cstdint>
#include <cstddef>

int main() {
    printf("Direct C ABI test\n");

    BeaconismScheduler* sched = beaconism_scheduler_create();
    printf("  CreateScheduler: %p\n", (void*)sched);
    if (!sched) return 1;

    int rc = beaconism_add_device(sched, "host", 0, 1024ull*1024*1024);
    printf("  AddDevice host: rc=%d\n", rc);
    if (rc != 0) return 2;

    rc = beaconism_add_device(sched, "gpu0", 8ull*1024*1024*1024, 0);
    printf("  AddDevice gpu0: rc=%d\n", rc);
    if (rc != 0) return 3;

    rc = beaconism_configure_host_budget(sched, 512ull*1024*1024);
    printf("  ConfigureHostBudget: rc=%d\n", rc);

    rc = beaconism_configure_device_budget(sched, 1, 4ull*1024*1024*1024);
    printf("  ConfigureDeviceBudget: rc=%d\n", rc);

    uint64_t gen = 0;
    rc = beaconism_admit(sched, 42, 7, 4096, 0, &gen);
    printf("  Admit: rc=%d gen=%llu\n", rc, (unsigned long long)gen);

    rc = beaconism_retain(sched, 42, 7);
    printf("  Retain: rc=%d\n", rc);

    beaconism_release(sched, 42, 7);
    printf("  Release: OK\n");

    uint64_t ev = beaconism_evictions(sched);
    printf("  Evictions: %llu\n", (unsigned long long)ev);

    size_t rb = beaconism_resident_bytes(sched);
    printf("  ResidentBytes: %zu\n", rb);

    beaconism_scheduler_destroy(sched);
    printf("  DestroyScheduler: OK\n");

    printf("Direct C ABI test: PASS\n");
    return 0;
}
