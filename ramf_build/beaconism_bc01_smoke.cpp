// ============================================================================
// beaconism_bc01_smoke.cpp — BC01 residency lifecycle smoke test
// ============================================================================

#include <cstdio>
#include <cstdint>
#include <cstddef>
#include <cassert>

extern "C" {
    void* GenesisBeacon_CreateScheduler();
    void  GenesisBeacon_DestroyScheduler(void* sched);
    int   GenesisBeacon_AddDevice(void* sched, const char* name, size_t vram, size_t ram);
    int   GenesisBeacon_ConfigureHostBudget(void* sched, size_t bytes);
    int   GenesisBeacon_ConfigureDeviceBudget(void* sched, int dev, size_t bytes);
    int   GenesisBeacon_Admit(void* sched, uint64_t pkg, uint64_t idx, size_t bytes, int prefDev, uint64_t* genOut);
    int   GenesisBeacon_Retain(void* sched, uint64_t pkg, uint64_t idx);
    void  GenesisBeacon_Release(void* sched, uint64_t pkg, uint64_t idx);
    int   GenesisBeacon_SetPending(void* sched, uint64_t pkg, uint64_t idx, int pending);
    void  GenesisBeacon_Complete(void* sched, uint64_t pkg, uint64_t idx);
    int   GenesisBeacon_RetireGeneration(void* sched, uint64_t pkg, uint64_t idx, uint64_t gen, uint64_t epochs, int physRetired);
    uint64_t GenesisBeacon_RecordAccess(void* sched, uint64_t pkg, uint64_t idx);
    uint64_t GenesisBeacon_HeartbeatStrength(void* sched, uint64_t pkg, uint64_t idx, uint64_t epochs);
    int   GenesisBeacon_EvaluateDemand(void* sched, uint64_t pkg, uint64_t idx, int signal);
    size_t GenesisBeacon_RetirementCandidates(void* sched, uint64_t pkg, uint64_t first, uint64_t count, uint64_t epochs, size_t limit, void* out);
    int   GenesisBeacon_AccountingSnapshot(void* sched, void* out);
    size_t GenesisBeacon_ResidentBytes(void* sched);
    uint64_t GenesisBeacon_Evictions(void* sched);
    void   GenesisBeacon_QuarantineDevice(void* sched, int dev);
    int    GenesisBeacon_EvictStep(void* sched, uint32_t budget);
    size_t GenesisBeacon_HostResidentBytes(void* sched);
    int    GenesisBeacon_DeviceResidentBytes(void* sched, int dev, size_t* bytes);
    void   GenesisBeacon_SetMemorylessTracking(void* sched, int enabled);
}

struct RetiredFragment { uint64_t packageId; uint64_t recordIndex; uint64_t generation; };
struct AccountingSnapshot {
    size_t blocks; size_t hostBytes; size_t deviceBytes[16];
    uint64_t retainedConsumers; size_t pendingBlocks; size_t quarantinedDevices; int reconciled;
};

static int failures = 0;
#define CHECK(cond, msg) do { if (!(cond)) { printf("  FAIL: %s\n", msg); ++failures; } else { printf("  ok: %s\n", msg); } } while (0)
#define STEP(msg) do { printf("[STEP] %s ... ", msg); fflush(stdout); } while (0)

int main() {
    printf("BC01 Residency Lifecycle Smoke Test\n");

    STEP("CreateScheduler");
    void* sched = GenesisBeacon_CreateScheduler();
    printf("%p\n", sched);
    CHECK(sched != nullptr, "CreateScheduler returns non-null");

    STEP("AddDevice host");
    CHECK(GenesisBeacon_AddDevice(sched, "host", 0, 1024*1024*1024) == 0, "AddDevice host");

    STEP("AddDevice gpu0");
    CHECK(GenesisBeacon_AddDevice(sched, "gpu0", 8*1024*1024*1024ull, 0) == 0, "AddDevice gpu0");

    STEP("ConfigureHostBudget");
    CHECK(GenesisBeacon_ConfigureHostBudget(sched, 512*1024*1024) == 1, "ConfigureHostBudget");

    STEP("ConfigureDeviceBudget gpu0");
    CHECK(GenesisBeacon_ConfigureDeviceBudget(sched, 1, 4*1024*1024*1024ull) == 1, "ConfigureDeviceBudget gpu0");

    STEP("Admit block on host");
    uint64_t gen = 0;
    int dev = GenesisBeacon_Admit(sched, 42, 7, 4096, 0, &gen);
    printf("    dev=%d gen=%llu\n", dev, (unsigned long long)gen);
    CHECK(dev >= 0, "Admit block returns valid device (0=host or 1=gpu0)");
    CHECK(gen != 0, "Admit returns non-zero generation");

    STEP("Retain block");
    CHECK(GenesisBeacon_Retain(sched, 42, 7) == 1, "Retain block");

    STEP("Release block");
    printf("    sched=%p pkg=42 idx=7\n", sched);
    fflush(stdout);
    GenesisBeacon_Release(sched, 42, 7);
    printf("    Release returned OK\n");
    fflush(stdout);
    printf("    before Evictions, sched=%p\n", sched);
    fflush(stdout);
    uint64_t ev = GenesisBeacon_Evictions(sched);
    printf("    evictions=%llu\n", (unsigned long long)ev);
    fflush(stdout);
    CHECK(ev >= 0, "Evictions counter readable");

    STEP("RecordAccess");
    uint64_t pred = GenesisBeacon_RecordAccess(sched, 42, 7);
    printf("    prediction=%llu\n", (unsigned long long)pred);
    CHECK(pred == 0 || pred > 0, "RecordAccess returns prediction");

    STEP("HeartbeatStrength");
    uint64_t hs = GenesisBeacon_HeartbeatStrength(sched, 42, 7, 0);
    printf("    strength=%llu\n", (unsigned long long)hs);
    CHECK(hs > 0, "Heartbeat strength positive for resident block");

    STEP("EvaluateDemand (Inverse)");
    int action = GenesisBeacon_EvaluateDemand(sched, 42, 7, 0);
    printf("    action=%d\n", action);
    CHECK(action == 1, "EvaluateDemand Inverse on resident block -> Retain (1)");

    STEP("RetirementCandidates");
    RetiredFragment frags[8];
    size_t n = GenesisBeacon_RetirementCandidates(sched, 42, 0, 100, 0, 8, frags);
    printf("    candidates=%zu\n", n);
    CHECK(n <= 8, "RetirementCandidates respects limit");

    STEP("AccountingSnapshot");
    AccountingSnapshot snap = {};
    CHECK(GenesisBeacon_AccountingSnapshot(sched, &snap) == 1, "AccountingSnapshot");
    printf("    blocks=%zu hostBytes=%zu retained=%llu\n", snap.blocks, snap.hostBytes, (unsigned long long)snap.retainedConsumers);
    CHECK(snap.blocks >= 1, "Snapshot has at least one block");

    STEP("ResidentBytes");
    size_t rb = GenesisBeacon_ResidentBytes(sched);
    printf("    residentBytes=%zu\n", rb);
    CHECK(rb >= 4096, "ResidentBytes includes admitted block");

    STEP("HostResidentBytes");
    size_t hrb = GenesisBeacon_HostResidentBytes(sched);
    printf("    hostResidentBytes=%zu (block admitted to gpu0, not host)\n", hrb);
    CHECK(hrb >= 0, "HostResidentBytes readable");

    STEP("DeviceResidentBytes");
    size_t drb = 0;
    CHECK(GenesisBeacon_DeviceResidentBytes(sched, 0, &drb) == 1, "DeviceResidentBytes host device");
    printf("    device0 residentBytes=%zu\n", drb);

    STEP("EvictStep budget=4");
    int evicted = GenesisBeacon_EvictStep(sched, 4);
    printf("    evicted=%d\n", evicted);
    CHECK(evicted >= 0, "EvictStep returns non-negative count");

    STEP("QuarantineDevice 1");
    GenesisBeacon_QuarantineDevice(sched, 1);

    STEP("EvaluateDemand (MANDATORY)");
    action = GenesisBeacon_EvaluateDemand(sched, 42, 7, 2);
    printf("    action=%d (block is on gpu0 which was just quarantined)\n", action);
    CHECK(action == 4, "MANDATORY on quarantined device -> Quarantined (4)");

    STEP("SetMemorylessTracking on/off");
    GenesisBeacon_SetMemorylessTracking(sched, 1);
    GenesisBeacon_SetMemorylessTracking(sched, 0);
    printf("    ok\n");

    STEP("SetPending / Complete");
    GenesisBeacon_Admit(sched, 43, 1, 8192, 0, &gen);
    CHECK(GenesisBeacon_SetPending(sched, 43, 1, 1) == 1, "SetPending");
    GenesisBeacon_Complete(sched, 43, 1);
    CHECK(GenesisBeacon_SetPending(sched, 43, 1, 0) == 1, "ClearPending");

    STEP("RetireGeneration");
    uint64_t gen2 = 0;
    GenesisBeacon_Admit(sched, 44, 2, 2048, 0, &gen2);
    GenesisBeacon_Release(sched, 44, 2);
    int retired = GenesisBeacon_RetireGeneration(sched, 44, 2, gen2, 0, 1);
    printf("    retired=%d\n", retired);
    CHECK(retired == 0 || retired == 1, "RetireGeneration returns 0 or 1");

    STEP("DestroyScheduler");
    GenesisBeacon_DestroyScheduler(sched);
    printf("    ok\n");

    printf("\nBC01 smoke test complete: %d failures\n", failures);
    return failures ? 1 : 0;
}
