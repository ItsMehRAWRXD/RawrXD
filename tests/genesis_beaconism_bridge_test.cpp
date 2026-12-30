#include "deep2/beaconism_residency_abi.h"

#include <cstdint>
#include <cstdio>

extern "C" {
BeaconismScheduler* GenesisBeacon_CreateScheduler();
void GenesisBeacon_DestroyScheduler(BeaconismScheduler*);
int GenesisBeacon_ConfigureHostBudget(BeaconismScheduler*, size_t);
int GenesisBeacon_AddDevice(BeaconismScheduler*, const char*, size_t, size_t);
int GenesisBeacon_Admit(BeaconismScheduler*, uint64_t, uint64_t, size_t, int, uint64_t*);
int GenesisBeacon_AdmitExactDevice(BeaconismScheduler*, uint64_t, uint64_t, size_t, int, uint64_t*);
void GenesisBeacon_Release(BeaconismScheduler*, uint64_t, uint64_t);
size_t GenesisBeacon_ResidentBytes(BeaconismScheduler*);
size_t GenesisBeacon_HostResidentBytes(BeaconismScheduler*);
size_t GenesisBeacon_RetirementCandidates(BeaconismScheduler*, uint64_t, uint64_t, uint64_t, uint64_t, size_t,
                                          BeaconismRetiredFragment*);
uint32_t GenesisBeacon_EvictBeaconStepCoordinated(BeaconismScheduler*, void*, uint32_t, uint32_t);
}

#define CHECK(x)                                                     \
    do {                                                             \
        if (!(x)) {                                                  \
            std::fprintf(stderr, "CHECK failed: %s:%d\n", #x, __LINE__); \
            return 1;                                                \
        }                                                            \
    } while (0)

int main() {
    BeaconismScheduler* s = GenesisBeacon_CreateScheduler();
    CHECK(s != nullptr);
    CHECK(GenesisBeacon_ConfigureHostBudget(s, 1 << 20) == 1);
    CHECK(GenesisBeacon_AddDevice(s, "gpu0", 1 << 20, 1 << 20) == 0);

    uint64_t gen = 0;
    CHECK(GenesisBeacon_AdmitExactDevice(s, 7, 1, 4096, 0, &gen) == 0);
    CHECK(gen != 0);
    CHECK(GenesisBeacon_ResidentBytes(s) == 4096);

    uint64_t gen2 = 0;
    CHECK(GenesisBeacon_Admit(s, 7, 2, 1 << 30, 0, &gen2) == -2);
    CHECK(gen2 == 0);
    CHECK(GenesisBeacon_Admit(s, 7, 3, 2048, 0, &gen2) >= -1);
    CHECK(gen2 != 0 && gen2 != gen);

    GenesisBeacon_Release(s, 7, 1);
    GenesisBeacon_Release(s, 7, 3);
    BeaconismRetiredFragment out[4]{};
    const size_t n = GenesisBeacon_RetirementCandidates(s, 7, 0, 16, 1000, 4, out);
    CHECK(n == beaconism_retirement_candidates(s, 7, 0, 16, 1000, 4, out));

    alignas(16) unsigned char index[64]{};
    GenesisBeacon_EvictBeaconStepCoordinated(s, index, 4, 4);
    CHECK(GenesisBeacon_HostResidentBytes(s) <= (1u << 20));
    GenesisBeacon_DestroyScheduler(s);
    std::puts("genesis_beaconism_bridge_test PASS");
    return 0;
}
