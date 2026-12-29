#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cassert>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <vector>

struct alignas(16) BEACON_TELEMETRY_SNAPSHOT {
    uint32_t CurrentState;
    uint32_t SplitBasisPoints;
    uint64_t ActiveRamCeiling;
    uint64_t IdleRamCeiling;
    uint64_t CurrentRamCeiling;
    uint64_t PrimaryVramStage;
    uint64_t SecondaryVramStage;
    uint64_t PurgeCount;
    uint64_t PurgedBytesTotal;
};

extern "C" void RGIEBeaconInit(uint64_t activeRam, uint64_t idleRam, uint64_t totalVram, uint32_t splitBps);
extern "C" uint64_t RGIEBeaconSignalState(uint32_t newState);
extern "C" void RGIEBeaconQueryBudget(BEACON_TELEMETRY_SNAPSHOT* outSnapshot);
extern "C" uint32_t RGIEBeaconPurgeRange(void* baseAddr, uint64_t byteLength);
extern "C" float RGIEFmaDotProductEvictF32(const float* weights, const float* activations, uint64_t count);
extern "C" float RGIEFmaDotProductHoldF32(const float* weights, const float* activations, uint64_t count);

int main() {
    // 1. Initialize Beacon with 48 GiB dual-GPU VRAM (6666 bps split)
    const uint64_t active_ram = 16ULL << 30;
    const uint64_t idle_ram = 256ULL << 20;
    const uint64_t total_vram = 48ULL << 30;
    RGIEBeaconInit(active_ram, idle_ram, total_vram, 6666);

    // 2. Verify IDLE -> ACTIVE -> IDLE policy transitions
    assert(RGIEBeaconSignalState(1) == active_ram);
    BEACON_TELEMETRY_SNAPSHOT snap{};
    RGIEBeaconQueryBudget(&snap);
    assert(snap.CurrentState == 1);
    assert(snap.CurrentRamCeiling == active_ram);
    assert(snap.PrimaryVramStage + snap.SecondaryVramStage == total_vram);

    assert(RGIEBeaconSignalState(0) == idle_ram);

    // 3. Verify AVX2+FMA dot-product (both Evict and Hold paths) with non-multiple-of-32 count
    constexpr uint64_t kCount = 1031;
    void* raw_weights = ::VirtualAlloc(nullptr, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    assert(raw_weights != nullptr);
    auto* w = static_cast<float*>(raw_weights);
    std::vector<float> a(kCount);

    double expected = 0.0;
    for (uint64_t i = 0; i < kCount; ++i) {
        w[i] = static_cast<float>(static_cast<int>(i % 17) - 8) * 0.125f;
        a[i] = static_cast<float>(static_cast<int>(i % 13) - 6) * 0.25f;
        expected += static_cast<double>(w[i]) * static_cast<double>(a[i]);
    }

    const float res_hold = RGIEFmaDotProductHoldF32(w, a.data(), kCount);
    const float res_evict = RGIEFmaDotProductEvictF32(w, a.data(), kCount);
    std::fprintf(stderr, "DEBUG: kCount=%llu res_hold=%.10g res_evict=%.10g expected_double=%.10g expected_float=%.10g diff_hold=%.10g diff_evict=%.10g\n",
        kCount, res_hold, res_evict, expected, static_cast<float>(expected),
        std::fabs(res_hold - static_cast<float>(expected)),
        std::fabs(res_evict - static_cast<float>(expected)));
    assert(std::fabs(res_hold - static_cast<float>(expected)) < 1e-3f);
    assert(std::fabs(res_evict - static_cast<float>(expected)) < 1e-3f);

    // 4. Verify Beacon range purge (CLFLUSHOPT + DiscardVirtualMemory)
    assert(RGIEBeaconPurgeRange(raw_weights, 65536) == 0);
    RGIEBeaconQueryBudget(&snap);
    assert(snap.PurgeCount == 1);
    assert(snap.PurgedBytesTotal == 65536);

    ::VirtualFree(raw_weights, 0, MEM_RELEASE);
    std::printf("PASS: DotHold=%.4f DotEvict=%.4f Expected=%.4f PurgedBytes=%llu\n",
        res_hold, res_evict, expected, snap.PurgedBytesTotal);
    return 0;
}