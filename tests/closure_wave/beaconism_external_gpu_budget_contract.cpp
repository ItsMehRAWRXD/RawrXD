// Production-header regression: no scheduler mock, no claimed physical GPU execution.
// Compile: c++ -std=c++17 -Wall -Wextra -pedantic -pthread -I. //   tests/closure_wave/beaconism_external_gpu_budget_contract.cpp -o beaconism_external_gpu_budget_contract
#include "src/deep2/BeaconismResidency.h"
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <thread>
#include <vector>

using Deep2::Beaconism::BlockId;
using Deep2::Beaconism::ResidencyScheduler;
static void check(bool ok, const char* label) {
    if (!ok) { std::cerr << "EXTERNAL_GPU_BUDGET_FAIL: " << label << "\n"; std::exit(1); }
}

int main() {
    ResidencyScheduler s;
    s.addDevice("R9700 (synthetic budget)", 64, 0);
    s.addDevice("RX7800XT (synthetic budget)", 64, 0);
    check(s.configureHostBudget(64), "host budget configuration");
    uint64_t a = 999;
    check(!s.reserveExternalDeviceBytes(-1, 8, &a) && !a, "invalid device rejected");
    check(!s.reserveExternalDeviceBytes(0, 0, &a) && !a, "zero allocation rejected");
    check(!s.reserveExternalDeviceBytes(0, 1, nullptr), "no-owner allocation rejected");
    check(!s.reserveExternalDeviceBytes(2, 1, &a) && !a, "device index bounds");
    check(s.reserveExternalDeviceBytes(0, 48, &a) && a, "external allocation admitted");
    auto snap = s.accountingSnapshot();
    check(snap.reconciled && snap.deviceBytes.size() == 2 &&
          snap.deviceBytes[0] == 48 && snap.externalDeviceBytes[0] == 48,
          "external bytes included in physical device total");
    size_t charged = 0;
    check(s.deviceResidentBytes(0, charged) && charged == 48, "device budget charges external bytes");
    check(s.residentBytes() == 0 && s.totalReservedBytes() == 48,
          "tensor-only and combined reservation metrics remain distinct");
    check(!s.configureDeviceBudget(0, 47) && s.totalReservedBytes() == 48,
          "budget reduction cannot discard external reservation");
    uint64_t generation = 7;
    check(s.admitExactDevice(BlockId{1, 1}, 32, 0, &generation) == -2 &&
          !generation, "external reservation blocks competing tensor placement");
    check(!s.reserveExternalDeviceBytes(0, 17, &generation) && !generation,
          "overcommit fails atomically");
    check(s.accountingSnapshot().reconciled && s.accountingSnapshot().deviceBytes[0] == 48,
          "failed reservation preserves invariants");

    uint64_t tensorGeneration = 0;
    const BlockId other{1, 2};
    check(s.admitExactDevice(other, 32, 1, &tensorGeneration) == 1 && tensorGeneration,
          "unaffected physical device still admits tensors");
    snap = s.accountingSnapshot();
    check(snap.reconciled && snap.deviceBytes[1] == 32 &&
          snap.externalDeviceBytes[1] == 0, "internal and external charges isolated");
    check(s.residentBytes() == 32 && s.totalReservedBytes() == 80,
          "combined reservation metric counts both owners exactly once");
    check(s.releaseGeneration(other, tensorGeneration), "tensor lease release");
    check(s.retireGeneration(other, tensorGeneration), "tensor charge retirement");

    s.quarantine(0);
    uint64_t denied = 123;
    check(!s.reserveExternalDeviceBytes(0, 1, &denied) && !denied,
          "quarantined device denies external admission");
    check(!s.recoverDrainedDevice(0), "outstanding external allocation blocks recovery");
    check(s.releaseExternalDeviceBytes(a), "release external allocation in quarantine");
    check(!s.releaseExternalDeviceBytes(a), "duplicate external release rejected");
    check(s.recoverDrainedDevice(0), "drained device can recover");
    uint64_t b = 0;
    check(s.reserveExternalDeviceBytes(0, 16, &b) && b > a, "new lease uses fresh generation");
    check(!s.releaseExternalDeviceBytes(a), "stale lease cannot retire replacement bytes");
    check(s.accountingSnapshot().reconciled &&
          s.accountingSnapshot().deviceBytes[0] == 16, "stale release preserves budget");
    check(s.releaseExternalDeviceBytes(b), "replacement lease retires");

    // Parallel external owners must not exceed the physical-device budget.
    std::atomic<int> accepted{0};
    std::atomic<int> attempts{0};
    std::atomic<bool> release{false};
    std::vector<std::thread> workers;
    for (int i = 0; i < 16; ++i) {
        workers.emplace_back([&] {
            uint64_t token = 0;
            const bool granted = s.reserveExternalDeviceBytes(0, 8, &token);
            if (granted) ++accepted;
            attempts.fetch_add(1, std::memory_order_release);
            if (granted) {
                while (!release.load(std::memory_order_acquire)) std::this_thread::yield();
                check(s.releaseExternalDeviceBytes(token), "parallel token release");
            }
        });
    }
    // All 16 threads complete their admission attempt before any admitted
    // lease is released: this proves the instantaneous cap, not throughput.
    while (attempts.load(std::memory_order_acquire) != 16)
        std::this_thread::yield();
    check(accepted.load() == 8, "exactly eight 8-byte leases fit 64 bytes");
    release.store(true, std::memory_order_release);
    for (auto& t : workers) t.join();
    check(accepted.load() <= 8, "concurrent allocations cannot exceed capacity");
    snap = s.accountingSnapshot();
    check(snap.reconciled && snap.deviceBytes[0] == 0 &&
          snap.externalDeviceBytes[0] == 0, "all parallel leases refunded");
    check(s.totalReservedBytes() == 0, "combined metric drains with all owners");
    ResidencyScheduler wide;
    const size_t cap = (std::numeric_limits<size_t>::max)();
    wide.addDevice("synthetic A", cap, 0);
    wide.addDevice("synthetic B", cap, 0);
    uint64_t x = 0, y = 0;
    check(wide.reserveExternalDeviceBytes(0, cap, &x) &&
          wide.reserveExternalDeviceBytes(1, 1, &y),
          "independent devices can reserve beyond aggregate size_t range");
    check(wide.totalReservedBytes() == cap && wide.accountingSnapshot().reconciled,
          "aggregate saturates without corrupting per-device accounting");
    check(wide.releaseExternalDeviceBytes(x) && wide.totalReservedBytes() == 1 &&
          wide.releaseExternalDeviceBytes(y) && wide.totalReservedBytes() == 0,
          "saturated aggregate recomputed correctly after retirement");
    std::cout << "BEACONISM_EXTERNAL_GPU_BUDGET_CONTRACT_PASS\n";
    return 0;
}
