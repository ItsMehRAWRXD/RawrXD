// Actual production ResidencyManager.cpp contract; no mocked allocator.
#include "src/deep2/ResidencyManager.hpp"
#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>

static void check(bool ok, const char* where) {
    if (!ok) {
        std::cerr << "RESIDENCY_EVICTION_ACCOUNTING_FAIL " << where << "\n";
        std::exit(1);
    }
}
int main() {
    Deep2::ResidencyConfig config;
    config.maxResidentBytes = 4096;
    config.pageAlignment = 4096;
    config.mapGranularity = 4096;
    config.oversizePolicy = Deep2::ResidencyConfig::OversizePolicy::Fail;
    Deep2::ResidencyManager mgr;
    check(mgr.Initialize(config), "initialize");
    std::array<uint8_t, 64> a{}, b{};
    a.fill(0x39); b.fill(0xA7);
    check(mgr.RegisterTensor("a", 0, a.size(), a.data()), "register a");
    check(mgr.RegisterTensor("b", 64, b.size(), b.data()), "register b");
    auto first = mgr.AcquireLease("a");
    check(first.valid() && first.bytes() == 64, "lease a");
    const uint64_t gen1 = first.generation();
    check(static_cast<const uint8_t*>(first.data())[0] == 0x39, "tensor a bytes");
    check(!mgr.EvictTensor("a") && mgr.GetCurrentResidentBytes() == 4096,
          "pinned memory cannot be evicted");
    auto blocked = mgr.AcquireLease("b");
    check(!blocked.valid() && mgr.GetCurrentResidentBytes() == 4096,
          "budget refuses to evict pinned a");
    first.release();
    check(mgr.EvictTensor("a") && mgr.GetCurrentResidentBytes() == 0,
          "explicit eviction fully refunds bytes");
    check(!mgr.EvictTensor("unknown"), "missing tensor not treated as success");

    auto second = mgr.AcquireLease("b");
    check(second.valid() && static_cast<const uint8_t*>(second.data())[0] == 0xA7,
          "independent b acquired with released capacity");
    check(mgr.GetCurrentResidentBytes() == 4096, "b consumes one charged page");
    second.release();
    check(mgr.EvictToMakeRoom(4096), "LRU eviction succeeds");
    check(mgr.GetCurrentResidentBytes() == 0, "LRU eviction refunds all bytes");
    check(mgr.EvictToMakeRoom(4096), "idle empty residency can satisfy capacity");
    check(mgr.GetCurrentResidentBytes() == 0, "idempotent residency accounting");

    auto reloaded = mgr.AcquireLease("a");
    check(reloaded.valid() && reloaded.generation() > gen1,
          "remapped tensor receives distinct generation");
    check(!mgr.ReleaseTensor("a", gen1) && mgr.GetActiveLeaseCount() == 1,
          "stale release cannot retire new generation");
    reloaded.release();
    check(mgr.EvictTensor("a") && mgr.GetCurrentResidentBytes() == 0,
          "reloaded tensor can be safely retired");

    for (int i = 0; i < 100; ++i) {
        auto lease = mgr.AcquireLease((i & 1) ? "a" : "b");
        check(lease.valid() && mgr.GetCurrentResidentBytes() <= 4096,
              "repeat budget");
        lease.release();
        check(mgr.EvictToMakeRoom(4096) && mgr.GetCurrentResidentBytes() == 0,
              "repeat eviction balanced");
    }
    check(mgr.GetActiveLeaseCount() == 0, "no outstanding leases");
    mgr.Shutdown();
    check(!mgr.GetSnapshot().initialized && mgr.GetCurrentResidentBytes() == 0,
          "shutdown leaves no RAM charge");
    std::cout << "RESIDENCY_EVICTION_ACCOUNTING_PASS\n";
    return 0;
}
