#include "ResidencyManager.hpp"

#include <cstdint>
#include <iostream>
#include <memory>
#include <vector>

namespace {
bool check(bool condition, const char* message) {
    if (!condition) std::cerr << "FAIL: " << message << '\n';
    return condition;
}
}

int main() {
    bool ok = true;
    std::vector<std::uint8_t> a(4096, 0x41);
    std::vector<std::uint8_t> b(4096, 0x42);

    Deep2::ResidencyConfig cfg;
    cfg.maxResidentBytes = 64 * 1024;
    cfg.pageAlignment = 4096;
    cfg.mapGranularity = 4096;
    cfg.oversizePolicy = Deep2::ResidencyConfig::OversizePolicy::Fail;

    {
        Deep2::ResidencyManager mgr;
        ok &= check(mgr.Initialize(cfg), "initialize manager");
        ok &= check(mgr.RegisterTensor("a", 0, a.size(), a.data()), "register a");
        ok &= check(mgr.RegisterTensor("b", 4096, b.size(), b.data()), "register b");

        auto lease = mgr.AcquireLease("a");
        ok &= check(lease.valid(), "acquire RAII lease");
        ok &= check(mgr.GetActiveLeaseCount() == 1, "one active lease");

        mgr.Reset();
        ok &= check(mgr.GetActiveLeaseCount() == 1,
                    "reset refuses to reclaim a live lease");
        ok &= check(mgr.ValidateLease("a", lease.generation()),
                    "lease remains valid after refused reset");

        lease.release();
        ok &= check(mgr.GetActiveLeaseCount() == 0, "lease released");
        mgr.Reset();
        ok &= check(mgr.GetCurrentResidentBytes() == 0,
                    "clean reset releases resident bytes");

        void* data = nullptr;
        size_t bytes = 0;
        std::uint64_t generation = 0;
        ok &= check(mgr.AcquireTensor("a", data, bytes, generation),
                    "raw acquire after reset");
        ok &= check(!mgr.ReleaseTensorLease("a", generation + 1),
                    "stale generation release rejected");
        ok &= check(mgr.GetActiveLeaseCount() == 1,
                    "stale release cannot decrement live pin");
        ok &= check(mgr.ReleaseTensorLease("a", generation),
                    "matching generation release accepted");
        ok &= check(mgr.GetActiveLeaseCount() == 0,
                    "matching release removes pin");

        ok &= check(mgr.PrefetchAsync("b"), "schedule manager-owned prefetch");
        mgr.Shutdown();
        ok &= check(mgr.GetActiveLeaseCount() == 0,
                    "shutdown drains prefetch before teardown");
        ok &= check(!mgr.RegisterTensor("after-shutdown", 0, a.size(), a.data()),
                    "shutdown leaves manager closed");
    }

    {
        auto mgr = std::make_unique<Deep2::ResidencyManager>();
        ok &= check(mgr->Initialize(cfg), "initialize lifetime test manager");
        ok &= check(mgr->RegisterTensor("held", 0, a.size(), a.data()),
                    "register lifetime test tensor");
        auto lateLease = mgr->AcquireLease("held");
        ok &= check(lateLease.valid(), "acquire lease surviving manager owner");
        mgr.reset();
        // The lease's lifetime token must suppress a call through the destroyed
        // manager. This intentionally prefers a bounded leak on owner misuse to
        // a use-after-free of a live mapping.
        lateLease.release();
        ok &= check(!lateLease.valid(), "late lease safely disarmed");
    }

    if (ok) std::cout << "RESIDENCY_MANAGER_LIFETIME_GATE=PASS\n";
    return ok ? 0 : 1;
}
