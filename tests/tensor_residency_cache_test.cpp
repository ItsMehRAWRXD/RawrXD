#include "TensorResidencyCache.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

namespace {
bool check(bool condition, const char* message) {
    if (!condition) std::cerr << "FAIL: " << message << '\n';
    return condition;
}
}

int main() {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto path = std::filesystem::temp_directory_path() /
        ("rawrxd_residency_cache_" + std::to_string(stamp) + ".bin");
    bool ok = true;

    {
        std::string bytes(256 * 1024, '\0');
        std::fill(bytes.begin(), bytes.begin() + 4096, 'A');
        std::fill(bytes.begin() + 65536, bytes.begin() + 69632, 'B');
        std::fill(bytes.begin() + 131072, bytes.begin() + 135168, 'C');
        std::ofstream output(path, std::ios::binary);
        output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        output.close();
        ok &= check(static_cast<bool>(output), "create shard fixture");
    }

    {
        gguf_shard_cache::TensorResidencyCache::Config config;
        config.max_active = 2;
        config.max_resident_bytes = 256 * 1024;
        gguf_shard_cache::TensorResidencyCache cache(config);

        ok &= check(cache.register_shard(0, path.string()), "register shard");
        ok &= check(cache.register_shard(0, path.string()), "same-path registration is idempotent");
        ok &= check(cache.acquire(0, 0, 0) == nullptr, "zero-byte acquisition rejected");
        ok &= check(cache.acquire(99, 0, 1) == nullptr, "unregistered shard acquisition rejected");
        ok &= check(!cache.register_shard(0, path.string() + ".other"),
                    "open shard cannot be silently replaced");
        ok &= check(cache.open_shard_count() == 1,
                    "open shard count reports bounded descriptor ownership");
        ok &= check(cache.diagnostics().shard_registrations == 1,
                    "shard registration counted once");
        ok &= check(cache.diagnostics().shard_registration_idempotent == 1,
                    "same-path shard registration counted as idempotent");
        ok &= check(cache.diagnostics().shard_replacement_rejections == 1,
                    "replacement attempt counted as rejection");

        auto* pinned = cache.acquire(0, 0, 32);
        auto* releasable = cache.acquire(0, 65536, 32);
        ok &= check(pinned && releasable, "admit initial mappings");
        if (pinned && releasable) {
            auto* pinned_again = cache.acquire(0, 0, 32);
            ok &= check(pinned_again == pinned, "resident tensor acquisition hits cache");
            cache.release(pinned_again);
            ok &= check(*static_cast<const char*>(pinned->data) == 'A',
                        "first mapping contents");
            ok &= check(*static_cast<const char*>(releasable->data) == 'B',
                        "second mapping contents");
            cache.release(releasable);

            // The least-recently-used entry is pinned. Admission must continue
            // scanning and evict the next eligible entry rather than fail early.
            auto* third = cache.acquire(0, 131072, 32);
            ok &= check(third != nullptr, "evict an unpinned entry past a pinned LRU");
            ok &= check(*static_cast<const char*>(pinned->data) == 'A',
                        "pinned mapping remains readable after eviction");
            if (third) {
                ok &= check(*static_cast<const char*>(third->data) == 'C',
                            "new mapping contents");
                cache.release(third);
            }
            ok &= check(!cache.unregister_shard(0),
                        "pinned mapping blocks shard unregister");
            cache.release(pinned);
        }

        ok &= check(cache.diagnostics().shard_unregister_rejections == 1,
                    "pinned unregister rejection counted");
        ok &= check(cache.diagnostics().evictions == 1,
                    "exactly one unpinned mapping evicted");

        // External admission shares the same hard budget. Request one byte
        // beyond current headroom so an unpinned tensor view must be evicted.
        const auto resident_before_external = cache.resident_bytes();
        const auto count_before_external = cache.resident_count();
        const auto budget = cache.resident_budget_bytes();
        ok &= check(resident_before_external <= budget, "resident bytes stay within budget");
        const uint64_t forced_external =
            budget >= resident_before_external ? budget - resident_before_external + 1 : budget;
        ok &= check(forced_external > 0 && forced_external <= budget,
                    "construct bounded external reservation");
        ok &= check(cache.reserve_external(forced_external),
                    "external reservation may evict unpinned tensor mapping");
        ok &= check(cache.resident_count() < count_before_external,
                    "external reservation reduced tensor residency");
        ok &= check(cache.release_external(forced_external),
                    "release forced external reservation");

        ok &= check(cache.reserve_external(16), "reserve external bytes");
        ok &= check(cache.release_external(8), "release partial external reservation");
        ok &= check(cache.external_resident_bytes() == 8,
                    "partial release preserves remaining reservation");
        ok &= check(!cache.release_external(9),
                    "over-release rejected without clamping");
        ok &= check(cache.external_resident_bytes() == 8,
                    "failed over-release leaves accounting unchanged");
        ok &= check(cache.release_external(8), "release remaining external reservation");
        ok &= check(cache.external_resident_bytes() == 0,
                    "external reservation fully released");

        const auto diag = cache.diagnostics();
        ok &= check(diag.cache_hits >= 1, "diagnostics count cache hits");
        ok &= check(diag.cache_misses >= 3, "diagnostics count cache misses");
        ok &= check(cache.cache_hit_ratio() > 0.0 && cache.cache_hit_ratio() < 1.0,
                    "cache hit ratio is measurable and bounded");
        ok &= check(diag.acquisitions >= 3, "diagnostics count successful acquisitions");
        ok &= check(diag.external_reservations >= 2,
                    "diagnostics count external reservations");
        ok &= check(diag.external_releases >= 3,
                    "diagnostics count exact external releases");
        ok &= check(diag.external_reservations_high_water >= 1,
                    "external reservation high-water is recorded");
        ok &= check(diag.external_reservations_active == 0,
                    "external reservation active count returns to zero");
        ok &= check(diag.resident_high_water_bytes > 0 &&
                    diag.resident_high_water_bytes <= cache.resident_budget_bytes(),
                    "resident byte high-water stays within configured budget");
        ok &= check(diag.accounting_errors == 0,
                    "resident accounting remains exact");

        {
            auto lease = cache.acquire_lease(0, 0, 32);
            ok &= check(static_cast<bool>(lease), "RAII mapping lease acquires mapping");
            ok &= check(*static_cast<const char*>(lease->data) == 'A',
                        "RAII mapping lease exposes mapped bytes");
        }

        {
            auto external = cache.reserve_external_lease(32);
            ok &= check(static_cast<bool>(external), "RAII external reservation acquires budget");
            ok &= check(external.bytes() == 32, "RAII external reservation reports owned bytes");
            ok &= check(external.token() != 0, "RAII external reservation owns a unique token");
            ok &= check(cache.external_resident_bytes() == 32,
                        "RAII external reservation charges budget");
            ok &= check(!cache.release_external(32),
                        "legacy byte release cannot consume token-owned budget");
            ok &= check(!cache.release_external_token(external.token() + 1),
                        "foreign external token cannot release owned budget");
            ok &= check(cache.external_resident_bytes() == 32,
                        "foreign release attempts preserve owned budget");
        }
        ok &= check(cache.external_resident_bytes() == 0,
                    "RAII external reservation releases on scope exit");

        ok &= check(cache.unregister_shard(0),
                    "unpinned shard unregister releases mappings and descriptor");
        ok &= check(cache.diagnostics().shard_unregistrations == 1,
                    "shard unregister counted");
        ok &= check(cache.open_shard_count() == 0,
                    "unregister closes shard descriptor");
        ok &= check(cache.acquire(0, 0, 1) == nullptr,
                    "unregistered shard cannot be acquired");
        ok &= check(cache.register_shard(0, path.string()),
                    "shard can be reopened after unregister");

        // Stale pointer receipt: clear invalidates the prior generation, and a
        // release attempt from that generation must be rejected diagnostically.
        auto* stale = cache.acquire(0, 0, 32);
        ok &= check(stale != nullptr, "acquire mapping for stale-generation receipt");
        cache.release(stale);
        const auto generation_before_clear = cache.generation();
        cache.clear();
        ok &= check(cache.generation() != generation_before_clear,
                    "clear advances cache generation");
        const auto invalid_before = cache.diagnostics().invalid_releases;
        cache.release(stale);
        ok &= check(cache.diagnostics().invalid_releases == invalid_before + 1,
                    "stale mapping release is rejected and counted");

        // Explicit pinned-pressure receipt.
        ok &= check(cache.register_shard(0, path.string()), "reopen after clear");
        auto* pressure = cache.acquire(0, 0, 32);
        ok &= check(pressure != nullptr, "acquire pinned pressure mapping");
        const auto pinned_before = cache.diagnostics().pinned_pressure_rejections;
        auto* blocked = cache.acquire(0, 65536, 32);
        if (cache.resident_count() >= 2) {
            // The main cache permits two active entries; pin another and force
            // pressure with a third acquisition.
            auto* pressure2 = blocked;
            blocked = cache.acquire(0, 131072, 32);
            ok &= check(blocked == nullptr, "all-pinned cache rejects additional admission");
            ok &= check(cache.diagnostics().pinned_pressure_rejections == pinned_before + 1,
                        "pinned-pressure rejection is counted");
            cache.release(pressure2);
        }
        cache.release(pressure);

        // Idle reset closes descriptors, clears mappings and advances generation.
        cache.clear();
        ok &= check(cache.register_shard(0, path.string()), "register before idle reset");
        auto lease_for_reset = cache.acquire_lease(0, 0, 32);
        ok &= check(static_cast<bool>(lease_for_reset), "lease blocks idle reset while active");
        const auto reset_reject_before = cache.diagnostics().reset_rejections;
        ok &= check(!cache.reset_if_idle(), "idle reset rejects active mapping lease");
        ok &= check(cache.diagnostics().reset_rejections == reset_reject_before + 1,
                    "idle reset rejection counted");
        lease_for_reset.reset();
        const auto reset_generation = cache.generation();
        ok &= check(cache.reset_if_idle(), "idle reset succeeds after leases retire");
        ok &= check(cache.generation() != reset_generation, "idle reset advances generation");
        ok &= check(cache.resident_count() == 0 && cache.resident_bytes() == 0,
                    "idle reset preserves exact zero resident accounting");
        ok &= check(cache.open_shard_count() == 0, "idle reset closes all shard descriptors");

        // Repeat reopen/reset to catch lifecycle drift.
        for (int cycle = 0; cycle < 3; ++cycle) {
            ok &= check(cache.register_shard(0, path.string()), "repeated lifecycle reopen");
            auto cycle_lease = cache.acquire_lease(0, 0, 32);
            ok &= check(static_cast<bool>(cycle_lease), "repeated lifecycle acquire");
            cycle_lease.reset();
            ok &= check(cache.reset_if_idle(), "repeated lifecycle idle reset");
            ok &= check(cache.resident_count() == 0 && cache.open_shard_count() == 0,
                        "repeated lifecycle returns to empty state");
        }

        cache.clear();
        ok &= check(cache.resident_count() == 0, "clear releases unpinned mappings");
    }

    {
        gguf_shard_cache::TensorResidencyCache::Config invalid_page;
        invalid_page.page_size = 3;
        invalid_page.max_active = 1;
        invalid_page.max_resident_bytes = 256 * 1024;
        gguf_shard_cache::TensorResidencyCache normalized(invalid_page);
        ok &= check(normalized.register_shard(0, path.string()),
                    "invalid page-size config still registers shard");
        auto* mapping = normalized.acquire(0, 1, 1);
        ok &= check(mapping != nullptr,
                    "invalid page-size config normalizes to host alignment");
        normalized.release(mapping);
    }

    std::error_code ec;
    std::filesystem::remove(path, ec);
    ok &= check(!ec, "remove shard fixture");
    if (ok) std::cout << "TENSOR_RESIDENCY_CACHE_GATE=PASS\n";
    return ok ? 0 : 1;
}
