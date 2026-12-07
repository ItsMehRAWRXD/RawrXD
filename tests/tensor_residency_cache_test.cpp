#include "TensorResidencyCache.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <limits>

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
            cache.release(pinned);
        }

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
        ok &= check(diag.acquisitions >= 3, "diagnostics count successful acquisitions");
        ok &= check(diag.external_reservations >= 2,
                    "diagnostics count external reservations");
        ok &= check(diag.external_releases >= 3,
                    "diagnostics count exact external releases");
        ok &= check(diag.accounting_errors == 0,
                    "resident accounting remains exact");

        // An explicit clear() must refuse to unmap active borrows.
        // The pointer remains valid and the cache can be cleared once the
        // final lease has been released.
        auto* clearPinned = cache.acquire(0, 0, 32);
        ok &= check(clearPinned != nullptr, "map a tensor for clear safety");
        if (clearPinned) {
            const uint64_t before = cache.resident_bytes();
            ok &= check(!cache.try_clear(), "try_clear refuses a pinned mapping");
            cache.clear();
            ok &= check(cache.resident_bytes() == before,
                        "void clear does not force-unmap an active lease");
            ok &= check(*static_cast<const char*>(clearPinned->data) == 'A',
                        "pinned bytes remain readable after refused clear");
            ok &= check(cache.diagnostics().clear_rejections == 2,
                        "two explicit pinned clear attempts are counted");
            cache.release(clearPinned);
        }
        ok &= check(cache.try_clear(), "explicit clear succeeds after release");
        ok &= check(cache.resident_count() == 0,
                    "clear releases all unpinned mappings");
        ok &= check(cache.resident_bytes() == 0,
                    "clear resets mapped-byte accounting");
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

#if !defined(_WIN32)
    {
        gguf_shard_cache::TensorResidencyCache::Config undersized_page;
        undersized_page.page_size = 16;  // power of two, but not an OS page
        undersized_page.max_active = 1;
        undersized_page.max_resident_bytes = 256 * 1024;
        gguf_shard_cache::TensorResidencyCache normalized(undersized_page);
        ok &= check(normalized.register_shard(0, path.string()),
                    "undersized page config still registers shard");
        // 65569 aligns to 65568 at a 16-byte boundary: mmap would fail.
        // Normalization to the actual OS page must make this valid.
        auto* mapping = normalized.acquire(0, 65569, 8);
        ok &= check(mapping != nullptr,
                    "undersized power-of-two page normalizes to host page");
        if (mapping) {
            ok &= check(*static_cast<const char*>(mapping->data) == 'B',
                        "normalized mmap returns exact tensor offset");
            normalized.release(mapping);
        }
    }
#endif

    {
        // Shard IDs are sparse external identifiers: a UINT32_MAX shard must
        // consume only one registry entry rather than 2^32 ShardHandle slots.
        gguf_shard_cache::TensorResidencyCache::Config sparseConfig;
        sparseConfig.max_active = 1;
        sparseConfig.max_resident_bytes = 256 * 1024;
        gguf_shard_cache::TensorResidencyCache sparse(sparseConfig);
        constexpr uint32_t sparseId =
            (std::numeric_limits<uint32_t>::max)();
        ok &= check(sparse.register_shard(sparseId, path.string()),
                    "sparse UINT32_MAX shard registration uses bounded memory");
        ok &= check(sparse.register_shard(sparseId, path.string()),
                    "sparse shard registration remains idempotent");
        ok &= check(!sparse.register_shard(sparseId, path.string() + ".wrong"),
                    "sparse shard identity cannot be replaced while open");
        ok &= check(sparse.acquire(sparseId - 1, 0, 8) == nullptr,
                    "nearby unregistered sparse shard rejected");
        auto* mapping = sparse.acquire(sparseId, 0, 8);
        ok &= check(mapping != nullptr,
                    "tensor mapping succeeds from high sparse shard ID");
        if (mapping) {
            ok &= check(*static_cast<const char*>(mapping->data) == 'A',
                        "sparse mapping preserves source bytes");
            // An overflowing cache-hit refcount must be rejected before the
            // cache can mistake an actively pinned view for an LRU victim.
            mapping->refcount = (std::numeric_limits<uint32_t>::max)();
            ok &= check(sparse.acquire(sparseId, 0, 8) == nullptr,
                        "overflowing cached refcount rejects acquisition");
            ok &= check(mapping->refcount ==
                            (std::numeric_limits<uint32_t>::max)(),
                        "rejected hit never wraps active refcount");
            ok &= check(sparse.diagnostics().refcount_overflow_rejections == 1,
                        "overflow rejection is reported in diagnostics");
            // Restore the fixture to its single genuinely owned lease.
            mapping->refcount = 1;
            sparse.release(mapping);
            const uint64_t validReleases = sparse.diagnostics().releases;
            sparse.release(mapping);
            ok &= check(sparse.diagnostics().underflow_releases == 1,
                        "double-release is detected");
            ok &= check(sparse.diagnostics().releases == validReleases,
                        "underflow is not counted as a successful release");
        }
        ok &= check(sparse.try_clear(),
                    "sparse cache cleans up after all leases retire");
    }

    std::error_code ec;
    std::filesystem::remove(path, ec);
    ok &= check(!ec, "remove shard fixture");
    if (ok) std::cout << "TENSOR_RESIDENCY_CACHE_GATE=PASS\n";
    return ok ? 0 : 1;
}
