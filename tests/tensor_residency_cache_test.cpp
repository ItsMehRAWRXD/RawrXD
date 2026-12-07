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
        ok &= check(!cache.register_shard(0, path.string() + ".other"),
                    "open shard cannot be silently replaced");

        auto* pinned = cache.acquire(0, 0, 32);
        auto* releasable = cache.acquire(0, 65536, 32);
        ok &= check(pinned && releasable, "admit initial mappings");
        if (pinned && releasable) {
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

        cache.clear();
        ok &= check(cache.resident_count() == 0, "clear releases unpinned mappings");
    }

    std::error_code ec;
    std::filesystem::remove(path, ec);
    ok &= check(!ec, "remove shard fixture");
    if (ok) std::cout << "TENSOR_RESIDENCY_CACHE_GATE=PASS\n";
    return ok ? 0 : 1;
}
