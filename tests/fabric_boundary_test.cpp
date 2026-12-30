// Granule-crossing reads, shard-boundary reads, eviction, trim and repeated
// enable/disable cycles through the Deep2 Fabric bridge.
// Usage: fabric_boundary_test [shard.gguf ...]
#include "Deep2FabricBridge.hpp"
#include "fabric/fabric_space.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace fb = Deep2::fabric;

namespace {

int g_failures = 0;
constexpr uint64_t GRANULE = 64ull << 10;
constexpr uint64_t BUDGET = 8ull << 20;

void check(bool ok, const std::string& what) {
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", what.c_str());
    if (!ok) ++g_failures;
}

bool fileBytes(std::ifstream& f, uint64_t off, uint64_t n, std::vector<uint8_t>& out) {
    out.resize(size_t(n));
    f.clear();
    f.seekg(std::streamoff(off));
    f.read(reinterpret_cast<char*>(out.data()), std::streamsize(n));
    return uint64_t(f.gcount()) == n;
}

bool probe(std::ifstream& f, uint64_t base, uint64_t off, uint64_t n) {
    const fb::Hooks* h = fb::active();
    std::vector<uint8_t> want, got;
    got.resize(size_t(n));
    if (!fileBytes(f, off, n, want)) return false;
    fb::Lease lease;
    const void* view = h->acquire(base + off, n, lease);
    if (!view) return false;
    const bool same = std::memcmp(view, want.data(), size_t(n)) == 0;
    if (!h->release(lease)) return false;
    return same && h->read(base + off, got.data(), n) && got == want;
}

void exercise(const std::string& path) {
    const fb::Hooks* h = fb::active();
    uint64_t base = 0, size = 0;
    if (!h->mapShard(path, base, size) || size < 4 * GRANULE) {
        check(false, "map " + path);
        return;
    }
    std::ifstream f(path, std::ios::binary);
    const uint64_t mid = (size / 2) / GRANULE * GRANULE;
    const uint64_t last = (size - 1) / GRANULE * GRANULE;
    bool ok = probe(f, base, 0, 4096) && probe(f, base, size - 4096, 4096) && probe(f, base, size - 1, 1);
    ok = ok && probe(f, base, GRANULE - 100, 200) && probe(f, base, mid - 3, 3 * GRANULE + 17);
    ok = ok && probe(f, base, last - 50, size - (last - 50));
    ok = ok && probe(f, base, mid + 4096 - 7, 14);
    check(ok, "boundary reads " + std::filesystem::path(path).filename().string());

    fb::Lease lease;
    uint8_t byte[2];
    const bool beyond = !h->acquire(base + size - 1, 2, lease) && !h->read(base + size - 1, byte, 2) &&
                        !h->read(base + size, byte, 1);
    check(beyond, "reads past the shard end are refused");
    check(FabricSpaceResolve(base, 4096) == nullptr, "whole-shard resolve is forbidden");
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> shards;
    const bool synthetic = argc < 2;
    if (synthetic) {
        for (int s = 0; s < 3; ++s) {
            const std::string p = "fabric_boundary_" + std::to_string(s) + ".bin";
            std::vector<char> b(size_t((5ull << 20) + 12345 + s * 777));
            for (size_t i = 0; i < b.size(); ++i) b[i] = char((i * 2654435761u >> 13) + s);
            std::ofstream(p, std::ios::binary).write(b.data(), std::streamsize(b.size()));
            shards.push_back(p);
        }
    } else {
        for (int i = 1; i < argc; ++i) shards.emplace_back(argv[i]);
    }

    for (int cycle = 0; cycle < 3; ++cycle) {
        check(fb::Enable(BUDGET), "enable cycle " + std::to_string(cycle));
        for (const auto& s : shards) exercise(s);
        check(fb::Snapshot().shards == shards.size(), "every shard is mapped");

        // Sweep more than the budget so the space must evict.
        const fb::Hooks* h = fb::active();
        uint64_t base = 0, size = 0;
        h->mapShard(shards.front(), base, size);
        const uint64_t evictionsBefore = fb::Snapshot().evictions;
        std::ifstream f(shards.front(), std::ios::binary);
        bool swept = true;
        for (const auto& s : shards) {
            uint64_t sb = 0, ss = 0;
            h->mapShard(s, sb, ss);
            std::ifstream sf(s, std::ios::binary);
            for (uint64_t off = 1000; off + (1ull << 20) <= ss && off < (12ull << 20); off += 1ull << 20)
                swept = swept && probe(sf, sb, off, 1ull << 20);
        }
        fb::Stats st = fb::Snapshot();
        check(swept && st.evictions > evictionsBefore, "sweep evicts and stays correct");
        check(st.peakViewBytes <= BUDGET && st.pins == 0, "views stay within budget");

        fb::Trim();
        st = fb::Snapshot();
        check(st.viewBytes == 0 && st.views == 0, "trim releases every idle view");
        check(probe(f, base, GRANULE * 2 - 9, GRANULE), "read after trim matches");
        st = fb::Snapshot();
        check(st.wholeShardViews == 0 && st.leaseRejects == 0, "no whole-shard views or refused leases");
        std::printf("cycle=%d shards=%llu acquires=%llu evictions=%llu peak_view=%llu\n", cycle,
                    (unsigned long long)st.shards, (unsigned long long)st.acquires,
                    (unsigned long long)st.evictions, (unsigned long long)st.peakViewBytes);
        check(fb::Disable() && !fb::Enabled(), "disable cycle " + std::to_string(cycle));
    }

    if (synthetic)
        for (const auto& s : shards) std::filesystem::remove(s);
    std::printf("FABRIC_BOUNDARY=%s\n", g_failures ? "FAIL" : "PASS");
    return g_failures ? 1 : 0;
}
