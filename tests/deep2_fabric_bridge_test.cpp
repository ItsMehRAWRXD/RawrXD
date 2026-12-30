// Exercises Deep2FabricBridge through deep2_engine_lib.
// Without arguments it uses a generated two-shard GGUF. With model paths it
// registers and verifies each of those models in one FabricSpace.
#include "Deep2FabricBridge.hpp"
#include "GGUFLoader.hpp"
#include "K2ShardIo.hpp"
#include "TensorResidencyCache.hpp"
#include "vwa/VwaPhysical.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) ++g_failures;
}

template <typename T>
void put(std::vector<uint8_t>& b, T v) {
    const auto* p = reinterpret_cast<const uint8_t*>(&v);
    b.insert(b.end(), p, p + sizeof(T));
}

void putStr(std::vector<uint8_t>& b, const std::string& s) {
    put<uint64_t>(b, s.size());
    b.insert(b.end(), s.begin(), s.end());
}

void writeShard(const std::string& path, uint16_t no) {
    std::vector<uint8_t> b;
    put<uint32_t>(b, 0x46554747u);
    put<uint32_t>(b, 3);
    put<uint64_t>(b, 1);
    put<uint64_t>(b, 2);
    putStr(b, "split.no"); put<uint32_t>(b, 2); put<uint16_t>(b, no);
    putStr(b, "split.count"); put<uint32_t>(b, 2); put<uint16_t>(b, 2);
    putStr(b, "blk." + std::to_string(no) + ".weight");
    put<uint32_t>(b, 2);
    put<uint64_t>(b, 256);
    put<uint64_t>(b, 128);
    put<uint32_t>(b, 0);
    put<uint64_t>(b, 0);
    while (b.size() % 32) b.push_back(0);
    for (uint32_t i = 0; i < 256 * 128 * 4; ++i) b.push_back(uint8_t(i * 31 + no * 7));
    std::ofstream(path, std::ios::binary).write(reinterpret_cast<const char*>(b.data()), std::streamsize(b.size()));
}

void report(const std::string& model) {
    Deep2::fabric::ManifestReport r;
    const bool ok = Deep2::fabric::RegisterModel(model, true, r);
    std::printf("model=%s shards=%llu tensors=%llu verified=%llu bytes=%llu %s\n", model.c_str(),
                (unsigned long long)r.shards, (unsigned long long)r.tensors, (unsigned long long)r.verified,
                (unsigned long long)r.tensorBytes, r.error.c_str());
    check(ok && r.tensors > 0 && r.verified == r.tensors, "RegisterModel verifies every tensor");
}

// Leases the start, middle and end of every tensor through the residency
// cache and compares each view with the file bytes.
void leaseModel(const std::string& model) {
    namespace fb = Deep2::fabric;
    Deep2::GGUFLoader loader;
    if (!loader.load(model, true)) {
        check(false, "metadata loads for lease checks");
        return;
    }
    gguf_shard_cache::TensorResidencyCache cache;
    std::vector<std::ifstream> files;
    for (uint32_t s = 0; s < loader.shardCount(); ++s) {
        if (!cache.register_shard(s, loader.shardPath(s))) {
            check(false, "residency cache registers shards");
            return;
        }
        files.emplace_back(loader.shardPath(s), std::ios::binary);
    }
    const uint64_t before = fb::Snapshot().acquires;
    uint64_t leases = 0, bad = 0;
    std::vector<uint8_t> want;
    for (const std::string& name : loader.listTensors()) {
        const Deep2::GGUFTensor* t = loader.getTensor(name);
        const uint64_t n = (std::min<uint64_t>)(t->sizeBytes, 4096);
        const uint64_t probes[3] = {0, (t->sizeBytes - n) / 2, t->sizeBytes - n};
        want.resize(n);
        for (uint64_t off : probes) {
            auto* m = cache.acquire(t->shardId, t->fileOffset + off, n);
            if (!m) { ++bad; continue; }
            std::ifstream& f = files[t->shardId];
            f.clear();
            f.seekg(std::streamoff(t->fileOffset + off));
            f.read(reinterpret_cast<char*>(want.data()), std::streamsize(n));
            if (!m->fabric || uint64_t(f.gcount()) != n || std::memcmp(m->data, want.data(), n) != 0) ++bad;
            cache.release(m);
            ++leases;
        }
    }
    std::printf("leases=%llu mismatches=%llu\n", (unsigned long long)leases, (unsigned long long)bad);
    check(bad == 0 && leases == loader.tensorCount() * 3 && fb::Snapshot().acquires >= before + leases,
          "leased views match every tensor");
    check(fb::Snapshot().pins == 0, "no lease stays pinned");
}

}  // namespace

int main(int argc, char** argv) {
    namespace fb = Deep2::fabric;
    fb::ManifestReport none;
    check(!fb::RegisterModel("missing.gguf", false, none), "registration requires an enabled bridge");

    _putenv_s("RAWRXD_FABRIC_BUDGET_MB", "zero");
    check(!fb::EnableFromEnvironment() && !fb::Enabled(), "invalid budget is rejected");
    _putenv_s("RAWRXD_FABRIC_BUDGET_MB", "64");
    check(fb::EnableFromEnvironment() && fb::Enabled(), "bridge enables from the environment");
    _putenv_s("RAWRXD_FABRIC_BUDGET_MB", "");
    check(fb::Snapshot().viewBudget == (64ull << 20), "view budget is applied");

    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            report(argv[i]);
            leaseModel(argv[i]);
        }
    } else {
        const std::string a = "deep2_fabric_bridge-00001-of-00002.gguf";
        const std::string b = "deep2_fabric_bridge-00002-of-00002.gguf";
        writeShard(a, 0);
        writeShard(b, 1);
        report(a);
        check(fb::Snapshot().shards == 2, "both shards are mapped once");
        check(fb::Snapshot().pins == 0, "registration holds no lease");
        leaseModel(a);

        {
            Deep2::GGUFLoader loader;
            check(loader.load(a), "GGUFLoader loads through Fabric");
            const Deep2::GGUFTensor* t = loader.getTensor("blk.1.weight");
            check(t && t->data && t->mapped, "tensor data is mapped");
            if (t && t->data) {
                uint64_t base = 0, size = 0;
                const fb::Hooks* h = fb::active();
                check(h->mapShard(b, base, size) && fb::Snapshot().pins == 2,
                      "GGUFLoader holds one budgeted lease per shard");
                std::vector<uint8_t> want(t->sizeBytes), got(t->sizeBytes);
                std::ifstream f(b, std::ios::binary);
                f.seekg(std::streamoff(t->fileOffset));
                f.read(reinterpret_cast<char*>(want.data()), std::streamsize(want.size()));
                check(std::memcmp(want.data(), t->data, want.size()) == 0, "mapped bytes match the file");

                const uint64_t before = fb::Snapshot().readBytes;
                check(Deep2::K2ShardIo_Read(b, t->fileOffset, got.data(), got.size()) && got == want,
                      "K2ShardIo reads through Fabric");
                Deep2::vwa::FileBackend backend;
                std::fill(got.begin(), got.end(), uint8_t(0));
                check(backend.OpenShard(1, b.c_str()) && backend.Read(1, t->fileOffset, got.size(), got.data()) &&
                          got == want,
                      "FileBackend reads through Fabric");
                check(!backend.Read(1, size - 1, 2, got.data()), "FileBackend rejects reads past the shard");
                check(fb::Snapshot().readBytes == before + 2 * want.size(), "reads are counted by FabricSpace");

                fb::Lease lease;
                const void* view = h->acquire(base + t->fileOffset, 4096, lease);
                check(view && std::memcmp(view, want.data(), 4096) == 0, "leased view matches");
                check(!fb::Disable() && fb::Enabled(), "bridge stays enabled while a lease is held");
                check(h->release(lease), "lease releases");
            }
        }
        check(fb::Snapshot().shards == 2, "consumers reuse the mapped shards");
        check(fb::Snapshot().pins == 0, "closing GGUFLoader releases its leases");
        check(fb::Disable() && !fb::Enabled(), "bridge disables");

        check(fb::Enable(64ull << 10), "bridge enables with a 64 KiB budget");
        {
            Deep2::GGUFLoader loader;
            check(!loader.load(a) && fb::Snapshot().leaseRejects > 0, "oversized payload lease is refused");
            check(loader.load(a, true), "metadata still loads under the small budget");
            const Deep2::GGUFTensor* t = loader.getTensor("blk.1.weight");
            if (t) {
                std::vector<uint8_t> want(t->sizeBytes), got(t->sizeBytes);
                std::ifstream f(b, std::ios::binary);
                f.seekg(std::streamoff(t->fileOffset));
                f.read(reinterpret_cast<char*>(want.data()), std::streamsize(want.size()));
                int windows = 0;
                const bool ok = loader.forEachTensorWindow(*t, 0, t->sizeBytes, 64ull << 10,
                    [&](uint64_t off, const uint8_t* p, uint64_t n) {
                        ++windows;
                        std::memcpy(got.data() + off, p, size_t(n));
                        return fb::Snapshot().pins == 1;
                    });
                check(ok && windows > 1 && got == want && fb::Snapshot().pins == 0,
                      "bounded tensor windows read a tensor larger than the budget");
                check(fb::Snapshot().wholeShardViews == 0, "no whole-shard view exists");
            } else {
                check(false, "tensor metadata is present");
            }
        }
        check(fb::Disable() && !fb::Enabled(), "bridge disables after refusal");
        std::filesystem::remove(a);
        std::filesystem::remove(b);
    }

    if (fb::Enabled()) {
        const fb::Stats s = fb::Snapshot();
        std::printf("fabric shards=%llu mapped=%llu peak_view=%llu read=%llu\n", (unsigned long long)s.shards,
                    (unsigned long long)s.mappedBytes, (unsigned long long)s.peakViewBytes,
                    (unsigned long long)s.readBytes);
        check(s.peakViewBytes <= s.viewBudget && s.pins == 0, "views stay within budget");
        check(s.wholeShardViews == 0 && s.leaseRejects == 0, "no whole-shard views or refused leases");
        check(fb::Disable(), "bridge disables");
    }
    std::printf("DEEP2_FABRIC_BRIDGE=%s\n", g_failures ? "FAIL" : "PASS");
    return g_failures ? 1 : 0;
}
