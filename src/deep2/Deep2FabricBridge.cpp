#include "Deep2FabricBridge.hpp"

#include "GGUFLoader.hpp"
#include "../fabric/fabric_shard.h"
#include "../fabric/fabric_space.h"

#include <algorithm>
#include <atomic>
#include <cwctype>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include <vector>

namespace Deep2 {
namespace fabric {
namespace {

struct ShardEntry {
    uint64_t id;
    uint64_t base;
    uint64_t size;
};

std::shared_mutex g_mu;
std::unordered_map<std::string, ShardEntry> g_byPath;
std::unordered_map<std::wstring, ShardEntry> g_byCanonical;
uint64_t g_nextTensorId = 1;

bool mapShard(const std::string& path, uint64_t& base, uint64_t& size) {
    {
        std::shared_lock<std::shared_mutex> lk(g_mu);
        auto it = g_byPath.find(path);
        if (it != g_byPath.end()) {
            base = it->second.base;
            size = it->second.size;
            return true;
        }
    }
    std::error_code ec;
    std::filesystem::path canonical = std::filesystem::weakly_canonical(std::filesystem::path(path), ec);
    if (ec) return false;
    std::wstring key = canonical.wstring();
    for (wchar_t& c : key) c = static_cast<wchar_t>(towlower(c));

    std::unique_lock<std::shared_mutex> lk(g_mu);
    auto it = g_byCanonical.find(key);
    ShardEntry e{};
    if (it != g_byCanonical.end()) {
        e = it->second;
    } else {
        const int64_t id = FabricSpaceMapShard(canonical.c_str());
        if (id < 0) return false;
        e.id = static_cast<uint64_t>(id);
        if (!FabricSpaceShardInfo(e.id, &e.base, &e.size)) return false;
        g_byCanonical.emplace(key, e);
    }
    g_byPath[path] = e;
    base = e.base;
    size = e.size;
    return true;
}

const void* acquire(uint64_t logical, uint64_t length, Lease& lease) {
    FabricSpaceLease l{};
    const void* p = FabricSpaceAcquire(logical, length, &l);
    lease.id = l.id;
    lease.generation = l.generation;
    return p;
}

bool release(const Lease& lease) { return FabricSpaceRelease(lease.id, lease.generation) == 1; }

bool read(uint64_t logical, void* dst, uint64_t length) { return FabricSpaceRead(logical, dst, length) == 1; }

Hooks g_hooks{mapShard, acquire, release, read};

#pragma pack(push, 1)
struct ManifestHeader {
    uint64_t magic;
    uint32_t version;
    uint32_t headerSize;
    uint32_t recordSize;
    uint32_t tensorCount;
    uint64_t capacity;
    uint64_t recordsOffset;
    uint64_t manifestBytes;
    uint64_t reserved[2];
};
struct ManifestTensor {
    uint64_t id;
    uint64_t logicalOffset;
    uint64_t length;
    uint32_t shardId;
    uint32_t dtype;
    uint64_t shardOffset;
    uint64_t flags;
    uint64_t hashOffset;
    uint64_t hashLength;
};
#pragma pack(pop)
static_assert(sizeof(ManifestHeader) == 64 && sizeof(ManifestTensor) == 64, "manifest layout");

}  // namespace

bool Enable(uint64_t viewBudgetBytes) {
    if (active()) return true;
    if (!FabricSpaceInit(viewBudgetBytes)) return false;
    if (!FabricSpaceForbidResolve()) {
        FabricSpaceDestroy();
        return false;
    }
    hookSlot() = &g_hooks;
    return true;
}

bool EnableFromEnvironment() {
    const char* v = std::getenv("RAWRXD_FABRIC_BUDGET_MB");
    if (!v || !*v) return true;
    char* end = nullptr;
    const unsigned long long mb = std::strtoull(v, &end, 10);
    if (!end || *end || mb == 0 || mb > (1ull << 20)) return false;
    return Enable(static_cast<uint64_t>(mb) << 20);
}

bool Disable() {
    if (!active()) return true;
    if (!FabricSpaceDestroy()) return false;
    hookSlot() = nullptr;
    std::unique_lock<std::shared_mutex> lk(g_mu);
    g_byPath.clear();
    g_byCanonical.clear();
    return true;
}

bool Enabled() { return active() != nullptr; }

uint64_t Trim() { return active() ? FabricSpaceTrim() : 0; }

Stats Snapshot() {
    FabricSpaceStatsBlock b{};
    FabricSpaceStats(&b);
    Stats s;
    s.capacity = b.capacity;
    s.viewBudget = b.view_budget;
    s.shards = b.shards;
    s.mappedBytes = b.mapped_bytes;
    s.viewBytes = b.view_bytes;
    s.peakViewBytes = b.peak_view_bytes;
    s.views = b.views;
    s.pins = b.pins;
    s.acquires = b.acquires;
    s.hits = b.hits;
    s.evictions = b.evictions;
    s.readBytes = b.read_bytes;
    s.leaseRejects = FabricSpaceRejects();
    s.wholeShardViews = FabricSpaceWholeShardViews();
    return s;
}

bool ShardId(const std::string& path, uint64_t& id) {
    uint64_t base = 0, size = 0;
    if (!active() || !mapShard(path, base, size)) return false;
    std::shared_lock<std::shared_mutex> lk(g_mu);
    auto it = g_byPath.find(path);
    if (it == g_byPath.end()) return false;
    id = it->second.id;
    return true;
}

bool RegisterModel(const std::string& modelPath, bool verifyBytes, ManifestReport& report) {
    report = ManifestReport{};
    if (!active()) {
        report.error = "Fabric is not enabled";
        return false;
    }
    std::string entry = modelPath;
    std::error_code ec;
    if (std::filesystem::is_directory(modelPath, ec)) {
        std::vector<std::string> files;
        for (const auto& e : std::filesystem::directory_iterator(modelPath, ec))
            if (e.is_regular_file(ec) && e.path().extension() == ".gguf") files.push_back(e.path().string());
        if (files.empty()) {
            report.error = "no .gguf files in " + modelPath;
            return false;
        }
        std::sort(files.begin(), files.end());
        entry = files.front();
    }
    GGUFLoader loader;
    // Metadata only: registering a model leases no tensor payloads.
    if (!loader.load(entry, true)) {
        report.error = loader.error();
        return false;
    }
    report.architecture = loader.getMetaString("general.architecture", "");
    report.firstShard = loader.shardPath(0);
    std::vector<ShardEntry> shards(loader.shardCount());
    for (uint32_t s = 0; s < loader.shardCount(); ++s) {
        const std::string p = loader.shardPath(s);
        uint64_t base = 0, size = 0;
        if (!mapShard(p, base, size)) {
            report.error = "cannot map shard " + p;
            return false;
        }
        std::shared_lock<std::shared_mutex> lk(g_mu);
        shards[s] = g_byPath.at(p);
    }
    const std::vector<std::string> names = loader.listTensors();
    std::vector<uint8_t> manifest(sizeof(ManifestHeader) + names.size() * sizeof(ManifestTensor));
    ManifestHeader h{};
    std::memcpy(&h.magic, "RAWFAB01", 8);
    h.version = 1;
    h.headerSize = sizeof(ManifestHeader);
    h.recordSize = sizeof(ManifestTensor);
    h.tensorCount = static_cast<uint32_t>(names.size());
    h.capacity = Snapshot().capacity;
    h.recordsOffset = sizeof(ManifestHeader);
    h.manifestBytes = manifest.size();
    std::memcpy(manifest.data(), &h, sizeof(h));
    {
        std::unique_lock<std::shared_mutex> lk(g_mu);
        for (size_t i = 0; i < names.size(); ++i) {
            const GGUFTensor* t = loader.getTensor(names[i]);
            const ShardEntry& sh = shards[t->shardId];
            ManifestTensor m{};
            m.id = g_nextTensorId++;
            m.logicalOffset = sh.base + t->fileOffset;
            m.length = t->sizeBytes;
            m.shardId = static_cast<uint32_t>(sh.id);
            m.dtype = static_cast<uint32_t>(t->type);
            m.shardOffset = t->fileOffset;
            std::memcpy(manifest.data() + sizeof(h) + i * sizeof(m), &m, sizeof(m));
        }
    }
    if (!FabricManifestValidate(manifest.data(), manifest.size())) {
        report.error = "Fabric manifest validation failed";
        return false;
    }

    std::vector<std::ifstream> files;
    if (verifyBytes) {
        for (uint32_t s = 0; s < loader.shardCount(); ++s) {
            files.emplace_back(loader.shardPath(s), std::ios::binary);
            if (!files.back()) {
                report.error = "cannot open shard for verification";
                return false;
            }
        }
    }
    std::vector<uint8_t> a, b;
    for (size_t i = 0; i < names.size(); ++i) {
        ManifestTensor m{};
        uint64_t base = 0, size = 0;
        if (!FabricManifestGetTensor(manifest.data(), i, &m) || !FabricSpaceShardInfo(m.shardId, &base, &size) ||
            m.logicalOffset != base + m.shardOffset || m.shardOffset > size || m.length > size - m.shardOffset) {
            report.error = "cannot resolve tensor " + names[i];
            return false;
        }
        ++report.tensors;
        report.tensorBytes += m.length;
        if (!verifyBytes) continue;
        const GGUFTensor* t = loader.getTensor(names[i]);
        const uint64_t n = (std::min<uint64_t>)(m.length, 4096);
        const uint64_t probes[3] = {0, (m.length - n) / 2, m.length - n};
        a.resize(n);
        b.resize(n);
        for (uint64_t off : probes) {
            std::ifstream& f = files[t->shardId];
            f.clear();
            f.seekg(static_cast<std::streamoff>(m.shardOffset + off));
            f.read(reinterpret_cast<char*>(b.data()), static_cast<std::streamsize>(n));
            if (static_cast<uint64_t>(f.gcount()) != n ||
                !FabricSpaceRead(m.logicalOffset + off, a.data(), n) ||
                std::memcmp(a.data(), b.data(), n) != 0) {
                report.error = "tensor bytes differ: " + names[i];
                return false;
            }
        }
        ++report.verified;
    }
    report.shards = loader.shardCount();
    return true;
}

}  // namespace fabric
}  // namespace Deep2
