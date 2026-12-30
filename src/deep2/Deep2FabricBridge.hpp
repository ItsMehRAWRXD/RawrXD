#pragma once
// Deep2FabricBridge.hpp - process-wide FabricSpace shared by Deep2 models.
//
// Header-only consumers (GGUFLoader, TensorResidencyCache, FileBackend) reach
// Fabric through a hook table that deep2_engine_lib installs. When no hooks
// are installed those consumers keep their conventional file access.
#include <cstdint>
#include <string>

namespace Deep2 {
namespace fabric {

struct Lease {
    uint64_t id = 0;
    uint64_t generation = 0;
};

struct Hooks {
    // Maps (or reuses) a shard. Returns false on failure.
    bool (*mapShard)(const std::string& path, uint64_t& logicalBase, uint64_t& size);
    // Every view is a budgeted lease; there is no whole-shard mapping.
    const void* (*acquire)(uint64_t logical, uint64_t length, Lease& lease);
    bool (*release)(const Lease& lease);
    bool (*read)(uint64_t logical, void* dst, uint64_t length);
};

inline Hooks*& hookSlot() {
    static Hooks* hooks = nullptr;
    return hooks;
}

inline const Hooks* active() { return hookSlot(); }

// Copies a shard range through Fabric. Returns false when Fabric is inactive
// or the read fails; callers must not fall back while active().
inline bool readShard(const std::string& path, uint64_t offset, void* dst, uint64_t length) {
    const Hooks* h = active();
    if (!h) return false;
    uint64_t base = 0, size = 0;
    if (!h->mapShard(path, base, size)) return false;
    if (offset > size || length > size - offset) return false;
    return h->read(base + offset, dst, length);
}

// Implemented in Deep2FabricBridge.cpp.
bool Enable(uint64_t viewBudgetBytes);
bool EnableFromEnvironment();
bool Disable();
bool Enabled();
uint64_t Trim();

struct Stats {
    uint64_t capacity = 0;
    uint64_t viewBudget = 0;
    uint64_t shards = 0;
    uint64_t mappedBytes = 0;
    uint64_t viewBytes = 0;
    uint64_t peakViewBytes = 0;
    uint64_t views = 0;
    uint64_t pins = 0;
    uint64_t acquires = 0;
    uint64_t hits = 0;
    uint64_t evictions = 0;
    uint64_t readBytes = 0;
    uint64_t leaseRejects = 0;     // lease requests refused by the budget
    uint64_t wholeShardViews = 0;  // shards holding an unbudgeted whole view
};
Stats Snapshot();

// Builds and validates a Fabric manifest for every tensor of a GGUF model.
struct ManifestReport {
    uint64_t tensors = 0;
    uint64_t tensorBytes = 0;
    uint64_t verified = 0;
    uint64_t shards = 0;
    std::string error;
    std::string architecture;
    std::string firstShard;
};
// Accepts a GGUF file, any shard of a split model, or a directory holding one.
bool RegisterModel(const std::string& modelPath, bool verifyBytes, ManifestReport& report);

// Returns the Fabric shard id for a path, mapping it on first use.
bool ShardId(const std::string& path, uint64_t& id);

}  // namespace fabric
}  // namespace Deep2
