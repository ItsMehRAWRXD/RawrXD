#pragma once
// Independent GGUF v2/v3 container reader. All bytes come from FabricSpace.
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace fabric_infer {

struct Shard {
    std::string path;
    uint64_t fabricId = 0;
    uint64_t logicalBase = 0;
    uint64_t size = 0;
    uint32_t version = 0;
    uint64_t tensorCount = 0;
    uint64_t kvCount = 0;
    uint64_t alignment = 32;
    uint64_t dataOffset = 0;
};

struct Tensor {
    std::string name;
    uint32_t type = 0;
    uint32_t nDims = 0;
    uint64_t dims[4] = {1, 1, 1, 1};
    uint32_t shard = 0;
    uint64_t fileOffset = 0;
    uint64_t logical = 0;
    uint64_t bytes = 0;
    uint64_t elements() const { return dims[0] * dims[1] * dims[2] * dims[3]; }
    uint64_t rows() const { return dims[1] * dims[2] * dims[3]; }
};

struct MetaValue {
    uint32_t type = 0;
    double number = 0;
    std::string text;
    std::vector<std::string> strings;
    std::vector<double> numbers;
};

class GgufModel {
public:
    // Resolves a shard path to an existing Fabric shard id, or -1 on failure.
    using ShardMapper = int64_t (*)(const std::string& path);
    GgufModel() = default;
    ~GgufModel();
    GgufModel(const GgufModel&) = delete;
    GgufModel& operator=(const GgufModel&) = delete;
    // Loads through the MASM loader unless reference is set.
    bool open(const std::string& firstShard, std::string& error, ShardMapper mapper = nullptr,
              bool reference = false);
    const void* native() const { return native_; }

    const Tensor* find(const std::string& name) const;
    bool has(const std::string& key) const { return meta_.count(key) != 0; }
    double num(const std::string& key, double fallback) const;
    std::string str(const std::string& key) const;
    const MetaValue* value(const std::string& key) const;

    const std::vector<Shard>& shards() const { return shards_; }
    const std::vector<Tensor>& tensors() const { return tensors_; }
    const std::vector<std::string>& metaKeys() const { return keys_; }

private:
    bool readShard(uint32_t index, std::string& error);
    bool openNative(const std::string& firstShard, std::string& error, ShardMapper mapper);
    void* native_ = nullptr;
    std::vector<Shard> shards_;
    std::vector<Tensor> tensors_;
    std::unordered_map<std::string, size_t> index_;
    std::unordered_map<std::string, MetaValue> meta_;
    std::vector<std::string> keys_;
};

}  // namespace fabric_infer
