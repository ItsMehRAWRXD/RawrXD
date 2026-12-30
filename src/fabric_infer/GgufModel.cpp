#include "GgufModel.hpp"

#include "QuantKernels.hpp"
#include "fabric_model.h"
#include "fabric_space.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <utility>
#include <cstring>
#include <filesystem>
#include <iterator>

namespace fabric_infer {
namespace {

// Sequential reader over a shard header, pulling 4 MiB windows through Fabric.
class Cursor {
public:
    Cursor(uint64_t base, uint64_t size) : base_(base), size_(size) {}
    bool ok() const { return ok_; }
    uint64_t pos() const { return pos_; }
    void read(void* dst, uint64_t n) {
        if (!ok_ || n > size_ - pos_) { ok_ = false; std::memset(dst, 0, size_t(n)); return; }
        uint8_t* out = static_cast<uint8_t*>(dst);
        while (n) {
            if (pos_ >= winStart_ + win_.size()) {
                winStart_ = pos_;
                const uint64_t len = (std::min<uint64_t>)(4u << 20, size_ - pos_);
                win_.resize(size_t(len));
                if (!FabricSpaceRead(base_ + pos_, win_.data(), len)) { ok_ = false; win_.clear(); return; }
            }
            const uint64_t off = pos_ - winStart_;
            const uint64_t take = (std::min<uint64_t>)(n, win_.size() - off);
            std::memcpy(out, win_.data() + off, size_t(take));
            out += take; pos_ += take; n -= take;
        }
    }
    template <typename T> T get() { T v{}; read(&v, sizeof(T)); return v; }
    std::string str() {
        const uint64_t n = get<uint64_t>();
        if (!ok_ || n > size_ - pos_) { ok_ = false; return {}; }
        std::string s(size_t(n), '\0');
        read(s.data(), n);
        return s;
    }
private:
    uint64_t base_, size_, pos_ = 0, winStart_ = 0;
    std::vector<uint8_t> win_;
    bool ok_ = true;
};

bool scalar(Cursor& c, uint32_t t, double& v) {
    switch (t) {
        case 0: v = c.get<uint8_t>(); return true;
        case 1: v = c.get<int8_t>(); return true;
        case 2: v = c.get<uint16_t>(); return true;
        case 3: v = c.get<int16_t>(); return true;
        case 4: v = c.get<uint32_t>(); return true;
        case 5: v = c.get<int32_t>(); return true;
        case 6: v = c.get<float>(); return true;
        case 7: v = c.get<uint8_t>() ? 1 : 0; return true;
        case 10: v = double(c.get<uint64_t>()); return true;
        case 11: v = double(c.get<int64_t>()); return true;
        case 12: v = c.get<double>(); return true;
    }
    return false;
}

bool readValue(Cursor& c, uint32_t t, MetaValue& v) {
    v.type = t;
    if (t == 8) { v.text = c.str(); return c.ok(); }
    if (t == 9) {
        const uint32_t et = c.get<uint32_t>();
        const uint64_t n = c.get<uint64_t>();
        if (n > (1ull << 26)) return false;
        if (et == 8) {
            v.strings.resize(size_t(n));
            for (auto& s : v.strings) s = c.str();
        } else {
            v.numbers.resize(size_t(n));
            for (auto& d : v.numbers) if (!scalar(c, et, d)) return false;
        }
        return c.ok();
    }
    return scalar(c, t, v.number) && c.ok();
}

}  // namespace

GgufModel::~GgufModel() { FabricModelClose(static_cast<FabricModel*>(native_)); }

bool GgufModel::openNative(const std::string& firstShard, std::string& error, ShardMapper mapper) {
    auto bridge = [](void* ctx, const char* path, uint64_t len) -> int64_t {
        return (*static_cast<ShardMapper*>(ctx))(std::string(path, size_t(len)));
    };
    uint32_t code = 0;
    FabricModel* m = FabricModelOpen(firstShard.c_str(), mapper ? +bridge : nullptr, &mapper, &code);
    if (!m) {
        static const char* const names[] = {"", "FabricSpaceMapShard failed", "shard info failed", "bad GGUF magic",
                                            "unsupported GGUF version", "implausible GGUF counts",
                                            "bad metadata value", "split.no mismatch", "invalid alignment",
                                            "bad tensor rank", "unsupported tensor type", "truncated GGUF header",
                                            "misaligned tensor", "tensor out of bounds", "duplicate tensor",
                                            "overlapping tensors", "split metadata does not match the shard set",
                                            "out of memory"};
        error = std::string(code < std::size(names) ? names[code] : "model load failed") + ": " + firstShard;
        return false;
    }
    FabricModelClose(static_cast<FabricModel*>(native_));
    native_ = m;
    auto text = [](const FabricStr& s) { return s.len ? std::string(s.ptr, size_t(s.len)) : std::string(); };
    for (uint64_t i = 0; i < m->shard_count; ++i) {
        const FabricShard& f = m->shards[i];
        Shard s;
        s.path = text(f.path);
        s.fabricId = f.fabric_id;
        s.logicalBase = f.logical_base;
        s.size = f.size;
        s.version = uint32_t(f.version);
        s.tensorCount = f.tensor_count;
        s.kvCount = f.kv_count;
        s.alignment = f.alignment;
        s.dataOffset = f.data_offset;
        shards_.push_back(std::move(s));
    }
    for (uint64_t i = 0; i < m->meta_count; ++i) {
        const FabricMeta& f = m->meta[i];
        MetaValue v;
        v.type = f.type;
        v.number = f.number;
        v.text = text(f.text);
        if (f.type == 9 && f.elem_type == 8) {
            const auto* a = static_cast<const FabricStr*>(f.array);
            v.strings.reserve(size_t(f.count));
            for (uint64_t k = 0; k < f.count; ++k) v.strings.push_back(text(a[k]));
        } else if (f.type == 9) {
            const auto* a = static_cast<const double*>(f.array);
            v.numbers.assign(a, a + f.count);
        }
        std::string key = text(f.key);
        keys_.push_back(key);
        meta_.emplace(std::move(key), std::move(v));
    }
    tensors_.reserve(size_t(m->tensor_count));
    for (uint64_t i = 0; i < m->tensor_count; ++i) {
        const FabricTensor& f = m->tensors[i];
        Tensor t;
        t.name = text(f.name);
        t.type = f.type;
        t.nDims = f.ndims;
        std::copy(f.dims, f.dims + 4, t.dims);
        t.shard = uint32_t(f.shard);
        t.fileOffset = f.file_offset;
        t.logical = f.logical;
        t.bytes = f.bytes;
        index_.emplace(t.name, tensors_.size());
        tensors_.push_back(std::move(t));
    }
    return true;
}

bool GgufModel::open(const std::string& firstShard, std::string& error, ShardMapper mapper, bool reference) {
    if (!reference) return openNative(firstShard, error, mapper);
    std::vector<std::string> paths{firstShard};
    const size_t of = firstShard.rfind("-of-");
    if (of != std::string::npos && of >= 6 && firstShard.size() == of + 14 && firstShard[of - 6] == '-') {
        const int count = std::atoi(firstShard.substr(of + 4, 5).c_str());
        paths.clear();
        for (int i = 1; i <= count; ++i) {
            char tail[32];
            std::snprintf(tail, sizeof(tail), "-%05d-of-%05d.gguf", i, count);
            paths.push_back(firstShard.substr(0, of - 6) + tail);
        }
    }
    for (uint32_t i = 0; i < paths.size(); ++i) {
        Shard s;
        s.path = paths[i];
        const int64_t id = mapper ? mapper(paths[i])
                                  : FabricSpaceMapShard(std::filesystem::path(paths[i]).wstring().c_str());
        if (id < 0) { error = "FabricSpaceMapShard failed: " + paths[i]; return false; }
        s.fabricId = uint64_t(id);
        if (!FabricSpaceShardInfo(s.fabricId, &s.logicalBase, &s.size)) { error = "shard info failed"; return false; }
        shards_.push_back(s);
        if (!readShard(i, error)) return false;
    }
    const double splitCount = num("split.count", 1);
    const double splitTensors = num("split.tensors.count", double(tensors_.size()));
    if (splitCount != double(shards_.size()) || splitTensors != double(tensors_.size())) {
        error = "split metadata does not match the shard set";
        return false;
    }
    return true;
}

bool GgufModel::readShard(uint32_t index, std::string& error) {
    Shard& s = shards_[index];
    Cursor c(s.logicalBase, s.size);
    if (c.get<uint32_t>() != 0x46554747u) { error = "bad GGUF magic: " + s.path; return false; }
    s.version = c.get<uint32_t>();
    if (s.version < 2 || s.version > 3) { error = "unsupported GGUF version"; return false; }
    s.tensorCount = c.get<uint64_t>();
    s.kvCount = c.get<uint64_t>();
    if (s.tensorCount > (1u << 20) || s.kvCount > (1u << 20)) { error = "implausible GGUF counts"; return false; }
    for (uint64_t i = 0; i < s.kvCount; ++i) {
        std::string key = c.str();
        MetaValue v;
        if (!readValue(c, c.get<uint32_t>(), v)) { error = "bad metadata value: " + key; return false; }
        if (key == "general.alignment") s.alignment = uint64_t(v.number);
        if (key == "split.no" && v.number != double(index)) { error = "split.no mismatch"; return false; }
        if (index == 0) {
            keys_.push_back(key);
            meta_.emplace(std::move(key), std::move(v));
        }
    }
    if (!s.alignment || (s.alignment & (s.alignment - 1))) { error = "invalid alignment"; return false; }
    std::vector<Tensor> local(size_t(s.tensorCount));
    for (auto& t : local) {
        t.name = c.str();
        t.nDims = c.get<uint32_t>();
        if (t.nDims == 0 || t.nDims > 4) { error = "bad tensor rank: " + t.name; return false; }
        for (uint32_t d = 0; d < t.nDims; ++d) t.dims[d] = c.get<uint64_t>();
        t.type = c.get<uint32_t>();
        t.fileOffset = c.get<uint64_t>();
        t.shard = index;
        const size_t rb = rowBytes(t.type, size_t(t.dims[0]));
        if (!rb) { error = "unsupported tensor type " + std::to_string(t.type) + ": " + t.name; return false; }
        t.bytes = rb * t.rows();
    }
    if (!c.ok()) { error = "truncated GGUF header: " + s.path; return false; }
    s.dataOffset = (c.pos() + s.alignment - 1) & ~(s.alignment - 1);
    std::vector<std::pair<uint64_t, uint64_t>> ranges;
    for (auto& t : local) {
        if (t.fileOffset % s.alignment) { error = "misaligned tensor: " + t.name; return false; }
        t.fileOffset += s.dataOffset;
        if (t.fileOffset > s.size || t.bytes > s.size - t.fileOffset) { error = "tensor out of bounds: " + t.name; return false; }
        t.logical = s.logicalBase + t.fileOffset;
        ranges.emplace_back(t.fileOffset, t.fileOffset + t.bytes);
        if (!index_.emplace(t.name, tensors_.size()).second) { error = "duplicate tensor: " + t.name; return false; }
        tensors_.push_back(std::move(t));
    }
    std::sort(ranges.begin(), ranges.end());
    for (size_t i = 1; i < ranges.size(); ++i)
        if (ranges[i].first < ranges[i - 1].second) { error = "overlapping tensors in " + s.path; return false; }
    return true;
}

const Tensor* GgufModel::find(const std::string& name) const {
    auto it = index_.find(name);
    return it == index_.end() ? nullptr : &tensors_[it->second];
}
const MetaValue* GgufModel::value(const std::string& key) const {
    auto it = meta_.find(key);
    return it == meta_.end() ? nullptr : &it->second;
}
double GgufModel::num(const std::string& key, double fallback) const {
    const MetaValue* v = value(key);
    return v ? v->number : fallback;
}
std::string GgufModel::str(const std::string& key) const {
    const MetaValue* v = value(key);
    return v ? v->text : std::string();
}

}  // namespace fabric_infer
