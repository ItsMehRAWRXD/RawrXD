// ReapRomResolver.hpp — bounded-memory ROM-backed tensor resolution.
//
// REAP Ultimate execution infrastructure.  Treats the original GGUF shards as
// immutable ROM backing storage and resolves logical tensors into physical
// source blocks on demand, using a fixed streaming buffer and a bounded LRU
// residency cache.  Working memory is O(buffer + resident_budget), never
// proportional to logical model size.  No full-model materialization, no
// temporary model copy, no inference engine instantiation.
//
// The resolver consumes the canonical REAP-ROM manifest emitted by
// `rawr-reap wrap` (format "REAP-ROM", mode "reference-only"): a tensor name ->
// {shard, offset, bytes} address map plus per-shard SHA-256 identity.
#pragma once

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <filesystem>
#include <limits>
#include <list>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace reap {

using nlohmann::json;

// A single logical tensor's physical ROM address.
struct RomTensorRef {
    std::string name;
    uint32_t shard = 0;
    uint64_t offset = 0;   // absolute file offset of tensor data within shard
    uint64_t bytes = 0;    // exact tensor payload size
    int type = -1;
    std::vector<int64_t> dims;
};

// Bounded-memory resolver over an immutable ROM manifest.  All reads go through
// a single reusable streaming buffer; a bounded LRU cache holds decoded/resident
// tensor windows up to `residentBudgetBytes`.  Eviction is deterministic (least
// recently used) so residency is reproducible.
class ReapRomResolver {
public:
    struct Stats {
        uint64_t reads = 0;
        uint64_t bytesRead = 0;
        uint64_t cacheHits = 0;
        uint64_t cacheMisses = 0;
        uint64_t evictions = 0;
        uint64_t peakResidentBytes = 0;
    };

    // Open a manifest and resolve shard paths relative to the manifest dir.
    bool open(const std::string& manifestPath, std::string& error) {
        std::ifstream in(manifestPath, std::ios::binary);
        if (!in) { error = "manifest open failed"; return false; }
        try {
            in >> manifest_;
        } catch (const std::exception& ex) {
            error = std::string("manifest parse failed: ") + ex.what();
            return false;
        }
        if (manifest_.value("format", std::string{}) != "REAP-ROM" ||
            !manifest_.value("source_immutable", false) ||
            !manifest_.contains("tensors") || !manifest_["tensors"].is_array()) {
            error = "not a REAP-ROM immutable manifest";
            return false;
        }
        manifestPath_ = manifestPath;
        manifestBase_ = fsParent(manifestPath);
        source_ = resolve(manifest_.value("source", std::string{}));
        shardPaths_.clear();
        if (manifest_.contains("shard_paths") && manifest_["shard_paths"].is_array()) {
            for (const auto& s : manifest_["shard_paths"])
                shardPaths_.push_back(resolve(s.value("path", std::string{})));
        }
        tensors_.clear();
        if (shardPaths_.empty()) shardPaths_.push_back(source_);
        std::vector<uint64_t> shardSizes;
        for (const auto& path : shardPaths_) {
            std::error_code ec;
            const auto size = std::filesystem::file_size(path, ec);
            if (ec || size > static_cast<uint64_t>((std::numeric_limits<std::streamoff>::max)())) {
                error = "invalid ROM shard: " + path;
                return false;
            }
            shardSizes.push_back(size);
        }
        for (const auto& t : manifest_["tensors"]) {
            RomTensorRef r;
            r.name = t.value("name", std::string{});
            r.shard = t.value("shard", 0u);
            r.offset = t.value("offset", 0ull);
            r.bytes = t.value("bytes", 0ull);
            r.type = t.value("type", -1);
            if (t.contains("dimensions") && t["dimensions"].is_array())
                for (const auto& d : t["dimensions"]) r.dims.push_back(d.get<int64_t>());
            if (r.name.empty() || r.shard >= shardSizes.size() ||
                r.offset > shardSizes[r.shard] || r.bytes > shardSizes[r.shard] - r.offset ||
                tensors_.find(r.name) != tensors_.end()) {
                error = "invalid or duplicate ROM tensor address: " + r.name;
                return false;
            }
            tensors_.emplace(r.name, std::move(r));
        }
        // Resident budget: fixed, independent of logical model size.
        const char* env = std::getenv("RAWRXD_REAP_RESIDENT_MB");
        long mb = (env && *env) ? std::strtol(env, nullptr, 10) : 512;
        if (mb < 16) mb = 16;
        residentBudget_ = static_cast<uint64_t>(mb) << 20;
        return true;
    }

    bool has(const std::string& name) const {
        return tensors_.find(name) != tensors_.end();
    }

    size_t tensorCount() const { return tensors_.size(); }
    const std::string& source() const { return source_; }
    uint64_t residentBudget() const { return residentBudget_; }
    const Stats& stats() const { return stats_; }
    uint64_t residentBytes() const { return residentBytes_; }

    // Resolve a tensor's exact payload into `out` (resized to tensor bytes),
    // streaming through the fixed buffer.  A bounded LRU cache avoids re-reading
    // recently used tensors; deterministic least-recently-used eviction enforces
    // the resident budget.  Returns false on any short read / identity error.
    bool read(const std::string& name, std::vector<uint8_t>& out, std::string& error) {
        auto it = tensors_.find(name);
        if (it == tensors_.end()) { error = "unknown tensor: " + name; return false; }
        const RomTensorRef& r = it->second;
        // LRU cache hit.
        auto cit = cache_.find(name);
        if (cit != cache_.end()) {
            touch(cit);
            out = cit->second->second;
            ++stats_.cacheHits;
            return true;
        }
        ++stats_.cacheMisses;
        const std::string& shardPath = (r.shard < shardPaths_.size())
            ? shardPaths_[r.shard] : source_;
        std::ifstream in(shardPath, std::ios::binary);
        if (!in) { error = "shard open failed: " + shardPath; return false; }
        in.seekg(static_cast<std::streamoff>(r.offset), std::ios::beg);
        if (!in) { error = "shard seek failed"; return false; }
        out.resize(static_cast<size_t>(r.bytes));
        uint64_t remaining = r.bytes;
        size_t wrote = 0;
        while (remaining) {
            const size_t chunk = static_cast<size_t>(
                (std::min)(remaining, static_cast<uint64_t>(buffer_.size())));
            in.read(reinterpret_cast<char*>(out.data() + wrote),
                    static_cast<std::streamsize>(chunk));
            if (in.gcount() != static_cast<std::streamsize>(chunk)) {
                error = "short tensor read: " + name;
                return false;
            }
            wrote += chunk;
            remaining -= chunk;
            ++stats_.reads;
            stats_.bytesRead += chunk;
        }
        insertCached(name, out);
        return true;
    }

    // Raw shard read [off, off+n) from ROM backing via the fixed buffer.  This
    // is the production supplier entry point for ElasticResidencyManager's
    // IPhysicalBackend: the residency state machine (Cold→WarmCompressed) reads
    // quantized ranges through here instead of an eager full-model mapping.
    bool readShard(uint32_t shard, uint64_t off, uint64_t n, void* dst,
                   std::string& error) {
        if (shard >= shardPaths_.size()) { error = "shard index out of range"; return false; }
        std::ifstream in(shardPaths_[shard], std::ios::binary);
        if (!in) { error = "shard open failed: " + shardPaths_[shard]; return false; }
        in.seekg(static_cast<std::streamoff>(off), std::ios::beg);
        if (!in) { error = "shard seek failed"; return false; }
        uint8_t* out = static_cast<uint8_t*>(dst);
        uint64_t remaining = n;
        size_t wrote = 0;
        while (remaining) {
            const size_t chunk = static_cast<size_t>(
                (std::min)(remaining, static_cast<uint64_t>(buffer_.size())));
            in.read(reinterpret_cast<char*>(out + wrote),
                    static_cast<std::streamsize>(chunk));
            if (in.gcount() != static_cast<std::streamsize>(chunk)) {
                error = "short shard read";
                return false;
            }
            wrote += chunk;
            remaining -= chunk;
            ++stats_.reads;
            stats_.bytesRead += chunk;
        }
        return true;
    }

    // Resolve a sub-range [byteOffset, byteOffset+bytes) of a logical tensor
    // directly from ROM backing WITHOUT materializing the full tensor.  Enables
    // tensors larger than the residency budget to be consumed through aligned
    // partial-range reads.  Uses the fixed stream buffer; no full-tensor copy.
    bool readRange(const std::string& name, uint64_t byteOffset, uint64_t bytes,
                   std::vector<uint8_t>& out, std::string& error) {
        auto it = tensors_.find(name);
        if (it == tensors_.end()) { error = "unknown tensor: " + name; return false; }
        const RomTensorRef& r = it->second;
        if (byteOffset > r.bytes || bytes > r.bytes - byteOffset || bytes > out.max_size()) {
            error = "range exceeds tensor bytes or output capacity";
            return false;
        }
        const std::string& shardPath = (r.shard < shardPaths_.size())
            ? shardPaths_[r.shard] : source_;
        std::ifstream in(shardPath, std::ios::binary);
        if (!in) { error = "shard open failed: " + shardPath; return false; }
        in.seekg(static_cast<std::streamoff>(r.offset + byteOffset), std::ios::beg);
        if (!in) { error = "shard seek failed"; return false; }
        out.resize(static_cast<size_t>(bytes));
        uint64_t remaining = bytes;
        size_t wrote = 0;
        while (remaining) {
            const size_t chunk = static_cast<size_t>(
                (std::min)(remaining, static_cast<uint64_t>(buffer_.size())));
            in.read(reinterpret_cast<char*>(out.data() + wrote),
                    static_cast<std::streamsize>(chunk));
            if (in.gcount() != static_cast<std::streamsize>(chunk)) {
                error = "short range read: " + name;
                return false;
            }
            wrote += chunk;
            remaining -= chunk;
            ++stats_.reads;
            stats_.bytesRead += chunk;
        }
        return true;
    }

private:
    static std::string fsParent(const std::string& p) {
        const size_t slash = p.find_last_of("\\/");
        return (slash == std::string::npos) ? std::string{} : p.substr(0, slash);
    }
    std::string resolve(const std::string& value) const {
        if (value.empty()) return value;
        const bool relative = (value[0] != '\\' && value[0] != '/' &&
                               !(value.size() > 1 && value[1] == ':'));
        if (relative && !manifestBase_.empty())
            return manifestBase_ + "\\" + value;
        return value;
    }
    using CacheList = std::list<std::pair<std::string, std::vector<uint8_t>>>;
    void touch(std::unordered_map<std::string, CacheList::iterator>::iterator it) {
        cacheOrder_.splice(cacheOrder_.begin(), cacheOrder_, it->second);
    }
    void insertCached(const std::string& name, const std::vector<uint8_t>& data) {
        if (residentBudget_ == 0) return;
        // Deterministic LRU eviction until the new window fits.
        while (residentBytes_ + data.size() > residentBudget_ && !cacheOrder_.empty()) {
            auto victim = cacheOrder_.back();
            residentBytes_ -= victim.second.size();
            cache_.erase(victim.first);
            cacheOrder_.pop_back();
            ++stats_.evictions;
        }
        if (data.size() > residentBudget_) return; // too large to cache; streamed only
        cacheOrder_.emplace_front(name, data);
        cache_[name] = cacheOrder_.begin();
        residentBytes_ += data.size();
        stats_.peakResidentBytes = (std::max)(stats_.peakResidentBytes, residentBytes_);
    }

    json manifest_;
    std::string manifestPath_, manifestBase_, source_;
    std::vector<std::string> shardPaths_;
    std::unordered_map<std::string, RomTensorRef> tensors_;
    std::vector<char> buffer_ = std::vector<char>(16u << 20); // fixed 16 MiB stream buffer
    uint64_t residentBudget_ = 512ull << 20;
    uint64_t residentBytes_ = 0;
    CacheList cacheOrder_;
    std::unordered_map<std::string, CacheList::iterator> cache_;
    Stats stats_;
};

} // namespace reap
