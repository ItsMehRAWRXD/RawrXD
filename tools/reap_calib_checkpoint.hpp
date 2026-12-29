// reap_calib_checkpoint.hpp — REAP R17: versioned, integrity-checked, resumable
// calibration checkpoint with atomic publish and explicit rejection.
//
// CPU-only, header-only, no external deps. This is a persistence PRIMITIVE for
// the calibration state owner (R17-14 integration is the owner's job); it does
// NOT become a duplicate calibration state owner and does not touch the active
// Kimi calibration. Covers R17-02..R17-09, R17-13.
#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <filesystem>

namespace reap_calib {

struct Checkpoint {
    uint32_t version = 1;
    std::string model_id;                 // original model identity
    std::vector<std::string> shard_hashes; // per-shard SHA-256
    std::string config_id;                // calibration configuration identity
    std::string dataset_id;               // dataset identity
    uint64_t cursor = 0;                  // samples processed (progress)
    std::vector<float> expert_stats;      // accumulated importance/scoring
    uint64_t rng_state = 0;               // deterministic RNG state
};

// FNV-1a 64 over a byte range (integrity; not cryptographic).
inline uint64_t fnv1a(const uint8_t* p, size_t n) {
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 1099511628211ull; }
    return h;
}
inline void put_u32(std::vector<uint8_t>& b, uint32_t v) { auto* q=(uint8_t*)&v; b.insert(b.end(),q,q+4); }
inline void put_u64(std::vector<uint8_t>& b, uint64_t v) { auto* q=(uint8_t*)&v; b.insert(b.end(),q,q+8); }
inline void put_str(std::vector<uint8_t>& b, const std::string& s) { put_u64(b,s.size()); b.insert(b.end(),s.begin(),s.end()); }
inline void put_f32(std::vector<uint8_t>& b, float f) { auto* q=(uint8_t*)&f; b.insert(b.end(),q,q+4); }

inline std::vector<uint8_t> serialize(const Checkpoint& c) {
    std::vector<uint8_t> b;
    put_u32(b, c.version);
    put_str(b, c.model_id);
    put_u64(b, c.shard_hashes.size());
    for (auto& s : c.shard_hashes) put_str(b, s);
    put_str(b, c.config_id); put_str(b, c.dataset_id);
    put_u64(b, c.cursor);
    put_u64(b, c.expert_stats.size());
    for (float f : c.expert_stats) put_f32(b, f);
    put_u64(b, c.rng_state);
    return b;  // caller appends/compares hash externally
}

struct LoadResult {
    bool ok = false;
    std::string error;
    Checkpoint cp;
};

// Verify integrity + version, then deserialize. Rejects corrupted/incompatible.
inline LoadResult deserialize(const std::vector<uint8_t>& bytes,
                              const std::string& expect_model,
                              const std::string& expect_config) {
    LoadResult r;
    if (bytes.size() < 8) { r.error = "truncated"; return r; }
    const uint64_t want = fnv1a(bytes.data(), bytes.size() - 8);
    uint64_t got = 0; std::memcpy(&got, bytes.data() + bytes.size() - 8, 8);
    if (want != got) { r.error = "integrity check failed (corrupted)"; return r; }
    size_t i = 0;
    auto rd32 = [&](uint32_t& v)->bool { if(i+4>bytes.size()-8)return false; std::memcpy(&v,bytes.data()+i,4); i+=4; return true; };
    auto rd64 = [&](uint64_t& v)->bool { if(i+8>bytes.size()-8)return false; std::memcpy(&v,bytes.data()+i,8); i+=8; return true; };
    auto rdstr = [&](std::string& s)->bool { uint64_t n; if(!rd64(n))return false; if(n>(1ull<<20)||i+n>bytes.size()-8)return false; s.assign((const char*)bytes.data()+i,(size_t)n); i+=(size_t)n; return true; };
    Checkpoint c;
    if(!rd32(c.version)) { r.error="truncated version"; return r; }
    if(c.version!=1) { r.error="unsupported version"; return r; }
    if(!rdstr(c.model_id)) { r.error="truncated model_id"; return r; }
    uint64_t nh; if(!rd64(nh)||nh>(1ull<<16)) { r.error="bad shard count"; return r; }
    for(uint64_t k=0;k<nh;++k){ std::string s; if(!rdstr(s)){r.error="truncated shard";return r;} c.shard_hashes.push_back(s); }
    if(!rdstr(c.config_id)||!rdstr(c.dataset_id)) { r.error="truncated ids"; return r; }
    if(!rd64(c.cursor)) { r.error="truncated cursor"; return r; }
    uint64_t ns; if(!rd64(ns)||ns>(1ull<<26)) { r.error="bad stats count"; return r; }
    for(uint64_t k=0;k<ns;++k){ float f; if(i+4>bytes.size()-8){r.error="truncated stats";return r;} std::memcpy(&f,bytes.data()+i,4); i+=4; c.expert_stats.push_back(f); }
    if(!rd64(c.rng_state)) { r.error="truncated rng"; return r; }
    if(!expect_model.empty() && c.model_id!=expect_model) { r.error="incompatible model identity"; return r; }
    if(!expect_config.empty() && c.config_id!=expect_config) { r.error="incompatible calibration config"; return r; }
    r.ok = true; r.cp = std::move(c); return r;
}

// Atomic publish: serialize + hash, write temp, rename. Returns false on failure.
inline bool publish(const std::string& path, const Checkpoint& c) {
    std::vector<uint8_t> b = serialize(c);
    uint64_t h = fnv1a(b.data(), b.size());
    b.insert(b.end(), (uint8_t*)&h, (uint8_t*)&h + 8);
    std::filesystem::path p(path);
    const auto pp = p.parent_path();
    if (!pp.empty()) std::filesystem::create_directories(pp);
    const auto tmp = p.string() + ".partial";
    { std::ofstream o(tmp, std::ios::binary|std::ios::trunc);
      if(!o) return false;
      o.write((const char*)b.data(), (std::streamsize)b.size());
      if(!o) return false; }
    std::filesystem::rename(tmp, p);
    return true;
}

} // namespace reap_calib