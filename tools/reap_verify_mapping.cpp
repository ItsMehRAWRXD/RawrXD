// ============================================================================
// reap_verify_mapping.cpp — verify retained-expert DATA mapping (not just dims).
//
// For every expert-indexed tensor (ffn_{gate,up,down}_exps.weight/.bias,
// ffn_gate_inp.weight/.bias) and every layer, checks that output expert slice j
// is byte-for-byte identical to the SOURCE slice of the manifest-selected expert
// at position j. Bounded memory (one slice at a time). No GGUFLoader.
//
// Usage: reap_verify_mapping <source.gguf> <output.gguf> <manifest.json>
//                           [--experts N]
// ============================================================================
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <fstream>
#include <filesystem>
#include <nlohmann/json.hpp>

namespace fs = std::filesystem;
using json = nlohmann::json;

struct TDesc { std::vector<uint64_t> dims; uint32_t type = 0; uint64_t offset = 0; uint64_t bytes = 0; };

static uint64_t alignUp(uint64_t v, uint64_t a) { if (!a) return v; uint64_t r = v % a; return r ? v + (a - r) : v; }
static bool readExact(std::ifstream& in, void* d, size_t n) { if (!n) return true; in.read(reinterpret_cast<char*>(d), (std::streamsize)n); return in.good(); }
static bool readU32(std::ifstream& in, uint32_t& v) { return readExact(in, &v, 4); }
static bool readU64(std::ifstream& in, uint64_t& v) { return readExact(in, &v, 8); }
static bool skipB(std::ifstream& in, uint64_t n) { if (!n) return true; in.seekg((std::streamoff)n, std::ios::cur); return in.good(); }
static uint64_t scalarSz(uint32_t t) { switch (t) { case 0: case 1: case 7: return 1; case 2: case 3: return 2; case 4: case 5: case 6: return 4; case 10: case 11: case 12: return 8; default: return 0; } }
static bool skipVal(std::ifstream& in, uint32_t type) {
    uint64_t s = scalarSz(type); if (s) return skipB(in, s);
    if (type == 8) { uint64_t l; if (!readU64(in, l)) return false; return skipB(in, l); }
    if (type == 9) { uint32_t et; uint64_t c; if (!readU32(in, et) || !readU64(in, c)) return false;
        if (et == 8) { for (uint64_t i = 0; i < c; ++i) { uint64_t l; if (!readU64(in, l) || !skipB(in, l)) return false; } return true; }
        uint64_t e = scalarSz(et); if (!e) e = 4; return skipB(in, c * e); }
    return false;
}
static bool typeGeom(uint32_t t, uint32_t& be, uint32_t& bb) {
    switch (t) {
        case 0: be=1;bb=4;return true; case 1: be=1;bb=2;return true; case 2: be=32;bb=18;return true;
        case 3: be=32;bb=20;return true; case 6: be=32;bb=22;return true; case 7: be=32;bb=24;return true;
        case 8: be=32;bb=34;return true; case 9: be=32;bb=36;return true; case 10: be=256;bb=84;return true;
        case 11: be=256;bb=110;return true; case 12: be=256;bb=144;return true; case 13: be=256;bb=176;return true;
        case 14: be=256;bb=210;return true; case 15: be=256;bb=292;return true; case 20: be=32;bb=18;return true;
        case 24: be=1;bb=1;return true; case 25: be=1;bb=2;return true; case 26: be=1;bb=4;return true;
        case 27: be=1;bb=8;return true; case 28: be=1;bb=8;return true; case 30: be=1;bb=2;return true;
        case 39: be=32;bb=17;return true; case 40: be=64;bb=36;return true; default: return false;
    }
}

struct Model {
    std::map<std::string, TDesc> t;
    uint64_t dataStart = 0;
    bool load(const std::string& path) {
        std::ifstream in(path, std::ios::binary);
        if (!in) return false;
        uint32_t magic, ver; uint64_t tc, mc;
        if (!readU32(in, magic) || !readU32(in, ver) || !readU64(in, tc) || !readU64(in, mc) || magic != 0x46554747u) return false;
        uint64_t align = 32;
        for (uint64_t i = 0; i < mc; ++i) {
            uint64_t kl; if (!readU64(in, kl)) return false; std::string k(kl, '\0');
            if (!readExact(in, k.data(), k.size())) return false; uint32_t vt; if (!readU32(in, vt)) return false;
            if (k == "general.alignment" && vt == 4) { uint32_t a; if (!readExact(in, &a, 4)) return false; align = a; }
            else if (!skipVal(in, vt)) return false;
        }
        for (uint64_t i = 0; i < tc; ++i) {
            uint64_t nl; if (!readU64(in, nl)) return false; std::string name(nl, '\0');
            if (!readExact(in, name.data(), name.size())) return false; uint32_t nd; if (!readU32(in, nd)) return false;
            TDesc d; d.dims.resize(nd); for (auto& x : d.dims) if (!readU64(in, x)) return false;
            if (!readU32(in, d.type) || !readU64(in, d.offset)) return false;
            uint32_t be, bb; if (!typeGeom(d.type, be, bb)) return false;
            uint64_t el = 1; for (auto x : d.dims) el *= x; d.bytes = ((el + be - 1) / be) * bb;
            t[name] = std::move(d);
        }
        dataStart = alignUp((uint64_t)in.tellg(), align);
        return true;
    }
};

static bool isProj(const std::string& n, const char* p) { return n.find(".ffn_" + std::string(p) + "_exps.weight") != std::string::npos; }
static bool isExpBias(const std::string& n) { return n.find(".ffn_") != std::string::npos && n.find("_exps.bias") != std::string::npos; }
static bool isRouterW(const std::string& n) { return n.find(".ffn_gate_inp.weight") != std::string::npos; }
static bool isRouterB(const std::string& n) { return n.find(".ffn_gate_inp.bias") != std::string::npos; }

int main(int argc, char** argv) {
    if (argc < 4) { std::fprintf(stderr, "usage: reap_verify_mapping <src> <out> <manifest> [--experts N]\n"); return 2; }
    std::string src = argv[1], out = argv[2], man = argv[3];
    uint32_t keep = 24;
    for (int i = 4; i < argc; ++i) { std::string a = argv[i]; if (a == "--experts" && i + 1 < argc) keep = (uint32_t)std::stoul(argv[++i]); }

    json doc;
    try { std::ifstream mi(man, std::ios::binary); mi >> doc; }
    catch (const std::exception& e) { std::fprintf(stderr, "manifest parse failed: %s\n", e.what()); return 1; }
    std::map<uint32_t, std::vector<uint32_t>> sel;
    for (const auto& L : doc.at("layers")) {
        uint32_t id = L.at("layer").get<uint32_t>();
        std::vector<uint32_t> v;
        for (const auto& e : L.at("selected")) v.push_back(e.at("expert").get<uint32_t>());
        if ((keep && v.size() != keep) || v.empty()) { std::fprintf(stderr, "layer %u bad selection size %zu\n", id, v.size()); return 1; }
        sel[id] = std::move(v);
    }

    Model sm, om;
    if (!sm.load(src)) { std::fprintf(stderr, "source load failed\n"); return 1; }
    if (!om.load(out)) { std::fprintf(stderr, "output load failed\n"); return 1; }

    std::ifstream si(src, std::ios::binary), oi(out, std::ios::binary);
    std::vector<uint8_t> sb, ob;
    uint64_t compared = 0, mismatches = 0, checkedTensors = 0;
    uint64_t totalBytes = 0;
    for (const auto& kv : sm.t) {
        const std::string& name = kv.first;
        const bool expert = isProj(name, "gate") || isProj(name, "up") || isProj(name, "down") || isExpBias(name) || isRouterW(name) || isRouterB(name);
        if (!expert) continue;
        auto oit = om.t.find(name);
        if (oit == om.t.end()) { std::fprintf(stderr, "missing output tensor: %s\n", name.c_str()); return 1; }
        const TDesc& s = kv.second; const TDesc& o = oit->second;
        if (s.dims.empty() || o.dims.empty() || s.dims.back() != o.dims.back() * 0 + s.dims.back()) { /* noop */ }
        // layer id
        size_t p = name.find("blk."); uint32_t L = 0;
        if (p != std::string::npos) { p += 4; while (p < name.size() && name[p] >= '0' && name[p] <= '9') { L = L * 10 + (name[p] - '0'); p++; } }
        auto sit = sel.find(L);
        if (sit == sel.end()) { std::fprintf(stderr, "no selection for layer %u (%s)\n", L, name.c_str()); return 1; }
        const uint64_t sStride = s.bytes / s.dims.back();
        const uint64_t oStride = o.bytes / o.dims.back();
        if (sStride != oStride) { std::fprintf(stderr, "stride mismatch %s: %llu vs %llu\n", name.c_str(), (unsigned long long)sStride, (unsigned long long)oStride); return 1; }
        if (o.dims.back() != keep) { std::fprintf(stderr, "output expert dim %llu != %u for %s\n", (unsigned long long)o.dims.back(), keep, name.c_str()); return 1; }
        if (sb.size() < sStride) { sb.resize((size_t)sStride); ob.resize((size_t)sStride); }
        for (uint32_t j = 0; j < keep; ++j) {
            uint32_t e = sit->second[j];
            uint64_t so = sm.dataStart + s.offset + (uint64_t)e * sStride;
            uint64_t oo = om.dataStart + o.offset + (uint64_t)j * oStride;
            si.clear(); si.seekg((std::streamoff)so, std::ios::beg);
            oi.clear(); oi.seekg((std::streamoff)oo, std::ios::beg);
            if (!readExact(si, sb.data(), (size_t)sStride) || !readExact(oi, ob.data(), (size_t)oStride)) { std::fprintf(stderr, "read failed %s j=%u\n", name.c_str(), j); return 1; }
            ++compared;
            if (std::memcmp(sb.data(), ob.data(), (size_t)sStride) != 0) {
                ++mismatches;
                if (mismatches <= 8) std::fprintf(stderr, "MISMATCH %s layer=%u out_j=%u src_expert=%u\n", name.c_str(), L, j, e);
            }
            totalBytes += sStride;
        }
        ++checkedTensors;
    }

    std::printf("MAPPING_CHECK tensors=%llu slices_compared=%llu bytes_compared=%llu mismatches=%llu\n",
                (unsigned long long)checkedTensors, (unsigned long long)compared, (unsigned long long)totalBytes, (unsigned long long)mismatches);
    std::printf("RESULT=%s\n", (mismatches == 0 && compared > 0) ? "PASS" : "FAIL");
    return (mismatches == 0 && compared > 0) ? 0 : 1;
}