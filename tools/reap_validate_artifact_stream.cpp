// ============================================================================
// reap_validate_artifact_stream.cpp — bounded-memory independent GGUF validator.
//
// Uses reap_gguf_independent_reader.hpp (NO GGUFLoader) for structural parsing,
// reading only the header region (never the tensor payloads). Verifies every
// output tensor's dimensions, encoding, offset, alignment and file bounds, and
// that the retained-expert geometry is consistent (24 experts/layer).
//
// Usage: reap_validate_artifact_stream <file.gguf> [--experts N]
// ============================================================================
#include "reap_gguf_independent_reader.hpp"
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>
#include <fstream>
#include <filesystem>

namespace fs = std::filesystem;

static uint64_t alignUp(uint64_t v, uint64_t a) {
    if (!a) return v;
    uint64_t r = v % a;
    return r ? v + (a - r) : v;
}

// ggml type geometry (elems, bytes) — authoritative, matches QuantTypeTable.
static bool typeGeom(uint32_t t, uint32_t& be, uint32_t& bb) {
    switch (t) {
        case 0: be=1; bb=4; return true;   case 1: be=1; bb=2; return true;
        case 2: be=32; bb=18; return true; case 3: be=32; bb=20; return true;
        case 6: be=32; bb=22; return true; case 7: be=32; bb=24; return true;
        case 8: be=32; bb=34; return true; case 9: be=32; bb=36; return true;
        case 10: be=256; bb=84; return true; case 11: be=256; bb=110; return true;
        case 12: be=256; bb=144; return true; case 13: be=256; bb=176; return true;
        case 14: be=256; bb=210; return true; case 15: be=256; bb=292; return true;
        case 16: be=256; bb=66; return true; case 17: be=256; bb=74; return true;
        case 18: be=256; bb=98; return true; case 19: be=256; bb=50; return true;
        case 20: be=32; bb=18; return true; case 21: be=256; bb=110; return true;
        case 22: be=256; bb=82; return true; case 23: be=256; bb=136; return true;
        case 24: be=1; bb=1; return true;  case 25: be=1; bb=2; return true;
        case 26: be=1; bb=4; return true;  case 27: be=1; bb=8; return true;
        case 28: be=1; bb=8; return true;  case 29: be=256; bb=56; return true;
        case 30: be=1; bb=2; return true;  case 34: be=256; bb=54; return true;
        case 35: be=256; bb=66; return true; case 39: be=32; bb=17; return true;
        case 40: be=64; bb=36; return true;
        default: return false;
    }
}

static bool isProj(const std::string& n, const char* p) {
    return n.find(".ffn_" + std::string(p) + "_exps.weight") != std::string::npos;
}
static bool isExpBias(const std::string& n) {
    return n.find(".ffn_") != std::string::npos && n.find("_exps.bias") != std::string::npos;
}
static bool isRouterW(const std::string& n) { return n.find(".ffn_gate_inp.weight") != std::string::npos; }
static bool isRouterB(const std::string& n) { return n.find(".ffn_gate_inp.bias") != std::string::npos; }

int main(int argc, char** argv) {
    if (argc < 2) { std::fprintf(stderr, "usage: reap_validate_artifact_stream <file.gguf> [--experts N]\n"); return 2; }
    std::string path = argv[1];
    uint32_t expectExperts = 24;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i]; if (a == "--experts" && i + 1 < argc) expectExperts = static_cast<uint32_t>(std::stoul(argv[++i])); }

    std::error_code ec;
    const uint64_t fileSize = fs::file_size(path, ec);
    if (ec) { std::printf("FAIL: cannot stat file\n"); return 1; }

    std::ifstream in(path, std::ios::binary);
    if (!in) { std::printf("FAIL: cannot open\n"); return 1; }

    // Grow a bounded header buffer until the independent parser succeeds.
    std::vector<uint8_t> buf;
    reap_gguf::Header h;
    bool parsed = false;
    for (size_t sz = (1u << 20); sz <= (64u << 20); sz <<= 1) {
        buf.resize(sz);
        in.clear();
        in.seekg(0, std::ios::beg);
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(sz));
        const size_t got = static_cast<size_t>(in.gcount());
        h = reap_gguf::parse(buf.data(), got);
        if (h.ok) { parsed = true; break; }
        if (got != sz) break;
    }
    if (!parsed) { std::printf("FAIL: independent header parse: %s\n", h.error.c_str()); return 1; }

    // Walk the same buffer to find headerEnd + alignment (independent of GGUFLoader).
    uint64_t alignment = 32;
    size_t pos = 0;
    auto need = [&](size_t k) { return pos + k <= buf.size(); };
    pos = 24; // magic+version+tensor_count+metadata_count
    // Re-read counts from the header to walk metadata.
    uint64_t metaCount = 0;
    std::memcpy(&metaCount, buf.data() + 16, 8);
    for (uint64_t i = 0; i < metaCount; ++i) {
        uint64_t klen = 0; std::memcpy(&klen, buf.data() + pos, 8); pos += 8;
        std::string key(reinterpret_cast<char*>(buf.data() + pos), static_cast<size_t>(klen)); pos += static_cast<size_t>(klen);
        uint32_t vt = 0; std::memcpy(&vt, buf.data() + pos, 4); pos += 4;
        // skip value
        auto skipVal = [&](uint32_t type) -> bool {
            uint64_t esz;
            switch (type) {
                case 0: case 1: case 7: esz = 1; break;
                case 2: case 3: esz = 2; break;
                case 4: case 5: case 6: esz = 4; break;
                case 10: case 11: case 12: esz = 8; break;
                case 8: { uint64_t l; std::memcpy(&l, buf.data() + pos, 8); pos += 8; pos += static_cast<size_t>(l); return true; }
                case 9: {
                    uint32_t et; uint64_t cnt;
                    std::memcpy(&et, buf.data() + pos, 4); pos += 4;
                    std::memcpy(&cnt, buf.data() + pos, 8); pos += 8;
                    if (et == 8) { for (uint64_t k = 0; k < cnt; ++k) { uint64_t l; std::memcpy(&l, buf.data() + pos, 8); pos += 8; pos += static_cast<size_t>(l); } return true; }
                    uint64_t e2; switch (et) { case 0: case 1: case 7: e2=1; break; case 2: case 3: e2=2; break; case 4: case 5: case 6: e2=4; break; default: e2=8; }
                    pos += cnt * e2; return true;
                }
                default: return false;
            }
            pos += static_cast<size_t>(esz);
            return true;
        };
        if (key == "general.alignment" && vt == 4) { uint32_t a; std::memcpy(&a, buf.data() + pos, 4); alignment = a; }
        if (!skipVal(vt)) { std::printf("FAIL: metadata walk\n"); return 1; }
    }
    for (uint64_t i = 0; i < h.tensor_count; ++i) {
        uint64_t nlen = 0; std::memcpy(&nlen, buf.data() + pos, 8); pos += 8;
        pos += static_cast<size_t>(nlen);
        uint32_t nd = 0; std::memcpy(&nd, buf.data() + pos, 4); pos += 4;
        pos += static_cast<size_t>(nd) * 8;
        pos += 4 + 8; // type + offset
    }
    const uint64_t headerEnd = pos;
    const uint64_t dataStart = alignUp(headerEnd, alignment);

    // Validate every tensor.
    struct R { uint64_t off, end; std::string name; };
    std::vector<R> ranges;
    ranges.reserve(h.tensors.size());
    uint32_t badGeom = 0, badAlign = 0, badBounds = 0, badExpert = 0;
    uint32_t expertWeightTensors = 0, expertBiasTensors = 0, routerWeightTensors = 0, routerBiasTensors = 0;
    uint64_t maxEnd = 0;
    for (const auto& t : h.tensors) {
        uint32_t be = 0, bb = 0;
        if (!typeGeom(t.type, be, bb)) { ++badGeom; continue; }
        uint64_t elems = 1;
        for (uint64_t d : t.dims) elems *= d;
        uint64_t bytes = ((elems + be - 1) / be) * bb;
        if (t.offset % alignment != 0) ++badAlign;
        uint64_t end = t.offset + bytes;
        if (dataStart + end > fileSize) ++badBounds;
        if (end > maxEnd) maxEnd = end;
        ranges.push_back({t.offset, end, t.name});
        const bool ew = isProj(t.name, "gate") || isProj(t.name, "up") || isProj(t.name, "down");
        const bool eb = isExpBias(t.name);
        const bool rw = isRouterW(t.name);
        const bool rb = isRouterB(t.name);
        if (ew) { ++expertWeightTensors; if (t.dims.empty() || t.dims.back() != expectExperts) ++badExpert; }
        if (eb) { ++expertBiasTensors; if (t.dims.empty() || t.dims.back() != expectExperts) ++badExpert; }
        if (rw) { ++routerWeightTensors; if (t.dims.empty() || t.dims.back() != expectExperts) ++badExpert; }
        if (rb) { ++routerBiasTensors; if (t.dims.size() != 1 || t.dims[0] != expectExperts) ++badExpert; }
    }
    // Overlap check.
    std::sort(ranges.begin(), ranges.end(), [](const R& a, const R& b) { return a.off < b.off; });
    uint64_t prevEnd = 0; uint32_t overlaps = 0;
    for (const auto& r : ranges) { if (r.off < prevEnd) ++overlaps; if (r.end > prevEnd) prevEnd = r.end; }

    const uint32_t moeLayers = expertWeightTensors / 3;
    std::printf("INDEPENDENT_VALIDATION version=%u tensors=%zu alignment=%llu dataStart=%llu fileSize=%llu\n",
                h.version, h.tensors.size(), (unsigned long long)alignment, (unsigned long long)dataStart, (unsigned long long)fileSize);
    std::printf("expert_weight_tensors=%u expert_bias_tensors=%u router_weight_tensors=%u router_bias_tensors=%u moe_layers=%u\n",
                expertWeightTensors, expertBiasTensors, routerWeightTensors, routerBiasTensors, moeLayers);
    std::printf("bad_geometry=%u bad_alignment=%u bad_bounds=%u overlaps=%u bad_expert_dim=%u\n",
                badGeom, badAlign, badBounds, overlaps, badExpert);
    const bool pass = (badGeom == 0 && badAlign == 0 && badBounds == 0 && overlaps == 0 && badExpert == 0 &&
                       expertWeightTensors == moeLayers * 3 && expertBiasTensors == moeLayers * 3 &&
                       routerWeightTensors == moeLayers && routerBiasTensors == moeLayers && moeLayers > 0);
    std::printf("RESULT=%s\n", pass ? "PASS" : "FAIL");
    return pass ? 0 : 1;
}