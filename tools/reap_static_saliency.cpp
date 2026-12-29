// ============================================================================
// reap_static_saliency.cpp — REAP P0 static (weight-only) expert saliency.
//
// Computes genuine per-expert weight saliency by streaming the GGUF tensor
// payloads (bounded memory: one expert slice at a time) and decoding MXFP4
// (ggml type 39) blocks exactly. NO inference, NO calibration, NO payloads
// retained. Emits an EXPERIMENTAL selection manifest consumed by the
// production writer (Deep2::transformMoEGGUF) via experimental_offline=true.
//
// This is explicitly experimental static saliency. It is NOT calibration-derived
// authorization and must not be represented as such.
//
// Usage:
//   reap_static_saliency <model.gguf> <out-manifest.json> [--experts N]
//                        [--target-bytes N]
// ============================================================================
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <fstream>
#include <limits>

namespace {

struct TensorDesc {
    std::string name;
    std::vector<uint64_t> dims;
    uint32_t type = 0;
    uint64_t offset = 0;
    uint64_t bytes = 0;
};

struct MetaEntry { std::string key; uint32_t type = 0; };

static uint64_t alignUp(uint64_t v, uint64_t a) {
    if (!a) return v;
    uint64_t r = v % a;
    return r ? v + (a - r) : v;
}

static bool readExact(std::ifstream& in, void* dst, size_t n) {
    if (!n) return true;
    in.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(n));
    return in.good();
}
static bool readU32(std::ifstream& in, uint32_t& v) { return readExact(in, &v, 4); }
static bool readU64(std::ifstream& in, uint64_t& v) { return readExact(in, &v, 8); }

static bool skipBytes(std::ifstream& in, uint64_t n) {
    if (!n) return true;
    in.seekg(static_cast<std::streamoff>(n), std::ios::cur);
    return in.good();
}

static uint64_t scalarSize(uint32_t t) {
    switch (t) {
        case 0: case 1: case 7: return 1;
        case 2: case 3: return 2;
        case 4: case 5: case 6: return 4;
        case 10: case 11: case 12: return 8;
        default: return 0;
    }
}

// Skip one metadata value.
static bool skipValue(std::ifstream& in, uint32_t type) {
    uint64_t s = scalarSize(type);
    if (s) return skipBytes(in, s);
    if (type == 8) { uint64_t len; if (!readU64(in, len)) return false; return skipBytes(in, len); }
    if (type == 9) {
        uint32_t et; uint64_t cnt;
        if (!readU32(in, et) || !readU64(in, cnt)) return false;
        if (et == 8) { for (uint64_t i = 0; i < cnt; ++i) { uint64_t l; if (!readU64(in, l)) return false; if (!skipBytes(in, l)) return false; } return true; }
        uint64_t esz = scalarSize(et); if (!esz) esz = 4;
        return skipBytes(in, cnt * esz);
    }
    return false;
}

// ---- MXFP4 (E2M1 + E8M0 shared exponent) ----
// block: { uint8 e; uint8 qs[16]; } = 17 bytes, 32 elements (nibble low-first).
static const double kFp4Sq[16] = {
    0.0, 0.25, 1.0, 2.25, 4.0, 9.0, 16.0, 36.0,
    0.0, 0.25, 1.0, 2.25, 4.0, 9.0, 16.0, 36.0
};

// Sum of squares of decoded MXFP4 values in [data, data+nbytes).
static double mxfp4SumSq(const uint8_t* data, size_t nbytes) {
    double total = 0.0;
    size_t blocks = nbytes / 17;
    for (size_t b = 0; b < blocks; ++b) {
        const uint8_t* p = data + b * 17;
        uint8_t e = p[0];
        // scale^2 = 2^(2*(e-127)); ldexp handles the full E8M0 range.
        double scale2 = std::ldexp(1.0, 2 * (static_cast<int>(e) - 127));
        double bs = 0.0;
        const uint8_t* q = p + 1;
        for (int i = 0; i < 16; ++i) {
            uint8_t byte = q[i];
            bs += kFp4Sq[byte & 0x0F];
            bs += kFp4Sq[(byte >> 4) & 0x0F];
        }
        total += scale2 * bs;
    }
    return total;
}

static bool isProjection(const std::string& n, const char* part) {
    return n.find(".ffn_" + std::string(part) + "_exps.weight") != std::string::npos;
}
static bool isRouter(const std::string& n) {
    return n.find(".ffn_gate_inp.weight") != std::string::npos;
}
// Minimal JSON string escaper for embedding filesystem paths in the manifest.
static std::string jsonEscape(const std::string& s) {
    std::string r;
    r.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '\\': r += "\\\\"; break;
            case '\"': r += "\\\""; break;
            case '\n': r += "\\n"; break;
            case '\r': r += "\\r"; break;
            case '\t': r += "\\t"; break;
            default: r += c; break;
        }
    }
    return r;
}
static bool layerFromName(const std::string& n, uint32_t& layer) {
    size_t p = n.find("blk.");
    if (p == std::string::npos) return false;
    p += 4;
    uint32_t v = 0; bool any = false;
    while (p < n.size() && n[p] >= '0' && n[p] <= '9') { v = v * 10 + (n[p] - '0'); p++; any = true; }
    if (!any) return false;
    layer = v; return true;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr,
            "usage: reap_static_saliency <model.gguf> <out-manifest.json> [--experts N] [--target-bytes N]\n");
        return 2;
    }
    std::string src = argv[1], out = argv[2];
    uint32_t keep = 24;
    uint64_t targetBytes = 16000000000ULL;
    bool dump = false;
    for (int i = 3; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> std::string { return (i + 1 < argc) ? argv[++i] : std::string(); };
        if (a == "--experts") keep = static_cast<uint32_t>(std::stoul(next()));
        else if (a == "--target-bytes") targetBytes = std::stoull(next());
        else if (a == "--dump") dump = true;
        else { std::fprintf(stderr, "unknown arg: %s\n", a.c_str()); return 2; }
    }
    if (!keep) { std::fprintf(stderr, "--experts must be > 0\n"); return 2; }

    std::ifstream in(src, std::ios::binary);
    if (!in) { std::fprintf(stderr, "open failed: %s\n", src.c_str()); return 1; }

    uint32_t magic = 0, version = 0;
    uint64_t tensorCount = 0, metaCount = 0;
    if (!readU32(in, magic) || !readU32(in, version) || !readU64(in, tensorCount) || !readU64(in, metaCount) ||
        magic != 0x46554747u || (version != 2 && version != 3)) {
        std::fprintf(stderr, "invalid GGUF header\n"); return 1;
    }
    uint64_t alignment = 32;
    std::vector<MetaEntry> meta;
    for (uint64_t i = 0; i < metaCount; ++i) {
        MetaEntry e;
        uint64_t klen = 0;
        if (!readU64(in, klen) || klen > (1ull << 30)) { std::fprintf(stderr, "bad meta key\n"); return 1; }
        e.key.resize(static_cast<size_t>(klen));
        if (!readExact(in, e.key.data(), e.key.size()) || !readU32(in, e.type)) { std::fprintf(stderr, "bad meta\n"); return 1; }
        if (e.key == "general.alignment" && e.type == 4) { uint32_t a; if (!readExact(in, &a, 4)) return 1; alignment = a; }
        else if (!skipValue(in, e.type)) { std::fprintf(stderr, "bad meta value\n"); return 1; }
        meta.push_back(std::move(e));
    }

    std::vector<TensorDesc> tensors;
    tensors.reserve(static_cast<size_t>(tensorCount));
    for (uint64_t i = 0; i < tensorCount; ++i) {
        TensorDesc t;
        uint64_t nlen = 0; uint32_t nd = 0;
        if (!readU64(in, nlen) || nlen > (1ull << 30)) { std::fprintf(stderr, "bad tensor name\n"); return 1; }
        t.name.resize(static_cast<size_t>(nlen));
        if (!readExact(in, t.name.data(), t.name.size()) || !readU32(in, nd) || nd == 0 || nd > 8) { std::fprintf(stderr, "bad tensor desc\n"); return 1; }
        t.dims.resize(nd);
        for (uint64_t& d : t.dims) if (!readU64(in, d) || !d) { std::fprintf(stderr, "bad dims\n"); return 1; }
        if (!readU32(in, t.type) || !readU64(in, t.offset)) { std::fprintf(stderr, "bad tensor tail\n"); return 1; }
        // bytes from geometry
        uint32_t be = 1, bb = 4; bool known = true;
        switch (t.type) {
            case 0: be=1; bb=4; break;  case 1: be=1; bb=2; break;
            case 2: be=32; bb=18; break; case 3: be=32; bb=20; break;
            case 6: be=32; bb=22; break; case 7: be=32; bb=24; break;
            case 8: be=32; bb=34; break; case 9: be=32; bb=36; break;
            case 10: be=256; bb=84; break; case 11: be=256; bb=110; break;
            case 12: be=256; bb=144; break; case 13: be=256; bb=176; break;
            case 14: be=256; bb=210; break; case 15: be=256; bb=292; break;
            case 20: be=32; bb=18; break; case 24: be=1; bb=1; break;
            case 25: be=1; bb=2; break; case 26: be=1; bb=4; break;
            case 27: be=1; bb=8; break; case 28: be=1; bb=8; break;
            case 30: be=1; bb=2; break;
            case 39: be=32; bb=17; break;  // MXFP4
            case 40: be=64; bb=36; break;  // NVFP4
            default: known = false; break;
        }
        if (!known) { std::fprintf(stderr, "unsupported tensor type %u: %s\n", t.type, t.name.c_str()); return 1; }
        uint64_t elems = 1; for (uint64_t d : t.dims) elems *= d;
        t.bytes = ((elems + be - 1) / be) * bb;
        tensors.push_back(std::move(t));
    }
    const uint64_t headerEnd = static_cast<uint64_t>(in.tellg());
    const uint64_t dataStart = alignUp(headerEnd, alignment);
    if (dataStart > static_cast<uint64_t>(std::numeric_limits<std::streamoff>::max())) { std::fprintf(stderr, "data start overflow\n"); return 1; }

    if (dump) {
        for (const auto& t : tensors) {
            std::printf("%s dims=[", t.name.c_str());
            for (size_t i = 0; i < t.dims.size(); ++i) std::printf("%llu%s", (unsigned long long)t.dims[i], i + 1 < t.dims.size() ? "," : "");
            std::printf("] type=%u bytes=%llu offset=%llu\n", t.type, (unsigned long long)t.bytes, (unsigned long long)t.offset);
        }
        std::printf("DUMP_OK tensors=%zu dataStart=%llu\n", tensors.size(), (unsigned long long)dataStart);
        return 0;
    }

    // Discover MoE layers and the expert bank size.
    std::map<uint32_t, uint32_t> layerExperts; // layer -> expert count (from dims.back)
    for (const auto& t : tensors) {
        if (isProjection(t.name, "gate") || isProjection(t.name, "up") || isProjection(t.name, "down")) {
            uint32_t L; if (!layerFromName(t.name, L)) { std::fprintf(stderr, "bad layer name: %s\n", t.name.c_str()); return 1; }
            layerExperts[L] = static_cast<uint32_t>(t.dims.back());
        }
    }
    if (layerExperts.empty()) { std::fprintf(stderr, "no MoE projection layers found\n"); return 1; }
    uint32_t bank = 0;
    for (auto& kv : layerExperts) { if (!bank) bank = kv.second; else if (bank != kv.second) { std::fprintf(stderr, "inconsistent expert axis\n"); return 1; } }
    if (keep > bank) { std::fprintf(stderr, "--experts %u exceeds bank %u\n", keep, bank); return 1; }
    std::fprintf(stderr, "[saliency] layers=%zu bank=%u keep=%u tensors=%llu dataStart=%llu\n",
                 layerExperts.size(), bank, keep, (unsigned long long)tensorCount, (unsigned long long)dataStart);

    // Accumulate per (layer, expert) sum of squares across gate/up/down.
    std::map<uint32_t, std::vector<double>> ss; // layer -> [expert] sumsq
    for (auto& kv : layerExperts) ss[kv.first].assign(kv.second, 0.0);

    std::vector<uint8_t> buf;
    uint64_t doneTensors = 0;
    for (const auto& t : tensors) {
        const bool proj = isProjection(t.name, "gate") || isProjection(t.name, "up") || isProjection(t.name, "down");
        if (!proj) continue;
        uint32_t L; layerFromName(t.name, L);
        const uint32_t E = static_cast<uint32_t>(t.dims.back());
        if (t.bytes % E != 0) { std::fprintf(stderr, "bytes not divisible by expert axis: %s\n", t.name.c_str()); return 1; }
        const uint64_t stride = t.bytes / E;
        if (t.type != 39) { std::fprintf(stderr, "non-MXFP4 projection (type %u): %s\n", t.type, t.name.c_str()); return 1; }
        if (buf.size() < stride) buf.resize(static_cast<size_t>(stride));
        auto& acc = ss[L];
        for (uint32_t e = 0; e < E; ++e) {
            const uint64_t off = dataStart + t.offset + static_cast<uint64_t>(e) * stride;
            in.clear();
            in.seekg(static_cast<std::streamoff>(off), std::ios::beg);
            if (!in) { std::fprintf(stderr, "seek failed: %s expert %u\n", t.name.c_str(), e); return 1; }
            if (!readExact(in, buf.data(), static_cast<size_t>(stride))) { std::fprintf(stderr, "read failed: %s expert %u\n", t.name.c_str(), e); return 1; }
            acc[e] += mxfp4SumSq(buf.data(), static_cast<size_t>(stride));
        }
        ++doneTensors;
        std::fprintf(stderr, "[saliency] %llu/%zu projection tensors done (%s)\n",
                     (unsigned long long)doneTensors, layerExperts.size() * 3ull, t.name.c_str());
    }

    // Rank and select top `keep` per layer (desc score, tie expert id asc).
    std::map<uint32_t, std::vector<uint32_t>> selection;
    std::map<uint32_t, std::vector<std::pair<uint32_t, double>>> rankedOut;
    for (auto& kv : ss) {
        uint32_t L = kv.first;
        std::vector<std::pair<uint32_t, double>> ranked;
        ranked.reserve(kv.second.size());
        for (uint32_t e = 0; e < kv.second.size(); ++e) ranked.push_back({e, kv.second[e]});
        std::sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) {
            if (a.second != b.second) return a.second > b.second;
            return a.first < b.first;
        });
        if (ranked.size() < keep) { std::fprintf(stderr, "layer %u has fewer than %u experts\n", L, keep); return 1; }
        ranked.resize(keep);
        std::vector<uint32_t> sel;
        for (auto& r : ranked) sel.push_back(r.first);
        std::sort(sel.begin(), sel.end()); // ORIGINAL ascending order for the writer
        selection[L] = sel;
        rankedOut[L] = ranked;
    }

    // Emit experimental manifest.
    std::ofstream o(out, std::ios::binary);
    if (!o) { std::fprintf(stderr, "manifest open failed: %s\n", out.c_str()); return 1; }
    uint64_t totalSlices = 0;
    for (auto& kv : selection) totalSlices += kv.second.size();
    o << "{\n";
    o << "  \"schema\": \"RAWRXD_REAP_EXPERT_SELECTION_001\",\n";
    o << "  \"status\": \"CANDIDATE\",\n";
    o << "  \"experimental_offline\": true,\n";
    o << "  \"saliency_kind\": \"static_weight_mxfp4_sum_squares\",\n";
    o << "  \"calibration_derived\": false,\n";
    o << "  \"model\": \"" << jsonEscape(src) << "\",\n";
    o << "  \"active_experts\": " << keep << ",\n";
    o << "  \"original_experts\": " << bank << ",\n";
    o << "  \"selected_expert_slices\": " << totalSlices << ",\n";
    o << "  \"target_size\": " << targetBytes << ",\n";
    o << "  \"rewrite_authorized\": false,\n";
    o << "  \"reference_parity_pass\": false,\n";
    o << "  \"quality_floor_pass\": false,\n";
    o << "  \"note\": \"EXPERIMENTAL static saliency; not calibration-derived authorization; quality not established\",\n";
    o << "  \"layers\": [\n";
    bool firstLayer = true;
    for (auto& kv : rankedOut) {
        if (!firstLayer) o << ",\n";
        firstLayer = false;
        o << "    {\"layer\": " << kv.first << ", \"selected\": [";
        bool firstE = true;
        for (auto& r : kv.second) {
            if (!firstE) o << ", ";
            firstE = false;
            o << "{\"expert\": " << r.first << ", \"score\": " << r.second << "}";
        }
        o << "] }";
    }
    o << "\n  ]\n}\n";
    o.close();
    if (!o.good()) { std::fprintf(stderr, "manifest write failed\n"); return 1; }

    std::printf("STATIC_SALIENCY_OK layers=%zu bank=%u keep=%u slices=%llu manifest=%s\n",
                layerExperts.size(), bank, keep, (unsigned long long)totalSlices, out.c_str());
    return 0;
}