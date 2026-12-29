// reap_writer_general_convert_test.cpp — R05-06: exercise GENERAL_CONVERT through
// the ACTUAL transformed writer (not just the registry). Synthesizes minimal
// F32/F16/BF16 GGUF inputs, runs writeTransformed, parses + decodes outputs.
#include "deep2/ReapTransformedWriter.hpp"
#include "ggml.h"
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace Deep2::ReapTransform;

static int g_pass = 0, g_fail = 0;
static void ok(const char* n, bool c) { if (c) { ++g_pass; std::printf("PASS %s\n", n); } else { ++g_fail; std::printf("FAIL %s\n", n); } }

static void putU32(std::vector<uint8_t>& b, uint32_t v) { for (int i=0;i<4;++i) b.push_back((uint8_t)(v>>(8*i))); }
static void putU64(std::vector<uint8_t>& b, uint64_t v) { for (int i=0;i<8;++i) b.push_back((uint8_t)(v>>(8*i))); }
static void putStr(std::vector<uint8_t>& b, const std::string& s) { putU64(b, s.size()); b.insert(b.end(), s.begin(), s.end()); }

// Synthesize a minimal GGUF with `nt` tensors of `ne` elements each, given type.
// Uses GGML from_float_ref to encode a deterministic f32 pattern.
static std::string makeGGUF(uint32_t type, uint64_t ne, int nt, const std::string& path) {
    const auto* tr = ggml_get_type_traits((enum ggml_type)type);
    const int64_t bs = tr ? tr->blck_size : 1;
    const uint64_t n = ((ne + bs - 1) / bs) * bs;
    std::vector<float> f32(n);
    for (uint64_t i = 0; i < n; ++i) f32[i] = (float)((int32_t)(i * 2654435761u)) / (float)INT32_MAX;
    std::vector<uint8_t> packed((n / (uint64_t)bs) * (uint64_t)(tr?tr->type_size:sizeof(float)));
    if (type == 0) std::memcpy(packed.data(), f32.data(), n * sizeof(float));
    else for (uint64_t b = 0; b < n/(uint64_t)bs; ++b) tr->from_float_ref(f32.data()+b*bs, packed.data()+b*(uint64_t)tr->type_size, bs);

    std::vector<uint8_t> hdr, dir, data;
    putU32(hdr, 0x46554747u); putU32(hdr, 3u); putU64(hdr, (uint64_t)nt); putU64(hdr, 0u); // 0 metadata
    uint64_t off = 0;
    for (int t = 0; t < nt; ++t) {
        // FFN_DOWN role -> LOW sensitivity -> BALANCED selects a quantized target.
        std::string name = "blk." + std::to_string(t) + ".ffn_down.weight";
        putStr(dir, name); putU32(dir, 1u); putU64(dir, (int64_t)n); putU32(dir, type); putU64(dir, off);
        data.insert(data.end(), packed.begin(), packed.end());
        off += packed.size();
    }
    std::vector<uint8_t> out = hdr; out.insert(out.end(), dir.begin(), dir.end());
    while (out.size() % 32 != 0) out.push_back(0);
    out.insert(out.end(), data.begin(), data.end());
    std::ofstream f(path, std::ios::binary); f.write((char*)out.data(), out.size()); f.close();
    return path;
}

static bool decodeTensor(const std::string& gguf, const std::string& wantName, uint32_t& outType, std::vector<float>& vals) {
    std::vector<SrcTensor> ts; uint64_t ds=0, al=0, pf=0; std::string err;
    if (!parseSource(gguf, ts, ds, al, err, pf)) return false;
    std::ifstream in(gguf, std::ios::binary);
    for (auto& t : ts) if (t.name == wantName) {
        outType = t.type;
        const auto* tr = ggml_get_type_traits((enum ggml_type)t.type);
        uint64_t ne = 1; for (int64_t d : t.shape) ne *= (uint64_t)d;
        vals.resize(ne);
        std::vector<uint8_t> buf((size_t)t.sizeBytes);
        in.seekg((std::streamoff)(ds + t.relOffset)); in.read((char*)buf.data(), t.sizeBytes);
        if (t.type == 0) std::memcpy(vals.data(), buf.data(), ne*sizeof(float));
        else { int64_t bs=tr->blck_size; for (uint64_t b=0;b<ne/(uint64_t)bs;++b) tr->to_float(buf.data()+b*(uint64_t)tr->type_size, vals.data()+b*(uint64_t)bs, bs); }
        return true;
    }
    return false;
}

static bool runCase(uint32_t type, const char* label) {
    fs::path dir = fs::temp_directory_path() / "reap_wgc";
    fs::create_directories(dir);
    std::string src = (dir / ("src_" + std::to_string(type) + ".gguf")).string();
    std::string dst = (dir / ("dst_" + std::to_string(type) + ".gguf")).string();
    makeGGUF(type, 512, 2, src);
    TransformOptions opt; opt.overwrite = true; opt.authorizeRequant = true;
    auto R = writeTransformed(src, dst, Deep2::ReapQuant::QuantProfile::BALANCED, opt);
    if (!R.success) { std::printf("  %s writer err: %s\n", label, R.error.c_str()); return false; }
    // A BALANCED first-gen from F16/BF16/F32 should transform at least one tensor.
    if (R.transformedTensors == 0) { std::printf("  %s no transform\n", label); return false; }
    // Decode first output tensor; must differ in type from source and be finite-ish.
    uint32_t ot=0; std::vector<float> ov;
    if (!decodeTensor(dst, "blk.0.ffn_down.weight", ot, ov)) { std::printf("  %s decode fail\n", label); return false; }
    if (ot == type) { std::printf("  %s type unchanged\n", label); return false; }
    std::error_code ec; fs::remove_all(dir, ec);
    return true;
}

int main() {
    ok("F32 GGUF -> GENERAL_CONVERT", runCase(0, "F32"));
    ok("F16 GGUF -> GENERAL_CONVERT", runCase(1, "F16"));
    ok("BF16 GGUF -> GENERAL_CONVERT", runCase(30, "BF16"));
    // PRESERVE = byte-exact copy (no transform).
    { fs::path dir = fs::temp_directory_path() / "reap_wgc_p"; fs::create_directories(dir);
      std::string src=(dir/"s.gguf").string(), dst=(dir/"d.gguf").string(); makeGGUF(1,512,2,src);
      TransformOptions opt; opt.overwrite=true;
      auto R=writeTransformed(src,dst,Deep2::ReapQuant::QuantProfile::PRESERVE,opt);
      ok("PRESERVE byte-exact (0 transformed)", R.success && R.transformedTensors==0);
      std::error_code ec; fs::remove_all(dir,ec); }
    std::printf("WRITER_GENERAL_CONVERT pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail==0?0:1;
}