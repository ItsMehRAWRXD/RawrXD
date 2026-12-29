// ST02-ST06 — Native Safetensors -> GGUF BF16 reference converter (no Python).
// Parses the safetensors header (8B len + JSON + raw data), maps HF tensor names
// to canonical GGUF names (llama arch), reverses shape dims (HF [out,in] -> GGUF
// ne=[in,out]), preserves BF16 payload bytes verbatim, and reuses the same-model
// GGUF metadata prefix (tokenizer/architecture) with a rebuilt BF16 tensor dir.
#include <nlohmann/json.hpp>
#include "deep2/ReapTransformedWriter.hpp"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <unordered_map>
#include <vector>

using json = nlohmann::json;
using namespace Deep2::ReapTransform;

struct STTensor { std::string dtype; std::vector<int64_t> shape; uint64_t off = 0, len = 0; };

static std::string ggufToHf(const std::string& g) {
    if (g == "token_embd.weight") return "model.embed_tokens.weight";
    if (g == "output.weight")    return "lm_head.weight";
    if (g == "output_norm.weight") return "model.norm.weight";
    // blk.<N>.<rest>
    if (g.rfind("blk.", 0) == 0) {
        size_t p1 = g.find('.'); size_t p2 = g.find('.', p1 + 1);
        if (p1 != std::string::npos && p2 != std::string::npos) {
            std::string n = g.substr(p1 + 1, p2 - p1 - 1);
            std::string rest = g.substr(p2 + 1);
            std::string tail;
            if (rest == "attn_q.weight") tail = "self_attn.q_proj.weight";
            else if (rest == "attn_k.weight") tail = "self_attn.k_proj.weight";
            else if (rest == "attn_v.weight") tail = "self_attn.v_proj.weight";
            else if (rest == "attn_output.weight") tail = "self_attn.o_proj.weight";
            else if (rest == "ffn_gate.weight") tail = "mlp.gate_proj.weight";
            else if (rest == "ffn_up.weight") tail = "mlp.up_proj.weight";
            else if (rest == "ffn_down.weight") tail = "mlp.down_proj.weight";
            else if (rest == "attn_norm.weight") tail = "input_layernorm.weight";
            else if (rest == "ffn_norm.weight") tail = "post_attention_layernorm.weight";
            else return "";
            return "model.layers." + n + "." + tail;
        }
    }
    return "";
}

int main(int argc, char** argv) {
    if (argc < 4) { std::printf("usage: safetensors_to_gguf <model.safetensors> <ref.gguf> <out.gguf>\n"); return 2; }
    const std::string stPath = argv[1], refPath = argv[2], outPath = argv[3];

    // --- Parse safetensors header ---
    std::ifstream st(stPath, std::ios::binary);
    if (!st) { std::printf("cannot open safetensors\n"); return 1; }
    uint8_t lenBuf[8]; st.read((char*)lenBuf, 8);
    if (st.gcount() != 8) { std::printf("truncated safetensors header length\n"); return 1; }
    const uint64_t headerLen = rdU64(lenBuf);
    std::vector<char> headerBuf((size_t)headerLen);
    st.read(headerBuf.data(), (std::streamsize)headerLen);
    if (st.gcount() != (std::streamsize)headerLen) { std::printf("truncated safetensors header\n"); return 1; }
    json doc = json::parse(headerBuf.begin(), headerBuf.end());
    const uint64_t dataBase = 8 + headerLen;
    std::unordered_map<std::string, STTensor> stT;
    for (auto it = doc.begin(); it != doc.end(); ++it) {
        if (it.key() == "__metadata__") continue;
        STTensor t; t.dtype = it.value().value("dtype", std::string{});
        for (const auto& d : it.value().value("shape", std::vector<int64_t>{})) t.shape.push_back(d);
        const auto& ro = it.value().value("data_offsets", std::vector<uint64_t>{});
        if (ro.size() == 2) { t.off = ro[0]; t.len = ro[1] - ro[0]; }
        stT[it.key()] = std::move(t);
    }
    std::printf("SAFETENSORS_TENSORS=%llu HEADER_BYTES=%llu\n", (unsigned long long)stT.size(), (unsigned long long)headerLen);

    // --- Reference GGUF prefix + tensor list ---
    std::vector<SrcTensor> refT; uint64_t dataStart = 0, align = 32, prefixBytes = 0; std::string err;
    if (!parseSource(refPath, refT, dataStart, align, err, prefixBytes)) { std::printf("ref parse fail: %s\n", err.c_str()); return 1; }

    // --- Plan BF16 output ---
    struct Rec { std::string name; std::vector<int64_t> shape; uint64_t sizeBytes = 0, dstOff = 0; std::string hf; uint64_t stOff = 0; };
    std::vector<Rec> recs; uint64_t cursor = 0; uint64_t transformed = 0, copied = 0, missing = 0;
    for (const auto& rt : refT) {
        Rec r; r.name = rt.name; r.hf = ggufToHf(rt.name);
        auto it = r.hf.empty() ? stT.end() : stT.find(r.hf);
        if (it == stT.end()) { missing++; std::printf("MISSING_HF %s -> %s\n", rt.name.c_str(), r.hf.c_str()); continue; }
        // GGUF shape = reversed HF shape.
        for (auto d = it->second.shape.rbegin(); d != it->second.shape.rend(); ++d) r.shape.push_back(*d);
        size_t be = 0, bb = 0;
        if (!typeGeometry(30, be, bb)) { std::printf("bf16 geom fail\n"); return 1; } // BF16: 1 elem, 2 bytes
        uint64_t n = 1; for (int64_t d : r.shape) n *= (uint64_t)d;
        r.sizeBytes = n * 2; // BF16
        r.stOff = dataBase + it->second.off;
        r.dstOff = alignUp(cursor, align);
        cursor = r.dstOff + r.sizeBytes;
        recs.push_back(std::move(r));
        transformed++; // all tensors are BF16 COPY from safetensors (no requant yet)
    }
    const uint64_t dstDataSection = alignUp(cursor, align);
    std::printf("OUTPUT_TENSORS=%llu MISSING=%llu PLANNED_BYTES=%llu\n", (unsigned long long)recs.size(), (unsigned long long)missing, (unsigned long long)(dataStart + dstDataSection));

    // --- Read reference prefix [0,dataStart) ---
    std::ifstream rin(refPath, std::ios::binary);
    std::vector<uint8_t> pfx((size_t)dataStart);
    rin.read((char*)pfx.data(), (std::streamsize)pfx.size());
    if (rin.gcount() != (std::streamsize)pfx.size()) { std::printf("short prefix read\n"); return 1; }

    // --- Splice new BF16 tensor directory + patch general.file_type=1 (MOSTLY_F16) ---
    {
        // find dirStart + general.file_type offset (same metadata layout as ref)
        std::ifstream in2(refPath, std::ios::binary);
        std::vector<uint8_t> b2((size_t)dataStart);
        in2.read((char*)b2.data(), (std::streamsize)b2.size());
        const uint8_t* q = b2.data(); const uint8_t* e2 = b2.data() + in2.gcount();
        q += 24; const uint64_t mc = rdU64(b2.data() + 16);
        uint64_t ftOff = 0; bool ftFound = false;
        for (uint64_t i = 0; i < mc; ++i) {
            uint64_t kl = rdU64(q); q += 8; std::string key((const char*)q, (size_t)kl); q += (size_t)kl;
            uint32_t ty = rdU32(q); q += 4;
            if (key == "general.file_type") { ftOff = (uint64_t)(q - b2.data()); ftFound = true; }
            skipValue(ty, q, e2, 0);
        }
        const uint64_t dirStart = (uint64_t)(q - b2.data());
        std::vector<uint8_t> dir;
        auto appStr = [&](const std::string& s) { uint64_t l = s.size(); uint8_t t[8]; wrU64(t, l); dir.insert(dir.end(), t, t + 8); dir.insert(dir.end(), s.begin(), s.end()); };
        for (const auto& r : recs) {
            appStr(r.name);
            uint8_t b4[4]; wrU32(b4, (uint32_t)r.shape.size()); dir.insert(dir.end(), b4, b4 + 4);
            for (int64_t d : r.shape) { uint8_t b8[8]; wrU64(b8, (uint64_t)d); dir.insert(dir.end(), b8, b8 + 8); }
            wrU32(b4, 30); dir.insert(dir.end(), b4, b4 + 4); // BF16
            uint8_t b8[8]; wrU64(b8, r.dstOff); dir.insert(dir.end(), b8, b8 + 8);
        }
        if (dirStart + dir.size() > pfx.size()) { std::printf("dir splice overflow\n"); return 1; }
        std::memcpy(pfx.data() + dirStart, dir.data(), dir.size());
        if (ftFound && ftOff + 4 <= pfx.size()) wrU32(pfx.data() + ftOff, 1u); // MOSTLY_F16
    }

    // --- Write output: prefix + BF16 payloads (with Q/K rotary permutation) ---
    // llama.cpp permutes attention Q/K output rows: [n_head,2,head_dim/2,in] ->
    // transpose(1,2) -> [n_head,head_dim/2,2,in]. V and O are NOT permuted.
    const int N_HEAD = 32, N_HEAD_KV = 4, HEAD_DIM = 64; // TinyLlama config
    auto permuteQK = [&](std::vector<uint8_t>& data, int n_head, uint64_t in) {
        const int half = HEAD_DIM / 2;
        std::vector<uint8_t> out(data.size());
        for (int h = 0; h < n_head; ++h)
            for (int d = 0; d < half; ++d)
                for (int r = 0; r < 2; ++r) {
                    uint64_t oldRow = (uint64_t)h * 2 * half + (uint64_t)r * half + d;
                    uint64_t newRow = (uint64_t)h * half * 2 + (uint64_t)d * 2 + r;
                    std::memcpy(out.data() + newRow * in * 2, data.data() + oldRow * in * 2, in * 2);
                }
        data.swap(out);
    };
    std::ofstream out(outPath, std::ios::binary);
    if (!out) { std::printf("cannot open output\n"); return 1; }
    out.write((char*)pfx.data(), (std::streamsize)pfx.size());
    uint64_t outPos = dataStart;
    for (const auto& r : recs) {
        const uint64_t target = dataStart + r.dstOff;
        if (target > outPos) { std::vector<uint8_t> pad((size_t)(target - outPos), 0); out.write((char*)pad.data(), (std::streamsize)pad.size()); outPos = target; }
        st.clear(); st.seekg((std::streamoff)r.stOff);
        const bool isQ = r.name.find("attn_q") != std::string::npos;
        const bool isK = r.name.find("attn_k") != std::string::npos;
        if (isQ || isK) {
            // Read whole tensor, permute Q/K rows, write.
            std::vector<uint8_t> buf((size_t)r.sizeBytes);
            st.read((char*)buf.data(), (std::streamsize)r.sizeBytes);
            if (st.gcount() != (std::streamsize)r.sizeBytes) { std::printf("short tensor read %s\n", r.name.c_str()); return 1; }
            permuteQK(buf, isQ ? N_HEAD : N_HEAD_KV, (uint64_t)r.shape[0]);
            out.write((char*)buf.data(), (std::streamsize)buf.size());
        } else {
            uint64_t left = r.sizeBytes; std::vector<uint8_t> chunk(1u << 20);
            while (left) {
                size_t want = (size_t)std::min<uint64_t>(left, chunk.size());
                st.read((char*)chunk.data(), (std::streamsize)want);
                if (st.gcount() != (std::streamsize)want) { std::printf("short tensor read %s\n", r.name.c_str()); return 1; }
                out.write((char*)chunk.data(), (std::streamsize)want); left -= want;
            }
        }
        outPos += r.sizeBytes;
    }
    out.flush(); out.close();
    if (!out) { std::printf("write/close failed\n"); return 1; }

    std::ifstream f(outPath, std::ios::binary | std::ios::ate);
    const uint64_t outBytes = (uint64_t)f.tellg();
    std::printf("NATIVE_BF16_GGUF=%s\nBYTES=%llu\nTRANSFORMED=%llu\nMISSING=%llu\n", outPath.c_str(), (unsigned long long)outBytes, (unsigned long long)transformed, (unsigned long long)missing);
    std::printf(missing == 0 ? "SAFETENSORS_INGEST_PASS\n" : "SAFETENSORS_INGEST_INCOMPLETE\n");
    return missing == 0 ? 0 : 1;
}