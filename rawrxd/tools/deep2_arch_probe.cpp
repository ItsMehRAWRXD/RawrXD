// RAWRXD_DEEP2_ARCH_RECOGNITION_PROBE_001  (read-only)
//
// Purpose: establish, by MEASUREMENT, where Deep2 stops on an architecture.
// It reads GGUF metadata only. It does NOT load weights, allocate the model,
// or claim any execution capability. Every field printed is either read from
// the file or computed from what was read.
//
// The first unsupported boundary is reported and the probe STOPS there. It
// does not paper over a gap, and it never prints a PASS verdict about
// execution -- only about what was recognised.
//
// Usage:
//   deep2_arch_probe <path-to-gguf>
//
// Exit codes are meaningful and distinct:
//   0 = metadata read, architecture recognised by Deep2's executable list
//   2 = metadata read, architecture NOT executable (the interesting case)
//   3 = metadata read, architecture unrecognised entirely
//   4 = could not open / not GGUF

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

namespace {

struct GgufValue {
    uint32_t type = 0;
    // Only the shapes we need to report. Strings are kept raw.
    std::string str;
    uint64_t    u   = 0;
    int64_t     i   = 0;
    double      f   = 0.0;
};

uint32_t rdU32(std::ifstream& f) {
    std::uint8_t b[4];
    f.read(reinterpret_cast<char*>(b), 4);
    return uint32_t(b[0]) | (uint32_t(b[1]) << 8) |
           (uint32_t(b[2]) << 16) | (uint32_t(b[3]) << 24);
}
uint64_t rdU64(std::ifstream& f) {
    std::uint8_t b[8];
    f.read(reinterpret_cast<char*>(b), 8);
    uint64_t v = 0;
    for (int k = 7; k >= 0; --k) v = (v << 8) | b[k];
    return v;
}
std::string rdStr(std::ifstream& f) {
    const uint64_t n = rdU64(f);
    if (n == 0 || n > (1u << 20)) return {};
    std::string s(static_cast<size_t>(n), '\0');
    f.read(&s[0], static_cast<std::streamsize>(n));
    return s;
}

// GGUF value type ids
enum : uint32_t { T_UINT8=0, T_INT8=1, T_UINT16=2, T_INT16=3, T_UINT32=4,
                  T_INT32=5, T_FLOAT32=6, T_BOOL=7, T_STRING=8, T_ARRAY=9,
                  T_UINT64=10, T_INT64=11, T_FLOAT64=12 };

// Reads one value of `type`. Arrays are consumed and only their element count
// is retained -- we do not need per-element payloads for a recognition probe,
// but we must advance the cursor exactly or every later key is garbage.
bool rdValue(std::ifstream& f, uint32_t type, GgufValue& out,
             uint32_t* arrElemType = nullptr,
             uint64_t* arrLen = nullptr) {
    out.type = type;
    switch (type) {
        case T_UINT8:   { uint8_t v;  f.read((char*)&v,1); out.u=v; return true; }
        case T_INT8:    { int8_t  v;  f.read((char*)&v,1); out.i=v; return true; }
        case T_UINT16:  f.read((char*)&out.u,2); return true;
        case T_INT16:   f.read((char*)&out.i,2); return true;
        case T_UINT32:  out.u = rdU32(f); return true;
        case T_INT32:   f.read((char*)&out.i,4); return true;
        case T_FLOAT32: f.read((char*)&out.f,4); return true;
        case T_BOOL:    { uint8_t v; f.read((char*)&v,1); out.u=v; return true; }
        case T_STRING:  out.str = rdStr(f); return true;
        case T_UINT64:  out.u = rdU64(f); return true;
        case T_INT64:   { uint64_t v=rdU64(f); out.i=int64_t(v); return true; }
        case T_FLOAT64: { uint64_t v=rdU64(f); std::memcpy(&out.f,&v,8); return true; }
        case T_ARRAY: {
            const uint32_t et = rdU32(f);
            const uint64_t n  = rdU64(f);
            if (arrElemType) *arrElemType = et;
            if (arrLen)      *arrLen = n;
            for (uint64_t k = 0; k < n; ++k) {
                GgufValue dummy;
                if (!rdValue(f, et, dummy)) return false;
            }
            out.u = n;
            return true;
        }
        default: return false;
    }
}

// Mirrors kExecutableArchs in src/deep2/Deep2Engine.cpp:119. Kept as an
// explicit copy so this probe can never drift into agreeing with the engine
// by accident: if the engine's list changes, this file must change too, and
// the diff is the point of review.
const char* const kExecutableArchs[] = {
    "llama", "mistral", "phi3",
    "qwen", "qwen2", "qwen3",
    "qwen2moe", "qwen3moe",
    "qwen3next", "qwen35", "qwen35moe",
    "gemma", "gemma2", "gemma3",
    "deepseek2", "deepseek32",
    "nemotron", "nemotron_h", "nemotron_h_moe",
    "mamba", "mamba2",
};

bool isExecutableArch(const std::string& a) {
    for (const char* e : kExecutableArchs)
        if (a == e) return true;
    return false;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::printf("usage: deep2_arch_probe <gguf>\n");
        return 4;
    }
    const std::string path = argv[1];

    std::printf("=== RAWRXD_DEEP2_ARCH_RECOGNITION_PROBE_001 ===\n");
    std::printf("SCHEMA=RAWRXD_DEEP2_ARCH_RECOGNITION_PROBE_V1\n");
    std::printf("MODE=READ_ONLY_METADATA\n");
    std::printf("LOADS_WEIGHTS=0\n");
    std::printf("EXECUTES_FORWARD=0\n");
    std::printf("MODEL_PATH=%s\n", path.c_str());

    std::ifstream f(path, std::ios::binary);
    if (!f) {
        std::printf("OPEN_FAILED=1\nVERDICT=CANNOT_OPEN\n");
        return 4;
    }

    char magic[4];
    f.read(magic, 4);
    if (std::memcmp(magic, "GGUF", 4) != 0) {
        std::printf("GGUF_MAGIC=NO\nVERDICT=NOT_GGUF\n");
        return 4;
    }
    std::printf("GGUF_MAGIC=YES\n");

    const uint32_t ver = rdU32(f);
    std::printf("GGUF_VERSION=%u\n", ver);

    const uint64_t nTensors = rdU64(f);
    const uint64_t nKV      = rdU64(f);
    std::printf("GGUF_TENSOR_COUNT=%llu\n", (unsigned long long)nTensors);
    std::printf("GGUF_KV_COUNT=%llu\n", (unsigned long long)nKV);

    // --- metadata -----------------------------------------------------------
    std::string arch, quantType;
    uint64_t expertCount = 0, expertUsed = 0, expertShared = 0;
    uint64_t blockCount = 0, ctxLen = 0, embedLen = 0, nHead = 0, nHeadKv = 0;
    uint64_t expertFF = 0;
    std::string paramCount;
    bool haveParamCount = false;

    // tensor name inventory, read while skipping tensor payloads
    std::vector<std::string> tensorNames;
    tensorNames.reserve(static_cast<size_t>(nTensors < 65536 ? nTensors : 65536));

    for (uint64_t k = 0; k < nKV; ++k) {
        const std::string key = rdStr(f);
        const uint32_t  type = rdU32(f);
        GgufValue v;
        uint32_t aet = 0; uint64_t alen = 0;
        if (!rdValue(f, type, v, &aet, &alen)) {
            std::printf("KV_READ_FAILED_AT=%llu\n", (unsigned long long)k);
            break;
        }
        if (type == T_ARRAY) { v.u = alen; } // array -> keep length

        const std::string suffix = key;
        const size_t dot = suffix.rfind('.');
        const std::string leaf = (dot == std::string::npos) ? suffix
                                                            : suffix.substr(dot + 1);

        if (leaf == "general.architecture" || key == "general.architecture") {
            if (type == T_STRING) arch = v.str;
        } else if (leaf == "general.parameter_count") {
            if (type == T_UINT64) { paramCount = std::to_string(v.u); haveParamCount = true; }
        } else if (leaf == "general.file_type") {
            // recorded below via quant type when present
        } else if (leaf == "expert_count")          { expertCount = v.u; }
        else if (leaf == "expert_used_count")      { expertUsed   = v.u; }
        else if (leaf == "expert_shared_count")    { expertShared = v.u; }
        else if (leaf == "expert_feed_forward_length") { expertFF = v.u; }
        else if (leaf == "block_count")            { blockCount  = v.u; }
        else if (leaf == "context_length")         { ctxLen      = v.u; }
        else if (leaf == "embedding_length")       { embedLen    = v.u; }
        else if (leaf == "head_count")             { nHead       = v.u; }
        else if (leaf == "head_count_kv")          { nHeadKv     = v.u; }
        else if (leaf.find("quant") != std::string::npos &&
                 type == T_STRING && quantType.empty()) {
            quantType = v.str;
        }
    }

    std::printf("ARCH_RAW=%s\n", arch.c_str());
    if (haveParamCount) std::printf("PARAM_COUNT=%s\n", paramCount.c_str());
    std::printf("BLOCK_COUNT=%llu\n", (unsigned long long)blockCount);
    std::printf("CONTEXT_LENGTH=%llu\n", (unsigned long long)ctxLen);
    std::printf("EMBEDDING_LENGTH=%llu\n", (unsigned long long)embedLen);
    std::printf("HEAD_COUNT=%llu\n", (unsigned long long)nHead);
    std::printf("HEAD_COUNT_KV=%llu\n", (unsigned long long)nHeadKv);
    std::printf("EXPERT_COUNT=%llu\n", (unsigned long long)expertCount);
    std::printf("EXPERT_USED_COUNT=%llu\n", (unsigned long long)expertUsed);
    std::printf("EXPERT_SHARED_COUNT=%llu\n", (unsigned long long)expertShared);
    std::printf("EXPERT_FF_LENGTH=%llu\n", (unsigned long long)expertFF);

    const bool moe = (expertCount > 0);
    std::printf("IS_MOE=%d\n", moe ? 1 : 0);
    if (moe && expertUsed)
        std::printf("ACTIVE_EXPERTS_PER_TOKEN=%llu\n", (unsigned long long)expertUsed);

    // --- the boundary -------------------------------------------------------
    const bool exec = isExecutableArch(arch);
    std::printf("IN_EXECUTABLE_ARCH_LIST=%d\n", exec ? 1 : 0);

    // Do NOT claim execution. This probe read a header.
    std::printf("WEIGHTS_LOADED=0\n");
    std::printf("FORWARD_EXECUTED=0\n");
    std::printf("EXECUTION_CLAIM=NONE\n");

    if (arch.empty()) {
        std::printf("FIRST_UNSUPPORTED_BOUNDARY=general.architecture_absent\n");
        std::printf("VERDICT=ARCH_UNRECOGNISED\n");
        return 3;
    }
    if (!exec) {
        std::printf("FIRST_UNSUPPORTED_BOUNDARY=kExecutableArchs_missing:%s\n",
                    arch.c_str());
        std::printf("REQUIRED_WORK=probe+layout+forward_for_%s\n", arch.c_str());
        std::printf("VERDICT=ARCH_NOT_EXECUTABLE\n");
        return 2;
    }

    std::printf("FIRST_UNSUPPORTED_BOUNDARY=none_at_metadata_layer\n");
    std::printf("NOTE=metadata_only;forward_path_not_exercised_by_this_probe\n");
    std::printf("VERDICT=ARCH_RECOGNISED_METADATA_ONLY\n");
    return 0;
}
