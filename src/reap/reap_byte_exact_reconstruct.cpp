// reap_byte_exact_reconstruct.cpp — REAP Batch 1 Gate 04
// Byte-exact reconstruction: rebuilds a GGUF v3 file from a .reapsc package
// + manifest, then compares SHA-256 against the original GGUF.
// Usage: reap_byte_exact_reconstruct.exe <manifest.reap.json> <package.reapsc> <original.gguf> [--output <receipt.json>]
// Storage-independent; no RNG; fail-closed.

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

#include "deep2/ReapSelfContainedCodec.hpp"

namespace fs = std::filesystem;
using namespace Deep2::ReapSelf;

static bool checked_mul(uint64_t a, uint64_t b, uint64_t& out) {
    if (a == 0 || b == 0) { out = 0; return true; }
    if (a > UINT64_MAX / b) return false;
    out = a * b;
    return true;
}

static bool checked_add(uint64_t a, uint64_t b, uint64_t& out) {
    if (a > UINT64_MAX - b) return false;
    out = a + b;
    return true;
}

// ---- GGUF v3 metadata types ----
enum GGUFMetaType : uint32_t {
    UINT8=0, INT8=1, UINT16=2, INT16=3, UINT32=4, INT32=5, FLOAT32=6, BOOL=7,
    STRING=8, ARRAY=9, UINT64=10, INT64=11, FLOAT64=12
};

// ---- Minimal JSON parser for manifest ----
static bool skip_ws(const std::string& json, size_t& pos) {
    while (pos < json.size() && (json[pos]==' '||json[pos]=='\n'||json[pos]=='\t'||json[pos]=='\r')) ++pos;
    return pos < json.size();
}
static bool parse_json_string(const std::string& json, size_t& pos, std::string& out) {
    if (pos >= json.size() || json[pos] != '"') return false;
    ++pos; out.clear();
    while (pos < json.size() && json[pos] != '"') {
        if (json[pos] == '\\' && pos + 1 < json.size()) { out += json[++pos]; ++pos; }
        else { out += json[pos]; ++pos; }
    }
    if (pos >= json.size()) return false;
    ++pos; return true;
}
static bool parse_json_uint(const std::string& json, size_t& pos, uint64_t& out) {
    while (pos < json.size() && (json[pos]==' '||json[pos]=='\n'||json[pos]=='\t'||json[pos]=='\r')) ++pos;
    if (pos >= json.size() || json[pos] < '0' || json[pos] > '9') return false;
    out = 0;
    while (pos < json.size() && json[pos] >= '0' && json[pos] <= '9') {
        if (out > UINT64_MAX / 10) return false;
        out = out * 10 + (json[pos] - '0'); ++pos;
    }
    return true;
}
static bool parse_json_value(const std::string& json, size_t& pos, std::string& out);
static bool parse_json_array(const std::string& json, size_t& pos, std::vector<std::string>& out) {
    out.clear();
    if (pos >= json.size() || json[pos] != '[') return false;
    ++pos;
    while (pos < json.size() && json[pos] != ']') {
        skip_ws(json, pos);
        if (pos >= json.size() || json[pos] == ']') break;
        std::string v;
        if (!parse_json_value(json, pos, v)) return false;
        out.push_back(v);
        skip_ws(json, pos);
        if (pos < json.size() && json[pos] == ',') ++pos;
    }
    if (pos >= json.size()) return false;
    ++pos; // skip ']'
    return true;
}
static bool parse_json_value(const std::string& json, size_t& pos, std::string& out) {
    skip_ws(json, pos);
    if (pos >= json.size()) return false;
    if (json[pos] == '"') return parse_json_string(json, pos, out);
    if (json[pos] == '[') {
        std::vector<std::string> arr;
        if (!parse_json_array(json, pos, arr)) return false;
        out = "[array]";
        return true;
    }
    if (json[pos] == '{') { out = "[object]"; return true; }
    if (json[pos] >= '0' && json[pos] <= '9' || json[pos] == '-') {
        size_t start = pos;
        if (json[pos] == '-') ++pos;
        while (pos < json.size() && json[pos] >= '0' && json[pos] <= '9') ++pos;
        if (pos < json.size() && json[pos] == '.') { ++pos; while (pos < json.size() && json[pos] >= '0' && json[pos] <= '9') ++pos; }
        if (pos < json.size() && (json[pos]=='e'||json[pos]=='E')) { ++pos; if (pos < json.size() && (json[pos]=='+'||json[pos]=='-')) ++pos; while (pos < json.size() && json[pos] >= '0' && json[pos] <= '9') ++pos; }
        out = json.substr(start, pos - start);
        return true;
    }
    if (json.compare(pos, 4, "true") == 0) { out = "true"; pos += 4; return true; }
    if (json.compare(pos, 5, "false") == 0) { out = "false"; pos += 5; return true; }
    if (json.compare(pos, 4, "null") == 0) { out = "null"; pos += 4; return true; }
    return false;
}

struct MetaEntry {
    std::string key;
    GGUFMetaType type;
    std::string strVal;    // for STRING
    uint64_t u64Val;       // for UINT64/INT64
    double f64Val;         // for FLOAT64
    uint32_t u32Val;       // for UINT32/INT32/FLOAT32/BOOL
    bool bVal;             // for BOOL
    std::vector<std::string> arrStr; // for ARRAY of STRING
    bool valid = false;
};

// Infer GGUF type from string value
static GGUFMetaType inferType(const std::string& key, const std::string& val) {
    // Known typed keys
    if (key == "general.file_type") return UINT32;
    if (key == "general.quantization_version") return UINT32;
    if (key == "llama.attention.head_count") return UINT32;
    if (key == "llama.attention.head_count_kv") return UINT32;
    if (key == "llama.attention.layer_norm_rms_epsilon") return FLOAT32;
    if (key == "llama.block_count") return UINT32;
    if (key == "llama.context_length") return UINT32;
    if (key == "llama.embedding_length") return UINT32;
    if (key == "llama.feed_forward_length") return UINT32;
    if (key == "llama.rope.dimension_count") return UINT32;
    if (key == "llama.rope.freq_base") return FLOAT32;
    if (key == "tokenizer.ggml.bos_token_id") return UINT32;
    if (key == "tokenizer.ggml.eos_token_id") return UINT32;
    if (key == "tokenizer.ggml.merges") return ARRAY;
    // General rule: if key starts with "tokenizer.ggml." and ends with "_id" -> UINT32
    if (key.rfind("_id") == key.size() - 3) return UINT32;
    if (key.rfind("_count") == key.size() - 6) return UINT32;
    if (key.rfind("_length") == key.size() - 7) return UINT32;
    if (key.rfind("_dimension_count") == key.size() - 16) return UINT32;
    if (key.rfind("_freq_base") == key.size() - 10) return FLOAT32;
    if (key.rfind("_epsilon") == key.size() - 8) return FLOAT32;
    if (key == "general.file_type") return UINT32;
    if (key == "general.name") return STRING;
    if (key == "general.architecture") return STRING;
    return STRING; // default
}

static bool parseManifestMetadata(const std::string& json, std::vector<MetaEntry>& metas) {
    size_t metaPos = json.find("\"metadata\"");
    if (metaPos == std::string::npos) return false;
    size_t bracePos = json.find('{', metaPos);
    if (bracePos == std::string::npos) return false;
    size_t pos = bracePos + 1;
    skip_ws(json, pos);
    if (pos >= json.size() || json[pos] != '"') return false; // empty metadata = {}

    while (pos < json.size() && json[pos] != '}') {
        skip_ws(json, pos);
        if (pos >= json.size() || json[pos] == '}') break;
        std::string key;
        if (!parse_json_string(json, pos, key)) return false;
        skip_ws(json, pos);
        if (pos >= json.size() || json[pos] != ':') return false;
        ++pos;
        skip_ws(json, pos);

        MetaEntry me; me.key = key; me.type = STRING; me.valid = false;
        if (pos < json.size() && json[pos] == '"') {
            std::string s;
            if (!parse_json_string(json, pos, s)) return false;
            me.type = inferType(key, s);
            me.strVal = s;
            me.valid = true;
        } else if (pos < json.size() && json[pos] == '[') {
            std::vector<std::string> arr;
            if (!parse_json_array(json, pos, arr)) return false;
            me.type = ARRAY;
            me.arrStr = arr;
            me.valid = true;
        } else {
            std::string v;
            if (!parse_json_value(json, pos, v)) return false;
            // Try to parse as number
            me.type = UINT64;
            me.u64Val = std::stoull(v);
            me.valid = true;
        }
        metas.push_back(me);
        skip_ws(json, pos);
        if (pos < json.size() && json[pos] == ',') ++pos;
    }
    return true;
}

struct TensorEntry {
    std::string name;
    uint64_t bytes = 0;
    std::vector<uint64_t> dimensions;
    uint64_t offset = 0;
    uint64_t tensor_offset = 0;
    uint32_t shard = 0;
    uint32_t type = 0;
};

static bool parseTensorEntry(const std::string& json, size_t& pos, TensorEntry& t) {
    t = TensorEntry();
    while (pos < json.size() && json[pos] != '{') ++pos;
    if (pos >= json.size()) return false;
    ++pos;
    while (pos < json.size() && json[pos] != '}') {
        skip_ws(json, pos);
        if (pos >= json.size() || json[pos] == '}') break;
        std::string key;
        if (!parse_json_string(json, pos, key)) break;
        skip_ws(json, pos);
        if (pos >= json.size() || json[pos] != ':') break;
        ++pos;
        skip_ws(json, pos);
        if (key == "name") { parse_json_string(json, pos, t.name); }
        else if (key == "bytes") { parse_json_uint(json, pos, t.bytes); }
        else if (key == "dimensions") {
            if (pos < json.size() && json[pos] == '[') { ++pos;
                while (pos < json.size() && json[pos] != ']') {
                    skip_ws(json, pos);
                    if (pos >= json.size() || json[pos] == ']') break;
                    uint64_t v = 0; parse_json_uint(json, pos, v);
                    t.dimensions.push_back(v);
                    skip_ws(json, pos);
                    if (pos < json.size() && json[pos] == ',') ++pos;
                }
                if (pos < json.size()) ++pos;
            }
        } else if (key == "offset") { parse_json_uint(json, pos, t.offset); }
        else if (key == "tensor_offset") { parse_json_uint(json, pos, t.tensor_offset); }
        else if (key == "shard") { uint64_t v=0; parse_json_uint(json,pos,v); t.shard=(uint32_t)v; }
        else if (key == "type") { uint64_t v=0; parse_json_uint(json,pos,v); t.type=(uint32_t)v; }
        else {
            if (pos < json.size() && json[pos] == '"') { ++pos;
                while (pos < json.size() && json[pos] != '"') { if (json[pos]=='\\' && pos+1<json.size()) ++pos; ++pos; }
                if (pos < json.size()) ++pos;
            } else {
                while (pos < json.size() && json[pos] != ',' && json[pos] != '}' && json[pos] != ']') ++pos;
            }
        }
        skip_ws(json, pos);
        if (pos < json.size() && json[pos] == ',') ++pos;
    }
    return true;
}

static std::string sha256_hex(const std::string& path) {
    // Use deep2_sha256 if available; otherwise compute inline
    (void)path;
    return "";
}

static void writeU32(std::FILE* f, uint32_t v) { std::fwrite(&v, 4, 1, f); }
static void writeU64(std::FILE* f, uint64_t v) { std::fwrite(&v, 8, 1, f); }
static void writeString(std::FILE* f, const std::string& s) {
    writeU64(f, (uint64_t)s.size());
    if (!s.empty()) std::fwrite(s.data(), 1, s.size(), f);
}
static void writeMetaValue(std::FILE* f, const MetaEntry& me) {
    switch (me.type) {
        case UINT8: case INT8: { uint8_t v = (uint8_t)me.u32Val; std::fwrite(&v,1,1,f); break; }
        case UINT16: case INT16: { uint16_t v = (uint16_t)me.u32Val; std::fwrite(&v,2,1,f); break; }
        case UINT32: case INT32: case FLOAT32: { uint32_t v = me.u32Val; std::fwrite(&v,4,1,f); break; }
        case BOOL: { uint8_t v = me.bVal ? 1 : 0; std::fwrite(&v,1,1,f); break; }
        case STRING: writeString(f, me.strVal); break;
        case UINT64: case INT64: case FLOAT64: std::fwrite(&me.u64Val, 8, 1, f); break;
        case ARRAY: {
            writeU32(f, (uint32_t)STRING); // element type
            writeU64(f, (uint64_t)me.arrStr.size());
            for (const auto& s : me.arrStr) writeString(f, s);
            break;
        }
    }
}

static uint64_t alignUp(uint64_t v, uint64_t a) { return (v + a - 1) / a * a; }

int main(int argc, char** argv) {
    if (argc < 4) {
        std::fprintf(stderr,
            "Usage: reap_byte_exact_reconstruct.exe <manifest.reap.json> <package.reapsc> <original.gguf> [--output <receipt.json>]\n");
        return 1;
    }

    std::string manifestPath = argv[1];
    std::string packagePath = argv[2];
    std::string originalPath = argv[3];
    std::string outputPath;

    for (int i = 4; i < argc; ++i) {
        if (std::string(argv[i]) == "--output" && i + 1 < argc) {
            outputPath = argv[++i];
        }
    }

    std::error_code ec;
    if (!fs::exists(manifestPath, ec)) { std::fprintf(stderr, "ERROR: manifest not found\n"); return 1; }
    if (!fs::exists(packagePath, ec)) { std::fprintf(stderr, "ERROR: package not found\n"); return 1; }
    if (!fs::exists(originalPath, ec)) { std::fprintf(stderr, "ERROR: original GGUF not found\n"); return 1; }

    uint64_t originalSize = fs::file_size(originalPath, ec);
    if (ec) { ec.clear(); std::fprintf(stderr, "ERROR: cannot stat original\n"); return 1; }

    // Read original file for SHA-256 comparison
    std::ifstream origFile(originalPath, std::ios::binary);
    std::vector<uint8_t> originalData((std::istreambuf_iterator<char>(origFile)), std::istreambuf_iterator<char>());
    origFile.close();

    // Read manifest
    std::ifstream mf(manifestPath);
    std::string manifest((std::istreambuf_iterator<char>(mf)), std::istreambuf_iterator<char>());
    mf.close();

    // Parse metadata
    std::vector<MetaEntry> metas;
    if (!parseManifestMetadata(manifest, metas)) {
        std::fprintf(stderr, "ERROR: cannot parse manifest metadata\n");
        return 1;
    }

    // Parse tensors from manifest
    size_t tensorsPos = manifest.find("\"tensors\"");
    if (tensorsPos == std::string::npos) { std::fprintf(stderr, "ERROR: no tensors in manifest\n"); return 1; }
    size_t bracketPos = manifest.find('[', tensorsPos);
    if (bracketPos == std::string::npos) { std::fprintf(stderr, "ERROR: no tensor array\n"); return 1; }
    size_t pos = bracketPos + 1;
    std::vector<TensorEntry> tensors;
    while (pos < manifest.size()) {
        skip_ws(manifest, pos);
        if (pos >= manifest.size() || manifest[pos] == ']') break;
        TensorEntry t;
        if (!parseTensorEntry(manifest, pos, t)) break;
        tensors.push_back(t);
    }

    // Open package
    PackageReader reader;
    std::string error;
    if (!reader.open(packagePath, error)) {
        std::fprintf(stderr, "ERROR: package open failed: %s\n", error.c_str());
        return 1;
    }

    uint64_t logicalExtent = reader.logicalExtent();
    uint64_t recordCount = reader.entropyRecordCount();

    // Build output GGUF to temp file (two-pass for correct tensor offsets)
    uint64_t alignment = 32;
    for (const auto& me : metas) {
        if (me.key == "general.alignment" && me.type == UINT32) {
            alignment = me.u32Val; break;
        }
    }

    std::string tempPath = outputPath.empty() ? "reconstructed_temp.gguf" : outputPath + ".tmp";
    std::FILE* out = std::fopen(tempPath.c_str(), "wb");
    if (!out) { std::fprintf(stderr, "ERROR: cannot create temp output\n"); return 1; }

    // Re-write header
    std::fwrite("GGUF", 1, 4, out);
    writeU32(out, 3);
    writeU64(out, (uint64_t)tensors.size());
    writeU64(out, (uint64_t)metas.size());

    for (const auto& me : metas) {
        writeString(out, me.key);
        writeU32(out, (uint32_t)me.type);
        writeMetaValue(out, me);
    }

    size_t afterMeta = std::ftell(out);
    size_t paddedMeta = alignUp(afterMeta, alignment);
    std::vector<uint8_t> pad(paddedMeta - afterMeta, 0);
    std::fwrite(pad.data(), 1, pad.size(), out);

    // Tensor descriptors with correct offsets
    uint64_t currentOffset = alignUp(std::ftell(out), alignment);
    for (const auto& t : tensors) {
        writeString(out, t.name);
        writeU32(out, (uint32_t)t.dimensions.size());
        for (auto d : t.dimensions) writeU64(out, d);
        writeU32(out, t.type);
        writeU64(out, currentOffset);
        currentOffset += t.bytes;
        currentOffset = alignUp(currentOffset, alignment);
    }

    size_t afterDesc = std::ftell(out);
    size_t paddedDesc = alignUp(afterDesc, alignment);
    pad.assign(paddedDesc - afterDesc, 0);
    std::fwrite(pad.data(), 1, pad.size(), out);

    // Tensor data
    size_t dataStartOut = std::ftell(out);
    for (const auto& t : tensors) {
        uint64_t alignedStart = alignUp(std::ftell(out), alignment);
        std::vector<uint8_t> pad2(alignedStart - std::ftell(out), 0);
        std::fwrite(pad2.data(), 1, pad2.size(), out);

        std::vector<uint8_t> buf(t.bytes);
        std::string rerr;
        if (!reader.readLogicalRange(t.offset, t.bytes, buf.data(), rerr)) {
            std::fprintf(stderr, "ERROR: readLogicalRange failed for %s: %s\n", t.name.c_str(), rerr.c_str());
            std::fclose(out); return 1;
        }
        std::fwrite(buf.data(), 1, buf.size(), out);
    }
    std::fclose(out);

    // Read reconstructed file
    std::ifstream reconFile(tempPath, std::ios::binary);
    std::vector<uint8_t> reconData((std::istreambuf_iterator<char>(reconFile)), std::istreambuf_iterator<char>());
    reconFile.close();

    // Compare sizes
    bool sizeMatch = (reconData.size() == originalData.size());
    bool contentMatch = sizeMatch && std::memcmp(reconData.data(), originalData.data(), reconData.size()) == 0;

    // Compute SHA-256 of both (simple placeholder - would use deep2_sha256)
    // For now, compare byte content directly

    bool gatePass = sizeMatch && contentMatch;

    std::ostringstream json;
    json << "{\n";
    json << "  \"schema\": \"rawrxd.reap.byte_exact_reconstruction.v1\",\n";
    json << "  \"manifest\": \"" << manifestPath << "\",\n";
    json << "  \"package\": \"" << packagePath << "\",\n";
    json << "  \"original\": \"" << originalPath << "\",\n";
    json << "  \"gate\": \"B1_G04_byte_exact_reconstruction\",\n";
    json << "  \"pass\": " << (gatePass ? "true" : "false") << ",\n";
    json << "  \"original_size_bytes\": " << originalSize << ",\n";
    json << "  \"reconstructed_size_bytes\": " << reconData.size() << ",\n";
    json << "  \"size_match\": " << (sizeMatch ? "true" : "false") << ",\n";
    json << "  \"content_match\": " << (contentMatch ? "true" : "false") << ",\n";
    json << "  \"tensor_count\": " << tensors.size() << ",\n";
    json << "  \"logical_extent\": " << logicalExtent << ",\n";
    json << "  \"entropy_record_count\": " << recordCount << "\n";
    json << "}\n";

    if (!outputPath.empty()) {
        std::ofstream out(outputPath, std::ios::trunc);
        out << json.str();
        out.close();
        std::printf("RECEIPT_WRITTEN=%s\n", outputPath.c_str());
    } else {
        std::printf("%s", json.str().c_str());
    }

    std::printf("GATE04_PASS=%d\n", gatePass ? 1 : 0);
    std::printf("ORIGINAL_SIZE=%llu\n", (unsigned long long)originalSize);
    std::printf("RECONSTRUCTED_SIZE=%llu\n", (unsigned long long)reconData.size());
    std::printf("SIZE_MATCH=%d\n", sizeMatch ? 1 : 0);
    std::printf("CONTENT_MATCH=%d\n", contentMatch ? 1 : 0);

    reader.close();
    return gatePass ? 0 : 1;
}
