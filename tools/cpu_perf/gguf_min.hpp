// ============================================================================
// gguf_min.hpp - minimal self-contained GGUF v2/v3 reader (header + tensor dir)
// ----------------------------------------------------------------------------
// Adapted from tools/deep2_token_profiler.cpp (same repo) so the CPU profiling
// harness reads REAL quantized weights and the REAL tokenizer vocabulary out of
// a real .gguf file. No repo loader dependency, memory-maps the payload.
// ============================================================================
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "ggml.h"

namespace cpuprof {

enum GGUFValueType : uint32_t {
    GGUF_UINT8 = 0, GGUF_INT8 = 1, GGUF_UINT16 = 2, GGUF_INT16 = 3,
    GGUF_UINT32 = 4, GGUF_INT32 = 5, GGUF_FLOAT32 = 6, GGUF_BOOL = 7,
    GGUF_STRING = 8, GGUF_ARRAY = 9, GGUF_UINT64 = 10, GGUF_INT64 = 11,
    GGUF_FLOAT64 = 12
};

inline ggml_type gguf_to_ggml_type(uint32_t t) {
    switch (t) {
        case 0:  return GGML_TYPE_F32;
        case 1:  return GGML_TYPE_F16;
        case 2:  return GGML_TYPE_Q4_0;
        case 3:  return GGML_TYPE_Q4_1;
        case 6:  return GGML_TYPE_Q5_0;
        case 7:  return GGML_TYPE_Q5_1;
        case 8:  return GGML_TYPE_Q8_0;
        case 9:  return GGML_TYPE_Q8_1;
        case 10: return GGML_TYPE_Q2_K;
        case 11: return GGML_TYPE_Q3_K;
        case 12: return GGML_TYPE_Q4_K;
        case 13: return GGML_TYPE_Q5_K;
        case 14: return GGML_TYPE_Q6_K;
        case 15: return GGML_TYPE_Q8_K;
        case 30: return GGML_TYPE_BF16;
        default: return GGML_TYPE_COUNT;
    }
}

struct GgufFile {
    const uint8_t* base = nullptr;
    size_t size = 0;
    size_t pos = 0;
    uint32_t version = 0;
    uint64_t tensor_count = 0;
    uint64_t kv_count = 0;
    size_t data_start = 0;

    struct Tensor {
        std::string name;
        std::vector<uint64_t> dims;
        uint32_t type = 0;
        uint64_t rel_offset = 0;
        const uint8_t* data = nullptr;
        size_t bytes = 0;
        ggml_type gtype = GGML_TYPE_COUNT;
    };
    std::unordered_map<std::string, Tensor> tensors;

    // captured tokenizer metadata
    std::vector<std::string> tok_tokens, tok_merges;
    std::vector<float> tok_scores;
    std::string tok_model;
    int bos_id = 1, eos_id = 2, unk_id = 0;

    bool need(size_t n) const { return pos + n <= size; }
    template <typename T> T readLE() {
        if (!need(sizeof(T))) { pos = size; return T{}; }
        T v{}; std::memcpy(&v, base + pos, sizeof(T)); pos += sizeof(T); return v;
    }
    std::string readString() {
        uint64_t len = readLE<uint64_t>();
        std::string out;
        if (!need((size_t)len)) { pos = size; return out; }
        out.assign(reinterpret_cast<const char*>(base + pos), (size_t)len);
        pos += (size_t)len;
        return out;
    }

    bool open(const std::string& path) {
#ifdef _WIN32
        HANDLE h = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER sz{};
        if (!GetFileSizeEx(h, &sz)) { CloseHandle(h); return false; }
        HANDLE m = CreateFileMappingA(h, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (!m) { CloseHandle(h); return false; }
        base = static_cast<const uint8_t*>(MapViewOfFile(m, FILE_MAP_READ, 0, 0, static_cast<SIZE_T>(sz.QuadPart)));
        map_ = m; size = static_cast<size_t>(sz.QuadPart);
#else
        int fd = ::open(path.c_str(), O_RDONLY);
        if (fd < 0) return false;
        struct stat st{};
        if (::fstat(fd, &st) != 0) { ::close(fd); return false; }
        size = (size_t)st.st_size;
        base = static_cast<const uint8_t*>(::mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0));
        fd_ = fd;
#endif
        return base != nullptr;
    }
    void close() {
#ifdef _WIN32
        if (base) UnmapViewOfFile(base);
        if (map_) CloseHandle(map_);
#else
        if (base && base != MAP_FAILED) ::munmap(const_cast<uint8_t*>(base), size);
        if (fd_ >= 0) ::close(fd_);
#endif
        base = nullptr;
    }

    // read one scalar typed value; used for float score arrays
    double readScalar(uint32_t type) {
        switch (type) {
            case GGUF_UINT8: return (double)readLE<uint8_t>();
            case GGUF_INT8: return (double)readLE<int8_t>();
            case GGUF_UINT16: return (double)readLE<uint16_t>();
            case GGUF_INT16: return (double)readLE<int16_t>();
            case GGUF_UINT32: return (double)readLE<uint32_t>();
            case GGUF_INT32: return (double)readLE<int32_t>();
            case GGUF_FLOAT32: return (double)readLE<float>();
            case GGUF_UINT64: return (double)readLE<uint64_t>();
            case GGUF_INT64: return (double)readLE<int64_t>();
            case GGUF_FLOAT64: return readLE<double>();
            default: return 0.0;
        }
    }
    bool skipValue(uint32_t type, int depth, const std::string* key = nullptr) {
        if (depth > 8) return false;
        if (type == GGUF_STRING) {
            std::string s = readString();
            if (key && *key == "tokenizer.ggml.model") tok_model = s;
            return pos <= size;
        }
        if (type == GGUF_ARRAY) {
            uint32_t et = readLE<uint32_t>();
            uint64_t n = readLE<uint64_t>();
            const bool want_tok = key && (*key == "tokenizer.ggml.tokens");
            const bool want_merge = key && (*key == "tokenizer.ggml.merges");
            const bool want_score = key && (*key == "tokenizer.ggml.scores");
            if (want_tok) tok_tokens.reserve((size_t)(n < 500000 ? n : 0));
            if (want_merge) tok_merges.reserve((size_t)(n < 500000 ? n : 0));
            if (want_score) tok_scores.reserve((size_t)(n < 500000 ? n : 0));
            for (uint64_t i = 0; i < n; ++i) {
                if (et == GGUF_STRING) {
                    std::string s = readString();
                    if (want_tok) tok_tokens.push_back(std::move(s));
                    else if (want_merge) tok_merges.push_back(std::move(s));
                } else if (want_score) {
                    tok_scores.push_back((float)readScalar(et));
                } else {
                    if (!skipValue(et, depth + 1)) return false;
                }
            }
            return pos <= size;
        }
        // scalar
        switch (type) {
            case GGUF_UINT8: case GGUF_INT8: case GGUF_BOOL: pos += 1; break;
            case GGUF_UINT16: case GGUF_INT16: pos += 2; break;
            case GGUF_UINT32: case GGUF_INT32: case GGUF_FLOAT32: {
                if (type == GGUF_INT32 && key) {
                    int32_t v = readLE<int32_t>();
                    if (*key == "tokenizer.ggml.bos_token_id") bos_id = v;
                    else if (*key == "tokenizer.ggml.eos_token_id") eos_id = v;
                    else if (*key == "tokenizer.ggml.unknown_token_id") unk_id = v;
                } else pos += 4;
                break;
            }
            case GGUF_UINT64: case GGUF_INT64: case GGUF_FLOAT64: pos += 8; break;
            default: return false;
        }
        return need(0);
    }

    bool parse() {
        if (!need(24)) return false;
        uint32_t magic = readLE<uint32_t>();
        if (magic != 0x46554747u) return false;
        version = readLE<uint32_t>();
        tensor_count = readLE<uint64_t>();
        kv_count = readLE<uint64_t>();
        uint64_t alignment = 32;
        for (uint64_t i = 0; i < kv_count; ++i) {
            if (!need(8)) return false;
            std::string key = readString();
            if (pos >= size) return false;
            uint32_t type = readLE<uint32_t>();
            if (key == "general.alignment" && type == GGUF_UINT32) { alignment = readLE<uint32_t>(); if (!alignment) alignment = 32; continue; }
            if (!alignment) alignment = 32;
            if (!skipValue(type, 0, &key)) return false;
        }
        uint64_t max_end = 0;
        for (uint64_t i = 0; i < tensor_count; ++i) {
            Tensor t;
            t.name = readString();
            uint32_t n_dims = readLE<uint32_t>();
            if (n_dims == 0 || n_dims > 4) return false;
            t.dims.resize(n_dims);
            for (auto& d : t.dims) d = readLE<uint64_t>();
            t.type = readLE<uint32_t>();
            t.rel_offset = readLE<uint64_t>();
            t.gtype = gguf_to_ggml_type(t.type);
            if (t.gtype == GGML_TYPE_COUNT) return false;
            const ggml_type_traits* tr = ggml_get_type_traits(t.gtype);
            if (!tr || tr->blck_size == 0) return false;
            uint64_t blocks = (t.dims[0] + (uint64_t)tr->blck_size - 1) / (uint64_t)tr->blck_size;
            for (uint32_t d = 1; d < n_dims; ++d) blocks *= t.dims[d];
            t.bytes = (size_t)(blocks * (uint64_t)tr->type_size);
            if (t.bytes == 0) return false;
            tensors.emplace(t.name, t);
            if (t.rel_offset + t.bytes > max_end) max_end = t.rel_offset + t.bytes;
        }
        data_start = (pos + (alignment - 1)) & ~(alignment - 1);
        if (data_start + max_end > size) return false;
        for (auto& kv : tensors) kv.second.data = base + data_start + kv.second.rel_offset;
        return true;
    }

    const Tensor* find(const char* name) const {
        auto it = tensors.find(name);
        return it == tensors.end() ? nullptr : &it->second;
    }

#ifdef _WIN32
    HANDLE map_ = nullptr;
#else
    int fd_ = -1;
#endif
};

} // namespace cpuprof