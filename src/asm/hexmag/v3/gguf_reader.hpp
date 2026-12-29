// ============================================================================
// gguf_reader.hpp — Minimal GGUF tensor reader (test harness only, may use CRT)
// Reads GGUF header, KV metadata, and extracts tensor data by name.
// Supports F32 (type 0) and Q4_0 (type 2) tensor data types.
// Zero dependencies on Deep2/REAP infrastructure.
// ============================================================================
#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <map>
#include <stdexcept>
#include <cstdio>

struct GGUFValue {
    enum Type : uint32_t {
        UINT8 = 0, INT8 = 1, UINT16 = 2, INT16 = 3,
        UINT32 = 4, INT32 = 5, UINT64 = 6, INT64 = 7,
        F32 = 8, F64 = 9, BOOL = 10, STRING = 11,
        ARRAY = 12, UNKNOWN = 13,
    };
    Type type = UINT8;
    uint64_t as_u64 = 0;
    double as_f64 = 0.0;
    std::string as_str;
    std::vector<GGUFValue> as_arr;
};

struct GGUFTensorInfo {
    std::string name;
    uint32_t n_dims = 0;
    std::vector<uint64_t> dims;
    uint32_t data_type = 0;   // 0=F32, 1=F16, 2=Q4_0, ...
    uint64_t offset = 0;      // byte offset into data section
};

class GGUFReader {
public:
    GGUFReader() = default;
    ~GGUFReader() { close(); }

    // Open a GGUF file. Parses header + KV metadata + tensor info.
    // Does NOT load tensor data into RAM (bounded memory).
    bool open(const std::string& path);

    void close();

    // Number of tensors in the file.
    uint64_t tensor_count() const { return tensor_count_; }

    // Get tensor info by name (or empty if not found).
    bool find_tensor(const std::string& name, GGUFTensorInfo& out) const;

    // Read tensor data into a float* buffer (dequantized if needed).
    // Caller must ensure buffer has enough space for num_elements floats.
    bool read_tensor_f32(const GGUFTensorInfo& info, float* out) const;

    // Get raw file data pointer for a tensor (caller manages lifetime).
    bool read_raw(const GGUFTensorInfo& info, std::vector<uint8_t>& out) const;

    // Metadata accessors.
    const std::map<std::string, GGUFValue>& kv() const { return kv_; }

private:
    FILE* fp_ = nullptr;
    uint32_t version_ = 0;
    uint64_t tensor_count_ = 0;
    uint64_t kv_count_ = 0;
    uint64_t data_offset_ = 0;   // file offset where tensor data begins
    std::map<std::string, GGUFValue> kv_;
    std::vector<GGUFTensorInfo> tensors_;

    bool read_header();
    bool read_kv_pairs();
    bool read_tensor_infos();
    static uint64_t align32(uint64_t v) { return (v + 31) & ~31ULL; }
    static float q4_0_dequant_scale(uint16_t s) {  // f16 -> f32
        uint32_t bits = (uint32_t(s) << 16) | 0x0000;
        // half-precision: sign(1) exponent(5) mantissa(10)
        uint32_t sign = (bits >> 31) & 1;
        uint32_t exp = (bits >> 26) & 0x1F;
        uint32_t mant = bits & 0x3FF;
        if (exp == 0) {
            if (mant == 0) return sign ? -0.0f : 0.0f;
            // subnormal
            float m = (float)mant / 1024.0f;
            return sign ? -m * 5.960464477539063e-8f : m * 5.960464477539063e-8f;
        }
        if (exp == 31) {
            if (mant == 0) return sign ? -INFINITY : INFINITY;
            return NAN;
        }
        float m = 1.0f + (float)mant / 1024.0f;
        float e = (float)(1 << (int(exp) - 15));
        return sign ? -(m * e) : (m * e);
    }
};

// Read a null-terminated string from file at current position.
static bool read_cstr(FILE* fp, std::string& out) {
    out.clear();
    int ch;
    while ((ch = fgetc(fp)) != EOF) {
        if (ch == 0) return true;
        out.push_back(static_cast<char>(ch));
    }
    return false; // EOF without NUL
}

// Read a little-endian value of type T.
template <typename T>
static bool read_le(FILE* fp, T& out) {
    size_t n = fread(&out, sizeof(T), 1, fp);
    return n == 1;
}
