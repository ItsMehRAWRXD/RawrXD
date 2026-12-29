// ============================================================================
// gguf_reader.cpp — GGUF reader implementation
// Reads GGUF header, KV metadata, and extracts tensor data by name.
// Supports F32 (type 0) and Q4_0 (type 2) tensor data types.
// Zero dependencies on Deep2/REAP infrastructure.
// ============================================================================
#include "gguf_reader.hpp"
#include <cstring>
#include <cmath>
#include <cstdio>

// Read a little-endian scalar of type T from file
template <typename T>
static bool read_le_raw(FILE* fp, T& out) {
    size_t n = fread(&out, sizeof(T), 1, fp);
    return n == 1;
}

// Read a GGUF string: uint64 length + bytes
static bool read_gguf_string(FILE* fp, std::string& out) {
    uint64_t len = 0;
    if (fread(&len, 8, 1, fp) != 1) return false;
    if (len > 4096) return false;
    out.clear();
    out.resize(len);
    if (len > 0 && fread(&out[0], 1, len, fp) != len) return false;
    return true;
}

bool GGUFReader::open(const std::string& path) {
    fp_ = std::fopen(path.c_str(), "rb");
    if (!fp_) return false;

    if (!read_header()) { close(); return false; }
    if (!read_kv_pairs()) { close(); return false; }
    if (!read_tensor_infos()) { close(); return false; }
    return true;
}

void GGUFReader::close() {
    if (fp_) { std::fclose(fp_); fp_ = nullptr; }
    tensors_.clear();
    kv_.clear();
    version_ = 0;
    tensor_count_ = 0;
    kv_count_ = 0;
    data_offset_ = 0;
}

bool GGUFReader::read_header() {
    // Magic: "GGUF" (4 bytes)
    char magic[4];
    if (fread(magic, 1, 4, fp_) != 4) return false;
    if (memcmp(magic, "GGUF", 4) != 0) return false;

    // Version (uint32)
    uint32_t version = 0;
    if (fread(&version, 4, 1, fp_) != 1) return false;
    version_ = version;
    if (version_ != 3) return false;

    // Tensor count (uint64)
    uint64_t tensor_count = 0;
    if (fread(&tensor_count, 8, 1, fp_) != 1) return false;
    tensor_count_ = tensor_count;

    // KV count (uint64)
    uint64_t kv_count = 0;
    if (fread(&kv_count, 8, 1, fp_) != 1) return false;
    kv_count_ = kv_count;

    fprintf(stderr, "GGUF tensor_count=%llu kv_count=%llu\n",
            (unsigned long long)tensor_count_, (unsigned long long)kv_count_);
    return true;
}

bool GGUFReader::read_kv_pairs() {
    for (uint64_t i = 0; i < kv_count_; ++i) {
        long kv_offset = ftell(fp_);

        // Key: GGUF string = uint64 length + bytes (NOT null-terminated)
        uint64_t key_len = 0;
        if (fread(&key_len, 8, 1, fp_) != 1) {
            fprintf(stderr, "GGUF KV[%llu] offset=%ld READ_KEY_LEN_FAILED\n",
                    (unsigned long long)i, kv_offset);
            return false;
        }
        if (key_len > 4096) {
            fprintf(stderr, "GGUF KV[%llu] offset=%ld key_len=%llu TOO_LARGE\n",
                    (unsigned long long)i, kv_offset, (unsigned long long)key_len);
            return false;
        }
        std::string key;
        key.resize(key_len);
        if (key_len > 0 && fread(&key[0], 1, key_len, fp_) != key_len) {
            fprintf(stderr, "GGUF KV[%llu] offset=%ld READ_KEY_DATA_FAILED len=%llu\n",
                    (unsigned long long)i, kv_offset, (unsigned long long)key_len);
            return false;
        }

        // Value type (uint32)
        uint32_t vtype = 0;
        if (fread(&vtype, 4, 1, fp_) != 1) {
            fprintf(stderr, "GGUF KV[%llu] offset=%ld key='%s' READ_VTYPE_FAILED\n",
                    (unsigned long long)i, kv_offset, key.c_str());
            return false;
        }

        GGUFValue val;
        val.type = (GGUFValue::Type)vtype;

        fprintf(stderr, "GGUF KV[%llu] offset=%ld key='%s' vtype=%u",
                (unsigned long long)i, kv_offset, key.c_str(), vtype);

        long value_offset = ftell(fp_);

        switch (vtype) {
            case GGUFValue::UINT8:  { uint8_t v; if (fread(&v, 1, 1, fp_) != 1) return false; val.as_u64 = v; break; }
            case GGUFValue::INT8:   { int8_t v;  if (fread(&v, 1, 1, fp_) != 1) return false; val.as_u64 = (uint64_t)(uint8_t)v; break; }
            case GGUFValue::UINT16: { uint16_t v; if (fread(&v, 2, 1, fp_) != 1) return false; val.as_u64 = v; break; }
            case GGUFValue::INT16:  { int16_t v;  if (fread(&v, 2, 1, fp_) != 1) return false; val.as_u64 = (uint64_t)(uint16_t)v; break; }
            case GGUFValue::UINT32: { uint32_t v; if (fread(&v, 4, 1, fp_) != 1) return false; val.as_u64 = v; break; }
            case GGUFValue::INT32:  { int32_t v;  if (fread(&v, 4, 1, fp_) != 1) return false; val.as_u64 = (uint64_t)(uint32_t)v; break; }
            case GGUFValue::F32:    {
                uint8_t raw[4];
                long v_offset = ftell(fp_);
                for (int j = 0; j < 4; j++) {
                    int c = fgetc(fp_);
                    if (c == EOF) return false;
                    raw[j] = (uint8_t)c;
                    long f32_after_getc = ftell(fp_);
                    fprintf(stderr, " [F32_byte_%d: before=%ld after=%ld]", j, v_offset, f32_after_getc);
                }
                float v;
                memcpy(&v, raw, 4);
                val.as_f64 = v;
                long f32_after = ftell(fp_);
                fprintf(stderr, " [F32_total: before=%ld after=%ld delta=%ld]", v_offset, f32_after, f32_after - v_offset);
                break;
            }
            case GGUFValue::BOOL:   { uint8_t v; if (fread(&v, 1, 1, fp_) != 1) return false; val.as_u64 = v; break; }
            case GGUFValue::STRING: {
                uint64_t len = 0;
                if (fread(&len, 8, 1, fp_) != 1) return false;
                val.as_str.resize(len);
                if (len > 0 && fread(&val.as_str[0], 1, len, fp_) != len) return false;
                break;
            }
            case GGUFValue::ARRAY: {
                uint32_t arr_type = 0;
                uint64_t arr_len = 0;
                if (fread(&arr_type, 4, 1, fp_) != 1) return false;
                if (fread(&arr_len, 8, 1, fp_) != 1) return false;
                val.as_arr.resize(arr_len);
                for (uint64_t j = 0; j < arr_len; ++j) {
                    switch (arr_type) {
                        case GGUFValue::UINT8: { uint8_t v; fread(&v, 1, 1, fp_); break; }
                        case GGUFValue::INT32: { int32_t v; fread(&v, 4, 1, fp_); break; }
                        case GGUFValue::UINT32: { uint32_t v; fread(&v, 4, 1, fp_); break; }
                        case GGUFValue::INT64: { int64_t v; fread(&v, 8, 1, fp_); break; }
                        case GGUFValue::UINT64: { uint64_t v; fread(&v, 8, 1, fp_); break; }
                        case GGUFValue::F32: { float v; fread(&v, 4, 1, fp_); break; }
                        case GGUFValue::F64: { double v; fread(&v, 8, 1, fp_); break; }
                        default: break;
                    }
                }
                break;
            }
            default: break; // skip unknown types
        }
        kv_[key] = val;
        long kv_end = ftell(fp_);
        fprintf(stderr, " -> end_offset=%ld\n", kv_end);
    }
    return true;
}

bool GGUFReader::read_tensor_infos() {
    tensors_.resize(tensor_count_);
    for (uint64_t i = 0; i < tensor_count_; ++i) {
        GGUFTensorInfo& info = tensors_[i];

        long t_offset = ftell(fp_);

        // Name: GGUF string = uint64 length + bytes (NOT null-terminated)
        uint64_t name_len = 0;
        if (fread(&name_len, 8, 1, fp_) != 1) return false;
        if (name_len > 4096) {
            fprintf(stderr, "GGUF Tensor[%llu] offset=%ld name_len=%llu TOO_LARGE\n",
                    (unsigned long long)i, t_offset, (unsigned long long)name_len);
            return false;
        }
        info.name.resize(name_len);
        if (name_len > 0 && fread(&info.name[0], 1, name_len, fp_) != name_len) {
            fprintf(stderr, "GGUF Tensor[%llu] offset=%ld READ_NAME_DATA_FAILED len=%llu\n",
                    (unsigned long long)i, t_offset, (unsigned long long)name_len);
            return false;
        }

        // n_dims (uint32)
        if (fread(&info.n_dims, 4, 1, fp_) != 1) return false;

        // dims (n_dims * uint64 for v3)
        info.dims.resize(info.n_dims);
        for (uint32_t j = 0; j < info.n_dims; ++j) {
            if (fread(&info.dims[j], 8, 1, fp_) != 1) return false;
        }

        // data_type (uint32)
        if (fread(&info.data_type, 4, 1, fp_) != 1) return false;

        // offset (uint64)
        if (fread(&info.offset, 8, 1, fp_) != 1) return false;

        long t_end = ftell(fp_);
        fprintf(stderr, "GGUF Tensor[%llu] offset=%ld name='%s' ndims=%u type=%u tensor_offset=%llu end=%ld\n",
                (unsigned long long)i, t_offset, info.name.c_str(), info.n_dims, info.data_type,
                (unsigned long long)info.offset, t_end);
    }

    // After tensor infos, data section starts. Align to 32 bytes.
    long pos = std::ftell(fp_);
    data_offset_ = align32((uint64_t)pos);

    fprintf(stderr, "GGUF data_section_offset=%ld\n", (long)data_offset_);

    return true;
}

bool GGUFReader::find_tensor(const std::string& name, GGUFTensorInfo& out) const {
    for (const auto& t : tensors_) {
        if (t.name == name) { out = t; return true; }
    }
    return false;
}

bool GGUFReader::read_raw(const GGUFTensorInfo& info, std::vector<uint8_t>& out) const {
    if (!fp_) return false;

    uint64_t nelements = 1;
    for (uint64_t d : info.dims) nelements *= d;

    size_t elem_size = 0;
    switch (info.data_type) {
        case 0: elem_size = 4; break;  // F32
        case 1: elem_size = 2; break;  // F16
        case 2: elem_size = nelements / 2 + (nelements % 2); break; // Q4_0: 4 bits per value + scale
        default: return false;
    }

    // Q4_0 has block structure: each block of 32 values has scale(2) + data(16) = 18 bytes
    if (info.data_type == 2) {
        uint64_t nblocks = (nelements + 31) / 32;
        elem_size = (size_t)(nblocks * 18);
    }

    out.resize(elem_size);
    uint64_t abs_offset = data_offset_ + info.offset;
    if (std::fseek(fp_, (long)abs_offset, SEEK_SET) != 0) return false;
    return fread(out.data(), 1, elem_size, fp_) == elem_size;
}

bool GGUFReader::read_tensor_f32(const GGUFTensorInfo& info, float* out) const {
    std::vector<uint8_t> raw;
    if (!read_raw(info, raw)) return false;

    uint64_t nelements = 1;
    for (uint64_t d : info.dims) nelements *= d;

    if (info.data_type == 0) { // F32
        if (raw.size() < nelements * sizeof(float)) return false;
        std::memcpy(out, raw.data(), nelements * sizeof(float));
        return true;
    }

    if (info.data_type == 2) { // Q4_0
        const uint8_t* p = raw.data();
        uint64_t nblocks = (nelements + 31) / 32;
        uint64_t idx = 0;
        for (uint64_t b = 0; b < nblocks && idx < nelements; ++b) {
            uint16_t scale_raw;
            std::memcpy(&scale_raw, p, 2);
            p += 2;
            float scale = q4_0_dequant_scale(scale_raw);
            for (int j = 0; j < 32 && idx < nelements; ++j) {
                uint8_t byte = p[j / 2];
                uint8_t nibble = (j % 2 == 0) ? (byte & 0x0F) : (byte >> 4);
                int8_t val = (int8_t)(nibble - 8); // Q4_0: signed with offset 8
                out[idx++] = (float)val * scale;
            }
            p += 16;
        }
        return true;
    }

    return false; // unsupported type
}