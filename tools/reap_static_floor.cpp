// reap_static_floor.cpp — REAP static GPU-free feature audit.
// Reads GGUF header + tensor directory ONLY (no tensor payloads).
// Computes non-prunable (shared/non-expert) size floor from tensor metadata.
#include <windows.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

// Bytes occupied by `elems` elements of ggml type `t`.
// Block sizes / type sizes are taken verbatim from 3rdparty/ggml
// (ggml.h enum ggml_type + ggml-common.h block structs). MXFP4 (type 39)
// is 1 E8M0 scale byte + 16 packed nibbles = 17 bytes per 32 elements.
static uint64_t type_bytes(uint32_t t, uint64_t elems) {
    uint32_t blck = 1;
    uint64_t tsize = 4;
    switch (t) {
        case 0:  blck = 1;   tsize = 4;   break; // F32
        case 1:  blck = 1;   tsize = 2;   break; // F16
        case 2:  blck = 32;  tsize = 18;  break; // Q4_0
        case 3:  blck = 32;  tsize = 20;  break; // Q4_1
        case 6:  blck = 32;  tsize = 22;  break; // Q5_0
        case 7:  blck = 32;  tsize = 24;  break; // Q5_1
        case 8:  blck = 32;  tsize = 34;  break; // Q8_0
        case 9:  blck = 32;  tsize = 36;  break; // Q8_1
        case 10: blck = 256; tsize = 84;  break; // Q2_K
        case 11: blck = 256; tsize = 110; break; // Q3_K
        case 12: blck = 256; tsize = 144; break; // Q4_K
        case 13: blck = 256; tsize = 176; break; // Q5_K
        case 14: blck = 256; tsize = 210; break; // Q6_K
        case 15: blck = 256; tsize = 292; break; // Q8_K
        case 16: blck = 256; tsize = 66;  break; // IQ2_XXS
        case 17: blck = 256; tsize = 74;  break; // IQ2_XS
        case 18: blck = 256; tsize = 98;  break; // IQ3_XXS
        case 19: blck = 256; tsize = 50;  break; // IQ1_S
        case 20: blck = 32;  tsize = 18;  break; // IQ4_NL
        case 21: blck = 256; tsize = 110; break; // IQ3_S
        case 22: blck = 256; tsize = 82;  break; // IQ2_S
        case 23: blck = 256; tsize = 136; break; // IQ4_XS
        case 24: blck = 1;   tsize = 1;   break; // I8
        case 25: blck = 1;   tsize = 2;   break; // I16
        case 26: blck = 1;   tsize = 4;   break; // I32
        case 27: blck = 1;   tsize = 8;   break; // I64
        case 28: blck = 1;   tsize = 8;   break; // F64
        case 29: blck = 256; tsize = 56;  break; // IQ1_M
        case 30: blck = 1;   tsize = 2;   break; // BF16
        case 34: blck = 256; tsize = 54;  break; // TQ1_0
        case 35: blck = 256; tsize = 66;  break; // TQ2_0
        case 39: blck = 32;  tsize = 17;  break; // MXFP4
        default: blck = 1;   tsize = 4;   break;
    }
    uint64_t nblk = (elems + blck - 1) / blck;
    return nblk * tsize;
}

// Fixed on-disk size of a scalar GGUF value type (0 = variable/string).
static uint64_t scalar_size(uint32_t t) {
    switch (t) {
        case 0: case 1: case 7: return 1; // u8/i8/bool
        case 2: case 3:           return 2; // u16/i16
        case 4: case 5: case 6:   return 4; // u32/i32/f32
        case 10: case 11:         return 8; // u64/i64
        default:                  return 0; // string(8)/array(9)/unknown
    }
}

// Advance the file pointer by `n` bytes without reading them.
static bool skip_bytes(HANDLE h, uint64_t n) {
    if (n == 0) return true;
    LARGE_INTEGER dist;
    dist.QuadPart = (int64_t)n;
    return SetFilePointerEx(h, dist, nullptr, FILE_CURRENT) != FALSE;
}

int main(int argc, char** argv) {
    if (argc < 2) { std::printf("usage: reap_static_floor <model.gguf>\n"); return 2; }

    HANDLE h = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_READONLY, nullptr);
    if (h == INVALID_HANDLE_VALUE) { std::printf("{\"status\":\"OPEN_FAILED\"}\n"); return 1; }

    // Header: magic(4) + version(4) + tensor_count(8) + metadata_count(8)
    uint8_t header[24];
    DWORD rd = 0;
    if (!ReadFile(h, header, 24, &rd, nullptr) || rd != 24) {
        CloseHandle(h); std::printf("{\"status\":\"READ_FAILED\"}\n"); return 1;
    }

    uint32_t version = 0;
    uint64_t tensor_count = 0, metadata_count = 0;
    memcpy(&version, header + 4, 4);
    memcpy(&tensor_count, header + 8, 8);
    memcpy(&metadata_count, header + 16, 8);

    if (memcmp(header, "GGUF", 4) != 0) {
        CloseHandle(h); std::printf("{\"status\":\"BAD_MAGIC\"}\n"); return 1;
    }

    // Skip metadata: key(string) + type(u32) + value(var)
    for (uint64_t k = 0; k < metadata_count; ++k) {
        uint64_t key_len = 0;
        if (!ReadFile(h, &key_len, 8, &rd, nullptr) || rd != 8) {
            CloseHandle(h); std::printf("{\"status\":\"TRUNCATED_META\"}\n"); return 1;
        }
        if (!skip_bytes(h, key_len)) {
            CloseHandle(h); std::printf("{\"status\":\"TRUNCATED_META\"}\n"); return 1;
        }
        uint32_t vtype = 0;
        if (!ReadFile(h, &vtype, 4, &rd, nullptr) || rd != 4) {
            CloseHandle(h); std::printf("{\"status\":\"TRUNCATED_META\"}\n"); return 1;
        }
        if (vtype == 8) { // string
            uint64_t sl = 0;
            if (!ReadFile(h, &sl, 8, &rd, nullptr) || rd != 8) {
                CloseHandle(h); std::printf("{\"status\":\"TRUNCATED_META\"}\n"); return 1;
            }
            if (!skip_bytes(h, sl)) {
                CloseHandle(h); std::printf("{\"status\":\"TRUNCATED_META\"}\n"); return 1;
            }
        } else if (vtype == 9) { // array
            uint32_t et = 0;
            uint64_t cnt = 0;
            if (!ReadFile(h, &et, 4, &rd, nullptr) || rd != 4) {
                CloseHandle(h); std::printf("{\"status\":\"TRUNCATED_META\"}\n"); return 1;
            }
            if (!ReadFile(h, &cnt, 8, &rd, nullptr) || rd != 8) {
                CloseHandle(h); std::printf("{\"status\":\"TRUNCATED_META\"}\n"); return 1;
            }
            if (et == 8) { // array of strings: variable length each
                for (uint64_t e = 0; e < cnt; ++e) {
                    uint64_t sl = 0;
                    if (!ReadFile(h, &sl, 8, &rd, nullptr) || rd != 8) {
                        CloseHandle(h); std::printf("{\"status\":\"TRUNCATED_META\"}\n"); return 1;
                    }
                    if (!skip_bytes(h, sl)) {
                        CloseHandle(h); std::printf("{\"status\":\"TRUNCATED_META\"}\n"); return 1;
                    }
                }
            } else {
                uint64_t esz = scalar_size(et);
                if (esz == 0) esz = 4; // unknown element type: best-effort
                if (!skip_bytes(h, cnt * esz)) {
                    CloseHandle(h); std::printf("{\"status\":\"TRUNCATED_META\"}\n"); return 1;
                }
            }
        } else {
            uint64_t vsz = scalar_size(vtype);
            if (!skip_bytes(h, vsz)) {
                CloseHandle(h); std::printf("{\"status\":\"TRUNCATED_META\"}\n"); return 1;
            }
        }
    }

    uint64_t expert_bytes = 0, shared_bytes = 0;
    uint64_t expert_tensors = 0;

    for (uint64_t t = 0; t < tensor_count; ++t) {
        uint64_t name_len = 0;
        if (!ReadFile(h, &name_len, 8, &rd, nullptr) || rd != 8) {
            CloseHandle(h); std::printf("{\"status\":\"TRUNCATED_DIR\"}\n"); return 1;
        }
        std::vector<uint8_t> name_buf((size_t)name_len);
        if (name_len && (!ReadFile(h, name_buf.data(), (DWORD)name_len, &rd, nullptr) ||
                         (uint64_t)rd != name_len)) {
            CloseHandle(h); std::printf("{\"status\":\"TRUNCATED_DIR\"}\n"); return 1;
        }
        uint32_t n_dims = 0;
        if (!ReadFile(h, &n_dims, 4, &rd, nullptr) || rd != 4) {
            CloseHandle(h); std::printf("{\"status\":\"TRUNCATED_DIR\"}\n"); return 1;
        }
        uint64_t elems = 1;
        for (uint32_t d = 0; d < n_dims; ++d) {
            uint64_t dim = 0;
            if (!ReadFile(h, &dim, 8, &rd, nullptr) || rd != 8) {
                CloseHandle(h); std::printf("{\"status\":\"TRUNCATED_DIR\"}\n"); return 1;
            }
            elems *= dim;
        }
        uint32_t ty = 0;
        if (!ReadFile(h, &ty, 4, &rd, nullptr) || rd != 4) {
            CloseHandle(h); std::printf("{\"status\":\"TRUNCATED_DIR\"}\n"); return 1;
        }
        uint64_t off = 0;
        if (!ReadFile(h, &off, 8, &rd, nullptr) || rd != 8) {
            CloseHandle(h); std::printf("{\"status\":\"TRUNCATED_DIR\"}\n"); return 1;
        }
        (void)off;

        uint64_t bytes = type_bytes(ty, elems);
        std::string name;
        if (!name_buf.empty()) name.assign((const char*)name_buf.data(), name_buf.size());
        bool is_expert = name.find("expert") != std::string::npos ||
                         name.find("exps") != std::string::npos;
        if (is_expert) { expert_bytes += bytes; ++expert_tensors; }
        else shared_bytes += bytes;
    }

    uint64_t full = expert_bytes + shared_bytes;
    uint64_t floor = shared_bytes; // non-prunable: attention/embeddings/norms
    double ratio = floor > 0 ? (double)full / (double)floor : 0.0;
    const uint64_t target_16gb = 16ULL * 1024 * 1024 * 1024;
    bool feasible = floor <= target_16gb;

    std::printf("{\"status\":\"STATIC_OK\",\"implementation\":\"METADATA_ONLY\",\n");
    std::printf(" \"tensors\":%llu,\"expert_tensors\":%llu,\"expert_bytes\":%llu,\"shared_bytes\":%llu,\n",
                (unsigned long long)tensor_count, (unsigned long long)expert_tensors,
                (unsigned long long)expert_bytes, (unsigned long long)shared_bytes);
    std::printf(" \"floor_bytes\":%llu,\"full_bytes\":%llu,\"max_reduction_ratio\":%.3f,\n",
                (unsigned long long)floor, (unsigned long long)full, ratio);
    std::printf(" \"target_16gb_bytes\":%llu,\"target_16gb_feasible\":%s,\n",
                (unsigned long long)target_16gb, feasible ? "true" : "false");
    std::printf(" \"weights_read\":false,\"note\":\"metadata-only size floor; no tensor data read, no model load, no inference\"}\n");

    CloseHandle(h);
    return 0;
}