// ============================================================================
// inspect_gguf_fixed.cpp — GGUF tensor inspector with proper 64-bit file I/O
// ============================================================================
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <string>
#include <map>
#include <iostream>
#include <iomanip>

static const char* type_name(uint32_t t) {
    switch (t) {
        case 0: return "F32";
        case 1: return "F16";
        case 2: return "Q4_0";
        case 3: return "Q4_1";
        case 6: return "Q8_0";
        case 7: return "Q8_1";
        case 8: return "Q2_K";
        case 9: return "Q3_K";
        case 10: return "Q4_K";
        case 11: return "Q5_K";
        case 12: return "Q6_K";
        default: return "UNKNOWN";
    }
}

static bool read_le(FILE* fp, void* out, size_t size) {
    size_t n = fread(out, size, 1, fp);
    if (n != 1) {
        std::cerr << "SHORT READ at offset " << _ftelli64(fp) << std::endl;
        std::fflush(stderr);
    }
    return n == 1;
}

static bool read_cstr(FILE* fp, std::string& out, uint64_t max_len = 4096) {
    out.clear();
    for (uint64_t i = 0; i < max_len; ++i) {
        int ch = fgetc(fp);
        if (ch == EOF) {
            std::cerr << "EOF inside string at offset " << _ftelli64(fp) << std::endl;
            std::fflush(stderr);
            return false;
        }
        if (ch == 0) return true;
        out.push_back(static_cast<char>(ch));
    }
    std::cerr << "String too long at offset " << _ftelli64(fp) << std::endl;
    std::fflush(stderr);
    return false;
}

int main(int argc, char** argv) {
    const char* path = (argc > 1) ? argv[1] : "F:\\rawrxd\\gemma3-1b-Q2_K.gguf";

    std::cout << "Opening " << path << std::endl;
    std::fflush(stdout);

    FILE* fp = fopen(path, "rb");
    if (!fp) {
        std::cerr << "Cannot open " << path << std::endl;
        return 1;
    }
    std::cout << "Opened OK" << std::endl;
    std::fflush(stdout);

    char magic[4];
    if (fread(magic, 1, 4, fp) != 4 || memcmp(magic, "GGUF", 4) != 0) {
        std::cerr << "Not a GGUF file" << std::endl;
        fclose(fp);
        return 1;
    }
    std::cout << "Magic OK: GGUF" << std::endl;
    std::fflush(stdout);

    uint32_t version = 0;
    uint64_t tensor_count = 0, kv_count = 0;
    if (!read_le(fp, &version, 4)) { fclose(fp); return 1; }
    if (!read_le(fp, &tensor_count, 8)) { fclose(fp); return 1; }
    if (!read_le(fp, &kv_count, 8)) { fclose(fp); return 1; }

    std::cout << "Version: " << version << std::endl;
    std::cout << "Tensor count: " << tensor_count << std::endl;
    std::cout << "KV count: " << kv_count << std::endl;
    std::fflush(stdout);

    // Skip KV pairs using _fseeki64 for 64-bit offsets
    std::cout << "Skipping " << kv_count << " KV pairs..." << std::endl;
    std::fflush(stdout);
    for (uint64_t i = 0; i < kv_count; ++i) {
        std::string key;
        if (!read_cstr(fp, key)) {
            std::cerr << "Failed reading key " << i << std::endl;
            fclose(fp);
            return 1;
        }
        uint32_t vtype = 0;
        if (!read_le(fp, &vtype, 4)) break;

        switch (vtype) {
            case 0: case 1: case 2: case 3: {
                uint8_t v[2]; fread(v, 1, (vtype >= 2) ? 2 : 1, fp); break;
            }
            case 4: case 5: { uint32_t v; fread(&v, 4, 1, fp); break; }
            case 6: case 7: { int64_t v; fread(&v, 8, 1, fp); break; }
            case 8: { float v; fread(&v, 4, 1, fp); break; }
            case 9: { double v; fread(&v, 8, 1, fp); break; }
            case 10: { uint8_t v; fread(&v, 1, 1, fp); break; }
            case 11: {
                uint64_t len;
                if (!read_le(fp, &len, 8)) { fclose(fp); return 1; }
                if (len > 1000000000ULL) {
                    std::cerr << "String len too large: " << len << std::endl;
                    fclose(fp);
                    return 1;
                }
                if (_fseeki64(fp, (__int64)len, SEEK_CUR) != 0) {
                    std::cerr << "fseek failed for string skip" << std::endl;
                    fclose(fp);
                    return 1;
                }
                break;
            }
            case 12: {
                uint32_t at; uint64_t al;
                read_le(fp, &at, 4); read_le(fp, &al, 8);
                size_t es = 1;
                switch (at) {
                    case 4: case 5: case 8: es = 4; break;
                    case 6: case 7: case 9: es = 8; break;
                    case 0: case 1: case 2: case 3: case 10: es = 1; break;
                    default: es = 1; break;
                }
                uint64_t skip = al * es;
                if (_fseeki64(fp, (__int64)skip, SEEK_CUR) != 0) {
                    std::cerr << "fseek failed for array skip" << std::endl;
                    fclose(fp);
                    return 1;
                }
                break;
            }
            default: break;
        }
        if (i % 50 == 0) {
            std::cout << "  KV " << i << " key=" << key << " type=" << vtype << " offset=" << _ftelli64(fp) << std::endl;
            std::fflush(stdout);
        }
    }
    std::cout << "KV pairs skipped. Offset: " << _ftelli64(fp) << std::endl;
    std::fflush(stdout);

    // Read tensor infos
    std::cout << "Reading " << tensor_count << " tensor infos..." << std::endl;
    std::fflush(stdout);
    std::cout << std::left << std::setw(55) << "NAME"
              << std::setw(10) << "TYPE"
              << std::setw(8) << "NDIMS"
              << "DIMS" << std::endl;
    std::cout << std::string(80, '-') << std::endl;
    std::fflush(stdout);

    std::map<uint32_t, uint64_t> type_histogram;
    uint64_t shown = 0;
    for (uint64_t i = 0; i < tensor_count; ++i) {
        std::string name;
        if (!read_cstr(fp, name)) { std::cerr << "Failed reading tensor name " << i << std::endl; break; }
        uint32_t ndims = 0;
        if (!read_le(fp, &ndims, 4)) break;
        std::vector<uint64_t> dims(ndims);
        for (uint32_t j = 0; j < ndims; ++j) read_le(fp, &dims[j], 8);
        uint32_t dtype = 0;
        if (!read_le(fp, &dtype, 4)) break;
        uint64_t offset = 0;
        if (!read_le(fp, &offset, 8)) break;

        type_histogram[dtype]++;

        if (shown < 50 || dtype != 2) {
            std::cout << std::left << std::setw(55) << name
                      << std::setw(10) << type_name(dtype)
                      << std::setw(8) << ndims;
            for (uint32_t j = 0; j < ndims; ++j) std::cout << dims[j] << " ";
            std::cout << std::endl;
            shown++;
        }
    }
    std::cout << "Tensor infos read. Offset: " << _ftelli64(fp) << std::endl;
    std::fflush(stdout);

    std::cout << std::endl << "=== Type histogram ===" << std::endl;
    std::fflush(stdout);
    for (auto& kv : type_histogram) {
        std::cout << "  " << type_name(kv.first) << " (" << kv.first << "): " << kv.second << " tensors" << std::endl;
    }

    fclose(fp);
    return 0;
}
