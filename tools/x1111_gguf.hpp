#pragma once
// Bounds-checked GGUF tensor index and batched X1111 round trips for the
// command-line tools and tests.
#include "../src/asm/x1111/x1111.h"

#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace x1111gguf {

struct Tensor {
    std::string name;
    uint32_t type = 0;
    uint64_t offset = 0;  // absolute file offset
    uint64_t bytes = 0;
};

struct Index {
    uint64_t fileBytes = 0;
    std::vector<Tensor> tensors;
};

inline uint64_t unitBytes(uint32_t t) { return t == 0 ? 4 : t == 12 ? 144 : t == 14 ? 210 : 0; }

class Reader {
public:
    explicit Reader(const std::string& path) : f(path, std::ios::binary) {
        if (!f) { ok = false; return; }
        f.seekg(0, std::ios::end);
        size = static_cast<uint64_t>(f.tellg());
        f.seekg(0);
    }
    bool read(void* dst, uint64_t n) {
        if (!ok || n > size - pos) return ok = false;
        f.read(static_cast<char*>(dst), static_cast<std::streamsize>(n));
        pos += n;
        return ok = static_cast<bool>(f);
    }
    uint64_t u64() { uint64_t v = 0; read(&v, 8); return v; }
    uint32_t u32() { uint32_t v = 0; read(&v, 4); return v; }
    void skip(uint64_t n) {
        if (!ok || n > size - pos) { ok = false; return; }
        pos += n;
        f.seekg(static_cast<std::streamoff>(pos));
    }
    std::string str() {
        const uint64_t n = u64();
        if (!ok || n > (1u << 20)) { ok = false; return {}; }
        std::string s(static_cast<size_t>(n), '\0');
        if (n) read(&s[0], n);
        return s;
    }
    void skipValue(uint32_t t, int depth = 0) {
        if (t == 8) { skip(u64()); return; }
        if (t == 9) {
            const uint32_t e = u32();
            const uint64_t n = u64();
            if (depth > 4 || n > size) { ok = false; return; }
            if (e == 8 || e == 9) { for (uint64_t i = 0; i < n && ok; ++i) skipValue(e, depth + 1); }
            else skipFixed(e, n);
            return;
        }
        skipFixed(t, 1);
    }
    void skipFixed(uint32_t t, uint64_t n) {
        static const uint64_t widths[] = {1, 1, 2, 2, 4, 4, 4, 1, 0, 0, 8, 8, 8};
        if (t > 12 || !widths[t]) { ok = false; return; }
        skip(widths[t] * n);
    }
    std::ifstream f;
    uint64_t size = 0, pos = 0;
    bool ok = true;
};

// Returns 0 on success, 2 for a bad header, 3 for bad metadata, 4 for a bad tensor.
inline int readIndex(const std::string& path, Index& index) {
    Reader r(path);
    char magic[4] = {};
    if (!r.read(magic, 4) || std::memcmp(magic, "GGUF", 4) != 0) return 2;
    const uint32_t version = r.u32();
    if (version != 2 && version != 3) return 2;
    const uint64_t nt = r.u64(), nm = r.u64();
    if (!r.ok || nt > r.size || nm > r.size) return 2;
    uint64_t align = 32;
    for (uint64_t i = 0; i < nm; ++i) {
        const std::string key = r.str();
        const uint32_t t = r.u32();
        if (key == "general.alignment" && t == 4) align = r.u32();
        else r.skipValue(t);
        if (!r.ok) return 3;
    }
    if (!align || (align & (align - 1))) return 3;
    index.tensors.clear();
    index.fileBytes = r.size;
    for (uint64_t i = 0; i < nt; ++i) {
        Tensor t;
        t.name = r.str();
        const uint32_t nd = r.u32();
        if (!r.ok || nd > 4) return 4;
        uint64_t elems = 1;
        for (uint32_t d = 0; d < nd; ++d) {
            const uint64_t v = r.u64();
            if (v && elems > (uint64_t(1) << 50) / v) return 4;
            elems *= v;
        }
        t.type = r.u32();
        t.offset = r.u64();
        const uint64_t unit = unitBytes(t.type);
        if (!r.ok || !unit || (t.type != 0 && elems % 256)) return 4;
        t.bytes = t.type == 0 ? elems * 4 : elems / 256 * unit;
        index.tensors.push_back(t);
    }
    const uint64_t data = (r.pos + align - 1) & ~(align - 1);
    for (Tensor& t : index.tensors) {
        if (data > r.size || t.offset > r.size - data || t.bytes > r.size - data - t.offset) return 4;
        t.offset += data;
    }
    return 0;
}

// Splits and rejoins a chunk through the MASM kernels.
inline bool roundTrip(uint32_t type, const uint8_t* src, uint8_t* mid, uint8_t* dst, uint64_t n) {
    int rc;
    if (type == 0) rc = X1111_F32_PlaneSplit(src, mid, n / 4, n) || X1111_F32_PlaneJoin(mid, dst, n / 4, n);
    else if (type == 12) rc = X1111_BatchApply(X1111_Q4K_Split, src, mid, n / 144, 144, n) ||
                              X1111_BatchApply(X1111_Q4K_Join, mid, dst, n / 144, 144, n);
    else if (type == 14) rc = X1111_BatchApply(X1111_Q6K_PlaneSplitFast, src, mid, n / 210, 210, n) ||
                              X1111_BatchApply(X1111_Q6K_PlaneJoinFast, mid, dst, n / 210, 210, n);
    else return false;
    return rc == 0 && std::memcmp(src, dst, static_cast<size_t>(n)) == 0;
}

constexpr uint64_t CHUNK_UNITS = 8192;

}  // namespace x1111gguf
