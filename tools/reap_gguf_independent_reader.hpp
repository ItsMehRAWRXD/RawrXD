// reap_gguf_independent_reader.hpp — REAP P0-01: independent GGUF structural
// reader for validating REAP compressed exports WITHOUT reusing GGUFLoader
// (independence). Parses header + metadata KV + tensor directory from a raw
// buffer. CPU-only, no deps. Read-only; does not authorize or perform export.
#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace reap_gguf {

struct TensorInfo { std::string name; uint32_t n_dims = 0; std::vector<uint64_t> dims; uint32_t type = 0; uint64_t offset = 0; };
struct Header { uint32_t version = 0; uint64_t tensor_count = 0; uint64_t metadata_count = 0; std::vector<TensorInfo> tensors; std::string error; bool ok = false; };

struct Cursor {
    const uint8_t* p; size_t n; size_t i = 0; std::string err;
    bool need(size_t k) { if (err.size() || i + k > n) { if (!err.size()) err = "truncated"; return false; } return true; }
    bool u32(uint32_t& v) { if (!need(4)) return false; std::memcpy(&v, p + i, 4); i += 4; return true; }
    bool u64(uint64_t& v) { if (!need(8)) return false; std::memcpy(&v, p + i, 8); i += 8; return true; }
    bool str(std::string& s) { uint64_t len; if (!u64(len)) return false; if (len > (1ull << 28) || !need((size_t)len)) return false; s.assign((const char*)p + i, (size_t)len); i += (size_t)len; return true; }
};

// Skip one metadata value of the given GGUF type (we only need structure, not values).
static bool skip_value(Cursor& c, uint32_t type) {
    switch (type) {
        case 0: case 1: case 7: return c.need(1) && (c.i += 1, true);   // u8/i8/bool
        case 2: case 3: return c.need(2) && (c.i += 2, true);           // u16/i16
        case 4: case 5: case 6: return c.need(4) && (c.i += 4, true);   // u32/i32/f32
        case 8: { std::string s; return c.str(s); }                     // string
        case 9: { uint32_t et; uint64_t cnt; if (!c.u32(et) || !c.u64(cnt)) return false;
                  for (uint64_t k = 0; k < cnt; ++k) if (!skip_value(c, et)) return false; return true; } // array
        case 10: case 11: case 12: return c.need(8) && (c.i += 8, true); // u64/i64/f64
        default: c.err = "unsupported metadata type"; return false;
    }
}

inline Header parse(const uint8_t* buf, size_t len) {
    Header h; Cursor c{buf, len};
    char magic[4]; if (!c.need(4)) { h.error = c.err; return h; }
    std::memcpy(magic, buf, 4); c.i = 4;
    if (std::memcmp(magic, "GGUF", 4) != 0) { h.error = "bad magic"; return h; }
    if (!c.u32(h.version)) { h.error = c.err; return h; }
    if (h.version < 2 || h.version > 3) { h.error = "unsupported version"; return h; }
    if (!c.u64(h.tensor_count) || !c.u64(h.metadata_count)) { h.error = c.err; return h; }
    if (h.tensor_count > (1ull << 20) || h.metadata_count > (1ull << 20)) { h.error = "unreasonable counts"; return h; }
    for (uint64_t k = 0; k < h.metadata_count; ++k) {
        std::string key; uint32_t type;
        if (!c.str(key) || !c.u32(type) || !skip_value(c, type)) { h.error = c.err; return h; }
    }
    for (uint64_t t = 0; t < h.tensor_count; ++t) {
        TensorInfo ti;
        if (!c.str(ti.name) || !c.u32(ti.n_dims)) { h.error = c.err; return h; }
        if (ti.n_dims > 8) { h.error = "too many dims"; return h; }
        for (uint32_t d = 0; d < ti.n_dims; ++d) { uint64_t dim; if (!c.u64(dim)) { h.error = c.err; return h; } ti.dims.push_back(dim); }
        if (!c.u32(ti.type) || !c.u64(ti.offset)) { h.error = c.err; return h; }
        h.tensors.push_back(std::move(ti));
    }
    h.ok = true; return h;
}

} // namespace reap_gguf