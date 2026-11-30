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
    bool str(std::string& s) { uint64_t len; if (!u64(len) || len > (1ull << 28) || !need((size_t)len)) return false; s.assign(reinterpret_cast<const char*>(p) + i, static_cast<size_t>(len)); i += static_cast<size_t>(len); return true; }
};

inline bool skip_value(Cursor& c, uint32_t type) {
    switch (type) {
        case 0: case 1: case 7: return c.need(1) && (c.i += 1, true);
        case 2: case 3: return c.need(2) && (c.i += 2, true);
        case 4: case 5: case 6: return c.need(4) && (c.i += 4, true);
        case 8: { std::string s; return c.str(s); }
        case 9: { uint32_t et; uint64_t count; if (!c.u32(et) || !c.u64(count) || count > (1ull << 20)) return false; for (uint64_t k = 0; k < count; ++k) if (!skip_value(c, et)) return false; return true; }
        case 10: case 11: case 12: return c.need(8) && (c.i += 8, true);
        default: c.err = "unsupported metadata type"; return false;
    }
}

inline Header parse(const uint8_t* buf, size_t len) {
    Header h; Cursor c{buf, len};
    if (!c.need(4) || std::memcmp(buf, "GGUF", 4) != 0) { h.error = c.err.empty() ? "bad magic" : c.err; return h; }
    c.i = 4;
    if (!c.u32(h.version) || h.version < 2 || h.version > 3 ||
        !c.u64(h.tensor_count) || !c.u64(h.metadata_count) ||
        h.tensor_count > (1ull << 20) || h.metadata_count > (1ull << 20)) {
        h.error = c.err.empty() ? "invalid header" : c.err; return h;
    }
    for (uint64_t k = 0; k < h.metadata_count; ++k) { std::string key; uint32_t type; if (!c.str(key) || !c.u32(type) || !skip_value(c, type)) { h.error = c.err; return h; } }
    h.tensors.reserve(static_cast<size_t>(h.tensor_count));
    for (uint64_t t = 0; t < h.tensor_count; ++t) {
        TensorInfo ti;
        if (!c.str(ti.name) || !c.u32(ti.n_dims) || ti.n_dims > 8) { h.error = c.err.empty() ? "invalid tensor descriptor" : c.err; return h; }
        for (uint32_t d = 0; d < ti.n_dims; ++d) { uint64_t dim; if (!c.u64(dim)) { h.error = c.err; return h; } ti.dims.push_back(dim); }
        if (!c.u32(ti.type) || !c.u64(ti.offset)) { h.error = c.err; return h; }
        h.tensors.push_back(std::move(ti));
    }
    h.ok = true; return h;
}

} // namespace reap_gguf
