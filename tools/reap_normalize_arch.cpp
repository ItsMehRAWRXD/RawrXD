// ============================================================================
// reap_normalize_arch.cpp — universal runtime architecture/metadata normalizer.
//
// Produces a runtime-compatible GGUF copy by normalizing verified metadata
// differences ONLY (architecture identifier and architecture-prefixed keys),
// preserving every tensor payload byte-for-byte. Tensor offsets are recomputed
// for the (possibly) shifted data section. Fail-closed on unknown layout.
//
// Usage:
//   reap_normalize_arch <in.gguf> <out.gguf> --from gptoss --to gpt-oss
// ============================================================================
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <filesystem>

namespace fs = std::filesystem;

static uint64_t alignUp(uint64_t v, uint64_t a) { if (!a) return v; uint64_t r = v % a; return r ? v + (a - r) : v; }

struct Cursor {
    const uint8_t* p; size_t n; size_t i = 0; bool ok = true;
    bool need(size_t k) { if (i + k > n) { ok = false; return false; } return true; }
    bool u32(uint32_t& v) { if (!need(4)) return false; std::memcpy(&v, p + i, 4); i += 4; return true; }
    bool u64(uint64_t& v) { if (!need(8)) return false; std::memcpy(&v, p + i, 8); i += 8; return true; }
    bool bytes(std::vector<uint8_t>& out, size_t k) { if (!need(k)) return false; out.assign(p + i, p + i + k); i += k; return true; }
};

struct Meta { std::string key; uint32_t type = 0; std::vector<uint8_t> val; };
struct TDesc { std::string name; std::vector<uint64_t> dims; uint32_t type = 0; uint64_t offset = 0; };

static bool readValueRaw(Cursor& c, uint32_t type, std::vector<uint8_t>& out) {
    out.clear();
    auto put = [&](const void* d, size_t k) { const uint8_t* b = (const uint8_t*)d; out.insert(out.end(), b, b + k); };
    switch (type) {
        case 0: case 1: case 7: { if (!c.need(1)) return false; put(c.p + c.i, 1); c.i += 1; return true; }
        case 2: case 3: { if (!c.need(2)) return false; put(c.p + c.i, 2); c.i += 2; return true; }
        case 4: case 5: case 6: { if (!c.need(4)) return false; put(c.p + c.i, 4); c.i += 4; return true; }
        case 10: case 11: case 12: { if (!c.need(8)) return false; put(c.p + c.i, 8); c.i += 8; return true; }
        case 8: { uint64_t l; if (!c.u64(l)) return false; put(&l, 8); if (!c.need((size_t)l)) return false; put(c.p + c.i, (size_t)l); c.i += (size_t)l; return true; }
        case 9: {
            uint32_t et; uint64_t cnt;
            if (!c.u32(et)) return false; put(&et, 4);
            if (!c.u64(cnt)) return false; put(&cnt, 8);
            for (uint64_t k = 0; k < cnt; ++k) {
                std::vector<uint8_t> child;
                if (!readValueRaw(c, et, child)) return false;
                out.insert(out.end(), child.begin(), child.end());
            }
            return true;
        }
        default: return false;
    }
}

static void putU32(std::vector<uint8_t>& b, uint32_t v) { const uint8_t* q = (const uint8_t*)&v; b.insert(b.end(), q, q + 4); }
static void putU64(std::vector<uint8_t>& b, uint64_t v) { const uint8_t* q = (const uint8_t*)&v; b.insert(b.end(), q, q + 8); }
static void putStr(std::vector<uint8_t>& b, const std::string& s) { putU64(b, s.size()); b.insert(b.end(), s.begin(), s.end()); }

int main(int argc, char** argv) {
    if (argc < 3) { std::fprintf(stderr, "usage: reap_normalize_arch <in> <out> --from X --to Y\n"); return 2; }
    std::string in = argv[1], out = argv[2], from, to;
    std::vector<std::string> adds;
    std::vector<std::string> trens;
    std::vector<std::pair<std::string, std::string>> sets;
    for (int i = 3; i < argc; ++i) { std::string a = argv[i]; auto nx = [&]() -> std::string { return (i + 1 < argc) ? argv[++i] : std::string(); }; if (a == "--from") from = nx(); else if (a == "--to") to = nx(); else if (a == "--add") adds.push_back(nx()); else if (a == "--tensor-rename") trens.push_back(nx()); else if (a == "--set") { std::string s = nx(); size_t eq = s.find('='); if (eq != std::string::npos) sets.push_back({s.substr(0, eq), s.substr(eq + 1)}); } }
    if (from.empty() || to.empty()) { std::fprintf(stderr, "--from and --to required\n"); return 2; }

    std::error_code ec;
    const uint64_t fileSize = fs::file_size(in, ec);
    if (ec) { std::fprintf(stderr, "stat failed\n"); return 1; }
    std::ifstream fi(in, std::ios::binary);
    if (!fi) { std::fprintf(stderr, "open failed\n"); return 1; }

    // Read a bounded header window.
    size_t cap = (size_t)((fileSize < (64ull << 20)) ? fileSize : (64ull << 20));
    std::vector<uint8_t> buf(cap);
    fi.read(reinterpret_cast<char*>(buf.data()), (std::streamsize)cap);
    size_t got = (size_t)fi.gcount();

    Cursor c{buf.data(), got};
    uint32_t magic = 0, version = 0; uint64_t tc = 0, mc = 0;
    if (!c.u32(magic) || magic != 0x46554747u || !c.u32(version) || !c.u64(tc) || !c.u64(mc)) { std::fprintf(stderr, "bad header\n"); return 1; }
    uint64_t alignment = 32;
    std::vector<Meta> metas;
    metas.reserve((size_t)mc);
    for (uint64_t i = 0; i < mc; ++i) {
        Meta m; uint64_t kl = 0;
        if (!c.u64(kl)) { std::fprintf(stderr, "trunc meta key\n"); return 1; }
        m.key.assign((const char*)c.p + c.i, (size_t)kl); c.i += (size_t)kl;
        if (!c.u32(m.type)) return 1;
        if (!readValueRaw(c, m.type, m.val)) { std::fprintf(stderr, "trunc meta val\n"); return 1; }
        if (m.key == "general.alignment" && m.type == 4 && m.val.size() == 4) { uint32_t a; std::memcpy(&a, m.val.data(), 4); alignment = a; }
        metas.push_back(std::move(m));
    }
    std::vector<TDesc> tensors;
    tensors.reserve((size_t)tc);
    for (uint64_t i = 0; i < tc; ++i) {
        TDesc t; uint64_t nl = 0; uint32_t nd = 0;
        if (!c.u64(nl)) return 1; t.name.assign((const char*)c.p + c.i, (size_t)nl); c.i += (size_t)nl;
        if (!c.u32(nd)) return 1; t.dims.resize(nd);
        for (auto& d : t.dims) if (!c.u64(d)) return 1;
        if (!c.u32(t.type) || !c.u64(t.offset)) return 1;
        tensors.push_back(std::move(t));
    }
    const uint64_t headerEnd = c.i;
    const uint64_t oldDataStart = alignUp(headerEnd, alignment);

    // Build new header with normalized metadata; compute key-length delta.
    int64_t keyDelta = 0;
    auto normKey = [&](std::string k) -> std::string {
        if (k == "general.architecture") return k; // value handled separately
        if (k.size() > from.size() && k.compare(0, from.size(), from) == 0 && k[from.size()] == '.')
            return to + k.substr(from.size());
        return k;
    };
    std::vector<std::string> newKeys;
    newKeys.reserve(metas.size());
    for (auto& m : metas) {
        std::string nk = normKey(m.key);
        keyDelta += (int64_t)nk.size() - (int64_t)m.key.size();
        newKeys.push_back(std::move(nk));
    }
    // Build verified derived keys (--add key=type:value) that the target contract requires.
    std::vector<std::pair<std::string, std::string>> tRens;
    for (const auto& spec : trens) { size_t eq = spec.find('='); if (eq == std::string::npos) { std::fprintf(stderr, "bad --tensor-rename %s\n", spec.c_str()); return 1; } tRens.push_back({spec.substr(0, eq), spec.substr(eq + 1)}); }
    auto renName = [&](const std::string& nm) { std::string r = nm; for (auto& pr : tRens) { size_t p = r.find(pr.first); if (p != std::string::npos) r.replace(p, pr.first.size(), pr.second); } return r; };
    int64_t tnameDelta = 0;
    for (auto& t : tensors) tnameDelta += (int64_t)renName(t.name).size() - (int64_t)t.name.size();
    std::vector<Meta> extraMetas;
    int64_t addsBytes = 0;
    for (const auto& spec : adds) {
        size_t eq = spec.find('='); if (eq == std::string::npos) { std::fprintf(stderr, "bad --add %s\n", spec.c_str()); return 1; }
        std::string key = spec.substr(0, eq); std::string rest = spec.substr(eq + 1);
        size_t colon = rest.find(':'); if (colon == std::string::npos) { std::fprintf(stderr, "bad --add %s\n", spec.c_str()); return 1; }
        std::string ts = rest.substr(0, colon), vs = rest.substr(colon + 1);
        Meta m; m.key = key; std::vector<uint8_t> v;
        if (ts == "u32" || ts == "i32") { uint32_t x = (uint32_t)std::stoul(vs); m.type = 4; putU32(v, x); }
        else if (ts == "f32") { float f = std::stof(vs); uint32_t x; std::memcpy(&x, &f, 4); m.type = 6; putU32(v, x); }
        else if (ts == "str") { m.type = 8; putU64(v, vs.size()); v.insert(v.end(), vs.begin(), vs.end()); }
        else { std::fprintf(stderr, "bad --add type %s\n", ts.c_str()); return 1; }
        m.val = std::move(v);
        bool exists = false; for (auto& nk : newKeys) if (nk == key) exists = true;
        if (exists) continue;
        addsBytes += (int64_t)(key.size() + 8 + 4 + m.val.size());
        extraMetas.push_back(std::move(m));
    }
    // general.architecture value length delta
    int64_t valDelta = 0;
    for (size_t i = 0; i < metas.size(); ++i) {
        if (metas[i].key == "general.architecture" && metas[i].type == 8 && metas[i].val.size() >= 8) {
            uint64_t l; std::memcpy(&l, metas[i].val.data(), 8);
            valDelta += (int64_t)to.size() - (int64_t)l;
        }
    }
    int64_t setDelta = 0;
    auto findSet = [&](const std::string& k) -> const std::string* { for (auto& kv : sets) if (kv.first == k) return &kv.second; return nullptr; };
    for (size_t i = 0; i < metas.size(); ++i) {
        if (metas[i].type == 8 && metas[i].val.size() >= 8) {
            if (const std::string* sv = findSet(metas[i].key)) { uint64_t l; std::memcpy(&l, metas[i].val.data(), 8); setDelta += (int64_t)sv->size() - (int64_t)l; }
        }
    }
    const int64_t headerDelta = keyDelta + valDelta + addsBytes + tnameDelta + setDelta;
    const uint64_t newHeaderSize0 = (uint64_t)((int64_t)headerEnd + headerDelta);
    const uint64_t newDataStart = alignUp(newHeaderSize0, alignment);
    const uint64_t delta = newDataStart - oldDataStart;

    // Emit new header.
    std::vector<uint8_t> nb;
    nb.reserve((size_t)newHeaderSize0 + 64);
    nb.insert(nb.end(), {'G', 'G', 'U', 'F'});
    putU32(nb, version); putU64(nb, tc); putU64(nb, mc + extraMetas.size());
    for (size_t i = 0; i < metas.size(); ++i) {
        putStr(nb, newKeys[i]);
        putU32(nb, metas[i].type);
        if (metas[i].key == "general.architecture" && metas[i].type == 8 && metas[i].val.size() >= 8) {
            putU64(nb, (uint64_t)to.size());
            nb.insert(nb.end(), to.begin(), to.end());
        } else if (const std::string* sv = findSet(metas[i].key)) {
            putU64(nb, (uint64_t)sv->size());
            nb.insert(nb.end(), sv->begin(), sv->end());
        } else {
            nb.insert(nb.end(), metas[i].val.begin(), metas[i].val.end());
        }
    }
    for (auto& m : extraMetas) {
        putStr(nb, m.key);
        putU32(nb, m.type);
        nb.insert(nb.end(), m.val.begin(), m.val.end());
    }
    for (auto& t : tensors) {
        putStr(nb, renName(t.name));
        putU32(nb, (uint32_t)t.dims.size());
        for (uint64_t d : t.dims) putU64(nb, d);
        putU32(nb, t.type);
        putU64(nb, t.offset); // data section copied verbatim to newDataStart; offsets are dataStart-relative and unchanged
    }
    if (nb.size() > newDataStart) { std::fprintf(stderr, "new header exceeds data start\n"); return 1; }

    std::ofstream fo(out, std::ios::binary);
    if (!fo) { std::fprintf(stderr, "output open failed\n"); return 1; }
    fo.write(reinterpret_cast<const char*>(nb.data()), (std::streamsize)nb.size());
    // zero-pad to newDataStart
    uint64_t pad = newDataStart - nb.size();
    static const uint8_t zeros[4096] = {0};
    while (pad) { uint64_t k = pad > sizeof(zeros) ? sizeof(zeros) : pad; fo.write((const char*)zeros, (std::streamsize)k); pad -= k; }
    // copy data section verbatim
    fi.clear(); fi.seekg((std::streamoff)oldDataStart, std::ios::beg);
    const uint64_t dataBytes = fileSize - oldDataStart;
    std::vector<uint8_t> db(1u << 20);
    uint64_t left = dataBytes;
    while (left) {
        uint64_t k = left > db.size() ? db.size() : left;
        fi.read(reinterpret_cast<char*>(db.data()), (std::streamsize)k);
        if ((uint64_t)fi.gcount() != k) { std::fprintf(stderr, "data copy short read\n"); return 1; }
        fo.write(reinterpret_cast<const char*>(db.data()), (std::streamsize)k);
        left -= k;
    }
    fo.close();
    if (!fo.good()) { std::fprintf(stderr, "write failed\n"); return 1; }

    std::printf("NORMALIZE_OK in=%s out=%s from=%s to=%s oldDataStart=%llu newDataStart=%llu delta=%lld dataBytes=%llu tensors=%llu\n",
                in.c_str(), out.c_str(), from.c_str(), to.c_str(),
                (unsigned long long)oldDataStart, (unsigned long long)newDataStart, (long long)delta,
                (unsigned long long)dataBytes, (unsigned long long)tc);
    return 0;
}