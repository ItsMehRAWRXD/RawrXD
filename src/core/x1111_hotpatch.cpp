#include "x1111_hotpatch.hpp"

#include "../asm/x1111/x1111.h"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>

#pragma comment(lib, "bcrypt.lib")

namespace rawrxd::x1111 {
namespace {

// Bounds scratch memory while verifying large tensors.
constexpr uint64_t CHUNK_BLOCKS = 4096;
constexpr uint64_t CHUNK_FLOATS = 65536;

int f32Split(const uint8_t* s, uint8_t* d, uint64_t n) { return X1111_F32_PlaneSplit(s, d, n / 4, n); }
int f32Join(const uint8_t* s, uint8_t* d, uint64_t n) { return X1111_F32_PlaneJoin(s, d, n / 4, n); }
template <X1111BlockKernel K, uint64_t B>
int batch(const uint8_t* s, uint8_t* d, uint64_t n) { return X1111_BatchApply(K, s, d, n / B, B, n); }

std::string trim(const std::string& text) {
    const size_t a = text.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return {};
    return text.substr(a, text.find_last_not_of(" \t\r\n") - a + 1);
}

bool parseU64(const std::string& raw, uint64_t& v) {
    const std::string t = trim(raw);
    if (t.empty() || !std::isdigit(static_cast<unsigned char>(t[0]))) return false;
    const bool hex = t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X');
    char* end = nullptr;
    errno = 0;
    v = std::strtoull(t.c_str(), &end, hex ? 16 : 10);
    return errno == 0 && end && *end == '\0';
}

enum class Kind { None, Factor, Delta, Bit };
struct Op {
    const char* name;
    uint32_t type;
    Kind kind;
    double lo, hi;
};
const Op OPS[] = {
    {"f32.flip", TYPE_F32, Kind::None, 0, 0},
    {"f32.exp", TYPE_F32, Kind::Delta, -126, 126},
    {"f32.scale", TYPE_F32, Kind::Factor, -1e6, 1e6},
    {"q4k.d", TYPE_Q4K, Kind::Factor, -1e4, 1e4},
    {"q4k.dmin", TYPE_Q4K, Kind::Factor, -1e4, 1e4},
    {"q4k.subscale", TYPE_Q4K, Kind::Delta, -63, 63},
    {"q4k.submin", TYPE_Q4K, Kind::Delta, -63, 63},
    {"q4k.clear", TYPE_Q4K, Kind::Bit, 0, 3},
    {"q6k.d", TYPE_Q6K, Kind::Factor, -1e4, 1e4},
    {"q6k.subscale", TYPE_Q6K, Kind::Delta, -255, 255},
    {"q6k.clear", TYPE_Q6K, Kind::Bit, 0, 5},
};

const Op* findOp(const std::string& name) {
    for (const Op& op : OPS)
        if (name == op.name) return &op;
    return nullptr;
}

const char* typeName(uint32_t type) {
    switch (type) {
    case TYPE_F32: return "F32";
    case TYPE_Q4K: return "Q4_K";
    case TYPE_Q6K: return "Q6_K";
    case TYPE_ANY: return "any";
    default: return "unsupported";
    }
}

PatchResult checkOp(const std::string& name, uint32_t type, double param) {
    const Op* op = findOp(name);
    if (!op) return PatchResult::error("unknown X1111 operation '" + name + "'");
    if (!blockBytes(type)) return PatchResult::error("X1111 does not support GGML type " + std::to_string(type));
    if (op->type != type)
        return PatchResult::error(name + " needs a " + typeName(op->type) + " tensor, but this one is " + typeName(type));
    if (!std::isfinite(param) || param < op->lo || param > op->hi)
        return PatchResult::error(name + " parameter is out of range");
    if ((op->kind == Kind::Delta || op->kind == Kind::Bit) && param != std::floor(param))
        return PatchResult::error(name + " needs a whole number");
    return PatchResult::ok();
}

// IEEE half precision.
double halfToDouble(uint16_t h) {
    const int e = (h >> 10) & 31, m = h & 1023;
    double v = e == 0 ? std::ldexp(m, -24) : e == 31 ? (m ? NAN : INFINITY) : std::ldexp(m + 1024, e - 25);
    return (h & 0x8000) ? -v : v;
}
bool doubleToHalf(double v, uint16_t& out) {
    if (!std::isfinite(v)) return false;
    const uint16_t sign = std::signbit(v) ? 0x8000 : 0;
    const double a = std::fabs(v);
    if (a == 0) { out = sign; return true; }
    int e = 0;
    std::frexp(a, &e);  // a in [2^(e-1), 2^e)
    int exp = e - 1;
    if (exp < -14) exp = -14;
    double q = std::nearbyint(std::ldexp(a, 10 - exp));  // round half to even
    if (q >= 2048) { q /= 2; ++exp; }
    if (exp > 15) return false;
    const int m = static_cast<int>(q);
    out = static_cast<uint16_t>(sign | (m < 1024 ? m : (((exp + 15) << 10) | (m - 1024))));
    return true;
}
bool scaleHalf(uint8_t* p, double factor) {
    uint16_t h;
    std::memcpy(&h, p, 2);
    const double v = halfToDouble(h);
    if (!std::isfinite(v)) return false;
    if (!doubleToHalf(v * factor, h)) return false;
    std::memcpy(p, &h, 2);
    return true;
}

uint32_t readF32(const uint8_t* p, size_t n, size_t i) {
    const uint32_t top = p[3 * n + i];
    return ((top & 0x80u) << 24) | (uint32_t(p[i]) << 23) | ((top & 0x7Fu) << 16) | (uint32_t(p[2 * n + i]) << 8) |
           p[n + i];
}
void writeF32(uint8_t* p, size_t n, size_t i, uint32_t v) {
    p[i] = static_cast<uint8_t>(v >> 23);
    p[n + i] = static_cast<uint8_t>(v);
    p[2 * n + i] = static_cast<uint8_t>(v >> 8);
    p[3 * n + i] = static_cast<uint8_t>(((v >> 24) & 0x80) | ((v >> 16) & 0x7F));
}

// Q4_K 6-bit sub-block scales and minimums.
void getQ4(const uint8_t* q, int j, int& sc, int& mn) {
    if (j < 4) { sc = q[j] & 63; mn = q[j + 4] & 63; }
    else { sc = (q[j + 4] & 15) | ((q[j - 4] >> 6) << 4); mn = (q[j + 4] >> 4) | ((q[j] >> 6) << 4); }
}
void setQ4(uint8_t* q, int j, int sc, int mn) {
    if (j < 4) {
        q[j] = static_cast<uint8_t>((q[j] & 0xC0) | sc);
        q[j + 4] = static_cast<uint8_t>((q[j + 4] & 0xC0) | mn);
    } else {
        q[j + 4] = static_cast<uint8_t>((sc & 15) | ((mn & 15) << 4));
        q[j - 4] = static_cast<uint8_t>((q[j - 4] & 63) | ((sc >> 4) << 6));
        q[j] = static_cast<uint8_t>((q[j] & 63) | ((mn >> 4) << 6));
    }
}

// Edits split data in place. Returns an error message or nullptr.
const char* edit(const std::string& op, double param, Bytes& f) {
    uint8_t* p = f.data();
    const size_t size = f.size();
    const int delta = static_cast<int>(param);
    const char* nonFinite = "the edit would produce NaN or infinity";
    if (op.compare(0, 4, "f32.") == 0) {
        const size_t n = size / 4;
        for (size_t i = 0; i < n; ++i) {
            if (op == "f32.flip") {
                p[3 * n + i] ^= 0x80;
            } else if (op == "f32.exp") {
                if (p[i] == 0) continue;  // zero and subnormals have no exponent to shift
                const int e = p[i] + delta;
                if (p[i] == 255 || e > 254) return nonFinite;
                if (e < 1) return "the exponent shift would underflow";
                p[i] = static_cast<uint8_t>(e);
            } else {
                uint32_t bits = readF32(p, n, i);
                float v;
                std::memcpy(&v, &bits, 4);
                const float r = static_cast<float>(double(v) * param);
                if (!std::isfinite(r)) return nonFinite;
                std::memcpy(&bits, &r, 4);
                writeF32(p, n, i, bits);
            }
        }
    } else if (op.compare(0, 4, "q4k.") == 0) {
        for (size_t b = 0; b < size; b += X1111_Q4K_BYTES, p += X1111_Q4K_BYTES) {
            if (op == "q4k.d" || op == "q4k.dmin") {
                if (!scaleHalf(p + (op == "q4k.d" ? 0 : 2), param)) return nonFinite;
            } else if (op == "q4k.clear") {
                const uint8_t mask = static_cast<uint8_t>(~((1 << delta) * 0x11));
                for (int i = 16; i < X1111_Q4K_BYTES; ++i) p[i] &= mask;
            } else {
                for (int j = 0; j < 8; ++j) {
                    int sc, mn;
                    getQ4(p + 4, j, sc, mn);
                    int& field = op == "q4k.subscale" ? sc : mn;
                    field = std::clamp(field + delta, 0, 63);
                    setQ4(p + 4, j, sc, mn);
                }
            }
        }
    } else {
        for (size_t b = 0; b < size; b += X1111_Q6K_BYTES, p += X1111_Q6K_BYTES) {
            if (op == "q6k.d") {
                if (!scaleHalf(p + 208, param)) return nonFinite;
            } else if (op == "q6k.clear") {
                std::memset(p + 32 * delta, 0, 32);
            } else {
                for (int j = 192; j < 208; ++j)
                    p[j] = static_cast<uint8_t>(std::clamp(static_cast<int8_t>(p[j]) + delta, -128, 127));
            }
        }
    }
    return nullptr;
}

bool inverse(const std::string& op, double param, double& out) {
    const Op* o = findOp(op);
    if (!o || o->kind == Kind::Bit) return false;
    if (o->kind == Kind::None) { out = 0; return true; }
    if (o->kind == Kind::Delta) { out = -param; return true; }
    if (param == 0) return false;
    out = 1.0 / param;
    return true;
}

Bytes testVector(uint32_t type, size_t blocks) {
    Bytes v(blocks * blockBytes(type));
    uint64_t s = 0x9E3779B97F4A7C15ull;
    for (auto& b : v) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        b = static_cast<uint8_t>(s >> 32);
    }
    return v;
}

bool matches(const KernelVariant& ref, const KernelVariant& cand, uint32_t type) {
    if (!cand.split || !cand.join) return false;
    const size_t unit = blockBytes(type);
    for (size_t blocks : {size_t(1), size_t(7), size_t(64)}) {
        Bytes in = testVector(type, blocks);
        if (blocks == 7) std::fill(in.begin(), in.begin() + unit, uint8_t(0xFF));
        Bytes a(in.size()), b(in.size(), 0xA5), c(in.size(), 0x5A);
        if (ref.split(in.data(), a.data(), in.size()) || cand.split(in.data(), b.data(), in.size()) || a != b)
            return false;
        if (cand.join(a.data(), c.data(), in.size()) || c != in) return false;
    }
    return true;
}

double timeVariant(const KernelVariant& v, uint32_t type) {
    Bytes in = testVector(type, 128), mid(in.size()), out(in.size());
    double best = 1e30;
    for (int round = 0; round < 5; ++round) {
        const auto t0 = std::chrono::steady_clock::now();
        v.split(in.data(), mid.data(), in.size());
        v.join(mid.data(), out.data(), in.size());
        best = (std::min)(best, std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count());
    }
    return best;
}

uint64_t mismatches(const uint8_t* a, const uint8_t* b, size_t n) {
    if (std::memcmp(a, b, n) == 0) return 0;
    uint64_t count = 0;
    for (size_t i = 0; i < n; ++i) count += a[i] != b[i];
    return count;
}

}  // namespace

uint32_t blockBytes(uint32_t type) {
    switch (type) {
    case TYPE_F32: return 4;
    case TYPE_Q4K: return X1111_Q4K_BYTES;
    case TYPE_Q6K: return X1111_Q6K_BYTES;
    default: return 0;
    }
}

std::string sha256(const void* data, size_t size) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    uint8_t digest[32];
    bool ok = BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) &&
              BCRYPT_SUCCESS(BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0));
    auto* p = static_cast<PUCHAR>(const_cast<void*>(data));
    while (ok && size) {
        const ULONG n = static_cast<ULONG>((std::min)(size, size_t(1) << 30));
        ok = BCRYPT_SUCCESS(BCryptHashData(hash, p, n, 0));
        p += n;
        size -= n;
    }
    ok = ok && BCRYPT_SUCCESS(BCryptFinishHash(hash, digest, sizeof digest, 0));
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    if (!ok) return {};
    static const char hex[] = "0123456789abcdef";
    std::string out;
    for (uint8_t b : digest) { out += hex[b >> 4]; out += hex[b & 15]; }
    return out;
}

std::string usage() {
    return "tensor,op[=value][,offset:length] with f32.flip f32.exp=N f32.scale=F q4k.d=F q4k.dmin=F "
           "q4k.subscale=N q4k.submin=N q4k.clear=0-3 q6k.d=F q6k.subscale=N q6k.clear=0-5";
}

std::string describe(const PatchRecord& r) {
    char param[32] = "";
    const Op* op = findOp(r.op);
    if (op && op->kind != Kind::None) std::snprintf(param, sizeof param, "=%g", r.param);
    return "#" + std::to_string(r.id) + " " + r.tensor + " " + r.op + param + " [" + std::to_string(r.offset) + "+" +
           std::to_string(r.length) + "] " + r.hashBefore.substr(0, 12) + "->" + r.hashAfter.substr(0, 12);
}

PatchResult parseRequest(const std::string& text, Request& out) {
    out = Request{};
    std::vector<std::string> parts;
    for (size_t start = 0;;) {
        const size_t comma = text.find(',', start);
        parts.push_back(trim(text.substr(start, comma == std::string::npos ? comma : comma - start)));
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    if (parts.size() < 2 || parts.size() > 3 || parts[0].empty()) return PatchResult::error("expected " + usage());
    out.tensor = parts[0];
    const size_t eq = parts[1].find('=');
    out.op = trim(parts[1].substr(0, eq));
    const Op* op = findOp(out.op);
    if (!op) return PatchResult::error("unknown X1111 operation '" + out.op + "'; expected " + usage());
    if (op->kind == Kind::None) {
        if (eq != std::string::npos) return PatchResult::error(out.op + " takes no value");
    } else {
        if (eq == std::string::npos) return PatchResult::error(out.op + " needs a value, as in " + out.op + "=1");
        const std::string value = trim(parts[1].substr(eq + 1));
        char* end = nullptr;
        out.param = std::strtod(value.c_str(), &end);
        if (value.empty() || *end) return PatchResult::error("invalid value '" + value + "'");
    }
    PatchResult checked = checkOp(out.op, op->type, out.param);
    if (!checked.success) return checked;
    if (parts.size() == 3 && parts[2] != "all") {
        const size_t colon = parts[2].find(':');
        if (colon == std::string::npos || !parseU64(parts[2].substr(0, colon), out.offset))
            return PatchResult::error("range must be offset:length or offset:all");
        const std::string len = trim(parts[2].substr(colon + 1));
        out.toEnd = len == "all";
        if (!out.toEnd && (!parseU64(len, out.length) || out.length == 0))
            return PatchResult::error("invalid range length '" + len + "'");
    }
    return PatchResult::ok();
}

PatchResult resolveRange(const Request& r, uint32_t type, uint64_t tensorBytes, uint64_t& length) {
    const uint64_t unit = blockBytes(type);
    if (!unit) return PatchResult::error("X1111 does not support GGML type " + std::to_string(type));
    if (!r.op.empty()) {
        PatchResult checked = checkOp(r.op, type, r.param);
        if (!checked.success) return checked;
    }
    if (r.offset >= tensorBytes) return PatchResult::error("offset is outside " + r.tensor);
    length = r.toEnd ? tensorBytes - r.offset : r.length;
    if (length == 0 || length > tensorBytes - r.offset)
        return PatchResult::error("range is outside " + r.tensor + " (" + std::to_string(tensorBytes) + " bytes)");
    if (r.offset % unit || length % unit)
        return PatchResult::error(std::string("range must be aligned to ") + std::to_string(unit) + "-byte " +
                                  typeName(type) + " blocks");
    return PatchResult::ok();
}

Registry& Registry::instance() {
    static Registry* registry = [] {
        static Registry r;
        r.autotune();
        return &r;
    }();
    return *registry;
}

Registry::Registry() {
    auto add = [this](const char* name, uint32_t type, KernelVariant v) {
        Entry e;
        e.name = name;
        e.type = type;
        for (const Op& op : OPS)
            if (op.type == type) e.fields.push_back(op.name);
        if (v.split) e.variants.push_back(std::move(v));
        m_entries.push_back(std::move(e));
    };
    add("f32.fields", TYPE_F32, {"scalar", f32Split, f32Join});
    add("q4k.fields", TYPE_Q4K, {"scalar", batch<X1111_Q4K_Split, 144>, batch<X1111_Q4K_Join, 144>});
    add("q6k.planes", TYPE_Q6K, {"scalar", batch<X1111_Q6K_PlaneSplit, 210>, batch<X1111_Q6K_PlaneJoin, 210>});
    add("verify", TYPE_ANY, {});
    addVariant("q6k.planes", {"word-parallel", batch<X1111_Q6K_PlaneSplitFast, 210>, batch<X1111_Q6K_PlaneJoinFast, 210>});
}

const Entry* Registry::find(const std::string& name) const {
    for (const Entry& e : m_entries)
        if (e.name == name) return &e;
    return nullptr;
}
const Entry* Registry::forType(uint32_t type) const {
    if (type == TYPE_ANY) return nullptr;
    for (const Entry& e : m_entries)
        if (e.type == type) return &e;
    return nullptr;
}

std::vector<Entry> Registry::entries() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);
    return m_entries;
}

std::string Registry::status() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);
    std::string out;
    for (const Entry& e : m_entries) {
        out += "  x1111 " + e.name + " v" + std::to_string(e.version) + " type=" + typeName(e.type);
        out += e.variants.empty() ? " kernel=per-type+transpose" : " kernel=" + e.variants[e.active].name;
        out += "\n";
    }
    return out;
}

PatchResult Registry::addVariant(const std::string& entry, const KernelVariant& variant) {
    std::unique_lock<std::shared_mutex> lock(m_mutex, std::try_to_lock);
    if (!lock.owns_lock()) return PatchResult::error("an X1111 patch is running");
    Entry* e = const_cast<Entry*>(find(entry));
    if (!e || e->variants.empty()) return PatchResult::error("no kernel table for '" + entry + "'");
    for (const auto& v : e->variants)
        if (v.name == variant.name) return PatchResult::error("variant '" + variant.name + "' already exists");
    if (!matches(e->variants[0], variant, e->type))
        return PatchResult::error("variant '" + variant.name + "' does not match the reference kernel");
    e->variants.push_back(variant);
    return PatchResult::ok();
}

PatchResult Registry::selectVariant(const std::string& entry, const std::string& variant) {
    std::unique_lock<std::shared_mutex> lock(m_mutex, std::try_to_lock);
    if (!lock.owns_lock()) return PatchResult::error("an X1111 patch is running");
    Entry* e = const_cast<Entry*>(find(entry));
    if (!e) return PatchResult::error("unknown X1111 entry '" + entry + "'");
    for (size_t i = 0; i < e->variants.size(); ++i)
        if (e->variants[i].name == variant) { e->active = i; return PatchResult::ok(); }
    return PatchResult::error("unknown variant '" + variant + "'");
}

std::string Registry::autotune() {
    std::unique_lock<std::shared_mutex> lock(m_mutex, std::try_to_lock);
    if (!lock.owns_lock()) return "an X1111 patch is running";
    std::string out;
    for (Entry& e : m_entries) {
        if (e.variants.size() < 2) continue;
        double best = 1e30;
        if (!out.empty()) out += "; ";
        for (size_t i = 0; i < e.variants.size(); ++i) {
            const double us = timeVariant(e.variants[i], e.type);
            char buf[96];
            std::snprintf(buf, sizeof buf, "%s/%s=%.1fus ", e.name.c_str(), e.variants[i].name.c_str(), us);
            out += buf;
            if (us < best) { best = us; e.active = i; }
        }
        out += "active=" + e.variants[e.active].name;
    }
    return out;
}

PatchResult Registry::apply(const Request& r, uint32_t type, const Bytes& input, Bytes& output,
                            PatchRecord& record) const {
    PatchResult checked = checkOp(r.op, type, r.param);
    if (!checked.success) return checked;
    if (input.empty() || input.size() % blockBytes(type) || r.offset % blockBytes(type))
        return PatchResult::error("range is not block aligned");
    std::shared_lock<std::shared_mutex> lock(m_mutex);
    const Entry* e = forType(type);
    const KernelVariant& k = e->variants[e->active];
    Bytes fields(input.size());
    output.assign(input.size(), 0);
    if (k.split(input.data(), fields.data(), input.size()) || k.join(fields.data(), output.data(), input.size()) ||
        output != input) {
        output.clear();
        return PatchResult::error("X1111 round trip failed for " + r.tensor);
    }
    if (const char* err = edit(r.op, r.param, fields)) { output.clear(); return PatchResult::error(err); }
    if (k.join(fields.data(), output.data(), input.size())) { output.clear(); return PatchResult::error("X1111 join failed"); }
    if (output == input) { output.clear(); return PatchResult::error("the edit changes nothing in this range"); }
    record = PatchRecord{};
    record.tensor = r.tensor;
    record.entry = e->name;
    record.version = e->version;
    record.op = r.op;
    record.param = r.param;
    record.type = type;
    record.offset = r.offset;
    record.length = input.size();
    record.hashBefore = sha256(input.data(), input.size());
    record.hashAfter = sha256(output.data(), output.size());
    if (record.hashBefore.empty() || record.hashAfter.empty()) return PatchResult::error("SHA-256 is unavailable");
    return PatchResult::ok();
}

PatchResult Registry::reverse(const PatchRecord& r, const Bytes& current, const Bytes& saved, Bytes& output,
                              bool& exact) const {
    exact = false;
    if (current.size() != r.length || r.hashAfter.empty() || sha256(current.data(), current.size()) != r.hashAfter)
        return PatchResult::error("the bytes of " + r.tensor + " changed after this patch was applied");
    std::shared_lock<std::shared_mutex> lock(m_mutex);
    const Entry* e = find(r.entry);
    if (!e || e->version != r.version || e->variants.empty()) return PatchResult::error("unknown X1111 entry " + r.entry);
    const KernelVariant& k = e->variants[e->active];
    double inv = 0;
    if (inverse(r.op, r.param, inv)) {
        Bytes fields(current.size());
        output.assign(current.size(), 0);
        if (!k.split(current.data(), fields.data(), current.size()) && !edit(r.op, inv, fields) &&
            !k.join(fields.data(), output.data(), current.size()) &&
            sha256(output.data(), output.size()) == r.hashBefore) {
            exact = true;
            return PatchResult::ok();
        }
    }
    if (saved.size() != r.length || sha256(saved.data(), saved.size()) != r.hashBefore) {
        output.clear();
        return PatchResult::error("the saved original bytes of " + r.tensor + " do not match");
    }
    output = saved;
    return PatchResult::ok();
}

PatchResult Registry::verify(uint32_t type, const uint8_t* data, uint64_t size, VerifyReport& report) const {
    report = VerifyReport{};
    const uint64_t unit = blockBytes(type);
    if (!unit) return PatchResult::error("X1111 does not support GGML type " + std::to_string(type));
    if (!data || !size || size % unit) return PatchResult::error("range is not block aligned");
    std::shared_lock<std::shared_mutex> lock(m_mutex);
    const Entry* e = forType(type);
    const KernelVariant& k = e->variants[e->active];
    const uint64_t chunk = unit * (type == TYPE_F32 ? CHUNK_FLOATS : CHUNK_BLOCKS);
    Bytes mid(static_cast<size_t>((std::min)(chunk, size))), out(mid.size());
    for (uint64_t at = 0; at < size; at += chunk) {
        const size_t n = static_cast<size_t>((std::min)(chunk, size - at));
        if (k.split(data + at, mid.data(), n) || k.join(mid.data(), out.data(), n))
            return PatchResult::error("X1111 kernel failed");
        report.fieldMismatches += mismatches(data + at, out.data(), n);
        if (X1111_Q4K_Transpose(data + at, mid.data(), n / unit, unit) ||
            X1111_Q4K_Untranspose(mid.data(), out.data(), n / unit, unit))
            return PatchResult::error("X1111 transpose failed");
        report.transposeMismatches += mismatches(data + at, out.data(), n);
        report.bytes += n;
    }
    if (report.fieldMismatches || report.transposeMismatches)
        return PatchResult::error("round trip mismatched " + std::to_string(report.fieldMismatches) +
                                  " field bytes and " + std::to_string(report.transposeMismatches) + " transposed bytes");
    return PatchResult::ok();
}

}  // namespace rawrxd::x1111
