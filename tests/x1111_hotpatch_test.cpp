// X1111 hotpatch registry tests. With a GGUF path, also round-trips every tensor.
#include <windows.h>

#include <cmath>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>

#include "../tools/x1111_gguf.hpp"
#include "core/x1111_hotpatch.hpp"

using namespace rawrxd::x1111;

static int g_failures = 0, g_checks = 0;
static void check(bool ok, const std::string& what) {
    ++g_checks;
    if (!ok) { ++g_failures; std::printf("FAIL %s\n", what.c_str()); }
}

static Bytes floats(std::initializer_list<float> v) {
    Bytes b(v.size() * 4);
    std::memcpy(b.data(), v.begin(), b.size());
    return b;
}
static float at(const Bytes& b, size_t i) { float f; std::memcpy(&f, &b[i * 4], 4); return f; }
static void put16(Bytes& b, size_t o, uint16_t v) { std::memcpy(&b[o], &v, 2); }
static uint16_t get16(const Bytes& b, size_t o) { uint16_t v; std::memcpy(&v, &b[o], 2); return v; }

static Bytes noise(size_t n) {
    Bytes b(n);
    uint32_t s = 12345;
    for (auto& v : b) { s = s * 1664525u + 1013904223u; v = static_cast<uint8_t>(s >> 24); }
    return b;
}

struct Run { bool ok; Bytes out, back; PatchRecord rec; bool exact; std::string err; };
static Run run(Registry& reg, const std::string& op, uint32_t type, const Bytes& in) {
    Run r{};
    Request q;
    PatchResult p = parseRequest("t," + op, q);
    if (p.success) p = reg.apply(q, type, in, r.out, r.rec);
    r.ok = p.success;
    r.err = p.detail;
    if (r.ok) check(reg.reverse(r.rec, r.out, in, r.back, r.exact).success && r.back == in, op + " reverses");
    return r;
}

static Registry* g_reg;
static bool g_swapRefused = false;
static int busySplit(const uint8_t* s, uint8_t* d, uint64_t n) {
    g_swapRefused = !g_reg->selectVariant("f32.fields", "scalar").success;
    return X1111_F32_PlaneSplit(s, d, n / 4, n);
}
static int goodJoin(const uint8_t* s, uint8_t* d, uint64_t n) { return X1111_F32_PlaneJoin(s, d, n / 4, n); }
static int badSplit(const uint8_t* s, uint8_t* d, uint64_t n) { std::memcpy(d, s, n); return 0; }

int main(int argc, char** argv) {
    Registry reg;
    g_reg = &reg;
    check(sha256("abc", 3) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "sha256");
    check(reg.entries().size() == 4, "four entries");

    Request q;
    uint64_t len = 0;
    check(parseRequest("output_norm.weight,f32.flip,0:all", q).success && q.tensor == "output_norm.weight" && q.toEnd, "parse");
    check(parseRequest("t,q4k.d=0.5,144:288", q).success && resolveRange(q, TYPE_Q4K, 1440, len).success && len == 288, "range");
    check(!resolveRange(q, TYPE_Q6K, 2100, len).success, "wrong type");
    check(!resolveRange(q, 8, 1440, len).success, "unsupported type");
    check(!resolveRange(q, TYPE_Q4K, 288, len).success, "out of range");
    q.offset = 4;
    check(!resolveRange(q, TYPE_Q4K, 1440, len).success, "unaligned");
    for (const char* bad : {"", "t", "t,nope", "t,f32.flip=1", "t,f32.scale", "t,f32.scale=nan", "t,f32.exp=1.5",
                            "t,q4k.clear=4", "t,q6k.clear=6", "t,f32.flip,5", "t,f32.flip,0:0", "t,f32.flip,-4:8"})
        check(!parseRequest(bad, q).success, std::string("rejects ") + bad);

    const Bytes f = floats({1.5f, -2.0f, 0.0f, 8.0f});
    Run r = run(reg, "f32.flip", TYPE_F32, f);
    check(r.ok && r.exact && at(r.out, 0) == -1.5f && at(r.out, 1) == 2.0f, "flip");
    check(r.rec.hashBefore == sha256(f.data(), f.size()) && r.rec.entry == "f32.fields", "record");
    Bytes tampered = r.out, back;
    bool exact;
    tampered[0] ^= 1;
    check(!reg.reverse(r.rec, tampered, f, back, exact).success, "reverse detects changed bytes");
    r = run(reg, "f32.exp=2", TYPE_F32, f);
    check(r.ok && r.exact && at(r.out, 0) == 6.0f && at(r.out, 2) == 0.0f, "exp");
    r = run(reg, "f32.scale=0.3", TYPE_F32, floats({1.1f, 3.3f, 7.7f, 0.123f, 9.87f}));
    check(r.ok && std::fabs(at(r.out, 0) - 0.33f) < 1e-6f, "scale");
    check(!run(reg, "f32.scale=1e6", TYPE_F32, floats({3e38f})).ok, "overflow rejected");
    check(!run(reg, "f32.exp=10", TYPE_F32, floats({1e38f})).ok, "exp overflow rejected");
    check(!run(reg, "f32.scale=1", TYPE_F32, f).ok, "no-op rejected");

    Bytes q4 = noise(288);
    for (size_t b = 0; b < 288; b += 144) { put16(q4, b, 0x3C00); put16(q4, b + 2, 0x3800); }
    r = run(reg, "q4k.d=0.5", TYPE_Q4K, q4);
    check(r.ok && r.exact && get16(r.out, 0) == 0x3800 && get16(r.out, 144) == 0x3800 && get16(r.out, 2) == 0x3800, "q4k d");
    r = run(reg, "q4k.dmin=-2", TYPE_Q4K, q4);
    check(r.ok && get16(r.out, 2) == 0xBC00, "q4k dmin");
    check(!run(reg, "q4k.d=1e4", TYPE_Q4K, [] { Bytes b(144, 0); put16(b, 0, 0x7BFF); return b; }()).ok, "half overflow");
    r = run(reg, "q4k.d=0.001", TYPE_Q4K, [] { Bytes b(144, 0); put16(b, 0, 0x1400); return b; }());  // 2^-10 -> subnormal
    check(r.ok && get16(r.out, 0) == 16, "half subnormal");
    Bytes q4s(144, 0);
    r = run(reg, "q4k.subscale=63", TYPE_Q4K, q4s);
    const uint8_t allScales[12] = {0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0x0F, 0x0F, 0x0F, 0x0F};
    check(r.ok && r.exact && !std::memcmp(&r.out[4], allScales, 12), "q4k subscale packing");
    r = run(reg, "q4k.submin=63", TYPE_Q4K, q4s);
    const uint8_t allMins[12] = {0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xF0, 0xF0, 0xF0, 0xF0};
    check(r.ok && !std::memcmp(&r.out[4], allMins, 12), "q4k submin packing");
    r = run(reg, "q4k.subscale=40", TYPE_Q4K, q4);
    check(r.ok && !r.exact, "clamped edit uses saved bytes");
    check(!reg.reverse(r.rec, r.out, q4s, back, exact).success, "bad saved bytes rejected");
    r = run(reg, "q4k.clear=3", TYPE_Q4K, q4);
    bool cleared = r.ok && !r.exact;
    for (size_t i = 0; cleared && i < 288; ++i) cleared = r.out[i] == (i % 144 < 16 ? q4[i] : (q4[i] & 0x77));
    check(cleared, "q4k clear");

    Bytes q6 = noise(420);
    for (size_t b = 0; b < 420; b += 210) put16(q6, b + 208, 0x3C00);
    r = run(reg, "q6k.d=2", TYPE_Q6K, q6);
    check(r.ok && r.exact && get16(r.out, 208) == 0x4000 && get16(r.out, 418) == 0x4000, "q6k d");
    r = run(reg, "q6k.clear=5", TYPE_Q6K, q6);
    cleared = r.ok;
    for (size_t i = 0; cleared && i < 420; ++i) {
        const size_t k = i % 210;
        cleared = r.out[i] == (k >= 128 && k < 192 ? (q6[i] & 0x55) : q6[i]);
    }
    check(cleared, "q6k clear plane 5");
    r = run(reg, "q6k.clear=1", TYPE_Q6K, q6);
    check(r.ok && r.out[0] == (q6[0] & 0xDD) && r.out[130] == q6[130], "q6k clear plane 1");
    Bytes q6s(210, 0);
    q6s[192] = 0xFB;  // -5
    r = run(reg, "q6k.subscale=-3", TYPE_Q6K, q6s);
    check(r.ok && r.exact && static_cast<int8_t>(r.out[192]) == -8, "q6k subscale");

    VerifyReport rep;
    check(reg.verify(TYPE_Q6K, q6.data(), q6.size(), rep).success && rep.bytes == 420, "verify");

    std::printf("X1111_AUTOTUNE=%s\n", reg.autotune().c_str());
    check(!reg.addVariant("f32.fields", {"bad", badSplit, goodJoin}).success, "mismatched variant rejected");
    check(reg.addVariant("f32.fields", {"probe", busySplit, goodJoin}).success, "matching variant accepted");
    check(reg.selectVariant("f32.fields", "probe").success, "select variant");
    check(run(reg, "f32.flip", TYPE_F32, f).ok && g_swapRefused, "swap refused during a patch");
    check(reg.selectVariant("f32.fields", "scalar").success, "swap allowed when idle");

    if (argc > 1) {
        x1111gguf::Index index;
        if (GetFileAttributesA(argv[1]) == INVALID_FILE_ATTRIBUTES) { std::printf("model missing\n"); return g_failures ? 1 : 77; }
        check(x1111gguf::readIndex(argv[1], index) == 0, "read index");
        std::ifstream file(argv[1], std::ios::binary);
        int counts[3] = {0, 0, 0};
        uint64_t total = 0;
        for (const auto& t : index.tensors) {
            Bytes b(static_cast<size_t>(t.bytes));
            file.seekg(static_cast<std::streamoff>(t.offset));
            file.read(reinterpret_cast<char*>(b.data()), static_cast<std::streamsize>(b.size()));
            const bool ok = file && reg.verify(t.type, b.data(), b.size(), rep).success;
            check(ok, "round trip " + t.name);
            if (ok) { counts[t.type == 0 ? 0 : t.type == 12 ? 1 : 2]++; total += t.bytes; }
        }
        std::printf("X1111_REAL_F32=%d\nX1111_REAL_Q4K=%d\nX1111_REAL_Q6K=%d\nX1111_REAL_BYTES=%llu\n", counts[0], counts[1],
                    counts[2], static_cast<unsigned long long>(total));
        if (argc > 2) check(counts[0] + counts[1] + counts[2] == std::atoi(argv[2]), "tensor count");
    }
    std::printf("X1111_HOTPATCH_CHECKS=%d\nX1111_HOTPATCH_FAILURES=%d\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
