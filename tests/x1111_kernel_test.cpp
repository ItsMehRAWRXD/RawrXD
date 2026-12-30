// X1111 kernel tests: guard pages, an independent reference and ABI checks.
#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "x1111.h"

extern "C" uint64_t X1111AbiProbe(void* fn, const uint64_t* args, uint64_t* result);

namespace {

using Bytes = std::vector<uint8_t>;
int g_checks = 0, g_failures = 0;

void check(bool ok, const char* what) {
    ++g_checks;
    if (!ok) {
        ++g_failures;
        std::printf("FAIL %s\n", what);
    }
}

uint64_t g_seed = 0x1111;
Bytes randomBytes(size_t n) {
    Bytes b(n);
    for (auto& v : b) {
        g_seed = g_seed * 6364136223846793005ull + 1442695040888963407ull;
        v = static_cast<uint8_t>(g_seed >> 56);
    }
    return b;
}

// Buffer that ends (or starts) exactly at an inaccessible page.
class Guarded {
public:
    explicit Guarded(size_t n, bool atStart = false) : m_size(n) {
        const size_t body = ((n + 4095) / 4096 + 1) * 4096;
        m_base = static_cast<uint8_t*>(VirtualAlloc(nullptr, body + 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        DWORD old;
        VirtualProtect(m_base, 4096, PAGE_NOACCESS, &old);
        VirtualProtect(m_base + 4096 + body, 4096, PAGE_NOACCESS, &old);
        m_data = atStart ? m_base + 4096 : m_base + 4096 + body - n;
        std::memset(m_base + 4096, 0xCD, body);
    }
    ~Guarded() { VirtualFree(m_base, 0, MEM_RELEASE); }
    Guarded(const Guarded&) = delete;
    Guarded& operator=(const Guarded&) = delete;
    uint8_t* data() const { return m_data; }
    void set(const Bytes& b) { std::memcpy(m_data, b.data(), m_size); }
    Bytes get() const { return Bytes(m_data, m_data + m_size); }
    void lock() {
        DWORD old;
        auto start = reinterpret_cast<uintptr_t>(m_data) & ~uintptr_t(4095);
        VirtualProtect(reinterpret_cast<void*>(start), m_size ? m_size : 1, PAGE_READONLY, &old);
    }

private:
    uint8_t* m_base;
    uint8_t* m_data;
    size_t m_size;
};

// Independent reference implementations.
Bytes refQ4(const Bytes& s) {
    Bytes d(s.begin(), s.begin() + 16);
    d.resize(144);
    for (int i = 0; i < 128; ++i) {
        const int lo = s[16 + i] & 15, hi = s[16 + i] >> 4, shift = (i & 1) * 4;
        d[16 + i / 2] |= static_cast<uint8_t>(lo << shift);
        d[80 + i / 2] |= static_cast<uint8_t>(hi << shift);
    }
    return d;
}
Bytes refQ6(const Bytes& s) {
    Bytes d(s.begin() + 192, s.end());
    d.insert(d.end(), s.begin(), s.begin() + 192);
    return d;
}
Bytes refPlanes(const Bytes& s) {
    Bytes d(210, 0);
    std::memcpy(&d[192], &s[192], 18);
    int i = 0;
    for (int half = 0; half < 2; ++half) {
        const uint8_t* ql = &s[64 * half];
        const uint8_t* qh = &s[128 + 32 * half];
        for (int quarter = 0; quarter < 4; ++quarter)
            for (int l = 0; l < 32; ++l, ++i) {
                int code;
                switch (quarter) {
                case 0: code = (ql[l] & 0xF) | ((qh[l] & 3) << 4); break;
                case 1: code = (ql[l + 32] & 0xF) | (((qh[l] >> 2) & 3) << 4); break;
                case 2: code = (ql[l] >> 4) | (((qh[l] >> 4) & 3) << 4); break;
                default: code = (ql[l + 32] >> 4) | (((qh[l] >> 6) & 3) << 4); break;
                }
                for (int p = 0; p < 6; ++p)
                    if (code & (1 << p)) d[32 * p + i / 8] |= static_cast<uint8_t>(1 << (i % 8));
            }
    }
    return d;
}
Bytes refF32(const Bytes& s) {
    const size_t n = s.size() / 4;
    Bytes d(s.size());
    for (size_t i = 0; i < n; ++i) {
        uint32_t v;
        std::memcpy(&v, &s[4 * i], 4);
        d[i] = static_cast<uint8_t>((v >> 23) & 0xFF);
        d[n + i] = static_cast<uint8_t>(v & 0xFF);
        d[2 * n + i] = static_cast<uint8_t>((v >> 8) & 0xFF);
        d[3 * n + i] = static_cast<uint8_t>(((v >> 31) << 7) | ((v >> 16) & 0x7F));
    }
    return d;
}

template <class F>
void abi(F fn, std::vector<uint64_t> args, uint64_t expect, const char* what) {
    args.resize(6);
    uint64_t result = ~0ull;
    const uint64_t changed = X1111AbiProbe(reinterpret_cast<void*>(fn), args.data(), &result);
    check(changed == 0 && result == expect, what);
}
uint64_t A(const void* p) { return reinterpret_cast<uint64_t>(p); }

void blockKernel(const char* name, X1111BlockKernel split, X1111BlockKernel join, size_t n, Bytes (*ref)(const Bytes&)) {
    std::printf("kernel %s\n", name);
    for (int round = 0; round < 64; ++round) {
        const bool front = round & 1;
        Bytes in = randomBytes(n);
        if (round == 0) in.assign(n, 0);
        if (round == 1) in.assign(n, 0xFF);
        Guarded src(n, front), mid(n, front), out(n, front);
        src.set(in);
        src.lock();
        check(split(src.data(), mid.data(), n) == X1111_OK, name);
        check(mid.get() == ref(in), "forward output matches reference");
        mid.lock();
        check(join(mid.data(), out.data(), n) == X1111_OK, name);
        check(out.get() == in, "round trip is exact");
        if (round == 2) {
            Guarded scratch(n);
            abi(split, {A(src.data()), A(scratch.data()), n}, 0, "split ABI");
            abi(join, {A(mid.data()), A(scratch.data()), n}, 0, "join ABI");
            for (auto k : {split, join}) {
                check(k(nullptr, scratch.data(), n) == X1111_E_NULL, "null source");
                check(k(src.data(), nullptr, n) == X1111_E_NULL, "null destination");
                Guarded tiny(n - 1);
                check(k(src.data(), tiny.data(), n - 1) == X1111_E_CAPACITY, "short capacity");
                check(tiny.get() == Bytes(n - 1, 0xCD), "short capacity writes nothing");
                abi(k, {0, A(scratch.data()), n}, 1, "error path ABI");
            }
        }
    }
    // Batch.
    const size_t blocks = 9;
    Bytes in = randomBytes(n * blocks);
    Guarded src(in.size()), mid(in.size()), out(in.size());
    src.set(in);
    check(X1111_BatchApply(split, src.data(), mid.data(), blocks, n, in.size()) == 0, "batch split");
    Bytes expect;
    for (size_t b = 0; b < blocks; ++b) {
        Bytes r = ref(Bytes(in.begin() + b * n, in.begin() + (b + 1) * n));
        expect.insert(expect.end(), r.begin(), r.end());
    }
    check(mid.get() == expect, "batch matches reference");
    abi(X1111_BatchApply, {A(reinterpret_cast<void*>(join)), A(mid.data()), A(out.data()), blocks, n, in.size()}, 0, "batch ABI");
    check(out.get() == in, "batch round trip");
    check(X1111_BatchApply(split, src.data(), out.data(), blocks, n, in.size() - 1) == X1111_E_CAPACITY, "batch capacity");
    check(X1111_BatchApply(split, src.data(), out.data(), ~0ull / 2, n, ~0ull) == X1111_E_CAPACITY, "batch overflow");
    check(X1111_BatchApply(split, src.data(), out.data(), 0, n, 0) == 0, "empty batch");
    check(X1111_BatchApply(nullptr, src.data(), out.data(), 1, n, n) == X1111_E_NULL, "null kernel");
    check(X1111_BatchApply(split, src.data(), out.data(), 1, n - 1, n) == X1111_E_CAPACITY, "batch propagates errors");
}

void f32Kernels() {
    std::printf("kernel f32\n");
    const uint32_t specials[] = {0, 0x80000000u, 0x3F800000u, 0xBF800000u, 1, 0x7F800000u, 0x7FC12345u, 0xFFFFFFFFu, 0xFF800001u};
    for (uint32_t v : specials) {
        uint32_t s, e, f;
        check(X1111_F32_Split(v, &s, &e, &f) == 0 && s == v >> 31 && e == ((v >> 23) & 255) && f == (v & 0x7FFFFF), "f32 split");
        check(X1111_F32_Join(s, e, f) == v, "f32 join");
        abi(X1111_F32_Split, {v, A(&s), A(&e), A(&f)}, 0, "f32 split ABI");
        abi(X1111_F32_Join, {s, e, f}, v, "f32 join ABI");
        check(X1111_F32_Split(v, nullptr, &e, &f) == X1111_E_NULL, "f32 null");
    }
    for (size_t n : {size_t(0), size_t(1), size_t(9), size_t(1000)}) {
        Bytes in = randomBytes(n * 4);
        if (n) std::memcpy(in.data(), specials, in.size() < sizeof specials ? in.size() : sizeof specials);
        Guarded src(n * 4), mid(n * 4), out(n * 4), sign(n), expo(n), frac(n * 4);
        if (n) src.set(in);
        check(X1111_F32_PlaneSplit(src.data(), mid.data(), n, n * 4) == 0, "f32 plane split");
        check(mid.get() == refF32(in), "f32 planes match reference");
        abi(X1111_F32_PlaneJoin, {A(mid.data()), A(out.data()), n, n * 4}, 0, "f32 plane join ABI");
        check(out.get() == in, "f32 plane round trip");
        abi(X1111_F32_PlaneSplit, {A(src.data()), A(mid.data()), n, n * 4}, 0, "f32 plane split ABI");
        if (n) check(X1111_F32_PlaneSplit(src.data(), mid.data(), n, n * 4 - 1) == X1111_E_CAPACITY, "f32 capacity");
        check(X1111_F32_PlaneJoin(src.data(), mid.data(), 1ull << 62, ~0ull) == X1111_E_CAPACITY, "f32 overflow");
        check(X1111_F32_PlaneJoin(nullptr, mid.data(), n, n * 4) == X1111_E_NULL, "f32 plane null");

        abi(X1111_F32_StreamSplit, {A(src.data()), n, A(sign.data()), A(expo.data()), A(frac.data())}, 0, "stream split ABI");
        for (size_t i = 0; i < n; ++i) {
            uint32_t v, f;
            std::memcpy(&v, &in[4 * i], 4);
            std::memcpy(&f, frac.data() + 4 * i, 4);
            check(sign.data()[i] == v >> 31 && expo.data()[i] == ((v >> 23) & 255) && f == (v & 0x7FFFFF), "stream fields");
        }
        abi(X1111_F32_StreamJoin, {A(sign.data()), A(expo.data()), A(frac.data()), n, A(out.data())}, 0, "stream join ABI");
        check(out.get() == in, "stream round trip");
        check(X1111_F32_StreamSplit(nullptr, n, sign.data(), expo.data(), nullptr) == X1111_E_NULL, "stream null");
        check(X1111_F32_StreamJoin(sign.data(), expo.data(), reinterpret_cast<uint32_t*>(frac.data()), ~0ull,
                                   reinterpret_cast<uint32_t*>(out.data())) == X1111_E_CAPACITY, "stream overflow");
    }
}

void transposeKernels() {
    std::printf("kernel transpose\n");
    using T = int (*)(const void*, void*, uint64_t, uint64_t);
    const T fwd[] = {X1111_Q4K_Transpose, X1111_Q6K_Transpose, X1111_Turbo_Transpose, x1111_transpose_blocks};
    const T inv[] = {X1111_Q4K_Untranspose, X1111_Q6K_Untranspose, X1111_Turbo_Untranspose};
    const size_t shapes[][2] = {{0, 5}, {5, 0}, {1, 1}, {7, 144}, {5, 210}, {33, 3}};
    for (auto& sh : shapes) {
        const size_t rows = sh[0], cols = sh[1];
        Bytes in = randomBytes(rows * cols), expect(in.size());
        for (size_t i = 0; i < rows; ++i)
            for (size_t j = 0; j < cols; ++j) expect[j * rows + i] = in[i * cols + j];
        Guarded src(in.size()), mid(in.size()), out(in.size());
        if (!in.empty()) src.set(in);
        for (T f : fwd) {
            abi(f, {A(src.data()), A(mid.data()), rows, cols}, 0, "transpose ABI");
            check(mid.get() == expect, "transpose matches reference");
        }
        for (T f : inv) {
            abi(f, {A(mid.data()), A(out.data()), rows, cols}, 0, "untranspose ABI");
            check(out.get() == in, "untranspose restores");
        }
        abi(X1111_Turbo_Copy, {A(src.data()), A(out.data()), in.size()}, 0, "copy ABI");
        check(out.get() == in, "copy");
    }
    uint8_t a[4], b[4];
    for (T f : {X1111_Q4K_Transpose, X1111_Turbo_Untranspose}) {
        check(f(nullptr, b, 1, 1) == X1111_E_NULL && f(a, nullptr, 1, 1) == X1111_E_NULL, "transpose null");
        check(f(a, b, 1ull << 40, 1ull << 40) == X1111_E_CAPACITY, "transpose overflow");
        check(f(a, b, 1ull << 30, 1ull << 30) == X1111_E_CAPACITY, "transpose extent");
    }
    check(X1111_Turbo_Copy(nullptr, b, 1) == X1111_E_NULL, "copy null");
    const int mode = X1111_Turbo_GetMode();
    check(mode >= 1 && mode <= 3, "mode range");
    abi(X1111_Turbo_GetMode, {}, static_cast<uint64_t>(mode), "mode ABI");
}

void unwindData() {
    // Every kernel with a stack frame must have unwind data.
    for (auto fn : {reinterpret_cast<DWORD64>(X1111_Q4K_Split), reinterpret_cast<DWORD64>(X1111_Q6K_PlaneSplitFast),
                    reinterpret_cast<DWORD64>(X1111_BatchApply), reinterpret_cast<DWORD64>(X1111_Q4K_Transpose)}) {
        DWORD64 base = 0;
        check(RtlLookupFunctionEntry(fn, &base, nullptr) != nullptr, "unwind data present");
    }
}

}  // namespace

int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    blockKernel("q4k", X1111_Q4K_Split, X1111_Q4K_Join, 144, refQ4);
    blockKernel("q4k.nibble", X1111_Q4K_NibbleSplit, X1111_Q4K_NibbleJoin, 144, refQ4);
    blockKernel("q6k", X1111_Q6K_Split, X1111_Q6K_Join, 210, refQ6);
    blockKernel("q6k.planes", X1111_Q6K_PlaneSplit, X1111_Q6K_PlaneJoin, 210, refPlanes);
    blockKernel("q6k.planes.fast", X1111_Q6K_PlaneSplitFast, X1111_Q6K_PlaneJoinFast, 210, refPlanes);
    f32Kernels();
    transposeKernels();
    unwindData();
    std::printf("X1111_KERNEL_CHECKS=%d\nX1111_KERNEL_FAILURES=%d\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
