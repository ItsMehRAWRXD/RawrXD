#include <windows.h>

#include <cstdint>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "x1111_gguf.hpp"

using u8 = uint8_t;
using u64 = uint64_t;

static bool same(const char* a, const char* b, u64& n) {
    std::ifstream x(a, std::ios::binary), y(b, std::ios::binary);
    std::vector<char> A(1 << 20), B(1 << 20);
    n = 0;
    for (;;) {
        x.read(A.data(), A.size());
        y.read(B.data(), B.size());
        const auto k = x.gcount();
        if (k != y.gcount() || memcmp(A.data(), B.data(), static_cast<size_t>(k)) != 0) return false;
        n += static_cast<u64>(k);
        if (!k) return true;
    }
}

int main(int ac, char** av) {
    const char* in = ac > 1 ? av[1] : "models/tinyllama.gguf";
    const char* out = ac > 2 ? av[2] : "generated/tinyllama.x1111.reconstructed.gguf";
    x1111gguf::Index index;
    if (int rc = x1111gguf::readIndex(in, index)) return rc;
    if (!CopyFileA(in, out, FALSE)) return 5;
    std::ifstream s(in, std::ios::binary);
    std::fstream o(out, std::ios::binary | std::ios::in | std::ios::out);
    if (!s || !o) return 6;
    const size_t cap = static_cast<size_t>(x1111gguf::CHUNK_UNITS * 210);
    std::vector<u8> a(cap), b(cap), c(cap);
    u64 f = 0, q4c = 0, q6c = 0, done = 0;
    for (const auto& t : index.tensors) {
        s.seekg(static_cast<std::streamoff>(t.offset));
        o.seekp(static_cast<std::streamoff>(t.offset));
        const u64 unit = x1111gguf::unitBytes(t.type), chunk = unit * x1111gguf::CHUNK_UNITS;
        for (u64 left = t.bytes; left;) {
            const u64 k = left < chunk ? left : chunk;
            s.read(reinterpret_cast<char*>(a.data()), static_cast<std::streamsize>(k));
            if (static_cast<u64>(s.gcount()) != k) return 7;
            if (!x1111gguf::roundTrip(t.type, a.data(), b.data(), c.data(), k)) return t.type == 12 ? 8 : 9;
            (t.type == 0 ? f : t.type == 12 ? q4c : q6c) += k / unit;
            o.write(reinterpret_cast<const char*>(c.data()), static_cast<std::streamsize>(k));
            left -= k;
            done += k;
        }
    }
    o.close();
    if (!o) return 6;
    u64 restored;
    const bool ok = same(in, out, restored);
    std::cout << "GG09_TRANSFORMED_WRITER=" << (ok ? "PASS" : "FAIL") << "\nREAL_F32_BLOCKS=" << f
              << "\nREAL_Q4K_BLOCKS=" << q4c << "\nREAL_Q6K_BLOCKS=" << q6c << "\nTRANSFORMED_BYTES=" << done
              << "\nRESTORED_BYTES=" << restored << "\nFULL_BYTE_PARITY=" << (ok ? "PASS" : "FAIL")
              << "\nPROCESS_EXIT=" << (ok ? 0 : 10) << "\n";
    return ok ? 0 : 10;
}
