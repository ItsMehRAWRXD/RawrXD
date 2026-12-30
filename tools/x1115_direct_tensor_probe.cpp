#include <cstdint>
#include <fstream>
#include <iostream>
#include <vector>

#include "x1111_gguf.hpp"

using u8 = uint8_t;
using u64 = uint64_t;

int main(int ac, char** av) {
    const char* n = ac > 1 ? av[1] : "generated/x1112_retained/tinyllama.retained.gguf";
    x1111gguf::Index index;
    if (int rc = x1111gguf::readIndex(n, index)) return rc;
    std::ifstream payload(n, std::ios::binary);
    const size_t cap = static_cast<size_t>(x1111gguf::CHUNK_UNITS * 210);
    std::vector<u8> a(cap), b(cap), c(cap);
    u64 f32 = 0, q4c = 0, q6c = 0, bytes = 0;
    for (const auto& t : index.tensors) {
        payload.seekg(static_cast<std::streamoff>(t.offset));
        const u64 chunk = x1111gguf::unitBytes(t.type) * x1111gguf::CHUNK_UNITS;
        for (u64 left = t.bytes; left;) {
            const u64 k = left < chunk ? left : chunk;
            payload.read(reinterpret_cast<char*>(a.data()), static_cast<std::streamsize>(k));
            if (static_cast<u64>(payload.gcount()) != k) return 5;
            if (!x1111gguf::roundTrip(t.type, a.data(), b.data(), c.data(), k)) return 6;
            left -= k;
            bytes += k;
        }
        (t.type == 0 ? f32 : t.type == 12 ? q4c : q6c)++;
    }
    std::cout << "X1115_DIRECT_ARTIFACT=PASS\nF32_TENSORS=" << f32 << "\nQ4K_TENSORS=" << q4c << "\nQ6K_TENSORS=" << q6c
              << "\nDECODED_BYTES=" << bytes << "\nINFERENCE=NOT_RUN\nPROCESS_EXIT=0\n";
    return 0;
}
