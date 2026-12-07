#include "deep2/ResidencyManager.hpp"
#include <array>
#include <cstdio>
#include <cstring>

using namespace Deep2;
static int failures = 0;
static void check(bool ok, const char* name) {
    if (!ok) { ++failures; std::fprintf(stderr, "FAIL %s\n", name); }
}
static void budget() {
    std::array<unsigned char, 8192> src{};
    src.fill(42);
    ResidencyManager m;
    ResidencyConfig cfg;
    cfg.maxResidentBytes = 4096;
    check(m.Initialize(cfg), "K1 initialize");
    check(m.RegisterTensor("a", 0, 4096, src.data()), "K1 register a");
    check(m.RegisterTensor("b", 4096, 4096, src.data()), "K1 register b");
    check(m.RegisterTensor("large", 8192, 8192, src.data()), "K1 register large");
    auto a = m.AcquireLease("a");
    check(a.valid(), "K1 acquire a");
    check(m.GetCurrentResidentBytes() == 4096, "K1 budget full");
    check(!m.AcquireLease("b").valid(), "K1 ordinary overbudget refused");
    check(!m.AcquireLease("large").valid(), "K1 oversized blocked by pin");
    check(m.GetTotalEvictions() == 0, "K1 failed admission no eviction");
    a.release();
    auto big = m.AcquireLease("large");
    check(big.valid(), "K1 dedicated window");
    check(m.GetCurrentResidentBytes() == 8192, "K1 dedicated bytes");
    check(!m.AcquireLease("b").valid(), "K1 dedicated exclusive");
    big.release();
    auto b = m.AcquireLease("b");
    check(b.valid(), "K1 ordinary after dedicated");
    check(m.GetCurrentResidentBytes() == 4096, "K1 budget restored");
    check(b.valid() && std::memcmp(b.data(), src.data(), 4096) == 0, "K1 source bytes");
}
int main() {
    budget();
    return failures ? 1 : 0;
}
