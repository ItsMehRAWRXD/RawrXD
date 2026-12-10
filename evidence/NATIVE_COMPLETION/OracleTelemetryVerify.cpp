#define PSAPI_VERSION 2
// PC71-PC105 (CPU subset): independent oracle differential + native telemetry.
#include "NativeScalarOracle.hpp"
#include "deep2/QuantCompletionBatch07.hpp"  // existing reference (cross-check only)

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>

#include <iostream>
#include <vector>
#include <array>
#include <random>
#include <chrono>
#include <cmath>
#include <algorithm>

using namespace rawrxd::oracle;

static unsigned passed = 0, failed = 0;
static void check(bool c, const char* n) {
    if (c) { ++passed; std::cout << "PASS " << n << '\n'; }
    else   { ++failed; std::cout << "FAIL " << n << '\n'; }
}

int main() {
    // PC76: F16/BF16 boundary golden vectors.
    check(fromHalf(0x3C00) == 1.0f, "PC76_HALF_1P0");
    check(fromHalf(0xC000) == -2.0f, "PC76_HALF_NEG2");
    check(fromHalf(0x0001) == std::ldexp(1.0f, -24), "PC76_HALF_SUBNORMAL");
    check(fromBf16(0x3F80) == 1.0f, "PC76_BF16_1P0");
    check(fromBf16(0xC000) == -2.0f, "PC76_BF16_NEG2");

    // PC73-75: independent oracle vs existing reference on random blocks.
    std::mt19937 rng(0x4f7261u);
    bool q2 = true, q4 = true, q6 = true;
    double maxDiff = 0;
    for (int t = 0; t < 64; ++t) {
        std::array<uint8_t, 256> blk{};
        for (auto& v : blk) v = uint8_t(rng() & 255u);
        // Seed finite half scales (1.0 = 0x3C00) so the reference decoder
        // does not reject the block for non-finite intermediates.
        blk[0]=0x00; blk[1]=0x3C; blk[2]=0x00; blk[3]=0x3C;      // Q4_K d,dmin
        blk[80]=0x00; blk[81]=0x3C; blk[82]=0x00; blk[83]=0x3C;  // Q2_K d,dmin
        blk[208]=0x00; blk[209]=0x3C;                              // Q6_K d
        std::array<float, 256> a{}, b{};
        if (q2k(blk.data(), a) && Deep2::QuantCompletion::decode(Deep2::QuantCompletion::Type::Q2K, std::span(blk).first(84), b))
            for (size_t i = 0; i < 256; ++i) { if (a[i] != b[i]) q2 = false; maxDiff = std::max(maxDiff, double(std::abs(a[i]-b[i]))); }
        else q2 = false;
        if (q4k(blk.data(), a) && Deep2::QuantCompletion::decode(Deep2::QuantCompletion::Type::Q4K, std::span(blk).first(144), b))
            for (size_t i = 0; i < 256; ++i) { if (a[i] != b[i]) q4 = false; maxDiff = std::max(maxDiff, double(std::abs(a[i]-b[i]))); }
        else q4 = false;
        if (q6k(blk.data(), a) && Deep2::QuantCompletion::decode(Deep2::QuantCompletion::Type::Q6K, std::span(blk).first(210), b))
            for (size_t i = 0; i < 256; ++i) { if (a[i] != b[i]) q6 = false; maxDiff = std::max(maxDiff, double(std::abs(a[i]-b[i]))); }
        else q6 = false;
    }
    check(q2, "PC73_Q2K_ORACLE_PARITY");
    check(q4, "PC74_Q4K_ORACLE_PARITY");
    check(q6, "PC75_Q6K_ORACLE_PARITY");
    std::cout << "ORACLE_MAX_DIFF=" << maxDiff << '\n';

    // PC77: independent GEMV analytical check. w=[1,2,3,4] (2 rows of 2), x=[1,1] -> [3,7].
    std::vector<float> w{1,2,3,4}, x{1,1}, out(2);
    check(gemv(w,x,out) && out[0]==3.0f && out[1]==7.0f, "PC77_GEMV_ANALYTICAL");

    // PC99-PC101: native Windows process memory telemetry.
    PROCESS_MEMORY_COUNTERS pmc{};
    bool memOk = GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc)) != 0;
    check(memOk, "PC99_GETPROCESSMEMORYINFO");
    std::cout << "PROCESS_PEAK_WORKING_SET_BYTES=" << pmc.PeakWorkingSetSize << '\n';
    std::cout << "PROCESS_PRIVATE_BYTES=" << pmc.PagefileUsage << '\n';

    // PC102-PC103: monotonic timing proxy (FP64 GEMV throughput).
    const size_t N = 512;
    std::vector<float> big(N*N), xin(N), yout(N);
    for (size_t i = 0; i < big.size(); ++i) big[i] = float((i % 7) - 3) * 0.25f;
    for (size_t i = 0; i < N; ++i) xin[i] = 1.0f;
    auto t0 = std::chrono::steady_clock::now();
    gemv(big, xin, yout);
    auto t1 = std::chrono::steady_clock::now();
    double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    std::cout << "GEMV_ELEMENTS=" << (N*N) << " ELAPSED_MS=" << ms
              << " ELEMENTS_PER_MS=" << (ms > 0 ? double(N*N)/ms : 0) << '\n';

    std::cout << "TESTS_PASSED=" << passed << '\n'
              << "TESTS_FAILED=" << failed << '\n'
              << "ORACLE_TELEMETRY=" << (failed ? "FAIL" : "PASS") << '\n';
    return failed ? 1 : 0;
}
