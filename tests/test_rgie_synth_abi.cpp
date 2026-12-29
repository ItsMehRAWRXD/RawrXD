#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cassert>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <vector>

struct alignas(16) RGIE_SYNTH_KERNEL {
    uint64_t CodePagePtr;
    uint64_t CodeByteLength;
    uint64_t UnrollFactor;
    uint32_t IsExecutable;
    uint32_t Reserved;
};

extern "C" uint32_t RGIESynthCreateFmaKernel(uint32_t unroll8Count, RGIE_SYNTH_KERNEL* pOutKernel);
extern "C" float RGIESynthExecuteFmaKernel(const RGIE_SYNTH_KERNEL* pKernel, const float* pWeights, const float* pActs, uint64_t blockCount);
extern "C" uint32_t RGIESynthDestroyFmaKernel(RGIE_SYNTH_KERNEL* pKernel);

extern "C" uint32_t RGIEAbiInvokeVerified4(
    void* pTargetFn,
    uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4,
    uint64_t* pOutReturnValue);

extern "C" uint32_t RGIEComputeSplitBasisPoints(uint64_t primaryVram, uint64_t secondaryVram);

int main() {
    // 1. Synthesize 4-lane (32 floats/block) W^X AVX2+FMA kernel
    RGIE_SYNTH_KERNEL kern{};
    assert(RGIESynthCreateFmaKernel(4, &kern) == 0);
    assert(kern.IsExecutable == 1);
    assert(kern.CodePagePtr != 0 && kern.CodeByteLength > 0);

    // 2. Verify OS page protection is strictly PAGE_EXECUTE_READ (no W+X)
    MEMORY_BASIC_INFORMATION mbi{};
    assert(::VirtualQuery(reinterpret_cast<void*>(kern.CodePagePtr), &mbi, sizeof(mbi)) == sizeof(mbi));
    assert(mbi.Protect == PAGE_EXECUTE_READ);

    // 3. Execute synthesized kernel over 64 blocks (2,048 float32 elements)
    constexpr uint64_t kBlocks = 64;
    constexpr uint64_t kElements = kBlocks * 32;
    std::vector<float> w(kElements), a(kElements);
    double expected = 0.0;
    for (uint64_t i = 0; i < kElements; ++i) {
        w[i] = static_cast<float>(static_cast<int>(i % 19) - 9) * 0.1f;
        a[i] = static_cast<float>(static_cast<int>(i % 11) - 5) * 0.2f;
        expected += static_cast<double>(w[i]) * static_cast<double>(a[i]);
    }

    const float actual = RGIESynthExecuteFmaKernel(&kern, w.data(), a.data(), kBlocks);
    std::fprintf(stderr, "DEBUG: kElements=%llu kBlocks=%llu\n", kElements, kBlocks);
    std::fprintf(stderr, "DEBUG: expected_double=%.10g expected_float=%.10g actual=%.10g diff=%.10g\n",
        expected, static_cast<float>(expected), actual,
        std::fabs(actual - static_cast<float>(expected)));
    assert(std::fabs(actual - static_cast<float>(expected)) < 1e-3f);

    // 4. Verify ABI trampoline across MASM entry point
    uint64_t split_ret = 0;
    const uint32_t abi_err = RGIEAbiInvokeVerified4(
        reinterpret_cast<void*>(&RGIEComputeSplitBasisPoints),
        32ULL << 30, 16ULL << 30, 0, 0, &split_ret);
    assert(abi_err == 0);
    assert(split_ret == 6666);

    // 5. Destroy & scrub synthesized page
    assert(RGIESynthDestroyFmaKernel(&kern) == 0);
    assert(kern.IsExecutable == 0 && kern.CodePagePtr == 0);

    std::printf("PASS: SynthBytes=%llu Protect=0x%lX DotActual=%.4f DotExpected=%.4f AbiErr=%u\n",
        kern.CodeByteLength, mbi.Protect, actual, expected, abi_err);
    return 0;
}