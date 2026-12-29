// Compiler-isolated CPU feature detection. Keep cpuid.h away from the
// Windows/intrin.h-heavy Deep2 engine translation unit.
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#endif

namespace {
bool os_avx_enabled(unsigned int ecx) {
    if ((ecx & (1u << 27)) == 0 || (ecx & (1u << 28)) == 0) return false;
#if defined(_MSC_VER)
    return (_xgetbv(0) & 0x6u) == 0x6u;
#elif defined(__x86_64__) || defined(__i386__)
    return (__builtin_ia32_xgetbv(0) & 0x6u) == 0x6u;
#else
    return false;
#endif
}
bool cpuid_leaf(unsigned int leaf, unsigned int subleaf, unsigned int out[4]) {
#if defined(_MSC_VER)
    int v[4] = {};
    __cpuidex(v, static_cast<int>(leaf), static_cast<int>(subleaf));
    for (int i = 0; i < 4; ++i) out[i] = static_cast<unsigned int>(v[i]);
    return true;
#elif defined(__GNUC__) && (defined(__x86_64__) || defined(__i386__))
    return __get_cpuid_count(leaf, subleaf, &out[0], &out[1], &out[2], &out[3]) != 0;
#else
    return false;
#endif
}
}
extern "C" int Deep2_HasAVX2() {
    unsigned int v[4] = {};
    return cpuid_leaf(1, 0, v) && os_avx_enabled(v[2]) && cpuid_leaf(7, 0, v) && (v[1] & (1u << 5)) ? 1 : 0;
}
extern "C" int Deep2_HasFMA() {
    unsigned int v[4] = {};
    return cpuid_leaf(1, 0, v) && os_avx_enabled(v[2]) && (v[2] & (1u << 12)) ? 1 : 0;
}
extern "C" int Deep2_HasAVX512() {
    unsigned int v[4] = {};
    if (!cpuid_leaf(1, 0, v) || !os_avx_enabled(v[2])) return 0;
    if (!cpuid_leaf(7, 0, v)) return 0;
    const unsigned int ebx = v[1];
    return (ebx & (1u << 16)) && (ebx & (1u << 17)) &&
           (ebx & (1u << 30)) && (ebx & (1u << 31)) && Deep2_HasFMA();
}
