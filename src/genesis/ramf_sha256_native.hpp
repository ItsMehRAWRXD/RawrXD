#pragma once
#include <cstddef>
#include <cstdint>
namespace rawr::genesis {
struct alignas(8) Sha256NativeContext {
    std::uint32_t state[8];
    std::uint64_t bytes;
    std::uint32_t used;
    std::uint32_t phase;
    std::byte block[64];
};
static_assert(sizeof(Sha256NativeContext) == 112);
static_assert(offsetof(Sha256NativeContext, bytes) == 32);
static_assert(offsetof(Sha256NativeContext, used) == 40);
static_assert(offsetof(Sha256NativeContext, phase) == 44);
static_assert(offsetof(Sha256NativeContext, block) == 48);
// Output must be 32 writable bytes disjoint from the context. Update input
// must be readable and disjoint from the context. A null input is valid only
// for zero length. Transform is internal, requiring one complete block.
extern "C" std::uint32_t Genesis_Sha256Init(Sha256NativeContext*);
extern "C" std::uint32_t Genesis_Sha256Update(Sha256NativeContext*, const std::byte*, std::size_t);
extern "C" void Genesis_Sha256Transform(Sha256NativeContext*, const std::byte*);
extern "C" std::uint32_t Genesis_Sha256Final(Sha256NativeContext*, std::byte*);
extern "C" std::uint32_t Genesis_RamfSha256Native(const std::byte*, std::size_t, std::byte*);
}
