#pragma once
// B285: page-granular host allocation used where Deep2 previously called
// VirtualAlloc/VirtualFree directly. Windows behaviour is unchanged
// (VirtualAlloc MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE; VirtualFree
// MEM_RELEASE). POSIX uses an anonymous private mapping, which is likewise
// page-aligned and zero-filled.
#include <cstddef>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <sys/mman.h>
#endif

namespace rawrxd {

inline void* PageAlloc(std::size_t bytes) noexcept {
    if (bytes == 0) return nullptr;
#ifdef _WIN32
    return VirtualAlloc(nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
#else
    void* p = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? nullptr : p;
#endif
}

// `bytes` must be the size passed to PageAlloc (ignored on Windows, where
// MEM_RELEASE frees the whole reservation).
inline void PageFree(void* p, std::size_t bytes) noexcept {
    if (!p) return;
#ifdef _WIN32
    (void)bytes;
    VirtualFree(p, 0, MEM_RELEASE);
#else
    munmap(p, bytes);
#endif
}

} // namespace rawrxd
