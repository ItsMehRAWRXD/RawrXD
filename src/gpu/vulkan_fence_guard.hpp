#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <cstdint>
#include <string>

namespace rawrxd::gpu {

// Bounded default fence timeout: 30 seconds in nanoseconds (replaces UINT64_MAX infinite hang)
inline constexpr uint64_t kDefaultBoundedFenceTimeoutNs = 30'000'000'000ULL;
// Poll slice interval: 250 ms per step so callers never deadlock indefinitely on GPU hang/TDR
inline constexpr uint64_t kFencePollQuantumNs = 250'000'000ULL;

// Minimal Vulkan ABI types (zero external SDK header dependency)
using RawVkDevice = void*;
using RawVkQueue  = void*;
using RawVkFence  = uint64_t;
using RawVkBool32 = uint32_t;
using RawVkResult = int32_t;

inline constexpr RawVkResult kRawVkSuccess         = 0;
inline constexpr RawVkResult kRawVkNotReady        = 1;
inline constexpr RawVkResult kRawVkTimeout         = 2;
inline constexpr RawVkResult kRawVkErrorDeviceLost = -4;

using PfnVkQueueSubmit   = RawVkResult(__stdcall*)(RawVkQueue queue, uint32_t submitCount, const void* pSubmits, RawVkFence fence);
using PfnVkWaitForFences = RawVkResult(__stdcall*)(RawVkDevice device, uint32_t fenceCount, const RawVkFence* pFences, RawVkBool32 waitAll, uint64_t timeout);
using PfnVkResetFences   = RawVkResult(__stdcall*)(RawVkDevice device, uint32_t fenceCount, const RawVkFence* pFences);
using PfnVkGetFenceStatus = RawVkResult(__stdcall*)(RawVkDevice device, RawVkFence fence);

struct FenceWaitDiagnostics {
    RawVkResult vk_result = kRawVkSuccess;
    uint64_t effective_timeout_ns = 0;
    uint64_t elapsed_ns = 0;
    uint32_t poll_iterations = 0;
    bool timed_out = false;
    bool device_lost = false;
};

// Normalizes caller timeout: maps 0 or UINT64_MAX to kDefaultBoundedFenceTimeoutNs (30s)
constexpr uint64_t SanitizeFenceTimeoutNs(uint64_t requested_timeout_ns) noexcept {
    if (requested_timeout_ns == 0ULL || requested_timeout_ns == UINT64_MAX) {
        return kDefaultBoundedFenceTimeoutNs;
    }
    return requested_timeout_ns;
}

// Bounded, TDR-safe fence wait loop that never blocks infinitely even when perf recorder is disabled
FenceWaitDiagnostics WaitForFenceBounded(
    RawVkDevice device,
    RawVkFence fence,
    uint64_t requested_timeout_ns,
    PfnVkWaitForFences pfn_wait,
    PfnVkGetFenceStatus pfn_status = nullptr) noexcept;

// Combined submit + bounded wait + fence reset helper for endSubmitWait
FenceWaitDiagnostics SubmitAndWaitBounded(
    RawVkDevice device,
    RawVkQueue queue,
    uint32_t submit_count,
    const void* p_submits,
    RawVkFence fence,
    uint64_t requested_timeout_ns,
    PfnVkQueueSubmit pfn_submit,
    PfnVkWaitForFences pfn_wait,
    PfnVkResetFences pfn_reset,
    PfnVkGetFenceStatus pfn_status = nullptr) noexcept;

// Resolves vulkan-1.dll entry points dynamically if caller does not pass device dispatch pointers
bool ResolveGlobalVulkanFenceProcs(
    PfnVkQueueSubmit* out_submit,
    PfnVkWaitForFences* out_wait,
    PfnVkResetFences* out_reset,
    PfnVkGetFenceStatus* out_status) noexcept;

// Locates llama-simple.exe across workspace build folders, PATH, and standard local directories
std::wstring LocateLlamaSimpleExecutable(const std::wstring& workspace_root = L"F:\\rawrxd");

} // namespace rawrxd::gpu