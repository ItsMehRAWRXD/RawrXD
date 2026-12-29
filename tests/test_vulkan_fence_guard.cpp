#include "../src/gpu/vulkan_fence_guard.hpp"
#include <cassert>
#include <cstdio>

using namespace rawrxd::gpu;

namespace {

RawVkResult __stdcall MockWaitAlwaysTimeout(RawVkDevice, uint32_t, const RawVkFence*, RawVkBool32, uint64_t timeout) {
    const DWORD ms = static_cast<DWORD>(timeout / 1'000'000ULL);
    ::Sleep(ms > 0 ? ms : 1);
    return kRawVkTimeout;
}

RawVkResult __stdcall MockWaitSucceedSecondTry(RawVkDevice, uint32_t, const RawVkFence*, RawVkBool32, uint64_t) {
    static int calls = 0;
    return (++calls >= 2) ? kRawVkSuccess : kRawVkTimeout;
}

} // namespace

int main() {
    // 1. Verify timeout sanitization (0 and UINT64_MAX -> 30s)
    assert(SanitizeFenceTimeoutNs(0ULL) == kDefaultBoundedFenceTimeoutNs);
    assert(SanitizeFenceTimeoutNs(UINT64_MAX) == kDefaultBoundedFenceTimeoutNs);
    assert(SanitizeFenceTimeoutNs(500'000'000ULL) == 500'000'000ULL);

    // 2. Verify stalled fence returns VK_TIMEOUT instead of infinite hang (50ms test budget)
    const auto timeout_diag = WaitForFenceBounded(
        reinterpret_cast<RawVkDevice>(0x1),
        0x100ULL,
        50'000'000ULL,
        &MockWaitAlwaysTimeout,
        nullptr);
    assert(timeout_diag.timed_out == true);
    assert(timeout_diag.vk_result == kRawVkTimeout);
    assert(timeout_diag.poll_iterations >= 1);

    // 3. Verify transient VK_TIMEOUT recovers on subsequent poll quantum
    const auto recover_diag = WaitForFenceBounded(
        reinterpret_cast<RawVkDevice>(0x1),
        0x100ULL,
        2'000'000'000ULL,
        &MockWaitSucceedSecondTry,
        nullptr);
    assert(recover_diag.vk_result == kRawVkSuccess);
    assert(recover_diag.timed_out == false);
    assert(recover_diag.poll_iterations == 2);

    // 4. Probe local filesystem for llama-simple.exe
    const std::wstring llama_path = LocateLlamaSimpleExecutable(L"F:\\rawrxd");
    std::wprintf(L"PASS: TimeoutMs=%.2f RecoverIters=%u LlamaSimplePath=%ls\n",
        static_cast<double>(timeout_diag.elapsed_ns) / 1'000'000.0,
        recover_diag.poll_iterations,
        llama_path.empty() ? L"<not found in F:\\rawrxd or PATH>" : llama_path.c_str());
    return 0;
}