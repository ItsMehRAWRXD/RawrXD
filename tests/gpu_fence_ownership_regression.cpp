#include "gpu/vulkan_fence_guard.hpp"
#include "reap/ReapMemoryBudget.hpp"

#include <cstdio>

namespace {
using namespace rawrxd::gpu;

RawVkResult g_wait_result = kRawVkSuccess;
RawVkResult g_submit_result = kRawVkSuccess;
RawVkResult g_reset_result = kRawVkSuccess;
RawVkResult g_status_result = kRawVkNotReady;
unsigned g_wait_calls = 0;
unsigned g_reset_calls = 0;

RawVkResult __stdcall fakeSubmit(RawVkQueue, uint32_t, const void*, RawVkFence) {
    return g_submit_result;
}
RawVkResult __stdcall fakeWait(RawVkDevice, uint32_t, const RawVkFence*, RawVkBool32, uint64_t) {
    ++g_wait_calls;
    return g_wait_result;
}
RawVkResult __stdcall fakeReset(RawVkDevice, uint32_t, const RawVkFence*) {
    ++g_reset_calls;
    return g_reset_result;
}
RawVkResult __stdcall fakeStatus(RawVkDevice, RawVkFence) {
    return g_status_result;
}

bool check(bool value, const char* label) {
    if (!value) std::fprintf(stderr, "FAIL: %s\n", label);
    return value;
}
}

int main() {
    using namespace rawrxd::gpu;
    RawVkDevice device = reinterpret_cast<RawVkDevice>(1);
    RawVkQueue queue = reinterpret_cast<RawVkQueue>(2);

    if (!check(SanitizeFenceTimeoutNs(0) == kDefaultBoundedFenceTimeoutNs,
               "zero timeout is bounded")) return 1;
    if (!check(SanitizeFenceTimeoutNs(UINT64_MAX) == kDefaultBoundedFenceTimeoutNs,
               "infinite timeout is bounded")) return 1;

    g_status_result = kRawVkSuccess;
    auto complete = WaitForFenceBounded(device, 7, 1, fakeWait, fakeStatus);
    if (!check(complete.vk_result == kRawVkSuccess && !complete.timed_out &&
                   complete.poll_iterations == 1,
               "already-signaled fence completes")) return 1;

    g_status_result = kRawVkNotReady;
    g_wait_result = kRawVkSuccess;
    g_wait_calls = 0;
    auto waited = WaitForFenceBounded(device, 7, 1'000'000, fakeWait, fakeStatus);
    if (!check(waited.vk_result == kRawVkSuccess && g_wait_calls == 1,
               "submitted fence completion is observed")) return 1;

    g_wait_result = kRawVkTimeout;
    g_status_result = kRawVkNotReady;
    auto timed = WaitForFenceBounded(device, 7, 1, fakeWait, fakeStatus);
    if (!check(timed.timed_out && timed.vk_result == kRawVkTimeout,
               "returned timeout is surfaced")) return 1;

    g_wait_result = kRawVkErrorDeviceLost;
    auto lost = WaitForFenceBounded(device, 7, 1'000'000, fakeWait, fakeStatus);
    if (!check(lost.device_lost && lost.vk_result == kRawVkErrorDeviceLost,
               "device loss is surfaced")) return 1;

    // A device-loss result cannot retire the physical charge.  The charge
    // remains committed until the owner explicitly confirms physical free.
    RawrXD::Reap::ReapMemoryBudget ledger(256);
    RawrXD::Reap::ReapAllocationTicket gpu_ticket{};
    if (!check(ledger.reserve(128, RawrXD::Reap::ReapMemoryDomain::GPU,
                              RawrXD::Reap::ReapAllocationClass::Expert,
                              gpu_ticket) && ledger.commit(gpu_ticket),
               "device-loss charge committed")) return 1;
    if (!check(ledger.snapshot().gpu_resident_bytes == 128,
               "device-loss preserves GPU charge")) return 1;
    if (!check(ledger.retire(gpu_ticket) &&
                   ledger.snapshot().gpu_resident_bytes == 0 &&
                   ledger.validate(),
               "physical-free retires GPU charge")) return 1;

    g_wait_result = kRawVkSuccess;
    g_submit_result = kRawVkSuccess;
    g_reset_result = kRawVkSuccess;
    g_status_result = kRawVkSuccess;
    g_reset_calls = 0;
    auto submitted = SubmitAndWaitBounded(device, queue, 1, nullptr, 7, 1,
                                          fakeSubmit, fakeWait, fakeReset, fakeStatus);
    if (!check(submitted.vk_result == kRawVkSuccess && g_reset_calls == 2,
               "successful submit resets before and after wait")) return 1;

    g_submit_result = kRawVkErrorDeviceLost;
    auto rejected = SubmitAndWaitBounded(device, queue, 1, nullptr, 7, 1,
                                         fakeSubmit, fakeWait, fakeReset, fakeStatus);
    if (!check(rejected.device_lost && rejected.vk_result == kRawVkErrorDeviceLost,
               "submit device loss preserves failure")) return 1;

    std::puts("GPU_FENCE_OWNERSHIP_REGRESSION=PASS");
    return 0;
}
