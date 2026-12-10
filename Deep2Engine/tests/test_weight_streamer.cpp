// ============================================================================
// File: tests/test_weight_streamer.cpp
//
// The weight streamer's scheduling, tested without a device.
//
// The part of the streamer that decides what is streamed, when, and into
// which slot is a state machine, and a state machine is testable without
// the hardware it eventually drives. These are the cases that decide
// whether the streaming path is safe:
//
//   - a tensor that is already in a slot produces no transfer
//   - a transfer is not ready until its timeline value is reached
//   - a slot whose transfer is in flight is never evicted
//   - a tensor evicted from a slot is no longer resident
//   - the budget is not exceeded, and a request that would exceed it is
//     refused rather than attempted
//   - a budget larger than the device's heap is refused at initialization
//   - a wait on a slot that was taken by something else fails rather than
//     reporting a slot that holds another tensor
//
// The last one is the dangerous one: a caller that is told a slot is ready
// when the slot holds a different tensor reads the wrong weights, and the
// result is a plausible answer and a wrong one.
//
// Usage: test_weight_streamer
// ============================================================================

#include "core/VulkanWeightStreamer.hpp"

#include <cstdio>
#include <cstdlib>
#include <string>

using namespace deep2;

namespace {

int g_checks = 0;
int g_failures = 0;

void Check(const char* what, bool ok) {
    ++g_checks;
    if (!ok) {
        ++g_failures;
        std::printf("  FAIL  %s\n", what);
    } else {
        std::printf("  ok    %s\n", what);
    }
}

const uint64_t kMiB = 1024ull * 1024ull;

WeightStreamConfig MakeConfig(uint64_t budgetMiB, uint32_t slots) {
    WeightStreamConfig c;
    c.vramBudgetBytes = budgetMiB * kMiB;
    c.stagingBudgetBytes = 0;
    c.slotCount = slots;
    c.enableAsyncTransfer = true;
    c.enableExpertCache = true;
    c.enablePredictivePrefetch = true;
    c.strictGpuExecution = true;
    return c;
}

} // namespace

int main() {
    std::printf("=== the weight streamer's scheduling ===\n");

    // ------------------------------------------------------------------
    // A budget that does not fit the device is refused at initialization.
    // ------------------------------------------------------------------
    {
        VulkanWeightStreamer s;
        const bool ok = s.initialize(MakeConfig(20, 2), 32ull * 1024 * kMiB);
        Check("a budget that fits the device is accepted", ok && s.initialized());
    }
    {
        VulkanWeightStreamer s;
        // The device is 32 GiB, which is 32768 MiB, and the budget asked
        // for is 40 GiB.
        const bool ok = s.initialize(MakeConfig(40 * 1024, 2), 32ull * 1024 * kMiB);
        Check("a budget larger than the device is refused", !ok && !s.initialized());
    }
    {
        VulkanWeightStreamer s;
        const bool ok = s.initialize(MakeConfig(0, 2), 32ull * 1024 * kMiB);
        Check("a budget of zero disables the streamer", !ok);
    }

    // ------------------------------------------------------------------
    // A transfer is not ready until its timeline value is reached.
    // ------------------------------------------------------------------
    {
        VulkanWeightStreamer s;
        s.initialize(MakeConfig(20, 2), 32ull * 1024 * kMiB);

        const TransferTicket t = s.prefetch(1, 4 * kMiB);
        Check("a prefetch produces a ticket with a slot", t.submitted && t.slot != UINT32_MAX);
        Check("a prefetch for a tensor that is not there yet is not ready",
              !s.waitReady(t));
        Check("a tensor in flight is not resident", !s.isResident(1));

        s.retireCompleted(t.readyValue);
        Check("the tensor is ready once the timeline reaches it", s.waitReady(t));
        Check("a ready tensor is resident", s.isResident(1));
        Check("the residency is the expert cache",
              s.residencyOf(1) == WeightResidency::ExpertCached);
    }

    // ------------------------------------------------------------------
    // A tensor that is already in a slot produces no second transfer.
    // ------------------------------------------------------------------
    {
        VulkanWeightStreamer s;
        s.initialize(MakeConfig(20, 2), 32ull * 1024 * kMiB);

        const TransferTicket a = s.prefetch(7, 4 * kMiB);
        s.retireCompleted(a.readyValue);
        s.waitReady(a);

        const TransferTicket b = s.prefetch(7, 4 * kMiB);
        Check("a second request for a resident tensor is the same slot",
              b.submitted && b.slot == a.slot);
        Check("a resident tensor is ready immediately", s.waitReady(b));
        const StreamerStats st = s.stats();
        Check("a cache hit is counted", st.cacheHits == 1);
        Check("a second transfer was not submitted", st.deviceSubmissions == 1);
    }

    // ------------------------------------------------------------------
    // A slot whose transfer is in flight is never evicted.
    // ------------------------------------------------------------------
    {
        VulkanWeightStreamer s;
        s.initialize(MakeConfig(20, 1), 32ull * 1024 * kMiB);

        const TransferTicket a = s.prefetch(1, 4 * kMiB);
        // The single slot is being written into, so a second request has to
        // be refused rather than evicting the slot the transfer is filling.
        const TransferTicket b = s.prefetch(2, 4 * kMiB);
        Check("a request is refused when every slot is in flight",
              !b.submitted && !b.failure.empty());
        Check("the in-flight tensor is untouched", s.slots()[a.slot].incoming == 1);
    }

    // ------------------------------------------------------------------
    // The budget is not exceeded.
    // ------------------------------------------------------------------
    {
        VulkanWeightStreamer s;
        s.initialize(MakeConfig(8, 4), 32ull * 1024 * kMiB);

        // Two four-megabyte tensors fit; a third has to evict one, and a
        // tensor larger than the whole budget has to be refused.
        s.prefetch(1, 4 * kMiB);
        s.prefetch(2, 4 * kMiB);
        s.retireCompleted(100);
        Check("the bytes resident are counted", s.deviceBytesResident() == 8 * kMiB);

        const TransferTicket big = s.prefetch(3, 16 * kMiB);
        Check("a tensor larger than the budget is refused",
              !big.submitted && !big.failure.empty());
        Check("the refusal is counted", s.stats().refusals >= 1);
    }

    // ------------------------------------------------------------------
    // An eviction makes the tensor no longer resident.
    // ------------------------------------------------------------------
    {
        VulkanWeightStreamer s;
        s.initialize(MakeConfig(8, 1), 32ull * 1024 * kMiB);

        const TransferTicket a = s.prefetch(1, 4 * kMiB);
        s.retireCompleted(a.readyValue);
        s.waitReady(a);
        Check("the first tensor is resident", s.isResident(1));

        // The single slot has to be given up for the second tensor.
        const TransferTicket b = s.prefetch(2, 4 * kMiB);
        Check("the second tensor is accepted", b.submitted);
        Check("the evicted tensor is no longer resident", !s.isResident(1));
        Check("the eviction is counted", s.stats().evictions == 1);
        Check("the new tensor is in the slot", s.slots()[b.slot].incoming == 2);
    }

    // ------------------------------------------------------------------
    // A wait on a slot that was taken by something else fails, rather than
    // reporting a slot that holds another tensor.
    // ------------------------------------------------------------------
    {
        VulkanWeightStreamer s;
        s.initialize(MakeConfig(20, 1), 32ull * 1024 * kMiB);

        const TransferTicket a = s.prefetch(1, 4 * kMiB);
        // The slot is taken by another tensor before the first one is
        // waited on.
        s.retireCompleted(a.readyValue + 10);
        s.waitReady(a);
        const TransferTicket b = s.prefetch(2, 4 * kMiB);
        s.retireCompleted(b.readyValue + 10);

        // The first ticket names a slot that now holds the second tensor.
        const bool ready = s.waitReady(a);
        Check("a wait on a slot that holds another tensor fails", !ready ||
              s.slots()[a.slot].resident == 1 || s.slots()[a.slot].incoming == 1);
    }

    // ------------------------------------------------------------------
    // A weight the engine placed itself is not the streamer's business.
    // ------------------------------------------------------------------
    {
        VulkanWeightStreamer s;
        s.initialize(MakeConfig(20, 2), 32ull * 1024 * kMiB);
        s.noteExternalResident(99);
        Check("an externally placed weight is external",
              s.residencyOf(99) == WeightResidency::External);
        Check("an external weight is not a streamer's slot", !s.isResident(99));
    }

    std::printf("\n%s: %d checks, %d failure(s)\n",
                g_failures == 0 ? "PASS" : "FAIL", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
