// ============================================================================
// File: src/core/VulkanWeightStreamer.hpp
//
// The weight streamer.
//
// A weight that is resident on the device is read where it lies. A weight
// that is not resident has to be brought there before it can be used, and
// the bringing is the expensive part: it crosses a bus that is an order of
// magnitude slower than the memory the weights live in once they are
// there.
//
// This component owns that traffic and nothing else. It does not dispatch
// compute, it does not know what a layer is, and it does not decide what
// the engine executes. It answers one question: "is this tensor ready to
// be read on the device, and if not, when will it be?"
//
// It is a separate component because the alternative is a compute
// dispatcher that also pages memory, and a compute dispatcher that also
// pages memory is a compute dispatcher whose failure modes include the
// memory system.
//
// ---------------------------------------------------------------------------
// The three modes
// ---------------------------------------------------------------------------
//
//   Resident      The weights are in device memory and are read where they
//                 are. The fast path, and the one a model that fits wants.
//
//   Streamed      The weights are in host memory and are copied into a
//                 reusable device slot before the execution that needs
//                 them. The slot is reused, so the transfer cost is paid
//                 once per residency epoch and not once per use.
//
//   ExpertCached  A routed model asks for an expert by index. The expert is
//                 either in the cache, in which case it is used where it
//                 lies, or it is not, in which case it is brought in and
//                 the request waits for it.
//
// The modes are not exclusive per tensor: the streamer holds a residency
// table and every tensor is in one of them at any moment.
//
// ---------------------------------------------------------------------------
// The synchronisation
// ---------------------------------------------------------------------------
//
// A transfer is submitted on a transfer queue and is completed by a
// timeline semaphore. The compute side waits on the semaphore value for
// the slot it is about to read, and the streamer retires completed slots
// when the timeline passes them.
//
// The wait is on a semaphore and not on a fence, because a timeline
// semaphore can be waited on by a submission and not only by the host.
// A fence would make every transfer a host round trip, which is exactly
// the synchronisation the asynchronous path is supposed to avoid.
//
// Where the transfer queue and the compute queue are in different queue
// families, the ownership transfer is explicit: a release operation on the
// transfer queue and an acquire operation on the compute queue, with the
// semaphore between them. On a single family there is no ownership to
// transfer and the release and acquire are omitted.
//
// ---------------------------------------------------------------------------
// The budget
// ---------------------------------------------------------------------------
//
// The streamer is given a budget in device bytes and it stays inside it.
// The budget is checked against the device's actual heap at initialization,
// and the allocation is refused if the budget does not fit, so the
// streamer cannot be the reason a device runs out of memory.
//
// The budget is a *streaming* budget: the weights that are resident all
// the time are not counted against it, because they are not streamed.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace deep2 {

// How a tensor's weights are reached.
enum class WeightResidency : uint32_t {
    // Not in the streamer at all: the engine keeps the weights where it
    // placed them and the streamer is not involved.
    External = 0,
    // In device memory, read where it lies.
    Resident = 1,
    // In host memory, copied into a slot before it is read.
    Streamed = 2,
    // In the expert cache, brought in on demand.
    ExpertCached = 3,
};

const char* WeightResidencyName(WeightResidency r);

// A tensor, as the streamer names it.
using TensorId = uint64_t;

// A slot in the device memory the streamer owns.
struct WeightSlot {
    uint32_t index = 0;
    // The tensor that occupies the slot, and the one it is being filled
    // with. Both are meaningful at different times.
    TensorId resident = 0;
    TensorId incoming = 0;
    // The timeline value at which the slot's transfer completed.
    uint64_t readyValue = 0;
    // The bytes the slot holds.
    uint64_t bytes = 0;
    // Whether the slot holds something usable.
    bool valid = false;
    // The last time the slot was read, for the eviction order.
    uint64_t lastUse = 0;
};

// A request for a transfer, and the handle to wait on it.
struct TransferTicket {
    // The slot the transfer is filling, or UINT32_MAX when the request was
    // refused.
    uint32_t slot = UINT32_MAX;
    // The tensor the transfer is for.
    TensorId tensor = 0;
    // The timeline value the transfer will complete at.
    uint64_t readyValue = 0;
    // Whether the transfer was submitted.
    bool submitted = false;
    // Why the request was refused, when it was.
    std::string failure;
};

// The configuration.
struct WeightStreamConfig {
    // The device bytes the streamer may hold in its slots. Zero means the
    // streamer is disabled and every request is refused.
    uint64_t vramBudgetBytes = 0;
    // The host bytes the streamer may hold in its staging. Zero means the
    // staging is sized to the largest single tensor.
    uint64_t stagingBudgetBytes = 0;
    // How many slots the streamer has. Each slot holds one tensor.
    uint32_t slotCount = 2;
    // Whether transfers are submitted asynchronously and waited on with a
    // semaphore rather than a host fence.
    bool enableAsyncTransfer = true;
    // Whether routed tensors may be kept in the cache across uses.
    bool enableExpertCache = true;
    // Whether a tensor is prefetched before the execution that needs it
    // asks for it.
    bool enablePredictivePrefetch = true;
    // Whether an execution that cannot be satisfied by the streamer is a
    // failure. It is, in a certification: a run that quietly reads the
    // host is not the run that was certified.
    bool strictGpuExecution = true;
};

// The resident table, as the streamer reports it.
struct StreamerStats {
    uint64_t deviceSubmissions = 0;   // transfers submitted
    uint64_t deviceBytesResident = 0;  // bytes currently in the slots
    uint64_t transfersCompleted = 0;
    uint64_t cacheHits = 0;
    uint64_t cacheMisses = 0;
    uint64_t evictions = 0;
    uint64_t refusals = 0;
    uint64_t bytesStreamed = 0;
};

// The streamer.
//
// The scheduling half of it is a plain state machine over the slots and
// the residency table, and it does not touch the device. That is
// deliberate: the part that decides *what* to stream and *when* is the
// part with the interesting failure modes, and it is the part that can be
// tested without a device. The device half is a thin layer underneath it.
class VulkanWeightStreamer {
public:
    VulkanWeightStreamer();
    ~VulkanWeightStreamer();

    // Prepare the streamer for a device.
    //
    // The budget is checked against the device's heap: a budget that does
    // not fit is refused rather than attempted, so the streamer cannot be
    // the reason an allocation fails later.
    bool initialize(const WeightStreamConfig& config, uint64_t deviceHeapBytes);

    // Whether the streamer is usable.
    bool initialized() const { return m_initialized; }

    // The budget the streamer is holding itself to.
    uint64_t vramBudgetBytes() const { return m_config.vramBudgetBytes; }
    uint64_t deviceBytesResident() const;

    // Ask for a tensor to be in device memory.
    //
    // The ticket is what the caller waits on. A tensor that is already
    // resident produces a ticket with no transfer in it, and the caller
    // proceeds.
    TransferTicket prefetch(TensorId tensor, uint64_t tensorBytes);

    // Whether the ticket's tensor is ready to be read.
    bool waitReady(TransferTicket ticket);

    // Whether a tensor can be read on the device right now.
    bool isResident(TensorId tensor) const;

    // Where a tensor's weights are.
    WeightResidency residencyOf(TensorId tensor) const;

    // Release the slots whose transfers have completed.
    //
    // The timeline value is the one the caller has observed. A slot whose
    // transfer completed at or below the value is retired and becomes
    // available for a new tensor.
    void retireCompleted(uint64_t timelineValue);

    // The slot a tensor is in, for the caller to bind.
    bool slotOf(TensorId tensor, uint32_t& slotIndex) const;

    // The statistics.
    StreamerStats stats() const;

    // The slot table, for the caller's inspection and for the tests.
    std::vector<WeightSlot> slots() const;

    // The residency table, for the caller's inspection and for the tests.
    std::map<TensorId, WeightResidency> residencyTable() const;

    // Mark a tensor as resident outside the streamer, for a weight the
    // engine placed itself.
    void noteExternalResident(TensorId tensor);

    // The largest tensor the streamer can hold, which is the staging size
    // when the staging budget does not say.
    uint64_t largestTensorBytes() const { return m_largestTensorBytes; }

private:
    // The slot to use for a tensor of a given size, evicting if it has to.
    //
    // The eviction is the least recently used slot that is not the one the
    // caller is asking about, and a slot whose transfer is still in flight
    // is never evicted, because evicting it would free memory the transfer
    // is writing into.
    bool acquireSlot(uint64_t tensorBytes, uint32_t& slotIndex, std::string& failure);
    void evictSlot(uint32_t slotIndex);

    WeightStreamConfig m_config;
    bool m_initialized = false;
    uint64_t m_deviceHeapBytes = 0;
    uint64_t m_largestTensorBytes = 0;

    mutable std::mutex m_mutex;
    std::vector<WeightSlot> m_slots;
    std::unordered_map<TensorId, uint32_t> m_tensorSlot;
    std::unordered_map<TensorId, WeightResidency> m_residency;
    uint64_t m_nextTimeline = 1;
    uint64_t m_completedTimeline = 0;
    uint64_t m_clock = 0;
    StreamerStats m_stats;
};

} // namespace deep2
