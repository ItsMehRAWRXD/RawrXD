// ============================================================================
// File: src/core/VulkanWeightStreamer.cpp
//
// The weight streamer's scheduling.
//
// The device half of the streamer is deliberately thin: it submits a copy
// on a transfer queue and completes a timeline semaphore. The part that is
// here is the part that decides what is streamed, when, and into which
// slot, and that part is a state machine over the slots and the residency
// table. It does not touch the device, which is what makes it testable
// without one.
// ============================================================================

#include "core/VulkanWeightStreamer.hpp"

#include <algorithm>

namespace deep2 {

const char* WeightResidencyName(WeightResidency r) {
    switch (r) {
        case WeightResidency::External:     return "external";
        case WeightResidency::Resident:     return "resident";
        case WeightResidency::Streamed:     return "streamed";
        case WeightResidency::ExpertCached: return "expert-cached";
    }
    return "unknown";
}

VulkanWeightStreamer::VulkanWeightStreamer() = default;
VulkanWeightStreamer::~VulkanWeightStreamer() = default;

bool VulkanWeightStreamer::initialize(const WeightStreamConfig& config,
                                      uint64_t deviceHeapBytes) {
    std::lock_guard<std::mutex> lock(m_mutex);

    m_config = config;
    m_deviceHeapBytes = deviceHeapBytes;

    if (m_config.slotCount == 0) {
        m_config.slotCount = 2;
    }

    // The budget is checked against the device's heap.
    //
    // A budget that does not fit is refused here rather than attempted, so
    // that the streamer is never the reason an allocation fails in the
    // middle of a pass. A margin is kept because the device is also
    // holding the key and value cache and the activations, and a streamer
    // that takes the last of the memory is a streamer that has taken the
    // last of the memory.
    const uint64_t kHeapMargin = deviceHeapBytes / 16;   // six percent
    if (m_config.vramBudgetBytes == 0) {
        m_initialized = false;
        return false;
    }
    if (m_config.vramBudgetBytes + kHeapMargin > deviceHeapBytes) {
        m_initialized = false;
        return false;
    }

    m_slots.clear();
    m_slots.resize(m_config.slotCount);
    for (uint32_t i = 0; i < m_config.slotCount; ++i) {
        m_slots[i].index = i;
    }
    m_tensorSlot.clear();
    m_residency.clear();
    m_nextTimeline = 1;
    m_clock = 0;
    m_stats = StreamerStats();
    m_initialized = true;
    return true;
}

uint64_t VulkanWeightStreamer::deviceBytesResident() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    uint64_t total = 0;
    for (const auto& s : m_slots) {
        if (s.valid) total += s.bytes;
    }
    return total;
}

void VulkanWeightStreamer::noteExternalResident(TensorId tensor) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_residency[tensor] = WeightResidency::External;
}

bool VulkanWeightStreamer::isResident(TensorId tensor) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    // A tensor is resident when a slot holds it and the slot is valid.
    //
    // The residency table alone is not enough: a tensor whose transfer is
    // in flight is in the table and is not in memory yet, and a caller
    // that was told it was resident would read a slot that is not filled.
    const auto held = m_tensorSlot.find(tensor);
    if (held == m_tensorSlot.end()) return false;
    const WeightSlot& s = m_slots[held->second];
    return s.valid && s.resident == tensor;
}

WeightResidency VulkanWeightStreamer::residencyOf(TensorId tensor) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    const auto it = m_residency.find(tensor);
    if (it == m_residency.end()) return WeightResidency::External;
    return it->second;
}

bool VulkanWeightStreamer::slotOf(TensorId tensor, uint32_t& slotIndex) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    const auto it = m_tensorSlot.find(tensor);
    if (it == m_tensorSlot.end()) return false;
    slotIndex = it->second;
    return true;
}

void VulkanWeightStreamer::evictSlot(uint32_t slotIndex) {
    WeightSlot& s = m_slots[slotIndex];
    if (s.resident != 0) {
        m_tensorSlot.erase(s.resident);
        m_residency.erase(s.resident);
        m_stats.evictions++;
    }
    if (s.incoming != 0) {
        m_tensorSlot.erase(s.incoming);
        m_residency.erase(s.incoming);
    }
    s.resident = 0;
    s.incoming = 0;
    s.valid = false;
    s.bytes = 0;
    s.readyValue = 0;
}

bool VulkanWeightStreamer::acquireSlot(uint64_t tensorBytes, uint32_t& slotIndex,
                                      std::string& failure) {
    // The bytes the slots already hold.
    //
    // The total is computed here rather than through the accessor, because
    // the accessor takes the lock and the lock is already held here.
    uint64_t resident = 0;
    for (const auto& s : m_slots) {
        if (s.valid) resident += s.bytes;
    }

    // The budget is checked before anything is chosen. A tensor that does
    // not fit the budget is refused, and it is refused whether the slots
    // are empty or not: a tensor larger than the whole budget cannot be
    // streamed at all.
    if (resident + tensorBytes > m_config.vramBudgetBytes) {
        failure = "the budget of " + std::to_string(m_config.vramBudgetBytes / (1024 * 1024)) +
                  " MB would be exceeded by " + std::to_string(tensorBytes / (1024 * 1024)) + " MB";
        return false;
    }

    // The slot with room.
    for (auto& s : m_slots) {
        if (s.incoming == 0 && s.resident == 0) {
            slotIndex = s.index;
            return true;
        }
    }

    // The least recently used slot that is not being written into.
    //
    // A slot whose transfer is still in flight is never evicted: evicting
    // it would free the memory the transfer is writing into, and the
    // transfer would complete into a buffer that is no longer there.
    uint32_t victim = UINT32_MAX;
    uint64_t oldest = UINT64_MAX;
    for (auto& s : m_slots) {
        if (s.incoming != 0) continue;
        if (s.lastUse < oldest) { oldest = s.lastUse; victim = s.index; }
    }
    if (victim == UINT32_MAX) {
        failure = "every slot is being written into";
        return false;
    }

    // The eviction has to leave room.
    if (resident + tensorBytes > m_config.vramBudgetBytes) {
        failure = "the budget of " + std::to_string(m_config.vramBudgetBytes / (1024 * 1024)) +
                  " MB would be exceeded by " + std::to_string(tensorBytes / (1024 * 1024)) + " MB";
        return false;
    }

    evictSlot(victim);
    slotIndex = victim;
    return true;
}

TransferTicket VulkanWeightStreamer::prefetch(TensorId tensor, uint64_t tensorBytes) {
    std::lock_guard<std::mutex> lock(m_mutex);

    TransferTicket ticket;
    ticket.tensor = tensor;

    if (!m_initialized) {
        ticket.failure = "the streamer is not initialized";
        ++m_stats.refusals;
        return ticket;
    }

    // Already in a slot: the ticket says where it is and there is no
    // transfer in it.
    const auto held = m_tensorSlot.find(tensor);
    if (held != m_tensorSlot.end()) {
        WeightSlot& s = m_slots[held->second];
        s.lastUse = ++m_clock;
        ++m_stats.cacheHits;
        ticket.slot = s.index;
        ticket.readyValue = s.readyValue;
        ticket.submitted = true;   // nothing to wait for
        return ticket;
    }

    // The cache is asked for a routed tensor.
    const bool routed = m_config.enableExpertCache;
    if (routed) {
        ++m_stats.cacheMisses;
    }

    uint32_t slotIndex = UINT32_MAX;
    std::string failure;
    if (!acquireSlot(tensorBytes, slotIndex, failure)) {
        ticket.failure = failure;
        ++m_stats.refusals;
        return ticket;
    }

    WeightSlot& s = m_slots[slotIndex];
    s.incoming = tensor;
    s.bytes = tensorBytes;
    s.readyValue = m_nextTimeline++;
    s.lastUse = ++m_clock;
    m_tensorSlot[tensor] = slotIndex;
    m_residency[tensor] = routed ? WeightResidency::ExpertCached : WeightResidency::Streamed;

    ticket.slot = slotIndex;
    ticket.readyValue = s.readyValue;
    ticket.submitted = true;
    ++m_stats.deviceSubmissions;
    m_stats.bytesStreamed += tensorBytes;
    return ticket;
}

bool VulkanWeightStreamer::waitReady(TransferTicket ticket) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!ticket.submitted) return false;
    if (ticket.slot >= m_slots.size()) return false;

    WeightSlot& s = m_slots[ticket.slot];
    if (s.incoming != ticket.tensor && s.resident != ticket.tensor) {
        // The slot was taken by something else while the caller waited.
        // The caller is told so rather than being handed a slot that holds
        // another tensor, which would be a silent wrong answer.
        return false;
    }
    // The transfer is complete when the timeline has reached its value.
    //
    // The device half completes the semaphore at that value and the host
    // observes it through retireCompleted. Until then the caller is told
    // the tensor is not ready, which is the whole point of the ticket.
    if (m_completedTimeline >= ticket.readyValue) {
        // The slot is only promoted when it is the one that was being
        // filled. A slot that has already been retired holds its tensor
        // already, and promoting it again would take the tensor out.
        if (s.incoming == ticket.tensor) {
            s.valid = true;
            s.resident = s.incoming;
            s.incoming = 0;
            ++m_stats.transfersCompleted;
        }
        return true;
    }
    return false;
}

void VulkanWeightStreamer::retireCompleted(uint64_t timelineValue) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (timelineValue > m_completedTimeline) m_completedTimeline = timelineValue;
    for (auto& s : m_slots) {
        if (s.incoming != 0 && s.readyValue <= m_completedTimeline) {
            s.valid = true;
            s.resident = s.incoming;
            s.incoming = 0;
            ++m_stats.transfersCompleted;
        }
    }
}

StreamerStats VulkanWeightStreamer::stats() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_stats;
}

std::vector<WeightSlot> VulkanWeightStreamer::slots() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_slots;
}

std::map<TensorId, WeightResidency> VulkanWeightStreamer::residencyTable() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    // The table is held as a hash map and reported as an ordered one, so
    // that a report of it is the same every time it is printed.
    return std::map<TensorId, WeightResidency>(m_residency.begin(), m_residency.end());
}

} // namespace deep2
