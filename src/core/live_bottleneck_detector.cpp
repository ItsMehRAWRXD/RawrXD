#include "live_bottleneck_detector.hpp"

namespace rawrxd::telemetry {

LiveBottleneckDetector& LiveBottleneckDetector::Instance() noexcept {
    static LiveBottleneckDetector inst;
    return inst;
}

LiveBottleneckDetector::LiveBottleneckDetector() noexcept {
    LARGE_INTEGER freq;
    QueryPerformanceFrequency(&freq);
    qpcFreq_ = (freq.QuadPart > 0) ? static_cast<uint64_t>(freq.QuadPart) : 10000000ULL;
    Reset();
}

void LiveBottleneckDetector::Reset() noexcept {
    writeIdx_.store(0, std::memory_order_relaxed);
    readIdx_.store(0, std::memory_order_relaxed);
    seqGen_.store(1, std::memory_order_relaxed);
    droppedCount_.store(0, std::memory_order_relaxed);
    collisionCount_.store(0, std::memory_order_relaxed);
    bottleneckCount_.store(0, std::memory_order_relaxed);

    for (size_t i = 0; i < kRingCapacity; ++i) slotSeq_[i].store(0, std::memory_order_relaxed);
    for (auto& l : leases_) {
        l.resourceHash.store(0, std::memory_order_relaxed);
        l.generation.store(1, std::memory_order_relaxed);
        l.ownerAgentId.store(0, std::memory_order_relaxed);
        l.mode.store(0, std::memory_order_relaxed);
    }
    for (auto& s : loopTable_) {
        s.agentAndStateHash.store(0, std::memory_order_relaxed);
        s.streak.store(0, std::memory_order_relaxed);
    }
}

uint64_t LiveBottleneckDetector::QpcToNs(uint64_t deltaTicks) const noexcept {
    return (deltaTicks * 1000000000ULL) / qpcFreq_;
}

void LiveBottleneckDetector::RecordAnomaly(
    AnomalyKind kind, uint16_t severity, uint32_t agentId, uint32_t contenderAgentId,
    uint32_t taskId, uint64_t resourceHash, uint64_t expectedGen, uint64_t actualGen,
    uint64_t durationNs, const char* tag) noexcept
{
    if (severity >= 3) collisionCount_.fetch_add(1, std::memory_order_relaxed);
    else if (severity == 2) bottleneckCount_.fetch_add(1, std::memory_order_relaxed);

    const uint64_t pos = writeIdx_.fetch_add(1, std::memory_order_acq_rel);
    const uint64_t rIdx = readIdx_.load(std::memory_order_acquire);
    if (pos - rIdx >= kRingCapacity) {
        droppedCount_.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    const size_t slot = static_cast<size_t>(pos & (kRingCapacity - 1));
    AnomalyEvent& ev = ring_[slot];
    ev.sequenceId       = seqGen_.fetch_add(1, std::memory_order_relaxed);
    ev.qpcTimestamp     = NowQpc();
    ev.durationNs       = durationNs;
    ev.resourceHash     = resourceHash;
    ev.expectedGen      = expectedGen;
    ev.actualGen        = actualGen;
    ev.agentId          = agentId;
    ev.contenderAgentId = contenderAgentId;
    ev.taskId           = taskId;
    ev.kind             = kind;
    ev.severity         = severity;
    std::memset(ev.tag, 0, sizeof(ev.tag));
    if (tag) std::strncpy(ev.tag, tag, sizeof(ev.tag) - 1);

    slotSeq_[slot].store(pos + 1, std::memory_order_release);
}

uint64_t LiveBottleneckDetector::GetResourceGeneration(uint64_t resourceHash) const noexcept {
    if (resourceHash == 0) return 0;
    const size_t start = static_cast<size_t>(resourceHash & (kLeaseTableCap - 1));
    for (size_t step = 0; step < kLeaseTableCap; ++step) {
        const LeaseEntry& entry = leases_[(start + step) & (kLeaseTableCap - 1)];
        uint64_t h = entry.resourceHash.load(std::memory_order_acquire);
        if (h == 0) return 1;
        if (h == resourceHash) return entry.generation.load(std::memory_order_acquire);
    }
    return 1;
}

bool LiveBottleneckDetector::TryAcquireLease(
    uint64_t resourceHash, uint32_t agentId, uint32_t taskId,
    bool exclusive, uint64_t expectedGeneration, const char* tag) noexcept
{
    if (resourceHash == 0) return false;
    const size_t start = static_cast<size_t>(resourceHash & (kLeaseTableCap - 1));

    for (size_t step = 0; step < kLeaseTableCap; ++step) {
        LeaseEntry& entry = leases_[(start + step) & (kLeaseTableCap - 1)];
        uint64_t curHash = entry.resourceHash.load(std::memory_order_acquire);
        if (curHash == 0) {
            uint64_t empty = 0;
            if (entry.resourceHash.compare_exchange_strong(empty, resourceHash, std::memory_order_acq_rel)) curHash = resourceHash;
            else curHash = empty;
        }

        if (curHash == resourceHash) {
            uint32_t curMode  = entry.mode.load(std::memory_order_acquire);
            uint32_t curOwner = entry.ownerAgentId.load(std::memory_order_acquire);
            uint64_t curGen   = entry.generation.load(std::memory_order_acquire);
            if (expectedGeneration != 0 && curGen != expectedGeneration) {
                RecordAnomaly(AnomalyKind::CollisionGenerationDrift, 3, curOwner, agentId, taskId,
                    resourceHash, expectedGeneration, curGen, 0, tag);
                return false;
            }
            if (curMode != 0 && curOwner == agentId) {
                if (exclusive) entry.mode.store(2, std::memory_order_release);
                return true;
            }
            if (curMode == 2 || (curMode == 1 && exclusive)) {
                RecordAnomaly(AnomalyKind::CollisionResourceLease, 3, curOwner, agentId, taskId,
                    resourceHash, curGen, curGen, 0, tag);
                return false;
            }
            uint32_t desired = exclusive ? 2u : 1u;
            uint32_t freeVal = 0u;
            if (entry.mode.compare_exchange_strong(freeVal, desired, std::memory_order_acq_rel)) {
                entry.ownerAgentId.store(agentId, std::memory_order_release);
                return true;
            }
            RecordAnomaly(AnomalyKind::CollisionResourceLease, 3,
                entry.ownerAgentId.load(std::memory_order_relaxed), agentId, taskId,
                resourceHash, curGen, curGen, 0, tag);
            return false;
        }
    }
    return false;
}

void LiveBottleneckDetector::ReleaseLease(uint64_t resourceHash, uint32_t agentId, bool bumpGeneration) noexcept {
    if (resourceHash == 0) return;
    const size_t start = static_cast<size_t>(resourceHash & (kLeaseTableCap - 1));
    for (size_t step = 0; step < kLeaseTableCap; ++step) {
        LeaseEntry& entry = leases_[(start + step) & (kLeaseTableCap - 1)];
        uint64_t h = entry.resourceHash.load(std::memory_order_acquire);
        if (h == 0) return;
        if (h == resourceHash) {
            if (entry.ownerAgentId.load(std::memory_order_acquire) == agentId) {
                if (bumpGeneration) entry.generation.fetch_add(1, std::memory_order_acq_rel);
                entry.ownerAgentId.store(0, std::memory_order_release);
                entry.mode.store(0, std::memory_order_release);
            }
            return;
        }
    }
}

bool LiveBottleneckDetector::CheckAndRecordStep(
    uint32_t agentId, uint32_t taskId, uint64_t opAndStateHash,
    uint32_t maxRepeatLimit, const char* tag) noexcept
{
    const uint64_t key  = (static_cast<uint64_t>(agentId) << 32) ^ opAndStateHash;
    const size_t   slot = static_cast<size_t>(key & (kLoopHistory - 1));
    LoopSlot& entry     = loopTable_[slot];
    uint64_t prev  = entry.agentAndStateHash.exchange(key, std::memory_order_acq_rel);
    uint32_t count = (prev == key) ? (entry.streak.fetch_add(1, std::memory_order_acq_rel) + 1) : 1;
    if (prev != key) entry.streak.store(1, std::memory_order_release);
    if (count > maxRepeatLimit) {
        RecordAnomaly(AnomalyKind::CollisionLoopCycle, 3, agentId, agentId, taskId,
            opAndStateHash, maxRepeatLimit, count, 0, tag);
        return false;
    }
    return true;
}

bool LiveBottleneckDetector::RegisterRuntimeSymbol(
    const char* symbolName, uint32_t moduleId, const char* originTag) noexcept
{
    const uint64_t symHash = Hash64(symbolName);
    const size_t start = static_cast<size_t>(symHash & (kLeaseTableCap - 1));
    for (size_t step = 0; step < kLeaseTableCap; ++step) {
        LeaseEntry& entry = leases_[(start + step) & (kLeaseTableCap - 1)];
        uint64_t expected = 0;
        if (entry.resourceHash.compare_exchange_strong(expected, symHash, std::memory_order_acq_rel)) {
            entry.ownerAgentId.store(moduleId, std::memory_order_release);
            entry.mode.store(2, std::memory_order_release);
            return true;
        }
        if (expected == symHash) {
            RecordAnomaly(AnomalyKind::CollisionSymbolAbi, 3,
                entry.ownerAgentId.load(std::memory_order_relaxed),
                moduleId, 0, symHash, 1, 2, 0, originTag ? originTag : symbolName);
            return false;
        }
    }
    return false;
}

size_t LiveBottleneckDetector::DrainEvents(AnomalyEvent* outBuffer, size_t maxCount) noexcept {
    if (!outBuffer || maxCount == 0) return 0;
    size_t drained = 0;
    uint64_t rIdx = readIdx_.load(std::memory_order_relaxed);
    while (drained < maxCount) {
        const size_t slot = static_cast<size_t>(rIdx & (kRingCapacity - 1));
        if (slotSeq_[slot].load(std::memory_order_acquire) != rIdx + 1) break;
        outBuffer[drained++] = ring_[slot];
        ++rIdx;
    }
    if (drained > 0) readIdx_.store(rIdx, std::memory_order_release);
    return drained;
}

} // namespace rawrxd::telemetry