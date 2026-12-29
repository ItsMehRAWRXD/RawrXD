#pragma once
#include <atomic>
#include <array>
#include <cstdint>
#include <cstring>
#include <windows.h>

namespace rawrxd::telemetry {

enum class AnomalyKind : uint16_t {
    None                     = 0,
    BottleneckSyncStall      = 1,
    BottleneckQueueBacklog   = 2,
    CollisionResourceLease   = 3,
    CollisionGenerationDrift = 4,
    CollisionLoopCycle       = 5,
    CollisionSymbolAbi       = 6
};

struct AnomalyEvent {
    uint64_t    sequenceId;
    uint64_t    qpcTimestamp;
    uint64_t    durationNs;
    uint64_t    resourceHash;
    uint64_t    expectedGen;
    uint64_t    actualGen;
    uint32_t    agentId;
    uint32_t    contenderAgentId;
    uint32_t    taskId;
    AnomalyKind kind;
    uint16_t    severity;
    char        tag[48];
};

struct LeaseEntry {
    std::atomic<uint64_t> resourceHash{0};
    std::atomic<uint64_t> generation{1};
    std::atomic<uint32_t> ownerAgentId{0};
    std::atomic<uint32_t> mode{0}; // 0=Free, 1=Shared, 2=Exclusive
};

class LiveBottleneckDetector {
public:
    static constexpr size_t kRingCapacity  = 4096;
    static constexpr size_t kLeaseTableCap = 1024;
    static constexpr size_t kLoopHistory   = 64;

    static LiveBottleneckDetector& Instance() noexcept;

    static inline uint64_t NowQpc() noexcept {
        LARGE_INTEGER li;
        QueryPerformanceCounter(&li);
        return static_cast<uint64_t>(li.QuadPart);
    }

    uint64_t QpcToNs(uint64_t deltaTicks) const noexcept;

    class ScopedProbe {
    public:
        ScopedProbe(const char* tag, uint32_t agentId, uint32_t taskId, uint64_t budgetNs) noexcept
            : tag_(tag), agentId_(agentId), taskId_(taskId), budgetNs_(budgetNs), startQpc_(NowQpc()) {}
        ~ScopedProbe() noexcept {
            const uint64_t elapsedNs = LiveBottleneckDetector::Instance().QpcToNs(NowQpc() - startQpc_);
            if (elapsedNs > budgetNs_) {
                LiveBottleneckDetector::Instance().RecordAnomaly(
                    AnomalyKind::BottleneckSyncStall, 2, agentId_, 0, taskId_,
                    Hash64(tag_), budgetNs_, elapsedNs, elapsedNs, tag_);
            }
        }
    private:
        const char* tag_;
        uint32_t    agentId_;
        uint32_t    taskId_;
        uint64_t    budgetNs_;
        uint64_t    startQpc_;
    };

    bool TryAcquireLease(uint64_t resourceHash, uint32_t agentId, uint32_t taskId,
                         bool exclusive, uint64_t expectedGeneration, const char* tag) noexcept;
    void ReleaseLease(uint64_t resourceHash, uint32_t agentId, bool bumpGeneration = true) noexcept;
    uint64_t GetResourceGeneration(uint64_t resourceHash) const noexcept;

    bool CheckAndRecordStep(uint32_t agentId, uint32_t taskId, uint64_t opAndStateHash,
                            uint32_t maxRepeatLimit, const char* tag) noexcept;

    bool RegisterRuntimeSymbol(const char* symbolName, uint32_t moduleId, const char* originTag) noexcept;

    size_t DrainEvents(AnomalyEvent* outBuffer, size_t maxCount) noexcept;
    uint64_t TotalDropped() const noexcept { return droppedCount_.load(std::memory_order_relaxed); }
    uint64_t TotalCollisions() const noexcept { return collisionCount_.load(std::memory_order_relaxed); }
    uint64_t TotalBottlenecks() const noexcept { return bottleneckCount_.load(std::memory_order_relaxed); }

    void Reset() noexcept;

    static constexpr uint64_t Hash64(const char* s) noexcept {
        uint64_t h = 14695981039346656037ULL;
        if (!s) return h;
        while (*s) {
            h ^= static_cast<uint8_t>(*s++);
            h *= 1099511628211ULL;
        }
        return h;
    }

    static inline uint64_t HashBytes64(const void* data, size_t len) noexcept {
        uint64_t h = 14695981039346656037ULL;
        const auto* p = static_cast<const uint8_t*>(data);
        for (size_t i = 0; i < len; ++i) {
            h ^= p[i];
            h *= 1099511628211ULL;
        }
        return h;
    }

    void RecordAnomaly(AnomalyKind kind, uint16_t severity, uint32_t agentId, uint32_t contenderAgentId,
                       uint32_t taskId, uint64_t resourceHash, uint64_t expectedGen, uint64_t actualGen,
                       uint64_t durationNs, const char* tag) noexcept;

private:
    LiveBottleneckDetector() noexcept;

    uint64_t qpcFreq_ = 1;
    std::atomic<uint64_t> writeIdx_{0};
    std::atomic<uint64_t> readIdx_{0};
    std::atomic<uint64_t> seqGen_{1};
    std::atomic<uint64_t> droppedCount_{0};
    std::atomic<uint64_t> collisionCount_{0};
    std::atomic<uint64_t> bottleneckCount_{0};

    std::array<AnomalyEvent, kRingCapacity> ring_{};
    std::array<std::atomic<uint64_t>, kRingCapacity> slotSeq_{};
    std::array<LeaseEntry, kLeaseTableCap> leases_{};

    struct LoopSlot {
        std::atomic<uint64_t> agentAndStateHash{0};
        std::atomic<uint32_t> streak{0};
    };
    std::array<LoopSlot, kLoopHistory> loopTable_{};
};

} // namespace rawrxd::telemetry

#define RAWRXD_PROBE_BOTTLENECK(tag, agentId, taskId, budgetNs) \
    rawrxd::telemetry::LiveBottleneckDetector::ScopedProbe _rawrxd_probe_##__LINE__((tag), (agentId), (taskId), (budgetNs))