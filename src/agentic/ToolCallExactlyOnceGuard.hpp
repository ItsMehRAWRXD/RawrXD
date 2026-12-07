// ToolCallExactlyOnceGuard.hpp — Wave2 Issue #49 (roadmap 85→88)
// Fail-closed dedupe of tool_call_id within one agent turn.
// Does NOT mutate Wave1 Ext / ComputerUse / AgentCommands surfaces.
// Absorbed into ToolCallBridge::ExecuteToolCall (BeginUserTurn/EndUserTurn Clear).
// Ext binary re-link serialized until WAVE1_PUBLISH_SEAL.txt is present.
#pragma once

#include <cstddef>
#include <limits>
#include <mutex>
#include <string>
#include <unordered_set>
#include <utility>

namespace RawrXD {
namespace Agent {

enum class ExactlyOnceAdmit {
    First = 0,
    Duplicate = 1,
    RejectEmptyId = 2,
    RejectCapacity = 3,
    RejectOversizeId = 4
};

// Thread-safe per-turn set. Clear() on BeginUserTurn / EndUserTurn.
class ToolCallExactlyOnceGuard {
public:
    // Hard per-turn admission limits: generated IDs are untrusted model text.
    // Reject rather than evict an admitted ID (eviction could cause replay).
    static constexpr std::size_t MaxIdsPerTurn = 4096;
    static constexpr std::size_t MaxIdBytes = 1024;
    void Clear() {
        std::lock_guard<std::mutex> lock(m_mu);
        m_seen.clear();
        m_firstCount = 0;
        m_dupCount = 0;
        m_emptyRejectCount = 0;
        m_capacityRejectCount = 0;
        m_oversizeRejectCount = 0;
    }

    ExactlyOnceAdmit Admit(const std::string& toolCallId) {
        std::lock_guard<std::mutex> lock(m_mu);
        if (toolCallId.empty()) {
            SaturatingIncrement(m_emptyRejectCount);
            return ExactlyOnceAdmit::RejectEmptyId;
        }
        if (toolCallId.size() > MaxIdBytes) {
            SaturatingIncrement(m_oversizeRejectCount);
            return ExactlyOnceAdmit::RejectOversizeId;
        }
        // Duplicates remain identifiable even after capacity is exhausted.
        // In particular, never evict an earlier key to admit a new one:
        // that would permit a tool call to execute twice in a single turn.
        if (m_seen.find(toolCallId) != m_seen.end()) {
            SaturatingIncrement(m_dupCount);
            return ExactlyOnceAdmit::Duplicate;
        }
        if (m_seen.size() >= MaxIdsPerTurn) {
            SaturatingIncrement(m_capacityRejectCount);
            return ExactlyOnceAdmit::RejectCapacity;
        }
        m_seen.insert(toolCallId);
        SaturatingIncrement(m_firstCount);
        return ExactlyOnceAdmit::First;
    }

    bool Seen(const std::string& toolCallId) const {
        std::lock_guard<std::mutex> lock(m_mu);
        return m_seen.find(toolCallId) != m_seen.end();
    }

    size_t SeenCount() const {
        std::lock_guard<std::mutex> lock(m_mu);
        return m_seen.size();
    }

    int FirstCount() const {
        std::lock_guard<std::mutex> lock(m_mu);
        return m_firstCount;
    }

    int DupCount() const {
        std::lock_guard<std::mutex> lock(m_mu);
        return m_dupCount;
    }

    int EmptyRejectCount() const {
        std::lock_guard<std::mutex> lock(m_mu);
        return m_emptyRejectCount;
    }

    int CapacityRejectCount() const {
        std::lock_guard<std::mutex> lock(m_mu);
        return m_capacityRejectCount;
    }

    int OversizeRejectCount() const {
        std::lock_guard<std::mutex> lock(m_mu);
        return m_oversizeRejectCount;
    }

private:
    static void SaturatingIncrement(int& counter) noexcept {
        if (counter < (std::numeric_limits<int>::max)()) ++counter;
    }

    mutable std::mutex m_mu;
    std::unordered_set<std::string> m_seen;
    int m_firstCount = 0;
    int m_dupCount = 0;
    int m_emptyRejectCount = 0;
    int m_capacityRejectCount = 0;
    int m_oversizeRejectCount = 0;
};

inline const char* ExactlyOnceAdmitName(ExactlyOnceAdmit a) {
    switch (a) {
    case ExactlyOnceAdmit::First: return "FIRST";
    case ExactlyOnceAdmit::Duplicate: return "DUPLICATE";
    case ExactlyOnceAdmit::RejectEmptyId: return "REJECT_EMPTY_ID";
    case ExactlyOnceAdmit::RejectCapacity: return "REJECT_CAPACITY";
    case ExactlyOnceAdmit::RejectOversizeId: return "REJECT_OVERSIZE_ID";
    }
    return "UNKNOWN";
}

} // namespace Agent
} // namespace RawrXD
