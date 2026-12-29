#pragma once
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <windows.h>

namespace rawrxd::swarm {

enum class EventTerminalState : uint8_t {
    Progress  = 0,
    Completed = 1,
    Failed    = 2,
    Cancelled = 3,
    TimedOut  = 4
};

struct SwarmEventRecord {
    uint64_t           sequenceId;
    uint64_t           executionId;
    uint64_t           taskId;
    uint32_t           agentId;
    uint32_t           parentAgentId;
    EventTerminalState state;
    bool               sensitiveRedacted;
    std::string        eventType;
    std::string        payload;
};

class AsyncSwarmEventSink : public std::enable_shared_from_this<AsyncSwarmEventSink> {
public:
    explicit AsyncSwarmEventSink(std::wstring logFilePath, size_t maxQueueDepth = 8192);
    ~AsyncSwarmEventSink();

    AsyncSwarmEventSink(const AsyncSwarmEventSink&) = delete;
    AsyncSwarmEventSink& operator=(const AsyncSwarmEventSink&) = delete;

    // Non-blocking emit (LIVE04-LIVE09): never blocks worker threads on CreateFile/FlushFileBuffers
    bool Emit(uint64_t executionId, uint64_t taskId, uint32_t agentId, uint32_t parentAgentId,
              EventTerminalState state, const std::string& eventType, const std::string& rawPayload,
              bool containsSensitiveData = false);

    void FlushAndStop();

    uint64_t DroppedProgressCount() const noexcept { return droppedProgress_.load(std::memory_order_relaxed); }
    uint64_t FlushErrorCount() const noexcept { return flushErrors_.load(std::memory_order_relaxed); }
    uint64_t WrittenCount() const noexcept { return writtenEvents_.load(std::memory_order_relaxed); }

private:
    void WriterLoop();
    static std::string EscapeAndRedact(const std::string& s, bool redact);

    std::wstring                 logPath_;
    size_t                       maxQueue_;
    HANDLE                       hFile_ = INVALID_HANDLE_VALUE;
    std::mutex                   mtx_;
    std::condition_variable      cv_;
    std::deque<SwarmEventRecord> queue_;
    std::thread                  writerThread_;
    std::atomic<bool>            stopping_{false};
    std::atomic<uint64_t>        seqGen_{1};
    std::atomic<uint64_t>        droppedProgress_{0};
    std::atomic<uint64_t>        flushErrors_{0};
    std::atomic<uint64_t>        writtenEvents_{0};
};

// Managed RAII delegation observer hub (LIVE01-LIVE03)
class DelegationObserverHub {
public:
    using Callback = std::function<void(const SwarmEventRecord&)>;

    class Subscription {
    public:
        Subscription() = default;
        Subscription(std::weak_ptr<DelegationObserverHub> hub, uint64_t id) noexcept
            : hub_(std::move(hub)), id_(id) {}
        ~Subscription() { Reset(); }
        Subscription(const Subscription&) = delete;
        Subscription& operator=(const Subscription&) = delete;
        Subscription(Subscription&& o) noexcept : hub_(std::move(o.hub_)), id_(o.id_) { o.id_ = 0; }
        Subscription& operator=(Subscription&& o) noexcept {
            if (this != &o) { Reset(); hub_ = std::move(o.hub_); id_ = o.id_; o.id_ = 0; }
            return *this;
        }
        void Reset();
        uint64_t Id() const noexcept { return id_; }
    private:
        std::weak_ptr<DelegationObserverHub> hub_;
        uint64_t id_ = 0;
    };

    static std::shared_ptr<DelegationObserverHub> Create() {
        return std::shared_ptr<DelegationObserverHub>(new DelegationObserverHub());
    }

    // Idempotent attachment keyed by observerKey; safe lifetime via weak_ptr/shared_ptr
    Subscription AttachObserver(uint64_t observerKey, std::weak_ptr<AsyncSwarmEventSink> sink, Callback cb);
    void DetachObserver(uint64_t id);
    void Publish(const SwarmEventRecord& ev);

private:
    DelegationObserverHub() = default;

    struct Entry {
        uint64_t id;
        uint64_t observerKey;
        std::weak_ptr<AsyncSwarmEventSink> sink;
        Callback cb;
    };

    std::mutex mtx_;
    uint64_t nextId_ = 1;
    std::unordered_map<uint64_t, Entry> entries_;
    std::unordered_map<uint64_t, uint64_t> keyToId_;
};

} // namespace rawrxd::swarm