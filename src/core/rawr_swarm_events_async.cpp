#include "rawr_swarm_events_async.hpp"
#include "live_bottleneck_detector.hpp"
#include <chrono>
#include <cstdio>

namespace rawrxd::swarm {

AsyncSwarmEventSink::AsyncSwarmEventSink(std::wstring logFilePath, size_t maxQueueDepth)
    : logPath_(std::move(logFilePath)), maxQueue_(maxQueueDepth)
{
    hFile_ = CreateFileW(
        logPath_.c_str(),
        FILE_APPEND_DATA | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);
    writerThread_ = std::thread(&AsyncSwarmEventSink::WriterLoop, this);
}

AsyncSwarmEventSink::~AsyncSwarmEventSink() {
    FlushAndStop();
}

void AsyncSwarmEventSink::FlushAndStop() {
    bool expected = false;
    if (stopping_.compare_exchange_strong(expected, true)) {
        cv_.notify_all();
        if (writerThread_.joinable()) writerThread_.join();
        if (hFile_ != INVALID_HANDLE_VALUE) {
            if (!FlushFileBuffers(hFile_)) flushErrors_.fetch_add(1, std::memory_order_relaxed);
            CloseHandle(hFile_);
            hFile_ = INVALID_HANDLE_VALUE;
        }
    }
}

std::string AsyncSwarmEventSink::EscapeAndRedact(const std::string& s, bool redact) {
    if (redact) return "[REDACTED_SENSITIVE_PAYLOAD]";
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

bool AsyncSwarmEventSink::Emit(
    uint64_t executionId, uint64_t taskId, uint32_t agentId, uint32_t parentAgentId,
    EventTerminalState state, const std::string& eventType, const std::string& rawPayload,
    bool containsSensitiveData)
{
    if (stopping_.load(std::memory_order_acquire) || eventType.empty()) return false;

    SwarmEventRecord rec;
    rec.sequenceId        = seqGen_.fetch_add(1, std::memory_order_relaxed);
    rec.executionId       = executionId;
    rec.taskId            = taskId;
    rec.agentId           = agentId;
    rec.parentAgentId     = parentAgentId;
    rec.state             = state;
    rec.sensitiveRedacted = containsSensitiveData;
    rec.eventType         = eventType;
    rec.payload           = EscapeAndRedact(rawPayload, containsSensitiveData);

    {
        std::lock_guard<std::mutex> lk(mtx_);
        if (queue_.size() >= maxQueue_) {
            if (state == EventTerminalState::Progress) {
                droppedProgress_.fetch_add(1, std::memory_order_relaxed);
                telemetry::LiveBottleneckDetector::Instance().RecordAnomaly(
                    telemetry::AnomalyKind::BottleneckQueueBacklog, 2, agentId, 0,
                    static_cast<uint32_t>(taskId), executionId, maxQueue_, queue_.size(), 0, "SwarmEventDrop");
                return false;
            }
            // Evict oldest progress event to preserve terminal task state
            for (auto it = queue_.begin(); it != queue_.end(); ++it) {
                if (it->state == EventTerminalState::Progress) {
                    queue_.erase(it);
                    droppedProgress_.fetch_add(1, std::memory_order_relaxed);
                    break;
                }
            }
        }
        queue_.push_back(std::move(rec));
    }
    cv_.notify_one();
    return true;
}

void AsyncSwarmEventSink::WriterLoop() {
    std::deque<SwarmEventRecord> batch;
    std::string writeBuf;
    writeBuf.reserve(64 * 1024);

    while (true) {
        {
            std::unique_lock<std::mutex> lk(mtx_);
            cv_.wait_for(lk, std::chrono::milliseconds(25), [this] {
                return stopping_.load(std::memory_order_acquire) || !queue_.empty();
            });
            if (queue_.empty() && stopping_.load(std::memory_order_acquire)) break;
            batch.swap(queue_);
        }
        if (batch.empty() || hFile_ == INVALID_HANDLE_VALUE) {
            batch.clear();
            continue;
        }

        writeBuf.clear();
        bool hasTerminal = false;
        const uint64_t dropped = droppedProgress_.exchange(0, std::memory_order_relaxed);
        if (dropped > 0) {
            char dropLine[160];
            std::snprintf(dropLine, sizeof(dropLine),
                "{\"schema\":1,\"type\":\"telemetry_dropped\",\"dropped_progress\":%llu}\r\n",
                static_cast<unsigned long long>(dropped));
            writeBuf += dropLine;
        }

        for (const auto& ev : batch) {
            if (ev.state != EventTerminalState::Progress) hasTerminal = true;
            char hdr[256];
            std::snprintf(hdr, sizeof(hdr),
                "{\"schema\":1,\"seq\":%llu,\"exec\":%llu,\"task\":%llu,\"agent\":%u,\"parent\":%u,\"state\":%u,\"type\":\"",
                static_cast<unsigned long long>(ev.sequenceId),
                static_cast<unsigned long long>(ev.executionId),
                static_cast<unsigned long long>(ev.taskId),
                ev.agentId, ev.parentAgentId, static_cast<unsigned>(ev.state));
            writeBuf += hdr;
            writeBuf += EscapeAndRedact(ev.eventType, false);
            writeBuf += "\",\"payload\":\"";
            writeBuf += ev.payload;
            writeBuf += "\"}\r\n";
        }

        DWORD written = 0;
        if (WriteFile(hFile_, writeBuf.data(), static_cast<DWORD>(writeBuf.size()), &written, nullptr)) {
            writtenEvents_.fetch_add(batch.size(), std::memory_order_relaxed);
            if (hasTerminal && !FlushFileBuffers(hFile_)) {
                flushErrors_.fetch_add(1, std::memory_order_relaxed);
            }
        } else {
            flushErrors_.fetch_add(1, std::memory_order_relaxed);
        }
        batch.clear();
    }
}

void DelegationObserverHub::Subscription::Reset() {
    if (id_ != 0) {
        if (auto h = hub_.lock()) h->DetachObserver(id_);
        id_ = 0;
    }
}

DelegationObserverHub::Subscription DelegationObserverHub::AttachObserver(
    uint64_t observerKey, std::weak_ptr<AsyncSwarmEventSink> sink, Callback cb)
{
    std::lock_guard<std::mutex> lk(mtx_);
    auto existing = keyToId_.find(observerKey);
    if (existing != keyToId_.end()) {
        return Subscription(std::weak_ptr<DelegationObserverHub>(std::dynamic_pointer_cast<DelegationObserverHub>(shared_from_this())), existing->second);
    }
    const uint64_t id = nextId_++;
    entries_[id] = Entry{ id, observerKey, std::move(sink), std::move(cb) };
    keyToId_[observerKey] = id;
    return Subscription(std::weak_ptr<DelegationObserverHub>(std::dynamic_pointer_cast<DelegationObserverHub>(shared_from_this())), id);
}

void DelegationObserverHub::DetachObserver(uint64_t id) {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = entries_.find(id);
    if (it != entries_.end()) {
        keyToId_.erase(it->second.observerKey);
        entries_.erase(it);
    }
}

void DelegationObserverHub::Publish(const SwarmEventRecord& ev) {
    std::vector<Entry> snapshot;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        snapshot.reserve(entries_.size());
        for (auto it = entries_.begin(); it != entries_.end(); ) {
            if (it->second.sink.expired()) {
                keyToId_.erase(it->second.observerKey);
                it = entries_.erase(it);
            } else {
                snapshot.push_back(it->second);
                ++it;
            }
        }
    }
    for (auto& e : snapshot) {
        if (auto s = e.sink.lock()) {
            if (e.cb) e.cb(ev);
        }
    }
}

} // namespace rawrxd::swarm