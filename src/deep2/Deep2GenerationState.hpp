#pragma once

#include <cstddef>
#include <cstdint>
#include <algorithm>
#include <limits>
#include <vector>
#include <atomic>
#include <mutex>

namespace rawrxd::deep2 {

struct DecodeState {
    std::size_t position = 0;
    int32_t nextToken = 0;
    bool initialized = false;

    void begin(std::size_t promptLength, int32_t firstToken) noexcept
    {
        position = promptLength;
        nextToken = firstToken;
        initialized = true;
    }

    std::size_t currentPosition() const noexcept
    {
        return position;
    }

    int32_t currentToken() const noexcept
    {
        return nextToken;
    }

    void advance(int32_t generatedToken) noexcept
    {
        nextToken = generatedToken;

        if (position != std::numeric_limits<std::size_t>::max())
            ++position;
    }
};

struct KVCachePosition {
    std::size_t position = 0;
    std::size_t keyCount = 0;

    void set(std::size_t p) noexcept
    {
        position = p;
        keyCount = p + 1;
    }
};

enum class SequenceTerminalState { Active, Completed, Cancelled, Failed };

struct ResumableSequenceState {
    uint64_t sequenceId = 0;
    uint64_t modelIdentity = 0;
    DecodeState decode;
    std::vector<int32_t> tokenHistory;
    std::size_t kvOwner = 0;
    uint32_t kvSlot = UINT32_MAX;
    uint32_t kvGeneration = 0;
    SequenceTerminalState terminal = SequenceTerminalState::Active;
    bool cancellationRequested = false;

    bool active() const noexcept { return terminal == SequenceTerminalState::Active; }
};

class SharedSequenceAdmission {
public:
    explicit SharedSequenceAdmission(std::size_t limit) : limit_(limit) {}

    bool admit(uint64_t sequenceId) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (sequenceId == 0 || active_ >= limit_ || std::find(owners_.begin(), owners_.end(), sequenceId) != owners_.end()) return false;
        owners_.push_back(sequenceId);
        ++active_;
        return true;
    }

    bool release(uint64_t sequenceId) {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto it = owners_.begin(); it != owners_.end(); ++it) {
            if (*it == sequenceId) { owners_.erase(it); --active_; return true; }
        }
        return false;
    }

    std::size_t active() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return active_;
    }

private:
    std::size_t limit_ = 0;
    std::size_t active_ = 0;
    std::vector<uint64_t> owners_;
    mutable std::mutex mutex_;
};

} // namespace rawrxd::deep2
