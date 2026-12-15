#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

namespace rawrxd::deep2 {

struct DecodeState {
    std::size_t position = 0;
    int32_t nextToken = 0;
    bool initialized = false;

    bool tryBegin(std::size_t promptLength, int32_t firstToken) noexcept
    {
        // Reject an initial position that cannot hold even one decode step.
        if (firstToken < 0 || promptLength == (std::numeric_limits<std::size_t>::max)())
            return false;
        position = promptLength;
        nextToken = firstToken;
        initialized = true;
        return true;
    }

    void begin(std::size_t promptLength, int32_t firstToken) noexcept
    {
        (void)tryBegin(promptLength, firstToken);
    }

    void reset() noexcept
    {
        // Cancelling a request must not leave a reusable token/position active.
        position = 0;
        nextToken = 0;
        initialized = false;
    }

    std::size_t currentPosition() const noexcept
    {
        return position;
    }

    int32_t currentToken() const noexcept
    {
        return nextToken;
    }

    // Fail closed if generation has not begun or the sequence position
    // cannot advance. Never silently overwrite the next token at SIZE_MAX.
    bool tryAdvance(int32_t generatedToken) noexcept
    {
        if (!initialized || generatedToken < 0 || position == (std::numeric_limits<std::size_t>::max)())
            return false;
        ++position;
        nextToken = generatedToken;
        return true;
    }

    void advance(int32_t generatedToken) noexcept
    {
        (void)tryAdvance(generatedToken);
    }
};

struct KVCachePosition {
    std::size_t position = 0;
    std::size_t keyCount = 0;

    void reset() noexcept
    {
        position = 0;
        keyCount = 0;
    }

    bool set(std::size_t p) noexcept
    {
        if (p == (std::numeric_limits<std::size_t>::max)())
            return false;
        position = p;
        keyCount = p + 1;
        return true;
    }
};

// Atomically pair the next token with its KV-cache position.
inline bool BeginDecodeWithKV(DecodeState& state, KVCachePosition& cache,
                              std::size_t promptLength, int32_t firstToken) noexcept
{
    if (firstToken < 0 || promptLength == (std::numeric_limits<std::size_t>::max)())
        return false;
    // A stale cache cannot be silently rebound to a fresh request. A live
    // request may restart only when its current KV position is coherent.
    if (state.initialized) {
        if (state.position == (std::numeric_limits<std::size_t>::max)() ||
            cache.position != state.position ||
            cache.keyCount != state.position + 1) return false;
    } else if (cache.position != 0 || cache.keyCount != 0) {
        return false;
    }
    if (!cache.set(promptLength)) return false;
    return state.tryBegin(promptLength, firstToken);
}
inline bool AdvanceDecodeWithKV(DecodeState& state, KVCachePosition& cache,
                                int32_t token) noexcept
{
    const auto limit = (std::numeric_limits<std::size_t>::max)();
    if (token < 0 || !state.initialized || state.position >= limit - 1 ||
        cache.position != state.position || cache.keyCount != state.position + 1)
        return false;
    if (!cache.set(state.position + 1)) return false;
    return state.tryAdvance(token);
}
inline void RetireDecodeWithKV(DecodeState& state, KVCachePosition& cache) noexcept
{
    state.reset();
    cache.reset();
}

} // namespace rawrxd::deep2
