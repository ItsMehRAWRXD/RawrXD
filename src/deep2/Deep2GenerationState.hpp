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

    // Fail closed if generation has not begun or the sequence position
    // cannot advance. Never silently overwrite the next token at SIZE_MAX.
    bool tryAdvance(int32_t generatedToken) noexcept
    {
        if (!initialized || position == std::numeric_limits<std::size_t>::max())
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

    bool set(std::size_t p) noexcept
    {
        if (p == std::numeric_limits<std::size_t>::max())
            return false;
        position = p;
        keyCount = p + 1;
        return true;
    }
};

} // namespace rawrxd::deep2
