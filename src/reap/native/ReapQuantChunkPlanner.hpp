#pragma once

#include <algorithm>
#include <cstdint>
#include <optional>

namespace rawrxd::reap::native {

struct QuantChunk {

    uint64_t offset;
    uint64_t bytes;
    uint64_t firstBlock;
    uint64_t blockCount;
};

inline std::optional<QuantChunk> planChunk(
    uint64_t tensorBytes,
    uint64_t offset,
    uint64_t blockBytes,
    uint64_t maximumBytes)
{
    if (!blockBytes ||
        tensorBytes % blockBytes ||
        offset % blockBytes ||
        offset >= tensorBytes)
        return std::nullopt;

    uint64_t bytes = std::min(
        maximumBytes,
        tensorBytes - offset);

    bytes -= bytes % blockBytes;

    if (!bytes)
        return std::nullopt;

    return QuantChunk{
        offset,
        bytes,
        offset / blockBytes,
        bytes / blockBytes
    };
}

}