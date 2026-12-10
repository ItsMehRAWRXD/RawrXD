#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace rawrxd::reap::native {

struct ExactComparison {

    bool valid = false;
    uint64_t comparedBytes = 0;
    uint64_t mismatches = 0;
    uint64_t firstMismatch = UINT64_MAX;

    bool exact() const noexcept
    {
        return valid && mismatches == 0;
    }
};

inline ExactComparison compareExact(
    std::span<const std::byte> original,
    std::span<const std::byte> reconstructed,
    uint64_t logicalOffset = 0)
{
    ExactComparison result;

    if (original.size() != reconstructed.size() ||
        original.size() >
            UINT64_MAX - logicalOffset)
        return result;

    result.valid = true;

    for (size_t i = 0;
         i < original.size();
         ++i) {

        ++result.comparedBytes;

        if (original[i] == reconstructed[i])
            continue;

        if (!result.mismatches)
            result.firstMismatch =
                logicalOffset + i;

        ++result.mismatches;
    }

    return result;
}

}