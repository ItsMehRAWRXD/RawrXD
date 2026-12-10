#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>

namespace rawrxd::reap::native {

enum class ExactRepresentation {
    Raw,
    Zero,
    Constant,
    RepeatedPattern
};

struct RedundancyResult {

    ExactRepresentation representation =
        ExactRepresentation::Raw;

    size_t originalBytes = 0;
    size_t patternBytes = 0;
};

inline RedundancyResult detectRedundancy(
    std::span<const std::byte> input,
    size_t maximumPattern = 256)
{
    RedundancyResult result;

    result.originalBytes = input.size();
    result.patternBytes = input.size();

    if (input.empty())
        return result;

    const bool zero = std::all_of(
        input.begin(), input.end(),
        [](std::byte b) {
            return b == std::byte{0};
        });

    if (zero) {
        result.representation =
            ExactRepresentation::Zero;
        result.patternBytes = 0;
        return result;
    }

    const size_t limit = std::min(
        maximumPattern, input.size() / 2);

    for (size_t period = 1;
         period <= limit;
         ++period) {

        if (input.size() % period)
            continue;

        bool match = true;

        for (size_t i = period;
             i < input.size();
             ++i) {

            if (input[i] != input[i % period]) {
                match = false;
                break;
            }
        }

        if (!match)
            continue;

        result.representation =
            period == 1
            ? ExactRepresentation::Constant
            : ExactRepresentation::RepeatedPattern;

        result.patternBytes = period;
        return result;
    }

    return result;
}

}