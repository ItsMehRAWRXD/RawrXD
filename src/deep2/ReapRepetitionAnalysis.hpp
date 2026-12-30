#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>

namespace RawrXD::REAP {

struct RepetitionReport {
    std::size_t period = 0;
    std::size_t repeatedTokens = 0;
    double repetitionRatio = 0.0;
    bool degenerate = false;
};

inline RepetitionReport analyzeRepetition(
    std::span<const std::uint32_t> tokens,
    std::size_t maxPeriod = 32,
    double threshold = 0.90)
{
    RepetitionReport result{};

    if (tokens.size() < 8)
        return result;

    const auto limit =
        std::min(maxPeriod, tokens.size() / 4);

    for (std::size_t p = 1; p <= limit; ++p) {
        std::size_t matches = 0;

        for (std::size_t i = p; i < tokens.size(); ++i)
            matches += tokens[i] == tokens[i - p];

        const double ratio =
            static_cast<double>(matches) /
            static_cast<double>(tokens.size() - p);

        if (ratio > result.repetitionRatio) {
            result.period = p;
            result.repeatedTokens = matches;
            result.repetitionRatio = ratio;
        }
    }

    result.degenerate =
        result.period != 0 &&
        result.repetitionRatio >= threshold;

    return result;
}

} // namespace RawrXD::REAP