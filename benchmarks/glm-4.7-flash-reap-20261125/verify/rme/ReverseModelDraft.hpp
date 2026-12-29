#pragma once

#include "ReverseModel.hpp"

namespace Deep2::ReverseModel {

inline std::vector<Candidate> draftFromContext(
    const Sequence& context,
    uint32_t maxDraft = 16,
    uint32_t maxCandidates = 8,
    uint32_t maxSuffix = 32
) {
    std::vector<Candidate> output;

    if (context.size() < 2 ||
        !maxDraft ||
        !maxCandidates ||
        !maxSuffix)
        return output;

    const size_t n = context.size();

    const size_t suffixLimit = std::min(
        size_t(maxSuffix),
        n - 1
    );

    for (size_t length = suffixLimit;
         length > 0;
         --length) {

        const size_t suffix = n - length;

        for (size_t pos = 0;
             pos + length < suffix;
             ++pos) {

            bool match = true;

            for (size_t j = 0; j < length; ++j) {
                if (context[pos + j] !=
                    context[suffix + j]) {
                    match = false;
                    break;
                }
            }

            if (!match)
                continue;

            size_t begin = pos + length;

            size_t end = begin + std::min(
                size_t(maxDraft),
                suffix - begin
            );

            if (begin >= end)
                continue;

            Candidate candidate{};

            candidate.tokens.assign(
                context.begin() + begin,
                context.begin() + end
            );

            // Ranking heuristic, not a calibrated
            // neural-model probability.
            candidate.probability =
                double(length) / suffixLimit;

            bool duplicate = false;

            for (const auto& old : output)
                if (old.tokens == candidate.tokens) {
                    duplicate = true;
                    break;
                }

            if (!duplicate)
                output.push_back(std::move(candidate));

            if (output.size() >= maxCandidates)
                return output;
        }
    }

    return output;
}

} // namespace Deep2::ReverseModel