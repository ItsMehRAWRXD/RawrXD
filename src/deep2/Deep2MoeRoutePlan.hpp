// Pure C++17 MoE router-scoring policy. This does NOT execute expert weights.
// Production inference must supply real model-specific gate projection logits.
#pragma once
#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <numeric>
#include <vector>

namespace Deep2 { namespace Moe {

struct SelectedExpert {
    std::uint32_t id = 0;
    double weight = 0.0;
};

// Fail closed on missing, unverified or non-finite scores. Select actual top-K
// model gate results, stable tie break by physical expert ID, and normalize only
// the selected logits with an overflow-safe softmax.
inline std::vector<SelectedExpert> SelectExpertsFromScores(
        const float* gateLogits, std::size_t expertCount,
        std::size_t topK) {
    constexpr std::size_t MaxSupportedExperts = 4096;
    if (!gateLogits || expertCount == 0 || expertCount > MaxSupportedExperts ||
        topK == 0 || topK > expertCount) return {};
    for (std::size_t i = 0; i < expertCount; ++i)
        if (!std::isfinite(gateLogits[i])) return {};

    std::vector<std::size_t> order(expertCount);
    std::iota(order.begin(), order.end(), std::size_t{0});
    std::partial_sort(order.begin(), order.begin() + topK, order.end(),
        [gateLogits](std::size_t a, std::size_t b) {
            if (gateLogits[a] == gateLogits[b]) return a < b;
            return gateLogits[a] > gateLogits[b];
        });
    const double maximum = static_cast<double>(gateLogits[order.front()]);
    double denominator = 0.0;
    for (std::size_t i = 0; i < topK; ++i)
        denominator += std::exp(static_cast<double>(gateLogits[order[i]]) - maximum);
    if (!std::isfinite(denominator) || denominator <= 0.0) return {};
    std::vector<SelectedExpert> selected;
    selected.reserve(topK);
    for (std::size_t i = 0; i < topK; ++i) {
        const auto id = order[i];
        selected.push_back({static_cast<std::uint32_t>(id),
            std::exp(static_cast<double>(gateLogits[id]) - maximum) / denominator});
    }
    return selected;
}

} } // namespace Deep2::Moe
