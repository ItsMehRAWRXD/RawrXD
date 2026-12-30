#pragma once

#include <cmath>
#include <cstddef>
#include <span>

namespace RawrXD::REAP {

struct SemanticMetrics {
    double cosine = 0.0;
    double rmse = 0.0;
    double maxAbsoluteError = 0.0;
    bool argmaxMatch = false;
    bool valid = false;
};

inline SemanticMetrics compareLogits(
    std::span<const float> original,
    std::span<const float> compressed)
{
    SemanticMetrics r{};

    if (original.empty() ||
        original.size() != compressed.size())
        return r;

    double dot = 0.0;
    double aa = 0.0;
    double bb = 0.0;
    double squared = 0.0;

    std::size_t ai = 0;
    std::size_t bi = 0;

    for (std::size_t i = 0; i < original.size(); ++i) {
        const double a = original[i];
        const double b = compressed[i];

        if (!std::isfinite(a) || !std::isfinite(b))
            return {};

        dot += a * b;
        aa += a * a;
        bb += b * b;

        const double error = std::abs(a - b);
        squared += error * error;

        if (error > r.maxAbsoluteError)
            r.maxAbsoluteError = error;

        if (a > original[ai]) ai = i;
        if (b > compressed[bi]) bi = i;
    }

    if (aa == 0.0 || bb == 0.0)
        return {};

    r.cosine = dot / std::sqrt(aa * bb);
    r.rmse = std::sqrt(
        squared / static_cast<double>(original.size()));

    r.argmaxMatch = ai == bi;
    r.valid = true;

    return r;
}

} // namespace RawrXD::REAP