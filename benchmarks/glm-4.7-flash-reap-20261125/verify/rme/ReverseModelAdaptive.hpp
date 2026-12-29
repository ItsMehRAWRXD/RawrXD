#pragma once

#include <array>
#include <cmath>
#include <cstdint>
#include <algorithm>

namespace Deep2::ReverseModel {

struct Measurement {
    uint32_t width = 0;
    uint32_t proposed = 0;
    uint32_t accepted = 0;
    uint32_t committed = 0;

    double draftSeconds = 0.0;
    double verifySeconds = 0.0;
    double commitSeconds = 0.0;

    bool parity = false;
    bool residency = false;
};

struct Profile {
    uint64_t samples = 0;

    double emaTPS = 0.0;
    double emaAcceptance = 0.0;
};

class AdaptiveController {
public:
    static constexpr uint32_t MAX_WIDTH = 64;

    bool observe(const Measurement& m) noexcept {
        if (m.width == 0 ||
            m.width > MAX_WIDTH ||
            !m.parity ||
            !m.residency ||
            !m.committed ||
            m.accepted > m.proposed ||
            m.committed < m.accepted ||
            m.committed - m.accepted > 1)
            return false;

        const double costs[] = {
            m.draftSeconds,
            m.verifySeconds,
            m.commitSeconds
        };

        for (double cost : costs)
            if (!std::isfinite(cost) || cost < 0.0)
                return false;

        double seconds =
            m.draftSeconds +
            m.verifySeconds +
            m.commitSeconds;

        if (!std::isfinite(seconds) || seconds <= 0.0)
            return false;

        double tps = double(m.committed) / seconds;

        if (!std::isfinite(tps))
            return false;

        double acceptance = m.proposed
            ? double(m.accepted) / m.proposed
            : 0.0;

        Profile& p = profiles_[m.width];

        if (!p.samples) {
            p.emaTPS = tps;
            p.emaAcceptance = acceptance;
        } else {
            p.emaTPS =
                p.emaTPS * 0.85 + tps * 0.15;

            p.emaAcceptance =
                p.emaAcceptance * 0.85 +
                acceptance * 0.15;
        }

        ++p.samples;
        return true;
    }

    uint32_t choose(
        uint32_t maxWidth
    ) const noexcept {

        maxWidth = std::clamp(
            maxWidth, 1u, MAX_WIDTH
        );

        // Explore each power-of-two width.
        for (uint32_t w = 1;
             w <= maxWidth;
             w *= 2) {

            if (profiles_[w].samples < 5)
                return w;
        }

        uint32_t best = 1;
        double bestTPS = 0.0;

        for (uint32_t w = 1; w <= maxWidth; ++w) {
            const Profile& p = profiles_[w];

            if (p.samples >= 5 &&
                p.emaTPS > bestTPS) {

                bestTPS = p.emaTPS;
                best = w;
            }
        }

        return best;
    }

    void invalidate(uint32_t width) noexcept {
        if (width <= MAX_WIDTH)
            profiles_[width] = Profile{};
    }

    const Profile* profile(
        uint32_t width
    ) const noexcept {
        return width <= MAX_WIDTH
            ? &profiles_[width]
            : nullptr;
    }

private:
    std::array<Profile, MAX_WIDTH + 1> profiles_{};
};

} // namespace Deep2::ReverseModel