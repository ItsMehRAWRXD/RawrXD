#pragma once

#include "ReverseBandwidthModel.hpp"

namespace Deep2::RBM {

struct Receipt {
    uint64_t committedTokens = 0;
    uint64_t rejectedTokens = 0;

    double elapsedSeconds = 0.0;

    std::array<uint64_t, N> physicalBytes{};

    bool countersAvailable = false;
    bool unexpectedCPUFallback = false;
    bool residencyFault = false;
    bool parityPassed = false;
};

struct Feedback {
    double tps = 0.0;
    double bytesPerToken = 0.0;
    double emaTPS = 0.0;

    uint64_t samples = 0;

    bool valid = false;
    bool trafficKnown = false;
    bool degraded = false;
};

class Controller {
public:
    explicit Controller(
        double targetTPS,
        double stableTPS
    ) noexcept
        : target_(targetTPS),
          stable_(stableTPS) {}

    Feedback observe(const Receipt& r) noexcept {
        Feedback out{};

        if (!r.committedTokens ||
            !std::isfinite(r.elapsedSeconds) ||
            r.elapsedSeconds <= 0.0)
            return out;

        out.tps =
            double(r.committedTokens) / r.elapsedSeconds;

        if (!std::isfinite(out.tps))
            return Feedback{};

        out.trafficKnown = r.countersAvailable;

        if (r.countersAvailable) {
            double bytes = 0.0;

            for (uint64_t n : r.physicalBytes)
                bytes += double(n);

            out.bytesPerToken =
                bytes / double(r.committedTokens);
        }

        out.degraded =
            r.unexpectedCPUFallback ||
            r.residencyFault ||
            !r.parityPassed ||
            (stable_ > 0.0 &&
             out.tps < stable_ * 0.70);

        if (!out.degraded) {
            ema_ = samples_ == 0
                ? out.tps
                : ema_ * 0.90 + out.tps * 0.10;

            ++samples_;
        }

        out.emaTPS = ema_;
        out.samples = samples_;
        out.valid = true;

        return out;
    }

    bool targetReached() const noexcept {
        return samples_ >= 5 && ema_ >= target_;
    }

    double remainingMultiplier() const noexcept {
        return ema_ > 0.0
            ? target_ / ema_
            : std::numeric_limits<double>::infinity();
    }

private:
    double target_ = 0.0;
    double stable_ = 0.0;
    double ema_ = 0.0;
    uint64_t samples_ = 0;
};

} // namespace Deep2::RBM