#pragma once

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <limits>
#include <vector>

namespace Deep2::RBM {

constexpr double GB = 1'000'000'000.0;
constexpr double MB = 1'000'000.0;

enum class Link : uint32_t {
    GPU0_VRAM,
    GPU1_VRAM,
    HOST_RAM,
    PCIE,
    COUNT
};

constexpr size_t N = static_cast<size_t>(Link::COUNT);

struct Channel {
    double bandwidthGBs = 0.0;
    double utilization = 0.0;

    double bytesPerSecond() const noexcept {
        return bandwidthGBs * GB * utilization;
    }
};

struct Hardware {
    std::array<Channel, N> channels{};
};

struct Traffic {
    double weights = 0.0;
    double kv = 0.0;
    double activations = 0.0;
    double metadata = 0.0;
    double transfers = 0.0;
    double draft = 0.0;
    double rollback = 0.0;

    double total() const noexcept {
        return weights + kv + activations +
               metadata + transfers + draft + rollback;
    }

    bool valid() const noexcept {
        const double values[] = {
            weights, kv, activations, metadata,
            transfers, draft, rollback
        };

        for (double v : values)
            if (!std::isfinite(v) || v < 0.0)
                return false;

        return std::isfinite(total());
    }
};

struct ExecutionPlan {
    uint32_t mechanismMask = 0;
    uint32_t candidateTokens = 0;

    // Conditional acceptance probability.
    double acceptance = 0.0;

    // True only when supported by the active backend.
    bool implemented = false;
    bool parityPassed = false;
    bool residencyPassed = false;

    // Physical bytes per verification cycle.
    std::array<Traffic, N> traffic{};

    // Measured non-overlapping execution costs.
    double computeSeconds = 0.0;
    double synchronizationSeconds = 0.0;
    double samplingSeconds = 0.0;

    // Must be established through profiling.
    bool independentChannelsOverlap = false;
    bool computeMemoryOverlap = false;
};

enum Mechanism : uint32_t {
    STRATA          = 1u << 0,
    CYCLONE         = 1u << 1,
    MARS            = 1u << 2,
    RXDN            = 1u << 3,
    REAP            = 1u << 4,
    LTT             = 1u << 5,
    TRAMPOLINE      = 1u << 6,
    ELASTIC         = 1u << 7,
    LATENT_MLA      = 1u << 8,
    REVERSE_PREFILL = 1u << 9
};

struct Evaluation {
    bool valid = false;
    bool targetReached = false;

    double expectedCommitted = 0.0;
    double cycleSeconds = 0.0;
    double predictedTPS = 0.0;
    double totalBytesPerToken = 0.0;

    std::array<double, N> bytesPerToken{};
    std::array<double, N> requiredGBs{};
    std::array<double, N> budgetBytesPerToken{};
};

inline double expectedCommitted(
    uint32_t candidates,
    double acceptance
) noexcept {
    // Assumes exact speculative verification with
    // one target correction or bonus token per cycle.
    double expected = 1.0;
    double probability = 1.0;

    for (uint32_t i = 0; i < candidates; ++i) {
        probability *= acceptance;
        expected += probability;
    }

    return expected;
}

inline Evaluation evaluate(
    const Hardware& hw,
    const ExecutionPlan& plan,
    double targetTPS
) noexcept {

    Evaluation result{};

    if (!plan.implemented ||
        !plan.parityPassed ||
        !plan.residencyPassed ||
        !std::isfinite(targetTPS) ||
        targetTPS <= 0.0)
        return result;

    if (!std::isfinite(plan.acceptance) ||
        plan.acceptance < 0.0 ||
        plan.acceptance > 1.0 ||
        plan.candidateTokens > 1024)
        return result;

    const double costs[] = {
        plan.computeSeconds,
        plan.synchronizationSeconds,
        plan.samplingSeconds
    };

    for (double cost : costs)
        if (!std::isfinite(cost) || cost < 0.0)
            return result;

    result.expectedCommitted = expectedCommitted(
        plan.candidateTokens,
        plan.acceptance
    );

    double sumMemoryTime = 0.0;
    double maxMemoryTime = 0.0;

    for (size_t i = 0; i < N; ++i) {
        const auto& channel = hw.channels[i];

        if (!plan.traffic[i].valid())
            return Evaluation{};

        if (!std::isfinite(channel.bandwidthGBs) ||
            !std::isfinite(channel.utilization) ||
            channel.bandwidthGBs < 0.0 ||
            channel.utilization < 0.0 ||
            channel.utilization > 1.0)
            return Evaluation{};

        const double bytes = plan.traffic[i].total();
        const double bandwidth = channel.bytesPerSecond();

        if (!std::isfinite(bandwidth) ||
            (bytes > 0.0 && bandwidth <= 0.0))
            return Evaluation{};

        const double duration =
            bytes > 0.0 ? bytes / bandwidth : 0.0;

        sumMemoryTime += duration;
        maxMemoryTime = std::max(maxMemoryTime, duration);

        result.bytesPerToken[i] =
            bytes / result.expectedCommitted;

        result.requiredGBs[i] =
            result.bytesPerToken[i] * targetTPS / GB;

        result.budgetBytesPerToken[i] =
            bandwidth / targetTPS;

        result.totalBytesPerToken +=
            result.bytesPerToken[i];
    }

    const double memoryTime =
        plan.independentChannelsOverlap
        ? maxMemoryTime
        : sumMemoryTime;

    const double executionTime =
        plan.computeMemoryOverlap
        ? std::max(memoryTime, plan.computeSeconds)
        : memoryTime + plan.computeSeconds;

    result.cycleSeconds =
        executionTime +
        plan.synchronizationSeconds +
        plan.samplingSeconds;

    if (!std::isfinite(result.cycleSeconds) ||
        result.cycleSeconds <= 0.0)
        return Evaluation{};

    result.predictedTPS =
        result.expectedCommitted / result.cycleSeconds;

    if (!std::isfinite(result.predictedTPS))
        return Evaluation{};

    result.targetReached =
        result.predictedTPS >= targetTPS;

    result.valid = true;
    return result;
}

struct Selection {
    bool found = false;
    size_t index = 0;
    Evaluation evaluation{};
};

inline Selection select(
    const Hardware& hw,
    const std::vector<ExecutionPlan>& plans,
    double targetTPS
) noexcept {
    Selection best{};

    for (size_t i = 0; i < plans.size(); ++i) {
        const Evaluation current =
            evaluate(hw, plans[i], targetTPS);

        if (!current.valid)
            continue;

        if (!best.found ||
            current.predictedTPS >
            best.evaluation.predictedTPS) {

            best.found = true;
            best.index = i;
            best.evaluation = current;
        }
    }

    return best;
}

// Reverse the bandwidth equation.
// Return the maximum memory traffic permissible
// for the requested throughput.
inline double reverseBudget(
    double bandwidthGBs,
    double utilization,
    double targetTPS
) noexcept {

    if (!std::isfinite(bandwidthGBs) ||
        !std::isfinite(utilization) ||
        !std::isfinite(targetTPS) ||
        bandwidthGBs <= 0.0 ||
        utilization <= 0.0 ||
        utilization > 1.0 ||
        targetTPS <= 0.0)
        return 0.0;

    return bandwidthGBs * GB *
           utilization / targetTPS;
}

} // namespace Deep2::RBM