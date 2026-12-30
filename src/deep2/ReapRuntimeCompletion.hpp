#pragma once

#include "ReapProductionContracts.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <span>
#include <vector>

namespace RawrXD::REAP::Production {

// 16 — Explicit execution policy
enum class ExecutionPolicy : uint8_t {
    CpuOnly,
    VerifiedGpuWithFallback,
    StrictGpu
};

// 17 — Entropy execution accounting
struct EntropyReceipt {
    uint64_t attempts{};
    uint64_t verifiedGpuBlocks{};
    uint64_t cpuBlocks{};
    uint64_t parityFailures{};
    uint64_t fallbackBlocks{};
    uint64_t verifiedBytes{};
};

// 18 — Verified entropy decoding
//
// CPU and GPU callbacks must decode the same
// existing REAP entropy format. No new codec.
//
// GPU callback must wait for completion before
// returning host-visible bytes.

template<class CpuDecode, class GpuDecode>
bool decodeEntropyVerified(
    std::span<const uint8_t> encoded,
    std::span<uint8_t> output,
    ExecutionPolicy policy,
    Budget& budget,
    EntropyReceipt& receipt,
    CpuDecode&& cpu,
    GpuDecode&& gpu)
{
    if (encoded.empty() || output.empty())
        return false;

    if (policy == ExecutionPolicy::CpuOnly) {
        try {
            if (!cpu(encoded, output))
                return false;

            ++receipt.cpuBlocks;
            return true;

        } catch (...) {
            return false;
        }
    }

    Reservation reservation(
        budget, output.size());

    if (!reservation)
        return false;

    std::vector<uint8_t> reference;

    try {
        reference.resize(output.size());

        if (!cpu(encoded, reference))
            return false;

        ++receipt.cpuBlocks;

    } catch (...) {
        return false;
    }

    ++receipt.attempts;

    bool gpuCompleted = false;

    try {
        gpuCompleted = gpu(encoded, output);
    } catch (...) {
        gpuCompleted = false;
    }

    if (gpuCompleted &&
        byteExact(reference, output)) {

        ++receipt.verifiedGpuBlocks;
        receipt.verifiedBytes += output.size();

        return true;
    }

    if (gpuCompleted)
        ++receipt.parityFailures;

    if (policy == ExecutionPolicy::StrictGpu)
        return false;

    std::memcpy(
        output.data(),
        reference.data(),
        output.size());

    ++receipt.fallbackBlocks;
    return true;
}

// 19 — Numerical parity metrics
struct NumericalParity {
    double maxAbsolute{};
    double rmse{};
    double cosine{};
    size_t count{};
    bool finite{};
    bool argmaxMatch{};
};

inline NumericalParity compareLogits(
    std::span<const float> reference,
    std::span<const float> actual)
{
    NumericalParity result{};

    if (reference.empty() ||
        reference.size() != actual.size())
        return result;

    double error = 0;
    double dot = 0;
    double normA = 0;
    double normB = 0;

    for (size_t i = 0; i < reference.size(); ++i) {
        const double a = reference[i];
        const double b = actual[i];

        if (!std::isfinite(a) ||
            !std::isfinite(b))
            return result;

        const double difference = a - b;

        result.maxAbsolute = std::max(
            result.maxAbsolute,
            std::abs(difference));

        error += difference * difference;
        dot += a * b;
        normA += a * a;
        normB += b * b;
    }

    result.count = reference.size();
    result.rmse = std::sqrt(error / result.count);

    result.cosine =
        normA > 0 && normB > 0
        ? dot / std::sqrt(normA * normB)
        : (normA == 0 && normB == 0 ? 1.0 : 0.0);

    const auto a = std::max_element(
        reference.begin(), reference.end());

    const auto b = std::max_element(
        actual.begin(), actual.end());

    result.argmaxMatch =
        (a - reference.begin()) ==
        (b - actual.begin());

    result.finite = true;
    return result;
}

// 20 — Configurable numerical acceptance
struct ParityThreshold {
    double maxAbsolute;
    double maxRmse;
    double minCosine;
    bool requireArgmax;
};

inline bool accepts(
    const NumericalParity& result,
    const ParityThreshold& threshold) noexcept
{
    return result.finite &&
           result.count > 0 &&
           result.maxAbsolute <= threshold.maxAbsolute &&
           result.rmse <= threshold.maxRmse &&
           result.cosine >= threshold.minCosine &&
           (!threshold.requireArgmax ||
            result.argmaxMatch);
}

// 21 — Repetition degeneration measurement
inline double repeatedNgramRatio(
    std::span<const uint32_t> tokens,
    size_t width)
{
    if (!width || tokens.size() < width)
        return 0.0;

    const size_t count = tokens.size() - width + 1;

    std::vector<size_t> positions(count);

    for (size_t i = 0; i < count; ++i)
        positions[i] = i;

    std::sort(
        positions.begin(), positions.end(),
        [&](size_t a, size_t b) {
            return std::lexicographical_compare(
                tokens.begin() + a,
                tokens.begin() + a + width,
                tokens.begin() + b,
                tokens.begin() + b + width);
        });

    size_t duplicates = 0;

    for (size_t i = 1; i < count; ++i) {
        const size_t a = positions[i - 1];
        const size_t b = positions[i];

        if (std::equal(
                tokens.begin() + a,
                tokens.begin() + a + width,
                tokens.begin() + b))
            ++duplicates;
    }

    return static_cast<double>(duplicates) / count;
}

// 22 — Longest repeated-token run
inline size_t longestTokenRun(
    std::span<const uint32_t> tokens) noexcept
{
    if (tokens.empty())
        return 0;

    size_t current = 1;
    size_t longest = 1;

    for (size_t i = 1; i < tokens.size(); ++i) {
        current = tokens[i] == tokens[i - 1]
            ? current + 1 : 1;

        longest = std::max(longest, current);
    }

    return longest;
}

// 23 — Stable target-token negative log likelihood
inline double tokenNll(
    std::span<const float> logits,
    size_t target)
{
    const double invalid =
        std::numeric_limits<double>::infinity();

    if (logits.empty() || target >= logits.size())
        return invalid;

    for (float value : logits)
        if (!std::isfinite(value))
            return invalid;

    const double maximum = *std::max_element(
        logits.begin(), logits.end());

    double sum = 0;

    for (float value : logits)
        sum += std::exp(
            static_cast<double>(value) - maximum);

    if (!(sum > 0) || !std::isfinite(sum))
        return invalid;

    return maximum + std::log(sum) - logits[target];
}

// 24 — Baseline-relative semantic measurements
struct SemanticReceipt {
    uint64_t evaluatedTokens{};
    double originalNll{};
    double compressedNll{};
    double originalRepetition{};
    double compressedRepetition{};
    size_t originalLongestRun{};
    size_t compressedLongestRun{};

    double perplexityRatio() const noexcept {
        if (!evaluatedTokens)
            return std::numeric_limits<double>::infinity();

        return std::exp(
            (compressedNll - originalNll) /
            evaluatedTokens);
    }

    bool passed(
        double maxPerplexityRatio,
        double maxRepetitionIncrease,
        size_t maxRunIncrease) const noexcept
    {
        return evaluatedTokens > 0 &&
               std::isfinite(originalNll) &&
               std::isfinite(compressedNll) &&
               std::isfinite(originalRepetition) &&
               std::isfinite(compressedRepetition) &&
               perplexityRatio() <= maxPerplexityRatio &&
               compressedRepetition - originalRepetition
                   <= maxRepetitionIncrease &&
               (compressedLongestRun <= originalLongestRun ||
                compressedLongestRun - originalLongestRun
                   <= maxRunIncrease);
    }
};

// 25 — Device lease identity
struct DeviceLeaseIdentity {
    uint64_t requestId{};
    uint64_t deviceGeneration{};
    uint64_t leaseId{};
    uint64_t bytes{};
    uint32_t deviceIndex{};

    bool validFor(
        uint64_t request,
        uint64_t generation,
        uint32_t device) const noexcept
    {
        return leaseId != 0 &&
               bytes != 0 &&
               requestId == request &&
               deviceGeneration == generation &&
               deviceIndex == device;
    }
};

// 26 — Fence-aware retirement
//
// Backend owns physical resources until the
// corresponding fence completes or the device
// is safely destroyed.

enum class FenceState : uint8_t {
    Pending,
    Complete,
    DeviceLost,
    Failed
};

struct RetirementTicket {
    DeviceLeaseIdentity lease;
    uint64_t fence{};
};

template<class Poll, class Release>
size_t retireCompleted(
    std::vector<RetirementTicket>& tickets,
    Poll&& poll,
    Release&& release)
{
    size_t retired = 0;

    for (size_t i = 0; i < tickets.size();) {
        const auto state = poll(tickets[i]);

        if (state != FenceState::Complete) {
            ++i;
            continue;
        }

        // Release must report actual retirement.
        if (!release(tickets[i].lease)) {
            ++i;
            continue;
        }

        tickets[i] = tickets.back();
        tickets.pop_back();
        ++retired;
    }

    return retired;
}

// 27 — Transactional recurrent-state publication
//
// Device handles are opaque identifiers owned by
// the existing Vulkan residency implementation.

struct RecurrentState {
    DeviceLeaseIdentity convolution;
    DeviceLeaseIdentity scan;
    uint64_t position{};
};

template<class Validate, class Retire>
bool publishRecurrentState(
    RecurrentState& committed,
    RecurrentState& staged,
    FenceState fence,
    const Cancellation& cancel,
    Validate&& validate,
    Retire&& retire)
{
    if (cancel.requested() ||
        fence != FenceState::Complete ||
        committed.position == UINT64_MAX ||
        staged.position != committed.position + 1 ||
        !validate(staged))
        return false;

    // Validation must reject aliases between
    // committed and staged mutable state buffers.

    const RecurrentState previous = committed;

    committed = staged;
    staged = {};

    // Contract: retire is noexcept and queues
    // old leases for safe retirement.
    retire(previous);

    return true;
}

// 28 — Native execution evidence
struct NativeReceipt {
    uint64_t gpuSubmissions{};
    uint64_t gpuCompletions{};
    uint64_t cpuOperatorCalls{};
    uint64_t cpuFallbacks{};
    uint64_t deviceLosses{};
    uint64_t completedTokens{};
    uint64_t nonfiniteOutputs{};
    uint64_t outstandingTickets{};

    bool strictGpuPassed(
        uint64_t expectedTokens) const noexcept
    {
        return expectedTokens > 0 &&
               completedTokens == expectedTokens &&
               gpuSubmissions > 0 &&
               gpuCompletions == gpuSubmissions &&
               cpuOperatorCalls == 0 &&
               cpuFallbacks == 0 &&
               deviceLosses == 0 &&
               nonfiniteOutputs == 0 &&
               outstandingTickets == 0;
    }
};

// 29 — Sustained inference verification
//
// step(position, logits) invokes the existing
// Deep2 request-scoped execution path.

template<class Step>
bool sustainedInference(
    uint64_t tokens,
    std::span<float> logits,
    const Cancellation& cancel,
    Step&& step,
    NativeReceipt& receipt)
{
    if (!tokens || logits.empty())
        return false;

    for (uint64_t position = 0;
         position < tokens;
         ++position) {

        if (cancel.requested())
            return false;

        std::fill(
            logits.begin(), logits.end(),
            std::numeric_limits<float>::quiet_NaN());

        try {
            if (!step(position, logits))
                return false;
        } catch (...) {
            return false;
        }

        for (float value : logits) {
            if (!std::isfinite(value)) {
                ++receipt.nonfiniteOutputs;
                return false;
            }
        }

        ++receipt.completedTokens;
    }

    return true;
}

// 30 — Standalone production acceptance
struct ProductionAcceptance {
    bool executableBuilt{};
    bool packageIntegrity{};
    bool byteExactReconstruction{};
    bool memorylessReconstruction{};
    bool packageOnlyInference{};
    bool semanticRegression{};
    bool gpuEntropyParity{};
    bool zeroCopyConsumption{};
    bool nativeMoe{};
    bool nativeSsm{};
    bool prefillParity{};
    bool decodeParity{};
    bool sustainedInference{};
    bool cancellationRecovery{};
    bool boundedMemory{};

    unsigned passedCount() const noexcept {
        const bool checks[] = {
            executableBuilt,
            packageIntegrity,
            byteExactReconstruction,
            memorylessReconstruction,
            packageOnlyInference,
            semanticRegression,
            gpuEntropyParity,
            zeroCopyConsumption,
            nativeMoe,
            nativeSsm,
            prefillParity,
            decodeParity,
            sustainedInference,
            cancellationRecovery,
            boundedMemory
        };

        unsigned passed = 0;

        for (bool check : checks)
            passed += check ? 1u : 0u;

        return passed;
    }

    bool complete() const noexcept {
        return passedCount() == 15;
    }
};

} // namespace RawrXD::REAP::Production