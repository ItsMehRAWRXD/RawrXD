// REAP production contracts regression fixture.
//
// Exercises the dependency-free production units:
//   - ReapRepetitionAnalysis.hpp   (Batch 313)
//   - ReapSemanticMetrics.hpp      (Batch 315)
//   - ReapTransientBudget.hpp      (Batch 319)
//   - ReapProductionContracts.hpp  (Batches 326-340, units 01-15)
//   - ReapRuntimeCompletion.hpp    (Batches 326-340, units 16-30)
//
// The extra includes above the Production using-directive force every header
// to be compiled even though the assertions below only reference the Production
// namespace, so a syntax error in any module fails the build.

#include "deep2/ReapRepetitionAnalysis.hpp"
#include "deep2/ReapSemanticMetrics.hpp"
#include "deep2/ReapTransientBudget.hpp"
#include "deep2/ReapRuntimeCompletion.hpp"

#include <array>
#include <cstdio>
#include <cstdlib>

using namespace RawrXD::REAP::Production;

#define CHECK(expression)                           \
    do {                                            \
        if (!(expression)) {                        \
            std::fprintf(stderr,                    \
                "FAIL line %d: %s\n",                \
                __LINE__, #expression);             \
            return EXIT_FAILURE;                    \
        }                                           \
    } while (false)

int main()
{
    uint64_t value = 0;

    CHECK(addChecked(10, 20, value));
    CHECK(value == 30);
    CHECK(!addChecked(UINT64_MAX, 1, value));

    CHECK(multiplyChecked(8, 32, value));
    CHECK(value == 256);
    CHECK(!multiplyChecked(UINT64_MAX, 2, value));

    Budget budget(1024);

    {
        Reservation first(budget, 768);
        CHECK(static_cast<bool>(first));

        Reservation second(budget, 512);
        CHECK(!static_cast<bool>(second));
    }

    CHECK(budget.used() == 0);
    CHECK(budget.peak() == 768);

    std::array<Range, 2> coverage{{
        {0, 32},
        {32, 64}
    }};

    CHECK(validateCoverage(coverage, 96));
    CHECK(!validateCoverage(coverage, 97));

    std::array<uint8_t, 256> original{};
    std::array<uint8_t, 256> restored{};

    for (size_t i = 0; i < original.size(); ++i)
        original[i] = static_cast<uint8_t>(i);

    Cancellation cancel;

    auto receipt = reconstruct(
        original.size(), 32, budget, cancel,

        [&](uint64_t offset, std::span<uint8_t> out) {
            std::memcpy(
                out.data(),
                original.data() + offset,
                out.size());

            return true;
        },

        [&](uint64_t offset,
            std::span<const uint8_t> bytes) {

            std::memcpy(
                restored.data() + offset,
                bytes.data(),
                bytes.size());

            return true;
        });

    CHECK(receipt.passed());
    CHECK(receipt.outputBytes == original.size());
    CHECK(receipt.chunks == 8);
    CHECK(byteExact(original, restored));
    CHECK(budget.used() == 0);

    std::array<float, 4> logits{
        1.0f, 2.0f, 5.0f, 3.0f
    };

    auto parity = compareLogits(logits, logits);

    CHECK(parity.finite);
    CHECK(parity.argmaxMatch);
    CHECK(parity.maxAbsolute == 0);
    CHECK(parity.rmse == 0);

    std::array<uint32_t, 8> repeated{
        4, 4, 4, 4, 4, 4, 4, 4
    };

    CHECK(longestTokenRun(repeated) == 8);
    CHECK(repeatedNgramRatio(repeated, 2) > 0.8);
    CHECK(std::isfinite(tokenNll(logits, 2)));

    // Verify that incorrect simulated GPU output
    // cannot pass strict entropy acceptance.

    std::array<uint8_t, 4> encoded{1, 2, 3, 4};
    std::array<uint8_t, 4> output{};

    EntropyReceipt entropy{};

    // `out` must be taken by reference: decodeEntropyVerified passes the CPU
    // reference buffer (a std::vector) here, and a by-value `auto out` would
    // copy into a temporary and leave the reference buffer zero-filled,
    // defeating the strict-GPU parity check.
    auto cpu = [](auto input, auto& out) {
        std::copy(input.begin(), input.end(), out.begin());
        return true;
    };

    auto incorrectGpu = [](auto, auto out) {
        std::fill(out.begin(), out.end(), uint8_t{0});
        return true;
    };

    CHECK(!decodeEntropyVerified(
        encoded, output,
        ExecutionPolicy::StrictGpu,
        budget, entropy, cpu, incorrectGpu));

    CHECK(entropy.parityFailures == 1);
    CHECK(entropy.verifiedGpuBlocks == 0);

    CHECK(decodeEntropyVerified(
        encoded, output,
        ExecutionPolicy::VerifiedGpuWithFallback,
        budget, entropy, cpu, incorrectGpu));

    CHECK(byteExact(encoded, output));
    CHECK(entropy.fallbackBlocks == 1);

    ProductionAcceptance acceptance{};

    CHECK(!acceptance.complete());
    CHECK(acceptance.passedCount() == 0);

    cancel.request();

    CHECK(cancel.requested());

    std::puts("REAP_PRODUCTION_CONTRACTS_PASS");

    return EXIT_SUCCESS;
}