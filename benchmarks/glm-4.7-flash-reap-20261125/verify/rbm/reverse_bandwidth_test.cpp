#include "ReverseBandwidthModel.hpp"
#include "ReverseBandwidthFeedback.hpp"

#include <cstdio>
#include <cstdlib>

using namespace Deep2::RBM;

#define CHECK(x) do {                  \
    if (!(x)) {                        \
        std::fprintf(stderr,           \
            "FAIL: %s\n", #x);          \
        std::exit(1);                  \
    }                                  \
} while (0)

int main() {
    Hardware hw{};

    hw.channels[0] = {640.0, 0.75};

    const double budget =
        reverseBudget(640.0, 0.75, 3000.0);

    CHECK(std::abs(budget - 160.0 * MB) < 1.0);

    ExecutionPlan baseline{};
    baseline.implemented = true;
    baseline.parityPassed = true;
    baseline.residencyPassed = true;
    baseline.traffic[0].weights = 1.5 * GB;

    auto a = evaluate(hw, baseline, 3000.0);

    CHECK(a.valid);
    CHECK(a.predictedTPS == 320.0);
    CHECK(!a.targetReached);

    // Synthetic verification workload.
    // Not measured GPU performance.
    ExecutionPlan optimized = baseline;

    optimized.mechanismMask = REVERSE_PREFILL;
    optimized.candidateTokens = 15;
    optimized.acceptance = 1.0;

    auto b = evaluate(hw, optimized, 3000.0);

    CHECK(b.valid);
    CHECK(b.expectedCommitted == 16.0);
    CHECK(b.predictedTPS == 5120.0);
    CHECK(b.targetReached);

    auto selection =
        select(hw, {baseline, optimized}, 3000.0);

    CHECK(selection.found);
    CHECK(selection.index == 1);

    optimized.parityPassed = false;

    CHECK(!evaluate(hw, optimized, 3000.0).valid);

    auto invalid = baseline;
    invalid.traffic[0].weights = -1.0;

    CHECK(!evaluate(hw, invalid, 3000.0).valid);

    invalid = baseline;
    invalid.traffic[3].transfers = MB;

    CHECK(!evaluate(hw, invalid, 3000.0).valid);

    Controller controller(3000.0, 147.0);

    Receipt fast{};
    fast.committedTokens = 147;
    fast.elapsedSeconds = 1.0;
    fast.parityPassed = true;

    auto f = controller.observe(fast);

    CHECK(f.valid);
    CHECK(!f.degraded);
    CHECK(!f.trafficKnown);

    Receipt slow = fast;
    slow.committedTokens = 11;

    CHECK(controller.observe(slow).degraded);

    std::printf(
        "Budget: %.2f MB/token\n"
        "Baseline model: %.2f TPS\n"
        "Synthetic optimized: %.2f TPS\n"
        "RBM_ACCEPTANCE PASS\n",
        budget / MB,
        a.predictedTPS,
        b.predictedTPS
    );

    return 0;
}