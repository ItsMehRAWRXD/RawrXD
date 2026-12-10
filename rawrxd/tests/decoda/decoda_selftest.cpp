#include "decoda/decoda.hpp"
#include "decoda/decoda_c_api.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

#define CHECK(expr) do { \
    if (!(expr)) { \
        std::fprintf(stderr, "CHECK_FAIL=%s:%d:%s\n", __FILE__, __LINE__, #expr); \
        return 1; \
    } \
} while (0)

int main() {
    constexpr std::uint32_t R = 12;
    constexpr std::uint32_t C = 96;
    // Cross-library deterministic fixture: avoid std::normal_distribution,
    // whose transformation is intentionally implementation-defined.
    std::uint32_t rng = 0x00DEC0DAu;
    auto next_u32 = [&]() noexcept {
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        return rng;
    };
    auto next_weight = [&]() noexcept {
        const std::int32_t q = static_cast<std::int32_t>(next_u32() & 0x1FFFu) - 4096;
        return static_cast<float>(q) / 8192.0f; // exact power-of-two scaling
    };

    std::vector<float> W(R * C);
    for (float& v : W) v = next_weight();
    // Force a few real outliers.
    W[7] = 4.25f;
    W[201] = -3.75f;
    W[799] = 5.0f;

    decoda::BuildOptions opt;
    opt.block_size = 64;
    opt.residual_bits = 10;
    opt.outlier_sigma = 2.5f;
    opt.store_exact_f32 = true;

    auto T = decoda::Tensor::encode(W.data(), R, C, opt);
    CHECK(T.valid());

    std::vector<float> x(C), y_exact(R), y_direct(R), y_approx(R);
    for (float& v : x) v = next_weight();

    decoda::FidelityState exact;
    exact.exact = true;
    T.matvec(x.data(), y_exact.data(), exact);

    for (std::uint32_t r = 0; r < R; ++r) {
        double acc = 0.0;
        for (std::uint32_t c = 0; c < C; ++c)
            acc += static_cast<double>(W[r*C+c]) * x[c];
        y_direct[r] = static_cast<float>(acc);
        CHECK(std::memcmp(&y_direct[r], &y_exact[r], sizeof(float)) == 0);
    }

    auto s0 = T.stateForQuality(0.0, "DECODA-BASE");
    auto s7 = T.stateForQuality(0.70, "DECODA-70");
    auto s1 = T.stateForQuality(1.0, "DECODA-SOURCE");

    T.matvec(x.data(), y_approx.data(), s7);
    const double bound = T.outputInfErrorBound(x.data(), s7);
    double observed = 0.0;
    for (std::uint32_t r = 0; r < R; ++r)
        observed = std::max(observed,
                            std::fabs(static_cast<double>(y_exact[r]) - y_approx[r]));
    CHECK(observed <= bound + 1e-6);

    // Sweep 21 policy qualities. Every measured operator error must stay below
    // its declared bound, and the bound must never loosen as quality rises.
    std::uint32_t sweep_violations = 0;
    bool sweep_monotonic = true;
    double sweep_prev_bound = std::numeric_limits<double>::infinity();
    double sweep_worst_looseness = 1.0;
    std::vector<float> y_sweep(R);
    for (int qi = 0; qi <= 20; ++qi) {
        const double q = static_cast<double>(qi) / 20.0;
        const auto state = T.stateForQuality(q, "SWEEP");
        T.matvec(x.data(), y_sweep.data(), state);
        const double bnd = T.outputInfErrorBound(x.data(), state);
        double obs = 0.0;
        for (std::uint32_t r = 0; r < R; ++r)
            obs = std::max(obs, std::fabs(static_cast<double>(y_exact[r]) - y_sweep[r]));
        if (obs > bnd + 1e-6) ++sweep_violations;
        if (bnd > sweep_prev_bound + 1e-12) sweep_monotonic = false;
        sweep_prev_bound = bnd;
        if (obs > 0.0) sweep_worst_looseness = std::max(sweep_worst_looseness, bnd / obs);
    }
    CHECK(sweep_violations == 0);
    CHECK(sweep_monotonic);

    // Exact quality must be the source authority.
    std::vector<float> y_q1(R);
    T.matvec(x.data(), y_q1.data(), s1);
    CHECK(std::memcmp(y_q1.data(), y_exact.data(), sizeof(float)*R) == 0);

    // Decision-certificate semantics.
    std::vector<float> logits = {1.0f, 0.3f, -0.2f, 0.1f};
    auto cert = decoda::DecisionGate::evaluate(
        logits.data(), static_cast<std::uint32_t>(logits.size()),
        0.2f, decoda::Evidence::CertifiedBound);
    CHECK(cert.commit); // margin=.7 > .4

    auto fail = decoda::DecisionGate::evaluate(
        logits.data(), static_cast<std::uint32_t>(logits.size()),
        0.4f, decoda::Evidence::CertifiedBound);
    CHECK(!fail.commit); // .7 !> .8

    auto probe = decoda::DecisionGate::evaluate(
        logits.data(), static_cast<std::uint32_t>(logits.size()),
        0.0f, decoda::Evidence::StatisticalProbe);
    CHECK(!probe.commit); // empirical evidence is never promoted to proof

    decoda::DynamicProbe dp;
    CHECK(dp.stats().mismatch_upper_bound == 1.0);
    const float probe_logits[3] = {3.0f, 1.0f, 0.0f};
    for (int i = 0; i < 100; ++i) dp.observe(probe_logits, probe_logits, 3);
    const auto probe_stats = dp.stats();
    CHECK(probe_stats.samples == 100);
    CHECK(probe_stats.top1_mismatches == 0);
    CHECK(probe_stats.mismatch_upper_bound > 0.09);
    CHECK(probe_stats.mismatch_upper_bound < 0.11);

    // C ABI selector: ambiguity forces another plane instead of false PASS.
    DecodaPrecisionRequest req{};
    req.api_version = DECODA_PRECISION_API_VERSION;
    req.flags = DECODA_REQ_OUTLIERS_AVAILABLE |
                DECODA_REQ_EXACT_AVAILABLE |
                DECODA_REQ_REQUIRE_CERTIFIED;
    req.requested_quality = 0.4;
    req.observed_margin = 0.1;
    req.certified_epsilon = 0.2;
    req.current_planes = 2;
    req.available_planes = 10;

    DecodaPrecisionPlan plan{};
    CHECK(Decoda_SelectPrecision(&req, &plan) == 1);
    CHECK((plan.flags & DECODA_PLAN_COMMIT) == 0);
    CHECK(plan.residual_planes >= 3);


    // Regression for the verified q>=1 false-PASS: selecting exact quality is
    // never a commit before exact execution. Zero margin stays uncommitted.
    {
        DecodaPrecisionRequest q1{};
        q1.api_version = DECODA_PRECISION_API_VERSION;
        q1.flags = DECODA_REQ_EXACT_AVAILABLE;
        q1.requested_quality = 1.0;
        q1.observed_margin = 0.0;
        q1.certified_epsilon = 0.0;
        q1.current_planes = 2;
        q1.available_planes = 10;
        DecodaPrecisionPlan q1_plan{};
        CHECK(Decoda_SelectPrecision(&q1, &q1_plan) == 1);
        CHECK((q1_plan.flags & DECODA_PLAN_USE_EXACT) != 0);
        CHECK((q1_plan.flags & DECODA_PLAN_COMMIT) == 0);

        // A negative L1-L2 margin is malformed input. Seed a stale COMMIT first
        // and prove failure clears the output instead of exposing prior success.
        q1_plan.api_version = DECODA_PRECISION_API_VERSION;
        q1_plan.flags = DECODA_PLAN_COMMIT | DECODA_PLAN_USE_EXACT;
        q1_plan.residual_planes = 999;
        q1.observed_margin = -5.0;
        CHECK(Decoda_SelectPrecision(&q1, &q1_plan) == 0);
        CHECK(q1_plan.api_version == 0);
        CHECK(q1_plan.flags == 0);
        CHECK(q1_plan.residual_planes == 0);
    }


    // Fail closed on non-finite source/logits.
    {
        std::vector<float> badW = W;
        badW[3] = std::numeric_limits<float>::quiet_NaN();
        bool threw = false;
        try { (void)decoda::Tensor::encode(badW.data(), R, C, opt); }
        catch (const std::invalid_argument&) { threw = true; }
        CHECK(threw);
    }
    {
        std::vector<float> badLogits = logits;
        badLogits[1] = std::numeric_limits<float>::quiet_NaN();
        bool threw = false;
        try {
            (void)decoda::DecisionGate::evaluate(
                badLogits.data(), static_cast<std::uint32_t>(badLogits.size()),
                0.0f, decoda::Evidence::CertifiedBound);
        } catch (const std::invalid_argument&) { threw = true; }
        CHECK(threw);
    }

    // The stateless C ABI cannot authenticate execution history. Even a caller-
    // asserted EXACT_EXECUTED bit may select exact but can never grant commit.
    DecodaPrecisionRequest exact_req{};
    exact_req.api_version = DECODA_PRECISION_API_VERSION;
    exact_req.flags = DECODA_REQ_EXACT_AVAILABLE | DECODA_REQ_REQUIRE_CERTIFIED;
    exact_req.requested_quality = 1.0;
    exact_req.observed_margin = 0.0;
    exact_req.certified_epsilon = 1.0;
    exact_req.available_planes = 10;
    DecodaPrecisionPlan exact_plan{};
    CHECK(Decoda_SelectPrecision(&exact_req, &exact_plan) == 1);
    CHECK((exact_plan.flags & DECODA_PLAN_USE_EXACT) != 0);
    CHECK((exact_plan.flags & DECODA_PLAN_COMMIT) == 0);
    exact_req.flags |= DECODA_REQ_EXACT_EXECUTED;
    CHECK(Decoda_SelectPrecision(&exact_req, &exact_plan) == 1);
    CHECK((exact_plan.flags & DECODA_PLAN_USE_EXACT) != 0);
    CHECK((exact_plan.flags & DECODA_PLAN_COMMIT) == 0);

    // Certified-bound authority remains available to the C selector.
    DecodaPrecisionRequest certified_req{};
    certified_req.api_version = DECODA_PRECISION_API_VERSION;
    certified_req.flags = DECODA_REQ_REQUIRE_CERTIFIED;
    certified_req.requested_quality = 0.4;
    certified_req.observed_margin = 1.0;
    certified_req.certified_epsilon = 0.1;
    certified_req.available_planes = 10;
    DecodaPrecisionPlan certified_plan{};
    CHECK(Decoda_SelectPrecision(&certified_req, &certified_plan) == 1);
    CHECK((certified_plan.flags & DECODA_PLAN_COMMIT) != 0);

    // Unsatisfiable representation limits must be detectable when no exact
    // authority was stored; never return the best approximation as success.
    double no_exact_floor_error = 0.0;
    double no_exact_impossible_limit = 0.0;
    {
        decoda::BuildOptions no_exact = opt;
        no_exact.store_exact_f32 = false;
        auto N = decoda::Tensor::encode(W.data(), R, C, no_exact);
        decoda::FidelityState full;
        full.include_outliers = true;
        full.residual_planes = N.residualBits();
        const double floor_error = N.maxRowL1WeightError(full);
        CHECK(floor_error > 0.0);
        const double impossible_limit =
            floor_error > 0.01 ? 0.01 : floor_error * 0.5;
        no_exact_floor_error = floor_error;
        no_exact_impossible_limit = impossible_limit;
        CHECK(impossible_limit < floor_error);
        decoda::FidelityState selected;
        CHECK(!N.tryCheapestForMaxRowL1Error(impossible_limit, selected, "IMPOSSIBLE"));
        bool threw = false;
        try { (void)N.cheapestForMaxRowL1Error(impossible_limit, "IMPOSSIBLE"); }
        catch (const std::runtime_error&) { threw = true; }
        CHECK(threw);

        // Success is a postcondition, not merely a selected-state shape: every
        // successful result must independently satisfy the public error limit.
        const double limits[] = {floor_error * 4.0, floor_error * 2.0, floor_error};
        for (double limit : limits) {
            decoda::FidelityState candidate;
            const bool ok = N.tryCheapestForMaxRowL1Error(limit, candidate, "POSTCONDITION");
            CHECK(!ok || N.maxRowL1WeightError(candidate) <= limit);
        }
    }

    // Bound arithmetic must fail closed on overflow.
    decoda::BoundState bs;
    bs.epsilon = std::numeric_limits<double>::max();
    bs.propagate(2.0);
    CHECK(!bs.complete);
    CHECK(std::isinf(bs.epsilon));

    // Round-trip container.
    const char* file = "decoda_selftest.decoda";
    std::string err;
    CHECK(T.save(file, &err));
    auto L = decoda::Tensor::load(file, &err);
    CHECK(L.valid());
    CHECK(L.sourceFingerprint() == T.sourceFingerprint());

    std::vector<float> y_loaded(R);
    L.matvec(x.data(), y_loaded.data(), exact);
    CHECK(std::memcmp(y_loaded.data(), y_exact.data(), sizeof(float)*R) == 0);

    // Header fingerprint tampering must invalidate a container that carries exact authority.
    {
        std::FILE* fp = std::fopen(file, "r+b");
        CHECK(fp);
        CHECK(std::fseek(fp, 32, SEEK_SET) == 0); // source_fnv1a64 field
        int ch = std::fgetc(fp);
        CHECK(ch != EOF);
        CHECK(std::fseek(fp, 32, SEEK_SET) == 0);
        std::fputc(ch ^ 0x01, fp);
        std::fclose(fp);
        std::string corrupt_err;
        auto bad = decoda::Tensor::load(file, &corrupt_err);
        CHECK(!bad.valid());
    }
    std::remove(file);

    const auto st = T.stats();
    const auto active = T.storageForState(s7, false);
    const auto resident = T.storageForState(s7, true);
    std::printf("DECODA_SELFTEST=PASS\n");
    std::printf("ELEMENTS=%llu\n", static_cast<unsigned long long>(st.elements));
    std::printf("TERNARY_TRIT_PAYLOAD_BYTES=%llu\n", static_cast<unsigned long long>(st.ternary_payload_bytes));
    std::printf("TERNARY_ALPHA_BYTES=%llu\n", static_cast<unsigned long long>(st.ternary_scale_bytes));
    std::printf("TERNARY_BASE_TOTAL_BYTES=%llu\n", static_cast<unsigned long long>(st.ternary_bytes));
    std::printf("OUTLIERS=%llu\n", static_cast<unsigned long long>(st.outlier_count));
    std::printf("OUTLIER_CSR_BYTES=%llu\n", static_cast<unsigned long long>(st.outlier_bytes));
    std::printf("RESIDUAL_ARCHIVE_BYTES=%llu\n", static_cast<unsigned long long>(st.residual_plane_bytes));
    std::printf("RESIDUAL_ACTIVE_BYTES=%llu\n", static_cast<unsigned long long>(
        active.residual_sign_bytes + active.residual_scale_bytes + active.residual_plane_bytes));
    std::printf("EXACT_TAIL_BYTES=%llu\n", static_cast<unsigned long long>(st.exact_tail_bytes));
    std::printf("ACTIVE_APPROX_BYTES=%llu\n", static_cast<unsigned long long>(active.total_bytes));
    std::printf("ACTIVE_APPROX_BITS_PER_WEIGHT=%.9g\n", active.bits_per_weight);
    std::printf("APPROX_WITH_RESIDENT_EXACT_BYTES=%llu\n", static_cast<unsigned long long>(resident.total_bytes));
    std::printf("APPROX_WITH_RESIDENT_EXACT_BITS_PER_WEIGHT=%.9g\n", resident.bits_per_weight);
    std::printf("OBSERVED_ERROR=%.9g\n", observed);
    std::printf("BOUND=%.9g\n", bound);
    std::printf("BOUND_SWEEP_STATES=21\n");
    std::printf("BOUND_SWEEP_VIOLATIONS=%u\n", sweep_violations);
    std::printf("BOUND_SWEEP_MONOTONIC=%d\n", sweep_monotonic ? 1 : 0);
    std::printf("BOUND_SWEEP_WORST_LOOSENESS=%.9g\n", sweep_worst_looseness);
    std::printf("PROBE_UNSAMPLED_UPPER=1\n");
    std::printf("PROBE_100_PERFECT_UPPER=%.9g\n", probe_stats.mismatch_upper_bound);
    std::printf("C_ABI_CALLER_EXACT_COMMIT=0\n");
    std::printf("C_ABI_INVALID_PLAN_CLEARED=1\n");
    std::printf("NO_EXACT_FLOOR_ERROR=%.9g\n", no_exact_floor_error);
    std::printf("NO_EXACT_IMPOSSIBLE_LIMIT=%.9g\n", no_exact_impossible_limit);
    std::printf("UNSAT_LIMIT_FAIL_CLOSED=1\n");
    std::printf("FIXTURE_SOURCE_FNV1A64=%016llX\n",
                static_cast<unsigned long long>(st.source_fnv1a64));
    return 0;
}
