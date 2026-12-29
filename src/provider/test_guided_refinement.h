// ============================================================================
// src/provider/test_guided_refinement.h — CP022: Test-Guided Implementation Refinement
// ============================================================================
// Reliable correction of generated implementations using actual test evidence.
// Structured requirement extraction, candidate implementation generation,
// independent test-oracle integration, compiler diagnostic interpretation,
// counterexample recording, bounded candidate refinement, regression
// comparison, candidate rejection, human-approved integration, persistent
// successful-solution registers.
//
// Integration point: extends existing native algorithm-synthesis and
// counterexample infrastructure. Evaluation occurs in isolated workspace.
//
// Copyright (c) 2026 RawrXD Project — All rights reserved.
// ============================================================================
#pragma once

#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <set>
#include <memory>
#include <mutex>
#include <chrono>
#include <cstdint>
#include <optional>
#include <functional>

namespace rawrxd::provider {

// ============================================================================
// Data structures
// ============================================================================

struct Requirement {
    std::string id;
    std::string description;
    std::string input_spec;
    std::string output_spec;
    std::vector<std::string> constraints;
    double priority = 1.0;
};

struct TestCase {
    std::string id;
    std::string input;
    std::string expected_output;
    bool passes = false;
    std::string failure_message;
    uint64_t execution_time_us = 0;
};

struct TestOracleResult {
    bool all_pass = false;
    uint64_t total_tests = 0;
    uint64_t passed_tests = 0;
    uint64_t failed_tests = 0;
    std::vector<TestCase> test_details;
    double coverage = 0.0;
};

struct CandidateImplementation {
    std::string id;
    std::string source_code;
    std::string language;
    uint64_t generation = 0;
    std::string compiler_diagnostic;
    bool compiles = false;
    TestOracleResult oracle_result;
    bool rejected = false;
    std::string rejection_reason;
    std::string counterexample;
    bool human_approved = false;
    std::chrono::steady_clock::time_point created_at;
};

struct RefinementRequest {
    std::string requirement_id;
    Requirement requirement;
    std::vector<TestCase> test_cases;
    size_t max_candidates = 10;
    size_t max_refinement_rounds = 5;
    bool require_human_approval = true;
};

struct RefinementResult {
    bool success = false;
    std::string accepted_implementation_id;
    std::string final_source_code;
    uint64_t candidates_generated = 0;
    uint64_t candidates_rejected = 0;
    uint64_t refinement_rounds = 0;
    TestOracleResult final_oracle_result;
    std::vector<CandidateImplementation> all_candidates;
    std::vector<std::string> counterexamples_recorded;
    bool human_approved = false;
};

struct RefinementStats {
    uint64_t total_refinements = 0;
    uint64_t successful_refinements = 0;
    uint64_t failed_refinements = 0;
    uint64_t total_candidates = 0;
    uint64_t total_rejections = 0;
    uint64_t human_approvals = 0;
    uint64_t counterexamples_recorded = 0;
    double avg_refinement_rounds = 0.0;
};

// ============================================================================
// TestGuidedRefinement — CP022 core class
// ============================================================================

class TestGuidedRefinement {
public:
    TestGuidedRefinement();
    ~TestGuidedRefinement();

    // Run the full refinement loop: generate candidates, test, refine, repeat.
    RefinementResult refine(const RefinementRequest& request);

    // Extract structured requirements from natural language description.
    Requirement extractRequirements(const std::string& description);

    // Generate a candidate implementation for the given requirement.
    CandidateImplementation generateCandidate(const Requirement& req,
                                              uint64_t generation);

    // Run independent test oracle against a candidate.
    TestOracleResult runOracle(const CandidateImplementation& candidate,
                               const std::vector<TestCase>& test_cases);

    // Interpret compiler diagnostics for a failed compilation.
    std::string interpretCompilerDiagnostic(const std::string& diagnostic);

    // Record a counterexample (input where candidate produces wrong output).
    void recordCounterexample(const std::string& candidate_id,
                              const TestCase& failing_test,
                              const std::string& actual_output);

    // Refine a candidate based on test failures.
    CandidateImplementation refineCandidate(const CandidateImplementation& candidate,
                                            const TestOracleResult& oracle_result);

    // Check for regressions compared to previous accepted solution.
    bool checkRegression(const CandidateImplementation& candidate,
                         const CandidateImplementation& previous) const;

    // Reject a candidate with reason.
    void rejectCandidate(const std::string& candidate_id,
                         const std::string& reason);

    // Approve a candidate for human integration.
    bool approveCandidate(const std::string& candidate_id);

    // Get statistics.
    RefinementStats getStats() const;

    // Get all recorded counterexamples.
    std::vector<std::string> getCounterexamples() const;

private:
    // Internal helpers
    std::string generateCandidateId();

    bool candidatePassesAllTests(const CandidateImplementation& candidate) const;

    // State
    mutable std::mutex m_mutex;

    std::unordered_map<std::string, CandidateImplementation> m_candidates;
    std::vector<std::string> m_counterexamples;
    std::unordered_map<std::string, std::string> m_rejected_candidates;

    RefinementStats m_stats;

    // Last accepted solution (for regression comparison)
    std::optional<CandidateImplementation> m_last_accepted;
};

// ============================================================================
// Inline helpers
// ============================================================================

inline std::string TestGuidedRefinement::generateCandidateId() {
    static uint64_t counter = 0;
    return "cand_" + std::to_string(++counter) + "_" +
           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
}

inline bool TestGuidedRefinement::candidatePassesAllTests(
    const CandidateImplementation& candidate) const {
    return candidate.oracle_result.all_pass &&
           candidate.oracle_result.passed_tests > 0;
}

} // namespace rawrxd::provider
