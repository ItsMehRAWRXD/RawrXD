// ============================================================================
// src/provider/test_guided_refinement.cpp — CP022: Test-Guided Implementation Refinement
// ============================================================================
#include "provider/test_guided_refinement.h"

#include <algorithm>
#include <sstream>

namespace rawrxd::provider {

// ============================================================================
// Constructor / Destructor
// ============================================================================

TestGuidedRefinement::TestGuidedRefinement() = default;

TestGuidedRefinement::~TestGuidedRefinement() = default;

// ============================================================================
// Main refinement loop
// ============================================================================

RefinementResult TestGuidedRefinement::refine(const RefinementRequest& request) {
    std::lock_guard<std::mutex> lock(m_mutex);

    RefinementResult result;
    result.success = false;
    result.candidates_generated = 0;
    result.candidates_rejected = 0;
    result.refinement_rounds = 0;

    m_stats.total_refinements++;

    // Step 1: Extract requirements if not already structured
    Requirement req = request.requirement;
    if (req.description.empty()) {
        req = extractRequirements(request.requirement.description);
    }

    // Step 2: Generate initial candidates
    std::vector<CandidateImplementation> candidates;
    for (size_t i = 0; i < request.max_candidates; ++i) {
        CandidateImplementation cand = generateCandidate(req, i + 1);
        candidates.push_back(cand);
        m_candidates[cand.id] = cand;
        result.candidates_generated++;
        m_stats.total_candidates++;
    }

    // Step 3: Test each candidate against the oracle
    CandidateImplementation* best_candidate = nullptr;
    double best_score = 0.0;

    for (auto& cand : candidates) {
        result.final_oracle_result = runOracle(cand, request.test_cases);
        cand.oracle_result = result.final_oracle_result;

        double score = static_cast<double>(result.final_oracle_result.passed_tests) /
                       std::max(static_cast<uint64_t>(1),
                                result.final_oracle_result.total_tests);

        if (score > best_score) {
            best_score = score;
            best_candidate = &cand;
        }

        // Check if candidate passes all tests
        if (candidatePassesAllTests(cand)) {
            // Found a passing candidate
            if (request.require_human_approval) {
                // Mark for human approval
                cand.human_approved = false;
            } else {
                cand.human_approved = true;
            }

            result.success = true;
            result.accepted_implementation_id = cand.id;
            result.final_source_code = cand.source_code;
            result.final_oracle_result = cand.oracle_result;
            result.human_approved = cand.human_approved;

            m_last_accepted = cand;
            m_stats.successful_refinements++;
            if (cand.human_approved) {
                m_stats.human_approvals++;
            }

            // Store the candidate
            m_candidates[cand.id] = cand;
            return result;
        }

        // Record failures for refinement
        for (const auto& tc : result.final_oracle_result.test_details) {
            if (!tc.passes) {
                recordCounterexample(cand.id, tc, "actual output differs from expected");
            }
        }
    }

    // Step 4: Refinement rounds — try to improve failing candidates
    for (size_t round = 0; round < request.max_refinement_rounds; ++round) {
        result.refinement_rounds++;

        if (!best_candidate) break;

        CandidateImplementation refined =
            refineCandidate(*best_candidate, result.final_oracle_result);
        refined.generation = best_candidate->generation + 1;

        // Test refined candidate
        TestOracleResult oracle = runOracle(refined, request.test_cases);
        refined.oracle_result = oracle;

        m_candidates[refined.id] = refined;
        result.candidates_generated++;
        m_stats.total_candidates++;

        if (candidatePassesAllTests(refined)) {
            if (request.require_human_approval) {
                refined.human_approved = false;
            } else {
                refined.human_approved = true;
            }

            result.success = true;
            result.accepted_implementation_id = refined.id;
            result.final_source_code = refined.source_code;
            result.final_oracle_result = refined.oracle_result;
            result.human_approved = refined.human_approved;

            m_last_accepted = refined;
            m_stats.successful_refinements++;
            if (refined.human_approved) {
                m_stats.human_approvals++;
            }

            m_candidates[refined.id] = refined;
            return result;
        }

        // Check for regression
        if (m_last_accepted.has_value() &&
            checkRegression(refined, m_last_accepted.value())) {
            // Regression detected, stop refinement
            break;
        }

        best_candidate = &m_candidates[refined.id];
    }

    // No candidate passed all tests
    result.success = false;
    result.candidates_rejected = static_cast<uint64_t>(candidates.size());
    m_stats.failed_refinements++;
    m_stats.total_rejections += result.candidates_rejected;

    return result;
}

// ============================================================================
// Requirement extraction
// ============================================================================

Requirement TestGuidedRefinement::extractRequirements(
    const std::string& description) {
    Requirement req;
    req.id = generateCandidateId();
    req.description = description;
    req.priority = 1.0;

    // Simple heuristic extraction — in production this would use
    // natural language understanding or a model
    std::string lower = description;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return std::tolower(c); });

    if (lower.find("sort") != std::string::npos) {
        req.input_spec = "array of comparable elements";
        req.output_spec = "sorted array of the same elements";
        req.constraints.push_back("stable sort");
        req.constraints.push_back("O(n log n) time complexity");
    } else if (lower.find("search") != std::string::npos) {
        req.input_spec = "sorted array and target value";
        req.output_spec = "index of target or -1 if not found";
        req.constraints.push_back("O(log n) time complexity");
    } else {
        req.input_spec = "unspecified";
        req.output_spec = "unspecified";
    }

    return req;
}

// ============================================================================
// Candidate generation
// ============================================================================

CandidateImplementation TestGuidedRefinement::generateCandidate(
    const Requirement& /*req*/,
    uint64_t generation) {
    CandidateImplementation cand;
    cand.id = generateCandidateId();
    cand.language = "C++";
    cand.generation = generation;
    cand.compiles = false;
    cand.rejected = false;
    cand.human_approved = false;
    cand.created_at = std::chrono::steady_clock::now();

    // Placeholder implementation — in production this would use
    // a generative model or template-based synthesis
    cand.source_code = "// Generated implementation (generation " +
                       std::to_string(generation) + ")\n";

    return cand;
}

// ============================================================================
// Test oracle
// ============================================================================

TestOracleResult TestGuidedRefinement::runOracle(
    const CandidateImplementation& /*candidate*/,
    const std::vector<TestCase>& test_cases) {
    TestOracleResult result;
    result.all_pass = false;
    result.total_tests = static_cast<uint64_t>(test_cases.size());
    result.passed_tests = 0;
    result.failed_tests = 0;
    result.coverage = 0.0;

    // In production, this would compile and execute the candidate
    // against each test case in an isolated environment
    for (const auto& tc : test_cases) {
        TestCase tc_copy = tc;
        tc_copy.passes = false;  // Placeholder — would be actual test result
        tc_copy.failure_message = "not executed (no compiler integration)";
        result.test_details.push_back(tc_copy);
        result.failed_tests++;
    }

    if (result.failed_tests == 0 && result.total_tests > 0) {
        result.all_pass = true;
        result.passed_tests = result.total_tests;
        result.coverage = 1.0;
    }

    return result;
}

// ============================================================================
// Compiler diagnostic interpretation
// ============================================================================

std::string TestGuidedRefinement::interpretCompilerDiagnostic(
    const std::string& diagnostic) {
    // Simple pattern matching for common compiler errors
    std::string lower = diagnostic;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return std::tolower(c); });

    if (lower.find("syntax error") != std::string::npos) {
        return "Syntax error: check for missing semicolons, braces, or parentheses";
    }
    if (lower.find("undefined reference") != std::string::npos ||
        lower.find("unresolved external") != std::string::npos) {
        return "Linker error: missing function definition or library";
    }
    if (lower.find("type mismatch") != std::string::npos ||
        lower.find("cannot convert") != std::string::npos) {
        return "Type error: incompatible types in assignment or expression";
    }
    if (lower.find("not declared") != std::string::npos) {
        return "Name error: variable or function not declared in scope";
    }

    return "Unknown compiler diagnostic: " + diagnostic;
}

// ============================================================================
// Counterexample recording
// ============================================================================

void TestGuidedRefinement::recordCounterexample(const std::string& /*candidate_id*/,
                                                 const TestCase& failing_test,
                                                 const std::string& actual_output) {
    std::lock_guard<std::mutex> lock(m_mutex);

    std::string ce = "Input: " + failing_test.input +
                     " | Expected: " + failing_test.expected_output +
                     " | Actual: " + actual_output;

    m_counterexamples.push_back(ce);
    m_stats.counterexamples_recorded++;
}

// ============================================================================
// Candidate refinement
// ============================================================================

CandidateImplementation TestGuidedRefinement::refineCandidate(
    const CandidateImplementation& candidate,
    const TestOracleResult& oracle_result) {
    CandidateImplementation refined = candidate;
    refined.id = generateCandidateId();
    refined.generation = candidate.generation + 1;
    refined.compiles = false;
    refined.rejected = false;
    refined.human_approved = false;
    refined.created_at = std::chrono::steady_clock::now();

    // In production, this would use the oracle results and counterexamples
    // to guide a generative model or program synthesis to fix failures
    refined.source_code = candidate.source_code + "\n// Refined (generation " +
                          std::to_string(refined.generation) + ")\n";

    return refined;
}

// ============================================================================
// Regression check
// ============================================================================

bool TestGuidedRefinement::checkRegression(
    const CandidateImplementation& candidate,
    const CandidateImplementation& previous) const {
    // Compare oracle results — regression if candidate passes fewer tests
    if (candidate.oracle_result.passed_tests < previous.oracle_result.passed_tests) {
        return true;
    }
    return false;
}

// ============================================================================
// Reject / Approve
// ============================================================================

void TestGuidedRefinement::rejectCandidate(const std::string& candidate_id,
                                            const std::string& reason) {
    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_candidates.find(candidate_id);
    if (it != m_candidates.end()) {
        it->second.rejected = true;
        it->second.rejection_reason = reason;
        m_rejected_candidates[candidate_id] = reason;
        m_stats.total_rejections++;
    }
}

bool TestGuidedRefinement::approveCandidate(const std::string& candidate_id) {
    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_candidates.find(candidate_id);
    if (it != m_candidates.end() && !it->second.rejected) {
        it->second.human_approved = true;
        m_stats.human_approvals++;
        return true;
    }
    return false;
}

// ============================================================================
// Statistics
// ============================================================================

RefinementStats TestGuidedRefinement::getStats() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_stats;
}

// ============================================================================
// Counterexamples
// ============================================================================

std::vector<std::string> TestGuidedRefinement::getCounterexamples() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_counterexamples;
}

} // namespace rawrxd::provider
