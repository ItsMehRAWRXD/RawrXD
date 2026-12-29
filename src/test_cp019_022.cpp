// ============================================================================
// test_cp019_022.cpp — CP019-CP022 smoke tests
// ============================================================================
#include "lsp/lsp_client.h"
#include "refactor/semantic_refactor.h"
#include "memory/engineering_memory.h"
#include "provider/test_guided_refinement.h"

#include <cassert>
#include <chrono>
#include <iostream>
#include <string>

using namespace rawrxd::lsp;
using namespace rawrxd::refactor;
using namespace rawrxd::memory;
using namespace rawrxd::provider;

void test_cp019_lsp_client() {
    std::cout << "[TEST] CP019 LSP Client...";

    LSPClient client;
    assert(!client.is_connected());

    assert(client.connectStdio("clangd", {}));
    assert(client.is_connected());

    assert(client.initialize("file:///F:/rawrxd", "F:/rawrxd", "rawrxd", "1.0.0"));

    DocumentInfo doc;
    doc.uri = "file:///F:/rawrxd/src/test.cpp";
    doc.language_id = "cpp";
    doc.content = "int main() { return 0; }";
    doc.version = 1;

    assert(client.didOpen(doc.uri, doc.language_id, doc.content, doc.version));

    auto retrieved = client.getDocument(doc.uri);
    assert(retrieved.has_value());
    assert(retrieved->content == "int main() { return 0; }");

    assert(client.didChange(doc.uri, "int main() { return 1; }", 2));
    retrieved = client.getDocument(doc.uri);
    assert(retrieved->version == 2);
    assert(retrieved->dirty);

    assert(client.didSave(doc.uri));
    retrieved = client.getDocument(doc.uri);
    assert(!retrieved->dirty);

    assert(client.didClose(doc.uri));
    assert(!client.getDocument(doc.uri).has_value());

    client.shutdown();
    client.disconnect();
    assert(!client.is_connected());

    std::cout << " PASS\n";
}

void test_cp020_refactor() {
    std::cout << "[TEST] CP020 Semantic Refactoring...";

    SemanticRefactorEngine engine;

    // Set up symbol index
    std::unordered_map<std::string, std::vector<std::string>> index{
        {"foo", {"src/a.cpp", "src/b.cpp"}},
        {"bar", {"src/c.cpp"}}};
    engine.setSymbolIndex(index);

    // Set file contents
    std::unordered_map<std::string, std::string> contents{
        {"src/a.cpp", "int foo() { return 1; }"},
        {"src/b.cpp", "int foo() { return 2; }"}};
    engine.setFileContents(contents);

    // Test rename symbol
    RefactorRequest req;
    req.operation = RefactorOperation::RenameSymbol;
    req.symbol_name = "foo";
    req.new_name = "baz";
    req.affected_files = {"src/a.cpp", "src/b.cpp"};

    auto result = engine.refactor(req);
    assert(result.success);
    assert(result.operation == RefactorOperation::RenameSymbol);
    assert(result.references_updated.size() == 2);
    assert(result.confidence > 0.0);

    // Test invalid rename (empty names)
    RefactorRequest bad_req;
    bad_req.operation = RefactorOperation::RenameSymbol;
    bad_req.symbol_name = "";
    bad_req.new_name = "baz";

    auto bad_result = engine.refactor(bad_req);
    assert(!bad_result.success);

    auto stats = engine.getStats();
    assert(stats.total_requests >= 2);
    assert(stats.successful >= 1);
    assert(stats.rejected >= 1);

    std::cout << " PASS\n";
}

void test_cp021_memory() {
    std::cout << "[TEST] CP021 Engineering Memory...";

    EngineeringMemory mem;

    // Add objectives
    std::string obj_id = mem.addObjective("Implement feature X",
                                           "Build the X feature",
                                           "");
    assert(!obj_id.empty());

    auto obj = mem.getObjective(obj_id);
    assert(obj.has_value());
    assert(obj->title == "Implement feature X");
    assert(obj->status == ObjectiveStatus::Pending);

    // Update status
    assert(mem.updateObjectiveStatus(obj_id, ObjectiveStatus::InProgress, 0.5));
    obj = mem.getObjective(obj_id);
    assert(obj->status == ObjectiveStatus::InProgress);
    assert(obj->progress == 0.5);

    assert(mem.updateObjectiveStatus(obj_id, ObjectiveStatus::Completed, 1.0));
    obj = mem.getObjective(obj_id);
    assert(obj->status == ObjectiveStatus::Completed);

    // Add evidence
    std::string ev_id = mem.addEvidence(obj_id, "test_task",
                                         "Test evidence for feature X",
                                         true, "unit_test");
    assert(!ev_id.empty());

    mem.markEvidenceVerified(ev_id, "integration_test");
    mem.addEvidenceArtifact(ev_id, "src/test_x.cpp");

    auto freshness = mem.validateEvidenceFreshness(ev_id);
    assert(freshness == EvidenceFreshness::Fresh);

    auto evidence = mem.getEvidenceForObjective(obj_id);
    assert(evidence.size() == 1);

    // Add unresolved requirement
    std::string req_id = mem.addUnresolvedRequirement(obj_id,
                                                      "Need API key",
                                                      "External service not available",
                                                      3);
    assert(!req_id.empty());

    auto unresolved = mem.getUnresolvedRequirements(obj_id);
    assert(unresolved.size() == 1);

    assert(mem.resolveRequirement(req_id));
    unresolved = mem.getUnresolvedRequirements(obj_id);
    assert(unresolved.empty());

    // Add architectural decision
    std::string dec_id = mem.addArchitecturalDecision("Use MASM",
                                                       "Native assembly for performance",
                                                       "Zero CRT dependency",
                                                       "Use MASM x64");
    assert(!dec_id.empty());

    auto decisions = mem.getDecisions();
    assert(decisions.size() == 1);

    // Add constraint
    std::string con_id = mem.addConstraint("No force-push",
                                            "Git policy");
    assert(!con_id.empty());

    auto constraints = mem.getActiveConstraints();
    assert(constraints.size() == 1);

    // Record failure
    std::string fail_id = mem.recordFailure("build_task",
                                             "Compilation failed",
                                             "error: undefined reference");
    assert(!fail_id.empty());

    auto failures = mem.getFailures(true);
    assert(failures.size() == 1);

    assert(mem.resolveFailure(fail_id, "Fixed missing library"));
    failures = mem.getFailures(true);
    assert(failures.empty());

    // Duplicate work detection
    mem.addEvidence(obj_id, "sort_task", "Sort implementation", true, "test");
    assert(mem.isDuplicateWork("sort_task", ""));

    // Resume summary
    auto summary = mem.getResumeSummary();
    assert(!summary.active_objectives.empty());

    auto stats = mem.getStats();
    assert(stats.total_objectives >= 1);
    assert(stats.completed_objectives >= 1);
    assert(stats.total_evidence >= 1);
    assert(stats.architectural_decisions >= 1);
    assert(stats.active_constraints >= 1);

    std::cout << " PASS\n";
}

void test_cp022_refinement() {
    std::cout << "[TEST] CP022 Test-Guided Refinement...";

    TestGuidedRefinement refiner;

    // Extract requirements
    Requirement req = refiner.extractRequirements("sort an array of integers");
    assert(!req.description.empty());
    assert(!req.input_spec.empty());
    assert(!req.output_spec.empty());

    // Generate candidate
    CandidateImplementation cand = refiner.generateCandidate(req, 1);
    assert(!cand.id.empty());
    assert(cand.generation == 1);

    // Run oracle
    std::vector<TestCase> tests;
    TestCase tc;
    tc.id = "test1";
    tc.input = "[3,1,2]";
    tc.expected_output = "[1,2,3]";
    tests.push_back(tc);

    auto oracle = refiner.runOracle(cand, tests);
    assert(oracle.total_tests == 1);

    // Record counterexample
    refiner.recordCounterexample(cand.id, tc, "[3,2,1]");
    auto ce = refiner.getCounterexamples();
    assert(ce.size() == 1);

    // Reject candidate
    refiner.rejectCandidate(cand.id, "Fails test case");
    auto stats = refiner.getStats();
    assert(stats.total_rejections >= 1);

    // Full refinement request
    RefinementRequest rreq;
    rreq.requirement_id = "req1";
    rreq.requirement = req;
    rreq.test_cases = tests;
    rreq.max_candidates = 3;
    rreq.max_refinement_rounds = 2;
    rreq.require_human_approval = false;

    auto rresult = refiner.refine(rreq);
    assert(rresult.candidates_generated > 0);

    stats = refiner.getStats();
    assert(stats.total_refinements >= 1);

    std::cout << " PASS\n";
}

int main() {
    std::cout << "========================================\n";
    std::cout << "CP019-CP022 Smoke Tests\n";
    std::cout << "========================================\n\n";

    test_cp019_lsp_client();
    test_cp020_refactor();
    test_cp021_memory();
    test_cp022_refinement();

    std::cout << "\n========================================\n";
    std::cout << "All CP019-CP022 tests passed\n";
    std::cout << "========================================\n";
    return 0;
}
