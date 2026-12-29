// ============================================================================
// test_repository.cpp — CP023: Repository-Scale Context Intelligence smoke tests
// ============================================================================
#include "repository/repository_index.h"

#include <cassert>
#include <chrono>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>

using namespace rawrxd::repository;

void test_initialize_and_index() {
    std::cout << "[TEST] Initialize and index...";

    RepositoryIndex idx;
    assert(idx.initialize("F:\\rawrxd\\src"));

    uint64_t count = idx.indexRepository();
    assert(count > 0);

    auto stats = idx.getStats();
    assert(stats.total_files > 0);

    std::cout << " PASS (" << count << " files)\n";
}

void test_file_summary() {
    std::cout << "[TEST] File summary...";

    RepositoryIndex idx;
    idx.initialize("F:\\rawrxd\\src");
    idx.indexRepository();

    // Try to get a summary for a known file
    auto summary = idx.getFileSummary("F:\\rawrxd\\src\\lsp\\RawrXD_LSPServer.cpp");
    if (summary.has_value()) {
        assert(!summary->file_path.empty());
        assert(!summary->content_hash.empty());
        assert(summary->size_bytes > 0);
    }

    std::cout << " PASS\n";
}

void test_incremental_update() {
    std::cout << "[TEST] Incremental update...";

    RepositoryIndex idx;
    idx.initialize("F:\\rawrxd\\src");
    idx.indexRepository();

    auto stats_before = idx.getStats();
    uint64_t updated = idx.incrementalUpdate();

    auto stats_after = idx.getStats();
    assert(stats_after.incremental_updates >= stats_before.incremental_updates);

    std::cout << " PASS (" << updated << " updated)\n";
}

void test_retrieve_by_symbol() {
    std::cout << "[TEST] Retrieve by symbol...";

    RepositoryIndex idx;
    idx.initialize("F:\\rawrxd\\src");
    idx.indexRepository();

    auto results = idx.retrieveBySymbol("Genesis", 5);
    // May or may not find results depending on indexed content
    // Just verify it doesn't crash
    (void)results.size();

    std::cout << " PASS\n";
}

void test_retrieve_by_query() {
    std::cout << "[TEST] Retrieve by query...";

    RepositoryIndex idx;
    idx.initialize("F:\\rawrxd\\src");
    idx.indexRepository();

    auto results = idx.retrieveByQuery("lsp", {}, 10);
    // Verify no crash
    (void)results.size();

    std::cout << " PASS (" << results.size() << " results)\n";
}

void test_retrieve_within_budget() {
    std::cout << "[TEST] Retrieve within budget...";

    RepositoryIndex idx;
    idx.initialize("F:\\rawrxd\\src");
    idx.indexRepository();

    auto results = idx.retrieveWithinBudget("genesis", 10.0, 5);
    (void)results.size();

    std::cout << " PASS\n";
}

void test_provenance() {
    std::cout << "[TEST] Provenance recording...";

    RepositoryIndex idx;
    idx.initialize("F:\\rawrxd\\src");

    ProvenanceRecord prov;
    prov.artifact_id = "artifact1";
    prov.source_path = "F:\\rawrxd\\src/test.cpp";
    prov.content_hash = "abc123";
    prov.created_at = std::chrono::steady_clock::now();
    prov.generator = "genesis";
    prov.generation = 1;

    idx.recordProvenance(prov);

    auto retrieved = idx.getProvenance("artifact1");
    assert(retrieved.has_value());
    assert(retrieved->generator == "genesis");

    std::cout << " PASS\n";
}

void test_dependencies() {
    std::cout << "[TEST] Dependencies...";

    RepositoryIndex idx;
    idx.initialize("F:\\rawrxd\\src");

    DependencyEdge edge;
    edge.source_file = "F:\\rawrxd\\src/a.cpp";
    edge.target_file = "F:\\rawrxd\\src/b.cpp";
    edge.symbol_name = "foo";
    edge.weight = 0.8;

    idx.addDependency(edge);

    auto deps = idx.getDependenciesForFile("F:\\rawrxd\\src/a.cpp");
    assert(deps.size() == 1);
    assert(deps[0].symbol_name == "foo");

    std::cout << " PASS\n";
}

void test_stats() {
    std::cout << "[TEST] Statistics...";

    RepositoryIndex idx;
    idx.initialize("F:\\rawrxd\\src");
    idx.indexRepository();

    auto stats = idx.getStats();
    assert(stats.total_files > 0);
    assert(stats.last_index_duration_ms >= 0.0);

    std::cout << " PASS\n";
}

int main() {
    std::cout << "========================================\n";
    std::cout << "CP023 Repository-Scale Context Intelligence Tests\n";
    std::cout << "========================================\n\n";

    test_initialize_and_index();
    test_file_summary();
    test_incremental_update();
    test_retrieve_by_symbol();
    test_retrieve_by_query();
    test_retrieve_within_budget();
    test_provenance();
    test_dependencies();
    test_stats();

    std::cout << "\n========================================\n";
    std::cout << "All CP023 tests passed\n";
    std::cout << "========================================\n";
    return 0;
}
