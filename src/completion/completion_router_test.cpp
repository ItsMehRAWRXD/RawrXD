// ============================================================================
// src/completion/completion_router_test.cpp — CP017: Semantic Completion Tests
// ============================================================================
// Updated to match the current CompletionRouter implementation.
// ============================================================================
#include "completion/completion_router.h"

#include <cassert>
#include <chrono>
#include <iostream>
#include <string>

using namespace rawrxd::completion;

void test_initialization() {
    std::cout << "[TEST] CompletionRouter initialization...";

    CompletionRouter router;
    assert(!router.is_initialized());

    // Initialize without backends should fail (no trie)
    // Note: our implementation allows init with nullptr trie but sets
    // m_initialized = (trie_backend != nullptr)
    bool ok = router.initialize(nullptr, nullptr);
    assert(!ok || !router.is_initialized());

    std::cout << " PASS\n";
}

void test_trie_only_mode() {
    std::cout << "[TEST] Trie-only mode...";

    CompletionRouter router;
    router.initialize(nullptr, nullptr);
    router.set_mode(CompletionRouter::Mode::TRIE_ONLY);

    EditorContext ctx;
    ctx.file_path = "test.cpp";
    ctx.line_number = 10;
    ctx.column = 5;

    auto results = router.get_suggestions(ctx, "if", 5);
    assert(!results.empty());
    for (const auto& r : results) {
        assert(r.source == CompletionSuggestion::Source::TRIE_PREFIX);
    }

    std::cout << " PASS (" << results.size() << " results)\n";
}

void test_hybrid_mode() {
    std::cout << "[TEST] Hybrid mode...";

    CompletionRouter router;
    router.initialize(nullptr, nullptr);
    router.set_mode(CompletionRouter::Mode::HYBRID_FUSION);

    EditorContext ctx;
    ctx.file_path = "test.cpp";

    auto results = router.get_suggestions(ctx, "Gen", 5);
    assert(!results.empty());

    std::cout << " PASS (" << results.size() << " results)\n";
}

void test_weight_configuration() {
    std::cout << "[TEST] Weight configuration...";

    CompletionRouter router;
    router.initialize(nullptr, nullptr);

    CompletionRouter::FusionWeights weights{0.3f, 0.7f, 0.0f};
    router.set_weights(weights);

    auto retrieved = router.get_weights();
    assert(std::abs(retrieved.trie_weight - 0.3f) < 0.01f);
    assert(std::abs(retrieved.semantic_weight - 0.7f) < 0.01f);

    // Test normalization
    CompletionRouter::FusionWeights bad{1.0f, 1.0f, 1.0f};
    router.set_weights(bad);
    retrieved = router.get_weights();
    assert(std::abs(retrieved.trie_weight - 0.333f) < 0.01f);

    std::cout << " PASS\n";
}

void test_latency_budget() {
    std::cout << "[TEST] Latency budget enforcement...";

    CompletionRouter router;
    router.initialize(nullptr, nullptr);

    EditorContext ctx;
    ctx.file_path = "test.cpp";

    auto start = std::chrono::steady_clock::now();
    auto results = router.get_suggestions_with_budget(ctx, "test", 100000, 5);
    auto end = std::chrono::steady_clock::now();

    auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        end - start).count();

    assert(elapsed_ms < 100);
    std::cout << " PASS (" << elapsed_ms << "ms)\n";
}

void test_statistics() {
    std::cout << "[TEST] Statistics tracking...";

    CompletionRouter router;
    router.initialize(nullptr, nullptr);

    router.reset_stats();

    EditorContext ctx;
    ctx.file_path = "test.cpp";

    for (int i = 0; i < 5; ++i) {
        router.get_suggestions(ctx, "query_" + std::to_string(i), 5);
    }

    auto stats = router.getStats();
    assert(stats.total_requests == 5);

    std::cout << " PASS (" << stats.total_requests << " requests)\n";
}

void test_duplicate_suppression() {
    std::cout << "[TEST] Duplicate suppression...";

    CompletionRouter router;
    router.initialize(nullptr, nullptr);
    router.set_mode(CompletionRouter::Mode::TRIE_ONLY);

    EditorContext ctx;
    ctx.file_path = "test.cpp";

    auto results = router.get_suggestions(ctx, "if", 20);
    // All labels should be unique
    std::vector<std::string> labels;
    for (const auto& r : results) {
        labels.push_back(r.label);
    }
    std::sort(labels.begin(), labels.end());
    assert(std::adjacent_find(labels.begin(), labels.end()) == labels.end());

    std::cout << " PASS (" << results.size() << " unique results)\n";
}

void test_record_selection() {
    std::cout << "[TEST] Record selection...";

    CompletionRouter router;
    router.initialize(nullptr, nullptr);

    router.recordSelection("if", true);
    router.recordSelection("if", false);
    router.recordSelection("else", true);

    // Should not crash; stats updated internally
    auto stats = router.getStats();
    (void)stats;

    std::cout << " PASS\n";
}

void test_acquire_conventions() {
    std::cout << "[TEST] Acquire conventions...";

    CompletionRouter router;
    router.initialize(nullptr, nullptr);

    router.acquireConventions("src/test.cpp",
                              "    int x = 0;\n    int y = 1;\n");
    router.acquireConventions("src/test2.cpp",
                              "\tint x = 0;\n\tint y = 1;\n");

    // Should not crash
    auto stats = router.getStats();
    (void)stats;

    std::cout << " PASS\n";
}

int main() {
    std::cout << "========================================\n";
    std::cout << "CP017 Semantic Completion Intelligence Tests\n";
    std::cout << "========================================\n\n";

    test_initialization();
    test_trie_only_mode();
    test_hybrid_mode();
    test_weight_configuration();
    test_latency_budget();
    test_statistics();
    test_duplicate_suppression();
    test_record_selection();
    test_acquire_conventions();

    std::cout << "\n========================================\n";
    std::cout << "All CP017 tests passed\n";
    std::cout << "========================================\n";
    return 0;
}
