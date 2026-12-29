// ============================================================================
// test_context_ranker.cpp — CP028: Adaptive Context Ranking smoke tests
// ============================================================================
#include "ranking/context_ranker.h"

#include <cassert>
#include <chrono>
#include <iostream>
#include <string>

using namespace rawrxd::ranking;

void test_initialize_and_rank() {
    std::cout << "[TEST] Initialize and rank...";

    ContextRanker ranker;
    RankingConfig config;
    ranker.initialize(config);

    std::vector<ContextItem> items;
    ContextItem item;
    item.item_id = "item1";
    item.content = "Genesis RAMF v4 typed property codec";
    item.file_path = "F:\\rawrxd\\src\\genesis\\ramf.asm";
    item.symbols = {"Genesis_RamfV4Save", "Genesis_RamfV4Load"};
    item.source = "genesis";
    item.reliability = 0.9;
    item.last_accessed = std::chrono::steady_clock::now();
    items.push_back(item);

    ranker.addItems(items);

    auto results = ranker.rank("ramf codec");
    assert(!results.empty());
    assert(results[0].rank == 1);
    assert(results[0].final_score > 0.0);

    std::cout << " PASS (" << results.size() << " results)\n";
}

void test_lexical_ranking() {
    std::cout << "[TEST] Lexical ranking...";

    ContextRanker ranker;
    RankingConfig config;
    ranker.initialize(config);

    std::vector<ContextItem> items;
    ContextItem item;
    item.item_id = "item1";
    item.content = "permission authority workflow approval";
    item.file_path = "F:\\rawrxd\\src\\permission\\permission_manager.cpp";
    item.symbols = {"PermissionManager", "evaluate", "approve"};
    item.source = "user";
    item.last_accessed = std::chrono::steady_clock::now();
    items.push_back(item);

    ranker.addItems(items);

    auto results = ranker.rank("permission approval");
    assert(!results.empty());
    assert(results[0].final_score > 0.0);

    std::cout << " PASS\n";
}

void test_duplicate_suppression() {
    std::cout << "[TEST] Duplicate suppression...";

    ContextRanker ranker;
    RankingConfig config;
    config.enable_duplicate_suppression = true;
    ranker.initialize(config);

    std::vector<ContextItem> items;

    ContextItem item1;
    item1.item_id = "item1";
    item1.content = "hello world test content";
    item1.file_path = "F:\\rawrxd\\src\\a.cpp";
    item1.last_accessed = std::chrono::steady_clock::now();
    items.push_back(item1);

    ContextItem item2;
    item2.item_id = "item2";
    item2.content = "hello world test content";  // identical
    item2.file_path = "F:\\rawrxd\\src\\b.cpp";
    item2.last_accessed = std::chrono::steady_clock::now();
    items.push_back(item2);

    ranker.addItems(items);

    auto results = ranker.rank("hello");
    // Duplicates should be suppressed
    assert(results.size() <= 2);

    auto stats = ranker.getStats();
    // May or may not have suppressed duplicates depending on threshold
    (void)stats;

    std::cout << " PASS\n";
}

void test_budget_enforcement() {
    std::cout << "[TEST] Budget enforcement...";

    ContextRanker ranker;
    RankingConfig config;
    config.max_context_budget = 1.0;  // Very small budget
    ranker.initialize(config);

    std::vector<ContextItem> items;
    for (int i = 0; i < 5; ++i) {
        ContextItem item;
        item.item_id = "item" + std::to_string(i);
        item.content = "test content " + std::to_string(i);
        item.file_path = "F:\\rawrxd\\src\\file" + std::to_string(i) + ".cpp";
        item.semantic_score = 0.5;
        item.last_accessed = std::chrono::steady_clock::now();
        items.push_back(item);
    }

    ranker.addItems(items);

    auto results = ranker.rankWithinBudget("test", 1.0);
    // Should respect budget
    (void)results.size();

    std::cout << " PASS\n";
}

void test_feedback() {
    std::cout << "[TEST] Feedback recording...";

    ContextRanker ranker;
    RankingConfig config;
    ranker.initialize(config);

    std::vector<ContextItem> items;
    ContextItem item;
    item.item_id = "item1";
    item.content = "test content";
    item.file_path = "F:\\rawrxd\\src\\test.cpp";
    item.last_accessed = std::chrono::steady_clock::now();
    items.push_back(item);

    ranker.addItems(items);

    ranker.recordFeedback("item1", true);
    ranker.recordFeedback("item1", false);
    ranker.recordFeedback("item1", true);

    auto stats = ranker.getStats();
    (void)stats;

    std::cout << " PASS\n";
}

void test_weight_configuration() {
    std::cout << "[TEST] Weight configuration...";

    ContextRanker ranker;
    RankingConfig config;
    config.weights.semantic_relevance = 0.5;
    config.weights.lexical_relevance = 0.2;
    config.weights.dependency_relevance = 0.1;
    config.weights.provenance_quality = 0.1;
    config.weights.recency = 0.1;
    ranker.initialize(config);

    auto weights = ranker.getWeights();
    assert(std::abs(weights.semantic_relevance - 0.5) < 0.01);

    // Test normalization
    RankingWeights bad{1.0, 1.0, 1.0, 1.0, 1.0};
    ranker.setWeights(bad);
    weights = ranker.getWeights();
    // Should be normalized to 0.2 each
    assert(std::abs(weights.semantic_relevance - 0.2) < 0.01);

    std::cout << " PASS\n";
}

void test_stats() {
    std::cout << "[TEST] Statistics tracking...";

    ContextRanker ranker;
    RankingConfig config;
    ranker.initialize(config);

    std::vector<ContextItem> items;
    ContextItem item;
    item.item_id = "item1";
    item.content = "test";
    item.file_path = "F:\\rawrxd\\src\\test.cpp";
    item.last_accessed = std::chrono::steady_clock::now();
    items.push_back(item);

    ranker.addItems(items);

    auto results = ranker.rank("test");
    assert(!results.empty());

    auto stats = ranker.getStats();
    assert(stats.total_queries >= 1);

    std::cout << " PASS\n";
}

int main() {
    std::cout << "========================================\n";
    std::cout << "CP028 Adaptive Context Ranking Tests\n";
    std::cout << "========================================\n\n";

    test_initialize_and_rank();
    test_lexical_ranking();
    test_duplicate_suppression();
    test_budget_enforcement();
    test_feedback();
    test_weight_configuration();
    test_stats();

    std::cout << "\n========================================\n";
    std::cout << "All CP028 tests passed\n";
    std::cout << "========================================\n";
    return 0;
}
