// ============================================================================
// src/ranking/context_ranker.h — CP028: Adaptive Context Ranking
// ============================================================================
// Adaptive context ranking service shared by CP016, CP017, CP021 and CP023.
// Lexical relevance scoring, semantic relationship scoring, symbol dependency
// weighting, recency weighting, provenance reliability weighting, duplicate
// context suppression, configurable context budgets, query-specific ranking,
// and feedback-based ranking adjustment.
//
// Native C++17 implementation.
//
// Copyright (c) 2026 RawrXD Project — All rights reserved.
// ============================================================================
#pragma once

#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <set>
#include <memory>
#include <mutex>
#include <chrono>
#include <cstdint>
#include <optional>
#include <functional>
#include <cmath>

namespace rawrxd::ranking {

// ============================================================================
// Data structures
// ============================================================================

struct ContextItem {
    std::string item_id;
    std::string content;
    std::string file_path;
    int line = 0;
    std::vector<std::string> symbols;
    std::vector<std::string> dependencies;
    double semantic_score = 0.0;
    double lexical_score = 0.0;
    double dependency_score = 0.0;
    double provenance_score = 0.0;
    double recency_score = 0.0;
    std::chrono::steady_clock::time_point last_accessed;
    uint64_t access_count = 0;
    std::string source;  // "lsp", "genesis", "ramf", "user", etc.
    double reliability = 1.0;  // provenance reliability 0.0 .. 1.0
};

struct RankingWeights {
    double semantic_relevance = 0.35;
    double lexical_relevance = 0.20;
    double dependency_relevance = 0.20;
    double provenance_quality = 0.15;
    double recency = 0.10;

    // Validate that weights sum to 1.0
    bool isValid() const {
        double total = semantic_relevance + lexical_relevance +
                       dependency_relevance + provenance_quality + recency;
        return std::abs(total - 1.0) < 0.001;
    }

    void normalize() {
        double total = semantic_relevance + lexical_relevance +
                       dependency_relevance + provenance_quality + recency;
        if (total > 0.0) {
            semantic_relevance /= total;
            lexical_relevance /= total;
            dependency_relevance /= total;
            provenance_quality /= total;
            recency /= total;
        }
    }
};

struct RankedResult {
    ContextItem item;
    double final_score = 0.0;
    int rank = 0;
    std::vector<double> component_scores;  // per-weight component breakdown
    std::string reasoning;
};

struct RankingConfig {
    RankingWeights weights;
    double max_context_budget = 100.0;  // max total score
    size_t max_results = 50;
    bool enable_duplicate_suppression = true;
    double duplicate_threshold = 0.85;
    bool enable_recency_boost = true;
    std::chrono::steady_clock::duration recency_window =
        std::chrono::hours(24);
};

struct RankingStats {
    uint64_t total_queries = 0;
    uint64_t total_items_ranked = 0;
    uint64_t duplicates_suppressed = 0;
    double avg_ranking_time_us = 0.0;
    double p95_ranking_time_us = 0.0;
    std::map<std::string, uint64_t> query_source_counts;
    uint64_t budget_enforced = 0;
};

// ============================================================================
// ContextRanker — CP028 core class
// ============================================================================

class ContextRanker {
public:
    ContextRanker();
    ~ContextRanker();

    // Initialize with configuration.
    bool initialize(const RankingConfig& config);

    // Add items to the ranking corpus.
    void addItems(const std::vector<ContextItem>& items);

    // Remove items by file path.
    void removeItemsByFile(const std::string& file_path);

    // Rank items for a query.
    std::vector<RankedResult> rank(const std::string& query,
                                    const std::vector<std::string>& scope = {});

    // Rank items within a context budget.
    std::vector<RankedResult> rankWithinBudget(const std::string& query,
                                                double max_budget,
                                                const std::vector<std::string>& scope = {});

    // Record feedback on a ranked result (for adaptive weight adjustment).
    void recordFeedback(const std::string& item_id, bool relevant);

    // Update ranking weights.
    void setWeights(const RankingWeights& weights);
    RankingWeights getWeights() const { return m_config.weights; }

    // Update configuration.
    void setConfig(const RankingConfig& config);

    // Get statistics.
    RankingStats getStats() const;

    // Get all items (for debugging/inspection).
    std::vector<ContextItem> getAllItems() const;

private:
    // Internal scoring functions
    double computeLexicalScore(const std::string& query,
                                const ContextItem& item) const;

    double computeSemanticScore(const std::string& query,
                                 const ContextItem& item) const;

    double computeDependencyScore(const ContextItem& item) const;

    double computeProvenanceScore(const ContextItem& item) const;

    double computeRecencyScore(const ContextItem& item) const;

    // Duplicate suppression
    std::vector<RankedResult> suppressDuplicates(
        std::vector<RankedResult> results) const;

    // Budget enforcement
    std::vector<RankedResult> enforceBudget(
        std::vector<RankedResult> results,
        double max_budget) const;

    // Adaptive weight adjustment based on feedback
    void adjustWeightsFromFeedback();

    // State
    mutable std::mutex m_mutex;
    RankingConfig m_config;

    std::vector<ContextItem> m_items;
    std::unordered_map<std::string, size_t> m_item_index;  // item_id -> index

    // Feedback tracking: item_id -> (relevant_count, total_count)
    std::unordered_map<std::string, std::pair<uint64_t, uint64_t>> m_feedback;

    RankingStats m_stats;

    static constexpr double kMinScoreThreshold = 0.05;
};

// ============================================================================
// Inline helpers
// ============================================================================

} // namespace rawrxd::ranking
