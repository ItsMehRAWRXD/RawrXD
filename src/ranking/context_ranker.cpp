// ============================================================================
// src/ranking/context_ranker.cpp — CP028: Adaptive Context Ranking
// ============================================================================
#include "ranking/context_ranker.h"

#include <algorithm>
#include <cctype>
#include <sstream>

namespace rawrxd::ranking {

// ============================================================================
// Constructor / Destructor
// ============================================================================

ContextRanker::ContextRanker() = default;

ContextRanker::~ContextRanker() = default;

// ============================================================================
// Initialization
// ============================================================================

bool ContextRanker::initialize(const RankingConfig& config) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (!config.weights.isValid()) {
        config.weights.normalize();
    }
    m_config = config;
    m_stats = RankingStats{};

    return true;
}

void ContextRanker::setConfig(const RankingConfig& config) {
    std::lock_guard<std::mutex> lock(m_mutex);

    RankingConfig new_config = config;
    if (!new_config.weights.isValid()) {
        new_config.weights.normalize();
    }
    m_config = new_config;
}

// ============================================================================
// Item management
// ============================================================================

void ContextRanker::addItems(const std::vector<ContextItem>& items) {
    std::lock_guard<std::mutex> lock(m_mutex);

    for (const auto& item : items) {
        m_item_index[item.item_id] = m_items.size();
        m_items.push_back(item);
    }

    m_stats.total_items_ranked += items.size();
}

void ContextRanker::removeItemsByFile(const std::string& file_path) {
    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_items.begin();
    while (it != m_items.end()) {
        if (it->file_path == file_path) {
            m_item_index.erase(it->item_id);
            it = m_items.erase(it);
        } else {
            ++it;
        }
    }
}

// ============================================================================
// Ranking
// ============================================================================

std::vector<RankedResult> ContextRanker::rank(
    const std::string& query,
    const std::vector<std::string>& /*scope*/) {
    std::lock_guard<std::mutex> lock(m_mutex);

    auto start = std::chrono::steady_clock::now();

    m_stats.total_queries++;

    std::string lower_query = query;
    std::transform(lower_query.begin(), lower_query.end(), lower_query.begin(),
                   [](unsigned char c) { return std::tolower(c); });

    std::vector<RankedResult> results;

    for (const auto& item : m_items) {
        RankedResult rr;
        rr.item = item;

        // Compute component scores
        double lexical = computeLexicalScore(lower_query, item);
        double semantic = computeSemanticScore(lower_query, item);
        double dependency = computeDependencyScore(item);
        double provenance = computeProvenanceScore(item);
        double recency = computeRecencyScore(item);

        rr.component_scores = {lexical, semantic, dependency, provenance, recency};

        // Weighted final score
        rr.final_score =
            lexical * m_config.weights.lexical_relevance +
            semantic * m_config.weights.semantic_relevance +
            dependency * m_config.weights.dependency_relevance +
            provenance * m_config.weights.provenance_quality +
            recency * m_config.weights.recency;

        if (rr.final_score < kMinScoreThreshold) {
            continue;
        }

        // Build reasoning
        std::ostringstream reasoning;
        reasoning << "lexical=" << lexical << ", semantic=" << semantic
                  << ", dependency=" << dependency
                  << ", provenance=" << provenance
                  << ", recency=" << recency;
        rr.reasoning = reasoning.str();

        results.push_back(std::move(rr));
    }

    // Sort by final score descending
    std::sort(results.begin(), results.end(),
              [](const RankedResult& a, const RankedResult& b) {
                  return a.final_score > b.final_score;
              });

    // Assign ranks
    for (size_t i = 0; i < results.size(); ++i) {
        results[i].rank = static_cast<int>(i + 1);
    }

    // Cap results
    if (results.size() > m_config.max_results) {
        results.resize(m_config.max_results);
    }

    // Duplicate suppression
    if (m_config.enable_duplicate_suppression) {
        results = suppressDuplicates(std::move(results));
    }

    // Update stats
    auto end = std::chrono::steady_clock::now();
    double us = std::chrono::duration<double, std::micro>(end - start).count();
    m_stats.avg_ranking_time_us =
        (m_stats.avg_ranking_time_us * 0.9) + (us * 0.1);
    m_stats.p95_ranking_time_us =
        (m_stats.p95_ranking_time_us * 0.95) + (us * 0.05);

    return results;
}

std::vector<RankedResult> ContextRanker::rankWithinBudget(
    const std::string& query,
    double max_budget,
    const std::vector<std::string>& scope) {
    std::lock_guard<std::mutex> lock(m_mutex);

    auto results = rank(query, scope);
    results = enforceBudget(std::move(results), max_budget);

    m_stats.budget_enforced++;

    return results;
}

// ============================================================================
// Feedback (adaptive weight adjustment)
// ============================================================================

void ContextRanker::recordFeedback(const std::string& item_id,
                                    bool relevant) {
    std::lock_guard<std::mutex> lock(m_mutex);

    auto& fb = m_feedback[item_id];
    fb.second++;  // total
    if (relevant) {
        fb.first++;  // relevant
    }

    // Periodically adjust weights based on feedback
    if (fb.second % 10 == 0) {
        adjustWeightsFromFeedback();
    }
}

void ContextRanker::setWeights(const RankingWeights& weights) {
    std::lock_guard<std::mutex> lock(m_mutex);

    RankingWeights new_weights = weights;
    if (!new_weights.isValid()) {
        new_weights.normalize();
    }
    m_config.weights = new_weights;
}

// ============================================================================
// Statistics
// ============================================================================

RankingStats ContextRanker::getStats() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_stats;
}

// ============================================================================
// Item access
// ============================================================================

std::vector<ContextItem> ContextRanker::getAllItems() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_items;
}

// ============================================================================
// Internal scoring functions
// ============================================================================

double ContextRanker::computeLexicalScore(
    const std::string& query,
    const ContextItem& item) const {
    std::string lower_content = item.content;
    std::transform(lower_content.begin(), lower_content.end(),
                   lower_content.begin(),
                   [](unsigned char c) { return std::tolower(c); });

    double score = 0.0;
    std::istringstream iss(query);
    std::string term;
    int matched_terms = 0;
    int total_terms = 0;

    while (iss >> term) {
        total_terms++;
        if (lower_content.find(term) != std::string::npos) {
            matched_terms++;
        }
        // Also check symbols
        for (const auto& sym : item.symbols) {
            std::string lower_sym = sym;
            std::transform(lower_sym.begin(), lower_sym.end(), lower_sym.begin(),
                           [](unsigned char c) { return std::tolower(c); });
            if (lower_sym.find(term) != std::string::npos) {
                matched_terms++;
                break;
            }
        }
    }

    if (total_terms > 0) {
        score = static_cast<double>(matched_terms) / total_terms;
    }

    return std::min(score, 1.0);
}

double ContextRanker::computeSemanticScore(
    const std::string& query,
    const ContextItem& item) const {
    // Semantic scoring: overlap between query terms and item symbols/dependencies
    double score = 0.0;
    int matched = 0;

    std::istringstream iss(query);
    std::string term;
    while (iss >> term) {
        for (const auto& sym : item.symbols) {
            std::string lower_sym = sym;
            std::transform(lower_sym.begin(), lower_sym.end(), lower_sym.begin(),
                           [](unsigned char c) { return std::tolower(c); });
            if (lower_sym.find(term) != std::string::npos) {
                matched++;
                break;
            }
        }
        for (const auto& dep : item.dependencies) {
            std::string lower_dep = dep;
            std::transform(lower_dep.begin(), lower_dep.end(), lower_dep.begin(),
                           [](unsigned char c) { return std::tolower(c); });
            if (lower_dep.find(term) != std::string::npos) {
                matched++;
                break;
            }
        }
    }

    // Base semantic score from item's pre-computed semantic_score
    score = item.semantic_score;
    if (matched > 0) {
        score = std::min(score + (matched * 0.1), 1.0);
    }

    return score;
}

double ContextRanker::computeDependencyScore(
    const ContextItem& item) const {
    // Dependency score: more dependencies = higher connectivity = higher score
    double score = 0.0;
    if (!item.dependencies.empty()) {
        score = std::min(static_cast<double>(item.dependencies.size()) / 10.0,
                         1.0);
    }
    return score;
}

double ContextRanker::computeProvenanceScore(
    const ContextItem& item) const {
    // Provenance score: based on source reliability
    double score = item.reliability * item.provenance_score;

    // Source-specific adjustments
    if (item.source == "genesis") {
        score = std::min(score * 1.1, 1.0);
    } else if (item.source == "ramf") {
        score = std::min(score * 1.05, 1.0);
    } else if (item.source == "user") {
        score = std::min(score * 0.9, 1.0);
    }

    return score;
}

double ContextRanker::computeRecencyScore(
    const ContextItem& item) const {
    if (!m_config.enable_recency_boost) {
        return 0.5;  // Neutral
    }

    auto now = std::chrono::steady_clock::now();
    auto age = now - item.last_accessed;

    // More recent = higher score
    if (age < m_config.recency_window) {
        double age_seconds =
            std::chrono::duration<double>(age).count();
        double window_seconds =
            std::chrono::duration<double>(m_config.recency_window).count();
        return 1.0 - (age_seconds / window_seconds);
    }

    return 0.0;  // Outside recency window
}

// ============================================================================
// Duplicate suppression
// ============================================================================

std::vector<RankedResult> ContextRanker::suppressDuplicates(
    std::vector<RankedResult> results) const {
    std::vector<RankedResult> unique;
    std::unordered_set<std::string> seen_contents;

    for (const auto& r : results) {
        // Use content hash + file path as duplicate key
        std::string key = r.item.file_path + ":" +
                          std::to_string(r.item.line);

        // Simple content similarity check
        bool is_duplicate = false;
        for (const auto& existing_key : seen_contents) {
            // Compare content similarity (simple length-based)
            if (r.item.content.size() > 0 &&
                existing_key.size() > 0) {
                double similarity = 0.0;
                size_t min_len = std::min(r.item.content.size(),
                                          existing_key.size());
                size_t matches = 0;
                for (size_t i = 0; i < min_len; ++i) {
                    if (r.item.content[i] == existing_key[i]) {
                        matches++;
                    }
                }
                similarity = static_cast<double>(matches) / min_len;
                if (similarity > m_config.duplicate_threshold) {
                    is_duplicate = true;
                    break;
                }
            }
        }

        if (!is_duplicate) {
            unique.push_back(r);
            seen_contents.insert(key);
        } else {
            m_stats.duplicates_suppressed++;
        }
    }

    // Re-rank after suppression
    for (size_t i = 0; i < unique.size(); ++i) {
        unique[i].rank = static_cast<int>(i + 1);
    }

    return unique;
}

// ============================================================================
// Budget enforcement
// ============================================================================

std::vector<RankedResult> ContextRanker::enforceBudget(
    std::vector<RankedResult> results,
    double max_budget) const {
    std::vector<RankedResult> within_budget;
    double running_total = 0.0;

    for (const auto& r : results) {
        if (running_total + r.final_score > max_budget) {
            break;
        }
        running_total += r.final_score;
        within_budget.push_back(r);
    }

    // Re-rank
    for (size_t i = 0; i < within_budget.size(); ++i) {
        within_budget[i].rank = static_cast<int>(i + 1);
    }

    return within_budget;
}

// ============================================================================
// Adaptive weight adjustment
// ============================================================================

void ContextRanker::adjustWeightsFromFeedback() {
    // Simple feedback-based adjustment: if semantic results are consistently
    // marked relevant, increase semantic weight slightly
    double total_relevant = 0;
    double total_feedback = 0;

    for (const auto& [_, fb] : m_feedback) {
        total_relevant += static_cast<double>(fb.first);
        total_feedback += static_cast<double>(fb.second);
    }

    if (total_feedback < 10) return;  // Not enough feedback

    double relevance_ratio = total_relevant / total_feedback;

    // Gentle adjustment toward what users find relevant
    if (relevance_ratio > 0.7) {
        // Users find results relevant — slight boost to semantic
        m_config.weights.semantic_relevance *= 1.02;
        m_config.weights.normalize();
    } else if (relevance_ratio < 0.3) {
        // Users find results not relevant — reduce semantic, boost lexical
        m_config.weights.semantic_relevance *= 0.98;
        m_config.weights.lexical_relevance *= 1.02;
        m_config.weights.normalize();
    }
}

} // namespace rawrxd::ranking
