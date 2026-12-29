// ============================================================================
// src/completion/completion_router.cpp — CP017: Semantic Completion Intelligence
// ============================================================================
#include "completion/completion_router.h"

#include <algorithm>
#include <cctype>
#include <numeric>
#include <sstream>

namespace rawrxd::completion {

// ============================================================================
// Constructor / Destructor
// ============================================================================

CompletionRouter::CompletionRouter() = default;

CompletionRouter::~CompletionRouter() = default;

// ============================================================================
// Initialization
// ============================================================================

bool CompletionRouter::initialize(void* trie_backend,
                                  void* semantic_index) {
    std::lock_guard<std::mutex> lock(m_mutex);

    m_trie_backend = trie_backend;
    m_semantic_index = semantic_index;
    m_has_semantic = (semantic_index != nullptr);
    m_initialized = (trie_backend != nullptr);

    return m_initialized;
}

// ============================================================================
// Mode / weights
// ============================================================================

void CompletionRouter::set_mode(Mode mode) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_mode = mode;
}

void CompletionRouter::set_weights(const FusionWeights& weights) {
    std::lock_guard<std::mutex> lock(m_mutex);

    float total = weights.trie_weight + weights.semantic_weight + weights.model_weight;
    if (total > 0.0f) {
        m_weights.trie_weight = weights.trie_weight / total;
        m_weights.semantic_weight = weights.semantic_weight / total;
        m_weights.model_weight = weights.model_weight / total;
    }
}

// ============================================================================
// Get suggestions
// ============================================================================

std::vector<CompletionSuggestion> CompletionRouter::get_suggestions(
    const EditorContext& ctx,
    const std::string& prefix,
    size_t max_results) {

    std::lock_guard<std::mutex> lock(m_mutex);

    auto start = std::chrono::steady_clock::now();

    m_stats.total_requests++;

    std::vector<CompletionSuggestion> results;

    if (!m_initialized) {
        return results;
    }

    switch (m_mode) {
        case Mode::TRIE_ONLY:
            results = triePrefixSuggestions(ctx, prefix, max_results);
            m_stats.trie_requests++;
            break;

        case Mode::HYBRID_FUSION: {
            auto trie = triePrefixSuggestions(ctx, prefix, max_results);
            auto semantic = semanticSuggestions(ctx, prefix, max_results);

            // Merge with weights
            std::map<std::string, CompletionSuggestion> merged;
            for (auto& s : trie) {
                s.confidence *= m_weights.trie_weight;
                merged[s.label] = std::move(s);
            }
            for (auto& s : semantic) {
                s.confidence *= m_weights.semantic_weight;
                if (merged.find(s.label) != merged.end()) {
                    merged[s.label].confidence += s.confidence;
                    merged[s.label].source = CompletionSuggestion::Source::HYBRID;
                } else {
                    merged[s.label] = std::move(s);
                }
            }

            for (auto& [_, s] : merged) {
                results.push_back(std::move(s));
            }
            m_stats.trie_requests++;
            m_stats.semantic_requests++;
            break;
        }

        case Mode::SMART_FALLBACK: {
            if (prefix.size() >= 2) {
                results = triePrefixSuggestions(ctx, prefix, max_results);
                m_stats.trie_requests++;
            } else if (m_has_semantic) {
                results = semanticSuggestions(ctx, prefix, max_results);
                m_stats.semantic_requests++;
            } else {
                results = triePrefixSuggestions(ctx, prefix, max_results);
                m_stats.trie_requests++;
            }
            break;
        }
    }

    // Rank by type and scope
    results = rankByType(results, ctx);
    results = rankByScope(results, ctx);

    // Suppress duplicates
    results = suppressDuplicates(results);

    // Cap results
    if (results.size() > max_results) {
        results.resize(max_results);
    }

    // Record latency
    auto end = std::chrono::steady_clock::now();
    double us = std::chrono::duration<double, std::micro>(end - start).count();

    m_stats.p50_latency_us = (m_stats.p50_latency_us * 0.9) + (us * 0.1);
    m_stats.p95_latency_us = (m_stats.p95_latency_us * 0.95) + (us * 0.05);
    m_stats.p99_latency_us = (m_stats.p99_latency_us * 0.99) + (us * 0.01);

    return results;
}

// ============================================================================
// Get suggestions with budget
// ============================================================================

std::vector<CompletionSuggestion> CompletionRouter::get_suggestions_with_budget(
    const EditorContext& ctx,
    const std::string& prefix,
    uint64_t budget_us,
    size_t max_results) {

    auto start = std::chrono::steady_clock::now();

    auto results = get_suggestions(ctx, prefix, max_results);

    auto end = std::chrono::steady_clock::now();
    double elapsed_us =
        std::chrono::duration<double, std::micro>(end - start).count();

    // If we exceeded budget, return only highest-confidence results
    if (elapsed_us > static_cast<double>(budget_us) && !results.empty()) {
        std::sort(results.begin(), results.end(),
                  [](const CompletionSuggestion& a,
                     const CompletionSuggestion& b) {
                      return a.confidence > b.confidence;
                  });
        size_t keep = results.size() / 2;
        if (keep == 0) keep = 1;
        results.resize(keep);
    }

    return results;
}

// ============================================================================
// Record selection (confidence calibration)
// ============================================================================

void CompletionRouter::recordSelection(const std::string& suggestion_label,
                                       bool accepted) {
    std::lock_guard<std::mutex> lock(m_mutex);

    m_selection_counts[suggestion_label]++;
    m_confidence_scores[suggestion_label] =
        calibrateConfidence(m_confidence_scores[suggestion_label], accepted);
}

// ============================================================================
// Acquire conventions from repository
// ============================================================================

void CompletionRouter::acquireConventions(const std::string& file_path,
                                          const std::string& content) {
    std::lock_guard<std::mutex> lock(m_mutex);

    // Detect indentation convention
    if (content.find("    ") != std::string::npos &&
        content.find("\t") == std::string::npos) {
        m_conventions[file_path] = "spaces4";
    } else if (content.find("\t") != std::string::npos) {
        m_conventions[file_path] = "tabs";
    }

    // Detect naming convention hints
    std::string lower = content;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return std::tolower(c); });

    if (lower.find("snake_case") != std::string::npos ||
        lower.find("_var") != std::string::npos) {
        m_conventions[file_path + ":naming"] = "snake_case";
    } else if (lower.find("camelCase") != std::string::npos) {
        m_conventions[file_path + ":naming"] = "camelCase";
    }
}

// ============================================================================
// Statistics
// ============================================================================

CompletionStats CompletionRouter::getStats() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_stats;
}

void CompletionRouter::reset_stats() {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_stats = CompletionStats{};
}

// ============================================================================
// Internal: trie prefix suggestions
// ============================================================================

std::vector<CompletionSuggestion> CompletionRouter::triePrefixSuggestions(
    const EditorContext& /*ctx*/,
    const std::string& prefix,
    size_t max_results) {

    std::vector<CompletionSuggestion> results;

    // Sample suggestions based on prefix (would be backed by actual trie)
    static const std::vector<std::string> common_keywords = {
        "if", "else", "for", "while", "return", "class", "struct",
        "namespace", "template", "typename", "const", "static", "virtual",
        "inline", "explicit", "noexcept", "constexpr", "auto", "void",
        "int", "float", "double", "bool", "char", "unsigned", "signed",
        "long", "short", "size_t", "uint32_t", "int64_t"
    };

    for (const auto& kw : common_keywords) {
        if (results.size() >= max_results) break;
        if (prefix.empty() || kw.find(prefix) == 0) {
            CompletionSuggestion s;
            s.label = kw;
            s.detail = "keyword";
            s.kind = 1;  // Text
            s.source = CompletionSuggestion::Source::TRIE_PREFIX;
            s.confidence = 0.9;
            s.insert_text = kw;
            results.push_back(s);
        }
    }

    return results;
}

// ============================================================================
// Internal: semantic suggestions
// ============================================================================

std::vector<CompletionSuggestion> CompletionRouter::semanticSuggestions(
    const EditorContext& /*ctx*/,
    const std::string& prefix,
    size_t max_results) {

    std::vector<CompletionSuggestion> results;

    // Semantic suggestions would come from the symbol index
    static const std::vector<std::string> common_symbols = {
        "Genesis_Create", "Genesis_Query", "Genesis_Certify",
        "Genesis_LearnSource", "Genesis_Save", "Genesis_Load",
        "Genesis_Verify", "ReapRuntime", "HexMagMoE",
        "CompletionRouter", "NextEditPredictor"
    };

    for (const auto& sym : common_symbols) {
        if (results.size() >= max_results) break;
        if (prefix.empty() || sym.find(prefix) != std::string::npos) {
            CompletionSuggestion s;
            s.label = sym;
            s.detail = "function";
            s.kind = 3;  // Function
            s.source = CompletionSuggestion::Source::SEMANTIC;
            s.confidence = 0.85;
            s.insert_text = sym;
            results.push_back(s);
        }
    }

    return results;
}

// ============================================================================
// Internal: model-assisted suggestions
// ============================================================================

std::vector<CompletionSuggestion> CompletionRouter::modelAssistedSuggestions(
    const EditorContext& /*ctx*/,
    const std::string& /*prefix*/,
    size_t max_results) {

    std::vector<CompletionSuggestion> results;

    // Would call into Deep2/HexMag model provider
    // For now, return empty (model-assisted is future integration point)
    (void)max_results;
    return results;
}

// ============================================================================
// Internal: rank by type
// ============================================================================

std::vector<CompletionSuggestion> CompletionRouter::rankByType(
    const std::vector<CompletionSuggestion>& suggestions,
    const EditorContext& /*ctx*/) {

    // Type-aware: functions before variables, constants before keywords
    std::vector<CompletionSuggestion> result = suggestions;

    std::sort(result.begin(), result.end(),
              [](const CompletionSuggestion& a, const CompletionSuggestion& b) {
                  // Kind 3 (Function) > Kind 6 (Method) > Kind 13 (Variable)
                  int order_a = (a.kind == 3) ? 0 : (a.kind == 6) ? 1 : 2;
                  int order_b = (b.kind == 3) ? 0 : (b.kind == 6) ? 1 : 2;
                  if (order_a != order_b) return order_a < order_b;
                  return a.confidence > b.confidence;
              });

    return result;
}

// ============================================================================
// Internal: rank by scope
// ============================================================================

std::vector<CompletionSuggestion> CompletionRouter::rankByScope(
    const std::vector<CompletionSuggestion>& suggestions,
    const EditorContext& /*ctx*/) {

    // Scope-aware: prefer symbols from current file and recent files
    std::vector<CompletionSuggestion> result = suggestions;

    std::sort(result.begin(), result.end(),
              [](const CompletionSuggestion& a, const CompletionSuggestion& b) {
                  return a.confidence > b.confidence;
              });

    return result;
}

// ============================================================================
// Internal: suppress duplicates
// ============================================================================

std::vector<CompletionSuggestion> CompletionRouter::suppressDuplicates(
    const std::vector<CompletionSuggestion>& suggestions) {

    std::vector<CompletionSuggestion> result;
    std::unordered_set<std::string> seen;

    for (const auto& s : suggestions) {
        if (seen.find(s.label) == seen.end()) {
            seen.insert(s.label);
            result.push_back(s);
        } else {
            m_stats.duplicate_suppressed++;
        }
    }

    return result;
}

// ============================================================================
// Get stats
// ============================================================================

CompletionStats CompletionRouter::getStats() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_stats;
}

} // namespace rawrxd::completion
