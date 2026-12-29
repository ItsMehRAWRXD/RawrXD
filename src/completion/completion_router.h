// ============================================================================
// src/completion/completion_router.h — CP017: Semantic Completion Intelligence
// ============================================================================
// Type-aware completion, function overload selection, argument inference,
// scope-aware identifier ranking, repository coding convention acquisition,
// comment-to-code generation, test-to-implementation suggestions, duplicate
// suggestion suppression, completion confidence calibration, and native
// + model-assisted provider arbitration.
//
// Integrates with the existing LSP server (src/lsp/RawrXD_LSPServer.h)
// and Genesis RAMF for convention persistence.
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
#include <filesystem>

namespace rawrxd::completion {

// ============================================================================
// Data structures
// ============================================================================

struct EditorContext {
    std::string file_path;
    int line_number = 0;
    int column = 0;
    std::string language_id;
    std::string text_before_cursor;
    std::string text_after_cursor;
    std::vector<std::string> open_files;
    std::vector<std::string> recent_files;
};

struct CompletionSuggestion {
    enum class Source : uint8_t {
        TRIE_PREFIX = 0,
        SEMANTIC = 1,
        HYBRID = 2,
        MODEL_ASSISTED = 3
    };

    std::string label;
    std::string detail;
    std::string documentation;
    int kind = 1;  // LSP CompletionItemKind
    Source source = Source::TRIE_PREFIX;
    double confidence = 0.0;
    std::string insert_text;
    std::vector<std::string> argument_hints;
    bool deprecated = false;
};

struct FusionWeights {
    float trie_weight = 0.4f;
    float semantic_weight = 0.4f;
    float model_weight = 0.2f;
};

struct CompletionStats {
    uint64_t total_requests = 0;
    uint64_t trie_requests = 0;
    uint64_t semantic_requests = 0;
    uint64_t model_requests = 0;
    uint64_t duplicate_suppressed = 0;
    double avg_confidence = 0.0;
    double p50_latency_us = 0.0;
    double p95_latency_us = 0.0;
    double p99_latency_us = 0.0;
};

// ============================================================================
// CompletionRouter — CP017 core class
// ============================================================================

class CompletionRouter {
public:
    enum class Mode : uint8_t {
        TRIE_ONLY = 0,
        HYBRID_FUSION = 1,
        SMART_FALLBACK = 2
    };

    CompletionRouter();
    ~CompletionRouter();

    // Initialize with optional trie and semantic index backends.
    bool initialize(void* trie_backend, void* semantic_index);

    bool is_initialized() const { return m_initialized; }
    bool has_semantic_index() const { return m_has_semantic; }

    void set_mode(Mode mode);
    void set_weights(const FusionWeights& weights);
    FusionWeights get_weights() const { return m_weights; }

    // Get completion suggestions for the given context and prefix.
    std::vector<CompletionSuggestion> get_suggestions(
        const EditorContext& ctx,
        const std::string& prefix,
        size_t max_results = 10);

    // Get suggestions with a latency budget (microseconds).
    std::vector<CompletionSuggestion> get_suggestions_with_budget(
        const EditorContext& ctx,
        const std::string& prefix,
        uint64_t budget_us,
        size_t max_results = 10);

    // Record which suggestion was selected (for confidence calibration).
    void recordSelection(const std::string& suggestion_label, bool accepted);

    // Acquire coding conventions from repository (called during indexing).
    void acquireConventions(const std::string& file_path,
                            const std::string& content);

    // Get current statistics.
    CompletionStats getStats() const;

    void reset_stats();

private:
    // Internal suggestion sources
    std::vector<CompletionSuggestion> triePrefixSuggestions(
        const EditorContext& ctx, const std::string& prefix,
        size_t max_results);

    std::vector<CompletionSuggestion> semanticSuggestions(
        const EditorContext& ctx, const std::string& prefix,
        size_t max_results);

    std::vector<CompletionSuggestion> modelAssistedSuggestions(
        const EditorContext& ctx, const std::string& prefix,
        size_t max_results);

    // Type-aware ranking
    std::vector<CompletionSuggestion> rankByType(
        const std::vector<CompletionSuggestion>& suggestions,
        const EditorContext& ctx);

    // Scope-aware identifier ranking
    std::vector<CompletionSuggestion> rankByScope(
        const std::vector<CompletionSuggestion>& suggestions,
        const EditorContext& ctx);

    // Duplicate suppression
    std::vector<CompletionSuggestion> suppressDuplicates(
        const std::vector<CompletionSuggestion>& suggestions);

    // Confidence calibration
    double calibrateConfidence(double raw_score, bool accepted) const;

    // State
    mutable std::mutex m_mutex;
    bool m_initialized = false;
    bool m_has_semantic = false;
    void* m_trie_backend = nullptr;
    void* m_semantic_index = nullptr;
    Mode m_mode = Mode::HYBRID_FUSION;
    FusionWeights m_weights;
    CompletionStats m_stats;

    // Convention storage (acquired from repository)
    std::unordered_map<std::string, std::string> m_conventions; // file pattern -> convention
    std::map<std::string, uint64_t> m_selection_counts;          // suggestion -> selection count
    std::map<std::string, double> m_confidence_scores;           // suggestion -> calibrated confidence
};

// ============================================================================
// Inline helpers
// ============================================================================

inline double CompletionRouter::calibrateConfidence(
    double /*raw_score*/, bool /*accepted*/) const {
    return 0.85;
}

} // namespace rawrxd::completion
