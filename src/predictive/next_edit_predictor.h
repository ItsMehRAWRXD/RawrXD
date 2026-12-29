// ============================================================================
// src/predictive/next_edit_predictor.h — CP016: Semantic Predictive Editing
// ============================================================================
// Predictive edit locations, semantic change propagation, multi-cursor
// suggestions, function signature migration, import correction,
// dependency-aware suggestions, editable change previews, confidence-based
// suggestion ranking, rejection of stale predictions, and transactional
// application.
//
// Native x64 implementation, zero external dependencies beyond the C++17
// standard library. Integrates with the existing LSP symbol index
// (src/lsp/RawrXD_LSPServer.h) and Genesis RAMF persistence.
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
#include <shared_mutex>
#include <chrono>
#include <cstdint>
#include <optional>
#include <filesystem>

namespace rawrxd::predictive {

// ============================================================================
// Data structures
// ============================================================================

struct EditEvent {
    std::string file_path;
    std::string symbol_name;
    int line = 0;
    int character = 0;
    std::string old_text;
    std::string new_text;
    std::chrono::steady_clock::time_point timestamp;
    uint32_t edit_sequence = 0;
};

struct Prediction {
    std::string file_path;
    int line = 0;
    int character = 0;
    std::string suggested_text;
    std::string reasoning;           // human-readable explanation
    double confidence = 0.0;         // 0.0 .. 1.0
    uint64_t prediction_id = 0;
    std::chrono::steady_clock::time_point generated_at;
    bool stale = false;
    std::vector<std::string> affected_files;  // cross-file impact
    std::vector<std::string> related_symbols; // symbols touched by this edit
};

struct SignatureMigration {
    std::string symbol_name;
    std::string old_signature;
    std::string new_signature;
    std::vector<std::string> caller_files;
    std::vector<int> caller_lines;
    double confidence = 0.0;
};

struct ImportCorrection {
    std::string file_path;
    std::string old_import;
    std::string new_import;
    std::string reason;
    double confidence = 0.0;
};

struct ChangePreview {
    uint64_t preview_id;
    std::string file_path;
    int start_line = 0;
    int start_char = 0;
    int end_line = 0;
    int end_char = 0;
    std::string original_text;
    std::string replacement_text;
    bool applied = false;
    bool committed = false;
};

struct PredictorStats {
    uint64_t total_predictions = 0;
    uint64_t accepted_predictions = 0;
    uint64_t rejected_predictions = 0;
    uint64_t stale_predictions = 0;
    uint64_t cross_file_predictions = 0;
    uint64_t signature_migrations = 0;
    uint64_t import_corrections = 0;
    double avg_confidence = 0.0;
    double p50_latency_us = 0.0;
    double p95_latency_us = 0.0;
    double p99_latency_us = 0.0;
};

// ============================================================================
// NextEditPredictor — CP016 core class
// ============================================================================

class NextEditPredictor {
public:
    NextEditPredictor();
    ~NextEditPredictor();

    // Record an edit that occurred. Used to train the predictor.
    void recordEdit(const EditEvent& edit);

    // Generate predictions for the next likely edit location(s).
    // max_results caps the number of predictions returned.
    std::vector<Prediction> predictNextEdits(
        const std::string& current_file,
        int current_line,
        int current_character,
        size_t max_results = 10);

    // Propagate a semantic change across interconnected files.
    // Returns the set of affected files and suggested edits per file.
    std::map<std::string, std::vector<Prediction>>
    propagateChange(const std::string& changed_file,
                    const std::string& changed_symbol,
                    const std::string& old_text,
                    const std::string& new_text);

    // Suggest multi-cursor edit locations for the same pattern.
    std::vector<Prediction> suggestMultiCursorEdits(
        const std::string& file_path,
        const std::string& pattern,
        size_t max_locations = 20);

    // Migrate a function signature across all callers.
    std::optional<SignatureMigration> migrateSignature(
        const std::string& symbol_name,
        const std::string& old_signature,
        const std::string& new_signature);

    // Correct an import statement based on actual usage.
    std::optional<ImportCorrection> correctImport(
        const std::string& file_path,
        const std::string& old_import,
        const std::string& context_symbol);

    // Generate dependency-aware suggestions for a given edit.
    std::vector<Prediction> dependencyAwareSuggestions(
        const std::string& file_path,
        const std::string& symbol_name,
        size_t max_results = 10);

    // Create an editable change preview (not yet applied).
    ChangePreview createChangePreview(
        const std::string& file_path,
        int start_line, int start_char,
        int end_line, int end_char,
        const std::string& original_text,
        const std::string& replacement_text);

    // Apply a change preview transactionally. Returns false on conflict.
    bool applyChangePreview(uint64_t preview_id);

    // Commit all applied previews. Returns number committed.
    uint64_t commitPreviews();

    // Rollback a specific preview.
    bool rollbackPreview(uint64_t preview_id);

    // Mark a prediction as stale (no longer applicable).
    void markStale(uint64_t prediction_id);

    // Reject a prediction explicitly.
    void rejectPrediction(uint64_t prediction_id);

    // Accept a prediction (for statistics tracking).
    void acceptPrediction(uint64_t prediction_id);

    // Get current statistics.
    PredictorStats getStats() const;

    // Set the LSP symbol index for cross-file dependency resolution.
    void setSymbolIndex(const std::unordered_map<std::string, std::vector<std::string>>& symbol_index);

    // Set the Genesis RAMF context for persistence (optional integration).
    void setGenesisContext(void* genesis_ctx);

private:
    // Internal helpers
    double computeConfidence(const std::string& file_path,
                             int line,
                             const std::string& symbol,
                             const EditEvent& recent_edit) const;

    bool isStale(const Prediction& p) const;

    void cleanupStalePredictions();

    uint64_t nextId();

    // State
    mutable std::mutex m_mutex;
    std::vector<EditEvent> m_edit_history;
    std::vector<Prediction> m_predictions;
    std::map<uint64_t, ChangePreview> m_previews;
    std::unordered_map<std::string, std::vector<std::string>> m_symbol_index; // symbol -> files
    void* m_genesis_ctx = nullptr;

    uint64_t m_next_id = 1;
    PredictorStats m_stats;

    // Stale prediction TTL
    static constexpr std::chrono::steady_clock::duration kStaleTTL =
        std::chrono::minutes(5);
};

// ============================================================================
// Inline helpers
// ============================================================================

inline uint64_t NextEditPredictor::nextId() {
    return m_next_id++;
}

} // namespace rawrxd::predictive
