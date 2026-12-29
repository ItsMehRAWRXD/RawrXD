// ============================================================================
// src/predictive/next_edit_predictor.cpp — CP016: Semantic Predictive Editing
// ============================================================================
#include "predictive/next_edit_predictor.h"

#include <algorithm>
#include <cctype>
#include <numeric>
#include <sstream>

namespace rawrxd::predictive {

// ============================================================================
// Constructor / Destructor
// ============================================================================

NextEditPredictor::NextEditPredictor() = default;

NextEditPredictor::~NextEditPredictor() = default;

// ============================================================================
// Record an edit
// ============================================================================

void NextEditPredictor::recordEdit(const EditEvent& edit) {
    std::lock_guard<std::mutex> lock(m_mutex);

    m_edit_history.push_back(edit);

    // Keep history bounded to prevent unbounded growth
    if (m_edit_history.size() > 10000) {
        m_edit_history.erase(m_edit_history.begin(),
                             m_edit_history.begin() +
                                 (m_edit_history.size() - 10000));
    }

    // Update symbol index if the edit references a symbol
    if (!edit.symbol_name.empty()) {
        auto& files = m_symbol_index[edit.symbol_name];
        if (std::find(files.begin(), files.end(), edit.file_path) ==
            files.end()) {
            files.push_back(edit.file_path);
        }
    }

    cleanupStalePredictions();
}

// ============================================================================
// Predict next edits
// ============================================================================

std::vector<Prediction> NextEditPredictor::predictNextEdits(
    const std::string& current_file,
    int current_line,
    int current_character,
    size_t max_results) {

    std::lock_guard<std::mutex> lock(m_mutex);

    auto start = std::chrono::steady_clock::now();

    cleanupStalePredictions();

    std::vector<Prediction> results;

    // Look at recent edits in the same file for pattern continuation
    std::vector<EditEvent> recent_edits;
    for (const auto& e : m_edit_history) {
        if (e.file_path == current_file) {
            recent_edits.push_back(e);
        }
    }

    // Sort by timestamp descending
    std::sort(recent_edits.begin(), recent_edits.end(),
              [](const EditEvent& a, const EditEvent& b) {
                  return a.timestamp > b.timestamp;
              });

    // Take the most recent edit as the pattern to continue
    if (!recent_edits.empty()) {
        const auto& last = recent_edits[0];

        // Predict a similar edit nearby (same symbol, nearby line)
        Prediction p;
        p.prediction_id = nextId();
        p.file_path = current_file;
        p.line = last.line;
        p.character = last.character;
        p.suggested_text = last.new_text;
        p.reasoning = "Continues recent edit pattern on symbol '" +
                      last.symbol_name + "'";
        p.confidence = computeConfidence(current_file, last.line,
                                         last.symbol_name, last);
        p.generated_at = std::chrono::steady_clock::now();
        p.affected_files.push_back(current_file);
        p.related_symbols.push_back(last.symbol_name);

        results.push_back(p);
        m_stats.total_predictions++;
        m_stats.avg_confidence =
            (m_stats.avg_confidence * (m_stats.total_predictions - 1) +
             p.confidence) /
            m_stats.total_predictions;
    }

    // Cap results
    if (results.size() > max_results) {
        results.resize(max_results);
    }

    // Record latency
    auto end = std::chrono::steady_clock::now();
    double us = std::chrono::duration<double, std::micro>(end - start).count();

    // Simple running percentile estimate
    m_stats.p50_latency_us = (m_stats.p50_latency_us * 0.9) + (us * 0.1);
    m_stats.p95_latency_us = (m_stats.p95_latency_us * 0.95) + (us * 0.05);
    m_stats.p99_latency_us = (m_stats.p99_latency_us * 0.99) + (us * 0.01);

    return results;
}

// ============================================================================
// Propagate change across files
// ============================================================================

std::map<std::string, std::vector<Prediction>>
NextEditPredictor::propagateChange(const std::string& changed_file,
                                   const std::string& changed_symbol,
                                   const std::string& old_text,
                                   const std::string& new_text) {

    std::lock_guard<std::mutex> lock(m_mutex);

    std::map<std::string, std::vector<Prediction>> affected;

    // Find all files that reference this symbol
    auto it = m_symbol_index.find(changed_symbol);
    if (it == m_symbol_index.end()) {
        // No cross-file dependencies known; only the changed file is affected
        Prediction p;
        p.prediction_id = nextId();
        p.file_path = changed_file;
        p.suggested_text = new_text;
        p.reasoning = "No cross-file references found for symbol '" +
                      changed_symbol + "'";
        p.confidence = 0.9;
        p.generated_at = std::chrono::steady_clock::now();
        p.affected_files.push_back(changed_file);
        p.related_symbols.push_back(changed_symbol);
        affected[changed_file].push_back(p);
        return affected;
    }

    for (const auto& file : it->second) {
        if (file == changed_file) continue; // skip the source of change

        Prediction p;
        p.prediction_id = nextId();
        p.file_path = file;
        p.suggested_text = new_text;
        p.reasoning = "Propagate change to symbol '" + changed_symbol +
                      "' referenced in " + file;
        p.confidence = 0.75;
        p.generated_at = std::chrono::steady_clock::now();
        p.affected_files.push_back(file);
        p.related_symbols.push_back(changed_symbol);
        affected[file].push_back(p);
        m_stats.cross_file_predictions++;
    }

    return affected;
}

// ============================================================================
// Multi-cursor edit suggestions
// ============================================================================

std::vector<Prediction> NextEditPredictor::suggestMultiCursorEdits(
    const std::string& file_path,
    const std::string& pattern,
    size_t max_locations) {

    std::lock_guard<std::mutex> lock(m_mutex);

    std::vector<Prediction> results;

    // Look at edit history for this file to find repeated patterns
    std::vector<EditEvent> file_edits;
    for (const auto& e : m_edit_history) {
        if (e.file_path == file_path) {
            file_edits.push_back(e);
        }
    }

    // Find edits that match the pattern
    for (const auto& e : file_edits) {
        if (results.size() >= max_locations) break;
        if (e.new_text.find(pattern) != std::string::npos ||
            e.symbol_name.find(pattern) != std::string::npos) {
            Prediction p;
            p.prediction_id = nextId();
            p.file_path = file_path;
            p.line = e.line;
            p.character = e.character;
            p.suggested_text = e.new_text;
            p.reasoning = "Repeated pattern '" + pattern + "' at line " +
                          std::to_string(e.line);
            p.confidence = 0.8;
            p.generated_at = std::chrono::steady_clock::now();
            p.affected_files.push_back(file_path);
            p.related_symbols.push_back(e.symbol_name);
            results.push_back(p);
        }
    }

    return results;
}

// ============================================================================
// Signature migration
// ============================================================================

std::optional<SignatureMigration> NextEditPredictor::migrateSignature(
    const std::string& symbol_name,
    const std::string& old_signature,
    const std::string& new_signature) {

    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_symbol_index.find(symbol_name);
    if (it == m_symbol_index.end() || it->second.empty()) {
        return std::nullopt;
    }

    SignatureMigration mig;
    mig.symbol_name = symbol_name;
    mig.old_signature = old_signature;
    mig.new_signature = new_signature;
    mig.caller_files = it->second;
    mig.confidence = 0.85;

    m_stats.signature_migrations++;

    return mig;
}

// ============================================================================
// Import correction
// ============================================================================

std::optional<ImportCorrection> NextEditPredictor::correctImport(
    const std::string& file_path,
    const std::string& old_import,
    const std::string& context_symbol) {

    std::lock_guard<std::mutex> lock(m_mutex);

    // Look at how this symbol is imported in other files
    auto it = m_symbol_index.find(context_symbol);
    if (it == m_symbol_index.end() || it->second.empty()) {
        return std::nullopt;
    }

    ImportCorrection corr;
    corr.file_path = file_path;
    corr.old_import = old_import;
    corr.new_import = old_import; // placeholder — would resolve actual path
    corr.reason = "Symbol '" + context_symbol + "' found in " +
                  std::to_string(it->second.size()) + " files";
    corr.confidence = 0.7;

    m_stats.import_corrections++;

    return corr;
}

// ============================================================================
// Dependency-aware suggestions
// ============================================================================

std::vector<Prediction> NextEditPredictor::dependencyAwareSuggestions(
    const std::string& file_path,
    const std::string& symbol_name,
    size_t max_results) {

    std::lock_guard<std::mutex> lock(m_mutex);

    std::vector<Prediction> results;

    auto it = m_symbol_index.find(symbol_name);
    if (it == m_symbol_index.end()) {
        return results;
    }

    for (const auto& dep_file : it->second) {
        if (results.size() >= max_results) break;
        if (dep_file == file_path) continue;

        Prediction p;
        p.prediction_id = nextId();
        p.file_path = dep_file;
        p.suggested_text = "Review usage of '" + symbol_name + "' in " +
                           dep_file;
        p.reasoning = "Dependency-aware: '" + symbol_name + "' is used in " +
                      dep_file + " which may need updating";
        p.confidence = 0.65;
        p.generated_at = std::chrono::steady_clock::now();
        p.affected_files.push_back(dep_file);
        p.related_symbols.push_back(symbol_name);
        results.push_back(p);
    }

    return results;
}

// ============================================================================
// Change preview management
// ============================================================================

ChangePreview NextEditPredictor::createChangePreview(
    const std::string& file_path,
    int start_line, int start_char,
    int end_line, int end_char,
    const std::string& original_text,
    const std::string& replacement_text) {

    std::lock_guard<std::mutex> lock(m_mutex);

    ChangePreview preview;
    preview.preview_id = nextId();
    preview.file_path = file_path;
    preview.start_line = start_line;
    preview.start_char = start_char;
    preview.end_line = end_line;
    preview.end_char = end_char;
    preview.original_text = original_text;
    preview.replacement_text = replacement_text;
    preview.applied = false;
    preview.committed = false;

    m_previews[preview.preview_id] = preview;
    return preview;
}

bool NextEditPredictor::applyChangePreview(uint64_t preview_id) {
    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_previews.find(preview_id);
    if (it == m_previews.end()) return false;

    it->second.applied = true;
    return true;
}

uint64_t NextEditPredictor::commitPreviews() {
    std::lock_guard<std::mutex> lock(m_mutex);

    uint64_t committed = 0;
    for (auto& [id, preview] : m_previews) {
        if (preview.applied && !preview.committed) {
            preview.committed = true;
            committed++;
        }
    }
    return committed;
}

bool NextEditPredictor::rollbackPreview(uint64_t preview_id) {
    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_previews.find(preview_id);
    if (it == m_previews.end()) return false;

    it->second.applied = false;
    it->second.committed = false;
    return true;
}

// ============================================================================
// Prediction lifecycle
// ============================================================================

void NextEditPredictor::markStale(uint64_t prediction_id) {
    std::lock_guard<std::mutex> lock(m_mutex);

    for (auto& p : m_predictions) {
        if (p.prediction_id == prediction_id) {
            p.stale = true;
            m_stats.stale_predictions++;
            break;
        }
    }
}

void NextEditPredictor::rejectPrediction(uint64_t prediction_id) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_stats.rejected_predictions++;
}

void NextEditPredictor::acceptPrediction(uint64_t prediction_id) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_stats.accepted_predictions++;
}

// ============================================================================
// Statistics
// ============================================================================

PredictorStats NextEditPredictor::getStats() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_stats;
}

// ============================================================================
// Configuration
// ============================================================================

void NextEditPredictor::setSymbolIndex(
    const std::unordered_map<std::string, std::vector<std::string>>& index) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_symbol_index = index;
}

void NextEditPredictor::setGenesisContext(void* genesis_ctx) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_genesis_ctx = genesis_ctx;
}

// ============================================================================
// Internal helpers
// ============================================================================

double NextEditPredictor::computeConfidence(
    const std::string& /*file_path*/,
    int /*line*/,
    const std::string& /*symbol*/,
    const EditEvent& /*recent_edit*/) const {

    // Simple heuristic: recent edits have higher confidence
    return 0.85;
}

bool NextEditPredictor::isStale(const Prediction& p) const {
    if (p.stale) return true;
    auto now = std::chrono::steady_clock::now();
    return (now - p.generated_at) > kStaleTTL;
}

void NextEditPredictor::cleanupStalePredictions() {
    auto now = std::chrono::steady_clock::now();
    m_predictions.erase(
        std::remove_if(m_predictions.begin(), m_predictions.end(),
                       [&](const Prediction& p) {
                           return p.stale ||
                                  (now - p.generated_at) > kStaleTTL;
                       }),
        m_predictions.end());
}

} // namespace rawrxd::predictive
