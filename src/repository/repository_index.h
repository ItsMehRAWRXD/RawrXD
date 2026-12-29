// ============================================================================
// src/repository/repository_index.h — CP023: Repository-Scale Context Intelligence
// ============================================================================
// Hierarchical repository indexing, incremental content hashing and
// invalidation, file/directory/symbol summaries, dependency-weighted
// retrieval, source provenance, context-budget enforcement, persistent
// index restoration, and Genesis engineering memory integration.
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
#include <shared_mutex>
#include <chrono>
#include <cstdint>
#include <optional>
#include <filesystem>

namespace rawrxd::repository {

// ============================================================================
// Data structures
// ============================================================================

enum class SummaryLevel : uint8_t {
    File = 0,
    Directory = 1,
    Repository = 2
};

struct FileSummary {
    std::string file_path;
    std::string content_hash;  // SHA-256 hex
    uint64_t size_bytes = 0;
    std::chrono::steady_clock::time_point last_indexed;
    uint32_t line_count = 0;
    uint32_t symbol_count = 0;
    std::vector<std::string> symbols;
    std::vector<std::string> includes;
    std::vector<std::string> exports;
    double complexity_score = 0.0;
    std::string language_id;
};

struct DirectorySummary {
    std::string directory_path;
    std::string directory_hash;
    uint32_t file_count = 0;
    uint32_t subdirectory_count = 0;
    std::map<std::string, FileSummary> files;
    std::map<std::string, DirectorySummary> subdirectories;
    std::vector<std::string> key_symbols;
    double aggregate_complexity = 0.0;
    std::chrono::steady_clock::time_point last_indexed;
};

struct SymbolReference {
    std::string symbol_name;
    std::string file_path;
    int line = 0;
    int character = 0;
    double reference_strength = 1.0;  // 0.0 .. 1.0
};

struct DependencyEdge {
    std::string source_file;
    std::string target_file;
    std::string symbol_name;
    double weight = 1.0;  // dependency strength
};

struct ProvenanceRecord {
    std::string artifact_id;
    std::string source_path;
    std::string content_hash;
    std::chrono::steady_clock::time_point created_at;
    std::string generator;  // "genesis", "manual", "model", etc.
    int generation = 1;
    std::vector<std::string> derived_from;
};

struct RetrievalResult {
    std::string file_path;
    std::string content_snippet;
    double relevance_score = 0.0;
    double dependency_score = 0.0;
    double provenance_score = 0.0;
    std::vector<SymbolReference> symbols;
    std::vector<std::string> related_files;
};

struct IndexStats {
    uint64_t total_files = 0;
    uint64_t total_directories = 0;
    uint64_t total_symbols = 0;
    uint64_t total_dependencies = 0;
    uint64_t index_size_bytes = 0;
    double last_index_duration_ms = 0.0;
    uint64_t incremental_updates = 0;
    uint64_t cache_hits = 0;
    uint64_t cache_misses = 0;
};

// ============================================================================
// RepositoryIndex — CP023 core class
// ============================================================================

class RepositoryIndex {
public:
    RepositoryIndex();
    ~RepositoryIndex();

    // Initialize for a repository root.
    bool initialize(const std::string& repository_root);

    // Full index the repository.
    uint64_t indexRepository();

    // Incremental update: re-index only changed files.
    uint64_t incrementalUpdate();

    // Get file summary.
    std::optional<FileSummary> getFileSummary(
        const std::string& file_path) const;

    // Get directory summary.
    std::optional<DirectorySummary> getDirectorySummary(
        const std::string& directory_path) const;

    // Add a dependency edge.
    void addDependency(const DependencyEdge& edge);

    // Get dependencies for a file.
    std::vector<DependencyEdge> getDependenciesForFile(
        const std::string& file_path) const;

    // Dependency-weighted retrieval: find files related to a symbol.
    std::vector<RetrievalResult> retrieveBySymbol(
        const std::string& symbol_name,
        size_t max_results = 10);

    // Query-based retrieval with scoring.
    std::vector<RetrievalResult> retrieveByQuery(
        const std::string& query,
        const std::vector<std::string>& scope_files = {},
        size_t max_results = 10);

    // Record provenance for an artifact.
    void recordProvenance(const ProvenanceRecord& record);

    // Get provenance for an artifact.
    std::optional<ProvenanceRecord> getProvenance(
        const std::string& artifact_id) const;

    // Context budget enforcement: retrieve within a score budget.
    std::vector<RetrievalResult> retrieveWithinBudget(
        const std::string& query,
        double max_total_score,
        size_t max_results = 20);

    // Persist index to disk.
    bool persistIndex(const std::string& path);

    // Restore index from disk.
    bool restoreIndex(const std::string& path);

    // Get statistics.
    IndexStats getStats() const;

    // Connect to Genesis engineering memory (optional).
    void setGenesisMemory(void* genesis_memory);

private:
    // Internal helpers
    std::string computeContentHash(const std::string& content) const;
    std::string computeFileHash(const std::string& file_path) const;
    bool shouldIndexFile(const std::string& file_path) const;
    FileSummary summarizeFile(const std::string& file_path,
                               const std::string& content);
    DirectorySummary summarizeDirectory(const std::string& dir_path);
    void updateDirectorySummary(const std::string& file_path,
                                 const FileSummary& summary);
    double computeRelevance(const std::string& query,
                            const FileSummary& summary) const;
    void invalidateDependents(const std::string& changed_file);

    // State
    mutable std::shared_mutex m_mutex;
    std::string m_repository_root;

    std::unordered_map<std::string, FileSummary> m_file_summaries;
    std::unordered_map<std::string, DirectorySummary> m_directory_summaries;
    std::unordered_map<std::string, std::vector<SymbolReference>> m_symbol_index;
    std::vector<DependencyEdge> m_dependencies;
    std::unordered_map<std::string, ProvenanceRecord> m_provenance;

    // Content hash cache for change detection
    std::unordered_map<std::string, std::string> m_content_hashes;

    IndexStats m_stats;
    void* m_genesis_memory = nullptr;

    static constexpr size_t kMaxSummarySymbols = 50;
    static constexpr double kMinRelevanceThreshold = 0.1;
};
} // namespace rawrxd::repository
