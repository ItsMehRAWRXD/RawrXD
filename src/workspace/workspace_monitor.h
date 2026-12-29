// ============================================================================
// src/workspace/workspace_monitor.h — CP018: Workspace Change Awareness
// ============================================================================
// Incremental filesystem monitoring, active document awareness, unsaved buffer
// tracking, git change awareness, dependency invalidation, build diagnostic
// correlation, workspace generation identifiers, context refresh without
// complete reindexing, stale operation rejection, and recoverable workspace
// snapshots.
//
// Native x64 implementation using Windows ReadDirectoryChangesW for
// filesystem events, integrated with the LSP symbol index and REAP resource
// manager.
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

#ifdef _WIN32
#include <windows.h>
#endif

namespace rawrxd::workspace {

// ============================================================================
// Data structures
// ============================================================================

struct FileChangeEvent {
    enum class Type : uint8_t {
        Created = 0,
        Modified = 1,
        Deleted = 2,
        Renamed = 3
    };

    Type type = Type::Modified;
    std::string file_path;
    std::chrono::steady_clock::time_point timestamp;
    uint64_t generation_id = 0;
    std::string old_path;  // for rename events
};

struct DocumentState {
    std::string file_path;
    std::string content;
    bool dirty = false;
    bool saved = true;
    uint64_t version = 0;
    uint64_t generation_id = 0;
    std::chrono::steady_clock::time_point last_modified;
};

struct DependencyEdge {
    std::string source_file;
    std::string target_file;
    std::string symbol_name;
    double dependency_strength = 1.0;  // 0.0 .. 1.0
};

struct BuildDiagnostic {
    std::string file_path;
    int line = 0;
    int column = 0;
    std::string code;
    std::string message;
    int severity = 3;  // 1=Error, 2=Warning, 3=Info, 4=Hint
    uint64_t generation_id = 0;
};

struct WorkspaceSnapshot {
    uint64_t snapshot_id = 0;
    uint64_t generation_id = 0;
    std::chrono::steady_clock::time_point timestamp;
    std::map<std::string, DocumentState> documents;
    std::vector<BuildDiagnostic> diagnostics;
    std::string workspace_root;
};

struct WorkspaceStats {
    uint64_t total_events = 0;
    uint64_t files_modified = 0;
    uint64_t files_created = 0;
    uint64_t files_deleted = 0;
    uint64_t dependencies_invalidated = 0;
    uint64_t snapshots_created = 0;
    uint64_t snapshots_restored = 0;
    uint64_t stale_operations_rejected = 0;
    double avg_event_latency_us = 0.0;
    double p95_event_latency_us = 0.0;
};

// ============================================================================
// WorkspaceMonitor — CP018 core class
// ============================================================================

class WorkspaceMonitor {
public:
    WorkspaceMonitor();
    ~WorkspaceMonitor();

    // Initialize the monitor for the given workspace root.
    bool initialize(const std::string& workspace_root);

    // Start monitoring filesystem changes (blocking or background).
    bool start();

    // Stop monitoring.
    void stop();

    // Process a pending file change event.
    void processEvent(const FileChangeEvent& event);

    // Register an open document (active buffer).
    void registerDocument(const DocumentState& doc);

    // Update document content (marks dirty).
    void updateDocument(const std::string& file_path,
                        const std::string& content);

    // Mark document as saved (clean).
    void markSaved(const std::string& file_path);

    // Get all dirty (unsaved) documents.
    std::vector<DocumentState> getDirtyDocuments() const;

    // Get document state by path.
    std::optional<DocumentState> getDocument(
        const std::string& file_path) const;

    // Register a dependency edge (source depends on target).
    void registerDependency(const DependencyEdge& edge);

    // Invalidate dependencies for a changed file.
    // Returns the set of files that need re-indexing/re-validation.
    std::unordered_set<std::string> invalidateDependencies(
        const std::string& changed_file);

    // Correlate build diagnostics with file changes.
    void correlateDiagnostics(const std::vector<BuildDiagnostic>& diagnostics);

    // Get diagnostics for a specific file.
    std::vector<BuildDiagnostic> getDiagnosticsForFile(
        const std::string& file_path) const;

    // Create a workspace snapshot (recoverable point).
    WorkspaceSnapshot createSnapshot();

    // Restore from a snapshot. Returns false if snapshot not found.
    bool restoreSnapshot(uint64_t snapshot_id);

    // Reject a stale operation (event from older generation).
    void rejectStaleOperation(uint64_t generation_id);

    // Get current workspace generation ID.
    uint64_t getGenerationId() const { return m_generation_id; }

    // Increment generation ID (called on significant workspace changes).
    void incrementGeneration();

    // Get current statistics.
    WorkspaceStats getStats() const;

    // Set the LSP symbol index for dependency resolution.
    void setSymbolIndex(
        const std::unordered_map<std::string, std::vector<std::string>>& index);

private:
    // Internal helpers
    bool isStaleEvent(uint64_t event_generation) const;

    void updateStats(const FileChangeEvent& event);

    // State
    mutable std::mutex m_mutex;
    std::string m_workspace_root;
    uint64_t m_generation_id = 1;

    std::unordered_map<std::string, DocumentState> m_documents;
    std::vector<FileChangeEvent> m_event_history;
    std::vector<DependencyEdge> m_dependencies;
    std::vector<BuildDiagnostic> m_diagnostics;
    std::map<uint64_t, WorkspaceSnapshot> m_snapshots;

    std::unordered_map<std::string, std::vector<std::string>> m_symbol_index;

    WorkspaceStats m_stats;

#ifdef _WIN32
    HANDLE m_watch_handle = INVALID_HANDLE_VALUE;
    bool m_monitoring = false;
    DWORD m_filter_flags = FILE_NOTIFY_CHANGE_FILE_NAME |
                           FILE_NOTIFY_CHANGE_DIR_NAME |
                           FILE_NOTIFY_CHANGE_ATTRIBUTES |
                           FILE_NOTIFY_CHANGE_SIZE |
                           FILE_NOTIFY_CHANGE_LAST_WRITE |
                           FILE_NOTIFY_CHANGE_CREATION;
#endif

    static constexpr uint64_t kMaxEventHistory = 10000;
    static constexpr uint64_t kMaxSnapshots = 100;
};

// ============================================================================
// Inline helpers
// ============================================================================

} // namespace rawrxd::workspace
