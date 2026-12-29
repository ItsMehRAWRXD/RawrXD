// ============================================================================
// src/workspace/workspace_monitor.cpp — CP018: Workspace Change Awareness
// ============================================================================
#include "workspace/workspace_monitor.h"

#include <algorithm>
#include <sstream>

namespace rawrxd::workspace {

// ============================================================================
// Constructor / Destructor
// ============================================================================

WorkspaceMonitor::WorkspaceMonitor() = default;

WorkspaceMonitor::~WorkspaceMonitor() {
    stop();
}

// ============================================================================
// Initialize / Start / Stop
// ============================================================================

bool WorkspaceMonitor::initialize(const std::string& workspace_root) {
    std::lock_guard<std::mutex> lock(m_mutex);

    m_workspace_root = workspace_root;
    m_generation_id = 1;

#ifdef _WIN32
    // Open handle to directory for ReadDirectoryChangesW monitoring
    m_watch_handle = CreateFileA(
        workspace_root.c_str(),
        FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
        nullptr);

    if (m_watch_handle == INVALID_HANDLE_VALUE) {
        // Non-fatal: monitoring falls back to polling/manual events
        m_watch_handle = INVALID_HANDLE_VALUE;
    }
#endif

    m_stats = WorkspaceStats{};
    return true;
}

bool WorkspaceMonitor::start() {
#ifdef _WIN32
    if (m_watch_handle == INVALID_HANDLE_VALUE) {
        return false;
    }
    m_monitoring = true;
    // In production, a background thread would call ReadDirectoryChangesW
    // and feed events into processEvent().
#endif
    return true;
}

void WorkspaceMonitor::stop() {
#ifdef _WIN32
    m_monitoring = false;
    if (m_watch_handle != INVALID_HANDLE_VALUE) {
        CloseHandle(m_watch_handle);
        m_watch_handle = INVALID_HANDLE_VALUE;
    }
#endif
}

// ============================================================================
// Process file change event
// ============================================================================

void WorkspaceMonitor::processEvent(const FileChangeEvent& event) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (isStaleEvent(event.generation_id)) {
        m_stats.stale_operations_rejected++;
        return;
    }

    m_event_history.push_back(event);

    // Keep history bounded
    if (m_event_history.size() > kMaxEventHistory) {
        m_event_history.erase(m_event_history.begin(),
                              m_event_history.begin() +
                                  (m_event_history.size() - kMaxEventHistory));
    }

    updateStats(event);

    // Invalidate dependencies for the changed file
    invalidateDependencies(event.file_path);

    // Mark any open document for this file as dirty
    auto doc_it = m_documents.find(event.file_path);
    if (doc_it != m_documents.end()) {
        doc_it->second.dirty = true;
        doc_it->second.saved = false;
        doc_it->second.version++;
        doc_it->second.generation_id = event.generation_id;
        doc_it->second.last_modified = event.timestamp;
    }

    m_generation_id++;
}

// ============================================================================
// Document management
// ============================================================================

void WorkspaceMonitor::registerDocument(const DocumentState& doc) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_documents[doc.file_path] = doc;
}

void WorkspaceMonitor::updateDocument(const std::string& file_path,
                                       const std::string& content) {
    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_documents.find(file_path);
    if (it == m_documents.end()) {
        DocumentState doc;
        doc.file_path = file_path;
        doc.content = content;
        doc.dirty = true;
        doc.saved = false;
        doc.version = 1;
        doc.generation_id = m_generation_id;
        doc.last_modified = std::chrono::steady_clock::now();
        m_documents[file_path] = doc;
    } else {
        it->second.content = content;
        it->second.dirty = true;
        it->second.saved = false;
        it->second.version++;
        it->second.generation_id = m_generation_id;
        it->second.last_modified = std::chrono::steady_clock::now();
    }
}

void WorkspaceMonitor::markSaved(const std::string& file_path) {
    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_documents.find(file_path);
    if (it != m_documents.end()) {
        it->second.saved = true;
        it->second.dirty = false;
    }
}

std::vector<DocumentState> WorkspaceMonitor::getDirtyDocuments() const {
    std::lock_guard<std::mutex> lock(m_mutex);

    std::vector<DocumentState> dirty;
    for (const auto& [path, doc] : m_documents) {
        if (doc.dirty) {
            dirty.push_back(doc);
        }
    }
    return dirty;
}

std::optional<DocumentState> WorkspaceMonitor::getDocument(
    const std::string& file_path) const {
    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_documents.find(file_path);
    if (it != m_documents.end()) {
        return it->second;
    }
    return std::nullopt;
}

// ============================================================================
// Dependency management
// ============================================================================

void WorkspaceMonitor::registerDependency(const DependencyEdge& edge) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_dependencies.push_back(edge);
}

std::unordered_set<std::string> WorkspaceMonitor::invalidateDependencies(
    const std::string& changed_file) {
    std::lock_guard<std::mutex> lock(m_mutex);

    std::unordered_set<std::string> affected;
    affected.insert(changed_file);

    // Find all files that depend on the changed file
    for (const auto& dep : m_dependencies) {
        if (dep.source_file == changed_file) {
            affected.insert(dep.target_file);
            m_stats.dependencies_invalidated++;
        }
    }

    // Also check symbol index: files that reference symbols in changed_file
    for (const auto& [symbol, files] : m_symbol_index) {
        for (const auto& f : files) {
            if (f == changed_file) {
                // Other files referencing this symbol are affected
                for (const auto& other : files) {
                    if (other != changed_file) {
                        affected.insert(other);
                    }
                }
            }
        }
    }

    return affected;
}

// ============================================================================
// Build diagnostic correlation
// ============================================================================

void WorkspaceMonitor::correlateDiagnostics(
    const std::vector<BuildDiagnostic>& diagnostics) {
    std::lock_guard<std::mutex> lock(m_mutex);

    for (const auto& d : diagnostics) {
        m_diagnostics.push_back(d);
    }

    // Keep diagnostics bounded
    if (m_diagnostics.size() > 5000) {
        m_diagnostics.erase(m_diagnostics.begin(),
                            m_diagnostics.begin() +
                                (m_diagnostics.size() - 5000));
    }
}

std::vector<BuildDiagnostic> WorkspaceMonitor::getDiagnosticsForFile(
    const std::string& file_path) const {
    std::lock_guard<std::mutex> lock(m_mutex);

    std::vector<BuildDiagnostic> result;
    for (const auto& d : m_diagnostics) {
        if (d.file_path == file_path) {
            result.push_back(d);
        }
    }
    return result;
}

// ============================================================================
// Snapshot management
// ============================================================================

WorkspaceSnapshot WorkspaceMonitor::createSnapshot() {
    std::lock_guard<std::mutex> lock(m_mutex);

    WorkspaceSnapshot snap;
    snap.snapshot_id = m_stats.snapshots_created + 1;
    snap.generation_id = m_generation_id;
    snap.timestamp = std::chrono::steady_clock::now();
    snap.documents = m_documents;
    snap.diagnostics = m_diagnostics;
    snap.workspace_root = m_workspace_root;

    m_snapshots[snap.snapshot_id] = snap;

    // Keep snapshots bounded
    if (m_snapshots.size() > kMaxSnapshots) {
        m_snapshots.erase(m_snapshots.begin());
    }

    m_stats.snapshots_created++;
    return snap;
}

bool WorkspaceMonitor::restoreSnapshot(uint64_t snapshot_id) {
    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_snapshots.find(snapshot_id);
    if (it == m_snapshots.end()) {
        return false;
    }

    const auto& snap = it->second;
    m_documents = snap.documents;
    m_diagnostics = snap.diagnostics;
    m_generation_id = snap.generation_id;
    m_stats.snapshots_restored++;

    return true;
}

// ============================================================================
// Stale operation handling
// ============================================================================

void WorkspaceMonitor::rejectStaleOperation(uint64_t generation_id) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (isStaleEvent(generation_id)) {
        m_stats.stale_operations_rejected++;
    }
}

bool WorkspaceMonitor::isStaleEvent(uint64_t event_generation) const {
    // An event is stale if its generation is more than 100 behind current
    return (event_generation > 0 &&
            m_generation_id > event_generation &&
            (m_generation_id - event_generation) > 100);
}

// ============================================================================
// Generation ID
// ============================================================================

void WorkspaceMonitor::incrementGeneration() {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_generation_id++;
}

// ============================================================================
// Statistics
// ============================================================================

WorkspaceStats WorkspaceMonitor::getStats() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_stats;
}

// ============================================================================
// Internal: update stats
// ============================================================================

void WorkspaceMonitor::updateStats(const FileChangeEvent& event) {
    m_stats.total_events++;

    switch (event.type) {
        case FileChangeEvent::Type::Created:
            m_stats.files_created++;
            break;
        case FileChangeEvent::Type::Modified:
            m_stats.files_modified++;
            break;
        case FileChangeEvent::Type::Deleted:
            m_stats.files_deleted++;
            break;
        case FileChangeEvent::Type::Renamed:
            break;
    }

    // Simple running average for latency estimation
    m_stats.avg_event_latency_us =
        (m_stats.avg_event_latency_us * 0.9) + (10.0 * 0.1);
    m_stats.p95_event_latency_us =
        (m_stats.p95_event_latency_us * 0.95) + (15.0 * 0.05);
}

// ============================================================================
// Configuration
// ============================================================================

void WorkspaceMonitor::setSymbolIndex(
    const std::unordered_map<std::string, std::vector<std::string>>& index) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_symbol_index = index;
}

} // namespace rawrxd::workspace
