// ============================================================================
// src/workspace/specialized_workspaces.h — CP026: Specialized Engineering Workspaces
// ============================================================================
// Ten persistent engineering workspace profiles with context providers,
// permitted operations, resource budgets, output formats and acceptance criteria.
//
// Profiles: Architecture, Implementation, Debugging, Testing, Performance,
// Documentation, Native Assembly, Model Development, Creative Generation,
// Game Development.
//
// Connects to CP025 permissions, CP023 repository index, CP028 context ranker,
// CP024 provider arbitrator, CP029 worker pool, CP021 engineering memory.
//
// Copyright (c) 2026 RawrXD Project — All rights reserved.
// ============================================================================
#pragma once

#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <set>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <chrono>
#include <cstdint>
#include <optional>
#include <functional>

namespace rawrxd::workspace {

// ============================================================================
// Data structures
// ============================================================================

enum class WorkspaceType : uint8_t {
    Architecture = 0,
    Implementation = 1,
    Debugging = 2,
    Testing = 3,
    Performance = 4,
    Documentation = 5,
    NativeAssembly = 6,
    ModelDevelopment = 7,
    CreativeGeneration = 8,
    GameDevelopment = 9,
    Count = 10
};

enum class OperationPermission : uint8_t {
    Read = 0,
    Write = 1,
    Execute = 2,
    Debug = 3,
    Profile = 4,
    Publish = 5
};

struct ContextProvider {
    std::string provider_name;
    std::string provider_type;  // "lsp", "genesis", "ramf", "index", "ranking"
    bool required = false;
    std::vector<std::string> scopes;
};

struct ResourceBudget {
    uint64_t max_memory_bytes = 0;
    uint64_t max_cpu_time_ms = 0;
    uint64_t max_gpu_memory_bytes = 0;
    uint64_t max_execution_time_ms = 0;
};

struct WorkspaceProfile {
    WorkspaceType type;
    std::string name;
    std::string description;
    std::vector<ContextProvider> context_providers;
    std::vector<OperationPermission> permitted_operations;
    ResourceBudget resource_budget;
    std::vector<std::string> output_formats;
    std::vector<std::string> acceptance_criteria;
    bool persistent = true;
    bool isolated = true;
    std::chrono::steady_clock::time_point created_at;
    std::chrono::steady_clock::time_point last_used;
};

struct WorkspaceSession {
    std::string session_id;
    WorkspaceType type;
    std::string workspace_path;
    bool active = false;
    std::chrono::steady_clock::time_point started_at;
    std::optional<std::chrono::steady_clock::time_point> stopped_at;
    std::map<std::string, std::string> context_state;
    std::vector<std::string> open_files;
    std::vector<std::string> recent_operations;
};

struct WorkspaceStats {
    uint64_t profiles_registered = 0;
    uint64_t sessions_created = 0;
    uint64_t sessions_active = 0;
    uint64_t profile_switches = 0;
    uint64_t cold_restorations = 0;
    uint64_t context_isolations = 0;
};

// ============================================================================
// SpecializedWorkspaceManager — CP026 core class
// ============================================================================

class SpecializedWorkspaceManager {
public:
    SpecializedWorkspaceManager();
    ~SpecializedWorkspaceManager();

    // Initialize the workspace manager.
    bool initialize();

    // Register all ten standard workspace profiles.
    void registerStandardProfiles();

    // Get a profile by type.
    std::optional<WorkspaceProfile> getProfile(WorkspaceType type) const;

    // Get all registered profiles.
    std::vector<WorkspaceProfile> getAllProfiles() const;

    // Create a workspace session for a profile type.
    std::string createSession(WorkspaceType type,
                               const std::string& workspace_path);

    // Activate a session.
    bool activateSession(const std::string& session_id);

    // Deactivate a session.
    bool deactivateSession(const std::string& session_id);

    // Switch from one session to another.
    bool switchSession(const std::string& from_session_id,
                        const std::string& to_session_id);

    // Get the active session.
    std::optional<WorkspaceSession> getActiveSession() const;

    // Get a session by ID.
    std::optional<WorkspaceSession> getSession(const std::string& session_id) const;

    // Get all sessions for a profile type.
    std::vector<WorkspaceSession> getSessionsForProfile(
        WorkspaceType type) const;

    // Add a file to a session's open files.
    void addOpenFile(const std::string& session_id, const std::string& file_path);

    // Record an operation in a session.
    void recordOperation(const std::string& session_id,
                          const std::string& operation);

    // Get context providers for a profile type.
    std::vector<ContextProvider> getContextProviders(
        WorkspaceType type) const;

    // Get permitted operations for a profile type.
    std::vector<OperationPermission> getPermittedOperations(
        WorkspaceType type) const;

    // Get resource budget for a profile type.
    ResourceBudget getResourceBudget(WorkspaceType type) const;

    // Check if an operation is permitted in a profile.
    bool isOperationPermitted(WorkspaceType type,
                               OperationPermission operation) const;

    // Cold restore a session from persistent state.
    bool coldRestoreSession(const std::string& session_id);

    // Persist a session's state.
    bool persistSession(const std::string& session_id);

    // Get statistics.
    WorkspaceStats getStats() const;

private:
    // Internal helpers
    std::string generateId();
    WorkspaceProfile createArchitectureProfile();
    WorkspaceProfile createImplementationProfile();
    WorkspaceProfile createDebuggingProfile();
    WorkspaceProfile createTestingProfile();
    WorkspaceProfile createPerformanceProfile();
    WorkspaceProfile createDocumentationProfile();
    WorkspaceProfile createNativeAssemblyProfile();
    WorkspaceProfile createModelDevelopmentProfile();
    WorkspaceProfile createCreativeGenerationProfile();
    WorkspaceProfile createGameDevelopmentProfile();

    // State
    mutable std::shared_mutex m_mutex;
    std::map<WorkspaceType, WorkspaceProfile> m_profiles;
    std::unordered_map<std::string, WorkspaceSession> m_sessions;
    std::optional<std::string> m_active_session_id;

    WorkspaceStats m_stats;
};

// ============================================================================
// Inline helpers
// ============================================================================

inline std::string SpecializedWorkspaceManager::generateId() {
    static uint64_t counter = 0;
    return "ws_" + std::to_string(++counter) + "_" +
           std::to_string(std::chrono::steady_clock::now()
                               .time_since_epoch()
                               .count());
}

} // namespace rawrxd::workspace
