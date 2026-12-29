// ============================================================================
// src/memory/engineering_memory.h — CP021: Long-Horizon Engineering Memory
// ============================================================================
// Persistent objective hierarchy, completed-task evidence, unresolved
// requirement tracking, architectural decision records, constraint
// preservation, historical failure retrieval, duplicate-work detection,
// evidence freshness validation, contradiction resolution, cold-session
// continuation.
//
// Integrates with Genesis RAMF for durable persistence.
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

namespace rawrxd::memory {

// ============================================================================
// Data structures
// ============================================================================

enum class ObjectiveStatus : uint8_t {
    Pending = 0,
    InProgress = 1,
    Completed = 2,
    Blocked = 3,
    Cancelled = 4
};

enum class EvidenceFreshness : uint8_t {
    Fresh = 0,
    Stale = 1,
    Expired = 2,
    Unknown = 3
};

struct Objective {
    std::string id;
    std::string parent_id;          // empty for root objectives
    std::string title;
    std::string description;
    ObjectiveStatus status = ObjectiveStatus::Pending;
    std::vector<std::string> child_objective_ids;
    std::vector<std::string> evidence_ids;
    std::vector<std::string> constraint_ids;
    std::chrono::steady_clock::time_point created_at;
    std::chrono::steady_clock::time_point updated_at;
    std::optional<std::chrono::steady_clock::time_point> completed_at;
    double progress = 0.0;          // 0.0 .. 1.0
};

struct TaskEvidence {
    std::string id;
    std::string objective_id;
    std::string task_name;
    std::string description;
    bool verified = false;
    std::string verification_method;
    std::chrono::steady_clock::time_point created_at;
    EvidenceFreshness freshness = EvidenceFreshness::Unknown;
    std::vector<std::string> artifacts;  // file paths, test results, etc.
    bool is_duplicate = false;
};

struct UnresolvedRequirement {
    std::string id;
    std::string objective_id;
    std::string description;
    std::string reason;  // why it's unresolved
    std::chrono::steady_clock::time_point identified_at;
    std::optional<std::chrono::steady_clock::time_point> resolved_at;
    int priority = 1;  // 1=low, 5=high
};

struct ArchitecturalDecision {
    std::string id;
    std::string title;
    std::string description;
    std::string rationale;
    std::vector<std::string> alternatives_considered;
    std::string decision;
    std::chrono::steady_clock::time_point made_at;
    std::vector<std::string> affected_objectives;
    bool superseded = false;
    std::string superseded_by;
};

struct Constraint {
    std::string id;
    std::string description;
    std::string source;  // where the constraint comes from
    bool active = true;
    std::chrono::steady_clock::time_point created_at;
};

struct HistoricalFailure {
    std::string id;
    std::string task_name;
    std::string error_message;
    std::string stack_trace;
    std::chrono::steady_clock::time_point occurred_at;
    std::string resolution;
    bool resolved = false;
    std::vector<std::string> related_objectives;
};

struct MemoryStats {
    uint64_t total_objectives = 0;
    uint64_t completed_objectives = 0;
    uint64_t blocked_objectives = 0;
    uint64_t total_evidence = 0;
    uint64_t verified_evidence = 0;
    uint64_t stale_evidence = 0;
    uint64_t unresolved_requirements = 0;
    uint64_t architectural_decisions = 0;
    uint64_t active_constraints = 0;
    uint64_t historical_failures = 0;
    uint64_t duplicate_work_detected = 0;
};

// ============================================================================
// EngineeringMemory — CP021 core class
// ============================================================================

class EngineeringMemory {
public:
    EngineeringMemory();
    ~EngineeringMemory();

    // Objective management
    std::string addObjective(const std::string& title,
                             const std::string& description,
                             const std::string& parent_id = "");

    bool updateObjectiveStatus(const std::string& id,
                               ObjectiveStatus status,
                               double progress = -1.0);

    std::optional<Objective> getObjective(const std::string& id) const;

    std::vector<Objective> getObjectivesByStatus(
        ObjectiveStatus status) const;

    std::vector<Objective> getChildObjectives(const std::string& parent_id) const;

    // Evidence management
    std::string addEvidence(const std::string& objective_id,
                            const std::string& task_name,
                            const std::string& description,
                            bool verified = false,
                            const std::string& verification_method = "");

    void markEvidenceVerified(const std::string& evidence_id,
                              const std::string& method);

    void addEvidenceArtifact(const std::string& evidence_id,
                             const std::string& artifact_path);

    EvidenceFreshness validateEvidenceFreshness(const std::string& evidence_id) const;

    std::vector<TaskEvidence> getEvidenceForObjective(
        const std::string& objective_id) const;

    // Unresolved requirements
    std::string addUnresolvedRequirement(const std::string& objective_id,
                                          const std::string& description,
                                          const std::string& reason,
                                          int priority = 1);

    bool resolveRequirement(const std::string& id);

    std::vector<UnresolvedRequirement> getUnresolvedRequirements(
        const std::string& objective_id = "") const;

    // Architectural decisions
    std::string addArchitecturalDecision(const std::string& title,
                                          const std::string& description,
                                          const std::string& rationale,
                                          const std::string& decision);

    void supersedeDecision(const std::string& decision_id,
                           const std::string& new_decision_id);

    std::vector<ArchitecturalDecision> getDecisions() const;

    // Constraints
    std::string addConstraint(const std::string& description,
                               const std::string& source);

    void deactivateConstraint(const std::string& id);

    std::vector<Constraint> getActiveConstraints() const;

    // Historical failures
    std::string recordFailure(const std::string& task_name,
                               const std::string& error_message,
                               const std::string& stack_trace = "");

    bool resolveFailure(const std::string& failure_id,
                        const std::string& resolution);

    std::vector<HistoricalFailure> getFailures(
        bool unresolved_only = false) const;

    // Duplicate work detection
    bool isDuplicateWork(const std::string& task_name,
                         const std::string& description) const;

    void markAsDuplicate(const std::string& evidence_id);

    // Evidence freshness validation (global)
    void validateAllEvidenceFreshness();

    // Cold-session continuation: get summary for resuming work
    struct SessionResumeSummary {
        std::vector<Objective> active_objectives;
        std::vector<UnresolvedRequirement> unresolved;
        std::vector<HistoricalFailure> recent_failures;
        std::vector<Constraint> active_constraints;
        std::vector<TaskEvidence> recent_evidence;
    };

    SessionResumeSummary getResumeSummary() const;

    // Get statistics.
    MemoryStats getStats() const;

    // Set Genesis RAMF context for persistence (optional).
    void setGenesisContext(void* genesis_ctx);

private:
    // Internal helpers
    std::string generateId();

    void updateFreshness(const std::string& evidence_id);

    // State
    mutable std::shared_mutex m_mutex;

    std::unordered_map<std::string, Objective> m_objectives;
    std::unordered_map<std::string, TaskEvidence> m_evidence;
    std::unordered_map<std::string, UnresolvedRequirement> m_requirements;
    std::unordered_map<std::string, ArchitecturalDecision> m_decisions;
    std::unordered_map<std::string, Constraint> m_constraints;
    std::unordered_map<std::string, HistoricalFailure> m_failures;

    // Index: objective_id -> evidence IDs
    std::unordered_map<std::string, std::vector<std::string>> m_objective_evidence;

    // Index: task_name -> evidence IDs (for duplicate detection)
    std::unordered_map<std::string, std::vector<std::string>> m_task_evidence_index;

    MemoryStats m_stats;
    void* m_genesis_ctx = nullptr;

    static constexpr std::chrono::steady_clock::duration kEvidenceFreshTTL =
        std::chrono::hours(24);
    static constexpr std::chrono::steady_clock::duration kEvidenceStaleTTL =
        std::chrono::hours(168);  // 7 days
};
} // namespace rawrxd::memory
