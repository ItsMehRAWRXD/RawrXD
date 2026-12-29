// ============================================================================
// src/memory/engineering_memory.cpp — CP021: Long-Horizon Engineering Memory
// ============================================================================
#include "memory/engineering_memory.h"

#include <algorithm>
#include <sstream>

namespace rawrxd::memory {

// ============================================================================
// Constructor / Destructor
// ============================================================================

EngineeringMemory::EngineeringMemory() = default;

EngineeringMemory::~EngineeringMemory() = default;

// ============================================================================
// Internal helpers
// ============================================================================

std::string EngineeringMemory::generateId() {
    static uint64_t counter = 0;
    return "id_" + std::to_string(++counter) + "_" +
           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
}

void EngineeringMemory::updateFreshness(const std::string& evidence_id) {
    auto it = m_evidence.find(evidence_id);
    if (it == m_evidence.end()) return;

    auto now = std::chrono::steady_clock::now();
    auto age = now - it->second.created_at;

    if (age < kEvidenceFreshTTL) {
        it->second.freshness = EvidenceFreshness::Fresh;
    } else if (age < kEvidenceStaleTTL) {
        it->second.freshness = EvidenceFreshness::Stale;
    } else {
        it->second.freshness = EvidenceFreshness::Expired;
    }
}

// ============================================================================
// Objective management
// ============================================================================

std::string EngineeringMemory::addObjective(const std::string& title,
                                             const std::string& description,
                                             const std::string& parent_id) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    Objective obj;
    obj.id = generateId();
    obj.title = title;
    obj.description = description;
    obj.parent_id = parent_id;
    obj.status = ObjectiveStatus::Pending;
    obj.created_at = std::chrono::steady_clock::now();
    obj.updated_at = obj.created_at;
    obj.progress = 0.0;

    m_objectives[obj.id] = obj;

    if (!parent_id.empty()) {
        auto parent_it = m_objectives.find(parent_id);
        if (parent_it != m_objectives.end()) {
            parent_it->second.child_objective_ids.push_back(obj.id);
        }
    }

    m_stats.total_objectives++;
    return obj.id;
}

bool EngineeringMemory::updateObjectiveStatus(const std::string& id,
                                               ObjectiveStatus status,
                                               double progress) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_objectives.find(id);
    if (it == m_objectives.end()) {
        return false;
    }

    it->second.status = status;
    it->second.updated_at = std::chrono::steady_clock::now();

    if (progress >= 0.0 && progress <= 1.0) {
        it->second.progress = progress;
    }

    if (status == ObjectiveStatus::Completed) {
        it->second.completed_at = std::chrono::steady_clock::now();
        m_stats.completed_objectives++;
    } else if (status == ObjectiveStatus::Blocked) {
        m_stats.blocked_objectives++;
    }

    return true;
}

std::optional<Objective> EngineeringMemory::getObjective(
    const std::string& id) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_objectives.find(id);
    if (it != m_objectives.end()) {
        return it->second;
    }
    return std::nullopt;
}

std::vector<Objective> EngineeringMemory::getObjectivesByStatus(
    ObjectiveStatus status) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<Objective> result;
    for (const auto& [_, obj] : m_objectives) {
        if (obj.status == status) {
            result.push_back(obj);
        }
    }
    return result;
}

std::vector<Objective> EngineeringMemory::getChildObjectives(
    const std::string& parent_id) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_objectives.find(parent_id);
    if (it == m_objectives.end()) {
        return {};
    }

    std::vector<Objective> result;
    for (const auto& child_id : it->second.child_objective_ids) {
        auto child_it = m_objectives.find(child_id);
        if (child_it != m_objectives.end()) {
            result.push_back(child_it->second);
        }
    }
    return result;
}

// ============================================================================
// Evidence management
// ============================================================================

std::string EngineeringMemory::addEvidence(const std::string& objective_id,
                                            const std::string& task_name,
                                            const std::string& description,
                                            bool verified,
                                            const std::string& verification_method) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    TaskEvidence ev;
    ev.id = generateId();
    ev.objective_id = objective_id;
    ev.task_name = task_name;
    ev.description = description;
    ev.verified = verified;
    ev.verification_method = verification_method;
    ev.created_at = std::chrono::steady_clock::now();
    ev.freshness = EvidenceFreshness::Fresh;

    m_evidence[ev.id] = ev;

    if (!objective_id.empty()) {
        m_objective_evidence[objective_id].push_back(ev.id);
    }

    m_task_evidence_index[task_name].push_back(ev.id);

    m_stats.total_evidence++;
    if (verified) {
        m_stats.verified_evidence++;
    }

    return ev.id;
}

void EngineeringMemory::markEvidenceVerified(const std::string& evidence_id,
                                              const std::string& method) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_evidence.find(evidence_id);
    if (it != m_evidence.end()) {
        it->second.verified = true;
        it->second.verification_method = method;
        m_stats.verified_evidence++;
    }
}

void EngineeringMemory::addEvidenceArtifact(const std::string& evidence_id,
                                             const std::string& artifact_path) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_evidence.find(evidence_id);
    if (it != m_evidence.end()) {
        it->second.artifacts.push_back(artifact_path);
    }
}

EvidenceFreshness EngineeringMemory::validateEvidenceFreshness(
    const std::string& evidence_id) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_evidence.find(evidence_id);
    if (it == m_evidence.end()) {
        return EvidenceFreshness::Unknown;
    }

    updateFreshness(const_cast<std::string&>(evidence_id));
    return it->second.freshness;
}

std::vector<TaskEvidence> EngineeringMemory::getEvidenceForObjective(
    const std::string& objective_id) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<TaskEvidence> result;
    auto it = m_objective_evidence.find(objective_id);
    if (it == m_objective_evidence.end()) {
        return result;
    }

    for (const auto& ev_id : it->second) {
        auto ev_it = m_evidence.find(ev_id);
        if (ev_it != m_evidence.end()) {
            result.push_back(ev_it->second);
        }
    }
    return result;
}

// ============================================================================
// Unresolved requirements
// ============================================================================

std::string EngineeringMemory::addUnresolvedRequirement(
    const std::string& objective_id,
    const std::string& description,
    const std::string& reason,
    int priority) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    UnresolvedRequirement req;
    req.id = generateId();
    req.objective_id = objective_id;
    req.description = description;
    req.reason = reason;
    req.identified_at = std::chrono::steady_clock::now();
    req.priority = priority;

    m_requirements[req.id] = req;
    m_stats.unresolved_requirements++;

    return req.id;
}

bool EngineeringMemory::resolveRequirement(const std::string& id) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_requirements.find(id);
    if (it == m_requirements.end()) {
        return false;
    }

    it->second.resolved_at = std::chrono::steady_clock::now();
    m_stats.unresolved_requirements =
        (m_stats.unresolved_requirements > 0) ? m_stats.unresolved_requirements - 1 : 0;

    return true;
}

std::vector<UnresolvedRequirement> EngineeringMemory::getUnresolvedRequirements(
    const std::string& objective_id) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<UnresolvedRequirement> result;
    for (const auto& [_, req] : m_requirements) {
        if (objective_id.empty() || req.objective_id == objective_id) {
            if (!req.resolved_at.has_value()) {
                result.push_back(req);
            }
        }
    }
    return result;
}

// ============================================================================
// Architectural decisions
// ============================================================================

std::string EngineeringMemory::addArchitecturalDecision(
    const std::string& title,
    const std::string& description,
    const std::string& rationale,
    const std::string& decision) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    ArchitecturalDecision ad;
    ad.id = generateId();
    ad.title = title;
    ad.description = description;
    ad.rationale = rationale;
    ad.decision = decision;
    ad.made_at = std::chrono::steady_clock::now();
    ad.superseded = false;

    m_decisions[ad.id] = ad;
    m_stats.architectural_decisions++;

    return ad.id;
}

void EngineeringMemory::supersedeDecision(const std::string& decision_id,
                                           const std::string& new_decision_id) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_decisions.find(decision_id);
    if (it != m_decisions.end()) {
        it->second.superseded = true;
        it->second.superseded_by = new_decision_id;
    }
}

std::vector<ArchitecturalDecision> EngineeringMemory::getDecisions() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<ArchitecturalDecision> result;
    for (const auto& [_, d] : m_decisions) {
        result.push_back(d);
    }
    return result;
}

// ============================================================================
// Constraints
// ============================================================================

std::string EngineeringMemory::addConstraint(const std::string& description,
                                              const std::string& source) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    Constraint c;
    c.id = generateId();
    c.description = description;
    c.source = source;
    c.active = true;
    c.created_at = std::chrono::steady_clock::now();

    m_constraints[c.id] = c;
    m_stats.active_constraints++;

    return c.id;
}

void EngineeringMemory::deactivateConstraint(const std::string& id) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_constraints.find(id);
    if (it != m_constraints.end()) {
        it->second.active = false;
        m_stats.active_constraints =
            (m_stats.active_constraints > 0) ? m_stats.active_constraints - 1 : 0;
    }
}

std::vector<Constraint> EngineeringMemory::getActiveConstraints() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<Constraint> result;
    for (const auto& [_, c] : m_constraints) {
        if (c.active) {
            result.push_back(c);
        }
    }
    return result;
}

// ============================================================================
// Historical failures
// ============================================================================

std::string EngineeringMemory::recordFailure(const std::string& task_name,
                                              const std::string& error_message,
                                              const std::string& stack_trace) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    HistoricalFailure f;
    f.id = generateId();
    f.task_name = task_name;
    f.error_message = error_message;
    f.stack_trace = stack_trace;
    f.occurred_at = std::chrono::steady_clock::now();
    f.resolved = false;

    m_failures[f.id] = f;
    m_stats.historical_failures++;

    return f.id;
}

bool EngineeringMemory::resolveFailure(const std::string& failure_id,
                                        const std::string& resolution) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_failures.find(failure_id);
    if (it == m_failures.end()) {
        return false;
    }

    it->second.resolved = true;
    it->second.resolution = resolution;
    return true;
}

std::vector<HistoricalFailure> EngineeringMemory::getFailures(
    bool unresolved_only) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<HistoricalFailure> result;
    for (const auto& [_, f] : m_failures) {
        if (unresolved_only && f.resolved) continue;
        result.push_back(f);
    }
    return result;
}

// ============================================================================
// Duplicate work detection
// ============================================================================

bool EngineeringMemory::isDuplicateWork(const std::string& task_name,
                                         const std::string& /*description*/) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_task_evidence_index.find(task_name);
    if (it != m_task_evidence_index.end() && !it->second.empty()) {
        // Check if any evidence for this task is verified
        for (const auto& ev_id : it->second) {
            auto ev_it = m_evidence.find(ev_id);
            if (ev_it != m_evidence.end() && ev_it->second.verified) {
                return true;
            }
        }
    }
    return false;
}

void EngineeringMemory::markAsDuplicate(const std::string& evidence_id) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_evidence.find(evidence_id);
    if (it != m_evidence.end()) {
        it->second.is_duplicate = true;
        m_stats.duplicate_work_detected++;
    }
}

// ============================================================================
// Evidence freshness validation (global)
// ============================================================================

void EngineeringMemory::validateAllEvidenceFreshness() {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto now = std::chrono::steady_clock::now();
    uint64_t stale_count = 0;

    for (auto& [_, ev] : m_evidence) {
        auto age = now - ev.created_at;
        if (age < kEvidenceFreshTTL) {
            ev.freshness = EvidenceFreshness::Fresh;
        } else if (age < kEvidenceStaleTTL) {
            ev.freshness = EvidenceFreshness::Stale;
            stale_count++;
        } else {
            ev.freshness = EvidenceFreshness::Expired;
            stale_count++;
        }
    }

    m_stats.stale_evidence = stale_count;
}

// ============================================================================
// Cold-session continuation
// ============================================================================

EngineeringMemory::SessionResumeSummary EngineeringMemory::getResumeSummary() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    SessionResumeSummary summary;

    // Active objectives (in progress or pending)
    for (const auto& [_, obj] : m_objectives) {
        if (obj.status == ObjectiveStatus::InProgress ||
            obj.status == ObjectiveStatus::Pending) {
            summary.active_objectives.push_back(obj);
        }
    }

    // Unresolved requirements
    for (const auto& [_, req] : m_requirements) {
        if (!req.resolved_at.has_value()) {
            summary.unresolved.push_back(req);
        }
    }

    // Recent failures (unresolved)
    for (const auto& [_, f] : m_failures) {
        if (!f.resolved) {
            summary.recent_failures.push_back(f);
        }
    }

    // Active constraints
    for (const auto& [_, c] : m_constraints) {
        if (c.active) {
            summary.active_constraints.push_back(c);
        }
    }

    // Recent evidence (verified)
    for (const auto& [_, ev] : m_evidence) {
        if (ev.verified) {
            summary.recent_evidence.push_back(ev);
        }
    }

    return summary;
}

// ============================================================================
// Statistics
// ============================================================================

MemoryStats EngineeringMemory::getStats() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);
    return m_stats;
}

// ============================================================================
// Genesis context
// ============================================================================

void EngineeringMemory::setGenesisContext(void* genesis_ctx) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);
    m_genesis_ctx = genesis_ctx;
}

} // namespace rawrxd::memory
