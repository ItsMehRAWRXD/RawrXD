// ============================================================================
// src/provider/provider_arbitrator.h — CP024: Provider Quality and Resource Arbitration
// ============================================================================
// Provider capability registry, task classification, measured response quality,
// CPU/GPU/memory budgets, latency and cost-aware selection, explicit fallback
// policies, offline execution mode, historical performance tracking.
//
// Connects to Genesis (reasoning), Deep2 (inference), HexMag (computation),
// REAP (resource management) and optionally configured external providers.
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

namespace rawrxd::provider {

// ============================================================================
// Data structures
// ============================================================================

enum class ProviderType : uint8_t {
    Genesis = 0,      // Persistent reasoning and knowledge
    Deep2 = 1,        // Local model inference
    HexMag = 2,       // Native model computation
    REAP = 3,         // Resource-aware execution
    External = 4,     // Configured external service
    Local = 5         // Local built-in capability
};

enum class TaskCategory : uint8_t {
    Reasoning = 0,
    Inference = 1,
    Computation = 2,
    ResourceManagement = 3,
    Editing = 4,
    Completion = 5,
    Refactoring = 6,
    Testing = 7,
    Preview = 8,
    Unknown = 9
};

enum class ProviderStatus : uint8_t {
    Available = 0,
    Degraded = 1,
    Unavailable = 2,
    Offline = 3,
    Unknown = 4
};

struct ProviderCapability {
    std::string capability_id;
    ProviderType provider_type;
    TaskCategory task_category;
    std::string capability_name;
    std::string description;
    bool operational = false;  // Genuinely operational, not just registered
    double quality_score = 0.0;  // 0.0 .. 1.0
    double latency_ms = 0.0;
    double cost_per_request = 0.0;
    uint64_t max_context_tokens = 0;
    std::vector<std::string> supported_languages;
    std::chrono::steady_clock::time_point last_measured;
    int measurement_count = 0;
};

struct ResourceBudget {
    uint64_t max_memory_bytes = 0;
    uint64_t max_cpu_time_ms = 0;
    uint64_t max_gpu_memory_bytes = 0;
    uint64_t max_disk_io_bytes = 0;
    uint64_t max_network_bytes = 0;
    uint64_t max_execution_time_ms = 0;
};

struct ProviderSelection {
    ProviderType provider_type;
    std::string provider_name;
    std::string capability_id;
    double confidence = 0.0;
    double estimated_latency_ms = 0.0;
    double estimated_cost = 0.0;
    std::string reasoning;
    bool offline_capable = false;
};

struct ProviderStats {
    uint64_t total_selections = 0;
    uint64_t successful_selections = 0;
    uint64_t fallback_selections = 0;
    uint64_t unavailable_rejections = 0;
    uint64_t offline_selections = 0;
    std::map<std::string, uint64_t> provider_selection_counts;
    std::map<std::string, double> provider_quality_scores;
    double avg_selection_time_us = 0.0;
};

// ============================================================================
// ProviderArbitrator — CP024 core class
// ============================================================================

class ProviderArbitrator {
public:
    ProviderArbitrator();
    ~ProviderArbitrator();

    // Initialize the arbitrator.
    bool initialize();

    // Register a provider capability.
    void registerCapability(const ProviderCapability& capability);

    // Unregister a capability by ID.
    bool unregisterCapability(const std::string& capability_id);

    // Update provider status and quality measurements.
    void updateProviderStatus(ProviderType provider_type,
                               ProviderStatus status,
                               double quality_score,
                               double latency_ms);

    // Classify a task into a category.
    TaskCategory classifyTask(const std::string& task_description,
                               const std::string& context = "");

    // Select the best provider for a task category within resource budget.
    std::optional<ProviderSelection> selectProvider(
        TaskCategory task_category,
        const ResourceBudget& budget,
        bool allow_offline = true,
        const std::vector<ProviderType>& excluded_providers = {});

    // Select provider for a specific capability ID.
    std::optional<ProviderSelection> selectCapability(
        const std::string& capability_id,
        const ResourceBudget& budget);

    // Record the outcome of a provider selection (for quality tracking).
    void recordSelectionOutcome(const std::string& capability_id,
                                 bool success,
                                 double actual_latency_ms,
                                 double actual_cost);

    // Get all capabilities for a provider type.
    std::vector<ProviderCapability> getCapabilities(
        ProviderType provider_type) const;

    // Get all operational capabilities for a task category.
    std::vector<ProviderCapability> getOperationalCapabilities(
        TaskCategory task_category) const;

    // Check if a provider type is available offline.
    bool isOfflineCapable(ProviderType provider_type) const;

    // Get statistics.
    ProviderStats getStats() const;

    // Set offline mode (restricts to offline-capable providers).
    void setOfflineMode(bool offline);

    // Is offline mode active?
    bool isOfflineMode() const { return m_offline_mode; }

private:
    // Internal helpers
    std::string generateId();
    double computeSelectionScore(const ProviderCapability& cap,
                                  const ResourceBudget& budget) const;
    bool fitsBudget(const ProviderCapability& cap,
                     const ResourceBudget& budget) const;

    // State
    mutable std::shared_mutex m_mutex;

    std::unordered_map<std::string, ProviderCapability> m_capabilities;
    std::map<ProviderType, ProviderStatus> m_provider_status;
    std::map<ProviderType, double> m_provider_quality;
    std::map<ProviderType, double> m_provider_latency;
    std::set<ProviderType> m_offline_capable_providers;

    ProviderStats m_stats;
    bool m_offline_mode = false;
};

// ============================================================================
// Inline helpers
// ============================================================================

inline std::string ProviderArbitrator::generateId() {
    static uint64_t counter = 0;
    return "cap_" + std::to_string(++counter) + "_" +
           std::to_string(std::chrono::steady_clock::now()
                               .time_since_epoch()
                               .count());
}

} // namespace rawrxd::provider
