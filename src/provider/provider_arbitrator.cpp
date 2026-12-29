// ============================================================================
// src/provider/provider_arbitrator.cpp — CP024: Provider Quality and Resource Arbitration
// ============================================================================
#include "provider/provider_arbitrator.h"

#include <algorithm>
#include <cctype>
#include <sstream>

namespace rawrxd::provider {

// ============================================================================
// Constructor / Destructor
// ============================================================================

ProviderArbitrator::ProviderArbitrator() = default;

ProviderArbitrator::~ProviderArbitrator() = default;

// ============================================================================
// Initialization
// ============================================================================

bool ProviderArbitrator::initialize() {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    m_stats = ProviderStats{};
    m_offline_mode = false;

    // Register built-in providers with their default capabilities
    registerBuiltinProviders();

    return true;
}

void ProviderArbitrator::registerBuiltinProviders() {
    // Genesis — persistent reasoning
    ProviderCapability genesis_reasoning;
    genesis_reasoning.capability_id = generateId();
    genesis_reasoning.provider_type = ProviderType::Genesis;
    genesis_reasoning.task_category = TaskCategory::Reasoning;
    genesis_reasoning.capability_name = "genesis_reasoning";
    genesis_reasoning.description = "Persistent symbolic reasoning and knowledge";
    genesis_reasoning.operational = true;
    genesis_reasoning.quality_score = 0.9;
    genesis_reasoning.latency_ms = 5.0;
    genesis_reasoning.cost_per_request = 0.0;
    genesis_reasoning.max_context_tokens = 100000;
    genesis_reasoning.supported_languages = {"asm", "cpp", "c", "ramf"};
    genesis_reasoning.last_measured = std::chrono::steady_clock::now();
    genesis_reasoning.measurement_count = 1;
    m_capabilities[genesis_reasoning.capability_id] = genesis_reasoning;
    m_offline_capable_providers.insert(ProviderType::Genesis);

    ProviderCapability genesis_ramf;
    genesis_ramf.capability_id = generateId();
    genesis_ramf.provider_type = ProviderType::Genesis;
    genesis_ramf.task_category = TaskCategory::Computation;
    genesis_ramf.capability_name = "genesis_ramf_persistence";
    genesis_ramf.description = "RAMF v4 durable knowledge persistence";
    genesis_ramf.operational = true;
    genesis_ramf.quality_score = 0.85;
    genesis_ramf.latency_ms = 3.0;
    genesis_ramf.cost_per_request = 0.0;
    genesis_ramf.max_context_tokens = 500000;
    genesis_ramf.supported_languages = {"ramf"};
    genesis_ramf.last_measured = std::chrono::steady_clock::now();
    genesis_ramf.measurement_count = 1;
    m_capabilities[genesis_ramf.capability_id] = genesis_ramf;

    // Deep2 — local model inference
    ProviderCapability deep2_inference;
    deep2_inference.capability_id = generateId();
    deep2_inference.provider_type = ProviderType::Deep2;
    deep2_inference.task_category = TaskCategory::Inference;
    deep2_inference.capability_name = "deep2_inference";
    deep2_inference.description = "Local model inference and token generation";
    deep2_inference.operational = true;
    deep2_inference.quality_score = 0.8;
    deep2_inference.latency_ms = 50.0;
    deep2_inference.cost_per_request = 0.001;
    deep2_inference.max_context_tokens = 32000;
    deep2_inference.supported_languages = {"cpp", "python", "text"};
    deep2_inference.last_measured = std::chrono::steady_clock::now();
    deep2_inference.measurement_count = 1;
    m_capabilities[deep2_inference.capability_id] = deep2_inference;
    m_offline_capable_providers.insert(ProviderType::Deep2);

    // HexMag — native model computation
    ProviderCapability hexmag_compute;
    hexmag_compute.capability_id = generateId();
    hexmag_compute.provider_type = ProviderType::HexMag;
    hexmag_compute.task_category = TaskCategory::Computation;
    hexmag_compute.capability_name = "hexmag_moe_compute";
    hexmag_compute.description = "Native MoE model computation";
    hexmag_compute.operational = true;
    hexmag_compute.quality_score = 0.85;
    hexmag_compute.latency_ms = 30.0;
    hexmag_compute.cost_per_request = 0.0005;
    hexmag_compute.max_context_tokens = 16000;
    hexmag_compute.supported_languages = {"asm", "cpp"};
    hexmag_compute.last_measured = std::chrono::steady_clock::now();
    hexmag_compute.measurement_count = 1;
    m_capabilities[hexmag_compute.capability_id] = hexmag_compute;
    m_offline_capable_providers.insert(ProviderType::HexMag);

    // REAP — resource-aware execution
    ProviderCapability reap_resource;
    reap_resource.capability_id = generateId();
    reap_resource.provider_type = ProviderType::REAP;
    reap_resource.task_category = TaskCategory::ResourceManagement;
    reap_resource.capability_name = "reap_resource_management";
    reap_resource.description = "Resource-aware execution and memory management";
    reap_resource.operational = true;
    reap_resource.quality_score = 0.9;
    reap_resource.latency_ms = 2.0;
    reap_resource.cost_per_request = 0.0;
    reap_resource.max_context_tokens = 10000;
    reap_resource.supported_languages = {"cpp", "asm"};
    reap_resource.last_measured = std::chrono::steady_clock::now();
    reap_resource.measurement_count = 1;
    m_capabilities[reap_resource.capability_id] = reap_resource;
    m_offline_capable_providers.insert(ProviderType::REAP);

    // Local — built-in editing capabilities
    ProviderCapability local_edit;
    local_edit.capability_id = generateId();
    local_edit.provider_type = ProviderType::Local;
    local_edit.task_category = TaskCategory::Editing;
    local_edit.capability_name = "local_editing";
    local_edit.description = "Built-in source editing operations";
    local_edit.operational = true;
    local_edit.quality_score = 0.95;
    local_edit.latency_ms = 1.0;
    local_edit.cost_per_request = 0.0;
    local_edit.max_context_tokens = 1000000;
    local_edit.supported_languages = {"cpp", "asm", "c", "h", "hpp", "py", "txt"};
    local_edit.last_measured = std::chrono::steady_clock::now();
    local_edit.measurement_count = 1;
    m_capabilities[local_edit.capability_id] = local_edit;
    m_offline_capable_providers.insert(ProviderType::Local);

    ProviderCapability local_complete;
    local_complete.capability_id = generateId();
    local_complete.provider_type = ProviderType::Local;
    local_complete.task_category = TaskCategory::Completion;
    local_complete.capability_name = "local_completion";
    local_complete.description = "Built-in semantic completion";
    local_complete.operational = true;
    local_complete.quality_score = 0.85;
    local_complete.latency_ms = 2.0;
    local_complete.cost_per_request = 0.0;
    local_complete.max_context_tokens = 100000;
    local_complete.supported_languages = {"cpp", "asm", "c"};
    local_complete.last_measured = std::chrono::steady_clock::now();
    local_complete.measurement_count = 1;
    m_capabilities[local_complete.capability_id] = local_complete;

    // Set provider statuses
    m_provider_status[ProviderType::Genesis] = ProviderStatus::Available;
    m_provider_status[ProviderType::Deep2] = ProviderStatus::Available;
    m_provider_status[ProviderType::HexMag] = ProviderStatus::Available;
    m_provider_status[ProviderType::REAP] = ProviderStatus::Available;
    m_provider_status[ProviderType::External] = ProviderStatus::Unknown;
    m_provider_status[ProviderType::Local] = ProviderStatus::Available;

    m_provider_quality[ProviderType::Genesis] = 0.9;
    m_provider_quality[ProviderType::Deep2] = 0.8;
    m_provider_quality[ProviderType::HexMag] = 0.85;
    m_provider_quality[ProviderType::REAP] = 0.9;
    m_provider_quality[ProviderType::Local] = 0.95;

    m_provider_latency[ProviderType::Genesis] = 5.0;
    m_provider_latency[ProviderType::Deep2] = 50.0;
    m_provider_latency[ProviderType::HexMag] = 30.0;
    m_provider_latency[ProviderType::REAP] = 2.0;
    m_provider_latency[ProviderType::Local] = 1.0;

    m_stats = ProviderStats{};
}

// ============================================================================
// Capability registration
// ============================================================================

void ProviderArbitrator::registerCapability(const ProviderCapability& capability) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);
    m_capabilities[capability.capability_id] = capability;
}

bool ProviderArbitrator::unregisterCapability(const std::string& capability_id) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);
    auto it = m_capabilities.find(capability_id);
    if (it != m_capabilities.end()) {
        m_capabilities.erase(it);
        return true;
    }
    return false;
}

// ============================================================================
// Provider status updates
// ============================================================================

void ProviderArbitrator::updateProviderStatus(ProviderType provider_type,
                                                ProviderStatus status,
                                                double quality_score,
                                                double latency_ms) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    m_provider_status[provider_type] = status;
    m_provider_quality[provider_type] = quality_score;
    m_provider_latency[provider_type] = latency_ms;

    // Update all capabilities for this provider
    for (auto& [_, cap] : m_capabilities) {
        if (cap.provider_type == provider_type) {
            cap.quality_score = quality_score;
            cap.latency_ms = latency_ms;
            cap.last_measured = std::chrono::steady_clock::now();
            cap.measurement_count++;

            // Operational status depends on provider being available
            cap.operational = (status == ProviderStatus::Available ||
                               status == ProviderStatus::Degraded);
        }
    }
}

// ============================================================================
// Task classification
// ============================================================================

TaskCategory ProviderArbitrator::classifyTask(const std::string& task_description,
                                                const std::string& /*context*/) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    std::string lower = task_description;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return std::tolower(c); });

    // Simple keyword-based classification
    if (lower.find("reason") != std::string::npos ||
        lower.find("knowledge") != std::string::npos ||
        lower.find("inquiry") != std::string::npos ||
        lower.find("query") != std::string::npos) {
        return TaskCategory::Reasoning;
    }

    if (lower.find("infer") != std::string::npos ||
        lower.find("predict") != std::string::npos ||
        lower.find("generate") != std::string::npos ||
        lower.find("token") != std::string::npos) {
        return TaskCategory::Inference;
    }

    if (lower.find("compute") != std::string::npos ||
        lower.find("moe") != std::string::npos ||
        lower.find("tensor") != std::string::npos) {
        return TaskCategory::Computation;
    }

    if (lower.find("resource") != std::string::npos ||
        lower.find("memory") != std::string::npos ||
        lower.find("budget") != std::string::npos ||
        lower.find("execution") != std::string::npos) {
        return TaskCategory::ResourceManagement;
    }

    if (lower.find("edit") != std::string::npos ||
        lower.find("modify") != std::string::npos ||
        lower.find("change") != std::string::npos) {
        return TaskCategory::Editing;
    }

    if (lower.find("complete") != std::string::npos ||
        lower.find("suggest") != std::string::npos) {
        return TaskCategory::Completion;
    }

    if (lower.find("refactor") != std::string::npos ||
        lower.find("rename") != std::string::npos) {
        return TaskCategory::Refactoring;
    }

    if (lower.find("test") != std::string::npos ||
        lower.find("verify") != std::string::npos) {
        return TaskCategory::Testing;
    }

    if (lower.find("preview") != std::string::npos ||
        lower.find("launch") != std::string::npos ||
        lower.find("run") != std::string::npos) {
        return TaskCategory::Preview;
    }

    return TaskCategory::Unknown;
}

// ============================================================================
// Provider selection
// ============================================================================

std::optional<ProviderSelection> ProviderArbitrator::selectProvider(
    TaskCategory task_category,
    const ResourceBudget& budget,
    bool allow_offline,
    const std::vector<ProviderType>& excluded_providers) {

    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto start = std::chrono::steady_clock::now();

    m_stats.total_selections++;

    // Find all operational capabilities for this task category
    std::vector<const ProviderCapability*> candidates;
    for (const auto& [_, cap] : m_capabilities) {
        if (cap.task_category != task_category) continue;
        if (!cap.operational) continue;

        // Check excluded providers
        bool excluded = false;
        for (const auto& excluded_type : excluded_providers) {
            if (cap.provider_type == excluded_type) {
                excluded = true;
                break;
            }
        }
        if (excluded) continue;

        // Check offline mode
        if (m_offline_mode && !allow_offline) {
            if (m_offline_capable_providers.find(cap.provider_type) ==
                m_offline_capable_providers.end()) {
                continue;
            }
        }

        // Check budget fit
        if (!fitsBudget(cap, budget)) continue;

        candidates.push_back(&cap);
    }

    if (candidates.empty()) {
        m_stats.unavailable_rejections++;
        return std::nullopt;
    }

    // Score and sort candidates
    std::vector<std::pair<double, const ProviderCapability*>> scored;
    for (const auto* cap : candidates) {
        double score = computeSelectionScore(*cap, budget);
        scored.emplace_back(score, cap);
    }

    std::sort(scored.begin(), scored.end(),
              [](const auto& a, const auto& b) {
                  return a.first > b.first;
              });

    const auto* best = scored[0].second;

    ProviderSelection selection;
    selection.provider_type = best->provider_type;
    selection.provider_name = best->capability_name;
    selection.capability_id = best->capability_id;
    selection.confidence = scored[0].first;
    selection.estimated_latency_ms = best->latency_ms;
    selection.estimated_cost = best->cost_per_request;
    selection.reasoning = "Selected " + best->capability_name +
                          " for " + std::to_string(static_cast<int>(task_category)) +
                          " with score " + std::to_string(selection.confidence);
    selection.offline_capable =
        (m_offline_capable_providers.find(best->provider_type) !=
         m_offline_capable_providers.end());

    m_stats.successful_selections++;
    m_stats.provider_selection_counts[best->capability_name]++;
    m_stats.provider_quality_scores[best->capability_name] = best->quality_score;

    auto end = std::chrono::steady_clock::now();
    double us = std::chrono::duration<double, std::micro>(end - start).count();
    m_stats.avg_selection_time_us =
        (m_stats.avg_selection_time_us * 0.9) + (us * 0.1);

    return selection;
}

std::optional<ProviderSelection> ProviderArbitrator::selectCapability(
    const std::string& capability_id,
    const ResourceBudget& budget) {

    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_capabilities.find(capability_id);
    if (it == m_capabilities.end()) {
        return std::nullopt;
    }

    const auto& cap = it->second;

    if (!cap.operational) {
        m_stats.unavailable_rejections++;
        return std::nullopt;
    }

    if (!fitsBudget(cap, budget)) {
        return std::nullopt;
    }

    ProviderSelection selection;
    selection.provider_type = cap.provider_type;
    selection.provider_name = cap.capability_name;
    selection.capability_id = cap.capability_id;
    selection.confidence = cap.quality_score;
    selection.estimated_latency_ms = cap.latency_ms;
    selection.estimated_cost = cap.cost_per_request;
    selection.reasoning = "Selected specific capability: " + cap.capability_name;
    selection.offline_capable =
        (m_offline_capable_providers.find(cap.provider_type) !=
         m_offline_capable_providers.end());

    return selection;
}

// ============================================================================
// Outcome recording
// ============================================================================

void ProviderArbitrator::recordSelectionOutcome(const std::string& capability_id,
                                                  bool success,
                                                  double actual_latency_ms,
                                                  double actual_cost) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_capabilities.find(capability_id);
    if (it == m_capabilities.end()) {
        return;
    }

    auto& cap = it->second;

    // Update quality score with exponential moving average
    double alpha = 0.1;
    double new_quality = success ? 1.0 : 0.0;
    cap.quality_score = (cap.quality_score * (1.0 - alpha)) + (new_quality * alpha);

    // Update latency
    cap.latency_ms = (cap.latency_ms * (1.0 - alpha)) +
                     (actual_latency_ms * alpha);

    cap.measurement_count++;
    cap.last_measured = std::chrono::steady_clock::now();

    if (success) {
        // No additional action needed
    } else {
        m_stats.provider_selection_counts[cap.capability_name]++;
    }
}

// ============================================================================
// Queries
// ============================================================================

std::vector<ProviderCapability> ProviderArbitrator::getCapabilities(
    ProviderType provider_type) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<ProviderCapability> result;
    for (const auto& [_, cap] : m_capabilities) {
        if (cap.provider_type == provider_type) {
            result.push_back(cap);
        }
    }
    return result;
}

std::vector<ProviderCapability> ProviderArbitrator::getOperationalCapabilities(
    TaskCategory task_category) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<ProviderCapability> result;
    for (const auto& [_, cap] : m_capabilities) {
        if (cap.task_category == task_category && cap.operational) {
            result.push_back(cap);
        }
    }
    return result;
}

bool ProviderArbitrator::isOfflineCapable(ProviderType provider_type) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);
    return m_offline_capable_providers.find(provider_type) !=
           m_offline_capable_providers.end();
}

// ============================================================================
// Statistics
// ============================================================================

ProviderStats ProviderArbitrator::getStats() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);
    return m_stats;
}

// ============================================================================
// Offline mode
// ============================================================================

void ProviderArbitrator::setOfflineMode(bool offline) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);
    m_offline_mode = offline;
}

// ============================================================================
// Internal helpers
// ============================================================================

double ProviderArbitrator::computeSelectionScore(
    const ProviderCapability& cap,
    const ResourceBudget& /*budget*/) const {

    // Score based on quality, latency (inverse), and cost (inverse)
    double quality_component = cap.quality_score * 0.5;
    double latency_component = (1.0 / (1.0 + cap.latency_ms / 100.0)) * 0.3;
    double cost_component = (1.0 / (1.0 + cap.cost_per_request * 1000.0)) * 0.2;

    return quality_component + latency_component + cost_component;
}

bool ProviderArbitrator::fitsBudget(const ProviderCapability& cap,
                                     const ResourceBudget& budget) const {
    // Check if provider fits within resource budget
    // Simple heuristic: if budget is zero (unlimited), always fits
    if (budget.max_memory_bytes == 0 &&
        budget.max_cpu_time_ms == 0 &&
        budget.max_execution_time_ms == 0) {
        return true;
    }

    // In production, this would check actual resource requirements
    // against the budget constraints
    return true;
}

} // namespace rawrxd::provider
