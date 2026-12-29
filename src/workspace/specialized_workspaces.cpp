// ============================================================================
// src/workspace/specialized_workspaces.cpp — CP026: Specialized Engineering Workspaces
// ============================================================================
#include "workspace/specialized_workspaces.h"

#include <algorithm>

namespace rawrxd::workspace {

// ============================================================================
// Constructor / Destructor
// ============================================================================

SpecializedWorkspaceManager::SpecializedWorkspaceManager() = default;

SpecializedWorkspaceManager::~SpecializedWorkspaceManager() = default;

// ============================================================================
// Initialization
// ============================================================================

bool SpecializedWorkspaceManager::initialize() {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    m_stats = WorkspaceStats{};
    m_active_session_id = std::nullopt;

    // Register all ten standard profiles
    registerStandardProfiles();

    return true;
}

void SpecializedWorkspaceManager::registerStandardProfiles() {
    m_profiles[WorkspaceType::Architecture] = createArchitectureProfile();
    m_profiles[WorkspaceType::Implementation] = createImplementationProfile();
    m_profiles[WorkspaceType::Debugging] = createDebuggingProfile();
    m_profiles[WorkspaceType::Testing] = createTestingProfile();
    m_profiles[WorkspaceType::Performance] = createPerformanceProfile();
    m_profiles[WorkspaceType::Documentation] = createDocumentationProfile();
    m_profiles[WorkspaceType::NativeAssembly] = createNativeAssemblyProfile();
    m_profiles[WorkspaceType::ModelDevelopment] = createModelDevelopmentProfile();
    m_profiles[WorkspaceType::CreativeGeneration] = createCreativeGenerationProfile();
    m_profiles[WorkspaceType::GameDevelopment] = createGameDevelopmentProfile();

    m_stats.profiles_registered = m_profiles.size();
}

// ============================================================================
// Profile queries
// ============================================================================

std::optional<WorkspaceProfile> SpecializedWorkspaceManager::getProfile(
    WorkspaceType type) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_profiles.find(type);
    if (it != m_profiles.end()) {
        return it->second;
    }
    return std::nullopt;
}

std::vector<WorkspaceProfile> SpecializedWorkspaceManager::getAllProfiles() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<WorkspaceProfile> result;
    for (const auto& [_, profile] : m_profiles) {
        result.push_back(profile);
    }
    return result;
}

// ============================================================================
// Session management
// ============================================================================

std::string SpecializedWorkspaceManager::createSession(
    WorkspaceType type,
    const std::string& workspace_path) {

    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto profile_it = m_profiles.find(type);
    if (profile_it == m_profiles.end()) {
        return "";
    }

    WorkspaceSession session;
    session.session_id = generateId();
    session.type = type;
    session.workspace_path = workspace_path;
    session.active = false;
    session.started_at = std::chrono::steady_clock::now();

    m_sessions[session.session_id] = session;
    m_stats.sessions_created++;

    return session.session_id;
}

bool SpecializedWorkspaceManager::activateSession(
    const std::string& session_id) {

    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_sessions.find(session_id);
    if (it == m_sessions.end()) {
        return false;
    }

    // Deactivate current active session
    if (m_active_session_id.has_value()) {
        auto active_it = m_sessions.find(*m_active_session_id);
        if (active_it != m_sessions.end()) {
            active_it->second.active = false;
            active_it->second.stopped_at = std::chrono::steady_clock::now();
        }
    }

    // Activate new session
    it->second.active = true;
    it->second.started_at = std::chrono::steady_clock::now();
    it->second.stopped_at = std::nullopt;
    m_active_session_id = session_id;

    // Update last used on profile
    auto profile_it = m_profiles.find(it->second.type);
    if (profile_it != m_profiles.end()) {
        profile_it->second.last_used = std::chrono::steady_clock::now();
    }

    return true;
}

bool SpecializedWorkspaceManager::deactivateSession(
    const std::string& session_id) {

    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_sessions.find(session_id);
    if (it == m_sessions.end()) {
        return false;
    }

    it->second.active = false;
    it->second.stopped_at = std::chrono::steady_clock::now();

    if (m_active_session_id.has_value() && *m_active_session_id == session_id) {
        m_active_session_id = std::nullopt;
    }

    return true;
}

bool SpecializedWorkspaceManager::switchSession(
    const std::string& from_session_id,
    const std::string& to_session_id) {

    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto from_it = m_sessions.find(from_session_id);
    auto to_it = m_sessions.find(to_session_id);

    if (from_it == m_sessions.end() || to_it == m_sessions.end()) {
        return false;
    }

    // Deactivate from session
    from_it->second.active = false;
    from_it->second.stopped_at = std::chrono::steady_clock::now();

    // Activate to session
    to_it->second.active = true;
    to_it->second.started_at = std::chrono::steady_clock::now();
    to_it->second.stopped_at = std::nullopt;
    m_active_session_id = to_session_id;

    m_stats.profile_switches++;

    return true;
}

std::optional<WorkspaceSession> SpecializedWorkspaceManager::getActiveSession() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    if (!m_active_session_id.has_value()) {
        return std::nullopt;
    }

    auto it = m_sessions.find(*m_active_session_id);
    if (it != m_sessions.end()) {
        return it->second;
    }
    return std::nullopt;
}

std::optional<WorkspaceSession> SpecializedWorkspaceManager::getSession(
    const std::string& session_id) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_sessions.find(session_id);
    if (it != m_sessions.end()) {
        return it->second;
    }
    return std::nullopt;
}

std::vector<WorkspaceSession> SpecializedWorkspaceManager::getSessionsForProfile(
    WorkspaceType type) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<WorkspaceSession> result;
    for (const auto& [_, session] : m_sessions) {
        if (session.type == type) {
            result.push_back(session);
        }
    }
    return result;
}

// ============================================================================
// Session content management
// ============================================================================

void SpecializedWorkspaceManager::addOpenFile(
    const std::string& session_id,
    const std::string& file_path) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_sessions.find(session_id);
    if (it != m_sessions.end()) {
        auto& files = it->second.open_files;
        if (std::find(files.begin(), files.end(), file_path) == files.end()) {
            files.push_back(file_path);
        }
    }
}

void SpecializedWorkspaceManager::recordOperation(
    const std::string& session_id,
    const std::string& operation) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_sessions.find(session_id);
    if (it != m_sessions.end()) {
        it->second.recent_operations.push_back(operation);
        // Keep only last 50 operations
        if (it->second.recent_operations.size() > 50) {
            it->second.recent_operations.erase(
                it->second.recent_operations.begin());
        }
    }
}

// ============================================================================
// Profile configuration queries
// ============================================================================

std::vector<ContextProvider> SpecializedWorkspaceManager::getContextProviders(
    WorkspaceType type) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_profiles.find(type);
    if (it != m_profiles.end()) {
        return it->second.context_providers;
    }
    return {};
}

std::vector<OperationPermission> SpecializedWorkspaceManager::getPermittedOperations(
    WorkspaceType type) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_profiles.find(type);
    if (it != m_profiles.end()) {
        return it->second.permitted_operations;
    }
    return {};
}

ResourceBudget SpecializedWorkspaceManager::getResourceBudget(
    WorkspaceType type) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_profiles.find(type);
    if (it != m_profiles.end()) {
        return it->second.resource_budget;
    }
    return {};
}

bool SpecializedWorkspaceManager::isOperationPermitted(
    WorkspaceType type,
    OperationPermission operation) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_profiles.find(type);
    if (it == m_profiles.end()) {
        return false;
    }

    for (const auto& op : it->second.permitted_operations) {
        if (op == operation) {
            return true;
        }
    }
    return false;
}

// ============================================================================
// Cold restore and persistence
// ============================================================================

bool SpecializedWorkspaceManager::coldRestoreSession(
    const std::string& session_id) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_sessions.find(session_id);
    if (it == m_sessions.end()) {
        return false;
    }

    // Restore session state from persistent storage
    // In production, this would read from disk
    it->second.active = true;
    it->second.started_at = std::chrono::steady_clock::now();
    it->second.stopped_at = std::nullopt;
    m_active_session_id = session_id;

    m_stats.cold_restorations++;
    return true;
}

bool SpecializedWorkspaceManager::persistSession(
    const std::string& session_id) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_sessions.find(session_id);
    if (it == m_sessions.end()) {
        return false;
    }

    // In production, this would write session state to disk
    return true;
}

// ============================================================================
// Statistics
// ============================================================================

WorkspaceStats SpecializedWorkspaceManager::getStats() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    m_stats.sessions_active = 0;
    for (const auto& [_, session] : m_sessions) {
        if (session.active) {
            m_stats.sessions_active++;
        }
    }

    return m_stats;
}

// ============================================================================
// Profile factory methods
// ============================================================================

WorkspaceProfile SpecializedWorkspaceManager::createArchitectureProfile() {
    WorkspaceProfile p;
    p.type = WorkspaceType::Architecture;
    p.name = "Architecture";
    p.description = "Dependency graphs, design decisions and architecture analysis";
    p.context_providers = {
        {"repository_index", "index", true, {"dependency_graph", "symbol"}},
        {"genesis_memory", "genesis", true, {"decision_records", "architecture"}},
        {"context_ranker", "ranking", false, {"semantic", "dependency"}}
    };
    p.permitted_operations = {
        OperationPermission::Read,
        OperationPermission::Debug
    };
    p.resource_budget.max_memory_bytes = 2ULL * 1024 * 1024 * 1024;
    p.resource_budget.max_cpu_time_ms = 30000;
    p.resource_budget.max_execution_time_ms = 60000;
    p.output_formats = {"dot", "mermaid", "md", "json"};
    p.acceptance_criteria = {
        "Dependency graph renders without errors",
        "Architecture decisions are traceable",
        "Symbol relationships are accurate"
    };
    p.persistent = true;
    p.isolated = true;
    p.created_at = std::chrono::steady_clock::now();
    return p;
}

WorkspaceProfile SpecializedWorkspaceManager::createImplementationProfile() {
    WorkspaceProfile p;
    p.type = WorkspaceType::Implementation;
    p.name = "Implementation";
    p.description = "Source editing and integration";
    p.context_providers = {
        {"lsp", "lsp", true, {"definition", "references", "hover"}},
        {"context_ranker", "ranking", true, {"semantic", "lexical"}},
        {"completion_router", "completion", true, {"prefix", "semantic"}}
    };
    p.permitted_operations = {
        OperationPermission::Read,
        OperationPermission::Write,
        OperationPermission::Execute
    };
    p.resource_budget.max_memory_bytes = 4ULL * 1024 * 1024 * 1024;
    p.resource_budget.max_cpu_time_ms = 60000;
    p.resource_budget.max_execution_time_ms = 120000;
    p.output_formats = {"cpp", "asm", "c", "h", "hpp", "diff"};
    p.acceptance_criteria = {
        "Source edits apply without conflicts",
        "LSP diagnostics are current",
        "Completions rank by relevance"
    };
    p.persistent = true;
    p.isolated = true;
    p.created_at = std::chrono::steady_clock::now();
    return p;
}

WorkspaceProfile SpecializedWorkspaceManager::createDebuggingProfile() {
    WorkspaceProfile p;
    p.type = WorkspaceType::Debugging;
    p.name = "Debugging";
    p.description = "Diagnostic interpretation and failure analysis";
    p.context_providers = {
        {"lsp", "lsp", true, {"diagnostics", "symbol"}},
        {"genesis_memory", "genesis", true, {"failure_history", "resolution"}},
        {"repository_index", "index", false, {"file_summary"}}
    };
    p.permitted_operations = {
        OperationPermission::Read,
        OperationPermission::Debug
    };
    p.resource_budget.max_memory_bytes = 3ULL * 1024 * 1024 * 1024;
    p.resource_budget.max_cpu_time_ms = 30000;
    p.resource_budget.max_execution_time_ms = 60000;
    p.output_formats = {"log", "trace", "json", "md"};
    p.acceptance_criteria = {
        "Diagnostics correlate with source locations",
        "Failure history is searchable",
        "Stack traces are symbolicated"
    };
    p.persistent = true;
    p.isolated = true;
    p.created_at = std::chrono::steady_clock::now();
    return p;
}

WorkspaceProfile SpecializedWorkspaceManager::createTestingProfile() {
    WorkspaceProfile p;
    p.type = WorkspaceType::Testing;
    p.name = "Testing";
    p.description = "Acceptance and regression verification";
    p.context_providers = {
        {"repository_index", "index", true, {"test_files", "test_summary"}},
        {"genesis_memory", "genesis", true, {"test_evidence", "verification"}},
        {"lsp", "lsp", false, {"diagnostics"}}
    };
    p.permitted_operations = {
        OperationPermission::Read,
        OperationPermission::Execute
    };
    p.resource_budget.max_memory_bytes = 4ULL * 1024 * 1024 * 1024;
    p.resource_budget.max_cpu_time_ms = 120000;
    p.resource_budget.max_execution_time_ms = 300000;
    p.output_formats = {"xml", "json", "txt", "html"};
    p.acceptance_criteria = {
        "Test results are reproducible",
        "Coverage is measurable",
        "Regressions are detected"
    };
    p.persistent = true;
    p.isolated = true;
    p.created_at = std::chrono::steady_clock::now();
    return p;
}

WorkspaceProfile SpecializedWorkspaceManager::createPerformanceProfile() {
    WorkspaceProfile p;
    p.type = WorkspaceType::Performance;
    p.name = "Performance";
    p.description = "Profiling and measurement";
    p.context_providers = {
        {"repository_index", "index", false, {"performance_hotspots"}},
        {"genesis_memory", "genesis", false, {"performance_history"}},
        {"provider_arbitrator", "provider", true, {"latency", "throughput"}}
    };
    p.permitted_operations = {
        OperationPermission::Read,
        OperationPermission::Profile
    };
    p.resource_budget.max_memory_bytes = 8ULL * 1024 * 1024 * 1024;
    p.resource_budget.max_cpu_time_ms = 300000;
    p.resource_budget.max_gpu_memory_bytes = 4ULL * 1024 * 1024 * 1024;
    p.resource_budget.max_execution_time_ms = 600000;
    p.output_formats = {"json", "csv", "html", "trace"};
    p.acceptance_criteria = {
        "Profiling overhead is bounded",
        "Metrics are reproducible",
        "Bottlenecks are identifiable"
    };
    p.persistent = true;
    p.isolated = true;
    p.created_at = std::chrono::steady_clock::now();
    return p;
}

WorkspaceProfile SpecializedWorkspaceManager::createDocumentationProfile() {
    WorkspaceProfile p;
    p.type = WorkspaceType::Documentation;
    p.name = "Documentation";
    p.description = "Source-grounded documentation";
    p.context_providers = {
        {"lsp", "lsp", true, {"symbol", "hover", "definition"}},
        {"repository_index", "index", true, {"file_summary", "directory_summary"}},
        {"genesis_memory", "genesis", false, {"decision_records"}}
    };
    p.permitted_operations = {
        OperationPermission::Read,
        OperationPermission::Write
    };
    p.resource_budget.max_memory_bytes = 2ULL * 1024 * 1024 * 1024;
    p.resource_budget.max_cpu_time_ms = 30000;
    p.resource_budget.max_execution_time_ms = 60000;
    p.output_formats = {"md", "html", "pdf", "txt"};
    p.acceptance_criteria = {
        "Documentation is source-grounded",
        "API references are current",
        "Examples are compilable"
    };
    p.persistent = true;
    p.isolated = true;
    p.created_at = std::chrono::steady_clock::now();
    return p;
}

WorkspaceProfile SpecializedWorkspaceManager::createNativeAssemblyProfile() {
    WorkspaceProfile p;
    p.type = WorkspaceType::NativeAssembly;
    p.name = "Native Assembly";
    p.description = "ABI and instruction validation";
    p.context_providers = {
        {"genesis", "genesis", true, {"masm", "abi", "instruction"}},
        {"repository_index", "index", true, {"asm_symbols"}},
        {"lsp", "lsp", false, {"asm_diagnostics"}}
    };
    p.permitted_operations = {
        OperationPermission::Read,
        OperationPermission::Write,
        OperationPermission::Execute
    };
    p.resource_budget.max_memory_bytes = 2ULL * 1024 * 1024 * 1024;
    p.resource_budget.max_cpu_time_ms = 60000;
    p.resource_budget.max_execution_time_ms = 120000;
    p.output_formats = {"asm", "obj", "exe", "lst"};
    p.acceptance_criteria = {
        "Assembly assembles without errors",
        "ABI layout is verified",
        "Instructions are valid for target"
    };
    p.persistent = true;
    p.isolated = true;
    p.created_at = std::chrono::steady_clock::now();
    return p;
}

WorkspaceProfile SpecializedWorkspaceManager::createModelDevelopmentProfile() {
    WorkspaceProfile p;
    p.type = WorkspaceType::ModelDevelopment;
    p.name = "Model Development";
    p.description = "Inference and numerical evaluation";
    p.context_providers = {
        {"provider_arbitrator", "provider", true, {"inference", "computation"}},
        {"genesis_memory", "genesis", true, {"model_provenance", "generation"}},
        {"repository_index", "index", false, {"model_files"}}
    };
    p.permitted_operations = {
        OperationPermission::Read,
        OperationPermission::Execute,
        OperationPermission::Profile
    };
    p.resource_budget.max_memory_bytes = 16ULL * 1024 * 1024 * 1024;
    p.resource_budget.max_cpu_time_ms = 600000;
    p.resource_budget.max_gpu_memory_bytes = 8ULL * 1024 * 1024 * 1024;
    p.resource_budget.max_execution_time_ms = 900000;
    p.output_formats = {"gguf", "bin", "json", "log"};
    p.acceptance_criteria = {
        "Inference produces correct tokens",
        "Numerical parity is maintained",
        "Model loads within memory budget"
    };
    p.persistent = true;
    p.isolated = true;
    p.created_at = std::chrono::steady_clock::now();
    return p;
}

WorkspaceProfile SpecializedWorkspaceManager::createCreativeGenerationProfile() {
    WorkspaceProfile p;
    p.type = WorkspaceType::CreativeGeneration;
    p.name = "Creative Generation";
    p.description = "Genesis scene construction and creative rendering";
    p.context_providers = {
        {"genesis", "genesis", true, {"creative", "scene", "rendering"}},
        {"repository_index", "index", true, {"creative_assets"}},
        {"context_ranker", "ranking", false, {"semantic", "provenance"}}
    };
    p.permitted_operations = {
        OperationPermission::Read,
        OperationPermission::Write,
        OperationPermission::Execute
    };
    p.resource_budget.max_memory_bytes = 8ULL * 1024 * 1024 * 1024;
    p.resource_budget.max_cpu_time_ms = 300000;
    p.resource_budget.max_gpu_memory_bytes = 4ULL * 1024 * 1024 * 1024;
    p.resource_budget.max_execution_time_ms = 600000;
    p.output_formats = {"html", "svg", "ramf", "png"};
    p.acceptance_criteria = {
        "Creative output renders correctly",
        "Scene graph is valid",
        "Properties are typed and validated"
    };
    p.persistent = true;
    p.isolated = true;
    p.created_at = std::chrono::steady_clock::now();
    return p;
}

WorkspaceProfile SpecializedWorkspaceManager::createGameDevelopmentProfile() {
    WorkspaceProfile p;
    p.type = WorkspaceType::GameDevelopment;
    p.name = "Game Development";
    p.description = "Sunshine simulation integration";
    p.context_providers = {
        {"genesis", "genesis", true, {"scene", "game", "simulation"}},
        {"provider_arbitrator", "provider", true, {"inference", "computation"}},
        {"repository_index", "index", true, {"game_assets"}}
    };
    p.permitted_operations = {
        OperationPermission::Read,
        OperationPermission::Write,
        OperationPermission::Execute,
        OperationPermission::Preview
    };
    p.resource_budget.max_memory_bytes = 12ULL * 1024 * 1024 * 1024;
    p.resource_budget.max_cpu_time_ms = 600000;
    p.resource_budget.max_gpu_memory_bytes = 8ULL * 1024 * 1024 * 1024;
    p.resource_budget.max_execution_time_ms = 900000;
    p.output_formats = {"ramf", "scene", "exe", "html"};
    p.acceptance_criteria = {
        "Game simulation runs at target FPS",
        "Assets load correctly",
        "Sunshine integration is stable"
    };
    p.persistent = true;
    p.isolated = true;
    p.created_at = std::chrono::steady_clock::now();
    return p;
}

} // namespace rawrxd::workspace
