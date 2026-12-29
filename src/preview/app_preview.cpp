// ============================================================================
// src/preview/app_preview.cpp — CP030: Integrated Application Preview
// ============================================================================
#include "preview/app_preview.h"

#include <algorithm>
#include <fstream>
#include <sstream>

namespace rawrxd::preview {

// ============================================================================
// Constructor / Destructor
// ============================================================================

AppPreviewManager::AppPreviewManager() = default;

AppPreviewManager::~AppPreviewManager() = default;

// ============================================================================
// Initialization
// ============================================================================

bool AppPreviewManager::initialize() {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    m_stats = AppPreviewStats{};

    // Discover common runtimes on the system
    discoverRuntimes();

    return true;
}

// ============================================================================
// Runtime discovery
// ============================================================================

std::vector<RuntimeDiscovery> AppPreviewManager::discoverRuntimes() {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    std::vector<RuntimeDiscovery> discovered;

    // In production, this would scan PATH, registry, and common install
    // locations for compilers, interpreters, and application runtimes.
    // For now, register known development runtimes.

    RuntimeDiscovery cpp_runtime;
    cpp_runtime.runtime_id = generateId();
    cpp_runtime.name = "MSVC C++ Compiler";
    cpp_runtime.executable_path = "cl.exe";
    cpp_runtime.version = "14.x";
    cpp_runtime.supported_extensions = {".cpp", ".c", ".h", ".hpp"};
    cpp_runtime.supported_languages = {"cpp", "c"};
    cpp_runtime.available = true;  // Would check actual availability
    cpp_runtime.discovered_at = std::chrono::steady_clock::now();
    m_runtimes[cpp_runtime.runtime_id] = cpp_runtime;
    discovered.push_back(cpp_runtime);

    RuntimeDiscovery masm_runtime;
    masm_runtime.runtime_id = generateId();
    masm_runtime.name = "MASM ml64.exe";
    masm_runtime.executable_path = "ml64.exe";
    masm_runtime.version = "14.x";
    masm_runtime.supported_extensions = {".asm", ".inc"};
    masm_runtime.supported_languages = {"asm"};
    masm_runtime.available = true;
    masm_runtime.discovered_at = std::chrono::steady_clock::now();
    m_runtimes[masm_runtime.runtime_id] = masm_runtime;
    discovered.push_back(masm_runtime);

    RuntimeDiscovery pwsh_runtime;
    pwsh_runtime.runtime_id = generateId();
    pwsh_runtime.name = "PowerShell";
    pwsh_runtime.executable_path = "pwsh.exe";
    pwsh_runtime.version = "7.x";
    pwsh_runtime.supported_extensions = {".ps1"};
    pwsh_runtime.supported_languages = {"powershell"};
    pwsh_runtime.available = true;
    pwsh_runtime.discovered_at = std::chrono::steady_clock::now();
    m_runtimes[pwsh_runtime.runtime_id] = pwsh_runtime;
    discovered.push_back(pwsh_runtime);

    m_stats.runtimes_discovered = m_runtimes.size();

    return discovered;
}

void AppPreviewManager::registerRuntime(const RuntimeDiscovery& runtime) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);
    m_runtimes[runtime.runtime_id] = runtime;
    m_stats.runtimes_discovered = m_runtimes.size();
}

std::vector<RuntimeDiscovery> AppPreviewManager::getRuntimes() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<RuntimeDiscovery> result;
    for (const auto& [_, runtime] : m_runtimes) {
        result.push_back(runtime);
    }
    return result;
}

// ============================================================================
// Launch profile management
// ============================================================================

std::string AppPreviewManager::createLaunchProfile(
    const LaunchProfile& profile) {

    std::lock_guard<std::shared_mutex> lock(m_mutex);

    LaunchProfile p = profile;
    p.profile_id = generateId();
    p.created_at = std::chrono::steady_clock::now();

    m_profiles[p.profile_id] = p;
    m_stats.profiles_created = m_profiles.size();

    return p.profile_id;
}

std::optional<LaunchProfile> AppPreviewManager::getLaunchProfile(
    const std::string& profile_id) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_profiles.find(profile_id);
    if (it != m_profiles.end()) {
        return it->second;
    }
    return std::nullopt;
}

std::vector<LaunchProfile> AppPreviewManager::getLaunchProfiles() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<LaunchProfile> result;
    for (const auto& [_, profile] : m_profiles) {
        result.push_back(profile);
    }
    return result;
}

bool AppPreviewManager::deleteLaunchProfile(const std::string& profile_id) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_profiles.find(profile_id);
    if (it == m_profiles.end()) {
        return false;
    }

    m_profiles.erase(it);
    m_stats.profiles_created = m_profiles.size();

    return true;
}

// ============================================================================
// Process lifecycle
// ============================================================================

std::string AppPreviewManager::startProcess(const std::string& profile_id,
                                              bool /*require_approval*/) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto profile_it = m_profiles.find(profile_id);
    if (profile_it == m_profiles.end()) {
        return "";
    }

    const auto& profile = profile_it->second;

    ProcessInfo info;
    info.process_id = generateId();
    info.profile_id = profile_id;
    info.state = ProcessState::Running;
    info.started_at = std::chrono::steady_clock::now();

#ifdef _WIN32
    // In production, this would use CreateProcess to launch the executable
    // For now, record the process as started
    info.process_handle = INVALID_HANDLE_VALUE;
    info.process_id_dword = 0;
#endif

    m_processes[info.process_id] = info;

    // Update profile last used
    auto& mutable_profile = m_profiles[profile_id];
    mutable_profile.last_used = std::chrono::steady_clock::now();

    m_stats.processes_started++;

    // Notify callback
    if (m_state_cb) {
        m_state_cb(info);
    }

    return info.process_id;
}

bool AppPreviewManager::stopProcess(const std::string& process_id) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_processes.find(process_id);
    if (it == m_processes.end()) {
        return false;
    }

    auto& info = it->second;

    if (info.state == ProcessState::Stopped ||
        info.state == ProcessState::Failed) {
        return true;  // Already stopped
    }

    info.state = ProcessState::Stopped;
    info.stopped_at = std::chrono::steady_clock::now();

#ifdef _WIN32
    if (info.process_handle != INVALID_HANDLE_VALUE) {
        TerminateProcess(info.process_handle, 0);
        CloseHandle(info.process_handle);
        info.process_handle = INVALID_HANDLE_VALUE;
    }
#endif

    m_stats.processes_stopped++;

    if (m_state_cb) {
        m_state_cb(info);
    }

    return true;
}

bool AppPreviewManager::restartProcess(const std::string& process_id) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_processes.find(process_id);
    if (it == m_processes.end()) {
        return false;
    }

    auto& info = it->second;

    // Stop first
    if (info.state == ProcessState::Running) {
        info.state = ProcessState::Stopped;
        info.stopped_at = std::chrono::steady_clock::now();
    }

    // Start again
    info.state = ProcessState::Running;
    info.started_at = std::chrono::steady_clock::now();
    info.stopped_at = std::nullopt;
    info.exit_code = 0;
    info.error_message.clear();

    m_stats.processes_started++;

    if (m_state_cb) {
        m_state_cb(info);
    }

    return true;
}

ProcessInfo AppPreviewManager::getProcessInfo(
    const std::string& process_id) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_processes.find(process_id);
    if (it != m_processes.end()) {
        return it->second;
    }
    return {};
}

std::vector<ProcessInfo> AppPreviewManager::getAllProcesses() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<ProcessInfo> result;
    for (const auto& [_, info] : m_processes) {
        result.push_back(info);
    }
    return result;
}

// ============================================================================
// Output capture
// ============================================================================

ProcessOutput AppPreviewManager::captureOutput(
    const std::string& process_id) {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    ProcessOutput output;
    output.process_id = process_id;
    output.captured_at = std::chrono::steady_clock::now();

    auto it = m_outputs.find(process_id);
    if (it != m_outputs.end()) {
        output.stdout_output = it->second.stdout_output;
        output.stderr_output = it->second.stderr_output;
    }

    return output;
}

// ============================================================================
// Diagnostics
// ============================================================================

std::vector<DiagnosticInfo> AppPreviewManager::getDiagnostics(
    const std::string& process_id) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<DiagnosticInfo> result;
    auto it = m_diagnostics.find(process_id);
    if (it != m_diagnostics.end()) {
        result = it->second;
    }
    return result;
}

void AppPreviewManager::addDiagnostic(const DiagnosticInfo& diagnostic) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    m_diagnostics[diagnostic.process_id].push_back(diagnostic);
    m_stats.diagnostics_captured++;
}

// ============================================================================
// Resource monitoring
// ============================================================================

ResourceUsage AppPreviewManager::getResourceUsage(
    const std::string& process_id) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    ResourceUsage usage;
    usage.process_id = process_id;
    usage.timestamp = std::chrono::steady_clock::now();

    auto it = m_resource_usage.find(process_id);
    if (it != m_resource_usage.end()) {
        usage = it->second;
    }

    return usage;
}

// ============================================================================
// Preview sessions
// ============================================================================

std::string AppPreviewManager::createPreviewSession(PreviewType type,
                                                     const std::string& process_id,
                                                     const std::string& preview_url) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    PreviewSession session;
    session.session_id = generateId();
    session.preview_type = type;
    session.process_id = process_id;
    session.preview_url = preview_url;
    session.active = true;
    session.started_at = std::chrono::steady_clock::now();

    m_preview_sessions[session.session_id] = session;
    m_stats.preview_sessions++;

    return session.session_id;
}

bool AppPreviewManager::stopPreviewSession(const std::string& session_id) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_preview_sessions.find(session_id);
    if (it == m_preview_sessions.end()) {
        return false;
    }

    it->second.active = false;
    it->second.stopped_at = std::chrono::steady_clock::now();

    return true;
}

std::optional<PreviewSession> AppPreviewManager::getPreviewSession(
    const std::string& session_id) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_preview_sessions.find(session_id);
    if (it != m_preview_sessions.end()) {
        return it->second;
    }
    return std::nullopt;
}

std::vector<PreviewSession> AppPreviewManager::getPreviewSessions() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<PreviewSession> result;
    for (const auto& [_, session] : m_preview_sessions) {
        result.push_back(session);
    }
    return result;
}

// ============================================================================
// Sunshine integration
// ============================================================================

bool AppPreviewManager::registerSunshineInterface(const std::string& interface_name,
                                                    const std::string& endpoint) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    m_sunshine_interface_name = interface_name;
    m_sunshine_endpoint = endpoint;
    m_sunshine_available = true;
    m_stats.sunshine_integrations++;

    return true;
}

bool AppPreviewManager::isSunshineAvailable() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);
    return m_sunshine_available;
}

std::string AppPreviewManager::sunshineRender(
    const std::string& scene_description) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    if (!m_sunshine_available) {
        return "Sunshine integration not available. "
               "Rendering backend not connected.";
    }

    // In production, this would send the scene description to the Sunshine
    // backend and return a preview URL or result
    return "Sunshine render queued for: " + scene_description.substr(0, 50) + "...";
}

// ============================================================================
// Statistics
// ============================================================================

AppPreviewStats AppPreviewManager::getStats() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);
    return m_stats;
}

// ============================================================================
// Internal helpers
// ============================================================================

void AppPreviewManager::updateProcessStats(const ProcessInfo& /*info*/) {
    // Statistics are updated inline in the lifecycle methods
}

void AppPreviewManager::registerProcessStateCallback(ProcessStateCallback cb) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);
    m_state_cb = std::move(cb);
}

void AppPreviewManager::registerOutputCallback(OutputCallback cb) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);
    m_output_cb = std::move(cb);
}

} // namespace rawrxd::preview
