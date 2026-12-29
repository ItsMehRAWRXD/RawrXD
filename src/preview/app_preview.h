// ============================================================================
// src/preview/app_preview.h — CP030: Integrated Application Preview
// ============================================================================
// Runtime and executable discovery, configurable launch profiles, approved
// local application execution, process lifecycle management, standard output
// and error capture, local application preview, build-to-preview refresh,
// runtime diagnostic navigation, resource monitoring, clean shutdown and
// restart. Sunshine integration interface.
//
// Connects to CP025 permissions for operation approvals and CP029 worker pool
// for scheduling.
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
#include <filesystem>

#ifdef _WIN32
#include <windows.h>
#endif

namespace rawrxd::preview {

// ============================================================================
// Data structures
// ============================================================================

enum class ProcessState : uint8_t {
    Unknown = 0,
    Discovered = 1,
    Configured = 2,
    Authorized = 3,
    Running = 4,
    Paused = 5,
    Stopped = 6,
    Failed = 7
};

enum class PreviewType : uint8_t {
    None = 0,
    Application = 1,
    Sunshine = 2,
    HTML = 3
};

struct RuntimeDiscovery {
    std::string runtime_id;
    std::string name;
    std::string executable_path;
    std::string version;
    std::vector<std::string> supported_extensions;
    std::vector<std::string> supported_languages;
    bool available = false;
    std::chrono::steady_clock::time_point discovered_at;
};

struct LaunchProfile {
    std::string profile_id;
    std::string name;
    std::string runtime_id;
    std::string executable_path;
    std::vector<std::string> arguments;
    std::string working_directory;
    std::map<std::string, std::string> environment;
    bool auto_restart = false;
    uint64_t max_restart_count = 3;
    std::chrono::steady_clock::time_point created_at;
    std::chrono::steady_clock::time_point last_used;
};

struct ProcessInfo {
    std::string process_id;
    std::string profile_id;
    ProcessState state = ProcessState::Unknown;
#ifdef _WIN32
    HANDLE process_handle = INVALID_HANDLE_VALUE;
    DWORD process_id_dword = 0;
#endif
    std::chrono::steady_clock::time_point started_at;
    std::optional<std::chrono::steady_clock::time_point> stopped_at;
    uint64_t exit_code = 0;
    std::string error_message;
    uint64_t memory_peak_bytes = 0;
    uint64_t cpu_time_ms = 0;
};

struct ProcessOutput {
    std::string process_id;
    std::string stdout_output;
    std::string stderr_output;
    std::chrono::steady_clock::time_point captured_at;
};

struct DiagnosticInfo {
    std::string process_id;
    std::string diagnostic_code;
    std::string message;
    int severity = 3;  // 1=Error, 2=Warning, 3=Info, 4=Hint
    std::string file_path;
    int line = 0;
    int column = 0;
    std::chrono::steady_clock::time_point timestamp;
};

struct ResourceUsage {
    std::string process_id;
    uint64_t memory_bytes = 0;
    uint64_t cpu_percent = 0;
    uint64_t disk_read_bytes = 0;
    uint64_t disk_write_bytes = 0;
    uint64_t network_sent_bytes = 0;
    uint64_t network_recv_bytes = 0;
    std::chrono::steady_clock::time_point timestamp;
};

struct PreviewSession {
    std::string session_id;
    PreviewType preview_type = PreviewType::None;
    std::string process_id;
    std::string preview_url;  // e.g., "file:///..." or "http://localhost:..."
    bool active = false;
    std::chrono::steady_clock::time_point started_at;
    std::optional<std::chrono::steady_clock::time_point> stopped_at;
};

struct AppPreviewStats {
    uint64_t runtimes_discovered = 0;
    uint64_t profiles_created = 0;
    uint64_t processes_started = 0;
    uint64_t processes_stopped = 0;
    uint64_t processes_failed = 0;
    uint64_t preview_sessions = 0;
    uint64_t sunshine_integrations = 0;
    uint64_t diagnostics_captured = 0;
    double avg_process_uptime_ms = 0.0;
};

// ============================================================================
// AppPreviewManager — CP030 core class
// ============================================================================

class AppPreviewManager {
public:
    AppPreviewManager();
    ~AppPreviewManager();

    // Initialize the preview manager.
    bool initialize();

    // Runtime discovery
    std::vector<RuntimeDiscovery> discoverRuntimes();

    // Register a discovered runtime.
    void registerRuntime(const RuntimeDiscovery& runtime);

    // Get all discovered runtimes.
    std::vector<RuntimeDiscovery> getRuntimes() const;

    // Launch profile management
    std::string createLaunchProfile(const LaunchProfile& profile);

    std::optional<LaunchProfile> getLaunchProfile(
        const std::string& profile_id) const;

    std::vector<LaunchProfile> getLaunchProfiles() const;

    bool deleteLaunchProfile(const std::string& profile_id);

    // Process lifecycle
    std::string startProcess(const std::string& profile_id,
                              bool require_approval = true);

    bool stopProcess(const std::string& process_id);

    bool restartProcess(const std::string& process_id);

    ProcessInfo getProcessInfo(const std::string& process_id) const;

    std::vector<ProcessInfo> getAllProcesses() const;

    // Output capture
    ProcessOutput captureOutput(const std::string& process_id);

    // Diagnostics
    std::vector<DiagnosticInfo> getDiagnostics(
        const std::string& process_id) const;

    void addDiagnostic(const DiagnosticInfo& diagnostic);

    // Resource monitoring
    ResourceUsage getResourceUsage(const std::string& process_id) const;

    // Preview sessions
    std::string createPreviewSession(PreviewType type,
                                      const std::string& process_id,
                                      const std::string& preview_url);

    bool stopPreviewSession(const std::string& session_id);

    std::optional<PreviewSession> getPreviewSession(
        const std::string& session_id) const;

    std::vector<PreviewSession> getPreviewSessions() const;

    // Sunshine integration interface
    bool registerSunshineInterface(const std::string& interface_name,
                                    const std::string& endpoint);

    bool isSunshineAvailable() const;

    std::string sunshineRender(const std::string& scene_description);

    // Statistics
    AppPreviewStats getStats() const;

    // Register callbacks
    using ProcessStateCallback = std::function<void(const ProcessInfo&)>;
    using OutputCallback = std::function<void(const ProcessOutput&)>;

    void registerProcessStateCallback(ProcessStateCallback cb);
    void registerOutputCallback(OutputCallback cb);

private:
    // Internal helpers
    std::string generateId();
    void updateProcessStats(const ProcessInfo& info);

    // State
    mutable std::shared_mutex m_mutex;

    std::unordered_map<std::string, RuntimeDiscovery> m_runtimes;
    std::unordered_map<std::string, LaunchProfile> m_profiles;
    std::unordered_map<std::string, ProcessInfo> m_processes;
    std::unordered_map<std::string, ProcessOutput> m_outputs;
    std::unordered_map<std::string, std::vector<DiagnosticInfo>> m_diagnostics;
    std::unordered_map<std::string, ResourceUsage> m_resource_usage;
    std::unordered_map<std::string, PreviewSession> m_preview_sessions;

    // Sunshine integration
    std::string m_sunshine_interface_name;
    std::string m_sunshine_endpoint;
    bool m_sunshine_available = false;

    AppPreviewStats m_stats;

    ProcessStateCallback m_state_cb;
    OutputCallback m_output_cb;
};

// ============================================================================
// Inline helpers
// ============================================================================

inline std::string AppPreviewManager::generateId() {
    static uint64_t counter = 0;
    return "preview_" + std::to_string(++counter) + "_" +
           std::to_string(std::chrono::steady_clock::now()
                               .time_since_epoch()
                               .count());
}

} // namespace rawrxd::preview
