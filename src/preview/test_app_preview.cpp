// ============================================================================
// test_app_preview.cpp — CP030: Integrated Application Preview smoke tests
// ============================================================================
#include "preview/app_preview.h"

#include <cassert>
#include <chrono>
#include <iostream>
#include <string>

using namespace rawrxd::preview;

void test_initialize_and_discover() {
    std::cout << "[TEST] Initialize and discover runtimes...";

    AppPreviewManager mgr;
    assert(mgr.initialize());

    auto runtimes = mgr.discoverRuntimes();
    assert(runtimes.size() >= 2);  // MSVC, MASM, PowerShell

    auto stats = mgr.getStats();
    assert(stats.runtimes_discovered >= 2);

    std::cout << " PASS (" << runtimes.size() << " runtimes)\n";
}

void test_get_runtimes() {
    std::cout << "[TEST] Get runtimes...";

    AppPreviewManager mgr;
    mgr.initialize();

    auto runtimes = mgr.getRuntimes();
    assert(!runtimes.empty());

    bool found_masm = false;
    for (const auto& rt : runtimes) {
        if (rt.name.find("MASM") != std::string::npos) {
            found_masm = true;
            assert(rt.available);
            assert(!rt.supported_extensions.empty());
        }
    }
    assert(found_masm);

    std::cout << " PASS\n";
}

void test_launch_profile() {
    std::cout << "[TEST] Launch profile...";

    AppPreviewManager mgr;
    mgr.initialize();

    LaunchProfile profile;
    profile.name = "Test Build";
    profile.runtime_id = "test_runtime";
    profile.executable_path = "cl.exe";
    profile.arguments = {"/c", "main.cpp"};
    profile.working_directory = "F:\\rawrxd\\src";

    std::string profile_id = mgr.createLaunchProfile(profile);
    assert(!profile_id.empty());

    auto retrieved = mgr.getLaunchProfile(profile_id);
    assert(retrieved.has_value());
    assert(retrieved->name == "Test Build");

    auto all = mgr.getLaunchProfiles();
    assert(all.size() == 1);

    assert(mgr.deleteLaunchProfile(profile_id));
    assert(!mgr.getLaunchProfile(profile_id).has_value());

    std::cout << " PASS\n";
}

void test_process_lifecycle() {
    std::cout << "[TEST] Process lifecycle...";

    AppPreviewManager mgr;
    mgr.initialize();

    // Create a profile first
    LaunchProfile profile;
    profile.name = "Test Process";
    profile.executable_path = "test.exe";
    std::string profile_id = mgr.createLaunchProfile(profile);

    // Start process
    std::string process_id = mgr.startProcess(profile_id, false);
    assert(!process_id.empty());

    auto info = mgr.getProcessInfo(process_id);
    assert(info.process_id == process_id);
    assert(info.state == ProcessState::Running);

    auto all = mgr.getAllProcesses();
    assert(all.size() == 1);

    // Stop process
    assert(mgr.stopProcess(process_id));
    info = mgr.getProcessInfo(process_id);
    assert(info.state == ProcessState::Stopped);

    // Restart process
    assert(mgr.restartProcess(process_id));
    info = mgr.getProcessInfo(process_id);
    assert(info.state == ProcessState::Running);

    auto stats = mgr.getStats();
    assert(stats.processes_started >= 2);
    assert(stats.processes_stopped >= 1);

    std::cout << " PASS\n";
}

void test_output_capture() {
    std::cout << "[TEST] Output capture...";

    AppPreviewManager mgr;
    mgr.initialize();

    LaunchProfile profile;
    profile.executable_path = "test.exe";
    std::string profile_id = mgr.createLaunchProfile(profile);

    std::string process_id = mgr.startProcess(profile_id, false);

    auto output = mgr.captureOutput(process_id);
    assert(output.process_id == process_id);

    std::cout << " PASS\n";
}

void test_diagnostics() {
    std::cout << "[TEST] Diagnostics...";

    AppPreviewManager mgr;
    mgr.initialize();

    LaunchProfile profile;
    profile.executable_path = "test.exe";
    std::string profile_id = mgr.createLaunchProfile(profile);

    std::string process_id = mgr.startProcess(profile_id, false);

    DiagnosticInfo diag;
    diag.process_id = process_id;
    diag.diagnostic_code = "E001";
    diag.message = "Test diagnostic";
    diag.severity = 1;
    diag.file_path = "F:\\rawrxd\\src\\test.cpp";
    diag.line = 10;
    diag.column = 5;

    mgr.addDiagnostic(diag);

    auto diagnostics = mgr.getDiagnostics(process_id);
    assert(diagnostics.size() == 1);
    assert(diagnostics[0].diagnostic_code == "E001");

    auto stats = mgr.getStats();
    assert(stats.diagnostics_captured >= 1);

    std::cout << " PASS\n";
}

void test_resource_usage() {
    std::cout << "[TEST] Resource usage...";

    AppPreviewManager mgr;
    mgr.initialize();

    LaunchProfile profile;
    profile.executable_path = "test.exe";
    std::string profile_id = mgr.createLaunchProfile(profile);

    std::string process_id = mgr.startProcess(profile_id, false);

    auto usage = mgr.getResourceUsage(process_id);
    assert(usage.process_id == process_id);

    std::cout << " PASS\n";
}

void test_preview_session() {
    std::cout << "[TEST] Preview session...";

    AppPreviewManager mgr;
    mgr.initialize();

    std::string session_id = mgr.createPreviewSession(
        PreviewType::Application, "process123",
        "file:///F:/rawrxd/output/index.html");
    assert(!session_id.empty());

    auto session = mgr.getPreviewSession(session_id);
    assert(session.has_value());
    assert(session->active);
    assert(session->preview_type == PreviewType::Application);

    auto all = mgr.getPreviewSessions();
    assert(all.size() == 1);

    assert(mgr.stopPreviewSession(session_id));
    session = mgr.getPreviewSession(session_id);
    assert(session->active == false);

    std::cout << " PASS\n";
}

void test_sunshine_integration() {
    std::cout << "[TEST] Sunshine integration...";

    AppPreviewManager mgr;
    mgr.initialize();

    // Sunshine should not be available initially
    assert(!mgr.isSunshineAvailable());

    // Register Sunshine interface
    assert(mgr.registerSunshineInterface("sunshine_v1",
                                          "http://localhost:8080/render"));
    assert(mgr.isSunshineAvailable());

    // Try to render
    auto result = mgr.sunshineRender("Create a 3D scene with terrain");
    assert(!result.empty());
    // Should indicate it's queued or not connected
    (void)result;

    auto stats = mgr.getStats();
    assert(stats.sunshine_integrations >= 1);

    std::cout << " PASS\n";
}

void test_unavailable_render() {
    std::cout << "[TEST] Unavailable render reports clearly...";

    AppPreviewManager mgr;
    mgr.initialize();

    // Without registering Sunshine, render should report unavailable
    auto result = mgr.sunshineRender("test scene");
    assert(result.find("not available") != std::string::npos);

    std::cout << " PASS\n";
}

void test_stats() {
    std::cout << "[TEST] Statistics tracking...";

    AppPreviewManager mgr;
    mgr.initialize();

    mgr.discoverRuntimes();

    LaunchProfile profile;
    profile.executable_path = "test.exe";
    mgr.createLaunchProfile(profile);

    auto stats = mgr.getStats();
    assert(stats.runtimes_discovered >= 1);
    assert(stats.profiles_created >= 1);

    std::cout << " PASS\n";
}

int main() {
    std::cout << "========================================\n";
    std::cout << "CP030 Integrated Application Preview Tests\n";
    std::cout << "========================================\n\n";

    test_initialize_and_discover();
    test_get_runtimes();
    test_launch_profile();
    test_process_lifecycle();
    test_output_capture();
    test_diagnostics();
    test_resource_usage();
    test_preview_session();
    test_sunshine_integration();
    test_unavailable_render();
    test_stats();

    std::cout << "\n========================================\n";
    std::cout << "All CP030 tests passed\n";
    std::cout << "========================================\n";
    return 0;
}
