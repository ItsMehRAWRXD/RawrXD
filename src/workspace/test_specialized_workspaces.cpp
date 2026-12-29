// ============================================================================
// test_specialized_workspaces.cpp — CP026: Specialized Engineering Workspaces smoke tests
// ============================================================================
#include "workspace/specialized_workspaces.h"

#include <cassert>
#include <chrono>
#include <iostream>
#include <string>

using namespace rawrxd::workspace;

void test_initialize_and_profiles() {
    std::cout << "[TEST] Initialize and profiles...";

    SpecializedWorkspaceManager mgr;
    assert(mgr.initialize());

    assert(mgr.getStats().profiles_registered == 10);

    auto all = mgr.getAllProfiles();
    assert(all.size() == 10);

    std::cout << " PASS (" << all.size() << " profiles)\n";
}

void test_get_profile() {
    std::cout << "[TEST] Get profile by type...";

    SpecializedWorkspaceManager mgr;
    mgr.initialize();

    auto arch = mgr.getProfile(WorkspaceType::Architecture);
    assert(arch.has_value());
    assert(arch->name == "Architecture");
    assert(!arch->context_providers.empty());

    auto impl = mgr.getProfile(WorkspaceType::Implementation);
    assert(impl.has_value());
    assert(impl->name == "Implementation");

    auto invalid = mgr.getProfile(static_cast<WorkspaceType>(99));
    assert(!invalid.has_value());

    std::cout << " PASS\n";
}

void test_create_and_activate_session() {
    std::cout << "[TEST] Create and activate session...";

    SpecializedWorkspaceManager mgr;
    mgr.initialize();

    std::string session_id = mgr.createSession(WorkspaceType::Implementation,
                                                "F:\\rawrxd\\src");
    assert(!session_id.empty());

    auto session = mgr.getSession(session_id);
    assert(session.has_value());
    assert(session->type == WorkspaceType::Implementation);
    assert(!session->active);

    assert(mgr.activateSession(session_id));
    session = mgr.getSession(session_id);
    assert(session->active);

    auto active = mgr.getActiveSession();
    assert(active.has_value());
    assert(active->session_id == session_id);

    std::cout << " PASS\n";
}

void test_switch_session() {
    std::cout << "[TEST] Switch session...";

    SpecializedWorkspaceManager mgr;
    mgr.initialize();

    std::string id1 = mgr.createSession(WorkspaceType::Architecture,
                                         "F:\\rawrxd\\src");
    std::string id2 = mgr.createSession(WorkspaceType::Implementation,
                                         "F:\\rawrxd\\src");

    assert(mgr.activateSession(id1));
    assert(mgr.switchSession(id1, id2));

    auto active = mgr.getActiveSession();
    assert(active.has_value());
    assert(active->session_id == id2);

    auto stats = mgr.getStats();
    assert(stats.profile_switches >= 1);

    std::cout << " PASS\n";
}

void test_deactivate_session() {
    std::cout << "[TEST] Deactivate session...";

    SpecializedWorkspaceManager mgr;
    mgr.initialize();

    std::string id = mgr.createSession(WorkspaceType::Testing,
                                        "F:\\rawrxd\\tests");
    assert(mgr.activateSession(id));

    assert(mgr.deactivateSession(id));

    auto session = mgr.getSession(id);
    assert(session->active == false);

    auto active = mgr.getActiveSession();
    assert(!active.has_value());

    std::cout << " PASS\n";
}

void test_open_files_and_operations() {
    std::cout << "[TEST] Open files and operations...";

    SpecializedWorkspaceManager mgr;
    mgr.initialize();

    std::string id = mgr.createSession(WorkspaceType::Debugging,
                                        "F:\\rawrxd\\src");
    mgr.activateSession(id);

    mgr.addOpenFile(id, "F:\\rawrxd\\src\\main.cpp");
    mgr.addOpenFile(id, "F:\\rawrxd\\src\\lsp\\RawrXD_LSPServer.cpp");
    mgr.addOpenFile(id, "F:\\rawrxd\\src\\main.cpp");  // Duplicate, should not add twice

    auto session = mgr.getSession(id);
    assert(session->open_files.size() == 2);

    mgr.recordOperation(id, "start_debug");
    mgr.recordOperation(id, "set_breakpoint");
    assert(session->recent_operations.size() == 2);

    std::cout << " PASS\n";
}

void test_context_providers_and_permissions() {
    std::cout << "[TEST] Context providers and permissions...";

    SpecializedWorkspaceManager mgr;
    mgr.initialize();

    auto providers = mgr.getContextProviders(WorkspaceType::Architecture);
    assert(!providers.empty());
    assert(providers[0].required == true);

    auto perms = mgr.getPermittedOperations(WorkspaceType::Implementation);
    assert(!perms.empty());
    assert(mgr.isOperationPermitted(WorkspaceType::Implementation,
                                     OperationPermission::Write));
    assert(!mgr.isOperationPermitted(WorkspaceType::Architecture,
                                      OperationPermission::Write));

    auto budget = mgr.getResourceBudget(WorkspaceType::Performance);
    assert(budget.max_memory_bytes > 0);

    std::cout << " PASS\n";
}

void test_all_ten_profiles() {
    std::cout << "[TEST] All ten profiles...";

    SpecializedWorkspaceManager mgr;
    mgr.initialize();

    const std::vector<WorkspaceType> expected = {
        WorkspaceType::Architecture,
        WorkspaceType::Implementation,
        WorkspaceType::Debugging,
        WorkspaceType::Testing,
        WorkspaceType::Performance,
        WorkspaceType::Documentation,
        WorkspaceType::NativeAssembly,
        WorkspaceType::ModelDevelopment,
        WorkspaceType::CreativeGeneration,
        WorkspaceType::GameDevelopment
    };

    for (const auto& type : expected) {
        auto profile = mgr.getProfile(type);
        assert(profile.has_value());
        assert(!profile->name.empty());
        assert(!profile->description.empty());
        assert(profile->persistent);
        assert(profile->isolated);
    }

    std::cout << " PASS (" << expected.size() << " profiles verified)\n";
}

void test_cold_restore_and_persist() {
    std::cout << "[TEST] Cold restore and persist...";

    SpecializedWorkspaceManager mgr;
    mgr.initialize();

    std::string id = mgr.createSession(WorkspaceType::Performance,
                                        "F:\\rawrxd\\src");
    mgr.activateSession(id);
    mgr.deactivateSession(id);

    assert(mgr.coldRestoreSession(id));
    auto session = mgr.getSession(id);
    assert(session->active);

    assert(mgr.persistSession(id));

    auto stats = mgr.getStats();
    assert(stats.cold_restorations >= 1);

    std::cout << " PASS\n";
}

void test_stats() {
    std::cout << "[TEST] Statistics tracking...";

    SpecializedWorkspaceManager mgr;
    mgr.initialize();

    mgr.createSession(WorkspaceType::Architecture, "F:\\rawrxd");
    mgr.createSession(WorkspaceType::Implementation, "F:\\rawrxd");

    auto stats = mgr.getStats();
    assert(stats.profiles_registered == 10);
    assert(stats.sessions_created == 2);

    std::cout << " PASS\n";
}

int main() {
    std::cout << "========================================\n";
    std::cout << "CP026 Specialized Engineering Workspaces Tests\n";
    std::cout << "========================================\n\n";

    test_initialize_and_profiles();
    test_get_profile();
    test_create_and_activate_session();
    test_switch_session();
    test_deactivate_session();
    test_open_files_and_operations();
    test_context_providers_and_permissions();
    test_all_ten_profiles();
    test_cold_restore_and_persist();
    test_stats();

    std::cout << "\n========================================\n";
    std::cout << "All CP026 tests passed\n";
    std::cout << "========================================\n";
    return 0;
}
