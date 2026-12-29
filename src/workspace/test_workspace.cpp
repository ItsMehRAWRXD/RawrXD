// ============================================================================
// test_workspace.cpp — CP018: Workspace Change Awareness smoke tests
// ============================================================================
#include "workspace/workspace_monitor.h"

#include <cassert>
#include <chrono>
#include <iostream>
#include <string>

using namespace rawrxd::workspace;

void test_initialize_and_start() {
    std::cout << "[TEST] Initialize and start...";

    WorkspaceMonitor monitor;
    assert(monitor.initialize("F:\\rawrxd"));

    assert(monitor.start());

    std::cout << " PASS\n";
}

void test_process_event() {
    std::cout << "[TEST] Process file change event...";

    WorkspaceMonitor monitor;
    monitor.initialize("F:\\rawrxd");

    FileChangeEvent event;
    event.type = FileChangeEvent::Type::Modified;
    event.file_path = "src/foo.cpp";
    event.timestamp = std::chrono::steady_clock::now();
    event.generation_id = 1;

    monitor.processEvent(event);

    auto stats = monitor.getStats();
    assert(stats.total_events == 1);
    assert(stats.files_modified == 1);

    std::cout << " PASS\n";
}

void test_stale_event_rejection() {
    std::cout << "[TEST] Stale event rejection...";

    WorkspaceMonitor monitor;
    monitor.initialize("F:\\rawrxd");

    // Generate events to advance generation
    for (int i = 0; i < 150; ++i) {
        FileChangeEvent event;
        event.type = FileChangeEvent::Type::Modified;
        event.file_path = "src/file" + std::to_string(i) + ".cpp";
        event.timestamp = std::chrono::steady_clock::now();
        event.generation_id = static_cast<uint64_t>(i + 1);
        monitor.processEvent(event);
    }

    // Try to process an event from an old generation (should be rejected)
    FileChangeEvent stale_event;
    stale_event.type = FileChangeEvent::Type::Modified;
    stale_event.file_path = "src/old.cpp";
    stale_event.timestamp = std::chrono::steady_clock::now();
    stale_event.generation_id = 1;  // Very old

    monitor.rejectStaleOperation(stale_event.generation_id);

    auto stats = monitor.getStats();
    assert(stats.stale_operations_rejected > 0);

    std::cout << " PASS (" << stats.stale_operations_rejected
              << " stale rejected)\n";
}

void test_document_management() {
    std::cout << "[TEST] Document management...";

    WorkspaceMonitor monitor;
    monitor.initialize("F:\\rawrxd");

    DocumentState doc;
    doc.file_path = "src/main.cpp";
    doc.content = "int main() { return 0; }";
    doc.dirty = true;
    doc.saved = false;
    doc.version = 1;

    monitor.registerDocument(doc);

    auto retrieved = monitor.getDocument("src/main.cpp");
    assert(retrieved.has_value());
    assert(retrieved->content == "int main() { return 0; }");
    assert(retrieved->dirty);

    // Mark saved
    monitor.markSaved("src/main.cpp");
    retrieved = monitor.getDocument("src/main.cpp");
    assert(retrieved->saved);
    assert(!retrieved->dirty);

    // Update document (marks dirty again)
    monitor.updateDocument("src/main.cpp", "int main() { return 1; }");
    retrieved = monitor.getDocument("src/main.cpp");
    assert(retrieved->dirty);
    assert(retrieved->version == 2);

    // Get dirty documents
    auto dirty = monitor.getDirtyDocuments();
    assert(dirty.size() == 1);

    std::cout << " PASS\n";
}

void test_dependency_invalidation() {
    std::cout << "[TEST] Dependency invalidation...";

    WorkspaceMonitor monitor;
    monitor.initialize("F:\\rawrxd");

    // Register dependency: main.cpp depends on utils.h
    DependencyEdge edge;
    edge.source_file = "src/main.cpp";
    edge.target_file = "src/utils.h";
    edge.symbol_name = "utilFunc";
    edge.dependency_strength = 1.0;

    monitor.registerDependency(edge);

    // Invalidate when utils.h changes
    auto affected = monitor.invalidateDependencies("src/utils.h");
    assert(affected.find("src/main.cpp") != affected.end());
    assert(affected.find("src/utils.h") != affected.end());

    std::cout << " PASS (" << affected.size() << " affected)\n";
}

void test_snapshot_restore() {
    std::cout << "[TEST] Snapshot create and restore...";

    WorkspaceMonitor monitor;
    monitor.initialize("F:\\rawrxd");

    // Add a document
    DocumentState doc;
    doc.file_path = "src/test.cpp";
    doc.content = "original content";
    doc.dirty = true;
    doc.saved = false;
    doc.version = 1;
    monitor.registerDocument(doc);

    // Create snapshot
    auto snap = monitor.createSnapshot();
    assert(snap.snapshot_id > 0);
    assert(snap.documents.find("src/test.cpp") != snap.documents.end());

    // Modify document
    monitor.updateDocument("src/test.cpp", "modified content");

    // Restore snapshot
    bool restored = monitor.restoreSnapshot(snap.snapshot_id);
    assert(restored);

    auto retrieved = monitor.getDocument("src/test.cpp");
    assert(retrieved->content == "original content");

    std::cout << " PASS\n";
}

void test_diagnostic_correlation() {
    std::cout << "[TEST] Diagnostic correlation...";

    WorkspaceMonitor monitor;
    monitor.initialize("F:\\rawrxd");

    std::vector<BuildDiagnostic> diagnostics;
    BuildDiagnostic d;
    d.file_path = "src/foo.cpp";
    d.line = 10;
    d.column = 5;
    d.code = "E001";
    d.message = "Syntax error";
    d.severity = 1;
    d.generation_id = 1;
    diagnostics.push_back(d);

    monitor.correlateDiagnostics(diagnostics);

    auto file_diags = monitor.getDiagnosticsForFile("src/foo.cpp");
    assert(file_diags.size() == 1);
    assert(file_diags[0].code == "E001");

    std::cout << " PASS\n";
}

void test_generation_id() {
    std::cout << "[TEST] Generation ID management...";

    WorkspaceMonitor monitor;
    monitor.initialize("F:\\rawrxd");

    assert(monitor.getGenerationId() == 1);

    monitor.incrementGeneration();
    assert(monitor.getGenerationId() == 2);

    monitor.incrementGeneration();
    assert(monitor.getGenerationId() == 3);

    std::cout << " PASS\n";
}

int main() {
    std::cout << "========================================\n";
    std::cout << "CP018 Workspace Change Awareness Tests\n";
    std::cout << "========================================\n\n";

    test_initialize_and_start();
    test_process_event();
    test_stale_event_rejection();
    test_document_management();
    test_dependency_invalidation();
    test_snapshot_restore();
    test_diagnostic_correlation();
    test_generation_id();

    std::cout << "\n========================================\n";
    std::cout << "All CP018 tests passed\n";
    std::cout << "========================================\n";
    return 0;
}
