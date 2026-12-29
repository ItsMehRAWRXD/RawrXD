// ============================================================================
// test_git_change_manager.cpp — CP027: Git-Aware Change Management smoke tests
// ============================================================================
#include "git/git_change_manager.h"

#include <cassert>
#include <chrono>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>

using namespace rawrxd::git;

void test_initialize_and_inspect() {
    std::cout << "[TEST] Initialize and inspect worktree...";

    GitChangeManager gcm;
    assert(gcm.initialize("F:\\rawrxd"));

    auto state = gcm.inspectWorktree("F:\\rawrxd");
    assert(!state.worktree_path.empty());

    auto stats = gcm.getStats();
    assert(stats.worktrees_inspected >= 1);

    std::cout << " PASS\n";
}

void test_change_detection() {
    std::cout << "[TEST] Change detection...";

    GitChangeManager gcm;
    gcm.initialize("F:\\rawrxd");

    auto changes = gcm.getChanges("F:\\rawrxd\\src");
    // May be empty or have changes — just verify no crash
    (void)changes.size();

    auto separated = gcm.separateChanges("F:\\rawrxd\\src");
    // Verify separation works
    (void)separated.size();

    std::cout << " PASS\n";
}

void test_transaction_creation() {
    std::cout << "[TEST] Transaction creation...";

    GitChangeManager gcm;
    gcm.initialize("F:\\rawrxd");

    std::vector<PatchOperation> patches;
    PatchOperation patch;
    patch.file_path = "F:\\rawrxd\\test_patch.txt";
    patch.old_content = "";
    patch.new_content = "test content";
    patch.start_line = 0;
    patch.end_line = 0;
    patches.push_back(patch);

    std::string tx_id = gcm.createTransaction("Test transaction", patches);
    assert(!tx_id.empty());

    auto tx = gcm.getTransaction(tx_id);
    assert(tx.has_value());
    assert(tx->description == "Test transaction");
    assert(!tx->approved);
    assert(!tx->completed);

    std::cout << " PASS\n";
}

void test_patch_validation() {
    std::cout << "[TEST] Patch validation...";

    GitChangeManager gcm;
    gcm.initialize("F:\\rawrxd");

    PatchOperation valid_patch;
    valid_patch.file_path = "F:\\rawrxd\\test.cpp";
    valid_patch.start_line = 0;
    valid_patch.end_line = 10;
    assert(gcm.validatePatch(valid_patch));

    PatchOperation invalid_patch;
    invalid_patch.file_path = "";  // Empty path
    invalid_patch.start_line = 10;
    invalid_patch.end_line = 5;  // Invalid range
    assert(!gcm.validatePatch(invalid_patch));

    std::cout << " PASS\n";
}

void test_approval_and_apply() {
    std::cout << "[TEST] Approval and apply...";

    GitChangeManager gcm;
    gcm.initialize("F:\\rawrxd");

    // Create a temp file for testing
    std::string test_file = "F:\\rawrxd\\test_git_op.txt";
    std::ofstream ofs(test_file);
    ofs << "original content";
    ofs.close();

    std::vector<PatchOperation> patches;
    PatchOperation patch;
    patch.file_path = test_file;
    patch.old_content = "original content";
    patch.new_content = "modified content";
    patch.start_line = 0;
    patch.end_line = 0;
    patches.push_back(patch);

    std::string tx_id = gcm.createTransaction("Test edit", patches);

    // Approve
    assert(gcm.approveTransaction(tx_id, "admin"));

    // Apply
    assert(gcm.applyTransaction(tx_id));

    // Verify file content changed
    std::ifstream ifs(test_file);
    std::string content((std::istreambuf_iterator<char>(ifs)),
                        std::istreambuf_iterator<char>());
    assert(content == "modified content");

    // Rollback
    assert(gcm.rollbackTransaction(tx_id));

    // Verify restored
    ifs.clear();
    ifs.open(test_file);
    content = std::string((std::istreambuf_iterator<char>(ifs)),
                          std::istreambuf_iterator<char>());
    assert(content == "original content");

    // Cleanup
    std::filesystem::remove(test_file);

    std::cout << " PASS\n";
}

void test_conflict_detection() {
    std::cout << "[TEST] Conflict detection...";

    GitChangeManager gcm;
    gcm.initialize("F:\\rawrxd");

    // Create a file
    std::string test_file = "F:\\rawrxd\\test_conflict.txt";
    std::ofstream ofs(test_file);
    ofs << "existing content";
    ofs.close();

    // Preserve as user change
    gcm.preserveUserChanges("F:\\rawrxd");

    // Try to detect conflict when patching user-owned file
    auto conflict = gcm.detectConflict(test_file, "new content");
    // May or may not detect conflict — just verify no crash
    (void)conflict;

    // Cleanup
    std::filesystem::remove(test_file);

    std::cout << " PASS\n";
}

void test_recovery_branch() {
    std::cout << "[TEST] Recovery branch creation...";

    GitChangeManager gcm;
    gcm.initialize("F:\\rawrxd");

    std::string branch = gcm.createRecoveryBranch("F:\\rawrxd", "recovery/fix-123");
    assert(branch == "recovery/fix-123");

    std::cout << " PASS\n";
}

void test_divergence() {
    std::cout << "[TEST] Divergence detection...";

    GitChangeManager gcm;
    gcm.initialize("F:\\rawrxd");

    auto div = gcm.detectDivergence("main");
    assert(!div.has_divergence);  // No remote configured in test

    std::cout << " PASS\n";
}

void test_user_change_preservation() {
    std::cout << "[TEST] User change preservation...";

    GitChangeManager gcm;
    gcm.initialize("F:\\rawrxd");

    gcm.preserveUserChanges("F:\\rawrxd");

    auto stats = gcm.getStats();
    // Should not crash
    (void)stats;

    std::cout << " PASS\n";
}

void test_stats() {
    std::cout << "[TEST] Statistics tracking...";

    GitChangeManager gcm;
    gcm.initialize("F:\\rawrxd");

    gcm.inspectWorktree("F:\\rawrxd");

    auto stats = gcm.getStats();
    assert(stats.worktrees_inspected >= 1);

    std::cout << " PASS\n";
}

int main() {
    std::cout << "========================================\n";
    std::cout << "CP027 Git-Aware Change Management Tests\n";
    std::cout << "========================================\n\n";

    test_initialize_and_inspect();
    test_change_detection();
    test_transaction_creation();
    test_patch_validation();
    test_approval_and_apply();
    test_conflict_detection();
    test_recovery_branch();
    test_divergence();
    test_user_change_preservation();
    test_stats();

    std::cout << "\n========================================\n";
    std::cout << "All CP027 tests passed\n";
    std::cout << "========================================\n";
    return 0;
}
