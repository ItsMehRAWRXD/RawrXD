// ============================================================================
// src/git/git_change_manager.h — CP027: Git-Aware Change Management
// ============================================================================
// Repository and worktree state inspection, staged and unstaged change
// separation, transactional patch application, conflict detection, user-change
// preservation, approved commit publication, recoverable transaction journal,
// rollback without destructive resets.
//
// Connects to CP025 permission authority for operation approvals and CP023
// repository index for context awareness.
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

namespace rawrxd::git {

// ============================================================================
// Data structures
// ============================================================================

enum class ChangeType : uint8_t {
    Unmodified = 0,
    Staged = 1,
    Unstaged = 2,
    Untracked = 3,
    Renamed = 4,
    Deleted = 5
};

struct FileChange {
    std::string file_path;
    ChangeType change_type = ChangeType::Unmodified;
    std::string old_hash;
    std::string new_hash;
    uint64_t size_bytes = 0;
    std::chrono::steady_clock::time_point last_modified;
    bool user_owned = true;  // Change was made by user, not by system
};

struct WorktreeState {
    std::string worktree_path;
    std::string branch_name;
    std::string commit_hash;
    bool is_detached = false;
    bool is_clean = true;
    std::vector<FileChange> changes;
    uint64_t ahead_count = 0;
    uint64_t behind_count = 0;
    std::chrono::steady_clock::time_point last_checked;
};

struct PatchOperation {
    std::string patch_id;
    std::string file_path;
    std::string old_content;
    std::string new_content;
    int start_line = 0;
    int end_line = 0;
    bool applied = false;
    bool committed = false;
    std::chrono::steady_clock::time_point created_at;
};

struct Transaction {
    std::string transaction_id;
    std::string description;
    std::vector<PatchOperation> patches;
    std::string journal_path;
    bool approved = false;
    bool completed = false;
    bool rolled_back = false;
    std::chrono::steady_clock::time_point created_at;
    std::optional<std::chrono::steady_clock::time_point> completed_at;
    std::string error_message;
};

struct ConflictInfo {
    std::string file_path;
    std::string ours_content;
    std::string theirs_content;
    std::string base_content;
    std::vector<int> conflict_lines;
};

struct GitStats {
    uint64_t worktrees_inspected = 0;
    uint64_t changes_detected = 0;
    uint64_t transactions_created = 0;
    uint64_t transactions_completed = 0;
    uint64_t transactions_rolled_back = 0;
    uint64_t conflicts_detected = 0;
    uint64_t user_changes_preserved = 0;
    uint64_t patch_validations = 0;
    uint64_t patch_validation_failures = 0;
};

// ============================================================================
// GitChangeManager — CP027 core class
// ============================================================================

class GitChangeManager {
public:
    GitChangeManager();
    ~GitChangeManager();

    // Initialize for a repository root.
    bool initialize(const std::string& repository_root);

    // Inspect worktree state.
    WorktreeState inspectWorktree(const std::string& worktree_path);

    // Get changes for a worktree (staged vs unstaged vs untracked).
    std::vector<FileChange> getChanges(
        const std::string& worktree_path);

    // Separate changes by type.
    std::map<ChangeType, std::vector<FileChange>> separateChanges(
        const std::string& worktree_path);

    // Create a transaction from a set of patches.
    std::string createTransaction(const std::string& description,
                                   const std::vector<PatchOperation>& patches);

    // Approve a transaction (requires CP025 permission).
    bool approveTransaction(const std::string& transaction_id,
                             const std::string& approver);

    // Apply a transaction (write patches to files).
    bool applyTransaction(const std::string& transaction_id);

    // Rollback a transaction (restore original content).
    bool rollbackTransaction(const std::string& transaction_id);

    // Detect conflicts between a patch and current file content.
    std::optional<ConflictInfo> detectConflict(
        const std::string& file_path,
        const std::string& patch_content);

    // Validate a patch before applying.
    bool validatePatch(const PatchOperation& patch);

    // Commit an approved transaction.
    bool commitTransaction(const std::string& transaction_id,
                            const std::string& commit_message);

    // Get all transactions.
    std::vector<Transaction> getTransactions() const;

    // Get transaction by ID.
    std::optional<Transaction> getTransaction(
        const std::string& transaction_id) const;

    // Handle detached HEAD — create recovery branch.
    std::string createRecoveryBranch(const std::string& worktree_path,
                                      const std::string& branch_name);

    // Detect divergence between local and remote branches.
    struct DivergenceInfo {
        uint64_t ahead = 0;
        uint64_t behind = 0;
        bool has_divergence = false;
        std::string local_hash;
        std::string remote_hash;
    };

    DivergenceInfo detectDivergence(const std::string& branch_name);

    // Preserve user changes (mark as user-owned).
    void preserveUserChanges(const std::string& worktree_path);

    // Get statistics.
    GitStats getStats() const;

    // Register a callback for transaction events.
    using TransactionCallback = std::function<void(const Transaction&)>;
    void registerTransactionCallback(TransactionCallback cb);

private:
    // Internal helpers
    std::string generateId();
    std::string computeFileHash(const std::string& file_path) const;
    bool isPathIgnored(const std::string& file_path) const;
    void writeJournal(const Transaction& transaction);
    bool readJournal(const std::string& transaction_id,
                      Transaction& transaction) const;

    // State
    mutable std::shared_mutex m_mutex;
    std::string m_repository_root;

    std::unordered_map<std::string, WorktreeState> m_worktree_states;
    std::unordered_map<std::string, Transaction> m_transactions;
    std::unordered_map<std::string, std::vector<PatchOperation>> m_patch_journals;

    std::set<std::string> m_user_owned_files;  // Files with user changes
    std::set<std::string> m_ignored_paths;     // Paths to ignore (build artifacts, etc.)

    GitStats m_stats;
    TransactionCallback m_transaction_cb;

    static constexpr size_t kMaxTransactions = 1000;
};
} // namespace rawrxd::git
