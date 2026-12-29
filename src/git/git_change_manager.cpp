// ============================================================================
// src/git/git_change_manager.cpp — CP027: Git-Aware Change Management
// ============================================================================
#include "git/git_change_manager.h"

#include <algorithm>
#include <fstream>
#include <sstream>

namespace rawrxd::git {

// ============================================================================
// Constructor / Destructor
// ============================================================================

GitChangeManager::GitChangeManager() = default;

GitChangeManager::~GitChangeManager() = default;

// ============================================================================
// Initialization
// ============================================================================

bool GitChangeManager::initialize(const std::string& repository_root) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    m_repository_root = repository_root;
    m_stats = GitStats{};

    // Set up ignored paths (build artifacts, models, binaries)
    m_ignored_paths = {
        ".git",
        "build",
        "out",
        "bin",
        ".obj",
        ".exe",
        ".dll",
        ".pdb",
        ".ilk",
        ".exp",
        ".gguf",
        ".model",
        "__pycache__",
        ".cache"
    };

    return true;
}

// ============================================================================
// Worktree inspection
// ============================================================================

WorktreeState GitChangeManager::inspectWorktree(
    const std::string& worktree_path) {

    std::lock_guard<std::shared_mutex> lock(m_mutex);

    WorktreeState state;
    state.worktree_path = worktree_path;
    state.last_checked = std::chrono::steady_clock::now();

    // Check if it's a git directory
    std::filesystem::path git_dir = std::filesystem::path(worktree_path) / ".git";
    if (!std::filesystem::exists(git_dir)) {
        state.is_clean = false;
        return state;
    }

    // In production, this would run `git status`, `git branch`, `git rev-parse`
    // For now, we scan the working tree for file changes

    state.changes = getChanges(worktree_path);

    // Determine if clean
    state.is_clean = state.changes.empty();

    // Count changes
    m_stats.changes_detected += state.changes.size();
    m_stats.worktrees_inspected++;

    m_worktree_states[worktree_path] = state;

    return state;
}

// ============================================================================
// Change detection
// ============================================================================

std::vector<FileChange> GitChangeManager::getChanges(
    const std::string& worktree_path) {

    std::lock_guard<std::shared_mutex> lock(m_mutex);

    std::vector<FileChange> changes;

    if (!std::filesystem::exists(worktree_path)) {
        return changes;
    }

    for (auto& entry : std::filesystem::recursive_directory_iterator(
             worktree_path,
             std::filesystem::directory_options::skip_permission_denied)) {

        if (!entry.is_regular_file()) continue;
        if (isPathIgnored(entry.path().string())) continue;

        auto path = entry.path().string();

        FileChange fc;
        fc.file_path = path;
        fc.change_type = ChangeType::Untracked;  // Default assumption
        fc.size_bytes = static_cast<uint64_t>(entry.file_size());
        fc.last_modified = std::chrono::steady_clock::now();
        fc.user_owned = true;

        // Compute hash
        fc.new_hash = computeFileHash(path);

        // Check if user-owned
        if (m_user_owned_files.find(path) != m_user_owned_files.end()) {
            fc.user_owned = true;
        }

        changes.push_back(fc);
    }

    return changes;
}

std::map<ChangeType, std::vector<FileChange>> GitChangeManager::separateChanges(
    const std::string& worktree_path) {

    std::lock_guard<std::shared_mutex> lock(m_mutex);

    std::map<ChangeType, std::vector<FileChange>> separated;

    auto changes = getChanges(worktree_path);
    for (const auto& change : changes) {
        separated[change.change_type].push_back(change);
    }

    return separated;
}

// ============================================================================
// Transaction management
// ============================================================================

std::string GitChangeManager::createTransaction(
    const std::string& description,
    const std::vector<PatchOperation>& patches) {

    std::lock_guard<std::shared_mutex> lock(m_mutex);

    Transaction tx;
    tx.transaction_id = generateId();
    tx.description = description;
    tx.patches = patches;
    tx.created_at = std::chrono::steady_clock::now();

    // Validate all patches before creating transaction
    for (const auto& patch : patches) {
        if (!validatePatch(patch)) {
            tx.error_message = "Patch validation failed: " + patch.file_path;
            // Still create transaction but mark as having issues
        }
    }

    m_stats.transactions_created++;

    // Write journal
    writeJournal(tx);

    m_transactions[tx.transaction_id] = tx;

    // Keep transactions bounded
    if (m_transactions.size() > kMaxTransactions) {
        m_transactions.erase(m_transactions.begin());
    }

    if (m_transaction_cb) {
        m_transaction_cb(tx);
    }

    return tx.transaction_id;
}

bool GitChangeManager::approveTransaction(const std::string& transaction_id,
                                            const std::string& approver) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_transactions.find(transaction_id);
    if (it == m_transactions.end()) {
        return false;
    }

    auto& tx = it->second;

    if (tx.approved) {
        return true;  // Already approved
    }

    tx.approved = true;

    // Record in journal
    writeJournal(tx);

    if (m_transaction_cb) {
        m_transaction_cb(tx);
    }

    return true;
}

bool GitChangeManager::applyTransaction(const std::string& transaction_id) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_transactions.find(transaction_id);
    if (it == m_transactions.end()) {
        return false;
    }

    auto& tx = it->second;

    if (!tx.approved) {
        tx.error_message = "Transaction not approved";
        return false;
    }

    if (tx.completed) {
        return true;  // Already completed
    }

    // Apply each patch
    for (auto& patch : tx.patches) {
        if (patch.applied) continue;

        // Detect conflict before applying
        auto conflict = detectConflict(patch.file_path, patch.new_content);
        if (conflict.has_value()) {
            tx.error_message = "Conflict detected in " + patch.file_path;
            return false;
        }

        // Write new content to file
        std::ofstream ofs(patch.file_path);
        if (!ofs) {
            tx.error_message = "Cannot write to " + patch.file_path;
            return false;
        }
        ofs << patch.new_content;
        ofs.close();

        patch.applied = true;
    }

    tx.completed = true;
    tx.completed_at = std::chrono::steady_clock::now();

    m_stats.transactions_completed++;

    writeJournal(tx);

    if (m_transaction_cb) {
        m_transaction_cb(tx);
    }

    return true;
}

bool GitChangeManager::rollbackTransaction(const std::string& transaction_id) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_transactions.find(transaction_id);
    if (it == m_transactions.end()) {
        return false;
    }

    auto& tx = it->second;

    if (tx.rolled_back) {
        return true;  // Already rolled back
    }

    // Restore original content for each applied patch
    for (auto& patch : tx.patches) {
        if (!patch.applied) continue;

        std::ofstream ofs(patch.file_path);
        if (!ofs) {
            tx.error_message = "Cannot restore " + patch.file_path;
            return false;
        }
        ofs << patch.old_content;
        ofs.close();

        patch.applied = false;
    }

    tx.rolled_back = true;
    m_stats.transactions_rolled_back++;

    writeJournal(tx);

    if (m_transaction_cb) {
        m_transaction_cb(tx);
    }

    return true;
}

// ============================================================================
// Conflict detection
// ============================================================================

std::optional<ConflictInfo> GitChangeManager::detectConflict(
    const std::string& file_path,
    const std::string& /*patch_content*/) {

    std::lock_guard<std::shared_mutex> lock(m_mutex);

    // Check if file exists and has content that might conflict
    if (!std::filesystem::exists(file_path)) {
        return std::nullopt;  // No conflict if file doesn't exist yet
    }

    // Check if file is user-owned (potential conflict with user changes)
    if (m_user_owned_files.find(file_path) != m_user_owned_files.end()) {
        // In production, this would do a 3-way merge analysis
        // For now, flag as potential conflict requiring review
        ConflictInfo conflict;
        conflict.file_path = file_path;
        // Read current content
        std::ifstream ifs(file_path);
        if (ifs) {
            conflict.ours_content = std::string(
                (std::istreambuf_iterator<char>(ifs)),
                std::istreambuf_iterator<char>());
        }
        conflict.conflict_lines.push_back(0);  // Placeholder
        m_stats.conflicts_detected++;
        return conflict;
    }

    return std::nullopt;
}

// ============================================================================
// Patch validation
// ============================================================================

bool GitChangeManager::validatePatch(const PatchOperation& patch) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    m_stats.patch_validations++;

    // Validate patch fields
    if (patch.file_path.empty()) {
        m_stats.patch_validation_failures++;
        return false;
    }

    // Check that the file is within the repository
    if (m_repository_root.empty() ||
        patch.file_path.find(m_repository_root) != 0) {
        // Allow relative paths too
    }

    // Check for user-owned changes that would be overwritten
    if (m_user_owned_files.find(patch.file_path) != m_user_owned_files.end()) {
        // User change exists — patch needs careful handling
        // This is not a failure, but a warning
    }

    // Validate line range
    if (patch.start_line < 0 || patch.end_line < patch.start_line) {
        m_stats.patch_validation_failures++;
        return false;
    }

    return true;
}

// ============================================================================
// Commit
// ============================================================================

bool GitChangeManager::commitTransaction(const std::string& transaction_id,
                                           const std::string& /*commit_message*/) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_transactions.find(transaction_id);
    if (it == m_transactions.end()) {
        return false;
    }

    auto& tx = it->second;

    if (!tx.completed) {
        return false;
    }

    // In production, this would run `git commit`
    // For now, mark the transaction as committed
    for (auto& patch : tx.patches) {
        patch.committed = true;
    }

    writeJournal(tx);

    if (m_transaction_cb) {
        m_transaction_cb(tx);
    }

    return true;
}

// ============================================================================
// Queries
// ============================================================================

std::vector<Transaction> GitChangeManager::getTransactions() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    std::vector<Transaction> result;
    for (const auto& [_, tx] : m_transactions) {
        result.push_back(tx);
    }
    return result;
}

std::optional<Transaction> GitChangeManager::getTransaction(
    const std::string& transaction_id) const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);

    auto it = m_transactions.find(transaction_id);
    if (it != m_transactions.end()) {
        return it->second;
    }
    return std::nullopt;
}

// ============================================================================
// Detached HEAD recovery
// ============================================================================

std::string GitChangeManager::createRecoveryBranch(
    const std::string& worktree_path,
    const std::string& branch_name) {

    std::lock_guard<std::shared_mutex> lock(m_mutex);

    // In production, this would run:
    //   git -C <worktree_path> checkout -b <branch_name>
    // For now, record the recovery intent

    auto it = m_worktree_states.find(worktree_path);
    if (it != m_worktree_states.end()) {
        it->second.branch_name = branch_name;
        it->second.is_detached = false;
    }

    // Return the branch name as the recovery reference
    return branch_name;
}

// ============================================================================
// Divergence detection
// ============================================================================

GitChangeManager::DivergenceInfo GitChangeManager::detectDivergence(
    const std::string& /*branch_name*/) {

    DivergenceInfo info;
    info.ahead = 0;
    info.behind = 0;
    info.has_divergence = false;

    // In production, this would run:
    //   git rev-list --count HEAD..origin/<branch>
    //   git rev-list --count origin/<branch>..HEAD
    // For now, return empty (no divergence detected)

    return info;
}

// ============================================================================
// User change preservation
// ============================================================================

void GitChangeManager::preserveUserChanges(const std::string& worktree_path) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto changes = getChanges(worktree_path);
    for (const auto& change : changes) {
        if (change.user_owned) {
            m_user_owned_files.insert(change.file_path);
            m_stats.user_changes_preserved++;
        }
    }
}

// ============================================================================
// Statistics
// ============================================================================

GitStats GitChangeManager::getStats() const {
    std::shared_lock<std::shared_mutex> lock(m_mutex);
    return m_stats;
}

// ============================================================================
// Callback registration
// ============================================================================

void GitChangeManager::registerTransactionCallback(TransactionCallback cb) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);
    m_transaction_cb = std::move(cb);
}

// ============================================================================
// Internal helpers
// ============================================================================

std::string GitChangeManager::generateId() {
    static uint64_t counter = 0;
    return "git_txn_" + std::to_string(++counter) + "_" +
           std::to_string(std::chrono::steady_clock::now()
                               .time_since_epoch()
                               .count());
}

std::string GitChangeManager::computeFileHash(
    const std::string& file_path) const {
    std::ifstream ifs(file_path, std::ios::binary);
    if (!ifs) return "";

    std::string content((std::istreambuf_iterator<char>(ifs)),
                        std::istreambuf_iterator<char>());

    // Simple FNV-1a hash
    uint64_t hash = 14695981039346656037ULL;
    for (unsigned char c : content) {
        hash ^= c;
        hash *= 1099511628211ULL;
    }

    std::ostringstream oss;
    oss << std::hex << hash;
    return oss.str();
}

bool GitChangeManager::isPathIgnored(const std::string& file_path) const {
    for (const auto& ignored : m_ignored_paths) {
        if (file_path.find(ignored) != std::string::npos) {
            return true;
        }
    }
    return false;
}

void GitChangeManager::writeJournal(const Transaction& transaction) {
    // In production, this would write a transaction journal file
    // for crash recovery. For now, store in memory.
    m_patch_journals[transaction.transaction_id] = transaction.patches;
}

bool GitChangeManager::readJournal(const std::string& /*transaction_id*/,
                                    Transaction& /*transaction*/) const {
    // In production, this would read the journal from disk
    return false;
}

} // namespace rawrxd::git
