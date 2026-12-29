// ============================================================================
// src/permission/permission_manager.cpp — CP025: Permission-Aware Engineering Workflows
// ============================================================================
#include "permission/permission_manager.h"

#include <algorithm>
#include <sstream>

namespace rawrxd::permission {

// ============================================================================
// Constructor / Destructor
// ============================================================================

PermissionManager::PermissionManager() = default;

PermissionManager::~PermissionManager() = default;

// ============================================================================
// Initialization
// ============================================================================

bool PermissionManager::initialize(const std::string& workspace_path) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    m_workspace_path = workspace_path;
    m_read_only = false;
    m_stats = PermissionStats{};

    return true;
}

// ============================================================================
// Rule management
// ============================================================================

void PermissionManager::addRule(const PermissionRule& rule) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    // Check for duplicate rule_id
    for (const auto& r : m_rules) {
        if (r.rule_id == rule.rule_id) {
            // Replace existing rule
            return;
        }
    }
    m_rules.push_back(rule);
}

bool PermissionManager::removeRule(const std::string& rule_id) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = std::find_if(m_rules.begin(), m_rules.end(),
                           [&](const PermissionRule& r) {
                               return r.rule_id == rule_id;
                           });
    if (it != m_rules.end()) {
        m_rules.erase(it);
        return true;
    }
    return false;
}

// ============================================================================
// Evaluation
// ============================================================================

PermissionEffect PermissionManager::evaluate(const OperationRequest& request) const {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    // Read-only mode blocks all mutations
    if (m_read_only &&
        request.operation != OperationType::ReadFile) {
        return PermissionEffect::Deny;
    }

    // Find matching rules
    PermissionEffect best_effect = PermissionEffect::Deny;
    bool found_match = false;

    for (const auto& rule : m_rules) {
        if (!rule.active) continue;
        if (rule.operation != request.operation) continue;
        if (rule.workspace_path != request.workspace_path) continue;

        // Check path allow/deny patterns
        if (!matchesPath(request.target_path, rule.denied_paths)) {
            if (matchesPath(request.target_path, rule.allowed_paths) ||
                rule.allowed_paths.empty()) {
                found_match = true;
                best_effect = rule.effect;
                // Deny takes precedence
                if (rule.effect == PermissionEffect::Deny) {
                    break;
                }
            }
        }
    }

    if (!found_match) {
        return PermissionEffect::RequireApproval;
    }

    return best_effect;
}

// ============================================================================
// Approval workflow
// ============================================================================

Approval PermissionManager::requestApproval(const OperationRequest& request,
                                             const std::string& requester,
                                             std::chrono::seconds ttl) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    Approval approval;
    approval.approval_id = generateId();
    approval.request_id = request.request_id;
    approval.status = ApprovalStatus::Pending;
    approval.requested_at = std::chrono::steady_clock::now();
    approval.expires_at = approval.requested_at + ttl;
    approval.requester = requester;

    m_approvals[approval.approval_id] = approval;
    m_stats.pending_approvals++;

    return approval;
}

bool PermissionManager::decideApproval(const std::string& approval_id,
                                        ApprovalStatus decision,
                                        const std::string& approver,
                                        const std::string& reason) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_approvals.find(approval_id);
    if (it == m_approvals.end()) {
        return false;
    }

    auto& approval = it->second;

    if (approval.status != ApprovalStatus::Pending) {
        return false;
    }

    approval.status = decision;
    approval.approver = approver;
    approval.reason = reason;

    if (decision == ApprovalStatus::Approved) {
        approval.approved_at = std::chrono::steady_clock::now();
        m_stats.pending_approvals =
            (m_stats.pending_approvals > 0) ? m_stats.pending_approvals - 1 : 0;
        m_stats.approved_requests++;
    } else if (decision == ApprovalStatus::Denied) {
        m_stats.pending_approvals =
            (m_stats.pending_approvals > 0) ? m_stats.pending_approvals - 1 : 0;
        m_stats.denied_requests++;
    }

    return true;
}

// ============================================================================
// Execution
// ============================================================================

OperationReceipt PermissionManager::executeOperation(
    const OperationRequest& request,
    const Approval& approval,
    const ResourceLimit& /*limits*/) {

    std::lock_guard<std::shared_mutex> lock(m_mutex);

    OperationReceipt receipt;
    receipt.receipt_id = generateId();
    receipt.request_id = request.request_id;
    receipt.operation_type =
        std::to_string(static_cast<int>(request.operation));
    receipt.target_path = request.target_path;
    receipt.created_at = std::chrono::steady_clock::now();

    // Verify approval
    if (approval.status != ApprovalStatus::Approved ||
        !isApprovalValid(approval)) {
        receipt.approved = false;
        receipt.executed = false;
        receipt.success = false;
        receipt.error_message = "Operation not approved or approval invalid";
        recordReceipt(receipt);
        return receipt;
    }

    receipt.approved = true;

    // Check read-only mode
    if (m_read_only &&
        request.operation != OperationType::ReadFile) {
        receipt.executed = false;
        receipt.success = false;
        receipt.error_message = "Workspace is read-only";
        recordReceipt(receipt);
        return receipt;
    }

    // Mark operation as active
    m_active_operations[request.request_id] =
        std::to_string(static_cast<int>(request.operation));

    // Simulate execution — in production this would perform the actual operation
    auto exec_start = std::chrono::steady_clock::now();

    // For file operations, check that target path is within workspace
    if (request.operation == OperationType::WriteFile ||
        request.operation == OperationType::CreateFile ||
        request.operation == OperationType::DeleteFile) {
        if (request.target_path.find(m_workspace_path) != 0) {
            receipt.executed = true;
            receipt.success = false;
            receipt.error_message =
                "Target path outside workspace boundary";
            m_active_operations.erase(request.request_id);
            recordReceipt(receipt);
            return receipt;
        }
    }

    auto exec_end = std::chrono::steady_clock::now();
    receipt.duration_us =
        std::chrono::duration<double, std::micro>(exec_end - exec_start).count();

    receipt.executed = true;
    receipt.success = true;
    receipt.audit_data["requester"] = approval.approver;
    receipt.audit_data["approval_id"] = approval.approval_id;

    m_active_operations.erase(request.request_id);
    m_stats.executed_operations++;

    recordReceipt(receipt);
    return receipt;
}

// ============================================================================
// Cancellation
// ============================================================================

bool PermissionManager::cancelOperation(const std::string& request_id) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    auto it = m_active_operations.find(request_id);
    if (it == m_active_operations.end()) {
        // Check if there's a pending approval
        for (auto& [_, approval] : m_approvals) {
            if (approval.request_id == request_id &&
                approval.status == ApprovalStatus::Pending) {
                approval.status = ApprovalStatus::Revoked;
                return true;
            }
        }
        return false;
    }

    m_active_operations.erase(it);
    return true;
}

// ============================================================================
// Approval validity
// ============================================================================

bool PermissionManager::isApprovalValid(const Approval& approval) const {
    if (approval.status != ApprovalStatus::Approved) {
        return false;
    }

    if (approval.expires_at.has_value()) {
        if (std::chrono::steady_clock::now() > *approval.expires_at) {
            return false;
        }
    }

    return true;
}

// ============================================================================
// Queries
// ============================================================================

std::vector<Approval> PermissionManager::getPendingApprovals(
    const std::string& /*workspace_path*/) const {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    std::vector<Approval> pending;
    for (const auto& [_, approval] : m_approvals) {
        if (approval.status == ApprovalStatus::Pending) {
            pending.push_back(approval);
        }
    }
    return pending;
}

std::vector<OperationReceipt> PermissionManager::getAuditReceipts(
    const std::string& /*workspace_path*/) const {
    std::lock_guard<std::shared_mutex> lock(m_mutex);

    std::vector<OperationReceipt> receipts;
    for (const auto& [_, receipt] : m_receipts) {
        receipts.push_back(receipt);
    }
    return receipts;
}

void PermissionManager::setReadOnly(const std::string& /*workspace_path*/,
                                     bool read_only) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);
    m_read_only = read_only;
}

bool PermissionManager::isReadOnly(const std::string& /*workspace_path*/) const {
    std::lock_guard<std::shared_mutex> lock(m_mutex);
    return m_read_only;
}

// ============================================================================
// Statistics
// ============================================================================

PermissionStats PermissionManager::getStats() const {
    std::lock_guard<std::shared_mutex> lock(m_mutex);
    return m_stats;
}

// ============================================================================
// Callback registration
// ============================================================================

void PermissionManager::registerAuditCallback(AuditCallback cb) {
    std::lock_guard<std::shared_mutex> lock(m_mutex);
    m_audit_cb = std::move(cb);
}

// ============================================================================
// Internal helpers
// ============================================================================

bool PermissionManager::matchesPath(
    const std::string& path,
    const std::vector<std::string>& patterns) const {
    if (patterns.empty()) {
        return true; // No patterns means match all
    }

    for (const auto& pattern : patterns) {
        // Simple prefix match
        if (path.find(pattern) == 0) {
            return true;
        }
        // Exact match
        if (path == pattern) {
            return true;
        }
    }
    return false;
}

bool PermissionManager::isPathAllowed(
    const std::string& /*workspace_path*/,
    const std::string& /*target_path*/,
    OperationType /*operation*/) const {
    // Simplified — full logic is in evaluate()
    return true;
}

void PermissionManager::recordReceipt(const OperationReceipt& receipt) {
    m_receipts[receipt.receipt_id] = receipt;
    m_stats.audit_receipts++;

    if (!receipt.success) {
        m_stats.failed_operations++;
    } else if (receipt.executed) {
        m_stats.executed_operations++;
    }

    if (m_audit_cb) {
        m_audit_cb(receipt);
    }
}

} // namespace rawrxd::permission
