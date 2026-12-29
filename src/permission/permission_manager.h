// ============================================================================
// src/permission/permission_manager.h — CP025: Permission-Aware Engineering Workflows
// ============================================================================
// Workspace-scoped permissions, read-only inspection mode, explicit edit and
// execution approvals, typed operation argument validation, resource and
// execution limits, approval expiration and cancellation, auditable operation
// receipts.
//
// Native C++17 implementation. Connects to the RawrXD IDE surface and Genesis
// engineering memory for persistent receipts.
//
// Copyright (c) 2026 RawrXD Project — All rights reserved.
// ============================================================================
#pragma once

#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <set>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <chrono>
#include <cstdint>
#include <optional>
#include <functional>
#include <filesystem>

namespace rawrxd::permission {

// ============================================================================
// Data structures
// ============================================================================

enum class OperationType : uint8_t {
    ReadFile = 0,
    WriteFile = 1,
    DeleteFile = 2,
    CreateFile = 3,
    ExecuteBuild = 4,
    ExecuteTest = 5,
    ExecuteProcess = 6,
    ModifyRegistry = 7,
    NetworkAccess = 8,
    SystemChange = 9
};

enum class PermissionEffect : uint8_t {
    Allow = 0,
    Deny = 1,
    RequireApproval = 2
};

enum class ApprovalStatus : uint8_t {
    Pending = 0,
    Approved = 1,
    Denied = 2,
    Expired = 3,
    Revoked = 4
};

struct PermissionRule {
    std::string rule_id;
    std::string workspace_path;
    OperationType operation;
    PermissionEffect effect;
    std::vector<std::string> allowed_paths;
    std::vector<std::string> denied_paths;
    std::chrono::steady_clock::time_point created_at;
    std::optional<std::chrono::steady_clock::time_point> expires_at;
    bool active = true;
};

struct OperationRequest {
    std::string request_id;
    std::string workspace_path;
    OperationType operation;
    std::string target_path;
    std::vector<std::string> arguments;
    std::chrono::steady_clock::time_point requested_at;
    std::string requester;
    std::map<std::string, std::string> metadata;
};

struct Approval {
    std::string approval_id;
    std::string request_id;
    ApprovalStatus status = ApprovalStatus::Pending;
    std::chrono::steady_clock::time_point requested_at;
    std::optional<std::chrono::steady_clock::time_point> approved_at;
    std::optional<std::chrono::steady_clock::time_point> expires_at;
    std::string approver;
    std::string reason;
};

struct OperationReceipt {
    std::string receipt_id;
    std::string request_id;
    std::string operation_type;
    std::string target_path;
    bool approved = false;
    bool executed = false;
    bool success = false;
    std::string error_message;
    std::chrono::steady_clock::time_point created_at;
    std::optional<std::chrono::steady_clock::time_point> executed_at;
    uint64_t duration_us = 0;
    std::map<std::string, std::string> audit_data;
};

struct ResourceLimit {
    uint64_t max_memory_bytes = 0;
    uint64_t max_cpu_time_ms = 0;
    uint64_t max_disk_io_bytes = 0;
    uint64_t max_network_bytes = 0;
    uint64_t max_execution_time_ms = 0;
};

struct PermissionStats {
    uint64_t total_requests = 0;
    uint64_t approved_requests = 0;
    uint64_t denied_requests = 0;
    uint64_t pending_approvals = 0;
    uint64_t expired_approvals = 0;
    uint64_t revoked_approvals = 0;
    uint64_t executed_operations = 0;
    uint64_t failed_operations = 0;
    uint64_t audit_receipts = 0;
};

// ============================================================================
// PermissionManager — CP025 core class
// ============================================================================

class PermissionManager {
public:
    PermissionManager();
    ~PermissionManager();

    // Initialize for a specific workspace.
    bool initialize(const std::string& workspace_path);

    // Add a permission rule.
    void addRule(const PermissionRule& rule);

    // Remove a rule by ID.
    bool removeRule(const std::string& rule_id);

    // Evaluate whether an operation is allowed.
    PermissionEffect evaluate(const OperationRequest& request) const;

    // Request approval for an operation that requires it.
    Approval requestApproval(const OperationRequest& request,
                              const std::string& requester,
                              std::chrono::seconds ttl);

    // Approve or deny a pending approval.
    bool decideApproval(const std::string& approval_id,
                        ApprovalStatus decision,
                        const std::string& approver,
                        const std::string& reason);

    // Execute an approved operation (with resource limits).
    OperationReceipt executeOperation(const OperationRequest& request,
                                       const Approval& approval,
                                       const ResourceLimit& limits);

    // Cancel a pending or active operation.
    bool cancelOperation(const std::string& request_id);

    // Check if an approval is still valid.
    bool isApprovalValid(const Approval& approval) const;

    // Get all pending approvals for a workspace.
    std::vector<Approval> getPendingApprovals(
        const std::string& workspace_path) const;

    // Get audit receipts.
    std::vector<OperationReceipt> getAuditReceipts(
        const std::string& workspace_path = "") const;

    // Set read-only mode for a workspace.
    void setReadOnly(const std::string& workspace_path, bool read_only);

    // Is workspace read-only?
    bool isReadOnly(const std::string& workspace_path) const;

    // Get statistics.
    PermissionStats getStats() const;

    // Register a callback for audit events.
    using AuditCallback = std::function<void(const OperationReceipt&)>;
    void registerAuditCallback(AuditCallback cb);

private:
    // Internal helpers
    std::string generateId();
    bool matchesPath(const std::string& path,
                     const std::vector<std::string>& patterns) const;
    bool isPathAllowed(const std::string& workspace_path,
                       const std::string& target_path,
                       OperationType operation) const;
    void recordReceipt(const OperationReceipt& receipt);

    // State
    mutable std::shared_mutex m_mutex;
    std::string m_workspace_path;
    bool m_read_only = false;

    std::vector<PermissionRule> m_rules;
    std::unordered_map<std::string, Approval> m_approvals;
    std::unordered_map<std::string, OperationReceipt> m_receipts;
    std::unordered_map<std::string, std::string> m_active_operations; // request_id -> operation_type

    PermissionStats m_stats;
    AuditCallback m_audit_cb;
};

// ============================================================================
// Inline helpers
// ============================================================================

inline std::string PermissionManager::generateId() {
    static uint64_t counter = 0;
    return "perm_" + std::to_string(++counter) + "_" +
           std::to_string(std::chrono::steady_clock::now()
                               .time_since_epoch()
                               .count());
}

} // namespace rawrxd::permission
