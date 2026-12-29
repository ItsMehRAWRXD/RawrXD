// ============================================================================
// src/refactor/semantic_refactor.h — CP020: Semantic Refactoring Engine
// ============================================================================
// Correctness-aware source transformations: rename symbol, extract function,
// extract variable, inline variable, move declaration, change signature,
// organize imports, remove unused code, introduce constant, encapsulate field.
//
// All operations preserve reference integrity, type safety, scope, and side
// effects. Unsafe refactorings are rejected with diagnostic evidence.
//
// Integrates with the LSP symbol index and Genesis RAMF for persistence.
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
#include <chrono>
#include <cstdint>
#include <optional>
#include <filesystem>

namespace rawrxd::refactor {

// ============================================================================
// Data structures
// ============================================================================

enum class RefactorOperation : uint8_t {
    RenameSymbol = 0,
    ExtractFunction = 1,
    ExtractVariable = 2,
    InlineVariable = 3,
    MoveDeclaration = 4,
    ChangeSignature = 5,
    OrganizeImports = 6,
    RemoveUnusedCode = 7,
    IntroduceConstant = 8,
    EncapsulateField = 9
};

struct RefactorRequest {
    RefactorOperation operation;
    std::string file_path;
    int start_line = 0;
    int start_char = 0;
    int end_line = 0;
    int end_char = 0;
    std::string symbol_name;
    std::string new_name;
    std::string new_signature;
    std::vector<std::string> affected_files;
    std::map<std::string, std::string> options;
    uint64_t request_id = 0;
};

struct RefactorResult {
    bool success = false;
    RefactorOperation operation;
    uint64_t request_id = 0;
    std::string error_message;
    std::vector<std::string> modified_files;
    std::map<std::string, std::string> file_edits; // file_path -> new content
    std::vector<std::string> warnings;
    std::vector<std::string> references_updated;
    double confidence = 0.0;
    std::chrono::steady_clock::time_point timestamp;
};

struct RefactorStats {
    uint64_t total_requests = 0;
    uint64_t successful = 0;
    uint64_t rejected = 0;
    uint64_t unsafe_rejected = 0;
    std::map<RefactorOperation, uint64_t> operation_counts;
    double avg_confidence = 0.0;
};

// ============================================================================
// SemanticRefactorEngine — CP020 core class
// ============================================================================

class SemanticRefactorEngine {
public:
    SemanticRefactorEngine();
    ~SemanticRefactorEngine();

    // Set the symbol index for cross-file reference resolution.
    void setSymbolIndex(
        const std::unordered_map<std::string, std::vector<std::string>>& index);

    // Set file contents for analysis (file_path -> content).
    void setFileContents(const std::unordered_map<std::string, std::string>& contents);

    // Execute a refactoring request. Returns result with edits or rejection reason.
    RefactorResult refactor(const RefactorRequest& request);

    // Validate that a refactoring is safe before applying.
    // Returns true if safe, false with reason in output parameter.
    bool validateSafety(const RefactorRequest& request,
                        std::string& reason) const;

    // Apply a refactoring result (write edits to files).
    bool applyResult(const RefactorResult& result);

    // Get statistics.
    RefactorStats getStats() const;

    // Set Genesis RAMF context for persistence (optional).
    void setGenesisContext(void* genesis_ctx);

private:
    // Individual refactoring implementations
    RefactorResult renameSymbol(const RefactorRequest& req);
    RefactorResult extractFunction(const RefactorRequest& req);
    RefactorResult extractVariable(const RefactorRequest& req);
    RefactorResult inlineVariable(const RefactorRequest& req);
    RefactorResult moveDeclaration(const RefactorRequest& req);
    RefactorResult changeSignature(const RefactorRequest& req);
    RefactorResult organizeImports(const RefactorRequest& req);
    RefactorResult removeUnusedCode(const RefactorRequest& req);
    RefactorResult introduceConstant(const RefactorRequest& req);
    RefactorResult encapsulateField(const RefactorRequest& req);

    // Reference integrity checks
    bool checkReferenceIntegrity(const std::string& symbol_name,
                                 const std::vector<std::string>& files) const;

    bool checkTypePreservation(const std::string& old_type,
                               const std::string& new_type) const;

    bool checkScopePreservation(const std::string& symbol_name,
                                const std::string& old_scope,
                                const std::string& new_scope) const;

    bool checkSideEffectPreservation(const std::string& operation,
                                     const std::vector<std::string>& files) const;

    // Build differential test (behavioral comparison)
    bool runDifferentialTest(const RefactorResult& result) const;

    // State
    mutable std::mutex m_mutex;
    std::unordered_map<std::string, std::vector<std::string>> m_symbol_index;
    std::unordered_map<std::string, std::string> m_file_contents;
    void* m_genesis_ctx = nullptr;

    RefactorStats m_stats;
    uint64_t m_next_id = 1;
};

// ============================================================================
// Inline helpers
// ============================================================================

inline uint64_t SemanticRefactorEngine::nextId() { return m_next_id++; }

} // namespace rawrxd::refactor
