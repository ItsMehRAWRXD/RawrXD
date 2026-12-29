// ============================================================================
// src/lsp/lsp_client.h — CP019: Native Language Service Infrastructure (LSP Client)
// ============================================================================
// Native JSON-RPC 2.0 LSP client for connecting to external language servers
// (clangd, pyright, typescript-language-server, etc.). Provides document
// lifecycle synchronization, hover, go-to-definition, find references,
// diagnostic collection, code actions, semantic highlighting, and formatting
// provider registration.
//
// Zero-CRT compatible native x64 implementation.
//
// Copyright (c) 2026 RawrXD Project — All rights reserved.
// ============================================================================
#pragma once

#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <memory>
#include <mutex>
#include <chrono>
#include <cstdint>
#include <optional>
#include <functional>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

namespace rawrxd::lsp {

// ============================================================================
// Data structures
// ============================================================================

struct LSPPosition {
    int line = 0;      // 0-based
    int character = 0; // 0-based UTF-16
};

struct LSPRange {
    LSPPosition start;
    LSPPosition end;
};

struct LSPLocation {
    std::string uri;
    LSPRange range;
};

struct LSPDiagnostic {
    LSPRange range;
    int severity = 3; // 1=Error, 2=Warning, 3=Information, 4=Hint
    std::string code;
    std::string source;
    std::string message;
};

struct LSPCompletionItem {
    std::string label;
    int kind = 1;
    std::string detail;
    std::string documentation;
    std::string insert_text;
    std::vector<std::string> commit_characters;
};

struct LSPHover {
    std::string contents;
    LSPRange range;
};

struct LSPCodeAction {
    std::string title;
    std::string kind;
    bool is_preferred = false;
    std::string edit_uri;
    LSPRange edit_range;
    std::string new_text;
};

struct LSPFormattingEdit {
    LSPRange range;
    std::string new_text;
};

struct DocumentInfo {
    std::string uri;
    std::string language_id;
    std::string content;
    int version = 0;
    bool dirty = false;
    std::chrono::steady_clock::time_point last_sync;
};

struct LSPClientStats {
    uint64_t requests_sent = 0;
    uint64_t responses_received = 0;
    uint64_t notifications_received = 0;
    uint64_t errors = 0;
    uint64_t documents_sync = 0;
    double avg_response_ms = 0.0;
    double p95_response_ms = 0.0;
};

// ============================================================================
// LSPClient — CP019 core class
// ============================================================================

class LSPClient {
public:
    LSPClient();
    ~LSPClient();

    // Connect to an LSP server via stdio (child process) or TCP port.
    bool connectStdio(const std::string& server_command,
                      const std::vector<std::string>& args);
    bool connectTcp(const std::string& host, uint16_t port);

    // Disconnect from the server.
    void disconnect();

    bool is_connected() const { return m_connected; }

    // Initialize the LSP session.
    bool initialize(const std::string& root_uri,
                    const std::string& root_path,
                    const std::string& client_name = "rawrxd",
                    const std::string& client_version = "1.0.0");

    // Shutdown the LSP session.
    bool shutdown();

    // Document lifecycle
    bool didOpen(const std::string& uri,
                 const std::string& language_id,
                 const std::string& content,
                 int version);
    bool didChange(const std::string& uri,
                   const std::string& content,
                   int version);
    bool didClose(const std::string& uri);
    bool didSave(const std::string& uri, const std::string& content = "");

    // Requests
    std::optional<LSPHover> requestHover(const std::string& uri,
                                         int line,
                                         int character);
    std::vector<LSPLocation> requestDefinition(const std::string& uri,
                                               int line,
                                               int character);
    std::vector<LSPLocation> requestReferences(const std::string& uri,
                                               int line,
                                               int character,
                                               bool include_declaration);
    std::vector<LSPCompletionItem> requestCompletion(const std::string& uri,
                                                     int line,
                                                     int character,
                                                     const std::string& trigger);
    std::vector<LSPCodeAction> requestCodeActions(const std::string& uri,
                                                  const LSPRange& range,
                                                  const std::vector<LSPDiagnostic>& diagnostics);
    std::vector<LSPFormattingEdit> requestFormatting(const std::string& uri,
                                                     const std::string& options);

    // Notifications (fire-and-forget)
    void notifyDidChange(const std::string& uri,
                         const std::string& content,
                         int version);
    void notifyPublishDiagnostics(const std::string& uri,
                                  const std::vector<LSPDiagnostic>& diagnostics);

    // Document management (local cache)
    void setDocument(const DocumentInfo& doc);
    std::optional<DocumentInfo> getDocument(const std::string& uri) const;
    void removeDocument(const std::string& uri);

    // Register a callback for incoming diagnostics from the server.
    using DiagnosticCallback = std::function<
        void(const std::string& uri, const std::vector<LSPDiagnostic>&)>;
    void registerDiagnosticCallback(DiagnosticCallback cb);

    // Register a callback for incoming code actions.
    using CodeActionCallback = std::function<
        void(const std::string& uri, const std::vector<LSPCodeAction>&)>;
    void registerCodeActionCallback(CodeActionCallback cb);

    // Get statistics.
    LSPClientStats getStats() const;

private:
    // Internal helpers
    int nextRequestId();
    void updateStats(bool response, double elapsed_ms);

    // State
    mutable std::mutex m_mutex;
    bool m_connected = false;
    bool m_initialized = false;

#ifdef _WIN32
    // stdio child process handles
    HANDLE m_child_stdin_write = INVALID_HANDLE_VALUE;
    HANDLE m_child_stdout_read = INVALID_HANDLE_VALUE;
    PROCESS_INFORMATION m_child_pi{};
    SOCKET m_tcp_socket = INVALID_SOCKET;
#endif

    int m_next_request_id = 1;
    std::string m_root_uri;
    std::string m_root_path;
    std::string m_client_name;
    std::string m_client_version;

    // Local document cache
    std::unordered_map<std::string, DocumentInfo> m_documents;
    mutable std::mutex m_doc_mutex;

    // Callbacks
    DiagnosticCallback m_diagnostic_cb;
    CodeActionCallback m_code_action_cb;

    LSPClientStats m_stats;

    static constexpr int kInitializeCapability = 0;
};

// ============================================================================
// Inline helpers
// ============================================================================

inline int LSPClient::nextRequestId() {
    return m_next_request_id++;
}

} // namespace rawrxd::lsp
