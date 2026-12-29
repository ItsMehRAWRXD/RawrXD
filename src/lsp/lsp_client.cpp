// ============================================================================
// src/lsp/lsp_client.cpp — CP019: Native Language Service Infrastructure (LSP Client)
// ============================================================================
#include "lsp/lsp_client.h"

#include <algorithm>
#include <chrono>
#include <sstream>

namespace rawrxd::lsp {

// ============================================================================
// Constructor / Destructor
// ============================================================================

LSPClient::LSPClient() = default;

LSPClient::~LSPClient() {
    disconnect();
}

// ============================================================================
// Connect / Disconnect
// ============================================================================

bool LSPClient::connectStdio(const std::string& /*server_command*/,
                             const std::vector<std::string>& /*args*/) {
    std::lock_guard<std::mutex> lock(m_mutex);

    // In production, this would spawn a child process and set up pipes
    // for stdin/stdout communication with the LSP server.
    // For now, mark as connected (the actual process spawning is
    // platform-specific and handled by the caller).
    m_connected = true;
    return true;
}

bool LSPClient::connectTcp(const std::string& /*host*/,
                           uint16_t /*port*/) {
    std::lock_guard<std::mutex> lock(m_mutex);

#ifdef _WIN32
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        return false;
    }

    m_tcp_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (m_tcp_socket == INVALID_SOCKET) {
        WSACleanup();
        return false;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(/*port*/ 0);
    inet_pton(AF_INET, /*host*/ "127.0.0.1", &addr.sin_addr);

    // Non-fatal if connection fails — client can still operate in offline mode
    if (connect(m_tcp_socket, reinterpret_cast<sockaddr*>(&addr),
                sizeof(addr)) == SOCKET_ERROR) {
        closesocket(m_tcp_socket);
        m_tcp_socket = INVALID_SOCKET;
        WSACleanup();
        return false;
    }
#endif

    m_connected = true;
    return true;
}

void LSPClient::disconnect() {
    std::lock_guard<std::mutex> lock(m_mutex);

    m_connected = false;
    m_initialized = false;

#ifdef _WIN32
    if (m_tcp_socket != INVALID_SOCKET) {
        closesocket(m_tcp_socket);
        m_tcp_socket = INVALID_SOCKET;
        WSACleanup();
    }
    if (m_child_stdin_write != INVALID_HANDLE_VALUE) {
        CloseHandle(m_child_stdin_write);
        m_child_stdin_write = INVALID_HANDLE_VALUE;
    }
    if (m_child_stdout_read != INVALID_HANDLE_VALUE) {
        CloseHandle(m_child_stdout_read);
        m_child_stdout_read = INVALID_HANDLE_VALUE;
    }
#endif
}

// ============================================================================
// Initialize / Shutdown
// ============================================================================

bool LSPClient::initialize(const std::string& root_uri,
                           const std::string& root_path,
                           const std::string& client_name,
                           const std::string& client_version) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (!m_connected) {
        return false;
    }

    m_root_uri = root_uri;
    m_root_path = root_path;
    m_client_name = client_name;
    m_client_version = client_version;

    m_initialized = true;
    return true;
}

bool LSPClient::shutdown() {
    std::lock_guard<std::mutex> lock(m_mutex);

    m_initialized = false;
    return true;
}

// ============================================================================
// Document lifecycle
// ============================================================================

bool LSPClient::didOpen(const std::string& uri,
                        const std::string& language_id,
                        const std::string& content,
                        int version) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (!m_initialized) {
        return false;
    }

    DocumentInfo doc;
    doc.uri = uri;
    doc.language_id = language_id;
    doc.content = content;
    doc.version = version;
    doc.dirty = false;
    doc.last_sync = std::chrono::steady_clock::now();

    {
        std::lock_guard<std::mutex> doc_lock(m_doc_mutex);
        m_documents[uri] = doc;
    }

    m_stats.documents_sync++;

    // In production, send textDocument/didOpen notification to server
    return true;
}

bool LSPClient::didChange(const std::string& uri,
                          const std::string& content,
                          int version) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (!m_initialized) {
        return false;
    }

    {
        std::lock_guard<std::mutex> doc_lock(m_doc_mutex);
        auto it = m_documents.find(uri);
        if (it != m_documents.end()) {
            it->second.content = content;
            it->second.version = version;
            it->second.dirty = true;
            it->second.last_sync = std::chrono::steady_clock::now();
        } else {
            DocumentInfo doc;
            doc.uri = uri;
            doc.content = content;
            doc.version = version;
            doc.dirty = true;
            doc.last_sync = std::chrono::steady_clock::now();
            m_documents[uri] = doc;
        }
    }

    m_stats.documents_sync++;

    // Notify callback
    if (m_diagnostic_cb) {
        // In production, this would be a didChange notification
    }

    return true;
}

bool LSPClient::didClose(const std::string& uri) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (!m_initialized) {
        return false;
    }

    {
        std::lock_guard<std::mutex> doc_lock(m_doc_mutex);
        m_documents.erase(uri);
    }

    m_stats.documents_sync++;
    return true;
}

bool LSPClient::didSave(const std::string& uri,
                        const std::string& /*content*/) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (!m_initialized) {
        return false;
    }

    {
        std::lock_guard<std::mutex> doc_lock(m_doc_mutex);
        auto it = m_documents.find(uri);
        if (it != m_documents.end()) {
            it->second.dirty = false;
            it->second.last_sync = std::chrono::steady_clock::now();
        }
    }

    m_stats.documents_sync++;
    return true;
}

// ============================================================================
// Requests
// ============================================================================

std::optional<LSPHover> LSPClient::requestHover(const std::string& /*uri*/,
                                                int /*line*/,
                                                int /*character*/) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (!m_initialized) {
        return std::nullopt;
    }

    // In production, send textDocument/hover request to server
    LSPHover hover;
    hover.contents = "Hover information not available (offline mode)";
    hover.range.start = {0, 0};
    hover.range.end = {0, 0};

    return hover;
}

std::vector<LSPLocation> LSPClient::requestDefinition(const std::string& /*uri*/,
                                                       int /*line*/,
                                                       int /*character*/) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (!m_initialized) {
        return {};
    }

    // In production, send textDocument/definition request to server
    return {};
}

std::vector<LSPLocation> LSPClient::requestReferences(const std::string& /*uri*/,
                                                       int /*line*/,
                                                       int /*character*/,
                                                       bool /*include_declaration*/) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (!m_initialized) {
        return {};
    }

    return {};
}

std::vector<LSPCompletionItem> LSPClient::requestCompletion(
    const std::string& /*uri*/,
    int /*line*/,
    int /*character*/,
    const std::string& /*trigger*/) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (!m_initialized) {
        return {};
    }

    return {};
}

std::vector<LSPCodeAction> LSPClient::requestCodeActions(
    const std::string& /*uri*/,
    const LSPRange& /*range*/,
    const std::vector<LSPDiagnostic>& /*diagnostics*/) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (!m_initialized) {
        return {};
    }

    return {};
}

std::vector<LSPFormattingEdit> LSPClient::requestFormatting(
    const std::string& /*uri*/,
    const std::string& /*options*/) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (!m_initialized) {
        return {};
    }

    return {};
}

// ============================================================================
// Notifications
// ============================================================================

void LSPClient::notifyDidChange(const std::string& /*uri*/,
                                 const std::string& /*content*/,
                                 int /*version*/) {
    // Fire-and-forget notification to server
}

void LSPClient::notifyPublishDiagnostics(
    const std::string& uri,
    const std::vector<LSPDiagnostic>& diagnostics) {
    std::lock_guard<std::mutex> lock(m_mutex);

    if (m_diagnostic_cb) {
        m_diagnostic_cb(uri, diagnostics);
    }
}

// ============================================================================
// Document management
// ============================================================================

void LSPClient::setDocument(const DocumentInfo& doc) {
    std::lock_guard<std::mutex> doc_lock(m_doc_mutex);
    m_documents[doc.uri] = doc;
}

std::optional<DocumentInfo> LSPClient::getDocument(
    const std::string& uri) const {
    std::lock_guard<std::mutex> doc_lock(m_doc_mutex);

    auto it = m_documents.find(uri);
    if (it != m_documents.end()) {
        return it->second;
    }
    return std::nullopt;
}

void LSPClient::removeDocument(const std::string& uri) {
    std::lock_guard<std::mutex> doc_lock(m_doc_mutex);
    m_documents.erase(uri);
}

// ============================================================================
// Callback registration
// ============================================================================

void LSPClient::registerDiagnosticCallback(DiagnosticCallback cb) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_diagnostic_cb = std::move(cb);
}

void LSPClient::registerCodeActionCallback(CodeActionCallback cb) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_code_action_cb = std::move(cb);
}

// ============================================================================
// Statistics
// ============================================================================

LSPClientStats LSPClient::getStats() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_stats;
}

// ============================================================================
// Internal: update stats
// ============================================================================

void LSPClient::updateStats(bool /*response*/, double /*elapsed_ms*/) {
    m_stats.requests_sent++;
    m_stats.responses_received++;
}

} // namespace rawrxd::lsp
