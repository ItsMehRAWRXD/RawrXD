// Win32IDE_LSPServer_stubs.cpp — G1 link stubs (AGENT_RUNTIME_VALIDATION_001)
// Real Win32IDE_LSPServer.cpp excluded due to winsock1/2 include-order conflicts.
// These keep declared LSP-server entry points resolved without inventing runtime PASS.
#include "Win32IDE.h"

void Win32IDE::initLSPServer() { initLSPClient(); }
void Win32IDE::shutdownLSPServer() {
    delete m_lspServer;
    m_lspServer = nullptr;
    m_lspServerInitialized = false;
}
void Win32IDE::cmdLSPServerStart() { startAllLSPServers(); }
void Win32IDE::cmdLSPServerStop() { stopAllLSPServers(); }
void Win32IDE::cmdLSPServerReindex() {
    stopAllLSPServers();
    startAllLSPServers();
}
void Win32IDE::cmdLSPServerStatus() {
    const std::string status = getLSPStatusString();
    MessageBoxA(m_hwndMain, status.c_str(), "Language Server Status", MB_OK | MB_ICONINFORMATION);
}
void Win32IDE::cmdLSPServerStats() { OutputDebugStringA("LSP stats command is unavailable in embedded-client mode\n"); }
void Win32IDE::cmdLSPServerPublishDiagnostics() { OutputDebugStringA("LSP diagnostics are delivered by the active client\n"); }
void Win32IDE::cmdLSPServerConfig() { OutputDebugStringA("LSP configuration is controlled by the active client\n"); }
void Win32IDE::cmdLSPServerExportSymbols() { OutputDebugStringA("LSP symbol export is unavailable in embedded-client mode\n"); }
void Win32IDE::cmdLSPServerLaunchStdio() { OutputDebugStringA("LSP stdio launch is unavailable in embedded-client mode\n"); }
void Win32IDE::handleLSPServerStatusEndpoint(UINT_PTR client) {
    handleLSPStatusEndpoint(static_cast<SOCKET>(client));
}
bool Win32IDE::handleLSPServerCommand(int) {
    OutputDebugStringA("LSP server command rejected: embedded-client mode\n");
    return false;
}
void Win32IDE::forwardToLSPServer(const std::string&, const nlohmann::json&) {
    OutputDebugStringA("LSP forwarding rejected: embedded-client mode\n");
}
void Win32IDE::notifyLSPServerDidOpen(const std::string&, const std::string&, const std::string&) {
    OutputDebugStringA("LSP didOpen forwarding unavailable in embedded-client mode\n");
}
void Win32IDE::notifyLSPServerDidChange(const std::string&, const std::string&) {
    OutputDebugStringA("LSP didChange forwarding unavailable in embedded-client mode\n");
}
void Win32IDE::notifyLSPServerDidClose(const std::string&) {
    OutputDebugStringA("LSP didClose forwarding unavailable in embedded-client mode\n");
}
