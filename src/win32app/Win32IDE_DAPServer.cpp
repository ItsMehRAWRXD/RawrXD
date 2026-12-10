// ============================================================================
// Win32IDE_DAPServer.cpp — Debug Adapter Protocol Implementation
// ============================================================================
// Full DAP 1.70 server for VS Code, Cursor, Windsurf IDE compatibility.
// Provides JSON-RPC messaging over TCP (port 5678) or stdio.
//
// Implements:
//   - Initialize, Launch, Attach, Terminate, Disconnect
//   - SetBreakpoints, SetExceptionBreakpoints, Threads, StackTrace
//   - Variables, Scopes, Evaluate, Continue, Step, Next, StepOut
//   - Events: stopped (breakpoint/step/exception), terminated, output
//
// Architecture: Single-threaded event loop, JSON parsing via nlohmann/json
// ============================================================================

// winsock2.h MUST precede windows.h, otherwise windows.h drags in the
// legacy winsock.h and sockaddr/sockaddr_in are defined twice (C2011).
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include "Win32IDE.h"
#include <fstream>
#include <nlohmann/json.hpp>
#include <thread>
#include <queue>
#include <mutex>

using json = nlohmann::json;

#pragma comment(lib, "ws2_32.lib")

// ============================================================================
// DAP MESSAGE TYPES
// ============================================================================

namespace DAP
{
    // DAP Message base structure
    struct Message
    {
        int seq = 0;
        std::string type;  // "request", "response", "event"
    };

    struct Request : Message
    {
        std::string command;
        json arguments;
    };

    struct Response : Message
    {
        int request_seq = 0;
        bool success = true;
        std::string message;
        json body;
    };

    struct Event : Message
    {
        std::string event;
        json body;
    };

    // Capability flags
    struct Capabilities
    {
        bool supportsConfigurationDoneRequest = true;
        bool supportsFunctionBreakpoints = false;
        bool supportsConditionalBreakpoints = true;
        bool supportsEvaluateForHovers = true;
        bool supportsStepBack = false;
        bool supportsSetVariable = false;
        bool supportsRestartFrame = false;
        bool supportsGotoTargetsRequest = false;
        bool supportsSteppingGranularity = false;
        bool supportsStepInTargetsRequest = false;
        bool supportsClipboardContext = false;
        bool supportsLaunchUnequalDebugee = false;
        bool supportsVariablePaging = false;
        bool supportsTerminateDebuggee = true;
        bool supportsDelayedStackTraceLoading = false;
        bool supportsLoadedSourcesRequest = false;
    };
}

// ============================================================================
// DAP SERVER STATE AND MANAGEMENT
// ============================================================================

struct DAPClientState
{
    SOCKET socket = INVALID_SOCKET;
    bool initialized = false;
    bool configurationDone = false;
    int nextSeq = 0;
    int nextThreadId = 1000;
    
    std::queue<std::string> outgoing;  // Response queue
    std::mutex outgoingMutex;
};

// ============================================================================
// DAP MESSAGE HANDLERS
// ============================================================================

class Win32IDE_DAPServer
{
  public:
    Win32IDE_DAPServer(Win32IDE* parent);
    ~Win32IDE_DAPServer();

    // Lifecycle
    bool startServer(uint16_t port = 5678);
    void stopServer();
    bool isRunning() const;

    // Message handling
    void onRequest(const DAP::Request& req, DAPClientState& client);
    void sendResponse(DAPClientState& client, int requestSeq, bool success, const json& body,
                      const std::string& message = "");
    void sendEvent(DAPClientState& client, const std::string& event, const json& body = {});

    // Request handlers
    void handleInitialize(DAPClientState& client, const DAP::Request& req);
    void handleLaunch(DAPClientState& client, const DAP::Request& req);
    void handleAttach(DAPClientState& client, const DAP::Request& req);
    void handleTerminate(DAPClientState& client, const DAP::Request& req);
    void handleConfigurationDone(DAPClientState& client, const DAP::Request& req);
    void handleSetBreakpoints(DAPClientState& client, const DAP::Request& req);
    void handleSetExceptionBreakpoints(DAPClientState& client, const DAP::Request& req);
    void handleStackTrace(DAPClientState& client, const DAP::Request& req);
    void handleVariables(DAPClientState& client, const DAP::Request& req);
    void handleScopes(DAPClientState& client, const DAP::Request& req);
    void handleThreads(DAPClientState& client, const DAP::Request& req);
    void handleContinue(DAPClientState& client, const DAP::Request& req);
    void handlePause(DAPClientState& client, const DAP::Request& req);
    void handleNext(DAPClientState& client, const DAP::Request& req);
    void handleStepIn(DAPClientState& client, const DAP::Request& req);
    void handleStepOut(DAPClientState& client, const DAP::Request& req);
    void handleEvaluate(DAPClientState& client, const DAP::Request& req);
    void handleSetVariable(DAPClientState& client, const DAP::Request& req);
    void handleSource(DAPClientState& client, const DAP::Request& req);

    // Event broadcasting
    void broadcastStopped(const std::string& reason, int threadId = 1000, const std::string& text = "");
    void broadcastTerminated();
    void broadcastOutput(const std::string& text, const std::string& category = "console");
    void broadcastThread(int threadId, const std::string& reason);

    // Debugger state hooks (called from the native debugger engine); same
    // public contract as Win32IDE_DAPServer.h. Bodies are defined below.
    void notifyBreakpointHit(int threadId, const std::string& reason, int frameId = 0);
    void notifyThreadCreated(int threadId, const std::string& threadName);
    void notifyThreadExited(int threadId);
    void notifyProgramTerminated();
    void notifyDebugOutput(const std::string& text, const std::string& category = "console");

  private:
    Win32IDE* m_parentIDE = nullptr;
    SOCKET m_serverSocket = INVALID_SOCKET;
    std::thread m_serverThread;
    bool m_running = false;
    bool m_wsaStarted = false;
    DAPClientState m_client;

    static DWORD WINAPI ServerThreadProc(LPVOID param);
    void serverLoop();
    bool parseMessage(const std::string& raw, DAP::Request& req);
    std::string formatMessage(const json& msg);
};

static bool dapThreadExists(Win32IDE* ide, int threadId)
{
    if (!ide || !ide->isDebugActive()) return false;
    if (threadId <= 0) return true;
    const auto threads = ide->getDebugThreads();
    return std::any_of(threads.begin(), threads.end(),
        [&](const auto& t) { return static_cast<int>(t.first) == threadId; });
}

// ============================================================================
// DAP SERVER IMPLEMENTATION
// ============================================================================

Win32IDE_DAPServer::Win32IDE_DAPServer(Win32IDE* parent) : m_parentIDE(parent)
{
}

Win32IDE_DAPServer::~Win32IDE_DAPServer()
{
    stopServer();
}

bool Win32IDE_DAPServer::startServer(uint16_t port)
{
    if (m_running)
        return false;

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0)
        return false;
    m_wsaStarted = true;

    m_serverSocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (m_serverSocket == INVALID_SOCKET) {
        WSACleanup();
        m_wsaStarted = false;
        return false;
    }

    sockaddr_in serverAddr{};
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(port);
    serverAddr.sin_addr.s_addr = inet_addr("127.0.0.1");

    if (bind(m_serverSocket, (sockaddr*)&serverAddr, sizeof(serverAddr)) == SOCKET_ERROR)
    {
        closesocket(m_serverSocket);
        m_serverSocket = INVALID_SOCKET;
        WSACleanup();
        m_wsaStarted = false;
        return false;
    }

    if (listen(m_serverSocket, 1) == SOCKET_ERROR)
    {
        closesocket(m_serverSocket);
        m_serverSocket = INVALID_SOCKET;
        WSACleanup();
        m_wsaStarted = false;
        return false;
    }

    m_running = true;
    m_serverThread = std::thread([this]() { serverLoop(); });

    if (m_parentIDE) {
        m_parentIDE->appendToOutput("[DAP] Server started on 127.0.0.1:" + std::to_string(port),
                                   "General", Win32IDE::OutputSeverity::Info);
    }
    return true;
}

void Win32IDE_DAPServer::stopServer()
{
    m_running = false;
    if (m_client.socket != INVALID_SOCKET)
    {
        closesocket(m_client.socket);
        m_client.socket = INVALID_SOCKET;
        m_client.initialized = false;
        m_client.configurationDone = false;
        m_client.nextSeq = 0;
    }
    if (m_serverSocket != INVALID_SOCKET)
    {
        closesocket(m_serverSocket);
        m_serverSocket = INVALID_SOCKET;
    }
    if (m_serverThread.joinable())
    {
        if (m_serverThread.get_id() == std::this_thread::get_id()) m_serverThread.detach();
        else m_serverThread.join();
    }
    if (m_wsaStarted) {
        WSACleanup();
        m_wsaStarted = false;
    }
}

bool Win32IDE_DAPServer::isRunning() const
{
    return m_running;
}

void Win32IDE_DAPServer::serverLoop()
{
    while (m_running)
    {
        sockaddr_in clientAddr{};
        int clientAddrLen = sizeof(clientAddr);

        SOCKET clientSocket = accept(m_serverSocket, (sockaddr*)&clientAddr, &clientAddrLen);
        if (clientSocket == INVALID_SOCKET) {
            if (!m_running || m_serverSocket == INVALID_SOCKET) break;
            continue;
        }

        m_client.socket = clientSocket;
        m_client.nextSeq = 0;
        m_client.initialized = false;
        m_client.configurationDone = false;
        { std::lock_guard<std::mutex> lk(m_client.outgoingMutex); while (!m_client.outgoing.empty()) m_client.outgoing.pop(); }

        // DAP is a byte stream: one recv may contain a partial frame or many frames.
        char buffer[4096];
        std::string pending;
        while (m_running && m_client.socket != INVALID_SOCKET)
        {
            const int recvLen = recv(m_client.socket, buffer, sizeof(buffer), 0);
            if (recvLen <= 0) break;
            pending.append(buffer, static_cast<size_t>(recvLen));

            for (;;) {
                const size_t headerEnd = pending.find("\r\n\r\n");
                if (headerEnd == std::string::npos) break;
                const std::string header = pending.substr(0, headerEnd);
                const std::string key = "Content-Length:";
                const size_t pos = header.find(key);
                if (pos == std::string::npos) { pending.erase(0, headerEnd + 4); continue; }
                size_t valueStart = pos + key.size();
                while (valueStart < header.size() && header[valueStart] == ' ') ++valueStart;
                size_t valueEnd = header.find("\r\n", valueStart);
                if (valueEnd == std::string::npos) valueEnd = header.size();
                size_t contentLength = 0;
                try { contentLength = static_cast<size_t>(std::stoull(header.substr(valueStart, valueEnd-valueStart))); }
                catch (...) { pending.erase(0, headerEnd + 4); continue; }
                if (contentLength > 16u * 1024u * 1024u) { pending.clear(); break; }
                const size_t bodyStart = headerEnd + 4;
                if (pending.size() < bodyStart + contentLength) break;
                const std::string jsonStr = pending.substr(bodyStart, contentLength);
                pending.erase(0, bodyStart + contentLength);
                try {
                    DAP::Request req;
                    const json msgJson = json::parse(jsonStr);
                    req.seq = msgJson.value("seq", 0); req.type = msgJson.value("type", "request");
                    req.command = msgJson.value("command", ""); req.arguments = msgJson.value("arguments", json());
                    onRequest(req, m_client);
                } catch (const std::exception& ex) {
                    if (m_parentIDE) m_parentIDE->appendToOutput("[DAP] Parse error: " + std::string(ex.what()), "General", Win32IDE::OutputSeverity::Error);
                }
            }
        }

        closesocket(m_client.socket);
        m_client.socket = INVALID_SOCKET;
    }
}

void Win32IDE_DAPServer::onRequest(const DAP::Request& req, DAPClientState& client)
{
    if (req.type != "request" || req.seq <= 0 || req.command.empty()) {
        sendResponse(client, req.seq, false, {}, "Malformed DAP request");
        return;
    }
    if (req.command != "initialize" && !client.initialized) {
        sendResponse(client, req.seq, false, {}, "DAP initialize request required first");
        return;
    }
    if ((req.command == "continue" || req.command == "next" || req.command == "stepIn" ||
         req.command == "stepOut" || req.command == "pause" || req.command == "stackTrace" || req.command == "variables" ||
         req.command == "scopes" || req.command == "threads" || req.command == "evaluate") &&
        !client.configurationDone) {
        sendResponse(client, req.seq, false, {}, "DAP configurationDone required before execution requests");
        return;
    }
    if (req.command == "initialize")
        handleInitialize(client, req);
    else if (req.command == "launch")
        handleLaunch(client, req);
    else if (req.command == "attach")
        handleAttach(client, req);
    else if (req.command == "configurationDone")
        handleConfigurationDone(client, req);
    else if (req.command == "setBreakpoints")
        handleSetBreakpoints(client, req);
    else if (req.command == "setExceptionBreakpoints")
        handleSetExceptionBreakpoints(client, req);
    else if (req.command == "stackTrace")
        handleStackTrace(client, req);
    else if (req.command == "variables")
        handleVariables(client, req);
    else if (req.command == "scopes")
        handleScopes(client, req);
    else if (req.command == "threads")
        handleThreads(client, req);
    else if (req.command == "continue")
        handleContinue(client, req);
    else if (req.command == "pause")
        handlePause(client, req);
    else if (req.command == "next")
        handleNext(client, req);
    else if (req.command == "stepIn")
        handleStepIn(client, req);
    else if (req.command == "stepOut")
        handleStepOut(client, req);
    else if (req.command == "evaluate")
        handleEvaluate(client, req);
    else if (req.command == "setVariable")
        handleSetVariable(client, req);
    else if (req.command == "source")
        handleSource(client, req);
    else if (req.command == "disconnect") {
        const bool terminateDebuggee = req.arguments.value("terminateDebuggee", true);
        if (!terminateDebuggee) {
            sendResponse(client, req.seq, false, {}, "Native debugger cannot detach without terminating the owned debuggee");
        } else {
            handleTerminate(client, req);
        }
    }
    else if (req.command == "terminate")
        handleTerminate(client, req);
    else
    {
        sendResponse(client, req.seq, false, {}, "Unknown command: " + req.command);
    }
}

void Win32IDE_DAPServer::handleInitialize(DAPClientState& client, const DAP::Request& req)
{
    if (client.initialized) {
        sendResponse(client, req.seq, false, {}, "DAP session already initialized");
        return;
    }
    client.initialized = true;
    client.configurationDone = false;

    DAP::Capabilities caps;

    json responseBody;
    responseBody["supportsConfigurationDoneRequest"] = caps.supportsConfigurationDoneRequest;
    responseBody["supportsFunctionBreakpoints"] = caps.supportsFunctionBreakpoints;
    responseBody["supportsConditionalBreakpoints"] = caps.supportsConditionalBreakpoints;
    responseBody["supportsEvaluateForHovers"] = caps.supportsEvaluateForHovers;
    responseBody["supportsSetVariable"] = caps.supportsSetVariable;
    responseBody["supportsTerminateDebuggee"] = caps.supportsTerminateDebuggee;
    responseBody["supportsDelayedStackTraceLoading"] = caps.supportsDelayedStackTraceLoading;
    responseBody["supportsVariablePaging"] = caps.supportsVariablePaging;
    responseBody["supportsSteppingGranularity"] = caps.supportsSteppingGranularity;
    responseBody["supportsStepBack"] = caps.supportsStepBack;
    responseBody["supportsRestartFrame"] = caps.supportsRestartFrame;
    responseBody["supportsGotoTargetsRequest"] = caps.supportsGotoTargetsRequest;
    responseBody["supportsStepInTargetsRequest"] = caps.supportsStepInTargetsRequest;
    responseBody["supportsLoadedSourcesRequest"] = caps.supportsLoadedSourcesRequest;

    sendResponse(client, req.seq, true, responseBody);
    sendEvent(client, "initialized", {});
    broadcastOutput("DAP debugger initialized - press F5 to launch", "console");
}

void Win32IDE_DAPServer::handleLaunch(DAPClientState& client, const DAP::Request& req)
{
    std::string program = req.arguments.value("program", "");
    std::vector<std::string> args = req.arguments.value("args", std::vector<std::string>());
    std::string cwd = req.arguments.value("cwd", "");
    const bool stopOnEntry = req.arguments.value("stopOnEntry", false);

    if (!m_parentIDE || program.empty()) {
        sendResponse(client, req.seq, false, {}, "Launch requires a program and active IDE");
        return;
    }
    // The native IDE owns launch configuration. Reject mismatched external
    // program requests instead of claiming a process was launched.
    const std::string configured = m_parentIDE->getDebugCurrentFile();
    if (!configured.empty() && configured != program) {
        sendResponse(client, req.seq, false, {},
                     "Requested DAP program does not match the IDE debug target");
        return;
    }
    if (!args.empty() || !cwd.empty() || stopOnEntry) {
        sendResponse(client, req.seq, false, {},
                     "Native IDE launch path does not support DAP args/cwd/stopOnEntry overrides");
        return;
    }
    m_parentIDE->startDebugging();
    if (!m_parentIDE->isDebugActive()) {
        sendResponse(client, req.seq, false, {}, "Native debugger failed to start");
        return;
    }
    sendResponse(client, req.seq, true, {});
    broadcastOutput("Program launched via native debugger", "console");
}

void Win32IDE_DAPServer::handleSetBreakpoints(DAPClientState& client, const DAP::Request& req)
{
    const std::string source = req.arguments.value("source", json::object()).value("path", "");
    const auto breakpoints = req.arguments.value("breakpoints", json::array());

    json responseBreakpoints = json::array();
    if (!breakpoints.is_array()) {
        sendResponse(client, req.seq, false, {}, "setBreakpoints.breakpoints must be an array");
        return;
    }
    if (source.empty()) {
        sendResponse(client, req.seq, false, {}, "setBreakpoints requires source.path");
        return;
    }

    // DAP setBreakpoints replaces the source's breakpoint set. Clear the
    // current IDE set before applying this authoritative request.
    if (m_parentIDE) m_parentIDE->clearBreakpointsForFile(source);

    for (const auto& bp : breakpoints)
    {
        int line = bp.value("line", 0);
        int column = bp.value("column", 0);
        std::string condition = bp.value("condition", "");

        const bool valid = m_parentIDE && !source.empty() && line > 0;
        if (valid) {
            m_parentIDE->setBreakpoint(source, line);
            if (!condition.empty()) m_parentIDE->setBreakpointCondition(source, line, condition);
        }

        json bpResponse;
        bpResponse["verified"] = valid;
        bpResponse["line"] = line;
        bpResponse["column"] = column;
        responseBreakpoints.push_back(bpResponse);
    }

    json body;
    body["breakpoints"] = responseBreakpoints;
    sendResponse(client, req.seq, true, body);
}

void Win32IDE_DAPServer::handleStackTrace(DAPClientState& client, const DAP::Request& req)
{
    const int threadId = req.arguments.value("threadId", 0);
    const int startFrame = std::max(0, req.arguments.value("startFrame", 0));
    const int levels = req.arguments.value("levels", 0);
    json stackFrames = json::array();
    if (m_parentIDE && m_parentIDE->isDebugActive()) {
        const auto threads = m_parentIDE->getDebugThreads();
        const bool knownThread = threadId == 0 || std::any_of(threads.begin(), threads.end(),
            [&](const auto& t) { return static_cast<int>(t.first) == threadId; });
        if (!knownThread) {
            sendResponse(client, req.seq, false, {}, "Unknown debug thread");
            return;
        }
        const auto frames = m_parentIDE->getDebugCallStack();
        const size_t begin = std::min(static_cast<size_t>(startFrame), frames.size());
        const size_t end = levels > 0 ? std::min(frames.size(), begin + static_cast<size_t>(levels)) : frames.size();
        for (size_t i = begin; i < end; ++i) {
            json frame;
            frame["id"] = static_cast<int>(i);
            frame["name"] = frames[i].function.empty() ? "<unknown>" : frames[i].function;
            frame["source"]["path"] = frames[i].file;
            frame["line"] = frames[i].line > 0 ? frames[i].line : 1;
            frame["column"] = 1;
            stackFrames.push_back(frame);
        }
    }
    json body; body["stackFrames"] = stackFrames; body["totalFrames"] = m_parentIDE && m_parentIDE->isDebugActive() ? m_parentIDE->getDebugCallStack().size() : 0;
    if (!m_parentIDE || !m_parentIDE->isDebugActive()) {
        sendResponse(client, req.seq, false, body, "No active debug session");
        return;
    }
    sendResponse(client, req.seq, true, body);
}

void Win32IDE_DAPServer::handleVariables(DAPClientState& client, const DAP::Request& req)
{
    const int variablesReference = req.arguments.value("variablesReference", 0);
    const int start = std::max(0, req.arguments.value("start", 0));
    const int count = req.arguments.value("count", 0);
    if (!m_parentIDE || !m_parentIDE->isDebugActive()) {
        sendResponse(client, req.seq, false, {}, "No active debug session");
        return;
    }
    if (variablesReference != 1) {
        sendResponse(client, req.seq, false, {}, "Unknown variablesReference");
        return;
    }
    json variables = json::array();
    {
        const auto vars = m_parentIDE->getDebugVariables();
        const size_t begin = std::min(static_cast<size_t>(start), vars.size());
        const size_t end = count > 0 ? std::min(vars.size(), begin + static_cast<size_t>(count)) : vars.size();
        for (size_t i = begin; i < end; ++i) {
            const auto& v = vars[i];
            json item; item["name"] = v.name; item["value"] = v.value; item["type"] = v.type;
            item["variablesReference"] = 0;
            variables.push_back(item);
        }
    }
    json body; body["variables"] = variables;
    sendResponse(client, req.seq, true, body);
}

void Win32IDE_DAPServer::handleContinue(DAPClientState& client, const DAP::Request& req)
{
    const int threadId = req.arguments.value("threadId", 0);
    if (!dapThreadExists(m_parentIDE, threadId)) {
        sendResponse(client, req.seq, false, {}, "Unknown debug thread");
        return;
    }
    json body;
    if (m_parentIDE && m_parentIDE->isDebugActive()) {
        if (req.arguments.value("singleThread", false)) {
            sendResponse(client, req.seq, false, {}, "Native debugger continues the process as a whole");
            return;
        }
        m_parentIDE->continueExecution();
        body["allThreadsContinued"] = true;
        sendResponse(client, req.seq, true, body);
        broadcastOutput("Continuing...", "console");
    } else {
        body["allThreadsContinued"] = false;
        sendResponse(client, req.seq, false, body, "No active debug session");
    }
}

void Win32IDE_DAPServer::handlePause(DAPClientState& client, const DAP::Request& req)
{
    const int threadId = req.arguments.value("threadId", 0);
    if (!dapThreadExists(m_parentIDE, threadId)) {
        sendResponse(client, req.seq, false, {}, "Unknown debug thread");
        return;
    }
    m_parentIDE->pauseExecution();
    sendResponse(client, req.seq, true, {});
}

void Win32IDE_DAPServer::handleNext(DAPClientState& client, const DAP::Request& req)
{
    const int threadId = req.arguments.value("threadId", 0);
    if (!dapThreadExists(m_parentIDE, threadId)) {
        sendResponse(client, req.seq, false, {}, "Unknown debug thread");
        return;
    }
    if (req.arguments.contains("granularity")) {
        sendResponse(client, req.seq, false, {}, "Stepping granularity is not supported");
        return;
    }
    if (req.arguments.value("singleThread", false)) {
        sendResponse(client, req.seq, false, {}, "Native debugger does not expose single-thread stepping");
        return;
    }
    if (m_parentIDE && m_parentIDE->isDebugActive()) {
        m_parentIDE->stepOver();
        sendResponse(client, req.seq, true, {});
    } else {
        sendResponse(client, req.seq, false, {}, "No active debug session");
    }
}

void Win32IDE_DAPServer::handleStepIn(DAPClientState& client, const DAP::Request& req)
{
    const int threadId = req.arguments.value("threadId", 0);
    if (!dapThreadExists(m_parentIDE, threadId)) {
        sendResponse(client, req.seq, false, {}, "Unknown debug thread");
        return;
    }
    if (req.arguments.contains("granularity")) {
        sendResponse(client, req.seq, false, {}, "Stepping granularity is not supported");
        return;
    }
    if (req.arguments.value("singleThread", false)) {
        sendResponse(client, req.seq, false, {}, "Native debugger does not expose single-thread stepping");
        return;
    }
    if (m_parentIDE && m_parentIDE->isDebugActive()) {
        m_parentIDE->stepInto();
        sendResponse(client, req.seq, true, {});
    } else {
        sendResponse(client, req.seq, false, {}, "No active debug session");
    }
}

void Win32IDE_DAPServer::handleStepOut(DAPClientState& client, const DAP::Request& req)
{
    const int threadId = req.arguments.value("threadId", 0);
    if (!dapThreadExists(m_parentIDE, threadId)) {
        sendResponse(client, req.seq, false, {}, "Unknown debug thread");
        return;
    }
    if (req.arguments.contains("granularity")) {
        sendResponse(client, req.seq, false, {}, "Stepping granularity is not supported");
        return;
    }
    if (req.arguments.value("singleThread", false)) {
        sendResponse(client, req.seq, false, {}, "Native debugger does not expose single-thread stepping");
        return;
    }
    if (m_parentIDE && m_parentIDE->isDebugActive()) {
        m_parentIDE->stepOut();
        sendResponse(client, req.seq, true, {});
    } else {
        sendResponse(client, req.seq, false, {}, "No active debug session");
    }
}

void Win32IDE_DAPServer::handleEvaluate(DAPClientState& client, const DAP::Request& req)
{
    std::string expression = req.arguments.value("expression", "");
    int frameId = req.arguments.value("frameId", 0);
    const std::string context = req.arguments.value("context", "");
    if (!context.empty() && context != "watch" && context != "hover" &&
        context != "repl" && context != "clipboard" && context != "variables") {
        sendResponse(client, req.seq, false, {}, "Unsupported evaluate context");
        return;
    }

    json body;
    if (m_parentIDE && m_parentIDE->isDebugActive() && !expression.empty()) {
        std::string result;
        std::string type;
        if (m_parentIDE->evaluateWatchExpression(expression, frameId, result, type)) {
            body["result"] = result;
            body["type"] = type;
        } else {
            sendResponse(client, req.seq, false, {}, "Expression unavailable in active native debugger");
            return;
        }
    } else {
        sendResponse(client, req.seq, false, {}, "No active debug session or empty expression");
        return;
    }
    body["variablesReference"] = 0;
    
    sendResponse(client, req.seq, true, body);
}

void Win32IDE_DAPServer::handleTerminate(DAPClientState& client, const DAP::Request& req)
{
    if (!m_parentIDE || !m_parentIDE->isDebugActive()) {
        sendResponse(client, req.seq, false, {}, "No active debug session");
        return;
    }
    m_parentIDE->stopDebugging();
    sendResponse(client, req.seq, true, {});
    broadcastTerminated();
}

void Win32IDE_DAPServer::handleConfigurationDone(DAPClientState& client, const DAP::Request& req)
{
    if (!client.initialized) {
        sendResponse(client, req.seq, false, {}, "DAP session is not initialized");
        return;
    }
    if (client.configurationDone) {
        sendResponse(client, req.seq, false, {}, "DAP configuration already completed");
        return;
    }
    client.configurationDone = true;
    sendResponse(client, req.seq, true, {});
}

void Win32IDE_DAPServer::handleSetExceptionBreakpoints(DAPClientState& client, const DAP::Request& req)
{
    const auto filters = req.arguments.value("filters", std::vector<std::string>());
    json body;
    body["breakpoints"] = json::array();
    for (const auto& filter : filters) {
        json bp;
        bp["verified"] = false;
        bp["filter"] = filter;
        bp["message"] = "Native exception-filter breakpoints are not implemented";
        body["breakpoints"].push_back(bp);
    }
    sendResponse(client, req.seq, filters.empty(), body,
                 filters.empty() ? "" : "Exception breakpoint filters are unsupported");
}

void Win32IDE_DAPServer::handleThreads(DAPClientState& client, const DAP::Request& req)
{
    (void)req;
    json threads = json::array();
    if (m_parentIDE && m_parentIDE->isDebugActive()) {
        for (const auto& t : m_parentIDE->getDebugThreads()) {
            json item; item["id"] = t.first; item["name"] = t.second; threads.push_back(item);
        }
    }
    json body; body["threads"] = threads;
    if (!m_parentIDE || !m_parentIDE->isDebugActive()) {
        sendResponse(client, req.seq, false, body, "No active debug session");
        return;
    }
    sendResponse(client, req.seq, true, body);
}

void Win32IDE_DAPServer::handleScopes(DAPClientState& client, const DAP::Request& req)
{
    (void)req.arguments.value("frameId", 0);
    if (!m_parentIDE || !m_parentIDE->isDebugActive()) {
        sendResponse(client, req.seq, false, {}, "No active debug session");
        return;
    }
    json scopes = json::array();
    {
        json localScope; localScope["name"] = "Locals"; localScope["variablesReference"] = 1; localScope["expensive"] = false;
        localScope["namedVariables"] = static_cast<int>(m_parentIDE->getDebugVariables().size());
        scopes.push_back(localScope);
        // Registers are intentionally not advertised until the DAP variables
        // path exposes a real register snapshot; never publish an empty fake scope.
    }
    json body; body["scopes"] = scopes;
    sendResponse(client, req.seq, true, body);
}

void Win32IDE_DAPServer::handleSetVariable(DAPClientState& client, const DAP::Request& req)
{
    const std::string name = req.arguments.value("name", "");
    const std::string value = req.arguments.value("value", "");
    if (!m_parentIDE || !m_parentIDE->isDebugActive() || name.empty()) {
        sendResponse(client, req.seq, false, {}, "No active debug session or variable name");
        return;
    }
    (void)value;
    sendResponse(client, req.seq, false, {},
                 "Native debugger does not support target-process variable writes");
}

void Win32IDE_DAPServer::handleSource(DAPClientState& client, const DAP::Request& req)
{
    std::string sourcePath = req.arguments.value("sourcePath", "");
    if (sourcePath.empty() && req.arguments.contains("source")) {
        sourcePath = req.arguments["source"].value("path", "");
    }
    
    if (sourcePath.empty()) { sendResponse(client, req.seq, false, {}, "Source path missing"); return; }
    std::ifstream file(sourcePath, std::ios::binary | std::ios::ate);
    if (!file.is_open()) { sendResponse(client, req.seq, false, {}, "Source not available"); return; }
    const std::streamoff size = file.tellg();
    constexpr std::streamoff kMaxDapSourceBytes = 16 * 1024 * 1024;
    if (size < 0 || size > kMaxDapSourceBytes) {
        sendResponse(client, req.seq, false, {}, "Source file exceeds DAP transfer limit");
        return;
    }
    file.seekg(0, std::ios::beg);
    std::string sourceContent(static_cast<size_t>(size), '\0');
    if (size && !file.read(sourceContent.data(), size)) {
        sendResponse(client, req.seq, false, {}, "Failed to read source file");
        return;
    }
    json body; body["content"] = sourceContent;
    body["mimeType"] = "text/plain";
    sendResponse(client, req.seq, true, body);
}

void Win32IDE_DAPServer::handleAttach(DAPClientState& client, const DAP::Request& req)
{
    const int pid = req.arguments.value("processId", 0);
    if (pid <= 0 || !m_parentIDE) {
        sendResponse(client, req.seq, false, {}, "Attach requires valid processId");
        return;
    }
    // Current native backend launches/owns its debuggee; it does not expose
    // attach-by-PID through Win32IDE. Never acknowledge an attach we did not do.
    sendResponse(client, req.seq, false, {},
                 "Native debugger attach-by-PID is not available through this IDE path");
}

void Win32IDE_DAPServer::sendResponse(DAPClientState& client, int requestSeq, bool success,
                                       const json& body, const std::string& message)
{
    DAP::Response resp;
    resp.type = "response";
    resp.request_seq = requestSeq;
    resp.success = success;
    resp.message = message;
    resp.body = body;

    json respJson;
    respJson["type"] = resp.type;
    respJson["request_seq"] = resp.request_seq;
    respJson["success"] = resp.success;
    respJson["seq"] = ++client.nextSeq;
    if (!resp.message.empty())
        respJson["message"] = resp.message;
    if (!body.is_null())
        respJson["body"] = body;

    std::string formatted = formatMessage(respJson);

    if (client.socket != INVALID_SOCKET) {
        size_t sent = 0;
        while (sent < formatted.size()) {
            const int n = send(client.socket, formatted.data() + sent,
                               static_cast<int>(formatted.size() - sent), 0);
            if (n <= 0) break;
            sent += static_cast<size_t>(n);
        }
    }
}

void Win32IDE_DAPServer::sendEvent(DAPClientState& client, const std::string& event, const json& body)
{
    json eventJson;
    eventJson["type"] = "event";
    eventJson["event"] = event;
    eventJson["seq"] = ++client.nextSeq;
    if (!body.is_null())
        eventJson["body"] = body;

    std::string formatted = formatMessage(eventJson);

    if (client.socket != INVALID_SOCKET) {
        size_t sent = 0;
        while (sent < formatted.size()) {
            const int n = send(client.socket, formatted.data() + sent,
                               static_cast<int>(formatted.size() - sent), 0);
            if (n <= 0) break;
            sent += static_cast<size_t>(n);
        }
    }
}

void Win32IDE_DAPServer::broadcastStopped(const std::string& reason, int threadId, const std::string& text)
{
    json body;
    body["reason"] = reason;
    body["threadId"] = threadId;
    if (!text.empty())
        body["text"] = text;
    
    sendEvent(m_client, "stopped", body);
    if (m_parentIDE) m_parentIDE->appendToOutput("[DAP] Stopped: " + reason, "General", Win32IDE::OutputSeverity::Info);
}

void Win32IDE_DAPServer::broadcastTerminated()
{
    sendEvent(m_client, "terminated", {});
    if (m_parentIDE) m_parentIDE->appendToOutput("[DAP] Program terminated", "General", Win32IDE::OutputSeverity::Info);
}

void Win32IDE_DAPServer::broadcastOutput(const std::string& text, const std::string& category)
{
    json body;
    body["output"] = text + "\n";
    body["category"] = category;
    
    sendEvent(m_client, "output", body);
}

void Win32IDE_DAPServer::broadcastThread(int threadId, const std::string& reason)
{
    json body;
    body["reason"] = reason;
    body["threadId"] = threadId;
    
    sendEvent(m_client, "thread", body);
}

std::string Win32IDE_DAPServer::formatMessage(const json& msg)
{
    std::string jsonStr = msg.dump();
    std::string header = "Content-Length: " + std::to_string(jsonStr.length()) + "\r\n\r\n";
    return header + jsonStr;
}

void Win32IDE_DAPServer::notifyBreakpointHit(int threadId, const std::string& reason, int /*frameId*/)
{
    broadcastStopped(reason.empty() ? "breakpoint" : reason, threadId);
}

void Win32IDE_DAPServer::notifyThreadCreated(int threadId, const std::string& threadName)
{
    (void)threadName;
    broadcastThread(threadId, "started");
}

void Win32IDE_DAPServer::notifyThreadExited(int threadId)
{
    broadcastThread(threadId, "exited");
}

void Win32IDE_DAPServer::notifyProgramTerminated()
{
    broadcastTerminated();
}

void Win32IDE_DAPServer::notifyDebugOutput(const std::string& text, const std::string& category)
{
    broadcastOutput(text, category);
}
