// Native provider selector for optional RawrXD Hybrid routing.
// Genesis Standalone remains the default. Hybrid never silently replaces it.
// Ollama probes reuse the existing WinHTTP /api/version and /api/tags routes.
// Deep2 and Strata reuse existing local GGUF / Deep2Bridge admission, not a
// second engine. Cursor and Codex use official CLI binaries only.

#include "Win32IDE_Providers.h"

#include <windows.h>
#include <winhttp.h>
#include <string>
#include <vector>
#include <sstream>
#include <fstream>

#pragma comment(lib, "winhttp.lib")

namespace rawrxd {
namespace providers {
namespace {

Mode g_mode = Mode::GenesisStandalone;
ProviderId g_selected = ProviderId::Genesis;
std::string g_identifier = "genesis-aixd";
std::vector<RequestRecord> g_log;
unsigned g_seq = 0;

std::string envValue(const char* name)
{
    char buf[2048];
    const DWORD n = GetEnvironmentVariableA(name, buf, sizeof buf);
    if (n == 0 || n >= sizeof buf) return {};
    return std::string(buf, buf + n);
}

bool fileExists(const std::string& path)
{
    if (path.empty()) return false;
    const DWORD attr = GetFileAttributesA(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

bool fileExistsW(const std::wstring& path)
{
    if (path.empty()) return false;
    const DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

std::wstring widen(const std::string& s)
{
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    std::wstring out(n > 0 ? n - 1 : 0, L'\0');
    if (n > 1) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, out.data(), n);
    return out;
}

std::string narrow(const std::wstring& s)
{
    if (s.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::string out(n > 1 ? n - 1 : 0, '\0');
    if (n > 1) WideCharToMultiByte(CP_UTF8, 0, s.c_str(), -1, out.data(), n, nullptr, nullptr);
    return out;
}

std::string searchPath(const char* exe)
{
    char buf[MAX_PATH];
    const DWORD n = SearchPathA(nullptr, exe, nullptr, MAX_PATH, buf, nullptr);
    if (n == 0 || n >= MAX_PATH) return {};
    return std::string(buf, buf + n);
}

std::string firstExisting(const std::vector<std::string>& paths)
{
    for (const auto& p : paths) {
        if (fileExists(p)) return p;
    }
    return {};
}

std::string genesisExe()
{
    const std::string configured = envValue("RAWRXD_GENESIS_EXE");
    if (fileExists(configured)) return configured;
    char module[MAX_PATH] = {};
    GetModuleFileNameA(nullptr, module, MAX_PATH);
    std::string dir(module);
    const auto slash = dir.find_last_of("\\/");
    if (slash != std::string::npos) dir.resize(slash);
    const std::string beside = dir + "\\genesis.exe";
    if (fileExists(beside)) return beside;
    const std::string nested = dir + "\\genesis\\Release\\genesis.exe";
    if (fileExists(nested)) return nested;
    if (fileExists("F:\\rawrxd\\build\\genesis\\Release\\genesis.exe"))
        return "F:\\rawrxd\\build\\genesis\\Release\\genesis.exe";
    if (fileExists("F:\\rawrxd\\build\\bin\\Release\\genesis.exe"))
        return "F:\\rawrxd\\build\\bin\\Release\\genesis.exe";
    return {};
}

std::string findCli(ProviderId id)
{
    if (id == ProviderId::CursorCli) {
        const std::string named[] = {
            searchPath("cursor-agent.exe"),
            searchPath("cursor-agent.cmd"),
            searchPath("agent.exe"),
            searchPath("cursor.exe"),
            searchPath("cursor.cmd")
        };
        for (const auto& p : named) {
            if (!p.empty()) return p;
        }
        return firstExisting({
            "F:\\Curs0r\\cursor\\resources\\app\\bin\\cursor.cmd",
            envValue("LOCALAPPDATA") + "\\Programs\\cursor\\resources\\app\\bin\\cursor.cmd"
        });
    }
    if (id == ProviderId::CodexCli) {
        const std::string named[] = {
            searchPath("codex.exe"),
            searchPath("codex.cmd"),
            searchPath("codex")
        };
        for (const auto& p : named) {
            if (!p.empty()) return p;
        }
        const std::string appdata = envValue("APPDATA");
        if (!appdata.empty()) {
            const std::string npm = appdata + "\\npm\\codex.cmd";
            if (fileExists(npm)) return npm;
        }
    }
    return {};
}

bool runProcess(const std::string& exe, const std::string& args, DWORD timeoutMs,
                std::string& output, DWORD& exitCode)
{
    output.clear();
    exitCode = 1;
    if (exe.empty()) return false;
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof sa;
    sa.bInheritHandle = TRUE;
    HANDLE readPipe = nullptr;
    HANDLE writePipe = nullptr;
    if (!CreatePipe(&readPipe, &writePipe, &sa, 0)) return false;
    SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si{};
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = writePipe;
    si.hStdError = writePipe;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    std::string cmd = "\"" + exe + "\" " + args;
    std::vector<char> mutableCmd(cmd.begin(), cmd.end());
    mutableCmd.push_back('\0');
    PROCESS_INFORMATION pi{};
    const BOOL started = CreateProcessA(
        nullptr, mutableCmd.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(writePipe);
    if (!started) {
        CloseHandle(readPipe);
        return false;
    }
    const DWORD wait = WaitForSingleObject(pi.hProcess, timeoutMs);
    char buf[1024];
    DWORD got = 0;
    while (ReadFile(readPipe, buf, sizeof buf, &got, nullptr) && got)
        output.append(buf, buf + got);
    if (wait == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 1000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(readPipe);
        output += "\nCLI_TIMEOUT";
        return false;
    }
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(readPipe);
    return true;
}

bool looksLikeEditorCli(const std::string& text)
{
    return text.find("grok-build") != std::string::npos ||
           text.find("Usage: cursor") != std::string::npos ||
           (text.find("--diff") != std::string::npos && text.find("agent") == std::string::npos);
}

bool officialAgentCli(const std::string& exe, std::string& versionText)
{
    DWORD code = 1;
    std::string help;
    if (!runProcess(exe, "--help", 4000, help, code)) return false;
    versionText = help;
    if (looksLikeEditorCli(help)) return false;
    std::string agentHelp;
    if (runProcess(exe, "agent --help", 4000, agentHelp, code) && !looksLikeEditorCli(agentHelp) &&
        (agentHelp.find("agent") != std::string::npos || agentHelp.find("login") != std::string::npos)) {
        versionText = agentHelp;
        return true;
    }
    return help.find("cursor-agent") != std::string::npos ||
           help.find("Codex") != std::string::npos ||
           help.find("codex") != std::string::npos;
}

bool cliAuthenticated(const std::string& exe, bool cursor, std::string& detail)
{
    DWORD code = 1;
    std::string out;
    const char* cmds[] = {
        cursor ? "agent status" : "login status",
        cursor ? "agent whoami" : "whoami",
        "auth status"
    };
    for (const char* cmd : cmds) {
        if (!runProcess(exe, cmd, 5000, out, code)) continue;
        detail = out;
        std::string lower = out;
        for (char& c : lower) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        if (lower.find("not logged") != std::string::npos ||
            lower.find("unauthenticated") != std::string::npos ||
            lower.find("please log in") != std::string::npos ||
            lower.find("login required") != std::string::npos) {
            return false;
        }
        if (code == 0 && (lower.find("logged in") != std::string::npos ||
                          lower.find("authenticated") != std::string::npos ||
                          lower.find("@") != std::string::npos)) {
            return true;
        }
    }
    return false;
}

bool httpGetLocal(const wchar_t* path, std::string& body, DWORD& status)
{
    body.clear();
    status = 0;
    HINTERNET session = WinHttpOpen(L"RawrXD Provider Probe/1.0",
                                    WINHTTP_ACCESS_TYPE_NO_PROXY,
                                    WINHTTP_NO_PROXY_NAME,
                                    WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) return false;
    WinHttpSetTimeouts(session, 750, 750, 750, 750);
    HINTERNET connect = WinHttpConnect(session, L"127.0.0.1", 11434, 0);
    if (!connect) {
        WinHttpCloseHandle(session);
        return false;
    }
    HINTERNET request = WinHttpOpenRequest(connect, L"GET", path, nullptr,
                                           WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    bool ok = false;
    if (request && WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                      WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(request, nullptr)) {
        DWORD length = sizeof status;
        WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &length, WINHTTP_NO_HEADER_INDEX);
        char buf[2048];
        DWORD got = 0;
        while (WinHttpReadData(request, buf, sizeof buf, &got) && got)
            body.append(buf, buf + got);
        ok = status >= 200 && status < 300;
    }
    if (request) WinHttpCloseHandle(request);
    WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    return ok;
}

std::vector<std::string> parseOllamaNames(const std::string& json)
{
    std::vector<std::string> names;
    const std::string key = "\"name\":\"";
    size_t pos = 0;
    while ((pos = json.find(key, pos)) != std::string::npos) {
        pos += key.size();
        const size_t end = json.find('"', pos);
        if (end == std::string::npos) break;
        names.push_back(json.substr(pos, end - pos));
        pos = end + 1;
    }
    return names;
}

std::string firstGguf()
{
    const std::string envModel = envValue("RAWRXD_MODEL_PATH");
    if (fileExists(envModel)) return envModel;
    const std::string probe = envValue("RAWRXD_DEEP2_PROBE_MODEL");
    if (fileExists(probe)) return probe;
    return firstExisting({
        "F:\\rawrxd\\models\\tinyllama.gguf",
        "F:\\rawrxd\\models\\tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf",
        "F:\\rawrxd\\models\\model.gguf"
    });
}

bool ggufLooksMoe(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::string buf(1 << 20, '\0');
    in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
    buf.resize(static_cast<size_t>(in.gcount()));
    return buf.find("expert_count") != std::string::npos ||
           buf.find(".expert.") != std::string::npos;
}

bool overLimit()
{
    const std::string limit = envValue("RAWRXD_PROVIDER_CREDIT_LIMIT");
    if (limit.empty()) return false;
    return limit == "0";
}

Probe probeGenesis()
{
    Probe p;
    p.id = ProviderId::Genesis;
    p.identity = "genesis-aixd";
    p.endpoint = genesisExe();
    if (p.endpoint.empty()) {
        p.status = Status::Missing;
        p.detail = "genesis.exe was not found";
        return p;
    }
    p.status = Status::Ready;
    p.detail = "Genesis standalone route";
    p.costKnown = true;
    p.cost = "0";
    p.credits = "n/a";
    return p;
}

Probe probeCursor()
{
    Probe p;
    p.id = ProviderId::CursorCli;
    p.identity = "cursor-cli";
    p.endpoint = findCli(ProviderId::CursorCli);
    if (p.endpoint.empty()) {
        p.status = Status::Missing;
        p.detail = "official Cursor CLI was not found";
        return p;
    }
    std::string help;
    if (!officialAgentCli(p.endpoint, help)) {
        p.status = Status::Missing;
        p.detail = "installed cursor CLI is the editor launcher, not the official Cursor Agent CLI";
        return p;
    }
    std::string auth;
    if (!cliAuthenticated(p.endpoint, true, auth)) {
        p.status = Status::Unauthenticated;
        p.detail = "Cursor Agent CLI is installed but not authenticated";
        return p;
    }
    if (overLimit()) {
        p.status = Status::OverLimit;
        p.detail = "provider credit limit is 0";
        return p;
    }
    p.status = Status::Ready;
    p.detail = "official Cursor Agent CLI authenticated";
    return p;
}

Probe probeCodex()
{
    Probe p;
    p.id = ProviderId::CodexCli;
    p.identity = "openai-codex-cli";
    p.endpoint = findCli(ProviderId::CodexCli);
    if (p.endpoint.empty()) {
        p.status = Status::Missing;
        p.detail = "official OpenAI Codex CLI was not found";
        return p;
    }
    std::string help;
    DWORD code = 1;
    if (!runProcess(p.endpoint, "--help", 4000, help, code)) {
        p.status = Status::Unavailable;
        p.detail = "Codex CLI did not start";
        return p;
    }
    std::string auth;
    if (!cliAuthenticated(p.endpoint, false, auth)) {
        p.status = Status::Unauthenticated;
        p.detail = "Codex CLI is installed but not authenticated";
        return p;
    }
    if (overLimit()) {
        p.status = Status::OverLimit;
        p.detail = "provider credit limit is 0";
        return p;
    }
    p.status = Status::Ready;
    p.detail = "official Codex CLI authenticated";
    return p;
}

Probe probeOllamaLocal()
{
    Probe p;
    p.id = ProviderId::OllamaLocal;
    p.identity = "ollama-local";
    p.endpoint = "http://127.0.0.1:11434";
    std::string version;
    DWORD status = 0;
    if (!httpGetLocal(L"/api/version", version, status)) {
        p.status = Status::Missing;
        p.detail = "Ollama local :11434 did not answer /api/version";
        return p;
    }
    std::string tags;
    DWORD tagStatus = 0;
    httpGetLocal(L"/api/tags", tags, tagStatus);
    const auto names = parseOllamaNames(tags);
    p.status = Status::Ready;
    p.detail = version;
    if (!names.empty()) p.identity = names.front();
    p.costKnown = true;
    p.cost = "0";
    p.credits = "local";
    return p;
}

Probe probeOllamaCloud()
{
    Probe p;
    p.id = ProviderId::OllamaCloud;
    p.identity = "ollama-cloud";
    p.endpoint = "https://ollama.com";
    const std::string key = envValue("OLLAMA_API_KEY");
    p.costKnown = false;
    p.credits = "unprobed";
    if (key.empty()) {
        p.status = Status::Unauthenticated;
        p.detail = "OLLAMA_API_KEY is unset; cloud availability was not billed";
        return p;
    }
    if (overLimit()) {
        p.status = Status::OverLimit;
        p.detail = "provider credit limit is 0";
        return p;
    }
    // Verification and default admission never send a paid cloud request.
    p.status = Status::Unavailable;
    p.detail = "Ollama Cloud key is present; paid generate is withheld (probe-only)";
    return p;
}

Probe probeDeep2()
{
    Probe p;
    p.id = ProviderId::Deep2;
    p.identity = "deep2";
    p.endpoint = firstGguf();
    if (p.endpoint.empty()) {
        p.status = Status::Missing;
        p.detail = "no local GGUF configured for Deep2";
        return p;
    }
    p.status = Status::Ready;
    p.detail = "local GGUF present; IDE Deep2Bridge remains the engine owner";
    p.costKnown = true;
    p.cost = "0";
    p.credits = "local";
    return p;
}

Probe probeStrata()
{
    Probe p;
    p.id = ProviderId::Strata;
    p.identity = "strata";
    p.endpoint = firstGguf();
    if (p.endpoint.empty()) {
        p.status = Status::Missing;
        p.detail = "no local GGUF configured for Strata";
        return p;
    }
    if (!ggufLooksMoe(p.endpoint)) {
        p.status = Status::Unavailable;
        p.detail = "STRATA_NOT_ROUTABLE: selected GGUF is not a MoE residency model";
        return p;
    }
    p.status = Status::Ready;
    p.detail = "MoE metadata present; Deep2Bridge remains the engine owner";
    p.costKnown = true;
    p.cost = "0";
    return p;
}

}  // namespace

Mode currentMode() { return g_mode; }

void setMode(Mode mode)
{
    g_mode = mode;
    if (g_mode == Mode::GenesisStandalone) {
        g_selected = ProviderId::Genesis;
        g_identifier = "genesis-aixd";
        SetEnvironmentVariableA("RAWRXD_CHAT_BACKEND", "genesis");
        SetEnvironmentVariableA("RAWRXD_ASSIST_MODE", "standalone");
    } else {
        SetEnvironmentVariableA("RAWRXD_ASSIST_MODE", "hybrid");
    }
}

bool hybridActive() { return g_mode == Mode::Hybrid; }
ProviderId selectedProvider() { return g_selected; }

void setSelectedProvider(ProviderId id)
{
    // Standalone never admits an external provider, even if a catalog click
    // or stale identifier tries to select one. Hybrid remains explicit.
    if (g_mode == Mode::GenesisStandalone) {
        g_selected = ProviderId::Genesis;
        g_identifier = "genesis-aixd";
        return;
    }
    g_selected = id;
}

void setSelectedIdentifier(const std::string& identifier)
{
    if (g_mode == Mode::GenesisStandalone) {
        g_identifier = "genesis-aixd";
        return;
    }
    g_identifier = identifier;
}

const std::string& selectedIdentifier() { return g_identifier; }

const char* modeName(Mode mode)
{
    return mode == Mode::Hybrid ? "hybrid" : "genesis-standalone";
}

const char* providerName(ProviderId id)
{
    switch (id) {
    case ProviderId::Genesis: return "genesis";
    case ProviderId::CursorCli: return "cursor-cli";
    case ProviderId::CodexCli: return "codex-cli";
    case ProviderId::OllamaLocal: return "ollama-local";
    case ProviderId::OllamaCloud: return "ollama-cloud";
    case ProviderId::Deep2: return "deep2";
    case ProviderId::Strata: return "strata";
    default: return "unknown";
    }
}

const char* statusName(Status status)
{
    switch (status) {
    case Status::Ready: return "READY";
    case Status::Missing: return "MISSING";
    case Status::Unauthenticated: return "UNAUTHENTICATED";
    case Status::OverLimit: return "OVER_LIMIT";
    case Status::Unavailable: return "UNAVAILABLE";
    default: return "UNKNOWN";
    }
}

Probe probe(ProviderId id)
{
    switch (id) {
    case ProviderId::Genesis: return probeGenesis();
    case ProviderId::CursorCli: return probeCursor();
    case ProviderId::CodexCli: return probeCodex();
    case ProviderId::OllamaLocal: return probeOllamaLocal();
    case ProviderId::OllamaCloud: return probeOllamaCloud();
    case ProviderId::Deep2: return probeDeep2();
    case ProviderId::Strata: return probeStrata();
    default: {
        Probe p;
        p.status = Status::Missing;
        p.detail = "unknown provider";
        return p;
    }
    }
}

std::vector<Probe> probeAll()
{
    std::vector<Probe> out;
    for (int i = 0; i < static_cast<int>(ProviderId::Count); ++i)
        out.push_back(probe(static_cast<ProviderId>(i)));
    return out;
}

std::vector<CatalogRow> catalogForCurrentMode()
{
    std::vector<CatalogRow> rows;
    CatalogRow genesis;
    genesis.provider = ProviderId::Genesis;
    genesis.status = probeGenesis().status;
    genesis.breadcrumb = "Genesis / aiXD";
    genesis.identifier = "genesis-aixd";
    rows.push_back(genesis);
    if (g_mode != Mode::Hybrid) return rows;

    const Probe ollama = probeOllamaLocal();
    if (ollama.status == Status::Ready) {
        std::string tags;
        DWORD st = 0;
        httpGetLocal(L"/api/tags", tags, st);
        for (const auto& name : parseOllamaNames(tags)) {
            CatalogRow row;
            const bool cloudTag = name.find(":cloud") != std::string::npos ||
                                  name.find("-cloud") != std::string::npos;
            if (cloudTag) {
                row.provider = ProviderId::OllamaCloud;
                row.status = Status::Unauthenticated;
                row.breadcrumb = "Ollama Cloud / " + name + " [UNAUTHENTICATED]";
                row.identifier = name;
                row.ollamaModel = false;
            } else {
                row.provider = ProviderId::OllamaLocal;
                row.status = Status::Ready;
                row.breadcrumb = "Ollama Local / " + name;
                row.identifier = name;
                row.ollamaModel = true;
            }
            rows.push_back(row);
        }
        if (rows.size() == 1) {
            CatalogRow row;
            row.provider = ProviderId::OllamaLocal;
            row.status = Status::Unavailable;
            row.breadcrumb = "Ollama Local / no models [UNAVAILABLE]";
            row.identifier = "ollama-local";
            rows.push_back(row);
        }
    } else {
        CatalogRow row;
        row.provider = ProviderId::OllamaLocal;
        row.status = ollama.status;
        row.breadcrumb = std::string("Ollama Local [") + statusName(ollama.status) + "]";
        row.identifier = "ollama-local";
        rows.push_back(row);
    }

    const ProviderId rest[] = {
        ProviderId::CursorCli, ProviderId::CodexCli, ProviderId::OllamaCloud,
        ProviderId::Deep2, ProviderId::Strata
    };
    for (ProviderId id : rest) {
        const Probe p = probe(id);
        CatalogRow row;
        row.provider = id;
        row.status = p.status;
        row.breadcrumb = std::string(providerName(id)) + " [" + statusName(p.status) + "]";
        row.identifier = std::string("provider:") + providerName(id);
        rows.push_back(row);
    }
    return rows;
}

AdmitResult admit(ProviderId id)
{
    AdmitResult r;
    r.provider = id;
    r.requestId = nextRequestId();
    if (g_mode == Mode::GenesisStandalone && id != ProviderId::Genesis) {
        r.status = Status::Unavailable;
        r.reason = "GENESIS_STANDALONE: external providers are not admitted";
        return r;
    }
    const Probe p = probe(id);
    r.status = p.status;
    if (p.status != Status::Ready) {
        r.reason = std::string(providerName(id)) + " " + statusName(p.status) + ": " + p.detail;
        return r;
    }
    if (id == ProviderId::OllamaCloud ||
        g_identifier.find(":cloud") != std::string::npos ||
        g_identifier.find("-cloud") != std::string::npos) {
        r.admitted = false;
        r.provider = ProviderId::OllamaCloud;
        r.status = Status::Unauthenticated;
        r.reason = "Ollama Cloud paid requests are withheld";
        return r;
    }
    r.admitted = true;
    r.reason = p.detail;
    return r;
}

AdmitResult admitSelected()
{
    if (g_mode == Mode::GenesisStandalone) return admit(ProviderId::Genesis);
    return admit(g_selected);
}

std::string nextRequestId()
{
    ++g_seq;
    std::ostringstream os;
    os << "hyb-" << GetTickCount64() << "-" << g_seq;
    return os.str();
}

void record(const RequestRecord& rec)
{
    g_log.push_back(rec);
    const std::string dir = envValue("RAWRXD_HYBRID_EVIDENCE_DIR");
    if (dir.empty()) return;
    const std::string path = dir + "\\provider_requests.log";
    std::ofstream out(path, std::ios::app);
    if (!out) return;
    out << "request_id=" << rec.requestId
        << " mode=" << modeName(rec.mode)
        << " provider=" << providerName(rec.provider)
        << " identity=" << rec.identity
        << " cost_known=" << (rec.costKnown ? 1 : 0)
        << " cost=" << rec.cost
        << " credits=" << rec.credits
        << " genesis_reconstructed_later=" << (rec.genesisReconstructedLater ? 1 : 0)
        << " admitted=" << (rec.admitted ? 1 : 0)
        << " outcome=" << rec.outcome
        << "\n";
}

void markGenesisReconstructed(const std::string& requestId)
{
    for (auto& rec : g_log) {
        if (rec.requestId == requestId) {
            rec.genesisReconstructedLater = true;
            const std::string dir = envValue("RAWRXD_HYBRID_EVIDENCE_DIR");
            if (dir.empty()) continue;
            std::ofstream out(dir + "\\provider_requests.log", std::ios::app);
            if (!out) continue;
            out << "request_id=" << rec.requestId
                << " mode=" << modeName(rec.mode)
                << " provider=" << providerName(rec.provider)
                << " identity=" << rec.identity
                << " genesis_reconstructed_later=1"
                << " admitted=" << (rec.admitted ? 1 : 0)
                << " outcome=genesis-independent-reconstruction\n";
        }
    }
}

const std::vector<RequestRecord>& requestLog() { return g_log; }

std::string formatCatalogLine(const CatalogRow& row)
{
    return row.breadcrumb;
}

std::string formatProbeLine(const Probe& probe)
{
    std::ostringstream os;
    os << providerName(probe.id) << " status=" << statusName(probe.status)
       << " identity=" << probe.identity
       << " endpoint=" << probe.endpoint
       << " cost_known=" << (probe.costKnown ? 1 : 0)
       << " cost=" << probe.cost
       << " credits=" << probe.credits
       << " detail=" << probe.detail;
    return os.str();
}

bool runOfficialCli(ProviderId id, const std::string& prompt, std::string& output, std::string& error)
{
    output.clear();
    error.clear();
    if (id != ProviderId::CursorCli && id != ProviderId::CodexCli) {
        error = "not an official CLI provider";
        return false;
    }
    const AdmitResult gate = admit(id);
    if (!gate.admitted) {
        error = gate.reason;
        return false;
    }
    const std::string exe = findCli(id);
    DWORD code = 1;
    std::string args;
    if (id == ProviderId::CodexCli)
        args = "exec --skip-git-repo-check " + prompt;
    else
        args = "agent -p --output-format text " + prompt;
    if (!runProcess(exe, args, 20000, output, code) || code != 0) {
        error = output.empty() ? "official CLI request failed" : output;
        return false;
    }
    return true;
}

}  // namespace providers
}  // namespace rawrxd
