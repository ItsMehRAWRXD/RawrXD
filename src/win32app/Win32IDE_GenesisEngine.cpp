#include "Win32IDE_GenesisEngine.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "NativeProfilePath.h"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <filesystem>
#include <shlobj.h>

namespace rawrxd {
namespace genesis {
namespace {

struct Sha256Ctx {
    uint32_t state[8];
    uint64_t bits;
    uint8_t buf[64];
    uint32_t used;
};

uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

void sha256Init(Sha256Ctx* c)
{
    c->state[0] = 0x6a09e667u; c->state[1] = 0xbb67ae85u;
    c->state[2] = 0x3c6ef372u; c->state[3] = 0xa54ff53au;
    c->state[4] = 0x510e527fu; c->state[5] = 0x9b05688cu;
    c->state[6] = 0x1f83d9abu; c->state[7] = 0x5be0cd19u;
    c->bits = 0;
    c->used = 0;
}

void sha256Block(Sha256Ctx* c, const uint8_t* p)
{
    static const uint32_t k[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = (uint32_t)p[i * 4] << 24 | (uint32_t)p[i * 4 + 1] << 16 |
               (uint32_t)p[i * 4 + 2] << 8 | (uint32_t)p[i * 4 + 3];
    }
    for (int i = 16; i < 64; ++i) {
        const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = c->state[0], b = c->state[1], cc = c->state[2], d = c->state[3];
    uint32_t e = c->state[4], f = c->state[5], g = c->state[6], h = c->state[7];
    for (int i = 0; i < 64; ++i) {
        const uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const uint32_t ch = (e & f) ^ ((~e) & g);
        const uint32_t t1 = h + S1 + ch + k[i] + w[i];
        const uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        const uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->state[0] += a; c->state[1] += b; c->state[2] += cc; c->state[3] += d;
    c->state[4] += e; c->state[5] += f; c->state[6] += g; c->state[7] += h;
}

void sha256Add(Sha256Ctx* c, const uint8_t* data, size_t n)
{
    c->bits += (uint64_t)n * 8ull;
    while (n) {
        const uint32_t room = 64u - c->used;
        const uint32_t take = n < room ? (uint32_t)n : room;
        memcpy(c->buf + c->used, data, take);
        c->used += take;
        data += take;
        n -= take;
        if (c->used == 64u) {
            sha256Block(c, c->buf);
            c->used = 0;
        }
    }
}

void sha256End(Sha256Ctx* c, uint8_t out[32])
{
    c->buf[c->used++] = 0x80;
    if (c->used > 56u) {
        while (c->used < 64u) c->buf[c->used++] = 0;
        sha256Block(c, c->buf);
        c->used = 0;
    }
    while (c->used < 56u) c->buf[c->used++] = 0;
    for (int i = 7; i >= 0; --i) c->buf[c->used++] = (uint8_t)((c->bits >> (i * 8)) & 0xffu);
    sha256Block(c, c->buf);
    for (int i = 0; i < 8; ++i) {
        out[i * 4] = (uint8_t)(c->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(c->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(c->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)c->state[i];
    }
}

std::string hex32(const uint8_t* d)
{
    static const char* hx = "0123456789ABCDEF";
    std::string s(64, '0');
    for (int i = 0; i < 32; ++i) {
        s[i * 2] = hx[(d[i] >> 4) & 15];
        s[i * 2 + 1] = hx[d[i] & 15];
    }
    return s;
}

std::string narrow(const std::wstring& s)
{
    if (s.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::string out(n > 1 ? n - 1 : 0, '\0');
    if (n > 1) WideCharToMultiByte(CP_UTF8, 0, s.c_str(), -1, out.data(), n, nullptr, nullptr);
    return out;
}

bool filePresent(const std::wstring& path)
{
    if (path.empty()) return false;
    const DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

bool containsMarker(const std::vector<char>& bytes, const char* needle)
{
    const size_t n = strlen(needle);
    if (n == 0 || bytes.size() < n) return false;
    for (size_t i = 0; i + n <= bytes.size(); ++i) {
        if (memcmp(bytes.data() + i, needle, n) == 0) return true;
    }
    return false;
}

bool inspectEngine(const std::wstring& path, EngineIdentity* id)
{
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(f, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 64ll * 1024ll * 1024ll) {
        CloseHandle(f);
        return false;
    }
    std::vector<char> bytes((size_t)sz.QuadPart);
    DWORD got = 0;
    size_t off = 0;
    while (off < bytes.size()) {
        const DWORD chunk = (DWORD)((bytes.size() - off) > 1u << 20 ? 1u << 20 : (bytes.size() - off));
        if (!ReadFile(f, bytes.data() + off, chunk, &got, nullptr) || got == 0) {
            CloseHandle(f);
            return false;
        }
        off += got;
    }
    CloseHandle(f);

    Sha256Ctx sha;
    sha256Init(&sha);
    sha256Add(&sha, reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
    uint8_t dig[32];
    sha256End(&sha, dig);

    id->found = true;
    id->path = path;
    id->bytes = (unsigned long long)bytes.size();
    id->sha256 = hex32(dig);
    id->rag = containsMarker(bytes, "rag-status");
    id->xform = containsMarker(bytes, "xform-refine");
    id->ollama = containsMarker(bytes, "ollama-status");
    /* Marker presence is only an admission hint. Runtime probes decide compatibility. */
    id->compatible = false;
    return true;
}

std::wstring moduleDir()
{
    wchar_t buf[4096] = {};
    const DWORD n = GetModuleFileNameW(nullptr, buf, 4096);
    if (!n || n >= 4096) return {};
    std::wstring path(buf, buf + n);
    const size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return {};
    path.resize(slash);
    return path;
}

void verifyRuntimeCapabilities(EngineIdentity* id, bool forceReprobe);

void consider(const std::wstring& cand, EngineIdentity* chosen)
{
    if (!filePresent(cand) || chosen->compatible) return;
    EngineIdentity probe;
    if (!inspectEngine(cand, &probe)) return;
    verifyRuntimeCapabilities(&probe, false);
    *chosen = probe;
    if (!probe.compatible) {
        chosen->diagnostic = "genesis.exe at " + narrow(cand) + " SHA256=" + probe.sha256 +
            " is incompatible (rag_ok=" + (probe.rag ? "1" : "0") +
            " xform_ok=" + (probe.xform ? "1" : "0") +
            " ollama-status=" + (probe.ollama ? "1" : "0") +
            "). Refusing to execute incompatible engine.";
        return;
    }
    chosen->diagnostic = "Genesis engine " + narrow(cand) + " SHA256=" + probe.sha256 +
        " RAG=1 XFORM=1 OLLAMA=" + (probe.ollama ? "1" : "0");
}


// Bounded pipe-drained child probe (JobObject KILL_ON_JOB_CLOSE; never blocks indefinitely).
bool runBoundedProbe(const std::wstring& exe, const std::wstring& tail, DWORD timeoutMs, std::string& outText)
{
    outText.clear();
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return false;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = nul != INVALID_HANDLE_VALUE ? nul : GetStdHandle(STD_INPUT_HANDLE);

    auto quote = [](const std::wstring& a) -> std::wstring {
        std::wstring r = L"\"";
        size_t bs = 0;
        for (wchar_t c : a) {
            if (c == L'\\') { ++bs; continue; }
            r.append(c == L'"' ? bs * 2 + 1 : bs, L'\\');
            bs = 0;
            r.push_back(c);
        }
        r.append(bs * 2, L'\\');
        r.push_back(L'"');
        return r;
    };
    std::wstring cmd = quote(exe) + L" " + tail;
    std::vector<wchar_t> mcmd(cmd.begin(), cmd.end());
    mcmd.push_back(L'\0');

    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessW(exe.c_str(), mcmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (!ok) { CloseHandle(rd); return false; }

    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};
        lim.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &lim, sizeof(lim));
        AssignProcessToJobObject(job, pi.hProcess);
    }

    ULONGLONG deadline = GetTickCount64() + timeoutMs;
    bool exited = false;
    char buf[4096];
    for (;;) {
        DWORD avail = 0;
        while (PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
            DWORD got = 0;
            if (!ReadFile(rd, buf, avail > sizeof(buf) ? (DWORD)sizeof(buf) : avail, &got, nullptr) || !got) { avail = 0; break; }
            if (outText.size() < 262144) outText.append(buf, got);
        }
        if (WaitForSingleObject(pi.hProcess, 10) == WAIT_OBJECT_0) { exited = true; break; }
        if (GetTickCount64() >= deadline) break;
    }
    if (!exited) { TerminateProcess(pi.hProcess, 1); WaitForSingleObject(pi.hProcess, 2000); }
    for (;;) {
        DWORD avail = 0;
        if (!PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr) || avail == 0) break;
        DWORD got = 0;
        if (!ReadFile(rd, buf, avail > sizeof(buf) ? (DWORD)sizeof(buf) : avail, &got, nullptr) || !got) break;
        if (outText.size() < 262144) outText.append(buf, got);
    }
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    if (job) CloseHandle(job);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    return exited && code == 0;
}

struct RuntimeVerdict { std::string sha; bool rag = false; bool xform = false; };
std::vector<RuntimeVerdict>& runtimeCache()
{
    static std::vector<RuntimeVerdict> cache;
    return cache;
}

// Independent runtime verification of RAG and XFORM commands on isolated temp mind roots.
void verifyRuntimeCapabilities(EngineIdentity* id, bool forceReprobe)
{
    if (!forceReprobe) {
        for (const auto& v : runtimeCache()) {
            if (v.sha == id->sha256) {
                id->rag = v.rag;
                id->xform = v.xform;
                id->compatible = id->rag && id->xform;
                return;
            }
        }
    }
    std::string outR, outX;
    const bool markerRag = id->rag;
    const bool markerXform = id->xform;
    id->rag = false;
    id->xform = false;
    /* Do not execute an engine that lacks the required capability markers. */
    if (!markerRag || !markerXform) {
        id->compatible = false;
        runtimeCache().push_back({id->sha256, false, false});
        return;
    }

    wchar_t tmp[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp);
    std::wstring base = std::wstring(tmp) + L"rawrxd_eng_probe_" + std::to_wstring(GetCurrentProcessId()) +
                        L"_" + std::to_wstring(GetTickCount64());
    std::wstring mr = base + L"_rag", mx = base + L"_xform";
    CreateDirectoryW(mr.c_str(), nullptr);
    CreateDirectoryW(mx.c_str(), nullptr);
    if (runBoundedProbe(id->path, std::wstring(L"--mind \"") + mr + L"\" rag-status", 10000, outR)) {
        id->rag = (outR.find("rag_chunks") != std::string::npos || outR.find("RAG_PREBUILT_INDEX") != std::string::npos) &&
                  outR.find("decision accept") != std::string::npos;
    }
    if (runBoundedProbe(id->path, L"--mind \"" + mx + L"\" \"xform spec x+1\"", 25000, outX)) {
        id->xform = ((outX.find("HOLDOUT_VERIFIED 1") != std::string::npos) ||
                     (outX.find("HOLDOUT_VERIFIED=1") != std::string::npos)) &&
                    outX.find("decision accept") != std::string::npos;
    }
    id->compatible = id->rag && id->xform;

    runtimeCache().push_back({id->sha256, id->rag, id->xform});

    std::filesystem::remove_all(mr);
    std::filesystem::remove_all(mx);
}

}  // namespace

EngineIdentity resolveEngine()
{
    EngineIdentity id;
    wchar_t env[4096] = {};
    const DWORD envn = GetEnvironmentVariableW(L"RAWRXD_GENESIS_EXE", env, 4096);
    if (envn > 0) {
        if (envn >= 4096 || !filePresent(env)) {
            id.diagnostic = "RAWRXD_GENESIS_EXE is set but the path is missing or invalid.";
            return id;
        }
        EngineIdentity probe;
        if (!inspectEngine(env, &probe)) {
            id.diagnostic = "RAWRXD_GENESIS_EXE could not be read.";
            return id;
        }
        verifyRuntimeCapabilities(&probe, false);
        if (!probe.compatible) {
            probe.compatible = false;
            probe.diagnostic = "RAWRXD_GENESIS_EXE points to " + narrow(env) + " SHA256=" + probe.sha256 +
                " which is incompatible (rag_ok=" + (probe.rag ? "1" : "0") +
                " xform_ok=" + (probe.xform ? "1" : "0") +
                " ollama-status=" + (probe.ollama ? "1" : "0") +
                "). Refusing to execute incompatible engine.";
            return probe;
        }
        probe.diagnostic = "Genesis engine " + narrow(env) + " SHA256=" + probe.sha256 +
            " RAG=1 XFORM=1 OLLAMA=1";
        return probe;
    }

    const std::wstring dir = moduleDir();
    if (dir.empty()) {
        id.diagnostic = "could not resolve the IDE module directory for genesis.exe discovery.";
        return id;
    }
    const size_t slash = dir.find_last_of(L"\\/");
    const std::wstring config = slash == std::wstring::npos ? dir : dir.substr(slash + 1);
    std::wstring parent = dir;
    const size_t slash2 = parent.find_last_of(L"\\/");
    std::wstring grand;
    if (slash2 != std::wstring::npos) {
        parent.resize(slash2);
        const size_t slash3 = parent.find_last_of(L"\\/");
        if (slash3 != std::wstring::npos) grand = parent.substr(0, slash3);
    }

    consider(dir + L"\\genesis.exe", &id);
    consider(dir + L"\\genesis\\genesis.exe", &id);
    consider(dir + L"\\genesis\\Release\\genesis.exe", &id);
    if (!parent.empty()) {
        consider(parent + L"\\genesis\\" + config + L"\\genesis.exe", &id);
        consider(parent + L"\\genesis\\Release\\genesis.exe", &id);
    }
    if (!grand.empty()) {
        consider(grand + L"\\genesis\\" + config + L"\\genesis.exe", &id);
        consider(grand + L"\\genesis\\Release\\genesis.exe", &id);
    }

    if (id.compatible) return id;
    if (id.found) {
        id.diagnostic = "genesis.exe was found but failed independent RAG/XFORM runtime verification: " + narrow(id.path) + " SHA256=" + id.sha256;
        return id;
    }
    id.diagnostic = "genesis.exe was not found. Build the genesis target, place a RAG/XFORM-capable genesis.exe beside the IDE, or set RAWRXD_GENESIS_EXE.";
    return id;
}


std::filesystem::path workspaceStateRoot(std::wstring workspaceRoot)
{
    if (workspaceRoot.empty()) {
        wchar_t cwd[MAX_PATH] = {};
        DWORD n = GetCurrentDirectoryW(MAX_PATH, cwd);
        if (n) workspaceRoot.assign(cwd, cwd + n);
    }
    if (!workspaceRoot.empty()) CharLowerBuffW(workspaceRoot.data(), static_cast<DWORD>(workspaceRoot.size()));
    uint64_t h = 14695981039346656037ull;
    for (wchar_t c : workspaceRoot) { h ^= static_cast<uint64_t>(c); h *= 1099511628211ull; }

    const std::filesystem::path profileBase = RawrXD::NativeProfile::directory();
    wchar_t hexBuf[24] = {};
    swprintf_s(hexBuf, L"%016llx", static_cast<unsigned long long>(h));
    return profileBase / L"genesis" / hexBuf;
}

std::filesystem::path workspaceMindRoot(const std::wstring& workspaceRoot)
{
    wchar_t mb[4096] = {};
    const DWORD mn = GetEnvironmentVariableW(L"RAWRXD_GENESIS_MIND", mb, 4096);
    if (mn > 0 && mn < 4096) {
        std::filesystem::path explicitM(mb);
        std::error_code ec;
        std::filesystem::create_directories(explicitM, ec);
        return explicitM;
    }
    std::filesystem::path m = workspaceStateRoot(workspaceRoot) / L"mind";
    std::error_code ec;
    std::filesystem::create_directories(m, ec);
    return m;
}

EngineIdentity resolveEngineFresh()
{
    runtimeCache().clear();
    return resolveEngine();
}

bool isMindHead(const std::wstring& s)
{
    std::wstring head;
    for (wchar_t c : s) {
        if (c == L' ' || c == L'\t') break;
        head += (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c - L'A' + L'a') : c;
    }
    static const wchar_t* const heads[] = {
        L"ask", L"question", L"tell", L"say", L"synthesize", L"synth", L"program-ask", L"program", L"code",
        L"texture", L"tex", L"uvtex", L"graphics-ask", L"graphics", L"art-spec", L"visual-spec", L"art-compose",
        L"compose-art", L"repair-c", L"compile-repair", L"diagnose-c", L"compiler-repair", L"synth-flow",
        L"synth-ds", L"synth-mod", L"scene", L"shape", L"noise", L"understand", L"recur-eval", L"science",
        L"emit-lang", L"emit-skill", L"emit-header", L"emit-prog", L"complete", L"complete-code", L"continue-code",
        L"digest", L"digest-inventory", L"digest-model", L"repo-sem", L"repo-ask", L"algo-induce", L"app-synth",
        L"xlate", L"light", L"material", L"relate", L"causal", L"cx-solve", L"xfer", L"gmg", L"manifest-gen",
        L"capability-gen", L"gnut", L"toolchain", L"c", L"cpp", L"c-compile", L"cpp-compile", L"python", L"py",
        L"py-compile", L"js", L"javascript", L"js-compile", L"ts", L"typescript", L"ts-compile", L"cs", L"cs-compile",
        L"java", L"java-compile", L"rust", L"rust-compile", L"masm", L"masm-toolchain", L"masm-build",
        L"masm-compile", L"hlsl", L"hlsl-compile", L"toolchain-status", L"think", L"deliberate", L"refactor",
        L"explain-code", L"code-explain", L"refactor-code", L"rename-code", L"fix-code", L"code-action", L"hover",
        L"hover-code", L"task-run", L"task", L"task-plan", L"audit", L"verify-skill", L"verify-correction",
        L"corrections", L"compositions", L"context-ask", L"context-recall", L"context-status", L"context", L"context-load", L"context-append", L"context-config",
        L"rag-ask", L"rag", L"rag-search", L"rag-query", L"rag-status", L"rag-add", L"ollama-digest",
        L"ollama-ingest", L"ollama-status", L"ollama-rag", L"ollama-chat", L"ollama-persona", L"speak",
        L"xform", L"xform-refine", L"refine-cex", L"mf-reason", L"mf-analyze", L"multiline-gen",
        L"xform-multiline", L"xform-recall", L"transform-recall",
        L"rag-bridge", L"bridge-rag", L"cap-synth", L"cap-apply", L"mech-apply", L"cap-negctl",
        L"mem-status", L"mem-set-cap", L"mem-test-write", L"xform-mem-write",
        L"sem-ask", L"sem-stats", L"sem-ingest", L"sem-selftest",
        L"g17", L"prospect", L"objective", L"objectives", L"g18", L"mechanism",
        L"verify", L"deduce", L"induce", L"abduce", L"reason", L"solve", L"math", L"learn", L"latent",
        L"latent-discover", L"compose-skill", L"gap-close", L"skills", L"retain", L"correct", L"feedback",
        L"provenance", L"repo", L"lookup", L"callers", L"callees", L"arch", L"search", L"files", L"symbols",
        L"defines", L"headers", L"unused", L"qscore", L"live", L"svg", L"dm", L"gpwr", L"rpg", nullptr
    };
    for (int i = 0; heads[i]; ++i) if (head == heads[i]) return true;
    return false;
}

}  // namespace genesis
}  // namespace rawrxd
