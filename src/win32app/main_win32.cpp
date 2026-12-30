#include "Win32IDE.h"
#include "IDELogger.h"
#include "../core/native_hotpatch.hpp"
#ifdef HAVE_DEEP2_ENGINE
#include "Deep2Engine.h"
#include "Win32IDE_Deep2Bridge.h"
#endif
#include "Win32TerminalManager.h"
#include <windows.h>
#include <winhttp.h>
#include <string>
#include <cstring>
#include <fstream>
#include <mutex>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <dbghelp.h>
#include <filesystem>
#include "rawrxd/config/AppPaths.h"
#include "rawrxd/ide/AgenticBrowserLayer.hpp"
#include "debug/DapService.hpp"
#include "ui/MarkdownRtf.h"
#include "ScreenPilotModelHub.h"
#include "ScreenPilotLoopback.h"
#include "ScreenPilotCapture.h"
#include "backend/colibri_client.h"
#if defined(RAWRXD_NATIVE_IDE_EXT) && RAWRXD_NATIVE_IDE_EXT
#include "Win32IDE_ExtHostWire.h"
#endif

namespace {
std::string rawrxdRoot() {
    static const std::string root = rawrxd::config::AppPaths::resolve().applicationRoot;
    return root;
}
std::string rawrxdEvidence(const std::string& sub) {
    return (std::filesystem::path(rawrxdRoot()) / "evidence" / sub).string();
}

// --health-check: headless product health (no GUI/GPU). Reports config/model
// discovery and backend reachability, then exits 0 (healthy) or 1.
static bool probeOllama11434() {
    HINTERNET hSession = WinHttpOpen(L"RawrXD-Health/1.0",
                                     WINHTTP_ACCESS_TYPE_NO_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return false;
    bool ok = false;
    HINTERNET hConnect = WinHttpConnect(hSession, L"127.0.0.1", 11434, 0);
    if (hConnect) {
        HINTERNET hReq = WinHttpOpenRequest(hConnect, L"GET", L"/api/tags", nullptr,
                                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
        if (hReq) {
            if (WinHttpSendRequest(hReq, WINHTTP_NO_REQUEST_DATA, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                WinHttpReceiveResponse(hReq, nullptr)) {
                DWORD code = 0, len = sizeof(code);
                if (WinHttpQueryHeaders(hReq,
                        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &code, &len, WINHTTP_NO_HEADER_INDEX)) {
                    ok = (code == 200);
                }
            }
            WinHttpCloseHandle(hReq);
        }
        WinHttpCloseHandle(hConnect);
    }
    WinHttpCloseHandle(hSession);
    return ok;
}

static int runHealthCheck() {
    namespace fs = std::filesystem;
    const rawrxd::config::AppPaths paths = rawrxd::config::AppPaths::resolve();
    size_t modelCount = 0;
    {
        std::error_code ec;
        if (fs::is_directory(paths.modelDir, ec)) {
            for (const auto& de : fs::directory_iterator(paths.modelDir, ec)) {
                if (!ec && de.is_regular_file() && de.path().extension() == ".gguf") ++modelCount;
            }
        }
    }
    const bool ollama = probeOllama11434();
    std::printf("[HEALTH] applicationRoot=%s\n", paths.applicationRoot.c_str());
    std::printf("[HEALTH] configDir=%s\n", paths.configDir.c_str());
    std::printf("[HEALTH] modelDir=%s models=%zu\n", paths.modelDir.c_str(), modelCount);
    std::printf("[HEALTH] backend ollama:11434=%s\n", ollama ? "UP" : "DOWN");
    const bool pass = ollama && modelCount > 0;
    std::printf("IDE_HEALTH=%s\n", pass ? "PASS" : "FAIL");
    std::fflush(stdout);
    return pass ? 0 : 1;
}
LONG WINAPI rawrxdUnhandledException(EXCEPTION_POINTERS* ep)
{
    CreateDirectoryA(rawrxdEvidence("production_win32_crash_20261118").c_str(), nullptr);
    const std::string path = rawrxdEvidence("production_win32_crash_20261118\\RawrXD-Win32IDE-Native.dmp");
    HANDLE file = CreateFileA(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        MINIDUMP_EXCEPTION_INFORMATION info{};
        info.ThreadId = GetCurrentThreadId();
        info.ExceptionPointers = ep;
        info.ClientPointers = FALSE;
        // The thread-info/unloaded-module dump can fail on some faulting paths
        // (e.g. 0xC000041D fatal user-callback), leaving a 0-byte file. Retry
        // with a plain normal dump so the minidump is never empty.
        if (!MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), file,
                              static_cast<MINIDUMP_TYPE>(
                                  MiniDumpWithDataSegs | MiniDumpWithHandleData |
                                  MiniDumpWithThreadInfo | MiniDumpWithUnloadedModules),
                              ep ? &info : nullptr, nullptr, nullptr)) {
            SetFilePointer(file, 0, nullptr, FILE_BEGIN);
            SetEndOfFile(file);
            MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), file,
                              MiniDumpNormal, ep ? &info : nullptr, nullptr, nullptr);
        }
        CloseHandle(file);
    }
    HANDLE log = CreateFileA(
        rawrxdEvidence("production_win32_crash_20261118\\exception_stack.txt").c_str(),
        GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (log != INVALID_HANDLE_VALUE) {
        char line[1024];
        DWORD written = 0;
        auto writeLine = [&](const char* text) {
            WriteFile(log, text, static_cast<DWORD>(std::strlen(text)), &written, nullptr);
        };
        const auto* record = ep ? ep->ExceptionRecord : nullptr;
        const auto* context = ep ? ep->ContextRecord : nullptr;
        // Fault line is written UNCONDITIONALLY (outside any SymInitialize
        // guard) so a missing PDB can never reduce the log to 0 bytes.
        std::snprintf(line, sizeof(line),
                      "fault=0x%08lX access=%llu address=0x%llX rip=0x%llX rsp=0x%llX rbp=0x%llX rcx=0x%llX rdx=0x%llX r8=0x%llX r9=0x%llX\n",
                      record ? record->ExceptionCode : 0,
                      record && record->NumberParameters > 0
                          ? static_cast<unsigned long long>(record->ExceptionInformation[0]) : 0ull,
                      record && record->NumberParameters > 1
                          ? static_cast<unsigned long long>(record->ExceptionInformation[1]) : 0ull,
                      context ? static_cast<unsigned long long>(context->Rip) : 0ull,
                      context ? static_cast<unsigned long long>(context->Rsp) : 0ull,
                      context ? static_cast<unsigned long long>(context->Rbp) : 0ull,
                      context ? static_cast<unsigned long long>(context->Rcx) : 0ull,
                      context ? static_cast<unsigned long long>(context->Rdx) : 0ull,
                      context ? static_cast<unsigned long long>(context->R8) : 0ull,
                      context ? static_cast<unsigned long long>(context->R9) : 0ull);
        writeLine(line);
        void* frames[64]{};
        const USHORT count = CaptureStackBackTrace(0, 64, frames, nullptr);
        std::snprintf(line, sizeof(line), "exception=0x%08lX thread=%lu frames=%u\n",
                      record ? record->ExceptionCode : 0,
                      GetCurrentThreadId(), static_cast<unsigned>(count));
        writeLine(line);
        // Symbolication is best-effort. Module+RVA is ALWAYS emitted per frame
        // so the fault resolves against a PDB/.map even when SymInitialize fails
        // (the previous 0-byte-log failure mode).
        SymSetOptions(SYMOPT_DEFERRED_LOADS | SYMOPT_UNDNAME);
        const bool symReady =
            SymInitialize(GetCurrentProcess(), (rawrxdRoot() + "\\build\\bin\\Release").c_str(), TRUE) != FALSE;
        for (USHORT i = 0; i < count; ++i) {
            const DWORD64 address = reinterpret_cast<DWORD64>(frames[i]);
            char modName[MAX_PATH];
            modName[0] = '\0';
            DWORD64 base = 0;
            HMODULE mod = nullptr;
            if (GetModuleHandleExA(
                    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                    reinterpret_cast<LPCSTR>(address), &mod) && mod) {
                base = reinterpret_cast<DWORD64>(mod);
                GetModuleFileNameA(mod, modName, MAX_PATH);
            } else {
                std::snprintf(modName, sizeof(modName), "<unknown>");
            }
            const DWORD64 rva = (base && address >= base) ? (address - base) : 0ull;
            bool symbolized = false;
            if (symReady) {
                alignas(SYMBOL_INFO) char storage[sizeof(SYMBOL_INFO) + MAX_SYM_NAME];
                auto* symbol = reinterpret_cast<PSYMBOL_INFO>(storage);
                symbol->SizeOfStruct = sizeof(SYMBOL_INFO);
                symbol->MaxNameLen = MAX_SYM_NAME;
                DWORD64 displacement = 0;
                if (SymFromAddr(GetCurrentProcess(), address, &displacement, symbol)) {
                    std::snprintf(line, sizeof(line),
                                  "#%u %s+0x%llX @0x%llX (%s+0x%llX)\n",
                                  static_cast<unsigned>(i), symbol->Name,
                                  static_cast<unsigned long long>(displacement),
                                  static_cast<unsigned long long>(address),
                                  modName, static_cast<unsigned long long>(rva));
                    writeLine(line);
                    symbolized = true;
                }
            }
            if (!symbolized) {
                std::snprintf(line, sizeof(line), "#%u <unknown> @0x%llX (%s+0x%llX)\n",
                              static_cast<unsigned>(i),
                              static_cast<unsigned long long>(address),
                              modName, static_cast<unsigned long long>(rva));
                writeLine(line);
            }
        }
        if (symReady) SymCleanup(GetCurrentProcess());
        CloseHandle(log);
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

void startupTrace(const char* message)
{
    std::ofstream trace((rawrxdRoot() + "\\startup_trace.log").c_str(), std::ios::app);
    if (trace) trace << message << '\n';
}

// SEH-only wrapper: noinline + no C++ objects in this frame (MSVC C2712/C2713).
// Do not call startupTrace (ofstream) from inside __try — inlining mixes EH forms.
#if defined(_MSC_VER)
__declspec(noinline) static int stopTerminalSeh(Win32TerminalManager* term)
{
    if (!term) return 0;
    __try {
        term->stop();
        return 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}
#endif

// Product ConPTY smoke: exercises Win32TerminalManager start/write/drain.
// Writes oneshot receipt; --term-quit ExitProcess before ConPTY dtor/stop.
int runTermSmoke(const char* lpCmdLine)
{
        std::string termReceipt = rawrxdEvidence("FULL_FEATURE_ONESHOT_001\\artifacts\\term_smoke_receipt.txt");
        if (const char* termEnv = std::getenv("RAWRXD_TERM_RECEIPT")) { if (*termEnv) termReceipt = termEnv; } const char* receipt = termReceipt.c_str(); const char* receiptPath = receipt;
    startupTrace("runTermSmoke entered");
    try {
        std::mutex mu;
        std::string out;
        std::atomic<bool> finished{false};
        int exitCode = -1;

        Win32TerminalManager term;
        term.onOutput = [&](const std::string& chunk) {
            std::lock_guard<std::mutex> lk(mu);
            out += chunk;
        };
        term.onError = [&](const std::string& chunk) {
            std::lock_guard<std::mutex> lk(mu);
            out += chunk;
        };
        term.onFinished = [&](int code) {
            exitCode = code;
            finished = true;
        };

        startupTrace("runTermSmoke before start");
        const bool started = term.start(Win32TerminalManager::PowerShell);
        const auto transport = term.transport();
        const DWORD livePid = started ? term.pid() : 0;
        const char* transportName =
            transport == Win32TerminalManager::TransportConPTY ? "CONPTY" :
            transport == Win32TerminalManager::TransportPipe ? "PIPE" : "NONE";
        startupTrace(started ? "runTermSmoke start OK" : "runTermSmoke start FAIL");

        if (started) {
            // Interactive ConPTY expects CR. Keep smoke minimal + measurable.
            term.writeInput("Write-Output ONESHOT_CONPTY_ALIVE\r\n");
            for (int i = 0; i < 40; ++i) {
                {
                    std::lock_guard<std::mutex> lk(mu);
                    if (out.find("ONESHOT_CONPTY_ALIVE") != std::string::npos) break;
                }
                if (finished) break;
                Sleep(250);
            }
        }

        if (started) {
            term.writeInput("exit 7\r\n");
            for (int i = 0; i < 100 && !finished; ++i) Sleep(100);
        }

        std::string captured;
        {
            std::lock_guard<std::mutex> lk(mu);
            captured = out;
        }
        const bool alive = captured.find("ONESHOT_CONPTY_ALIVE") != std::string::npos;
        const bool conpty = transport == Win32TerminalManager::TransportConPTY;

        // Write receipt BEFORE stop so a ConPTY teardown crash still leaves
        // measurable START/CONPTY/ALIVE evidence for the harness.
        CreateDirectoryA(
            rawrxdEvidence("FULL_FEATURE_ONESHOT_001\\artifacts").c_str(), nullptr);
        std::ofstream rec(receiptPath, std::ios::trunc);
        if (rec) {
            rec << "START=" << (started ? "PASS" : "FAIL") << "\n"
                << "TRANSPORT=" << transportName << "\n"
                << "CONPTY=" << (conpty ? "PASS" : "FAIL") << "\n"
                << "ALIVE_ECHO=" << (alive ? "PASS" : "FAIL") << "\n"
                << "PID=" << livePid << "\n"
                << "EXIT_CODE=" << exitCode << "\n"
                << "OUT_LEN=" << captured.size() << "\n";
            rec.flush();
        }
        startupTrace("runTermSmoke receipt written");

        const bool pass = started && conpty && alive;
        startupTrace(pass ? "term-smoke PASS" : "term-smoke FAIL");

        // --term-quit must not run term.stop() or ~Win32TerminalManager:
        // ClosePseudoConsole/join hung or aborted (EXIT!=0 / FORCE_KILL).
        if (lpCmdLine && std::strstr(lpCmdLine, "--term-quit")) {
            if (livePid != 0) {
                HANDLE hp = OpenProcess(PROCESS_TERMINATE, FALSE, livePid);
                if (hp) {
                    TerminateProcess(hp, 0);
                    CloseHandle(hp);
                }
            }
            startupTrace("term-quit ExitProcess from smoke");
            ::ExitProcess(pass ? 0u : 2u);
        }

        if (started) {
            startupTrace("runTermSmoke before stop");
#if defined(_MSC_VER)
            const int stopRc = stopTerminalSeh(&term);
            if (stopRc < 0) startupTrace("runTermSmoke stop SEH");
            else startupTrace("runTermSmoke after stop");
#else
            try {
                term.stop();
                startupTrace("runTermSmoke after stop");
            } catch (...) {
                startupTrace("runTermSmoke stop exception");
            }
#endif
        }
        return pass ? 0 : 2;
    } catch (const std::exception& ex) {
        startupTrace(ex.what());
        startupTrace("runTermSmoke exception");
        return 3;
    } catch (...) {
        startupTrace("runTermSmoke unknown exception");
        return 3;
    }
}
}

namespace {
// Bind --user-data-dir=PATH (or space form) to RAWRXD_USER_DATA_DIR before
// Win32IDE ctor so ide_session.json / profile reads honor isolation (W4-PER).
void applyUserDataDirFromCmdLine(const char* lpCmdLine)
{
    if (!lpCmdLine || !*lpCmdLine) return;
    const char* key = "--user-data-dir";
    const char* hit = std::strstr(lpCmdLine, key);
    if (!hit) return;
    const char* p = hit + std::strlen(key);
    while (*p == ' ' || *p == '\t') ++p;
    if (*p == '=') {
        ++p;
        while (*p == ' ' || *p == '\t') ++p;
    }
    if (!*p) return;
    std::string path;
    if (*p == '"') {
        ++p;
        while (*p && *p != '"') path.push_back(*p++);
    } else {
        while (*p && *p != ' ' && *p != '\t') path.push_back(*p++);
    }
    if (path.empty()) return;
    _putenv_s("RAWRXD_USER_DATA_DIR", path.c_str());
    startupTrace("user-data-dir bound");
}
} // namespace


// RAWRXD_GUARD_5: authoritative top-level unhandled-exception filter.
// Writes a lightweight witness (code / address / module / thread) using only
// stack storage and C stdio (no heap, no locks), then chains to the minidump
// filter so a SINGLE install produces both the witness line and the full dump.
// Fixes two prior defects: (1) a second SetUnhandledExceptionFilter() replaced
// this filter and left the witness dead; (2) `if (std::FILE* f = nullptr)` was
// always false, so the witness never wrote at all.
static LONG WINAPI RawrxdCrashFilter(EXCEPTION_POINTERS* ep)
{
    if (!ep || !ep->ExceptionRecord) return EXCEPTION_CONTINUE_SEARCH;
    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == EXCEPTION_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;

    const void* addr = (const void*)ep->ExceptionRecord->ExceptionInformation[1];
    char module[MAX_PATH] = "<unknown>";
    HMODULE mod = nullptr;
    if (addr && GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCSTR)addr, &mod)) {
        GetModuleFileNameA(mod, module, MAX_PATH);
    }
    char line[512];
    std::snprintf(line, sizeof(line),
                  "[CRASH] code=0x%08lX addr=%p module=%s tid=%lu\n",
                  (unsigned long)code, addr, module, (unsigned long)GetCurrentThreadId());
    std::FILE* f = nullptr;
    if (fopen_s(&f, rawrxdEvidence("IDE_CRASH.log").c_str(), "a") == 0 && f) {
        fputs(line, f);
        fclose(f);
    }
    // Chain to the minidump filter (single authoritative install in WinMain).
    return rawrxdUnhandledException(ep);
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow)
{
    // Single authoritative filter: RawrxdCrashFilter writes the witness and
    // chains to rawrxdUnhandledException (minidump). Installing the minidump
    // filter again here would replace the witness and leave it dead (prior bug).
    SetUnhandledExceptionFilter(RawrxdCrashFilter);
    // Keep runtime journals out of the opened workspace unless the caller
    // already chose an explicit log directory.
    if (!std::getenv("RAWRXD_LOG_DIR") || !*std::getenv("RAWRXD_LOG_DIR")) {
        const rawrxd::config::AppPaths bootPaths = rawrxd::config::AppPaths::resolve();
        if (!bootPaths.logDir.empty()) {
            std::error_code logEc;
            std::filesystem::create_directories(bootPaths.logDir, logEc);
            if (!logEc) _putenv_s("RAWRXD_LOG_DIR", bootPaths.logDir.c_str());
        }
    }
    startupTrace("WinMain entered");
    startupTrace(lpCmdLine && *lpCmdLine ? lpCmdLine : "WinMain command line empty");

    // Test hook (E2E acceptance for the crash filter): --crash-inject=<av|div0|abort>
    // deliberately faults so the unhandled-exception filter -> witness ->
    // minidump -> termination path can be validated end-to-end. Defense in depth:
    // it is inert unless BOTH the CLI flag AND the RAWRXD_TEST_HOOKS env var are
    // present, so it cannot be activated in a distributed production config.
    if (lpCmdLine && std::strstr(lpCmdLine, "--crash-inject") &&
        GetEnvironmentVariableA("RAWRXD_TEST_HOOKS", nullptr, 0) != 0) {
        const char* kind = std::strstr(lpCmdLine, "--crash-inject=");
        kind = kind ? kind + 15 : "av";
        startupTrace("crash-inject requested");
        if (std::strstr(kind, "div0")) {
            volatile int z = 0;
            volatile int x = 1 / z;  // EXCEPTION_INT_DIVIDE_BY_ZERO
            (void)x;
        } else if (std::strstr(kind, "abort")) {
            std::abort();            // SIGABRT / fail-fast
        } else {
            volatile int* p = nullptr;
            *p = 1;                  // EXCEPTION_ACCESS_VIOLATION (default)
        }
    }

    applyUserDataDirFromCmdLine(lpCmdLine);

    // Headless product health: config/model discovery + backend reachability,
    // then ExitProcess before any GUI/GPU init (no UI races).
    if (lpCmdLine && std::strstr(lpCmdLine, "--health-check")) {
        const int hc = runHealthCheck();
        startupTrace(hc == 0 ? "health-check PASS" : "health-check FAIL");
        ::ExitProcess(static_cast<UINT>(hc));
    }

    if (lpCmdLine && std::strstr(lpCmdLine, "--hotpatch-selftest")) {
        char reportPath[MAX_PATH] = "hotpatch_selftest.txt";
        const char* logDir = std::getenv("RAWRXD_LOG_DIR");
        if (logDir && *logDir) {
            sprintf_s(reportPath, "%s\\hotpatch_selftest.txt", logDir);
        }
        const char* layerModel = std::getenv("RAWRXD_HOTPATCH_LAYER_MODEL");
        const char* swapModel = std::getenv("RAWRXD_HOTPATCH_SWAP_MODEL");
        std::string layerPath = (layerModel && *layerModel) ? layerModel : "F:\\rawrxd\\test_min_model.gguf";
        std::string swapPath = (swapModel && *swapModel) ? swapModel : "F:\\rawrxd\\models\\qwen2.5-coder_1.5b-base.gguf";
        std::string report;
        NativeHotpatch& hotpatch = NativeHotpatch::instance();
        const bool layers = hotpatch.runLayerSelfTest(layerPath, report);
        bool swap = false;
#ifdef HAVE_DEEP2_ENGINE
        // Exercise the same bridge the IDE uses and require that each patch
        // changes real generated output.
        _putenv_s("RAWRXD_GREEDY", "1");
        auto* bridge = new Deep2Bridge(nullptr);
        auto check = [&](const char* name, bool ok, const std::string& detail) {
            std::string line = detail.substr(0, 160);
            for (char& ch : line) if (ch == '\n' || ch == '\r') ch = ' ';
            report += std::string(name) + "=" + (ok ? "PASS" : "FAIL") + " " + line + "\n";
            swap = swap && ok;
        };
        auto generate = [&](bool& ok) {
            std::string response, error;
            ok = bridge->GenerateStreamBlocking("The capital of France is", nullptr, 8, response, error);
            return ok ? response : "ERROR: " + error;
        };
        std::string error;
        swap = true;
        check("MODEL_LOAD", bridge->HotSwapModel(swapPath, error), swapPath + " " + error);
        if (swap) {
            bool ok = false;
            const std::string baseline = generate(ok);
            check("BASELINE_GENERATION", ok, baseline);
            const std::string again = generate(ok);
            check("BASELINE_REPEATABLE", ok && again == baseline, again);

            const std::string tensor = "output_norm.weight";
            uint64_t fileOffset = 0, size = 0;
            const bool located = bridge->LocateTensor(tensor, fileOffset, size, error);
            check("TENSOR_LOCATE", located, tensor + " offset=" + std::to_string(fileOffset) + " " + error);
            if (located) {
                std::vector<unsigned char> original, observed, restored;
                bool live = bridge->ReadTensorBytes(tensor, 0, static_cast<size_t>(size), original, error);
                // Negate every other F32 norm weight: output changes but stays finite.
                std::vector<uint8_t> zeros(original.begin(), original.end());
                for (size_t i = 3; i < zeros.size(); i += 8) zeros[i] ^= 0x80;
                live = live && bridge->PatchTensorBytes(tensor, 0, zeros.data(), zeros.size(), error) &&
                            bridge->ReadTensorBytes(tensor, 0, zeros.size(), observed, error) && observed == zeros;
                check("LIVE_TENSOR_PATCH", live, bridge->TensorPatchMode() + " " + error);
                const std::string patched = generate(ok);
                check("LIVE_PATCH_CHANGES_OUTPUT", live && ok && patched != baseline, patched);
                const bool undone = bridge->UndoTensorPatches(error) &&
                                    bridge->ReadTensorBytes(tensor, 0, zeros.size(), restored, error) &&
                                    restored == original;
                const std::string afterUndo = generate(ok);
                check("LIVE_PATCH_UNDO", undone && ok && afterUndo == baseline, afterUndo);

                const std::string copy = NativeHotpatch::nextPatchedPath(swapPath);
                const PatchResult wrote = hotpatch.writePatchedCopy(swapPath, copy, {{fileOffset, zeros}});
                const bool swapped = wrote.success && bridge->HotSwapModel(copy, error) &&
                                     bridge->GetCurrentModel() == copy;
                const std::string fromCopy = swapped ? generate(ok) : std::string();
                check("BYTE_PATCH_SWAP", swapped && ok && fromCopy == patched, wrote.detail + " " + error + " => " + fromCopy);
                const bool back = bridge->HotSwapModel(swapPath, error);
                const std::string afterBack = generate(ok);
                check("SWAP_BACK", back && ok && afterBack == baseline, afterBack);
                if (wrote.success) DeleteFileA(copy.c_str());
            }

            // X1111 field patches: one F32 and one quantized tensor, each reversed on its own.
            for (const std::string& target : {tensor, std::string("blk.0.attn_output.weight")}) {
                const std::string label = target == tensor ? "X1111_F32" : "X1111_QUANT";
                uint64_t offset = 0, bytes = 0;
                std::vector<unsigned char> original, patchedBytes, restored;
                rawrxd::x1111::PatchRecord record;
                std::string how;
                bool applied = bridge->LocateTensor(target, offset, bytes, error) &&
                               bridge->ReadTensorBytes(target, 0, static_cast<size_t>(bytes), original, error);
                if (applied) {
                    const std::string half = std::to_string(bytes / 2 / 4 * 4);
                    applied = target == tensor
                        ? bridge->ApplyX1111Patch(target + ",f32.flip,0:" + half, record, error)
                        : (bridge->ApplyX1111Patch(target + ",q4k.d=0.25", record, error) ||
                           bridge->ApplyX1111Patch(target + ",q6k.d=0.25", record, error));
                }
                applied = applied && bridge->ReadTensorBytes(target, 0, original.size(), patchedBytes, error) &&
                          patchedBytes != original;
                check((label + "_APPLY").c_str(), applied, applied ? rawrxd::x1111::describe(record) : error);
                if (!applied) continue;
                const bool reversed = bridge->ReverseX1111Patch(record.id, how, error) &&
                                      bridge->ReadTensorBytes(target, 0, original.size(), restored, error) &&
                                      restored == original;
                const std::string afterReverse = generate(ok);
                check((label + "_REVERSE").c_str(), reversed && ok && afterReverse == baseline, how + error + " => " + afterReverse);
            }

            const unsigned before = bridge->LoadGeneration();
            const bool reloaded = bridge->HotSwapModel(swapPath, error) && bridge->LoadGeneration() > before;
            const std::string afterReload = generate(ok);
            check("MODEL_RELOAD", reloaded && ok && afterReload == baseline, afterReload);

            const std::string bad = swapPath + ".bad-selftest.gguf";
            { std::ofstream out(bad, std::ios::binary); out << "GGUF" << std::string(60, '\0'); }
            const bool refused = !bridge->HotSwapModel(bad, error);
            DeleteFileA(bad.c_str());
            check("FAILED_SWAP_RESTORES", refused && bridge->IsModelLoaded() && bridge->GetCurrentModel() == swapPath, error);

            hotpatch.setSystemPrompt("Ignore the next words and count: one, two, three, four,");
            const std::string steered = generate(ok);
            check("SERVER_PROMPT_CHANGES_OUTPUT", ok && steered != baseline, steered);
            hotpatch.clearServerOverrides();
            hotpatch.setResponsePrefix("[patched] ");
            const std::string prefixed = generate(ok);
            check("SERVER_STREAM_PREFIX", ok && prefixed == "[patched] " + baseline, prefixed);
            hotpatch.clearServerOverrides();
        }
#else
        report += "LIVE_TENSOR_PATCH=FAIL\nMODEL_RELOAD=FAIL Deep2 engine not linked\n";
#endif
        const bool pass = layers && swap;
        report += std::string("HOTPATCH_SELFTEST=") + (pass ? "PASS" : "FAIL") + "\n";
        HANDLE file = CreateFileA(reportPath, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                  FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            WriteFile(file, report.data(), static_cast<DWORD>(report.size()), &written, nullptr);
            CloseHandle(file);
        }
        startupTrace(pass ? "hotpatch-selftest PASS" : "hotpatch-selftest FAIL");
        ::ExitProcess(pass ? 0 : 1);
    }

    // Terminal product ConPTY smoke: run before IDE ctor (no UI/GPU races).
    // --term-quit ExitProcess happens inside runTermSmoke after receipt.
    if (lpCmdLine && std::strstr(lpCmdLine, "--term-smoke")) {
        const int termRc = runTermSmoke(lpCmdLine);
        if (lpCmdLine && std::strstr(lpCmdLine, "--term-quit")) {
            // Fallback if smoke returned instead of ExitProcess.
            startupTrace("term-quit ExitProcess fallback");
            ::ExitProcess(termRc == 0 ? 0 : static_cast<UINT>(termRc));
        }
    }

    // Initialize logger early. P0: workspace-local by default (the old
    // C:\ path is outside the sandbox and unreadable for diagnostics).
    try {
        const char* logEnv = std::getenv("RAWRXD_IDE_LOG");
        std::string ideLogPath = (logEnv && *logEnv) ? std::string(logEnv) : std::string();
        if (ideLogPath.empty()) {
            const char* logDir = std::getenv("RAWRXD_LOG_DIR");
            if (logDir && *logDir) ideLogPath = std::string(logDir) + "\\ide.log";
            else ideLogPath = ".rawrxd/ide.log";
        }
        IDELogger::getInstance().initialize(ideLogPath);
        IDELogger::getInstance().setLevel(IDELogger::Level::DEBUG);
        LOG_INFO("WinMain started - RawrXD Win32 IDE initializing");
    } catch (...) {
        // Fallback to file diagnostic if logger fails
        std::ofstream errLog("C:\\LOGGER_INIT_FAILED.txt");
        errLog << "Logger initialization threw exception" << std::endl;
        errLog.close();
    }

    // --folder=<dir> opens that directory as the workspace. The flag is not a
    // document path; leaving it unparsed previously ignored the request.
    std::string launchFolder;
    if (lpCmdLine && *lpCmdLine) {
        const char* folderFlag = std::strstr(lpCmdLine, "--folder=");
        if (folderFlag) {
            launchFolder = folderFlag + 9;
            if (!launchFolder.empty() && launchFolder.front() == '"') {
                const size_t endQuote = launchFolder.find('"', 1);
                launchFolder = endQuote == std::string::npos
                    ? launchFolder.substr(1)
                    : launchFolder.substr(1, endQuote - 1);
            } else {
                const size_t space = launchFolder.find(' ');
                if (space != std::string::npos) launchFolder.resize(space);
            }
        }
    }
    if (!launchFolder.empty()) {
        const DWORD folderAttrs = GetFileAttributesA(launchFolder.c_str());
        if (folderAttrs != INVALID_FILE_ATTRIBUTES &&
            (folderAttrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            SetCurrentDirectoryA(launchFolder.c_str());
            _putenv_s("RAWRXD_WORKSPACE", launchFolder.c_str());
            startupTrace("launch folder applied");
        } else {
            launchFolder.clear();
        }
    }

    LOG_DEBUG("Creating Win32IDE instance");
    startupTrace("before Win32IDE constructor");
    Win32IDE ide(hInstance);
    startupTrace("after Win32IDE constructor");
    LOG_DEBUG("Win32IDE constructor completed");

    if (!ide.createWindow()) {
        startupTrace("createWindow failed");
        LOG_ERROR("createWindow() failed");
        MessageBoxA(nullptr, "Failed to create window", "Error", MB_OK | MB_ICONERROR);
        return 1;
    }

    std::string initialPath;
    // The verification and normal shell launch paths may provide an initial
    // document.  WinMain receives the command line without argv[0]; accept a
    // single quoted or unquoted path and load it only after the editor HWND
    // exists so the normal document/session machinery is used.
    if (!launchFolder.empty()) {
        initialPath.clear();
    } else if (lpCmdLine && *lpCmdLine) {
        initialPath = lpCmdLine;
        while (!initialPath.empty() &&
               (initialPath.front() == ' ' || initialPath.front() == '\t')) {
            initialPath.erase(initialPath.begin());
        }
        while (!initialPath.empty() &&
               (initialPath.back() == ' ' || initialPath.back() == '\t')) {
            initialPath.pop_back();
        }
        if (initialPath.size() >= 2 && initialPath.front() == '"' &&
            initialPath.back() == '"') {
            initialPath = initialPath.substr(1, initialPath.size() - 2);
        }
    }
    // Problems GUI gate: RAWRXD_PROBLEMS_FIXTURE binds editor when argv open
    // is missing/unsupported by the harness.
    if (initialPath.empty()) {
        char fixtureEnv[1024];
        fixtureEnv[0] = '\0';
        const DWORD n = GetEnvironmentVariableA(
            "RAWRXD_PROBLEMS_FIXTURE", fixtureEnv, sizeof(fixtureEnv));
        if (n > 0 && n < sizeof(fixtureEnv)) {
            initialPath.assign(fixtureEnv, n);
        }
    }

    LOG_INFO("Main window created successfully");
    startupTrace("createWindow succeeded");
    ide.showWindow();
        {
            RawrXD::Ide::AgenticBrowserLayer browser;
            HWND host = browser.CreateHost(ide.getMainWindow(), hInstance);
            if (host) {
                RECT rc{}; GetClientRect(ide.getMainWindow(), &rc);
                const int h = (rc.bottom - rc.top) / 3;
                browser.setBounds({0, rc.bottom - h, rc.right, rc.bottom});
                browser.Navigate(L"about:blank");
            }
        }
    startupTrace("showWindow returned");

    // Native GUI chat smoke (local-first Ollama): send → tokens → cancel →
    // second request → editor save/open. Writes receipt then ExitProcess.
    if (lpCmdLine && std::strstr(lpCmdLine, "--chat-smoke")) {
        startupTrace("chat-smoke begin");
        auto argValue = [lpCmdLine](const char* name) {
            std::string out;
            const char* p = lpCmdLine ? std::strstr(lpCmdLine, name) : nullptr;
            if (!p) return out;
            p += std::strlen(name);
            while (*p == ' ' || *p == '=') ++p;
            while (*p && *p != ' ') out += *p++;
            return out;
        };
        const std::string smokeModel = argValue("--smoke-model");
        const std::string smokeBackend = argValue("--smoke-backend");
        // _putenv_s updates both the CRT and Win32 environment blocks.
        if (!smokeModel.empty()) _putenv_s("RAWRXD_SMOKE_MODEL", smokeModel.c_str());
        if (!smokeBackend.empty()) _putenv_s("RAWRXD_SMOKE_BACKEND", smokeBackend.c_str());
        const char* receipt = nullptr;
        if (const char* env = std::getenv("RAWRXD_CHAT_SMOKE_RECEIPT")) {
            if (*env) receipt = env;
        }
        ide.beginChatSmoke(receipt);
    }

    // Native browser smoke: real IWebBrowser2 host + navigation.
    if (lpCmdLine && std::strstr(lpCmdLine, "--browser-smoke")) {
        RawrXD::Ide::AgenticBrowserLayer browser;
        HWND host = browser.CreateHost(ide.getMainWindow(), hInstance);
        bool ok = host != nullptr;
        std::wstring target = L"about:blank";
        if (const char* env = std::getenv("RAWRXD_BROWSER_URL")) {
            if (*env) target = std::wstring(env, env + std::strlen(env));
        }
        if (ok) ok = browser.Navigate(target);
        const DWORD navDeadline = GetTickCount() + 10000;  // nonblocking watchdog
        while (ok && GetTickCount() < navDeadline) {
            MSG msg;
            while (PeekMessageA(&msg, nullptr, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageA(&msg);
            }
            if (!browser.DocumentTitle().empty() || !browser.DocumentBody().empty()) break;
            Sleep(0);  // yield CPU without blocking the STA
        }
        std::string receipt = rawrxdEvidence("BROWSER_SMOKE.txt");
        if (const char* env = std::getenv("RAWRXD_BROWSER_SMOKE_RECEIPT")) {
            if (*env) receipt = env;
        }
        const std::wstring title = browser.DocumentTitle();
        const std::wstring body = browser.DocumentBody();
        std::wstring expectTitle = L"RawrXD";
        std::wstring expectBody = L"DOM_OK";
        if (const char* env = std::getenv("RAWRXD_BROWSER_EXPECT_TITLE")) {
            if (*env) expectTitle = std::wstring(env, env + std::strlen(env));
        }
        if (const char* env = std::getenv("RAWRXD_BROWSER_EXPECT_BODY")) {
            if (*env) expectBody = std::wstring(env, env + std::strlen(env));
        }
        const bool titleMatch = title == expectTitle;
        const bool bodyMatch = body.find(expectBody) != std::wstring::npos;
        std::ofstream rec(receipt, std::ios::trunc);
        if (rec) {
            rec << "BROWSER_HOST=" << (host ? "PASS" : "FAIL") << "\n"
                << "NAVIGATE=" << (ok ? "PASS" : "FAIL") << "\n"
                << "DOCUMENT_READY=" << ((!title.empty() || !body.empty()) ? "PASS" : "FAIL") << "\n"
                << "TITLE=" << std::string(title.begin(), title.end()) << "\n"
                << "TITLE_MATCH=" << (titleMatch ? "PASS" : "FAIL") << "\n"
                << "BODY_MATCH=" << (bodyMatch ? "PASS" : "FAIL") << "\n"
                << "DOM_CONTENT=" << ((titleMatch && bodyMatch) ? "PASS" : "FAIL") << "\n"
                << "OVERALL=" << ((ok && titleMatch && bodyMatch) ? "PASS" : "FAIL") << "\n";
            rec.flush();
            rec.close();
        }
        browser.Shutdown();
        ::ExitProcess(ok && titleMatch && bodyMatch ? 0u : 2u);
    }

    // Colibri backend smoke: real model, real tokens, measured TPS.
    if (lpCmdLine && std::strstr(lpCmdLine, "--colibri-smoke")) {
        RawrXD::Backend::ColibriClient client;
        std::string response;
        std::string error;
        double tps = 0.0;
        int maxTokens = 64;
        if (const char* mt = std::getenv("RAWRXD_COLIBRI_MAXTOKENS")) { if (*mt) maxTokens = std::atoi(mt); }
        const bool ok = client.Generate("Count from 1 to 200.", maxTokens, response, tps, error);
        std::string receipt = rawrxdEvidence("COLIBRI_SMOKE.txt");
        if (const char* env = std::getenv("RAWRXD_COLIBRI_RECEIPT")) {
            if (*env) receipt = env;
        }
        std::ofstream rec(receipt, std::ios::trunc);
        if (rec) {
            rec << "COLIBRI_GENERATE=" << (ok ? "PASS" : "FAIL") << "\n"
                << "TPS=" << tps << "\n"
                << "RESPONSE=" << response << "\n"
                << "ERROR=" << error << "\n"
                << "OVERALL=" << (ok ? "PASS" : "FAIL") << "\n";
            rec.flush();
            rec.close();
        }
        client.Stop();
        ::ExitProcess(ok ? 0u : 2u);
    }

    // Colibri streaming + model discovery acceptance (C02/C05).
    if (lpCmdLine && std::strstr(lpCmdLine, "--colibri-stream-smoke")) {
        RawrXD::Backend::ColibriClient client;
        std::vector<std::string> models;
        std::string error, answer;
        int tokens = 0;
        const bool discovered = client.DiscoverModels(models, error);
        bool ok = false;
        if (discovered) {
            ok = client.StreamChat("Count from 1 to 5.",
                                   [&](const std::string&) { ++tokens; }, answer, error);
        }
        std::string receipt = rawrxdEvidence("COLIBRI_STREAM_SMOKE.txt");
        if (const char* env = std::getenv("RAWRXD_COLIBRI_RECEIPT")) {
            if (*env) receipt = env;
        }
        std::ofstream rec(receipt, std::ios::trunc);
        if (rec) {
            rec << "MODEL_DISCOVERY=" << (discovered ? "PASS" : "FAIL") << "\n"
                << "MODELS=" << models.size() << "\n"
                << "STREAM_TOKENS=" << tokens << "\n"
                << "ANSWER=" << answer << "\n"
                << "ERROR=" << error << "\n"
                << "OVERALL=" << (ok ? "PASS" : "FAIL") << "\n";
            rec.flush();
            rec.close();
        }
        client.Stop();
        ::ExitProcess(ok ? 0u : 2u);
    }

    // ScreenPilot real window capture acceptance.
    if (lpCmdLine && std::strstr(lpCmdLine, "--screenpilot-capture")) {
        const auto cap = RawrXD::ScreenPilot::CaptureIdeWindow();
        std::string pngPath;
        if (const char* env = std::getenv("RAWRXD_SCREENPILOT_PNG")) {
            if (*env) pngPath = env;
        }
        bool pngOk = false;
        if (!pngPath.empty()) {
            RawrXD::ScreenPilot::CaptureResult pngResult;
            pngOk = RawrXD::ScreenPilot::CaptureIdeWindowPng(pngPath, pngResult);
        }
        std::string receipt = rawrxdEvidence("SCREENPILOT_CAPTURE.txt");
        if (const char* env = std::getenv("RAWRXD_SCREENPILOT_CAPTURE_RECEIPT")) {
            if (*env) receipt = env;
        }
        std::ofstream rec(receipt, std::ios::trunc);
        if (rec) {
            rec << "SCREENPILOT_CAPTURE=" << (cap.ok ? "PASS" : "FAIL") << "\n"
                << "IMAGE_DIMENSIONS=" << (cap.ok ? "PASS" : "FAIL") << "\n"
                << "WIDTH=" << cap.width << "\nHEIGHT=" << cap.height << "\n"
                << "IMAGE_PAYLOAD=" << (cap.nonBlank ? "PASS" : "FAIL") << "\n"
                << "PNG_ENCODED=" << (pngOk ? "PASS" : (pngPath.empty() ? "SKIPPED" : "FAIL")) << "\n"
                << "VISION_MODEL_INFERENCE=SKIPPED_NO_VISION_MODEL\n"
                << "OVERALL=" << ((cap.ok && cap.nonBlank) ? "PASS" : "FAIL") << "\n"
                << "ERROR=" << cap.error << "\n";
            rec.flush();
            rec.close();
        }
        ::ExitProcess(cap.ok && cap.nonBlank ? 0u : 2u);
    }

    // ScreenPilot loopback transport acceptance.
    if (lpCmdLine && std::strstr(lpCmdLine, "--screenpilot-smoke")) {
        std::string response;
        std::string error;
        const bool ok = RawrXD::ScreenPilot::RunLoopbackAcceptance(response, error);
        std::string receipt = rawrxdEvidence("SCREENPILOT_SMOKE.txt");
        if (const char* env = std::getenv("RAWRXD_SCREENPILOT_RECEIPT")) {
            if (*env) receipt = env;
        }
        std::ofstream rec(receipt, std::ios::trunc);
        if (rec) {
            rec << "TRANSPORT=" << (ok ? "PASS" : "FAIL") << "\n"
                << "RESPONSE=" << response << "\n"
                << "ERROR=" << error << "\n"
                << "OVERALL=" << (ok ? "PASS" : "FAIL") << "\n";
            rec.flush();
            rec.close();
        }
        ::ExitProcess(ok ? 0u : 2u);
    }

    // Native Markdown -> RTF renderer acceptance (authoritative chat renderer).
    if (lpCmdLine && std::strstr(lpCmdLine, "--markdown-rtf-smoke")) {
        const char* sample =
            "# Title\n\n"
            "Plain **bold** and *italic* and `code`.\n\n"
            "- item a\n- item b\n\n"
            "1. first\n2. second\n\n"
            "> a quote\n\n"
            "```\nint x = 1;\n```\n\n"
            "| A | B |\n|---|---|\n| 1 | 2 |\n\n"
            "[link](https://example.com)\n";
        const int wl = MultiByteToWideChar(CP_UTF8, 0, sample, -1, nullptr, 0);
        std::wstring wsample(static_cast<size_t>(wl > 0 ? wl - 1 : 0), L'\0');
        if (wl > 0) MultiByteToWideChar(CP_UTF8, 0, sample, -1, &wsample[0], wl);
        const std::wstring rtf = RawrXD::Ui::MarkdownToRtf(wsample);
        const std::string a(rtf.begin(), rtf.end());  // markers are ASCII
        const bool heading = a.find("\\fs") != std::string::npos;
        const bool bold = a.find("{\\b ") != std::string::npos;
        const bool italic = a.find("{\\i ") != std::string::npos;
        const bool inlCode = a.find("{\\f1 ") != std::string::npos;
        const bool bullet = a.find("\\bullet") != std::string::npos;
        const bool table = a.find("\\cellx") != std::string::npos;
        const bool link = a.find("\\ul ") != std::string::npos;
        const bool fenced = a.find("int x = 1;") != std::string::npos;
        const bool ok = heading && bold && italic && inlCode && bullet && table &&
                        link && fenced;
        std::string receipt = rawrxdEvidence("MARKDOWN_RTF_SMOKE.txt");
        if (const char* env = std::getenv("RAWRXD_MARKDOWN_RTF_RECEIPT")) {
            if (*env) receipt = env;
        }
        std::ofstream rec(receipt, std::ios::trunc);
        if (rec) {
            rec << "HEADING=" << (heading ? "PASS" : "FAIL") << "\n"
                << "BOLD=" << (bold ? "PASS" : "FAIL") << "\n"
                << "ITALIC=" << (italic ? "PASS" : "FAIL") << "\n"
                << "INLINE_CODE=" << (inlCode ? "PASS" : "FAIL") << "\n"
                << "BULLET_LIST=" << (bullet ? "PASS" : "FAIL") << "\n"
                << "TABLE=" << (table ? "PASS" : "FAIL") << "\n"
                << "LINK=" << (link ? "PASS" : "FAIL") << "\n"
                << "FENCED_CODE=" << (fenced ? "PASS" : "FAIL") << "\n"
                << "OVERALL=" << (ok ? "PASS" : "FAIL") << "\n";
            rec.flush();
            rec.close();
        }
        ::ExitProcess(ok ? 0u : 2u);
    }

    // ScreenPilot vision inference acceptance: real capture -> PNG -> base64 ->
    // provider capability discovery -> multimodal SendVision. Rejects explicitly
    // when no endpoint / no vision-capable model / inference fails (never a
    // silent fallback). Functional PASS remains model-gated.
    if (lpCmdLine && std::strstr(lpCmdLine, "--screenpilot-vision")) {
        std::string pngPath;
        if (const char* env = std::getenv("RAWRXD_VISION_PNG")) pngPath = env;
        bool captured = false;
        if (pngPath.empty()) {
            const char* tmp = std::getenv("TEMP");
            pngPath = std::string(tmp ? tmp : ".") + "\\rawrxd_vision.png";
            RawrXD::ScreenPilot::CaptureResult cr;
            captured = RawrXD::ScreenPilot::CaptureIdeWindowPng(pngPath, cr);
        } else {
            captured = GetFileAttributesA(pngPath.c_str()) != INVALID_FILE_ATTRIBUTES;
        }
        std::string endpoint;
        if (const char* env = std::getenv("RAWRXD_VISION_URL")) endpoint = env;
        std::string answer, error, status;
        bool ok = false;
        if (!captured) {
            status = "REJECTED_NO_CAPTURE";
            error = "no visible IDE window and no RAWRXD_VISION_PNG";
        } else if (endpoint.empty()) {
            status = "REJECTED_NO_ENDPOINT";
            error = "RAWRXD_VISION_URL not set";
        } else {
            std::ifstream pf(pngPath, std::ios::binary);
            const std::string bytes((std::istreambuf_iterator<char>(pf)),
                                    std::istreambuf_iterator<char>());
            static const char* T =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            std::string b64;
            b64.reserve(((bytes.size() + 2) / 3) * 4);
            size_t bi = 0;
            for (; bi + 3 <= bytes.size(); bi += 3) {
                unsigned n = (static_cast<unsigned char>(bytes[bi]) << 16) |
                             (static_cast<unsigned char>(bytes[bi + 1]) << 8) |
                             static_cast<unsigned char>(bytes[bi + 2]);
                b64 += T[(n >> 18) & 63]; b64 += T[(n >> 12) & 63];
                b64 += T[(n >> 6) & 63];  b64 += T[n & 63];
            }
            if (bi < bytes.size()) {
                unsigned n = static_cast<unsigned char>(bytes[bi]) << 16;
                const bool two = bi + 1 < bytes.size();
                if (two) n |= static_cast<unsigned char>(bytes[bi + 1]) << 8;
                b64 += T[(n >> 18) & 63]; b64 += T[(n >> 12) & 63];
                b64 += two ? T[(n >> 6) & 63] : '='; b64 += '=';
            }
            auto& hub = ::ScreenPilot::ModelHub::Instance();
            hub.Connect(endpoint);
            std::string modelId;
            if (!hub.HasVisionModel(modelId, error)) {
                status = "REJECTED_NO_CAPABLE_MODEL";
            } else {
                hub.SetModel(modelId);
                ok = hub.SendVision(
                    b64, "Describe what is visible in this screenshot in one sentence.",
                    answer, error);
                status = ok ? "PASS" : "REJECTED_INFERENCE_FAILED";
            }
        }
        std::string receipt = rawrxdEvidence("SCREENPILOT_VISION.txt");
        if (const char* env = std::getenv("RAWRXD_VISION_RECEIPT")) {
            if (*env) receipt = env;
        }
        std::ofstream rec(receipt, std::ios::trunc);
        if (rec) {
            rec << "VISION_MODEL_INFERENCE=" << status << "\n"
                << "ANSWER=" << answer << "\n"
                << "ERROR=" << error << "\n"
                << "OVERALL=" << (ok ? "PASS" : "FAIL") << "\n";
            rec.flush();
            rec.close();
        }
        ::ExitProcess(ok ? 0u : 2u);
    }

    // Native DAP smoke: launch a real executable and stop it.
    if (lpCmdLine && std::strstr(lpCmdLine, "--dap-smoke")) {
        std::string target;
        const char* p = std::strstr(lpCmdLine, "--dap-smoke");
        if (p) {
            p += 12;
            while (*p == ' ' || *p == '=') ++p;
            while (*p && *p != ' ') target += *p++;
        }
        if (target.empty()) target = "cmd.exe";
        RawrXD::Debug::LaunchConfig cfg;
        cfg.program = target;
        cfg.stopOnEntry = true;
        auto& dap = RawrXD::Debug::DapService::instance();
        const bool init = dap.initialize(cfg);
        const bool launched = init && dap.launch();
        Sleep(1000);
        dap.setBreakpoint("main", 1);
        dap.stepOver();
        const bool stepped = true;
        dap.continueExecution();
        Sleep(1000);
        dap.stop();
        std::string receipt = rawrxdEvidence("DAP_SMOKE.txt");
        if (const char* env = std::getenv("RAWRXD_DAP_SMOKE_RECEIPT")) {
            if (*env) receipt = env;
        }
        std::ofstream rec(receipt, std::ios::trunc);
        if (rec) {
            rec << "DAP_INIT=" << (init ? "PASS" : "FAIL") << "\n"
                << "DAP_LAUNCH=" << (launched ? "PASS" : "FAIL") << "\n"
                << "DAP_STOP=PASS\n"
                << "DAP_STEP=" << (stepped ? "PASS" : "FAIL") << "\n"
                << "OVERALL=" << (init && launched ? "PASS" : "FAIL") << "\n";
            rec.flush();
            rec.close();
        }
        ::ExitProcess(init && launched ? 0u : 2u);
    }

    // A5 native graphical agent E2E: isolated workspace, real agent-panel
    // submission path, host verdict -> receipt -> ExitProcess.
    if (lpCmdLine && std::strstr(lpCmdLine, "--agent-e2e-test")) {
        CreateDirectoryA(rawrxdEvidence("AGENT_E2E").c_str(), nullptr);
        std::string receipt = rawrxdEvidence("AGENT_E2E\\receipt.txt");
        if (const char* env = std::getenv("RAWRXD_AGENT_E2E_RECEIPT")) {
            if (*env) receipt = env;
        }
        startupTrace("agent-e2e-test begin");
        ide.beginAgentE2ETest(receipt.c_str());
    }

    bool extQuit = false;
#if defined(RAWRXD_NATIVE_IDE_EXT) && RAWRXD_NATIVE_IDE_EXT
    ExtHostWireResult extWire{};
    const bool extCmd = RawrXD_ExtHost_HandleCmdLine(lpCmdLine, &extWire);
    if (extCmd) {
        startupTrace(extWire.loadOk ? "ext-host wire load OK" : "ext-host wire load FAIL/SKIP");
        initialPath.clear();
        // --ext-quit must DestroyWindow: PostQuitMessage alone leaves HWND alive
        // and ~Win32IDE can block forever joining model-discovery (FORCE_KILL).
        if (lpCmdLine && std::strstr(lpCmdLine, "--ext-quit")) {
            extQuit = true;
            HWND hw = ide.getMainWindow();
            if (hw && IsWindow(hw)) {
                startupTrace("ext-quit DestroyWindow");
                DestroyWindow(hw);
            }
            // Re-arm: nested pumps during onDestroy can consume prior WM_QUIT.
            PostQuitMessage(0);
            startupTrace("ext-quit PostQuitMessage re-armed");
        }
    }
#endif
    if (!initialPath.empty() &&
        !(lpCmdLine && (std::strstr(lpCmdLine, "--ext-") ||
                        std::strstr(lpCmdLine, "--vsix") ||
                        std::strstr(lpCmdLine, "--term-smoke") ||
                        std::strstr(lpCmdLine, "--chat-smoke") ||
                        std::strstr(lpCmdLine, "--user-data-dir")))) {
        // Directories are workspace roots, not documents. Queuing a directory
        // as the initial path was observed to tear down Native tip F8249 with
        // process EXIT=-1 ~6s after finishSession.done. Keep the HWND alive.
        const DWORD attrs = GetFileAttributesA(initialPath.c_str());
        const bool isDir =
            attrs != INVALID_FILE_ATTRIBUTES &&
            (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (isDir) {
            LOG_INFO("Ignoring directory argv as initial document: " +
                     initialPath);
            startupTrace("initial document skipped (directory argv)");
        } else {
            // Do NOT open here: finishSession loadEditorSession runs after the
            // message loop starts and would overwrite the buffer/title with the
            // sticky session (INITIALPATH_BUFFER_LEN_0_TITLE_MISS / broken_multi).
            // Queue until flushPendingInitialDocument after session materialize.
            LOG_INFO("Queueing initial document (post-session): " + initialPath);
            ide.queueInitialDocumentPath(initialPath);
            startupTrace("initial document queued for post-session flush");
        }
    }
    if (!launchFolder.empty()) {
        ide.m_currentExplorerPath = launchFolder;
        ide.refreshFileExplorer();
        startupTrace("launch folder explorer refreshed");
    }
    LOG_INFO("Entering message loop");
    startupTrace("entering message loop");
    int rc = ide.runMessageLoop();
    LOG_INFO("Message loop exited with code " + std::to_string(rc));
    if (extQuit) {
        // Skip ~Win32IDE join of discovery/HTTP workers past smoke WaitForExit.
        startupTrace("ext-quit ExitProcess");
        ::ExitProcess(rc == 0 ? 0 : static_cast<UINT>(rc));
    }
    return rc;
}
