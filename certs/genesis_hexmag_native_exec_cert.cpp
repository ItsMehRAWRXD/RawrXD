// Genesis + HexMag + Beaconism: dependency-free native executive certificate.
// The executive selects typed actions from observed state; no task callback is
// allowed to advance the graph. The supported objective is intentionally small
// and explicit: create and verify a native x64 MASM Hello World program.

#include <windows.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include <algorithm>
#include <cctype>

namespace fs = std::filesystem;

enum class Action { Inspect, Synthesize, Assemble, Link, Run, Verify, Refuse, Complete };
enum class EvidenceState { Observed, Hypothesis, Verified, Rejected };

struct Beacon {
    uint64_t id{};
    uint64_t generation{};
    uint32_t task{};
    uint32_t type{};
    EvidenceState state{EvidenceState::Observed};
    std::string payload;
    uint32_t refs{1};
};

struct Objective {
    bool masmHello = false;
    fs::path workspace;
};

struct State {
    Objective objective;
    bool inspected = false;
    bool sourceReady = false;
    bool assembled = false;
    bool linked = false;
    bool ran = false;
    bool verified = false;
    DWORD lastExit = ERROR_SUCCESS;
    std::string stdoutText;
    std::vector<Beacon> beacons;
    uint64_t nextBeacon = 1;
    uint64_t generation = 1;
};

static std::string shellQuote(const fs::path& p) {
    return "\"" + p.string() + "\"";
}

static bool run(const std::string& command, const fs::path& cwd, DWORD& exitCode, std::string& output) {
    std::string full = "cmd.exe /d /c \"cd /d " + shellQuote(cwd) + " && " + command + " 2>&1\"";
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE readPipe = nullptr, writePipe = nullptr;
    if (!CreatePipe(&readPipe, &writePipe, &sa, 0)) return false;
    SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si{}; si.cb = sizeof(si); si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = writePipe; si.hStdError = writePipe;
    PROCESS_INFORMATION pi{};
    std::vector<char> mutableCmd(full.begin(), full.end()); mutableCmd.push_back('\0');
    BOOL ok = CreateProcessA(nullptr, mutableCmd.data(), nullptr, nullptr, TRUE,
                             CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(writePipe);
    if (!ok) { CloseHandle(readPipe); return false; }
    char buf[4096]; DWORD n = 0;
    while (ReadFile(readPipe, buf, sizeof(buf), &n, nullptr) && n) output.append(buf, n);
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(readPipe); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return true;
}

static void publish(State& s, uint32_t type, EvidenceState state, std::string payload) {
    s.beacons.push_back(Beacon{s.nextBeacon++, s.generation++, 1, type, state, std::move(payload), 1});
}

static Objective parseObjective(const std::string& text, const fs::path& workspace) {
    Objective o; o.workspace = workspace;
    std::string lower = text; std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c){ return char(std::tolower(c)); });
    o.masmHello = lower.find("masm") != std::string::npos && lower.find("hello") != std::string::npos;
    return o;
}

static Action nextAction(const State& s) {
    if (!s.objective.masmHello) return Action::Refuse;
    if (!s.inspected) return Action::Inspect;
    if (!s.sourceReady) return Action::Synthesize;
    if (!s.assembled) return Action::Assemble;
    if (!s.linked) return Action::Link;
    if (!s.ran) return Action::Run;
    if (!s.verified) return Action::Verify;
    return Action::Complete;
}

static bool execute(State& s, Action a, const fs::path& ml64, const fs::path& link, const fs::path& kernel32) {
    std::error_code ec; fs::create_directories(s.objective.workspace, ec);
    const auto asmPath = s.objective.workspace / "genesis_hello.asm";
    const auto objPath = s.objective.workspace / "genesis_hello.obj";
    const auto exePath = s.objective.workspace / "genesis_hello.exe";
    if (a == Action::Inspect) {
        s.inspected = fs::exists(s.objective.workspace, ec);
        publish(s, 1, s.inspected ? EvidenceState::Verified : EvidenceState::Rejected, "workspace inspected");
        return s.inspected;
    }
    if (a == Action::Synthesize) {
        const char* source =
            "option casemap:none\n"
            "includelib kernel32.lib\n"
            "EXTERN GetStdHandle:PROC\nEXTERN WriteFile:PROC\nEXTERN ExitProcess:PROC\n"
            ".data\nmsg db \"Hello, Genesis!\",13,10\nmsgLen equ $-msg\n"
            ".code\nmain PROC\n sub rsp, 28h\n mov ecx, -11\n call GetStdHandle\n mov rcx, rax\n lea rdx, msg\n mov r8d, msgLen\n lea r9, [rsp+20h]\n mov qword ptr [rsp+20h], 0\n call WriteFile\n xor ecx, ecx\n call ExitProcess\nmain ENDP\nEND\n";
        std::ofstream f(asmPath, std::ios::binary); f << source; s.sourceReady = f.good();
        publish(s, 2, s.sourceReady ? EvidenceState::Verified : EvidenceState::Rejected, "source saved");
        return s.sourceReady;
    }
    DWORD code = 1; std::string out;
    if (a == Action::Assemble) {
        s.assembled = run(shellQuote(ml64) + " /nologo /c /W3 /WX /Fo" + shellQuote(objPath) + " " + shellQuote(asmPath), s.objective.workspace, code, out) && code == 0 && fs::exists(objPath);
        s.lastExit = code; publish(s, 3, s.assembled ? EvidenceState::Verified : EvidenceState::Rejected, out); return s.assembled;
    }
    if (a == Action::Link) {
        s.linked = run(shellQuote(link) + " /nologo /subsystem:console /entry:main /out:" + shellQuote(exePath) + " " + shellQuote(objPath) + " " + shellQuote(kernel32), s.objective.workspace, code, out) && code == 0 && fs::exists(exePath);
        s.lastExit = code; publish(s, 4, s.linked ? EvidenceState::Verified : EvidenceState::Rejected, out); return s.linked;
    }
    if (a == Action::Run) {
        s.ran = run(shellQuote(exePath), s.objective.workspace, code, out) && code == 0;
        s.lastExit = code; s.stdoutText = out; publish(s, 5, s.ran ? EvidenceState::Observed : EvidenceState::Rejected, out); return s.ran;
    }
    if (a == Action::Verify) {
        s.verified = s.ran && s.stdoutText.find("Hello, Genesis!") != std::string::npos && s.lastExit == 0;
        publish(s, 6, s.verified ? EvidenceState::Verified : EvidenceState::Rejected, "output and exit verified"); return s.verified;
    }
    return false;
}

int main(int argc, char** argv) {
    if (argc != 3) { std::cerr << "usage: genesis_hexmag_native_exec_cert.exe <workspace> <objective>\n"; return 2; }
    const fs::path workspace = fs::absolute(argv[1]);
    const fs::path vs = "C:/Program Files (x86)/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64";
    const fs::path kit = "C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64/kernel32.lib";
    State s; s.objective = parseObjective(argv[2], workspace);
    const fs::path ml64 = vs / "ml64.exe", link = vs / "link.exe";
    if (!fs::exists(ml64) || !fs::exists(link) || !fs::exists(kit)) { std::cerr << "TOOLCHAIN_UNAVAILABLE\n"; return 3; }
    for (;;) {
        Action a = nextAction(s);
        if (a == Action::Refuse) { publish(s, 0, EvidenceState::Rejected, "unsupported objective"); return 4; }
        if (a == Action::Complete) break;
        if (!execute(s, a, ml64, link, kit)) { std::cerr << "ACTION_FAILED\n"; return 5; }
    }
    std::cout << "GENESIS_NATIVE_EXECUTIVE=PASS\n"
              << "HEXMag_DYNAMIC_ACTIONS=6\n"
              << "BEACON_OBSERVATIONS=" << s.beacons.size() << "\n"
              << "FINAL_EXIT=" << s.lastExit << "\n"
              << "OUTPUT=" << s.stdoutText;
    return 0;
}

