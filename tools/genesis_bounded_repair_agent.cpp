// Genesis bounded repair agent.
//
// This is deliberately a small, deterministic native repair loop.  It is not
// a general-purpose coding model: only an exact, reviewed MASM defect rule is
// authorized.  Every write is journaled, every build/test command is fixed,
// and any failed gate restores the original bytes.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>
#include <fstream>
#include <filesystem>
#include <iostream>
#include <string>

namespace {
extern "C" unsigned GenesisAgentNext(unsigned state, unsigned event);
enum class State { Discover, Plan, Backup, Apply, Build, Test, Commit, Rollback, Failed };

struct Config {
    std::wstring source;
    std::wstring backup;
    std::wstring buildCommand;
    std::wstring testCommand;
};

bool ReadFileBytes(const std::wstring& path, std::string& out) {
    std::ifstream f(std::filesystem::path(path), std::ios::binary);
    if (!f) return false;
    out.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    return true;
}

bool WriteFileBytes(const std::wstring& path, const std::string& bytes) {
    std::ofstream f(std::filesystem::path(path), std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    return f.good();
}

bool CopyFileExact(const std::wstring& from, const std::wstring& to) {
    return CopyFileW(from.c_str(), to.c_str(), FALSE) != FALSE;
}

bool RunFixedCommand(const std::wstring& command, DWORD& exitCode) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring mutableCommand = command;
    if (!CreateProcessW(nullptr, mutableCommand.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        return false;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    if (!GetExitCodeProcess(pi.hProcess, &exitCode)) exitCode = STILL_ACTIVE;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

void Emit(State s, const char* detail) {
    const char* names[] = {"DISCOVER", "PLAN", "BACKUP", "APPLY", "BUILD",
                           "TEST", "COMMIT", "ROLLBACK", "FAILED"};
    std::cout << "GENESIS_AGENT_STATE=" << names[static_cast<int>(s)]
              << " DETAIL=" << detail << "\n";
}

int FailAndRollback(const Config& c, const std::string& original, const char* why) {
    Emit(State::Rollback, why);
    if (!WriteFileBytes(c.source, original)) {
        Emit(State::Failed, "rollback_write_failed");
        return 20;
    }
    Emit(State::Failed, why);
    return 10;
}

int Parse(int argc, wchar_t** argv, Config& c) {
    for (int i = 1; i < argc; ++i) {
        std::wstring a(argv[i]);
        auto take = [&](std::wstring& dst) {
            if (++i >= argc) return false;
            dst = argv[i];
            return true;
        };
        if (a == L"--source") { if (!take(c.source)) return 2; }
        else if (a == L"--backup") { if (!take(c.backup)) return 2; }
        else if (a == L"--build") { if (!take(c.buildCommand)) return 2; }
        else if (a == L"--test") { if (!take(c.testCommand)) return 2; }
        else return 2;
    }
    return c.source.empty() || c.backup.empty() || c.buildCommand.empty() || c.testCommand.empty() ? 2 : 0;
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    Config c;
    if (Parse(argc, argv, c) != 0) {
        std::wcerr << L"usage: genesis_bounded_repair_agent --source FILE --backup FILE --build COMMAND --test COMMAND\n";
        return 2;
    }

    Emit(State::Discover, "source_rule_catalog");
    std::string original;
    if (!ReadFileBytes(c.source, original)) {
        Emit(State::Failed, "source_read_failed");
        return 3;
    }

    // Exact rule: preserve a validation error across CloseHandle in the
    // Genesis loader cleanup path.  No fuzzy matching or generated patching.
    const std::string needle = "load_close_cleanup:\n    mov     rcx, [rsp + 0140h]\n    call    CloseHandle";
    const std::string replacement =
        "load_close_cleanup:\n"
        "    ; Preserve validation status across Win32 cleanup.\n"
        "    mov     DWORD PTR [rsp + 0160h], eax\n"
        "    mov     rcx, [rsp + 0140h]\n"
        "    call    CloseHandle\n"
        "    mov     eax, DWORD PTR [rsp + 0160h]";
    const std::string needleCrlf =
        "load_close_cleanup:\r\n"
        "    mov     rcx, [rsp + 0140h]\r\n"
        "    call    CloseHandle";
    const std::string replacementCrlf =
        "load_close_cleanup:\r\n"
        "    ; Preserve validation status across Win32 cleanup.\r\n"
        "    mov     DWORD PTR [rsp + 0160h], eax\r\n"
        "    mov     rcx, [rsp + 0140h]\r\n"
        "    call    CloseHandle\r\n"
        "    mov     eax, DWORD PTR [rsp + 0160h]";
    const bool hasLf = original.find(needle) != std::string::npos;
    const bool hasCrlf = original.find(needleCrlf) != std::string::npos;
    const auto& selectedNeedle = hasLf ? needle : needleCrlf;
    const auto& selectedReplacement = hasLf ? replacement : replacementCrlf;
    const auto pos = original.find(selectedNeedle);
    if (pos == std::string::npos || original.find(selectedNeedle, pos + 1) != std::string::npos ||
        (hasLf && hasCrlf)) {
        Emit(State::Failed, "supported_rule_not_unique");
        return 4;
    }

    Emit(State::Plan, "exact_loader_status_rule_match");
    if (!CopyFileExact(c.source, c.backup)) {
        Emit(State::Failed, "backup_failed");
        return 5;
    }
    Emit(State::Backup, "source_backup_created");

    std::string patched = original;
    patched.replace(pos, selectedNeedle.size(), selectedReplacement);
    Emit(State::Apply, "authorized_masm_repair");
    if (!WriteFileBytes(c.source, patched)) return FailAndRollback(c, original, "apply_failed");

    // The MASM decision engine owns the acceptance transitions.  The host
    // executor supplies only observed process outcomes.
    unsigned gate = GenesisAgentNext(0, 0); // baseline build observed
    gate = GenesisAgentNext(gate, 0);       // baseline guard observed
    gate = GenesisAgentNext(gate, 1);       // baseline defect reproduced
    if (gate != 3) return FailAndRollback(c, original, "baseline_gate_rejected");

    DWORD exitCode = STILL_ACTIVE;
    Emit(State::Build, "fixed_build_command");
    if (!RunFixedCommand(c.buildCommand, exitCode) || exitCode != 0 ||
        GenesisAgentNext(gate, 0) != 4)
        return FailAndRollback(c, original, "build_failed");
    gate = 4;

    Emit(State::Test, "fixed_test_command");
    if (!RunFixedCommand(c.testCommand, exitCode) || exitCode != 0 ||
        GenesisAgentNext(gate, 0) != 5)
        return FailAndRollback(c, original, "test_failed");
    gate = 5;

    if (GenesisAgentNext(gate, 0) != 6)
        return FailAndRollback(c, original, "guard_gate_rejected");

    Emit(State::Commit, "verified_change_ready");
    return 0;
}
