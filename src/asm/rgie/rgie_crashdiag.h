/* rgie_crashdiag.h - P86 per-test crash evidence for RGIE child processes.
 * Windows: a vectored exception handler records the exception code, faulting
 * address (absolute and relative to the owning module base, with module name),
 * full GPR context, and for 0xC0000005 the read/write/execute kind and target
 * address. It then flushes and calls TerminateProcess with the exception code
 * (always NONZERO). It never resumes execution and never converts a fault into
 * success.
 * Linux (UASM pre-check only): SIGSEGV/SIGBUS/SIGILL/SIGFPE handler prints the
 * same information that is available and _exit(128+sig). */
#ifndef RGIE_CRASHDIAG_H
#define RGIE_CRASHDIAG_H
#include <stdio.h>
#include <stdint.h>
#ifdef _WIN32
#include <windows.h>
static const char* g_crash_test_id = "?";
static LONG CALLBACK rgie_veh(PEXCEPTION_POINTERS ep) {
    EXCEPTION_RECORD* er = ep->ExceptionRecord; CONTEXT* c = ep->ContextRecord;
    DWORD code = er->ExceptionCode;
    /* Only fatal hardware/software faults; ignore debug-print/C++ first-chance noise. */
    if (code == 0x40010006 /*DBG_PRINTEXCEPTION_C*/ || code == 0x4001000A || code == 0x406D1388 || code == 0xE06D7363) return EXCEPTION_CONTINUE_SEARCH;
    HMODULE mod = NULL; char modname[MAX_PATH] = "?";
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCSTR)er->ExceptionAddress, &mod);
    if (mod) GetModuleFileNameA(mod, modname, MAX_PATH);
    uintptr_t addr = (uintptr_t)er->ExceptionAddress, base = (uintptr_t)mod;
    fprintf(stdout, "\n[CRASH] test=%s code=0x%08lX addr=0x%016llX module=%s base=0x%016llX rva=0x%llX\n",
            g_crash_test_id, (unsigned long)code, (unsigned long long)addr, modname,
            (unsigned long long)base, (unsigned long long)(mod ? addr - base : 0));
    if (code == EXCEPTION_ACCESS_VIOLATION && er->NumberParameters >= 2) {
        ULONG_PTR kind = er->ExceptionInformation[0];
        fprintf(stdout, "[CRASH] access=%s target=0x%016llX\n",
                kind == 0 ? "READ" : kind == 1 ? "WRITE" : kind == 8 ? "EXECUTE(DEP)" : "UNKNOWN",
                (unsigned long long)er->ExceptionInformation[1]);
    }
    fprintf(stdout, "[CRASH] RIP=%016llX RSP=%016llX RBP=%016llX EFL=%08lX\n", c->Rip, c->Rsp, c->Rbp, (unsigned long)c->EFlags);
    fprintf(stdout, "[CRASH] RAX=%016llX RBX=%016llX RCX=%016llX RDX=%016llX\n", c->Rax, c->Rbx, c->Rcx, c->Rdx);
    fprintf(stdout, "[CRASH] RSI=%016llX RDI=%016llX R8 =%016llX R9 =%016llX\n", c->Rsi, c->Rdi, c->R8, c->R9);
    fprintf(stdout, "[CRASH] R10=%016llX R11=%016llX R12=%016llX R13=%016llX\n", c->R10, c->R11, c->R12, c->R13);
    fprintf(stdout, "[CRASH] R14=%016llX R15=%016llX\n", c->R14, c->R15);
    fflush(stdout); fflush(stderr);
    TerminateProcess(GetCurrentProcess(), code ? code : 0xE0000001u);
    return EXCEPTION_CONTINUE_SEARCH; /* not reached */
}
static void rgie_crashdiag_install(const char* test_id) {
    g_crash_test_id = test_id;
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX); /* no WER dialog hang */
    AddVectoredExceptionHandler(1, rgie_veh);
}
#else
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <signal.h>
#include <string.h>
#include <unistd.h>
#include <ucontext.h>
static const char* g_crash_test_id = "?";
static void rgie_sig(int sig, siginfo_t* si, void* uc_) {
    ucontext_t* uc = (ucontext_t*)uc_;
    fprintf(stdout, "\n[CRASH] test=%s signal=%d fault_addr=%p RIP=%llx\n", g_crash_test_id, sig, si->si_addr,
            (unsigned long long)uc->uc_mcontext.gregs[REG_RIP]);
    fflush(stdout); _exit(128 + sig);
}
static void rgie_crashdiag_install(const char* test_id) {
    struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_sigaction = rgie_sig; sa.sa_flags = SA_SIGINFO;
    g_crash_test_id = test_id;
    sigaction(SIGSEGV, &sa, 0); sigaction(SIGBUS, &sa, 0); sigaction(SIGILL, &sa, 0); sigaction(SIGFPE, &sa, 0);
}
#endif
#endif
