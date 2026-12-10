// C06 investigation: a two-argument DLL export returns the second argument
// instead of the sum. This probe separates the two possible causes:
//
//   * the call site's register setup is wrong
//   * the function body is not what the file says
//
// It resolves the export, dumps the machine code at the resolved address,
// calls it through the compiler's own call sequence, and then calls the
// same address through a hand written sequence that sets RCX and RDX
// explicitly.
//
// If the hand written call returns the sum and the compiler's call does
// not, the fault is in how the call is emitted. If both return the same
// wrong value, the fault is in the function body or in how the address is
// resolved.

#include <windows.h>
#include <stdio.h>

typedef int (*AddFn)(int, int);
typedef int (*EchoFn)(int, int);

// A call with the argument registers set explicitly, implemented in MASM
// because MSVC x64 has no inline assembler.
extern "C" int CallWithFixedArguments(void* target);

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("usage: c06_probe <dll>\n");
        return 2;
    }

    HMODULE module = LoadLibraryA(argv[1]);
    if (!module) {
        printf("LoadLibrary failed: %lu\n", GetLastError());
        return 1;
    }

    FARPROC addProc = GetProcAddress(module, "RawrxdAdd");
    FARPROC echoRcx = GetProcAddress(module, "RawrxdEchoRcx");
    FARPROC echoEdx = GetProcAddress(module, "RawrxdEchoEdx");
    printf("RawrxdAdd      = %p\n", (void*)addProc);
    printf("RawrxdEchoRcx  = %p\n", (void*)echoRcx);
    printf("RawrxdEchoEdx  = %p\n", (void*)echoEdx);

    if (!addProc) { printf("RawrxdAdd not found\n"); return 1; }

    unsigned char* code = (unsigned char*)addProc;
    printf("machine code at RawrxdAdd:");
    for (int i = 0; i < 12; ++i) printf(" %02X", code[i]);
    printf("\n");
    printf("  8B C1 = mov eax, ecx    03 D0 = add eax, edx    83 C0 01 = add eax, 1\n");

    // The compiler's own call sequence.
    AddFn add = (AddFn)addProc;
    int viaCompiler = add(20, 21);
    printf("\ncompiler call   RawrxdAdd(20, 21)     = %d   (expected 42)\n", viaCompiler);

    // The same address, called with the argument registers set explicitly.
    int viaExplicit = CallWithFixedArguments(addProc);
    printf("explicit call   RawrxdAdd(20, 21)     = %d   (expected 42)\n", viaExplicit);

    // The single argument exports, to see what each register actually holds.
    if (echoRcx) {
        AddFn fn = (AddFn)echoRcx;
        printf("\necho RCX        RawrxdEchoRcx(20, 21) = %d   (expected 20)\n", fn(20, 21));
    }
    if (echoEdx) {
        AddFn fn = (AddFn)echoEdx;
        printf("echo EDX        RawrxdEchoEdx(20, 21) = %d   (expected 21)\n", fn(20, 21));
    }

    // A call with the arguments reversed, to see whether the two arguments
    // are being swapped somewhere.
    printf("\ncompiler call   RawrxdAdd(100, 0)     = %d   (expected 101)\n", add(100, 0));
    printf("compiler call   RawrxdAdd(0, 100)     = %d   (expected 101)\n", add(0, 100));

    // If the result is always "first argument + 1", the function behaves as
    // if it were entered four bytes late, at "add eax, 1". Calling the
    // shifted address distinguishes the two explanations.
    printf("\ncalling the address four bytes later (resolved + 4):\n");
    int shifted = CallWithFixedArguments((void*)((unsigned char*)addProc + 4));
    printf("  (resolved+4)(20, 21)                = %d   (21 would mean entry is late)\n", shifted);

    // And the address two bytes later, which is the "add eax, edx".
    int shifted2 = CallWithFixedArguments((void*)((unsigned char*)addProc + 2));
    printf("  (resolved+2)(20, 21)                = %d   (41 would mean entry is late)\n", shifted2);

    FreeLibrary(module);
    return 0;
}
