#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <windows.h>

static LONG CALLBACK LinkFaultHandler(PEXCEPTION_POINTERS p) {
    auto * c = p->ContextRecord;
    auto rip = reinterpret_cast<const unsigned char *>(c->Rip);
    auto base = reinterpret_cast<unsigned long long>(GetModuleHandleA(nullptr));
    printf("VEH code=%08lX rip=%llX addr=%p rax=%llX rbx=%llX rcx=%llX rdx=%llX r8=%llX r9=%llX r10=%llX r11=%llX r12=%llX r13=%llX r14=%llX r15=%llX rsp=%llX\n",
        p->ExceptionRecord->ExceptionCode, (unsigned long long)c->Rip,
        p->ExceptionRecord->ExceptionAddress,
        (unsigned long long)c->Rax, (unsigned long long)c->Rbx,
        (unsigned long long)c->Rcx, (unsigned long long)c->Rdx,
        (unsigned long long)c->R8, (unsigned long long)c->R9,
        (unsigned long long)c->R10, (unsigned long long)c->R11,
        (unsigned long long)c->R12, (unsigned long long)c->R13,
        (unsigned long long)c->R14, (unsigned long long)c->R15,
        (unsigned long long)c->Rsp);
    printf("VEH module_base=%llX function_offset=%llX bytes=%02X %02X %02X %02X %02X %02X %02X %02X\n",
        base, (unsigned long long)c->Rip - base, rip[0], rip[1], rip[2], rip[3], rip[4], rip[5], rip[6], rip[7]);
    fflush(stdout);
    return EXCEPTION_CONTINUE_SEARCH;
}

extern "C" int64_t __fastcall RawrNativeLinkMultiObjectToPe64(
    const char* const* srcTexts,
    const size_t*      srcLens,
    int                objCount,
    uint8_t*           dstPeBuffer,
    size_t             dstPeCapacity);

extern "C" int g_LinkErrorCode;
extern "C" int g_LinkRelocTarget, g_LinkRelocNext, g_LinkRelocPatch, g_LinkRelocDisplacement;

static int run_link_test(const char** sources, const size_t* lens, int count, const char* testName, std::vector<uint8_t>& peBuf, DWORD expectedExitCode) {
    printf("\n=== %s ===\n", testName);
    printf("Object count: %d\n", count);

    int64_t peBytes = RawrNativeLinkMultiObjectToPe64(
        sources, lens, count, peBuf.data(), peBuf.size());
    printf("REL32 target=%d next=%d patch=%d displacement=%d\n", g_LinkRelocTarget, g_LinkRelocNext, g_LinkRelocPatch, g_LinkRelocDisplacement);

    printf("RawrNativeLinkMultiObjectToPe64 returned: %lld\n", (long long)peBytes);
    printf("g_LinkErrorCode: %d\n", g_LinkErrorCode);

    if (peBytes <= 0) {
        printf("FAIL: Linker returned %lld (error code %d)\n", (long long)peBytes, g_LinkErrorCode);
        return 1;
    }

    printf("PASS: Generated %lld bytes of PE32+ executable\n", (long long)peBytes);

    FILE* f = fopen("hl_linked_test.exe", "wb");
    if (!f) {
        printf("FAIL: cannot open output file\n");
        return 1;
    }
    fwrite(peBuf.data(), 1, (size_t)peBytes, f);
    fclose(f);
    printf("PASS: Wrote %lld bytes to hl_linked_test.exe\n", (long long)peBytes);

    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessA("hl_linked_test.exe", nullptr, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        printf("FAIL: CreateProcess returned %lu\n", GetLastError());
        return 1;
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exitCode;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    printf("PASS: Executed linked native PE64, exit code: %lu (expected %lu)\n", exitCode, expectedExitCode);
    return (exitCode == expectedExitCode) ? 0 : 1;
}

int main() {
    AddVectoredExceptionHandler(1, LinkFaultHandler);
    int failures = 0;
    std::vector<uint8_t> peBuf(256 * 1024, 0);

    // HL01-HL04: Single object with sub rsp/add rsp/mov rax/ret → EXIT=7
    const char* single_src =
        "sub rsp, 28h\n"
        "add rsp, 28h\n"
        "mov rax, 7\n"
        "ret\n";
    size_t single_len = strlen(single_src);

    printf("========================================\n");
    printf("HL01-HL04: Single object native linker\n");
    printf("========================================\n");

    const char* sources1[] = { single_src };
    const size_t lens1[] = { single_len };

    if (run_link_test(sources1, lens1, 1, "HL02: Single-object link", peBuf, 7) != 0) {
        printf("HL04 FAIL: Single-object link did not produce EXIT=7\n");
        failures++;
    } else {
        printf("HL04 PASS: Single-object link produced EXIT=7\n");
    }

    // HL05-HL11: Two objects with cross-object reference → EXIT=42
    const char* objA =
        "sub rsp, 28h\n"
        "call ComputeValue\n"
        "add rsp, 28h\n"
        "ret\n";
    size_t objA_len = strlen(objA);

    const char* objB =
        "ComputeValue:\n"
        "    mov rax, 42\n"
        "    ret\n";
    size_t objB_len = strlen(objB);

    const char* sources2[] = { objA, objB };
    const size_t lens2[] = { objA_len, objB_len };

    printf("\n========================================\n");
    printf("HL05-HL11: Two-object cross-object link\n");
    printf("========================================\n");
    printf("Object A: sub rsp, 28h; call ComputeValue; add rsp, 28h; ret\n");
    printf("Object B: ComputeValue: mov rax, 42; ret\n");

    if (run_link_test(sources2, lens2, 2, "HL05: Two-object link", peBuf, 42) != 0) {
        printf("HL11 FAIL: Two-object link did not produce EXIT=42\n");
        failures++;
    } else {
        printf("HL11 PASS: Two-object cross-object link produced EXIT=42\n");
    }

    // HL12: Unresolved symbol rejection → error code 4
    printf("\n========================================\n");
    printf("HL12: Unresolved symbol rejection\n");
    printf("========================================\n");
    printf("Single object with call ComputeValue but no definition\n");

    const char* unresolved_src =
        "sub rsp, 28h\n"
        "call MissingValue\n"
        "add rsp, 28h\n"
        "ret\n";
    const char* unresolved_sources[] = { unresolved_src };
    const size_t unresolved_lens[] = { strlen(unresolved_src) };
    int64_t peBytes_fail = RawrNativeLinkMultiObjectToPe64(
        unresolved_sources, unresolved_lens, 1, peBuf.data(), peBuf.size());

    printf("RawrNativeLinkMultiObjectToPe64 returned: %lld\n", (long long)peBytes_fail);
    printf("g_LinkErrorCode: %d\n", g_LinkErrorCode);
    if (peBytes_fail <= 0) {
        if (g_LinkErrorCode == 4) {
            printf("HL12 PASS: Linker rejected unresolved symbol with error code 4\n");
        } else {
            printf("HL12 PARTIAL: Linker rejected but with error code %d (expected 4)\n", g_LinkErrorCode);
            failures++;
        }
    } else {
        printf("HL12 FAIL: Should have rejected unresolved symbol\n");
        failures++;
    }

    printf("\n========================================\n");
    printf("HL01-HL15 Summary\n");
    printf("========================================\n");
    if (failures == 0) {
        printf("ALL TESTS PASSED\n");
        return 0;
    } else {
        printf("%d TEST(S) FAILED\n", failures);
        return 1;
    }
}
