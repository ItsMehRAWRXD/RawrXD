#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <windows.h>

extern "C" int64_t __fastcall RawrNativeLinkMultiObjectToPe64(
    const char* const* srcTexts,
    const size_t*      srcLens,
    int                objCount,
    uint8_t*           dstPeBuffer,
    size_t             dstPeCapacity);

extern "C" int g_LinkErrorCode;

static int run_link_test(const char** sources, const size_t* lens, int count, const char* testName, std::vector<uint8_t>& peBuf, DWORD expectedExitCode) {
    printf("\n=== %s ===\n", testName);
    printf("Object count: %d\n", count);

    int64_t peBytes = RawrNativeLinkMultiObjectToPe64(
        sources, lens, count, peBuf.data(), peBuf.size());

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

    // ML08: duplicate symbol definitions must be rejected.
    const char* dup_a = "SameName:\nmov rax, 1\nret\n";
    const char* dup_b = "SameName:\nmov rax, 2\nret\n";
    const char* dup_sources[] = { dup_a, dup_b };
    const size_t dup_lens[] = { strlen(dup_a), strlen(dup_b) };
    int64_t dup_bytes = RawrNativeLinkMultiObjectToPe64(
        dup_sources, dup_lens, 2, peBuf.data(), peBuf.size());
    printf("HL13 duplicate definitions returned: %lld error=%d\n", (long long)dup_bytes, g_LinkErrorCode);
    if (dup_bytes != 0 || g_LinkErrorCode != 3) failures++;

    // ML09: output capacity must be enforced before PE publication.
    std::vector<uint8_t> smallPe(512, 0xCC);
    int64_t small_bytes = RawrNativeLinkMultiObjectToPe64(
        sources1, lens1, 1, smallPe.data(), smallPe.size());
    printf("HL14 insufficient capacity returned: %lld error=%d\n", (long long)small_bytes, g_LinkErrorCode);
    if (small_bytes != 0 || g_LinkErrorCode != 5) failures++;

    // ML10: repeated successful links must not inherit prior error state.
    int repeat_failures = 0;
    for (int i = 0; i < 1000; ++i) {
        int64_t repeated = RawrNativeLinkMultiObjectToPe64(
            sources2, lens2, 2, peBuf.data(), peBuf.size());
        if (repeated <= 0 || g_LinkErrorCode != 0) {
            ++repeat_failures;
            break;
        }
    }
    printf("ML10 repeated cross-object links: %s\n", repeat_failures == 0 ? "PASS (1000/1000)" : "FAIL");
    if (repeat_failures != 0) failures++;

    // ML11: invalid arguments must fail closed with error code 1.
    int64_t null_sources = RawrNativeLinkMultiObjectToPe64(
        nullptr, lens1, 1, peBuf.data(), peBuf.size());
    int64_t zero_objects = RawrNativeLinkMultiObjectToPe64(
        sources1, lens1, 0, peBuf.data(), peBuf.size());
    int64_t null_output = RawrNativeLinkMultiObjectToPe64(
        sources1, lens1, 1, nullptr, peBuf.size());
    printf("ML11 invalid arguments: null_sources=%lld zero_objects=%lld null_output=%lld error=%d\n",
           (long long)null_sources, (long long)zero_objects,
           (long long)null_output, g_LinkErrorCode);
    if (null_sources != 0 || zero_objects != 0 || null_output != 0 || g_LinkErrorCode != 1) failures++;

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
