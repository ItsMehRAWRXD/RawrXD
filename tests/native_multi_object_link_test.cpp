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

static int test_single_object(const char* src, size_t len, const char* testName, std::vector<uint8_t>& peBuf, DWORD expectedExitCode) {
    printf("\n=== %s ===\n", testName);
    printf("Source (%zu bytes):\n%s\n", len, src);

    int64_t peBytes = RawrNativeLinkMultiObjectToPe64(
        &src, &len, 1, peBuf.data(), peBuf.size());

    printf("RawrNativeLinkMultiObjectToPe64 returned: %lld\n", (long long)peBytes);

    if (peBytes <= 0) {
        printf("FAIL: Linker returned %lld\n", (long long)peBytes);
        return 1;
    }

    printf("PASS: Generated %lld bytes of PE32+ executable\n", (long long)peBytes);

    FILE* f = fopen("hl_single_test.exe", "wb");
    if (!f) {
        printf("FAIL: cannot open output file\n");
        return 1;
    }
    fwrite(peBuf.data(), 1, (size_t)peBytes, f);
    fclose(f);

    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessA("hl_single_test.exe", nullptr, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        printf("FAIL: CreateProcess returned %lu\n", GetLastError());
        return 1;
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exitCode;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    printf("PASS: Exit code: %lu (expected %lu)\n", exitCode, expectedExitCode);
    return (exitCode == expectedExitCode) ? 0 : 1;
}

int main() {
    int failures = 0;
    std::vector<uint8_t> peBuf(256 * 1024, 0);

    // Test 1: Single object, no external refs
    const char* single_src =
        "main:\n"
        "    mov rax, 7\n"
        "    ret\n";
    size_t single_len = strlen(single_src);

    printf("========================================\n");
    printf("HL-TEST1: Single object through multi-object linker\n");
    printf("========================================\n");

    if (test_single_object(single_src, single_len, "HL-TEST1", peBuf, 7) != 0) {
        printf("HL-TEST1 FAIL\n");
        failures++;
    } else {
        printf("HL-TEST1 PASS\n");
    }

    // Test 2: Two objects with cross-reference
    const char* objA =
        "main:\n"
        "    call ComputeValue\n"
        "    ret\n";
    size_t objA_len = strlen(objA);

    const char* objB =
        "ComputeValue:\n"
        "    mov rax, 42\n"
        "    ret\n";
    size_t objB_len = strlen(objB);

    const char* sources[] = { objA, objB };
    const size_t lens[] = { objA_len, objB_len };

    printf("\n========================================\n");
    printf("HL-TEST2: Two-object cross-reference link\n");
    printf("========================================\n");

    int64_t peBytes2 = RawrNativeLinkMultiObjectToPe64(
        sources, lens, 2, peBuf.data(), peBuf.size());

    printf("RawrNativeLinkMultiObjectToPe64 returned: %lld\n", (long long)peBytes2);

    if (peBytes2 <= 0) {
        printf("HL-TEST2 FAIL: Linker returned %lld\n", (long long)peBytes2);
        failures++;
    } else {
        printf("PASS: Generated %lld bytes\n", (long long)peBytes2);

        FILE* f = fopen("hl_two_test.exe", "wb");
        if (!f) {
            printf("FAIL: cannot open output file\n");
            return 1;
        }
        fwrite(peBuf.data(), 1, (size_t)peBytes2, f);
        fclose(f);

        STARTUPINFOA si = { sizeof(si) };
        PROCESS_INFORMATION pi = {};
        if (!CreateProcessA("hl_two_test.exe", nullptr, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
            printf("FAIL: CreateProcess returned %lu\n", GetLastError());
            return 1;
        }

        WaitForSingleObject(pi.hProcess, INFINITE);
        DWORD exitCode;
        GetExitCodeProcess(pi.hProcess, &exitCode);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        printf("PASS: Exit code: %lu (expected 42)\n", exitCode);
        if (exitCode != 42) {
            printf("HL-TEST2 FAIL: Wrong exit code\n");
            failures++;
        } else {
            printf("HL-TEST2 PASS\n");
        }
    }

    // Test 3: Single object with unresolved reference (should fail)
    printf("\n========================================\n");
    printf("HL-TEST3: Unresolved symbol rejection\n");
    printf("========================================\n");

    int64_t peBytes3 = RawrNativeLinkMultiObjectToPe64(
        &objA, &objA_len, 1, peBuf.data(), peBuf.size());

    printf("RawrNativeLinkMultiObjectToPe64 returned: %lld\n", (long long)peBytes3);
    if (peBytes3 <= 0) {
        printf("HL-TEST3 PASS: Linker rejected unresolved symbol\n");
    } else {
        printf("HL-TEST3 FAIL: Should have rejected\n");
        failures++;
    }

    printf("\n========================================\n");
    printf("Summary: %d failure(s)\n", failures);
    return failures;
}
