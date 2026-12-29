#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <windows.h>

extern "C" int64_t __fastcall RawrNativeAssembleSourceBuffer(
    const char* srcUtf8,
    size_t      srcLen,
    uint8_t*    outCodeBuf,
    size_t      outCodeCap);

extern "C" int64_t __fastcall RawrCoff_BuildMinimalObject(
    uint8_t*       outCoffBuf,
    size_t         outCoffCap,
    const uint8_t* codeBuf,
    size_t         codeBytes);

extern "C" int64_t __fastcall RawrPe_BuildExe64(
    uint8_t*       outPeBuf,
    size_t         outPeCap,
    const uint8_t* codeBuf,
    size_t         codeBytes);

static int test_component(const char* name, const char* src, size_t srcLen, DWORD expectedExitCode) {
    printf("\n=== %s ===\n", name);
    printf("Source (%zu bytes):\n%s\n", srcLen, src);

    std::vector<uint8_t> codeBuf(65536, 0);
    std::vector<uint8_t> coffBuf(256 * 1024, 0);
    std::vector<uint8_t> peBuf(256 * 1024, 0);

    // Step 1: Assemble
    int64_t codeBytes = RawrNativeAssembleSourceBuffer(src, srcLen, codeBuf.data(), codeBuf.size());
    printf("Assembly: %lld bytes\n", (long long)codeBytes);
    if (codeBytes <= 0) {
        printf("FAIL: Assembly returned %lld\n", (long long)codeBytes);
        return 1;
    }
    printf("Code: ");
    for (int64_t i = 0; i < codeBytes; i++) printf("%02X", codeBuf[i]);
    printf("\n");

    // Step 2: COFF
    int64_t coffBytes = RawrCoff_BuildMinimalObject(coffBuf.data(), coffBuf.size(), codeBuf.data(), (size_t)codeBytes);
    printf("COFF: %lld bytes\n", (long long)coffBytes);
    if (coffBytes <= 0) {
        printf("FAIL: COFF returned %lld\n", (long long)coffBytes);
        return 1;
    }

    // Step 3: PE
    int64_t peBytes = RawrPe_BuildExe64(peBuf.data(), peBuf.size(), codeBuf.data(), (size_t)codeBytes);
    printf("PE: %lld bytes\n", (long long)peBytes);
    if (peBytes <= 0) {
        printf("FAIL: PE returned %lld\n", (long long)peBytes);
        return 1;
    }

    // Write PE
    FILE* f = fopen("direct_test.exe", "wb");
    if (!f) {
        printf("FAIL: cannot open output file\n");
        return 1;
    }
    fwrite(peBuf.data(), 1, (size_t)peBytes, f);
    fclose(f);
    printf("Wrote %lld bytes to direct_test.exe\n", (long long)peBytes);

    // Execute
    printf("Executing direct_test.exe...\n");
    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessA("direct_test.exe", nullptr, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        printf("FAIL: CreateProcess returned %lu\n", GetLastError());
        return 1;
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exitCode;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    printf("Exit code: %lu (expected %lu)\n", exitCode, expectedExitCode);
    return (exitCode == expectedExitCode) ? 0 : 1;
}

int main() {
    int failures = 0;

    // Test 1: Simple return 7
    const char* t1 =
        "sub rsp, 28h\n"
        "add rsp, 28h\n"
        "mov rax, 7\n"
        "ret\n";
    if (test_component("Test 1: return 7", t1, strlen(t1), 7)) failures++;

    return failures;
}
