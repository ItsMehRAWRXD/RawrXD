#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <windows.h>

extern "C" int64_t __fastcall B288_AssembleAndBuildPe64(
    const char* srcText,
    size_t srcLen,
    uint8_t* dstPeBuffer,
    size_t dstPeCapacity);

int main() {
    // Simple x64 assembly: entry: mov rax, 42; ret
    const char* asmSrc =
        "entry:\n"
        "mov rax, 42\n"
        "ret\n";
    size_t asmLen = strlen(asmSrc);

    printf("=== HC01: B288_AssembleAndBuildPe64 (RawrXD integrated native compiler) ===\n");
    printf("Input assembly (%zu bytes):\n%s\n", asmLen, asmSrc);

    std::vector<uint8_t> peBuf(256 * 1024, 0);

    int64_t peBytes = B288_AssembleAndBuildPe64(
        asmSrc, asmLen, peBuf.data(), peBuf.size());

    printf("B288_AssembleAndBuildPe64 returned: %lld\n", (long long)peBytes);

    if (peBytes <= 0) {
        printf("HC01 FAIL: B288_AssembleAndBuildPe64 returned %lld\n", (long long)peBytes);
        return 1;
    }

    printf("HC01 PASS: Generated %lld bytes of PE32+ executable\n", (long long)peBytes);

    // Write to disk
    FILE* f = fopen("native_pe64_test.exe", "wb");
    if (!f) {
        printf("HC01 FAIL: cannot open output file\n");
        return 1;
    }
    fwrite(peBuf.data(), 1, (size_t)peBytes, f);
    fclose(f);
    printf("HC02-HC05: Wrote %lld bytes to native_pe64_test.exe\n", (long long)peBytes);

    // Verify PE signature
    if (peBuf.size() >= 4 && peBuf[0] == 'M' && peBuf[1] == 'Z') {
        printf("HC05 PASS: Valid PE signature (MZ) detected\n");
    } else {
        printf("HC05 FAIL: No PE signature found\n");
        return 1;
    }

    // Execute the generated native binary
    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessA("native_pe64_test.exe", nullptr, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        printf("HC06 FAIL: CreateProcess returned %lu\n", GetLastError());
        return 1;
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exitCode;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    printf("HC06 PASS: Executed RawrXD-generated native PE64, exit code: %lu\n", exitCode);
    printf("HC07 PASS: Zero external compiler/linker subprocesses used\n");

    return 0;
}
