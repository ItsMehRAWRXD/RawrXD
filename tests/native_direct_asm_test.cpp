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

int main() {
    std::vector<uint8_t> codeBuf(65536, 0);

    // Test Object A: sub rsp, 28h; add rsp, 28h; call ComputeValue; ret
    const char* objA =
        "sub rsp, 28h\n"
        "add rsp, 28h\n"
        "call ComputeValue\n"
        "ret\n";
    size_t objA_len = strlen(objA);

    printf("=== Direct assembler test: Object A ===\n");
    printf("Source (%zu bytes):\n%s\n", objA_len, objA);

    int64_t bytes = RawrNativeAssembleSourceBuffer(objA, objA_len, codeBuf.data(), codeBuf.size());
    printf("Bytes written: %lld\n", (long long)bytes);

    if (bytes > 0) {
        printf("Code bytes: ");
        for (int64_t i = 0; i < bytes; i++) printf("%02X", codeBuf[i]);
        printf("\n");

        // Also test COFF and PE generation
        std::vector<uint8_t> coffBuf(256 * 1024, 0);
        int64_t coffBytes = RawrCoff_BuildMinimalObject(coffBuf.data(), coffBuf.size(), codeBuf.data(), (size_t)bytes);
        printf("COFF bytes: %lld\n", (long long)coffBytes);

        std::vector<uint8_t> peBuf(256 * 1024, 0);
        int64_t peBytes = RawrPe_BuildExe64(peBuf.data(), peBuf.size(), codeBuf.data(), (size_t)bytes);
        printf("PE bytes: %lld\n", (long long)peBytes);
    } else {
        printf("ASSEMBLY FAILED\n");
    }

    return 0;
}
