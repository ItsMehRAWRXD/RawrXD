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

int main() {
    std::vector<uint8_t> codeBuf(65536, 0);

    // Test 1: Just "ret" (known working)
    printf("=== Test 1: ret ===\n");
    int64_t b1 = RawrNativeAssembleSourceBuffer("ret", 3, codeBuf.data(), codeBuf.size());
    printf("  Bytes: %lld", (long long)b1);
    if (b1 > 0) printf(" Code: C3\n");
    else printf(" FAILED\n");

    // Test 2: "call ComputeValue"
    printf("\n=== Test 2: call ComputeValue ===\n");
    const char* src2 = "call ComputeValue";
    int64_t b2 = RawrNativeAssembleSourceBuffer(src2, strlen(src2), codeBuf.data(), codeBuf.size());
    printf("  Bytes: %lld\n", (long long)b2);
    if (b2 > 0) {
        printf("  Code: ");
        for (int64_t i = 0; i < b2; i++) printf("%02X", codeBuf[i]);
        printf("\n");
    }

    // Test 3: Full multi-instruction
    printf("\n=== Test 3: sub rsp, 28h; call ComputeValue; add rsp, 28h; ret ===\n");
    const char* src3 =
        "sub rsp, 28h\n"
        "add rsp, 28h\n"
        "call ComputeValue\n"
        "ret\n";
    int64_t b3 = RawrNativeAssembleSourceBuffer(src3, strlen(src3), codeBuf.data(), codeBuf.size());
    printf("  Bytes: %lld\n", (long long)b3);
    if (b3 > 0) {
        printf("  Code: ");
        for (int64_t i = 0; i < b3; i++) printf("%02X", codeBuf[i]);
        printf("\n");
    }

    return 0;
}
