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

    // Test 1: Just ret
    printf("=== Test 1: ret ===\n");
    int64_t b = RawrNativeAssembleSourceBuffer("ret", 3, codeBuf.data(), codeBuf.size());
    printf("  Bytes: %lld\n", (long long)b);
    if (b > 0) printf("  Code: C3\n");

    // Test 2: sub rsp, 28h
    printf("\n=== Test 2: sub rsp, 28h ===\n");
    b = RawrNativeAssembleSourceBuffer("sub rsp, 28h", 12, codeBuf.data(), codeBuf.size());
    printf("  Bytes: %lld\n", (long long)b);
    if (b > 0) printf("  Code: 48 83 EC 28\n");

    // Test 3: add rsp, 28h
    printf("\n=== Test 3: add rsp, 28h ===\n");
    b = RawrNativeAssembleSourceBuffer("add rsp, 28h", 12, codeBuf.data(), codeBuf.size());
    printf("  Bytes: %lld\n", (long long)b);
    if (b > 0) printf("  Code: 48 83 C4 28\n");

    // Test 4: mov rax, 7
    printf("\n=== Test 4: mov rax, 7 ===\n");
    b = RawrNativeAssembleSourceBuffer("mov rax, 7", 11, codeBuf.data(), codeBuf.size());
    printf("  Bytes: %lld\n", (long long)b);
    if (b > 0) printf("  Code: 48 B8 07 00 00 00 00 00 00 00\n");

    // Test 5: ret
    printf("\n=== Test 5: ret ===\n");
    b = RawrNativeAssembleSourceBuffer("ret", 3, codeBuf.data(), codeBuf.size());
    printf("  Bytes: %lld\n", (long long)b);
    if (b > 0) printf("  Code: C3\n");

    // Test 6: Multi-line
    printf("\n=== Test 6: sub rsp, 28h\nadd rsp, 28h\nmov rax, 7\nret ===\n");
    const char* multi =
        "sub rsp, 28h\n"
        "add rsp, 28h\n"
        "mov rax, 7\n"
        "ret\n";
    size_t mlen = strlen(multi);
    b = RawrNativeAssembleSourceBuffer(multi, mlen, codeBuf.data(), codeBuf.size());
    printf("  Bytes: %lld\n", (long long)b);
    if (b > 0) {
        printf("  Code: ");
        for (int64_t i = 0; i < b; i++) printf("%02X", codeBuf[i]);
        printf("\n");
    }

    return 0;
}
