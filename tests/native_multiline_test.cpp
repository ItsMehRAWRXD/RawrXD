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
struct AsmDiagView { unsigned stage, reject, line, length; unsigned long long source, cursor, end, start, lineEnd, out, offset, cap, imm; unsigned reg, enc; };
extern "C" AsmDiagView g_AsmDiag;

static int test_ml(const char* name, const char* src, size_t len, int64_t expectedBytes) {
    std::vector<uint8_t> codeBuf(65536, 0);
    int64_t bytes = RawrNativeAssembleSourceBuffer(src, len, codeBuf.data(), codeBuf.size());
    printf("%s: expected=%lld actual=%lld %s\n", name, expectedBytes, (long long)bytes,
           (bytes == expectedBytes) ? "PASS" : "FAIL");
    if (bytes < 0) printf("  DIAG reject=%u line=%u length=%u offset=%llu enc=%d\n", g_AsmDiag.reject, g_AsmDiag.line, g_AsmDiag.length, g_AsmDiag.offset, (int)g_AsmDiag.enc);
    if (bytes > 0 && bytes == expectedBytes) {
        printf("  Code: ");
        for (int64_t i = 0; i < bytes; i++) printf("%02X", codeBuf[i]);
        printf("\n");
    }
    return (bytes == expectedBytes) ? 0 : 1;
}

int main() {
    int failures = 0;

    failures += test_ml("ML01: ret", "ret", 3, 1);
    failures += test_ml("ML02: ret\\n", "ret\n", 4, 1);
    failures += test_ml("ML03: ret\\r\\n", "ret\r\n", 5, 1);
    failures += test_ml("ML04: ret\\nret", "ret\nret", 7, 2);
    failures += test_ml("ML05: ret\\r\\nret", "ret\r\nret", 8, 2);
    failures += test_ml("ML06: sub rsp, 28h\\nret", "sub rsp, 28h\nret", 16, 5);
    failures += test_ml("ML07: sub rsp, 28h\\nadd rsp, 28h", "sub rsp, 28h\nadd rsp, 28h", 25, 8);
    static constexpr char source_before_ret[] =
        "sub rsp, 28h\n"
        "add rsp, 28h\n"
        "mov rax, 7\n";
    static constexpr char source_complete[] =
        "sub rsp, 28h\n"
        "add rsp, 28h\n"
        "mov rax, 7\n"
        "ret";
    static_assert(sizeof(source_before_ret) - 1 == 37);
    static_assert(sizeof(source_complete) - 1 == 40);
    failures += test_ml("ML08: +mov rax, 7", source_before_ret,
                        sizeof(source_before_ret) - 1, 18);
    failures += test_ml("ML09: +ret", source_complete,
                        sizeof(source_complete) - 1, 19);

    printf("\n=== Summary: %d failure(s) ===\n", failures);
    return failures;
}
