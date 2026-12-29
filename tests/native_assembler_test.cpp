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

static int test_asm(const char* src, size_t len, const char* testName, 
                    const uint8_t* expected, size_t expectedLen) {
    printf("\n--- %s ---\n", testName);
    printf("Source: '%s' (%zu bytes)\n", src, len);
    
    std::vector<uint8_t> codeBuf(65536, 0);
    
    int64_t bytes = RawrNativeAssembleSourceBuffer(src, len, codeBuf.data(), codeBuf.size());
    
    printf("Bytes written: %lld\n", (long long)bytes);
    
    if (bytes <= 0) {
        printf("FAIL: Assembly returned %lld\n", (long long)bytes);
        return 1;
    }
    
    if ((size_t)bytes != expectedLen) {
        printf("FAIL: Expected %zu bytes, got %lld\n", expectedLen, (long long)bytes);
        return 1;
    }
    
    bool match = true;
    for (size_t i = 0; i < expectedLen; i++) {
        if (codeBuf[i] != expected[i]) {
            match = false;
        }
    }
    
    if (match) {
        printf("PASS: Bytes: ");
        for (size_t i = 0; i < expectedLen; i++) printf("%02X", codeBuf[i]);
        printf("\n");
    } else {
        printf("FAIL: Byte mismatch\n");
        printf("  Expected: ");
        for (size_t i = 0; i < expectedLen; i++) printf("%02X", expected[i]);
        printf("\n  Got:      ");
        for (size_t i = 0; i < expectedLen; i++) printf("%02X", codeBuf[i]);
        printf("\n");
        return 1;
    }
    
    return 0;
}

int main() {
    int failures = 0;
    
    printf("=== Testing RawrNativeAssembleSourceBuffer grammar ===\n\n");
    
    // ret -> C3
    const uint8_t ret_exp[] = {0xC3};
    if (test_asm("ret", 3, "ret", ret_exp, 1)) failures++;
    
    // nop -> 90 (may not be supported)
    const uint8_t nop_exp[] = {0x90};
    if (test_asm("nop", 3, "nop", nop_exp, 1)) failures++;
    
    // mov rax, imm64 -> 48 B8 imm64
    const uint8_t mov_rax_exp[] = {0x48, 0xB8, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    if (test_asm("mov rax, 7", 11, "mov rax, 7", mov_rax_exp, 10)) failures++;
    
    // sub rsp, imm8 -> 48 83 EC imm8
    const uint8_t sub_rsp_exp[] = {0x48, 0x83, 0xEC, 0x28};
    if (test_asm("sub rsp, 28h", 12, "sub rsp, 28h", sub_rsp_exp, 4)) failures++;
    
    // add rsp, imm8 -> 48 83 C4 imm8
    const uint8_t add_rsp_exp[] = {0x48, 0x83, 0xC4, 0x28};
    if (test_asm("add rsp, 28h", 12, "add rsp, 28h", add_rsp_exp, 4)) failures++;
    
    // ret with newline
    if (test_asm("ret\n", 4, "ret\\n", ret_exp, 1)) failures++;
    
    // ret with CRLF
    const char* ret_crlf = "ret\r\n";
    if (test_asm(ret_crlf, 5, "ret\\r\\n", ret_exp, 1)) failures++;
    
    // ret with leading whitespace
    const char* ret_ws = "  ret";
    if (test_asm(ret_ws, 5, "  ret", ret_exp, 1)) failures++;
    
    // ret with trailing comment
    const char* ret_comment = "ret ; comment";
    if (test_asm(ret_comment, 13, "ret ; comment", ret_exp, 1)) failures++;
    
    // Invalid instruction
    const char* invalid_src = "invalid";
    std::vector<uint8_t> invalid_buf(65536, 0);
    int64_t invalid_bytes = RawrNativeAssembleSourceBuffer(invalid_src, 7, invalid_buf.data(), invalid_buf.size());
    printf("\n--- Invalid instruction rejection ---\n");
    printf("Source: 'invalid'\n");
    printf("Bytes written: %lld\n", (long long)invalid_bytes);
    if (invalid_bytes <= 0) {
        printf("PASS: Correctly rejected invalid instruction\n");
    } else {
        printf("FAIL: Should have rejected invalid instruction\n");
        failures++;
    }
    
    // Repeated invocation
    printf("\n--- Repeated invocation ---\n");
    std::vector<uint8_t> codeBuf1(65536, 0);
    std::vector<uint8_t> codeBuf2(65536, 0);
    int64_t bytes1 = RawrNativeAssembleSourceBuffer("ret", 3, codeBuf1.data(), codeBuf1.size());
    int64_t bytes2 = RawrNativeAssembleSourceBuffer("ret", 3, codeBuf2.data(), codeBuf2.size());
    if (bytes1 == bytes2 && bytes1 == 1 && codeBuf1[0] == codeBuf2[0]) {
        printf("PASS: Repeated invocation deterministic\n");
    } else {
        printf("FAIL: Repeated invocation not deterministic\n");
        failures++;
    }
    
    printf("\n=== Summary: %d failure(s) ===\n", failures);
    return failures;
}
