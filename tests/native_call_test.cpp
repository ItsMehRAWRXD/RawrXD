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

    const char* tests[] = {
        "call ComputeValue",
        "call ComputeValue\n",
        "call ComputeValue\nret\n",
        "sub rsp, 28h\ncall ComputeValue\nadd rsp, 28h\nret\n",
    };
    const char* names[] = {
        "call ComputeValue",
        "call ComputeValue\\n",
        "call ComputeValue\\nret\\n",
        "sub rsp, 28h; call ComputeValue; add rsp, 28h; ret",
    };

    for (int i = 0; i < 4; i++) {
        size_t len = strlen(tests[i]);
        printf("\n=== Test %d: %s ===\n", i + 1, names[i]);
        printf("Source (%zu bytes): '%s'\n", len, tests[i]);

        int64_t bytes = RawrNativeAssembleSourceBuffer(tests[i], len, codeBuf.data(), codeBuf.size());
        printf("Bytes written: %lld\n", (long long)bytes);

        if (bytes > 0) {
            printf("Code: ");
            for (int64_t j = 0; j < bytes; j++) printf("%02X", codeBuf[j]);
            printf("\n");
        } else {
            printf("FAILED\n");
        }
    }

    return 0;
}
