#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef uint64_t (__fastcall *fn_genesis_compile_and_run)(
    const char* dsl, uint64_t len, char* out, uint64_t max_len
);

int main(void) {
    HMODULE hMod = LoadLibraryA("ramf_proto.dll");
    if (!hMod) {
        fprintf(stderr, "LoadLibrary failed: %lu\n", GetLastError());
        return 1;
    }
    
    void* fn = GetProcAddress(hMod, "GenesisCompileAndRun");
    if (!fn) {
        fprintf(stderr, "GetProcAddress failed: %lu\n", GetLastError());
        return 1;
    }
    
    typedef uint64_t (__fastcall *fn_t)(const char*, uint64_t, char*, uint64_t);
    fn_t fn = (fn_t)fn;
    
    // Test 1: Simple set + emit
    char out[64] = {0};
    const char* dsl = "set r0 42; emit r0";
    uint64_t n = fn(dsl, strlen(dsl), out, sizeof(out));
    printf("Test 1: set r0 42; emit r0 -> rc=%llu out='%s'\n", n, out);
    
    // Test 2: Multi-node graph
    const char* dsl2 = "set r0 21; set r1 2; mul r0 r1; set r2 42; assert_eq r0 r2; emit r0";
    memset(out, 0, sizeof(out));
    n = fn(dsl2, strlen(dsl2), out, sizeof(out));
    printf("Test 2: mul+assert -> rc=%llu out='%s'\n", n, out);
    
    return 0;
}