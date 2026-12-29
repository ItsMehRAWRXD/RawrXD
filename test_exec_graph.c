// RAMF + Genesis State-Graph Executor — Test Harness
// Tests GenesisCompileAndRun across verify-pass, overflow, div0, INT64_MIN/-1,
// failed-assertion, and empty-prompt cases. All diagnostics to stderr + fflush.

#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef uint64_t (__fastcall *fn_genesis_compile_and_run)(
    const char* prompt, uint64_t prompt_len, char* out_buf, uint64_t max_len);

#define TRACE(msg) do { fprintf(stderr, "[TRACE] %s\n", msg); fflush(stderr); } while(0)
#define CHECK(cond, failcode) do { if (!(cond)) { fprintf(stderr, "[FAIL] %s at line %d (GLE=%lu)\n", #cond, __LINE__, GetLastError()); fflush(stderr); return failcode; } } while(0)

int run_case(fn_genesis_compile_and_run run, const char* name, const char* prompt,
             const char* expected_out, int expect_fail) {
    char out[64] = {0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
                  0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA};
    TRACE(name);
    uint64_t n = run(prompt, prompt ? (uint64_t)strlen(prompt) : 0, out, sizeof(out) - 1);
    fprintf(stderr, "[TRACE] %s returned %llu bytes, out='%s'\n",
            name, (unsigned long long)n, out);
    fflush(stderr);

    if (expect_fail) {
        if (n != 0) {
            fprintf(stderr, "[FAIL] %s expected failure but got %llu bytes\n",
                    name, (unsigned long long)n);
            return 1;
        }
        if (out[0] != 0) {
            fprintf(stderr, "[FAIL] %s wrote non-null byte at out[0]=0x%02X\n",
                    name, (unsigned char)out[0]);
            return 1;
        }
        printf("[PASS] %s (correctly suppressed)\n", name);
        return 0;
    } else {
        if (n == 0) {
            fprintf(stderr, "[FAIL] %s expected output but got 0 bytes\n", name);
            return 1;
        }
        if (strcmp(out, expected_out) != 0) {
            fprintf(stderr, "[FAIL] %s expected '%s' got '%s'\n",
                    name, expected_out, out);
            return 1;
        }
        printf("[PASS] %s -> '%s'\n", name, out);
        return 0;
    }
}

int main(void) {
    SetLastError(0);
    TRACE("Loading ramf_proto.dll...");
    HMODULE hDll = LoadLibraryA("ramf_proto.dll");
    if (!hDll) {
        fprintf(stderr, "[FAIL] LoadLibraryA failed: GLE=%lu\n", GetLastError());
        return 10;
    }
    TRACE("DLL loaded successfully.");

    fn_genesis_compile_and_run run =
        (fn_genesis_compile_and_run)GetProcAddress(hDll, "GenesisCompileAndRun");
    if (!run) {
        fprintf(stderr, "[FAIL] GetProcAddress GenesisCompileAndRun failed: GLE=%lu\n", GetLastError());
        return 11;
    }
    TRACE("GenesisCompileAndRun resolved.");

    int fails = 0;

    // Case 1: Verify path — 42 == 42 should emit "42"
    fails += run_case(run, "verify-pass",
        "set r0 21; set r1 2; mul r0 r1; set r2 42; assert_eq r0 r2; emit r0",
        "42", 0);

    // Case 2: Overflow — INT64_MAX + 1 should suppress output
    fails += run_case(run, "overflow-add",
        "set r0 9223372036854775807; set r1 1; add r0 r1; emit r0",
        NULL, 1);

    // Case 3: Divide by zero should suppress output
    fails += run_case(run, "divide-by-zero",
        "set r0 10; set r1 0; div r0 r1; emit r0",
        NULL, 1);

    // Case 4: INT64_MIN / -1 should suppress output
    fails += run_case(run, "int64-min-div-neg1",
        "set r0 -9223372036854775808; set r1 -1; div r0 r1; emit r0",
        NULL, 1);

    // Case 5: Valid division 100 / 4 = 25 should emit "25"
    fails += run_case(run, "div-ok",
        "set r0 100; set r1 4; div r0 r1; emit r0",
        "25", 0);

    // Case 6: Failed assertion — 5 > 10 is false, suppress output
    fails += run_case(run, "assert-gt-fail",
        "set r0 5; set r1 10; assert_gt r0 r1; emit r0",
        NULL, 1);

    // Case 7: Negative result — set r0 -7; emit r0 → "-7"
    fails += run_case(run, "negative-emit",
        "set r0 -7; emit r0",
        "-7", 0);

    // Case 8: Empty prompt → return 0
    fails += run_case(run, "empty-prompt",
        "", NULL, 1);

    FreeLibrary(hDll);

    printf("\n=== Genesis State-Graph Executor: %s (failures=%d) ===\n",
           fails == 0 ? "ALL PASS" : "FAILED", fails);
    fflush(stdout);
    return fails;
}
