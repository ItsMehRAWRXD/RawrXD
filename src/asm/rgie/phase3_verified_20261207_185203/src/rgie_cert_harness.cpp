// REAP RGIE Core Certification Harness
// Tests rgie_core.obj exported functions
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

extern "C" {
    uint64_t RgieCore_Size(void);
    int      RgieCore_Init(void* state, uint64_t seed);
    int64_t  RgieCore_Intern(void* state, const char* token, uint64_t len);
    int64_t  RgieCore_Learn(void* state, const char* text, uint64_t len);
    uint64_t RgieCore_EspScore(void* state, uint32_t a, uint32_t b);
    int64_t  RgieCore_Aim(void* state, uint32_t* ctx_ids, uint32_t count, uint64_t* out_scores);
    uint64_t RgieCore_Generate(void* state, uint32_t* seed_ids, uint32_t seed_count, uint32_t* out_ids, uint32_t max_len);
    int      RgieCore_Arithmetic(void* state, int op, int64_t a, int64_t b, int64_t* out_result);
    int      RgieCore_Ping(void* state, uint32_t latency_ms);
    int      RgieCore_SetTscPerMs(void* state, uint64_t ticks_per_ms);
    int64_t  RgieCore_Plan(void* state, uint32_t* goal_ids, uint32_t goal_count, uint32_t* out_plan);
    int      RgieCore_Verify(void* state, uint32_t* plan_ids, uint32_t count);
    int      RgieCore_Tick(void* state);
    int      RgieCore_Execute(void* state, int32_t max_steps);
    int64_t  RgieCore_LastError(void* state);
}

int main() {
    int failures = 0;

    // 1. GenesisSize
    uint64_t state_size = RgieCore_Size();
    printf("[TEST] GenesisSize = %llu bytes\n", (unsigned long long)state_size);
    fflush(stdout);
    if (state_size == 0) { printf("  FAIL: Size is 0\n"); failures++; }

    // 2. GenesisInit - returns RGIE_OK = 0 on success
    std::vector<uint8_t> state(state_size, 0);
    int init_rc = RgieCore_Init(state.data(), 0x12345678);
    printf("[TEST] GenesisInit rc=%d (expect 0 = RGIE_OK)\n", init_rc);
    fflush(stdout);
    if (init_rc != 0) { printf("  FAIL: Init returned %d\n", init_rc); failures++; }

    // 3. GenesisIntern - deduplicate words
    int64_t id_a = RgieCore_Intern(state.data(), "alpha", 5);
    int64_t id_a2 = RgieCore_Intern(state.data(), "alpha", 5);
    int64_t id_b = RgieCore_Intern(state.data(), "beta", 4);
    printf("[TEST] GenesisIntern: alpha=%lld beta=%lld alpha_again=%lld (dedup expected)\n",
           (long long)id_a, (long long)id_b, (long long)id_a2);
    fflush(stdout);
    if (id_a != id_a2) { printf("  FAIL: Intern dedup failed\n"); failures++; }
    if (id_a == id_b) { printf("  FAIL: Intern collision\n"); failures++; }

    // 4. GenesisLearn - tokenize and learn transitions
    const char* text = "alpha beta alpha gamma alpha beta";
    int64_t learned = RgieCore_Learn(state.data(), text, strlen(text));
    printf("[TEST] GenesisLearn learned %lld tokens from \"%s\"\n", (long long)learned, text);
    fflush(stdout);
    if (learned <= 0) { printf("  FAIL: Learn returned %lld\n", (long long)learned); failures++; }

    // 5. GenesisArithmetic - ADD: 40 + 2 = 42
    int64_t arith_result[2] = {0, 0}; /* out128: RgieCore_Arithmetic writes 16 bytes */
    int arith_rc = RgieCore_Arithmetic(state.data(), 0, 40, 2, arith_result);
    printf("[TEST] GenesisArithmetic ADD 40+2: rc=%d result=%lld\n", arith_rc, (long long)arith_result[0]);
    fflush(stdout);
    if (arith_rc != 0) { printf("  FAIL: ADD returned %d\n", arith_rc); failures++; }
    if (arith_result[0] != 42) { printf("  FAIL: ADD result %lld != 42\n", (long long)arith_result[0]); failures++; }

    // 6. GenesisArithmetic - DIV by zero should return ERR_DIVZERO = 3
    int64_t div_result[2] = {0, 0};
    int div_rc = RgieCore_Arithmetic(state.data(), 3, 1, 0, div_result); // DIV by zero
    printf("[TEST] GenesisArithmetic DIV by zero: rc=%d (expect 3)\n", div_rc);
    fflush(stdout);
    if (div_rc != 3) { printf("  FAIL: DIV by zero should return 3\n"); failures++; }

    // 7. GenesisVerify - empty plan should pass
    uint32_t empty_plan[1] = {0};
    int verify_rc = RgieCore_Verify(state.data(), empty_plan, 1);
    printf("[TEST] GenesisVerify empty plan: rc=%d (expect 0)\n", verify_rc);
    fflush(stdout);
    if (verify_rc != 0) { printf("  FAIL: Verify empty plan returned %d\n", verify_rc); failures++; }

    // 8. GenesisExecute - bounded execution
    int exec_rc = RgieCore_Execute(state.data(), 5);
    printf("[TEST] GenesisExecute max_steps=5: rc=%d\n", exec_rc);
    fflush(stdout);

    // 9. GenesisLastError
    int64_t last_err = RgieCore_LastError(state.data());
    printf("[TEST] GenesisLastError: %lld\n", (long long)last_err);
    fflush(stdout);

    printf("\n=== RESULT: %d failures ===\n", failures);
    fflush(stdout);
    return failures;
}