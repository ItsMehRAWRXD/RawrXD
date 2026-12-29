// ramf_proto ABI smoke test harness (native x64, zero-CRT DLL consumer)
// Build: cl.exe /nologo /O2 /W3 ramf_smoke.c kernel32.lib
// Run:   ramf_smoke.exe  (from directory containing ramf_proto.dll)

#include <windows.h>
#include <stdio.h>
#include <stdint.h>

typedef int (__cdecl *ramf_init_t)(void* model_base, uint64_t model_size, void* out_header);
typedef int (__cdecl *ramf_forward_t)(void* ctx, int* tokens, int n_tokens, int* out_token, float* out_logits);
typedef int (__cdecl *ramf_token_t)(void* ctx, float* logits, int* out_token);
typedef int (__cdecl *ramf_query_t)(void* ctx, const char* prompt, char* out_buf, int out_capacity);
typedef int (__cdecl *ramf_verify_t)(void* ctx, uint32_t out_hash[4]);
typedef int (__cdecl *ramf_get_api_t)(void* api_struct);
typedef int (__cdecl *ramf_free_t)(void* ctx);

static int failures = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL: %s\n", msg); failures++; } \
    else { printf("ok:   %s\n", msg); } \
} while (0)

int main(void)
{
    HMODULE h = LoadLibraryA("ramf_proto.dll");
    CHECK(h != NULL, "LoadLibrary(ramf_proto.dll)");
    if (!h) return 1;

    ramf_init_t       pInit       = (ramf_init_t)       GetProcAddress(h, "ramf_init");
    ramf_forward_t    pForward    = (ramf_forward_t)    GetProcAddress(h, "ramf_forward");
    ramf_token_t      pToken      = (ramf_token_t)      GetProcAddress(h, "ramf_token");
    ramf_query_t      pQuery      = (ramf_query_t)      GetProcAddress(h, "ramf_query");
    ramf_verify_t     pVerify     = (ramf_verify_t)     GetProcAddress(h, "ramf_verify");
    ramf_get_api_t    pGetApi     = (ramf_get_api_t)    GetProcAddress(h, "ramf_get_api");
    ramf_free_t       pFree       = (ramf_free_t)       GetProcAddress(h, "ramf_free");

    CHECK(pInit != NULL,       "GetProcAddress(ramf_init)");
    CHECK(pForward != NULL,    "GetProcAddress(ramf_forward)");
    CHECK(pToken != NULL,      "GetProcAddress(ramf_token)");
    CHECK(pQuery != NULL,      "GetProcAddress(ramf_query)");
    CHECK(pVerify != NULL,     "GetProcAddress(ramf_verify)");
    CHECK(pGetApi != NULL,     "GetProcAddress(ramf_get_api)");
    CHECK(pFree != NULL,       "GetProcAddress(ramf_free)");

    if (!pInit || !pForward || !pToken || !pQuery || !pVerify || !pGetApi || !pFree) {
        FreeLibrary(h);
        return 1;
    }

    // ramf_init with genuine supported input
    uint8_t header[128] = {0};
    const uint8_t model[64] = {0};
    int rc = pInit((void*)model, 64, header);
    CHECK(rc == 0, "ramf_init returns 0 (success)");
    // header[0..3] == RAMF_VERSION == 1
    uint32_t version = *(uint32_t*)(header + 0);
    CHECK(version == 1, "ramf_init header.version == 1");
    uint32_t vocab = *(uint32_t*)(header + 4);
    CHECK(vocab == 16, "ramf_init header.vocab_size == 16");
    uint32_t dim = *(uint32_t*)(header + 12);
    CHECK(dim == 4, "ramf_init header.dim == 4");

    // ramf_get_api: validate ABI descriptor function-pointer table
    uint8_t api[128] = {0};
    rc = pGetApi(api);
    CHECK(rc == 0, "ramf_get_api returns 0 (success)");
    void* fp_init  = *(void**)(api + 64);
    void* fp_fwd   = *(void**)(api + 72);
    void* fp_tok   = *(void**)(api + 80);
    void* fp_qry   = *(void**)(api + 88);
    void* fp_ver   = *(void**)(api + 96);
    void* fp_free  = *(void**)(api + 104);
    CHECK(fp_init != NULL, "api.init pointer non-null");
    CHECK(fp_fwd  != NULL, "api.forward pointer non-null");
    CHECK(fp_tok  != NULL, "api.token pointer non-null");
    CHECK(fp_qry  != NULL, "api.query pointer non-null");
    CHECK(fp_ver  != NULL, "api.verify pointer non-null");
    CHECK(fp_free != NULL, "api.free pointer non-null");

    // ramf_forward against real initialized state
    // ctx must be non-null (a state arena). Use a scratch buffer as ctx.
    uint8_t ctx[67648] = {0};   // STATE_ARENA_SIZE
    int tokens[8] = {1, 2, 3, 4, 5};
    int out_token = -1;
    float logits[4] = {0};
    // 5th arg (out_logits) passed on stack per Windows x64 ABI
    rc = pForward(ctx, tokens, 5, &out_token, logits);
    CHECK(rc == 0, "ramf_forward returns 0 (success)");
    CHECK(out_token >= 0 && out_token < 16, "ramf_forward out_token in [0,15)");
    // logits should be materialized (non-trivial)
    int nonzero_logits = 0;
    for (int i = 0; i < 4; i++) if (logits[i] != 0.0f) nonzero_logits++;
    CHECK(nonzero_logits > 0, "ramf_forward produced non-zero logits");

    // ramf_token on the produced logits
    int out_token2 = -1;
    rc = pToken(ctx, logits, &out_token2);
    CHECK(rc == 0, "ramf_token returns 0 (success)");
    CHECK(out_token2 == out_token, "ramf_token argmax matches ramf_forward");

    // ramf_query against a known record
    char qbuf[256] = {0};
    int qlen = pQuery(ctx, "hello", qbuf, sizeof(qbuf));
    CHECK(qlen > 0, "ramf_query returns bytes-written > 0");
    CHECK(qbuf[qlen-1] == 0, "ramf_query null-terminates output");

    // ramf_verify against valid state
    uint32_t hash[4] = {0};
    rc = pVerify(ctx, hash);
    CHECK(rc == 0, "ramf_verify returns 0 (success)");
    CHECK(hash[0] == 0xDEADBEEF && hash[1] == 0xC0DE0001 &&
          hash[2] == 0xCAFEBABE && hash[3] == 0x12345678, "ramf_verify returns known magic hash");

    // ramf_free lifecycle
    rc = pFree(ctx);
    CHECK(rc == 0, "ramf_free returns 0 (success)");

    // Failure handling: null ctx
    rc = pInit(NULL, 64, header);
    CHECK(rc == -1, "ramf_init(NULL) returns -1");

    FreeLibrary(h);
    printf("\n%s (failures=%d)\n", failures == 0 ? "ALL SMOKE TESTS PASSED" : "SMOKE TESTS FAILED", failures);
    return failures == 0 ? 0 : 1;
}
