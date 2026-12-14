// RAMF Loader / Test Harness — Diagnostic Build
// Loads ramf_proto.dll, resolves the native inference API, runs forward pass.
// All diagnostics go to stderr (unbuffered) with fflush to capture crash point.

#include <stdio.h>
#include <windows.h>
#include <stdint.h>
#include <string.h>

typedef int64_t ramf_token_t;

#pragma pack(push, 1)
typedef struct {
    int32_t version;
    int32_t vocab_size;
    int32_t ctx_len;
    int32_t dim;
    int32_t n_layers;
    int32_t n_heads;
    int32_t n_kv_heads;
    int32_t quant_type;
    int64_t knowledge_bytes;
    int64_t reap_metadata_bytes;
    uint32_t verify_hash[4];
} ramf_header_t;
#pragma pack(pop)

typedef int32_t (*ramf_init_fn)(const void* model_base, size_t model_size, ramf_header_t* out_header);
typedef int32_t (*ramf_forward_fn)(void* ctx, const ramf_token_t* tokens, int32_t n_tokens,
                                   ramf_token_t* out_token, float* out_logits);
typedef int32_t (*ramf_token_fn)(void* ctx, float* logits, ramf_token_t* out_token);
typedef int32_t (*ramf_query_fn)(void* ctx, const char* prompt, char* out, int32_t out_cap);
typedef int32_t (*ramf_verify_fn)(void* ctx, uint32_t* out_hash);
typedef void    (*ramf_free_fn)(void* ctx);
typedef int32_t (*ramf_learn_fn)(const char* text, int32_t len);

typedef struct {
    int32_t         version;
    int32_t         vocab_size;
    int32_t         ctx_len;
    int32_t         dim;
    int32_t         n_layers;
    int32_t         n_heads;
    int32_t         n_kv_heads;
    int32_t         quant_type;
    int64_t         knowledge_bytes;
    int64_t         reap_metadata_bytes;
    uint32_t        verify_hash[4];
    ramf_init_fn    init;
    ramf_forward_fn forward;
    ramf_token_fn   token;
    ramf_query_fn   query;
    ramf_verify_fn  verify;
    ramf_free_fn    free;
} ramf_api_t;

typedef int32_t (WINAPI *ramf_get_api_fn)(ramf_api_t* api);

#define TRACE(msg) do { fprintf(stderr, "[TRACE] %s (GLE=%lu)\n", msg, GetLastError()); fflush(stderr); } while(0)
#define CHECK(cond, failcode) do { if (!(cond)) { fprintf(stderr, "[FAIL] %s at line %d (GLE=%lu)\n", #cond, __LINE__, GetLastError()); fflush(stderr); return failcode; } } while(0)

int main(void) {
    SetLastError(0);
    TRACE("Starting RAMF diagnostic harness");

    HMODULE hMod = LoadLibraryW(L"F:\\rawrxd\\ramf_proto.dll");
    CHECK(hMod != NULL, 10);
    TRACE("LoadLibraryA succeeded");

    ramf_query_fn early_query = (ramf_query_fn)GetProcAddress(hMod, "ramf_query");
    CHECK(early_query != NULL, 101);
    char early_out[128] = {0};
    int32_t early_rc = early_query(NULL, "hello RAMF", early_out, 128);
    fprintf(stderr, "[EARLY] rc=%d bytes:", early_rc);
    for (size_t i = 0; i < sizeof(early_out); ++i) {
        fprintf(stderr, " %02X", (unsigned char)early_out[i]);
        if (early_out[i] == 0) break;
    }
    fprintf(stderr, "\n");

    ramf_get_api_fn get_api = (ramf_get_api_fn)GetProcAddress(hMod, "ramf_get_api");
    CHECK(get_api != NULL, 11);
    TRACE("GetProcAddress ramf_get_api succeeded");

    ramf_api_t api = {0};
    int32_t rc = get_api(&api);
    CHECK(rc == 0, 12);
    ramf_learn_fn learn = (ramf_learn_fn)GetProcAddress(hMod, "ramf_learn");
    CHECK(learn != NULL, 121);
    typedef int32_t (*ramf_path_fn)(const char*);
    ramf_path_fn save = (ramf_path_fn)GetProcAddress(hMod, "ramf_save");
    ramf_path_fn load = (ramf_path_fn)GetProcAddress(hMod, "ramf_load");
    CHECK(save != NULL && load != NULL, 123);
    const char learned[] = "dax mineral";
    CHECK(learn(learned, (int32_t)strlen(learned)) == 2, 122);
    const char state_path[] = "F:\\rawrxd\\ramf_build\\genesis_state.ramf";
    CHECK(save(state_path) == 1, 124);
    FILE* corrupted = fopen(state_path, "r+b");
    CHECK(corrupted != NULL, 125);
    CHECK(fseek(corrupted, 24 + 100, SEEK_SET) == 0, 126);
    int saved_byte = fgetc(corrupted);
    CHECK(saved_byte != EOF, 127);
    CHECK(fseek(corrupted, -1, SEEK_CUR) == 0, 128);
    fputc(saved_byte ^ 0x5A, corrupted);
    fclose(corrupted);
    CHECK(load(state_path) == 0, 129);
    CHECK(save(state_path) == 1, 130);
    // R09.01: CRC-64/ECMA-182 independent known-answer vectors (ISO 3309)
    typedef uint64_t (*ramf_crc64_fn)(const void* data, int64_t len);
    ramf_crc64_fn crc64 = (ramf_crc64_fn)GetProcAddress(hMod, "ramf_crc64");
    CHECK(crc64 != NULL, 131);
    CHECK(crc64("", 0) == 0x0000000000000000ULL, 132);
    CHECK(crc64("123456789", 9) == 0x6C40DF5F0B497347ULL, 133);
    CHECK(crc64("Genesis", 7) == 0xB45FA9B61935C828ULL, 134);
    TRACE("ramf_get_api returned 0");

    fprintf(stderr, "[INFO] version=%d vocab=%d dim=%d quant=%d knowledge_bytes=%lld reap_bytes=%lld\n",
            api.version, api.vocab_size, api.dim, api.quant_type,
            (long long)api.knowledge_bytes, (long long)api.reap_metadata_bytes);
    fprintf(stderr, "[INFO] verify_hash=%08X %08X %08X %08X\n",
            api.verify_hash[0], api.verify_hash[1],
            api.verify_hash[2], api.verify_hash[3]);
    fflush(stderr);

    // ramf_init
    TRACE("Calling ramf_init(hMod, 0, &api)");
    rc = api.init(hMod, 0, (ramf_header_t*)&api);
    fprintf(stderr, "[TRACE] ramf_init returned %d\n", rc);
    fflush(stderr);
    CHECK(rc == 0, 13);
    TRACE("ramf_init succeeded");

    // ramf_verify
    uint32_t hash[4] = {0, 0, 0, 0};
    TRACE("Calling ramf_verify(NULL, hash)");
    rc = api.verify(NULL, hash);
    fprintf(stderr, "[TRACE] ramf_verify returned %d\n", rc);
    fflush(stderr);
    CHECK(rc == 0, 14);
    TRACE("ramf_verify succeeded");

    // ramf_forward: token 5 -> output
    ramf_token_t tokens[1] = {5};
    ramf_token_t out_token = 0;
    float logits[4] = {0.0f, 0.0f, 0.0f, 0.0f};

    TRACE("Calling ramf_forward(NULL, tokens, 1, &out_token, logits)");
    rc = api.forward(NULL, tokens, 1, &out_token, logits);
    fprintf(stderr, "[TRACE] ramf_forward returned %d, out_token=%d\n", rc, (int)out_token);
    fprintf(stderr, "[INFO] logits=[%.4f %.4f %.4f %.4f]\n",
            logits[0], logits[1], logits[2], logits[3]);
    fflush(stderr);
    CHECK(rc == 0, 15);
    TRACE("ramf_forward succeeded");

    // Differentially verify every prototype token against the published
    // embedding/weight contract, including the 64-bit token ABI.
    static const float embeddings[16][4] = {
        {1,0,0,0},{0,1,0,0},{0,0,1,0},{0,0,0,1},
        {.5f,.5f,0,0},{.5f,0,.5f,0},{.5f,0,0,.5f},
        {0,.5f,.5f,0},{0,.5f,0,.5f},{0,0,.5f,.5f},
        {.25f,.25f,.25f,.25f},{.75f,.25f,.25f,.25f},
        {.25f,.75f,.25f,.25f},{.25f,.25f,.75f,.25f},
        {.25f,.25f,.25f,.75f},{.9f,.1f,.1f,.1f}
    };
    static const float weights[4][4] = {
        {.5f,.1f,0,0},{.1f,.5f,.1f,0},
        {0,.1f,.5f,.1f},{0,0,.1f,.5f}
    };
    static const float bias[4] = {.01f,.01f,.01f,.01f};
    for (int token = 0; token < 16; ++token) {
        ramf_token_t one_token[1] = { token };
        float actual[4] = {0,0,0,0};
        ramf_token_t predicted = -1;
        CHECK(api.forward(NULL, one_token, 1, &predicted, actual) == 0, 150 + token);
        int expected_argmax = 0;
        for (int j = 0; j < 4; ++j) {
            float expected_value = bias[j];
            for (int i = 0; i < 4; ++i) expected_value += embeddings[token][i] * weights[i][j];
            float delta = actual[j] - expected_value;
            CHECK(delta < 0.0001f && delta > -0.0001f, 170 + token);
            if (actual[j] > actual[expected_argmax]) expected_argmax = j;
        }
        if (predicted != expected_argmax) {
            fprintf(stderr, "[FAIL] token=%d predicted=%lld expected=%d logits=[%.6f %.6f %.6f %.6f]\n",
                    token, (long long)predicted, expected_argmax,
                    actual[0], actual[1], actual[2], actual[3]);
            return 190 + token;
        }
    }
    TRACE("ramf_forward 16-token differential parity succeeded");
    ramf_token_t multi_tokens[2] = {0, 5};
    ramf_token_t multi_out = -1;
    float multi_logits[4] = {0, 0, 0, 0};
    CHECK(api.forward(NULL, multi_tokens, 2, &multi_out, multi_logits) == 0, 210);
    CHECK(multi_out == 0, 211);
    CHECK(multi_logits[0] > 0.259f && multi_logits[0] < 0.261f, 212);
    ramf_token_t invalid_token[1] = {16};
    CHECK(api.forward(NULL, invalid_token, 1, &multi_out, multi_logits) == -1, 213);

    // ramf_token: sampling from logits
    ramf_token_t sampled = 0;
    TRACE("Calling ramf_token(NULL, logits, &sampled)");
    rc = api.token(NULL, logits, &sampled);
    fprintf(stderr, "[TRACE] ramf_token returned %d, sampled=%d\n", rc, (int)sampled);
    fflush(stderr);
    CHECK(rc == 0, 16);
    TRACE("ramf_token succeeded");

    // ramf_query
    char out[128] = {0};
    const char expected[] = "Genesis knowledge unavailable.";
    ramf_query_fn direct_query = (ramf_query_fn)GetProcAddress(hMod, "ramf_query");
    CHECK(direct_query != NULL, 170);
    char direct_out[128] = {0};
    int32_t direct_rc = direct_query(NULL, "hello RAMF", direct_out, 128);
    fprintf(stderr, "[DIRECT] rc=%d out='%s' first=%02X\n", direct_rc, direct_out, (unsigned char)direct_out[0]);
    TRACE("Calling ramf_query(NULL, \"hello RAMF\", out, 128)");
    rc = api.query(NULL, "hello RAMF", out, 128);
    fprintf(stderr, "[TRACE] ramf_query returned %d, out='%s'\n", rc, out);
    fprintf(stderr, "[HEX]");
    for (size_t i = 0; i < sizeof(expected) - 1; ++i) fprintf(stderr, " %02X", (unsigned char)out[i]);
    fprintf(stderr, "\n");
    fflush(stderr);
    CHECK(rc == (int)sizeof(expected), 17);
    CHECK(memcmp(out, expected, sizeof(expected)) == 0, 18);
    TRACE("ramf_query succeeded");

    char known_out[128] = {0};
    const char known_expected[] = "Genesis knowledge retrieved.";
    rc = api.query(NULL, "Genesis", known_out, 128);
    CHECK(rc == (int)sizeof(known_expected), 19);
    CHECK(memcmp(known_out, known_expected, sizeof(known_expected)) == 0, 20);
    TRACE("Genesis dictionary retrieval succeeded");

    char learned_out[128] = {0};
    const char learned_expected[] = "Genesis knowledge retrieved.";
    rc = api.query(NULL, "dax", learned_out, 128);
    CHECK(rc == (int)sizeof(learned_expected), 21);
    CHECK(memcmp(learned_out, learned_expected, sizeof(learned_expected)) == 0, 22);
    const char post_save[] = "quux learned";
    CHECK(learn(post_save, (int32_t)strlen(post_save)) == 2, 23);
    CHECK(load(state_path) == 1, 24);
    char restored_out[128] = {0};
    rc = api.query(NULL, "quux", restored_out, 128);
    CHECK(rc == (int)sizeof(expected), 25);
    CHECK(memcmp(restored_out, expected, sizeof(expected)) == 0, 26);

    api.free(NULL);
    TRACE("ramf_free called");

    FreeLibrary(hMod);
    TRACE("FreeLibrary called");

    printf("RAMF prototype end-to-end: PASS\n");
    fflush(stdout);
    return 0;
}
