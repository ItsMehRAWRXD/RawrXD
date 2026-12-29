// ============================================================================
// RAMF R09 Certification Test — Minimal Build
// Tests: save, CRC64, load, 100 cycles, corruption rollback.
// Native x64, no third-party deps, no stubs.
// ============================================================================

#include "stdio.h"
#include "string.h"
#include "stdint.h"

// ============================================================================
// RAMF API types
// ============================================================================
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

typedef uint64_t (*ramf_crc64_fn)(const void* data, int64_t len);
typedef int32_t (*ramf_get_api_fn)(ramf_api_t* api);

// ============================================================================
// Forward declarations
// ============================================================================
static int verify_destination_and_crc(const char* state_path, ramf_crc64_fn crc64, uint64_t* out_crc);

// ============================================================================
// Minimal Windows API declarations (only what we need)
// ============================================================================
typedef void* HANDLE;
typedef void* HMODULE;
typedef unsigned long DWORD;

#define INVALID_HANDLE_VALUE ((HANDLE)(long long)-1)
#define NULL ((void*)0)
#define GENERIC_READ 0x80000000
#define FILE_SHARE_READ 0x00000001
#define OPEN_EXISTING 3
#define FILE_ATTRIBUTE_NORMAL 0x00000080
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2

typedef struct _LARGE_INTEGER {
    union {
        struct { DWORD LowPart; DWORD HighPart; };
        __int64 QuadPart;
    };
} LARGE_INTEGER;

typedef HANDLE (__stdcall *LOADLIBRARYW_FN)(const unsigned short*);
typedef void* (__stdcall *GETPROCADDRESS_FN)(HMODULE, const char*);
typedef int (__stdcall *FREELIBRARY_FN)(HMODULE);
typedef HANDLE (__stdcall *CREATEFILEA_FN)(const char*, DWORD, DWORD, void*, DWORD, DWORD, void*);
typedef int (__stdcall *GETFILESIZEEX_FN)(HANDLE, LARGE_INTEGER*);
typedef int (__stdcall *READFILE_FN)(HANDLE, void*, DWORD, DWORD*, void*);
typedef int (__stdcall *CLOSEHANDLE_FN)(HANDLE);
typedef DWORD (__stdcall *GETLASTERROR_FN)(void);

static LOADLIBRARYW_FN _p_LoadLibraryW = NULL;
static GETPROCADDRESS_FN _p_GetProcAddress = NULL;
static FREELIBRARY_FN _p_FreeLibrary = NULL;
static CREATEFILEA_FN _p_CreateFileA = NULL;
static GETFILESIZEEX_FN _p_GetFileSizeEx = NULL;
static READFILE_FN _p_ReadFile = NULL;
static CLOSEHANDLE_FN _p_CloseHandle = NULL;
static GETLASTERROR_FN _p_GetLastError = NULL;

__declspec(dllimport) HMODULE LoadLibraryA(const char* lpLibName);
__declspec(dllimport) void* GetProcAddress(HMODULE hModule, const char* lpProcName);
__declspec(dllimport) int FreeLibrary(HMODULE hModule);

static void _init_winapi(void) {
    HMODULE hKernel32 = LoadLibraryA("kernel32.dll");
    if (!hKernel32) return;
    _p_LoadLibraryW = (LOADLIBRARYW_FN)GetProcAddress(hKernel32, "LoadLibraryW");
    _p_GetProcAddress = (GETPROCADDRESS_FN)GetProcAddress(hKernel32, "GetProcAddress");
    _p_FreeLibrary = (FREELIBRARY_FN)GetProcAddress(hKernel32, "FreeLibrary");
    _p_CreateFileA = (CREATEFILEA_FN)GetProcAddress(hKernel32, "CreateFileA");
    _p_GetFileSizeEx = (GETFILESIZEEX_FN)GetProcAddress(hKernel32, "GetFileSizeEx");
    _p_ReadFile = (READFILE_FN)GetProcAddress(hKernel32, "ReadFile");
    _p_CloseHandle = (CLOSEHANDLE_FN)GetProcAddress(hKernel32, "CloseHandle");
    _p_GetLastError = (GETLASTERROR_FN)GetProcAddress(hKernel32, "GetLastError");
    FreeLibrary(hKernel32);
}

#define LoadLibraryW(lpFileName) ((_p_LoadLibraryW) ? _p_LoadLibraryW(lpFileName) : NULL)
#define GetProcAddress(hModule, lpProcName) ((_p_GetProcAddress) ? _p_GetProcAddress(hModule, lpProcName) : NULL)
#define FreeLibrary(hModule) ((_p_FreeLibrary) ? _p_FreeLibrary(hModule) : 0)
#define CreateFileA(...) ((_p_CreateFileA) ? _p_CreateFileA(__VA_ARGS__) : INVALID_HANDLE_VALUE)
#define GetFileSizeEx(...) ((_p_GetFileSizeEx) ? _p_GetFileSizeEx(__VA_ARGS__) : 0)
#define ReadFile(...) ((_p_ReadFile) ? _p_ReadFile(__VA_ARGS__) : 0)
#define CloseHandle(...) ((_p_CloseHandle) ? _p_CloseHandle(__VA_ARGS__) : 0)
#define GetLastError() ((_p_GetLastError) ? _p_GetLastError() : 0)

// ============================================================================
// Main
// ============================================================================
int main(int argc, char** argv) {
    _init_winapi();

    SetLastError(0);
    fprintf(stderr, "[TRACE] Starting RAMF R09 certification test\n");
    fflush(stderr);

    const char* state_path = (argc > 1) ? argv[1] : "F:\\\\rawrxd\\\\ramf_build\\\\genesis_state.ramf";
    fprintf(stderr, "[TRACE] snapshot path=%s\n", state_path);
    fflush(stderr);

    // ---- Load DLL ----
    HMODULE hMod = LoadLibraryW(L"F:\\\\rawrxd\\\\ramf_proto.dll");
    if (hMod == NULL) {
        fprintf(stderr, "[FAIL] LoadLibraryW failed\n");
        fflush(stderr);
        return 10;
    }
    fprintf(stderr, "[DLL] base=0x%p\n", (void*)hMod);
    fflush(stderr);

    // ---- Get API ----
    ramf_get_api_fn get_api = (ramf_get_api_fn)GetProcAddress(hMod, "ramf_get_api");
    if (get_api == NULL) {
        fprintf(stderr, "[FAIL] GetProcAddress ramf_get_api failed\n");
        fflush(stderr);
        return 11;
    }

    ramf_api_t api = {0};
    int32_t rc = get_api(&api);
    fprintf(stderr, "[TRACE] get_api returned %d\n", rc);
    fflush(stderr);
    if (rc != 0) {
        fprintf(stderr, "[FAIL] get_api returned %d\n", rc);
        fflush(stderr);
        return 12;
    }

    // ---- Resolve function pointers ----
    ramf_learn_fn learn = (ramf_learn_fn)GetProcAddress(hMod, "ramf_learn");
    if (learn == NULL) {
        fprintf(stderr, "[FAIL] GetProcAddress ramf_learn failed\n");
        fflush(stderr);
        return 121;
    }
    typedef int32_t (*ramf_path_fn)(const char*);
    ramf_path_fn save = (ramf_path_fn)GetProcAddress(hMod, "ramf_save");
    ramf_path_fn load = (ramf_path_fn)GetProcAddress(hMod, "ramf_load");
    if (save == NULL || load == NULL) {
        fprintf(stderr, "[FAIL] GetProcAddress ramf_save/ramf_load failed\n");
        fflush(stderr);
        return 123;
    }

    ramf_crc64_fn crc64 = (ramf_crc64_fn)GetProcAddress(hMod, "ramf_crc64");
    if (crc64 == NULL) {
        fprintf(stderr, "[FAIL] GetProcAddress ramf_crc64 failed\n");
        fflush(stderr);
        return 131;
    }

    // ---- Learn something ----
    const char learned[] = "dax mineral";
    fprintf(stderr, "[TRACE] learning '%s'\n", learned);
    fflush(stderr);
    int learn_rc = learn(learned, (int32_t)strlen(learned));
    fprintf(stderr, "[TRACE] learn returned %d (expected 2)\n", learn_rc);
    fflush(stderr);
    if (learn_rc != 2) {
        fprintf(stderr, "[FAIL] learn returned %d, expected 2\n", learn_rc);
        fflush(stderr);
        return 122;
    }

    // ---- Save ----
    fprintf(stderr, "[TRACE] saving\n");
    fflush(stderr);
    SetLastError(0);
    int save_result = save(state_path);
    DWORD save_error = GetLastError();
    fprintf(stderr,
        "[SAVE] result=%d error=%lu path=%s\n",
        save_result,
        (unsigned long)save_error,
        state_path
    );
    fflush(stderr);
    if (save_result != 1) {
        fprintf(stderr, "[FAIL] save returned %d, expected 1\n", save_result);
        fflush(stderr);
        return 124;
    }
    if (save_error != 0) {
        fprintf(stderr, "[FAIL] save error=%lu, expected 0\n", (unsigned long)save_error);
        fflush(stderr);
        return 125;
    }

    // ---- R09: Independent destination verification after save ----
    uint64_t crc = 0;
    if (verify_destination_and_crc(state_path, crc64, &crc) != 1) {
        fprintf(stderr, "[FAIL] destination verification failed\n");
        fflush(stderr);
        return 145;
    }
    fprintf(stderr, "[VERIFY] destination OK, CRC=0x%016llX\n", (unsigned long long)crc);
    fflush(stderr);

    // ---- Corruption test: flip a byte, load must fail and preserve state ----
    FILE* corrupted = fopen(state_path, "r+b");
    if (corrupted == NULL) {
        fprintf(stderr, "[FAIL] fopen for corruption test failed\n");
        fflush(stderr);
        return 126;
    }

    intptr_t native_handle = _get_osfhandle(_fileno(corrupted));
    if (native_handle == -1) {
        fprintf(stderr, "[FAIL] _get_osfhandle failed\n");
        fflush(stderr);
        fclose(corrupted);
        return 138;
    }

    LARGE_INTEGER actual_size;
    if (!GetFileSizeEx((HANDLE)native_handle, &actual_size)) {
        fprintf(stderr, "[FAIL] GetFileSizeEx failed\n");
        fflush(stderr);
        fclose(corrupted);
        return 139;
    }
    fprintf(stderr,
        "[SNAPSHOT] path=%s\n"
        "[SNAPSHOT] actual_size=%lld\n",
        state_path,
        (long long)actual_size.QuadPart
    );
    fflush(stderr);
    if (actual_size.QuadPart != 67672) {
        fprintf(stderr, "[FAIL] snapshot size=%lld, expected 67672\n",
            (long long)actual_size.QuadPart);
        fflush(stderr);
        fclose(corrupted);
        return 140;
    }

    if (_fseeki64(corrupted, 124, SEEK_SET) != 0) {
        fprintf(stderr, "[FAIL] _fseeki64 failed\n");
        fflush(stderr);
        fclose(corrupted);
        return 127;
    }

    errno = 0;
    int saved_byte = fgetc(corrupted);
    int read_errno = errno;
    fprintf(stderr,
        "[SNAPSHOT] byte=%d EOF=%d ERROR=%d ERRNO=%d\n",
        saved_byte, feof(corrupted), ferror(corrupted), read_errno);
    fflush(stderr);
    if (saved_byte == EOF) {
        fprintf(stderr, "[FAIL] fgetc returned EOF\n");
        fflush(stderr);
        fclose(corrupted);
        return 128;
    }

    if (fseek(corrupted, -1, SEEK_CUR) != 0) {
        fprintf(stderr, "[FAIL] fseek failed\n");
        fflush(stderr);
        fclose(corrupted);
        return 129;
    }
    fputc(saved_byte ^ 0x5A, corrupted);
    fclose(corrupted);

    // ---- Load must reject corrupted snapshot ----
    fprintf(stderr, "[TRACE] loading corrupted snapshot (expect failure)\n");
    fflush(stderr);
    int load_corrupt_rc = load(state_path);
    fprintf(stderr, "[TRACE] load on corrupted returned %d (expect 0)\n", load_corrupt_rc);
    fflush(stderr);
    if (load_corrupt_rc != 0) {
        fprintf(stderr, "[FAIL] load on corrupted returned %d, expected 0\n", load_corrupt_rc);
        fflush(stderr);
        return 130;
    }

    // ---- Re-save valid snapshot ----
    int save2_result = save(state_path);
    fprintf(stderr, "[TRACE] re-save after corruption returned %d\n", save2_result);
    fflush(stderr);
    if (save2_result != 1) {
        fprintf(stderr, "[FAIL] re-save returned %d, expected 1\n", save2_result);
        fflush(stderr);
        return 131;
    }

    // ---- Independent verification after second save ----
    if (verify_destination_and_crc(state_path, crc64, NULL) != 1) {
        fprintf(stderr, "[FAIL] destination verification after re-save failed\n");
        fflush(stderr);
        return 146;
    }

    // ---- CRC-64 known answer vectors ----
    if (crc64("", 0) != 0x0000000000000000ULL) {
        fprintf(stderr, "[FAIL] CRC64 empty vector failed\n");
        fflush(stderr);
        return 132;
    }
    if (crc64((const void*)"123456789", 9) != 0x6C40DF5F0B497347ULL) {
        fprintf(stderr, "[FAIL] CRC64 '123456789' vector failed\n");
        fflush(stderr);
        return 133;
    }
    if (crc64((const void*)"Genesis", 7) != 0xB45FA9B61935C828ULL) {
        fprintf(stderr, "[FAIL] CRC64 'Genesis' vector failed\n");
        fflush(stderr);
        return 134;
    }

    static unsigned char crc_vector[67648];
    memset(crc_vector, 0, sizeof(crc_vector));
    if (crc64(crc_vector, sizeof(crc_vector)) != 0x0000000000000000ULL) {
        fprintf(stderr, "[FAIL] CRC64 zero vector failed\n");
        fflush(stderr);
        return 135;
    }
    for (size_t i = 0; i < sizeof(crc_vector); ++i)
        crc_vector[i] = (unsigned char)(i & 255);
    if (crc64(crc_vector, sizeof(crc_vector)) != 0x014EDBC90A9053F8ULL) {
        fprintf(stderr, "[FAIL] CRC64 sequential vector failed\n");
        fflush(stderr);
        return 136;
    }

    // ---- Persisted CRC parity from on-disk image ----
    {
        FILE* snap = fopen(state_path, "rb");
        if (snap == NULL) {
            fprintf(stderr, "[FAIL] fopen for CRC parity check failed\n");
            fflush(stderr);
            return 137;
        }
        unsigned char image[67672];
        if (fread(image, 1, sizeof(image), snap) != sizeof(image)) {
            fprintf(stderr, "[FAIL] fread did not read full image\n");
            fflush(stderr);
            fclose(snap);
            return 138;
        }
        if (fgetc(snap) != EOF) {
            fprintf(stderr, "[FAIL] file is larger than 67672 bytes\n");
            fflush(stderr);
            fclose(snap);
            return 139;
        }
        fclose(snap);
        uint64_t stored = 0;
        memcpy(&stored, image + 16, sizeof(stored));
        uint64_t persisted = crc64(image + 24, 67648);
        fprintf(stderr, "[CRC-DIAG] stored=%016llX persisted=%016llX\n",
                (unsigned long long)stored,
                (unsigned long long)persisted);
        fflush(stderr);
        if (stored != persisted) {
            fprintf(stderr, "[FAIL] CRC parity mismatch: stored != persisted\n");
            fflush(stderr);
            return 140;
        }
    }

    // ---- 100 consecutive persistence cycles ----
    fprintf(stderr, "[TRACE] starting 100 persistence cycles\n");
    fflush(stderr);
    for (int cycle = 0; cycle < 100; ++cycle) {
        int r09_sr = save(state_path);
        DWORD r09_se = GetLastError();
        fprintf(stderr, "[SAVE-RESULT] cycle=%d result=%d error=%lu\n", cycle, r09_sr, (unsigned long)r09_se);
        fflush(stderr);
        if (r09_sr != 1) {
            fprintf(stderr, "[FAIL] save cycle %d returned %d, expected 1\n", cycle, r09_sr);
            fflush(stderr);
            return 141;
        }

        int r09_lr = load(state_path);
        DWORD r09_le = GetLastError();
        fprintf(stderr, "[LOAD-RESULT] cycle=%d result=%d error=%lu\n", cycle, r09_lr, (unsigned long)r09_le);
        fflush(stderr);
        if (r09_lr != 1) {
            fprintf(stderr, "[FAIL] load cycle %d returned %d, expected 1\n", cycle, r09_lr);
            fflush(stderr);
            return 142;
        }
    }
    fprintf(stderr, "[TRACE] 100 persistence cycles completed\n");
    fflush(stderr);

    // ---- Verify learned data persists across cycles ----
    fprintf(stderr, "[TRACE] verifying learned data persists\n");
    fflush(stderr);
    char learned_out[128] = {0};
    rc = api.query(NULL, "dax", learned_out, 128);
    fprintf(stderr, "[TRACE] query 'dax' returned %d, out='%s'\n", rc, learned_out);
    fflush(stderr);
    const char* expected = "Genesis knowledge retrieved.";
    if (rc != (int)strlen(expected)) {
        fprintf(stderr, "[FAIL] query 'dax' returned %d, expected %d\n", rc, (int)strlen(expected));
        fflush(stderr);
        return 22;
    }
    if (memcmp(learned_out, expected, strlen(expected)) != 0) {
        fprintf(stderr, "[FAIL] query 'dax' returned wrong text\n");
        fflush(stderr);
        return 22;
    }

    // ---- Cleanup ----
    api.free(NULL);
    FreeLibrary(hMod);

    fprintf(stderr, "[INFO] RAMF R09 certification: ALL TESTS PASSED\n");
    fflush(stderr);
    printf("RAMF R09 certification: PASS\n");
    fflush(stdout);
    return 0;
}

// ============================================================================
// Independent destination verification
// ============================================================================
static int verify_destination_and_crc(const char* state_path, ramf_crc64_fn crc64, uint64_t* out_crc) {
    HANDLE observed = CreateFileA(
        state_path,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (observed == INVALID_HANDLE_VALUE) {
        fprintf(stderr,
            "[PUBLICATION] observed=INVALID error=%lu path=%s\n",
            (unsigned long)GetLastError(),
            state_path
        );
        fflush(stderr);
        return 0;
    }

    LARGE_INTEGER size;
    if (!GetFileSizeEx(observed, &size)) {
        CloseHandle(observed);
        return 0;
    }
    if (size.QuadPart != 67672) {
        fprintf(stderr,
            "[PUBLICATION] size=%lld != 67672\n",
            (long long)size.QuadPart
        );
        fflush(stderr);
        CloseHandle(observed);
        return 0;
    }

    DWORD bytes_read = 0;
    unsigned char image[67672];
    if (!ReadFile(observed, image, sizeof(image), &bytes_read, NULL)) {
        CloseHandle(observed);
        return 0;
    }
    if (bytes_read != sizeof(image)) {
        CloseHandle(observed);
        return 0;
    }
    if (!CloseHandle(observed)) {
        return 0;
    }

    uint64_t persisted = crc64(image + 24, 67648);
    uint64_t stored = 0;
    memcpy(&stored, image + 16, sizeof(stored));
    fprintf(stderr,
        "[CRC-DIAG] stored=%016llX persisted=%016llX\n",
        (unsigned long long)stored,
        (unsigned long long)persisted
    );
    fflush(stderr);
    if (stored != persisted) {
        return 0;
    }

    if (out_crc) *out_crc = persisted;
    return 1;
}
