// RAMF Loader / Test Harness — Diagnostic Build (R09)
// Loads ramf_proto.dll, resolves the native inference API, runs forward pass.
// All diagnostics go to stderr (unbuffered) with fflush to capture crash point.
//
// Usage:
//   ramf_test_native.exe <snapshot_path>
//     Runs a single save/load/verification cycle against <snapshot_path>.
//     Returns 0 on full success, non-zero failure code otherwise.
//
// R09 acceptance: independent destination verification after every save,
// CRC64 parity, exact length (67672 bytes), no dummy destination creation.

/* Missing Windows types expected from windows.h — provided here for
 * minimal BuildTools compilation without windows.h dependency. */
typedef unsigned __int64 DWORD64;
typedef struct _EXCEPTION_RECORD* PEXCEPTION_RECORD;
typedef struct _EXCEPTION_POINTERS* PEXCEPTION_POINTERS;
typedef OVERLAPPED* LPOVERLAPPED;
typedef MEMORY_BASIC_INFORMATION* PMEMORY_BASIC_INFORMATION;

#define CALLBACK __stdcall
#define MAX_PATH 260
#define ERROR_SUCCESS 0
#define EOF (-1)
#define NULL ((void*)0)

typedef __int64 LONGLONG;
typedef unsigned long long SIZE_T;
typedef SIZE_T size_t;
typedef long long intptr_t;
typedef unsigned long long uintptr_t;

// Minimal stdio declarations (shim provides implementations at link time)
typedef struct __CRT_FILE {
    void* h;
    __int64 pos;
    int eof;
    int err;
} FILE;
FILE* fopen(const char* filename, const char* mode);
int fclose(FILE* stream);
size_t fread(void* ptr, size_t size, size_t nmemb, FILE* stream);
size_t fwrite(const void* ptr, size_t size, size_t nmemb, FILE* stream);
int fseek(FILE* stream, long offset, int origin);
__int64 _fseeki64(FILE* stream, __int64 offset, int origin);
__int64 _ftelli64(FILE* stream);
int _fileno(FILE* stream);
intptr_t _get_osfhandle(int fd);
int feof(FILE* stream);
int ferror(FILE* stream);
int fprintf(FILE* stream, const char* format, ...);
int fflush(FILE* stream);
int snprintf(char* str, size_t size, const char* format, ...);
extern FILE* stdin;
extern FILE* stdout;
extern FILE* stderr;
extern int errno;
typedef void* HANDLE;
typedef void* HMODULE;
typedef unsigned long DWORD;
typedef unsigned long long ULONG_PTR;
typedef unsigned long long ULONGLONG;
typedef unsigned long long UINT_PTR;
typedef unsigned char BYTE;
typedef char CHAR;
typedef const char* LPCSTR;
typedef char* LPSTR;
typedef void* LPVOID;
typedef void* PVOID;
typedef void* LPCVOID;
typedef DWORD* LPDWORD;
typedef unsigned long long DWORD_PTR;
typedef SIZE_T* PSIZE_T;
typedef unsigned short wchar_t;
typedef LONG (__stdcall *PVECTORED_EXCEPTION_HANDLER)(PEXCEPTION_POINTERS);
typedef struct _EXCEPTION_POINTERS* PEXCEPTION_POINTERS;
typedef PEXCEPTION_POINTERS PEXCEPTION_POINTERS_T;

#define INVALID_HANDLE_VALUE ((HANDLE)(long long)-1)
#define NULL ((void*)0)

typedef struct _FILETIME {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
} FILETIME;

typedef struct _LARGE_INTEGER {
    union {
        struct {
            DWORD LowPart;
            DWORD HighPart;
        };
        struct {
            DWORD LowPart;
            DWORD HighPart;
        } u;
        LONGLONG QuadPart;
    };
} LARGE_INTEGER;

typedef struct _MEMORY_BASIC_INFORMATION {
    void* BaseAddress;
    void* AllocationBase;
    DWORD AllocationType;
    DWORD RegionSize;
    DWORD State;
    DWORD Protect;
    DWORD Type;
} MEMORY_BASIC_INFORMATION;

typedef struct _OVERLAPPED {
    ULONG_PTR Internal;
    ULONG_PTR InternalHigh;
    HANDLE hEvent;
    union {
        struct {
            DWORD Offset;
            DWORD OffsetHigh;
        };
        PVOID Pointer;
    };
} OVERLAPPED;

typedef struct _EXCEPTION_RECORD {
    DWORD ExceptionCode;
    DWORD ExceptionFlags;
    PEXCEPTION_RECORD ExceptionRecord;
    DWORD ExceptionAddress;
    DWORD NumberParameters;
    DWORD_PTR ExceptionInformation[15];
} EXCEPTION_RECORD;

typedef struct _EXCEPTION_POINTERS {
    PEXCEPTION_RECORD ExceptionRecord;
    void* ContextRecord;
} EXCEPTION_POINTERS;

typedef struct _CONTEXT {
    DWORD64 P1Home;
    DWORD64 P2Home;
    DWORD64 P3Home;
    DWORD64 P4Home;
    DWORD64 P5Home;
    DWORD64 P6Home;
    DWORD64 ContextFlags;
    DWORD64 MxCs;
    DWORD64 Rsp;
    DWORD64 Rbp;
    DWORD64 R12;
    DWORD64 R13;
    DWORD64 R14;
    DWORD64 R15;
    DWORD64 Rip;
    DWORD64 EFlags;
    DWORD64 Rax;
    DWORD64 Rcx;
    DWORD64 Rdx;
    DWORD64 Rbx;
    DWORD64 Rsi;
    DWORD64 Rdi;
    DWORD64 R8;
    DWORD64 R9;
    DWORD64 R10;
    DWORD64 R11;
} CONTEXT;

#define EXCEPTION_ACCESS_VIOLATION 0xC0000005
#define EXCEPTION_CONTINUE_SEARCH 0
#define EXCEPTION_EXECUTE_HANDLER 1

#define GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS 0x00000004
#define GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT 0x00000008

#define FILE_SHARE_READ 0x00000001
#define FILE_SHARE_WRITE 0x00000002
#define GENERIC_READ 0x80000000
#define GENERIC_WRITE 0x40000000
#define OPEN_EXISTING 3
#define FILE_ATTRIBUTE_NORMAL 0x00000080
#define FILE_BEGIN 0
#define FILE_CURRENT 1
#define FILE_END 2

#define STD_ERROR_HANDLE ((DWORD)(long long)-12)

#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2

typedef int BOOL;

typedef HANDLE (__stdcall *LOADLIBRARYW_FN)(const wchar_t*);
typedef void* (__stdcall *GETPROCADDRESS_FN)(HANDLE, const char*);
typedef int (__stdcall *FREELIBRARY_FN)(HANDLE);

typedef HANDLE (__stdcall *CREATEFILEA_FN)(
    LPCSTR,
    DWORD,
    DWORD,
    LPVOID,
    DWORD,
    DWORD,
    LPVOID);

typedef struct _ARGE_LARGE_INTEGER {
    union {
        struct {
            DWORD LowPart;
            DWORD HighPart;
        };
        struct {
            DWORD LowPart;
            DWORD HighPart;
        } u;
        LONGLONG QuadPart;
    };
} ARGE_LARGE_INTEGER;

typedef ARGE_LARGE_INTEGER* LPARGE_LARGE_INTEGER;

typedef int (__stdcall *GETFILESIZEEX_FN)(HANDLE, LPARGE_LARGE_INTEGER);

typedef int (__stdcall *READFILE_FN)(
    HANDLE,
    LPVOID,
    DWORD,
    LPDWORD,
    LPOVERLAPPED);

typedef int (__stdcall *CLOSEHANDLE_FN)(HANDLE);

typedef int (__stdcall *FLUSHFILEBUFFERS_FN)(HANDLE);

typedef int (__stdcall *WRITEFILE_FN)(
    HANDLE,
    LPCVOID,
    DWORD,
    LPDWORD,
    LPOVERLAPPED);

typedef int (__stdcall *SETFILEPOINTEREX_FN)(
    HANDLE,
    LARGE_INTEGER,
    LPDWORD,
    DWORD);

typedef HANDLE (__stdcall *GETSTDHANDLE_FN)(DWORD);

typedef LONG (__stdcall *PVECTORED_EXCEPTION_HANDLER)(PEXCEPTION_POINTERS);
typedef LONG (__stdcall *ADDVECTORED_EXCEPTION_HANDLER_FN)(DWORD, PVECTORED_EXCEPTION_HANDLER);

typedef int (__stdcall *GETMODULEHANDLEEXA_FN)(
    DWORD,
    LPCSTR,
    HMODULE*);

typedef int (__stdcall *GETMODULEFILENAMEA_FN)(
    HMODULE,
    LPSTR,
    DWORD);

typedef int (__stdcall *VIRTUALQUERY_FN)(
    LPCVOID,
    PMEMORY_BASIC_INFORMATION,
    DWORD);

typedef int (__stdcall *READPROCESSMEMORY_FN)(
    HANDLE,
    LPCVOID,
    LPVOID,
    SIZE_T,
    PSIZE_T);

typedef DWORD (__stdcall *GETLASTERROR_FN)(void);
typedef void (__stdcall *SETLASTERROR_FN)(DWORD);

static LOADLIBRARYW_FN _p_LoadLibraryW = NULL;
static GETPROCADDRESS_FN _p_GetProcAddress = NULL;
static FREELIBRARY_FN _p_FreeLibrary = NULL;
static CREATEFILEA_FN _p_CreateFileA = NULL;
static GETFILESIZEEX_FN _p_GetFileSizeEx = NULL;
static READFILE_FN _p_ReadFile = NULL;
static CLOSEHANDLE_FN _p_CloseHandle = NULL;
static FLUSHFILEBUFFERS_FN _p_FlushFileBuffers = NULL;
static WRITEFILE_FN _p_WriteFile = NULL;
static SETFILEPOINTEREX_FN _p_SetFilePointerEx = NULL;
static GETSTDHANDLE_FN _p_GetStdHandle = NULL;
static ADDVECTORED_EXCEPTION_HANDLER_FN _p_AddVectoredExceptionHandler = NULL;
static GETMODULEHANDLEEXA_FN _p_GetModuleHandleExA = NULL;
static GETMODULEFILENAMEA_FN _p_GetModuleFileNameA = NULL;
static VIRTUALQUERY_FN _p_VirtualQuery = NULL;
static READPROCESSMEMORY_FN _p_ReadProcessMemory = NULL;
static GETLASTERROR_FN _p_GetLastError = NULL;
static SETLASTERROR_FN _p_SetLastError = NULL;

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
    _p_FlushFileBuffers = (FLUSHFILEBUFFERS_FN)GetProcAddress(hKernel32, "FlushFileBuffers");
    _p_WriteFile = (WRITEFILE_FN)GetProcAddress(hKernel32, "WriteFile");
    _p_SetFilePointerEx = (SETFILEPOINTEREX_FN)GetProcAddress(hKernel32, "SetFilePointerEx");
    _p_GetStdHandle = (GETSTDHANDLE_FN)GetProcAddress(hKernel32, "GetStdHandle");
    _p_AddVectoredExceptionHandler = (ADDVECTORED_EXCEPTION_HANDLER_FN)GetProcAddress(hKernel32, "AddVectoredExceptionHandler");
    _p_GetModuleHandleExA = (GETMODULEHANDLEEXA_FN)GetProcAddress(hKernel32, "GetModuleHandleExA");
    _p_GetModuleFileNameA = (GETMODULEFILENAMEA_FN)GetProcAddress(hKernel32, "GetModuleFileNameA");
    _p_VirtualQuery = (VIRTUALQUERY_FN)GetProcAddress(hKernel32, "VirtualQuery");
    _p_ReadProcessMemory = (READPROCESSMEMORY_FN)GetProcAddress(hKernel32, "ReadProcessMemory");
    _p_GetLastError = (GETLASTERROR_FN)GetProcAddress(hKernel32, "GetLastError");
    _p_SetLastError = (SETLASTERROR_FN)GetProcAddress(hKernel32, "SetLastError");
    FreeLibrary(hKernel32);
}

#define LoadLibraryW(lpFileName) ((_p_LoadLibraryW) ? _p_LoadLibraryW(lpFileName) : NULL)
#define GetProcAddress(hModule, lpProcName) ((_p_GetProcAddress) ? _p_GetProcAddress(hModule, lpProcName) : NULL)
#define FreeLibrary(hModule) ((_p_FreeLibrary) ? _p_FreeLibrary(hModule) : 0)
#define CreateFileA(...) ((_p_CreateFileA) ? _p_CreateFileA(__VA_ARGS__) : INVALID_HANDLE_VALUE)
#define GetFileSizeEx(hFile, lpFileSize) ((_p_GetFileSizeEx) ? _p_GetFileSizeEx(hFile, lpFileSize) : 0)
#define ReadFile(...) ((_p_ReadFile) ? _p_ReadFile(__VA_ARGS__) : 0)
#define CloseHandle(hObject) ((_p_CloseHandle) ? _p_CloseHandle(hObject) : 0)
#define FlushFileBuffers(hFile) ((_p_FlushFileBuffers) ? _p_FlushFileBuffers(hFile) : 0)
#define WriteFile(...) ((_p_WriteFile) ? _p_WriteFile(__VA_ARGS__) : 0)
#define SetFilePointerEx(...) ((_p_SetFilePointerEx) ? _p_SetFilePointerEx(__VA_ARGS__) : 0)
#define GetStdHandle(nStdHandle) ((_p_GetStdHandle) ? _p_GetStdHandle(nStdHandle) : INVALID_HANDLE_VALUE)
#define AddVectoredExceptionHandler(...) ((_p_AddVectoredExceptionHandler) ? _p_AddVectoredExceptionHandler(__VA_ARGS__) : 0)
#define GetModuleHandleExA(...) ((_p_GetModuleHandleExA) ? _p_GetModuleHandleExA(__VA_ARGS__) : 0)
#define GetModuleFileNameA(...) ((_p_GetModuleFileNameA) ? _p_GetModuleFileNameA(__VA_ARGS__) : 0)
#define VirtualQuery(...) ((_p_VirtualQuery) ? _p_VirtualQuery(__VA_ARGS__) : 0)
#define ReadProcessMemory(...) ((_p_ReadProcessMemory) ? _p_ReadProcessMemory(__VA_ARGS__) : 0)
#define GetLastError() ((_p_GetLastError) ? _p_GetLastError() : 0)
#define SetLastError(dwLastError) ((_p_SetLastError) ? _p_SetLastError(dwLastError) : (void)0)

/* =========================================================================
 * Native vectored exception capture — captures faulting instruction
 * without WinDbg, without modifying the MASM save path, without
 * heap allocation or dereferencing the invalid address.
 * ========================================================================= */
static HANDLE crash_output;
static uintptr_t ramf_module_base;
static volatile LONG crash_reported;
static PVOID crash_handler;

static void crash_hex(const char* label, uint64_t value) {
    static const char digits[] = "0123456789ABCDEF";
    char buffer[128];
    DWORD n = 0;
    DWORD written = 0;

    while (*label && n < 100)
        buffer[n++] = *label++;

    buffer[n++] = '0';
    buffer[n++] = 'x';

    for (int shift = 60; shift >= 0; shift -= 4)
        buffer[n++] = digits[(value >> shift) & 15];

    buffer[n++] = '\r';
    buffer[n++] = '\n';

    WriteFile(crash_output, buffer, n, &written, NULL);
}

static void r09_dump_fault_instruction(const CONTEXT *ctx);

static LONG CALLBACK ramf_crash_handler(EXCEPTION_POINTERS* ep) {
    EXCEPTION_RECORD* e = ep->ExceptionRecord;
    CONTEXT* c = ep->ContextRecord;

    if (e->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;

    if (InterlockedCompareExchange(&crash_reported, 1, 0) != 0)
        return EXCEPTION_CONTINUE_SEARCH;

    crash_hex("EXCEPTION=", e->ExceptionCode);
    crash_hex("RAMF_BASE=", ramf_module_base);

    crash_hex("RIP=", c->Rip);
    crash_hex("RSP=", c->Rsp);
    crash_hex("RAX=", c->Rax);
    crash_hex("RBX=", c->Rbx);
    crash_hex("RCX=", c->Rcx);
    crash_hex("RDX=", c->Rdx);
    crash_hex("RSI=", c->Rsi);
    crash_hex("RDI=", c->Rdi);
    crash_hex("RBP=", c->Rbp);

    crash_hex("R8=", c->R8);
    crash_hex("R9=", c->R9);
    crash_hex("R10=", c->R10);
    crash_hex("R11=", c->R11);
    crash_hex("R12=", c->R12);
    crash_hex("R13=", c->R13);
    crash_hex("R14=", c->R14);
    crash_hex("R15=", c->R15);

    crash_hex("EFLAGS=", c->EFlags);
    crash_hex("RSP_MOD16=", c->Rsp & 15);

    if (e->NumberParameters >= 2) {
        crash_hex("ACCESS_TYPE=", e->ExceptionInformation[0]);
        crash_hex("FAULT_ADDRESS=", e->ExceptionInformation[1]);
    }

    /* Preserve genuine exception behavior — do not suppress. */
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG r09_exception_filter(EXCEPTION_POINTERS *ep)
{
    const EXCEPTION_RECORD *er = ep->ExceptionRecord;
    const CONTEXT *ctx = ep->ContextRecord;

    fprintf(stderr,
        "[R09] CODE=%08lX ADDRESS=%p\n",
        er->ExceptionCode,
        er->ExceptionAddress);

    if (er->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        er->NumberParameters >= 2)
    {
        fprintf(stderr,
            "[R09] AV_TYPE=%llu FAULT_ADDRESS=%016llX\n",
            (unsigned long long)er->ExceptionInformation[0],
            (unsigned long long)er->ExceptionInformation[1]);
    }

    fprintf(stderr,
        "[R09] RIP=%016llX RSP=%016llX ALIGN=%llu\n"
        "[R09] RAX=%016llX RBX=%016llX\n"
        "[R09] RCX=%016llX RDX=%016llX\n"
        "[R09] R8 =%016llX R9 =%016llX\n"
        "[R09] RSI=%016llX RDI=%016llX\n"
        "[R09] R10=%016llX R11=%016llX\n",
        (unsigned long long)ctx->Rip,
        (unsigned long long)ctx->Rsp,
        (unsigned long long)(ctx->Rsp & 15),
        (unsigned long long)ctx->Rax,
        (unsigned long long)ctx->Rbx,
        (unsigned long long)ctx->Rcx,
        (unsigned long long)ctx->Rdx,
        (unsigned long long)ctx->R8,
        (unsigned long long)ctx->R9,
        (unsigned long long)ctx->Rsi,
        (unsigned long long)ctx->Rdi,
        (unsigned long long)ctx->R10,
        (unsigned long long)ctx->R11);

    r09_dump_fault_instruction(ctx);
    fflush(stderr);
    return EXCEPTION_EXECUTE_HANDLER;
}

static void r09_dump_fault_instruction(const CONTEXT *ctx)
{
    HMODULE module = NULL;
    char path[MAX_PATH] = {0};
    unsigned char bytes[15] = {0};
    SIZE_T count = 0;
    MEMORY_BASIC_INFORMATION mbi = {0};
    const void *rip = (const void *)(ULONG_PTR)ctx->Rip;

    if (GetModuleHandleExA(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        (LPCSTR)rip,
        &module))
    {
        GetModuleFileNameA(module, path, MAX_PATH);
        fprintf(stderr,
            "[R09] FAULT_MODULE=%s\n"
            "[R09] MODULE_RVA=%016llX\n",
            path,
            (unsigned long long)((ULONG_PTR)ctx->Rip - (ULONG_PTR)module));
    }

    if (VirtualQuery(rip, &mbi, sizeof(mbi))) {
        fprintf(stderr,
            "[R09] REGION_BASE=%p REGION_SIZE=%llu REGION_PROTECT=%08lX\n",
            mbi.BaseAddress,
            (unsigned long long)mbi.RegionSize,
            mbi.Protect);
    }

    if (ReadProcessMemory(GetCurrentProcess(), rip, bytes, sizeof(bytes), &count)) {
        fprintf(stderr, "[R09] INSTRUCTION_BYTES=");
        for (SIZE_T i = 0; i < count; ++i)
            fprintf(stderr, "%02X ", bytes[i]);
        fprintf(stderr, "\n");
    } else {
        fprintf(stderr, "[R09] INSTRUCTION_READ_ERROR=%lu\n", GetLastError());
    }
    fflush(stderr);
}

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

typedef int32_t (WINAPI *ramf_get_api_fn)(ramf_api_t* api);

#define TRACE(msg) do { fprintf(stderr, "[TRACE] %s (GLE=%lu)\n", msg, GetLastError()); fflush(stderr); } while(0)
#define CHECK(cond, failcode) do { if (!(cond)) { fprintf(stderr, "[FAIL] %s at line %d (GLE=%lu)\n", #cond, __LINE__, GetLastError()); fflush(stderr); return failcode; } } while(0)

// Independent destination verification: reopen the saved snapshot and
// confirm exact length (67672 bytes) and CRC64 parity against the
// independently computed CRC64 of the embedded payload.
// Returns 1 on success, 0 on failure.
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
    DWORD observed_error =
        observed == INVALID_HANDLE_VALUE
            ? GetLastError()
            : ERROR_SUCCESS;

    fprintf(stderr,
        "[PUBLICATION] observed=%d error=%lu path=%s\n",
        observed != INVALID_HANDLE_VALUE,
        (unsigned long)observed_error,
        state_path
    );
    fflush(stderr);

    if (observed == INVALID_HANDLE_VALUE) {
        return 0;
    }

    LARGE_INTEGER size;
    if (!GetFileSizeEx(observed, &size)) {
        CloseHandle(observed);
        return 0;
    }
    if (size.QuadPart != 67672) {
        CloseHandle(observed);
        return 0;
    }

    // Read the full image for CRC parity check.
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

    // Independently compute CRC64 over the embedded payload.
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

int main(int argc, char** argv) {
    _init_winapi();

    /* crash_output = GetStdHandle(STD_ERROR_HANDLE);
    crash_handler = AddVectoredExceptionHandler(1, ramf_crash_handler);
    CHECK(crash_handler != NULL, 190); */

    SetLastError(0);
    TRACE("Starting RAMF diagnostic harness (R09)");

    const char* state_path = (argc > 1) ? argv[1] : "F:\\rawrxd\\ramf_build\\genesis_state.ramf";
    fprintf(stderr, "[TRACE] snapshot path=%s\n", state_path);
    fflush(stderr);

    HMODULE hMod = LoadLibraryW(L"F:\\rawrxd\\ramf_proto.dll");
    CHECK(hMod != NULL, 10);
    fprintf(stderr, "[DLL] base=0x%p\n", (void*)hMod);
    fflush(stderr);
    TRACE("LoadLibraryW succeeded");

    ramf_get_api_fn get_api = (ramf_get_api_fn)GetProcAddress(hMod, "ramf_get_api");
    CHECK(get_api != NULL, 11);
    TRACE("GetProcAddress ramf_get_api succeeded");

    ramf_api_t api = {0};
    int32_t rc = get_api(&api);
    fprintf(stderr, "[TRACE] get_api returned %d\n", rc);
    fflush(stderr);
    CHECK(rc == 0, 12);
    ramf_learn_fn learn = (ramf_learn_fn)GetProcAddress(hMod, "ramf_learn");
    CHECK(learn != NULL, 121);
    typedef int32_t (*ramf_path_fn)(const char*);
    ramf_path_fn save = (ramf_path_fn)GetProcAddress(hMod, "ramf_save");
    ramf_path_fn load = (ramf_path_fn)GetProcAddress(hMod, "ramf_load");
    CHECK(save != NULL && load != NULL, 123);

    // Resolve ramf_crc64 early so post-save verification can use it.
    ramf_crc64_fn crc64 = (ramf_crc64_fn)GetProcAddress(hMod, "ramf_crc64");
    CHECK(crc64 != NULL, 131);

    const char learned[] = "dax mineral";
    fprintf(stderr, "[TRACE] learning\n"); fflush(stderr);
    int learn_rc = learn(learned, (int32_t)strlen(learned));
    fprintf(stderr, "[TRACE] learn returned %d (expected 2)\n", learn_rc); fflush(stderr);
    CHECK(learn_rc == 2, 122);
    fprintf(stderr, "[TRACE] learned\n"); fflush(stderr);

    fprintf(stderr, "[TRACE] saving\n"); fflush(stderr);
    SetLastError(0);
    int save_result;
    __try {
        save_result = save(state_path);
    } __except (r09_exception_filter(GetExceptionInformation())) {
        fprintf(stderr, "[SAVE] aborted due to exception\n");
        fflush(stderr);
        return 199;
    }
    DWORD save_error = GetLastError();
    fprintf(stderr,
        "[SAVE] result=%d error=%lu path=%s\n",
        save_result,
        (unsigned long)save_error,
        state_path
    );
    fflush(stderr);
    CHECK(save_result == 1, 124);
    fprintf(stderr, "[TRACE] saved\n"); fflush(stderr);

    // R09: Independent destination verification after every successful save.
    uint64_t crc = 0;
    CHECK(verify_destination_and_crc(state_path, crc64, &crc) == 1, 145);

    // Corruption test: open the same file handle, verify size, then flip a byte.
    FILE* corrupted = fopen(state_path, "r+b");
    CHECK(corrupted != NULL, 125);

    intptr_t native_handle = _get_osfhandle(_fileno(corrupted));
    CHECK(native_handle != -1, 138);

    LARGE_INTEGER actual_size;
    CHECK(
        GetFileSizeEx(
            (HANDLE)native_handle,
            &actual_size
        ),
        139
    );

    fprintf(stderr,
        "[SNAPSHOT] path=%s\n"
        "[SNAPSHOT] actual_size=%lld\n",
        state_path,
        (long long)actual_size.QuadPart
    );
    fflush(stderr);
    CHECK(actual_size.QuadPart == 67672, 140);

    CHECK(_fseeki64(corrupted, 124, SEEK_SET) == 0, 126);

    fprintf(stderr,
        "[SNAPSHOT] position=%lld\n",
        (long long)_ftelli64(corrupted)
    );
    fflush(stderr);

    errno = 0;
    int saved_byte = fgetc(corrupted);
    int read_errno = errno;

    fprintf(stderr,
        "[SNAPSHOT] byte=%d EOF=%d ERROR=%d ERRNO=%d\n",
        saved_byte,
        feof(corrupted),
        ferror(corrupted),
        read_errno
    );
    fflush(stderr);
    CHECK(saved_byte != EOF, 127);

    CHECK(fseek(corrupted, -1, SEEK_CUR) == 0, 128);
    fprintf(stderr, "[TRACE] before fputc\n"); fflush(stderr);
    fputc(saved_byte ^ 0x5A, corrupted);
    fprintf(stderr, "[TRACE] after fputc\n"); fflush(stderr);
    fclose(corrupted);
    fprintf(stderr, "[TRACE] after fclose\n"); fflush(stderr);

    // Load must reject the corrupted snapshot and preserve live state.
    fprintf(stderr, "[TRACE] before load\n"); fflush(stderr);
    CHECK(load(state_path) == 0, 129);
    fprintf(stderr, "[TRACE] after load\n"); fflush(stderr);

    // Re-save a valid snapshot; must succeed and republish cleanly.
    int save2_result = save(state_path);
    CHECK(save2_result == 1, 130);

    // Independent verification after the second save as well.
    CHECK(verify_destination_and_crc(state_path, crc64, NULL) == 1, 146);

    // R09.01: CRC-64/ECMA-182 independent known-answer vectors (ISO 3309)
    ramf_crc64_fn crc64_kav = (ramf_crc64_fn)GetProcAddress(hMod, "ramf_crc64");
    CHECK(crc64_kav != NULL, 131);
    CHECK(crc64_kav("", 0) == 0x0000000000000000ULL, 132);
    CHECK(crc64_kav("123456789", 9) == 0x6C40DF5F0B497347ULL, 133);
    CHECK(crc64_kav("Genesis", 7) == 0xB45FA9B61935C828ULL, 134);
    static unsigned char crc_vector[67648];
    memset(crc_vector, 0, sizeof(crc_vector));
    CHECK(crc64_kav(crc_vector, sizeof(crc_vector)) == 0x0000000000000000ULL, 135);
    for (size_t i = 0; i < sizeof(crc_vector); ++i)
        crc_vector[i] = (unsigned char)(i & 255);
    CHECK(crc64_kav(crc_vector, sizeof(crc_vector)) == 0x014EDBC90A9053F8ULL, 136);

    // Persisted CRC parity from the on-disk image.
    {
        FILE* snap = fopen(state_path, "rb");
        CHECK(snap != NULL, 137);
        unsigned char image[67672];
        CHECK(fread(image, 1, sizeof(image), snap) == sizeof(image), 138);
        CHECK(fgetc(snap) == EOF, 139);
        fclose(snap);
        uint64_t stored = 0;
        memcpy(&stored, image + 16, sizeof(stored));
        uint64_t persisted = crc64(image + 24, 67648);
        fprintf(stderr, "[CRC-DIAG] stored=%016llX persisted=%016llX\n",
                (unsigned long long)stored,
                (unsigned long long)persisted);
        CHECK(stored == persisted, 140);
    }

    // Repeated replacement cycles within this process (Campaign B).
    for (int cycle = 0; cycle < 100; ++cycle) {
        int r09_sr = save(state_path);
        DWORD r09_se = GetLastError();
        fprintf(stderr, "[SAVE-RESULT] cycle=%d result=%d error=%lu\n", cycle, r09_sr, (unsigned long)r09_se);
        CHECK(r09_sr == 1, 141);

        int r09_lr = load(state_path);
        DWORD r09_le = GetLastError();
        fprintf(stderr, "[LOAD-RESULT] cycle=%d result=%d error=%lu\n", cycle, r09_lr, (unsigned long)r09_le);
        if (r09_lr != 1) {
            typedef uint64_t (*ramf_load_computed_crc_fn)(void);
            typedef uint64_t (*ramf_load_stored_crc_fn)(void);
            ramf_load_computed_crc_fn crc_comp = (ramf_load_computed_crc_fn)GetProcAddress(hMod, "ramf_load_computed_crc");
            ramf_load_stored_crc_fn crc_stor = (ramf_load_stored_crc_fn)GetProcAddress(hMod, "ramf_load_stored_crc");
            fprintf(stderr, "[CRC-LOAD] computed=%016llX stored=%016llX\n",
                    (unsigned long long)(crc_comp ? crc_comp() : 0),
                    (unsigned long long)(crc_stor ? crc_stor() : 0));
        }
        CHECK(r09_lr == 1, 142);
    }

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
    int load_result = load(state_path);
    CHECK(load_result == 1, 24);
    char restored_out[128] = {0};
    rc = api.query(NULL, "quux", restored_out, 128);
    CHECK(rc == (int)sizeof(expected), 25);
    CHECK(memcmp(restored_out, expected, sizeof(expected)) == 0, 26);

    api.free(NULL);
    TRACE("ramf_free called");

    /* RemoveVectoredExceptionHandler(crash_handler); */

    FreeLibrary(hMod);
    TRACE("FreeLibrary called");

    printf("RAMF prototype end-to-end: PASS\n");
    fflush(stdout);
    return 0;
}
