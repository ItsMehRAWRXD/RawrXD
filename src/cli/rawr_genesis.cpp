#include "rawr_genesis.hpp"

#include <windows.h>
#include <cstdint>

namespace {
struct GenesisContext {
    void* p[9];
    std::uint32_t counts[14];
    const wchar_t* paths[5];
    void* out;
    void* err;
    std::uint64_t reserved;
    std::uint64_t creative[15];
};
static_assert(sizeof(GenesisContext) == 0x138, "Genesis context ABI");

extern "C" {
int Genesis_Create(GenesisContext*);
void Genesis_Destroy(GenesisContext*);
int Genesis_Load(GenesisContext*, const wchar_t*);
void* GenesisConvSessionCreate(void*, std::uint64_t);
std::uint64_t GenesisConvSessionDestroy(void*);
int GenesisConvSubmit(void*, const wchar_t*, std::uint32_t);
std::uint64_t GenesisConvResponseRead(void*, void*, std::uint32_t);
}

constexpr std::uint32_t kSessionBytes = 4096;
constexpr std::uint32_t kResponseBytes = 8192;

int Fail(const char* text, int code) {
    HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
    DWORD written = 0;
    WriteFile(h, text, static_cast<DWORD>(lstrlenA(text)), &written, nullptr);
    WriteFile(h, "\n", 1, &written, nullptr);
    return code;
}
}

int RunGenesisCommand(const wchar_t* prompt) {
    if (!prompt || !*prompt) return Fail("GENESIS_PROMPT_FAILURE", 2);

    GenesisContext context{};
    context.out = GetStdHandle(STD_OUTPUT_HANDLE);
    context.err = GetStdHandle(STD_ERROR_HANDLE);
    if (Genesis_Create(&context) != 0) return Fail("GENESIS_CREATE_FAILURE", 3);

    int result = 0;
    wchar_t state[MAX_PATH]{};
    DWORD n = GetCurrentDirectoryW(MAX_PATH, state);
    if (!n || n >= MAX_PATH) result = Fail("GENESIS_WORKSPACE_FAILURE", 4);
    else {
        lstrcatW(state, L"\\.rawr\\genesis_b19.ramf");
        if (Genesis_Load(&context, state) != 0)
            result = Fail("GENESIS_LOAD_FAILURE", 5);
    }

    unsigned char session[kSessionBytes]{};
    void* s = nullptr;
    if (!result) {
        s = GenesisConvSessionCreate(session, kSessionBytes);
        if (!s) result = Fail("GENESIS_SESSION_CREATE_FAILURE", 6);
        else *reinterpret_cast<void**>(static_cast<unsigned char*>(s) + 0x48) = &context;
    }

    unsigned char response[kResponseBytes]{};
    if (!result && GenesisConvSubmit(s, prompt, lstrlenW(prompt)) != 0)
        result = Fail("GENESIS_SUBMIT_FAILURE", 7);
    if (!result) {
        auto length = GenesisConvResponseRead(s, response, kResponseBytes - 1);
        if (!length) result = Fail("GENESIS_RESPONSE_FAILURE", 8);
        else {
            HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
            DWORD written = 0;
            WriteFile(out, response, static_cast<DWORD>(length), &written, nullptr);
            WriteFile(out, "\n", 1, &written, nullptr);
        }
    }
    if (s && !GenesisConvSessionDestroy(s)) result = result ? result : Fail("GENESIS_SESSION_DESTROY_FAILURE", 9);
    Genesis_Destroy(&context);
    return result;
}
