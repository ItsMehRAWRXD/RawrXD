#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef int32_t (WINAPI *query_fn)(void*, const char*, char*, int32_t);

int main(void) {
    HMODULE dll = LoadLibraryW(L"F:\\rawrxd\\ramf_proto.dll");
    if (!dll) { printf("LOAD_FAIL=%lu\n", GetLastError()); return 1; }
    wchar_t path[4096];
    if (!GetModuleFileNameW(dll, path, 4096)) return 2;
    wprintf(L"DLL_PATH=%ls\n", path);
    query_fn query = (query_fn)GetProcAddress(dll, "ramf_query");
    if (!query) return 3;
    printf("QUERY_ADDRESS=%p\n", (void*)query);
    unsigned char buffer[160];
    memset(buffer, 0xCC, sizeof(buffer));
    char* out = (char*)(buffer + 16);
    int32_t rc = query(NULL, "hello RAMF", out, 128);
    printf("RETURN=%d\n", rc);
    for (int i = 0; i < 40; ++i) printf("%02X ", (unsigned char)out[i]);
    printf("\n");
    static const char expected[] = "RAMF native inference response.";
    int content_ok = rc == (int32_t)sizeof(expected) && memcmp(out, expected, sizeof(expected)) == 0;
    int guards_ok = 1;
    for (int i = 0; i < 16; ++i) if (buffer[i] != 0xCC || buffer[144 + i] != 0xCC) guards_ok = 0;
    printf("CONTENT=%s\n", content_ok ? "PASS" : "FAIL");
    printf("CANARIES=%s\n", guards_ok ? "PASS" : "FAIL");
    FreeLibrary(dll);
    return content_ok && guards_ok ? 0 : 4;
}
