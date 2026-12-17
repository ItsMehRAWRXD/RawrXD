#include <stdio.h>
#include <windows.h>

int main() {
    SetLastError(0);
    HMODULE h = LoadLibraryW(L"C:\\Temp\\dlltest\\minimal_dll.dll");
    DWORD gle = GetLastError();
    wprintf(L"LoadLibraryW result: 0x%p\n", (void*)h);
    wprintf(L"GetLastError: %lu (0x%lX)\n", gle, gle);
    if (h) {
        FreeLibrary(h);
        wprintf(L"DLL LOADED SUCCESSFULLY\n");
        return 0;
    } else {
        wprintf(L"DLL LOAD FAILED\n");
        return 1;
    }
}