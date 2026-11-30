#include <windows.h>
#include <winhttp.h>
#include <cstdio>
int main() {
    HINTERNET h = WinHttpOpen(L"t", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                              WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    std::printf("h=%p\n", (void*)h);
    if (h) WinHttpCloseHandle(h);
    return 0;
}