#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint64_t (*size_fn)(void);
typedef uint64_t (*init_fn)(void*);
typedef uint64_t (*observe_fn)(void*, const char*, uint64_t);
int main(void) {
    HMODULE h = LoadLibraryW(L"F:\\rawrxd\\ramf_proto.dll");
    if (!h) return 1;
    size_fn size = (size_fn)GetProcAddress(h, "GenesisSize");
    init_fn init = (init_fn)GetProcAddress(h, "GenesisInit");
    observe_fn observe = (observe_fn)GetProcAddress(h, "GenesisObserve");
    if (!size || !init || !observe) return 2;
    size_t n = (size_t)size();
    void* state = calloc(1, n);
    if (!state || !init(state)) return 3;
    const char text[] = "Genesis RAMF native knowledge retrieval";
    uint64_t result = observe(state, text, strlen(text));
    printf("SIZE=%zu OBSERVED=%llu\n", n, (unsigned long long)result);
    free(state); FreeLibrary(h); return result ? 0 : 4;
}
