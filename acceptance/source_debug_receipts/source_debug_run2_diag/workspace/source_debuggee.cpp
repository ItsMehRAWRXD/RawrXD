// Debuggee for source-level debugger acceptance. The tests find lines by
// their trailing markers, so keep each marker on its own statement.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <stdexcept>

struct Point { int x; int y; };

volatile int g_total = 5;
unsigned char g_bytes[8] = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04};
const char* g_name = "rawrxd";

__declspec(noinline) int leaf(int v)
{
    volatile int doubled = v * 2;      // @leaf_first
    g_total = g_total + doubled;       // @leaf_second
    return doubled + 1;                // @leaf_return
}

__declspec(noinline) int middle(int v)
{
    volatile int a = v + 1;            // @middle_first
    volatile int b = leaf(a);          // @middle_call
    volatile int c = b + 10;           // @middle_after
    return c;
}

__declspec(noinline) int recurse(int n)
{
    volatile int here = n;             // @recurse_body
    if (n > 0) here = here + recurse(n - 1);  // @recurse_call
    return here;
}

// The faulting store is on line 42, the line FG094 names.
__declspec(noinline) void crash()
{
    volatile int* p = reinterpret_cast<volatile int*>(static_cast<uintptr_t>(0x10));
    *p = 1;                            // @crash
}

static int guarded()
{
    __try {
        crash();
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 77;
    }
    return 1;
}

int main(int argc, char** argv)
{
    const char* mode = argc > 1 ? argv[1] : "";  // @main_first
    volatile int x = 3;
    double ratio = 1.5;
    Point pt{4, 9};
    int items[3] = {10, 20, 30};
    Point* ptr = &pt;
    x = x + pt.x + ptr->y + items[2] + static_cast<int>(ratio);  // @main_setup
    if (!strcmp(mode, "crash")) crash();
    if (!strcmp(mode, "handled")) return guarded();
    if (!strcmp(mode, "throw")) {
        try { throw std::runtime_error("x"); } catch (const std::exception&) { return 55; }
    }
    if (!strcmp(mode, "spin")) {
        for (;;) Sleep(20);            // @spin
    }
    for (volatile int i = 0; i < 3; i = i + 1) {
        x = x + 1;         // @loop
    }
    volatile int r = middle(x);  // @main_call
    r = r + recurse(2);                // @main_after
    OutputDebugStringA("SOURCE_DEBUGGEE_DONE");
    if (g_bytes[0] != 0xDE || g_name[0] != 'r') return 1;
    return r == 116 ? 42 : 1;
}
