/* Compare expected and observed numeric results. */
#include "gv3_correct.h"

static void put(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s && *n + 1 < cap) out[(*n)++] = *s++;
    if (out && cap) out[*n] = 0;
}
static void puti(char *out, u32 cap, u32 *n, i64 v) {
    char t[24]; int i = 23; u64 u;
    t[23] = 0;
    if (v < 0) { put(out, cap, n, "-"); u = (u64)(-v); } else u = (u64)v;
    do { t[--i] = (char)('0' + u % 10); u /= 10; } while (u);
    put(out, cap, n, t + i);
}

int gv3_trace_compare(i64 expected, i64 observed, char *out, u32 cap) {
    u32 n = 0;
    if (!out || cap < 16) return 0;
    out[0] = 0;
    put(out, cap, &n, "expected "); puti(out, cap, &n, expected);
    put(out, cap, &n, " observed "); puti(out, cap, &n, observed);
    put(out, cap, &n, expected == observed ? " match\n" : " mismatch\n");
    return expected == observed;
}
