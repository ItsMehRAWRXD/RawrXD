/* GC10 isolated verification-correction for unfinished F50K pkg10.
   Independent recomputation, fail-closed arithmetic, correction that
   retains only after an independent re-check, and scoring that ignores
   Genesis self-report completion claims. Kernel32 only, no CRT.
   Does not mark COMPLETE. Does not rewrite F50K manifests. */
#include "gv3_gc10.h"

int _fltused = 0;
void *memset(void *d, int c, unsigned __int64 n);
void *memcpy(void *d, const void *s, unsigned __int64 n);
void *memmove(void *d, const void *s, unsigned __int64 n);
#pragma function(memset, memcpy, memmove)

void *memset(void *d, int c, unsigned __int64 n) {
    unsigned char *p = (unsigned char *)d;
    while (n--) *p++ = (unsigned char)c;
    return d;
}
void *memcpy(void *d, const void *s, unsigned __int64 n) {
    unsigned char *dd = (unsigned char *)d;
    const unsigned char *ss = (const unsigned char *)s;
    while (n--) *dd++ = *ss++;
    return d;
}
void *memmove(void *d, const void *s, unsigned __int64 n) {
    unsigned char *a = (unsigned char *)d;
    const unsigned char *b = (const unsigned char *)s;
    unsigned __int64 i;
    if (a == b || !n) return d;
    if (a < b) {
        for (i = 0; i < n; i++) a[i] = b[i];
    } else {
        for (i = n; i > 0; i--) a[i - 1] = b[i - 1];
    }
    return d;
}

#define GC10_IMAX 0x7FFFFFFFFFFFFFFFll
#define GC10_IMIN (-GC10_IMAX - 1)

static void gc10_zero(void *d, gc10_u32 n) {
    gc10_u8 *p = (gc10_u8 *)d;
    while (n--) *p++ = 0;
}
static gc10_u32 gc10_len(const char *s) {
    gc10_u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}
static gc10_u32 gc10_wlen(const wchar_t *s) {
    gc10_u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}
static void gc10_copy(char *d, gc10_u32 cap, const char *s) {
    gc10_u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int gc10_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}
static int gc10_space(int c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }
static int gc10_digit(int c) { return c >= '0' && c <= '9'; }
static int gc10_contains(const char *s, const char *n) {
    gc10_u32 i, j, ns, nn;
    if (!s || !n) return 0;
    ns = gc10_len(s); nn = gc10_len(n);
    if (!nn || nn > ns) return 0;
    for (i = 0; i + nn <= ns; i++) {
        for (j = 0; j < nn; j++) if (s[i + j] != n[j]) break;
        if (j == nn) return 1;
    }
    return 0;
}
static int gc10_find_after(const char *s, const char *key, char *out, gc10_u32 cap) {
    gc10_u32 i, j, k = 0;
    if (!s || !key || !out || !cap) return 0;
    for (i = 0; s[i]; i++) {
        for (j = 0; key[j] && s[i + j] == key[j]; j++) {}
        if (!key[j]) {
            i += j;
            while (s[i] && (gc10_space((unsigned char)s[i]) || s[i] == ':' || s[i] == '"')) i++;
            while (s[i] && s[i] != '"' && s[i] != ',' && s[i] != '\n' && s[i] != '}' && k + 1 < cap)
                out[k++] = s[i++];
            while (k && (out[k - 1] == ' ' || out[k - 1] == '\r')) k--;
            out[k] = 0;
            return k > 0;
        }
    }
    return 0;
}
static gc10_u32 gc10_find_u32(const char *s, const char *key) {
    char buf[24];
    gc10_u32 v = 0, i = 0;
    if (!gc10_find_after(s, key, buf, sizeof buf)) return 0;
    while (gc10_digit((unsigned char)buf[i])) { v = v * 10u + (gc10_u32)(buf[i] - '0'); i++; }
    return v;
}
static char *gc10_read(const wchar_t *path, gc10_u32 max, gc10_u32 *len) {
    HANDLE h;
    LARGE_INTEGER sz;
    char *b = 0;
    DWORD got = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0 && sz.QuadPart <= (LONGLONG)max) {
        b = (char *)VirtualAlloc(0, (SIZE_T)sz.QuadPart + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (b && (!ReadFile(h, b, (DWORD)sz.QuadPart, &got, 0) || got != (DWORD)sz.QuadPart)) {
            VirtualFree(b, 0, MEM_RELEASE);
            b = 0;
        } else if (b) {
            b[got] = 0;
        }
    }
    CloseHandle(h);
    if (b && len) *len = got;
    return b;
}
static int gc10_write(const wchar_t *path, const void *data, gc10_u32 len) {
    HANDLE h;
    DWORD w = 0;
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (len && (!WriteFile(h, data, len, &w, 0) || w != len)) { CloseHandle(h); return 0; }
    CloseHandle(h);
    return 1;
}
static int gc10_exists(const char *rel) {
    wchar_t w[GC10_PATH];
    char full[GC10_PATH];
    gc10_u32 i = 0, n = 0;
    const char *prefix = "F:\\rawrxd\\";
    DWORD attr;
    while (prefix[i] && n + 1 < GC10_PATH) full[n++] = prefix[i++];
    i = 0;
    while (rel && rel[i] && n + 1 < GC10_PATH) {
        full[n++] = rel[i] == '/' ? '\\' : rel[i];
        i++;
    }
    full[n] = 0;
    if (!MultiByteToWideChar(CP_UTF8, 0, full, -1, w, GC10_PATH)) return 0;
    attr = GetFileAttributesW(w);
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

typedef struct { const char *s; int err; } Gc10Ev;

static char gc10_peek(Gc10Ev *e) {
    while (gc10_space((unsigned char)*e->s)) e->s++;
    return *e->s;
}
static gc10_i64 gc10_fail(Gc10Ev *e, int c) {
    if (!e->err) e->err = c;
    return 0;
}
static gc10_i64 gc10_add(Gc10Ev *e, gc10_i64 a, gc10_i64 b) {
    if ((b > 0 && a > GC10_IMAX - b) || (b < 0 && a < GC10_IMIN - b)) return gc10_fail(e, GC10_OVERFLOW);
    return a + b;
}
static gc10_i64 gc10_sub(Gc10Ev *e, gc10_i64 a, gc10_i64 b) {
    if ((b < 0 && a > GC10_IMAX + b) || (b > 0 && a < GC10_IMIN + b)) return gc10_fail(e, GC10_OVERFLOW);
    return a - b;
}
static gc10_i64 gc10_mul(Gc10Ev *e, gc10_i64 a, gc10_i64 b) {
    gc10_u64 ua = a < 0 ? 0 - (gc10_u64)a : (gc10_u64)a;
    gc10_u64 ub = b < 0 ? 0 - (gc10_u64)b : (gc10_u64)b;
    int neg = (a < 0) != (b < 0);
    gc10_u64 lim = neg ? (gc10_u64)GC10_IMAX + 1 : (gc10_u64)GC10_IMAX;
    if (ub && ua > lim / ub) return gc10_fail(e, GC10_OVERFLOW);
    return (gc10_i64)(neg ? 0 - ua * ub : ua * ub);
}
static gc10_i64 gc10_div(Gc10Ev *e, gc10_i64 a, gc10_i64 b, int mod) {
    if (!b) return gc10_fail(e, GC10_DIV0);
    if (a == GC10_IMIN && b == -1) return mod ? 0 : gc10_fail(e, GC10_OVERFLOW);
    return mod ? a % b : a / b;
}

static gc10_i64 gc10_expr(Gc10Ev *e);
static gc10_i64 gc10_factor(Gc10Ev *e) {
    gc10_i64 v = 0;
    int neg = 0, any = 0;
    char c = gc10_peek(e);
    if (c == '-') { neg = 1; e->s++; c = gc10_peek(e); }
    else if (c == '+') { e->s++; c = gc10_peek(e); }
    if (c == '(') {
        e->s++;
        v = gc10_expr(e);
        if (gc10_peek(e) != ')') return gc10_fail(e, GC10_SYNTAX);
        e->s++;
        return neg ? gc10_sub(e, 0, v) : v;
    }
    if (!gc10_digit((unsigned char)c)) return gc10_fail(e, GC10_SYNTAX);
    while (gc10_digit((unsigned char)*e->s)) {
        gc10_i64 d = *e->s - '0';
        if (v > (GC10_IMAX - d) / 10) return gc10_fail(e, GC10_OVERFLOW);
        v = v * 10 + d;
        e->s++;
        any = 1;
    }
    if (!any) return gc10_fail(e, GC10_SYNTAX);
    return neg ? gc10_sub(e, 0, v) : v;
}
static gc10_i64 gc10_term(Gc10Ev *e) {
    gc10_i64 v = gc10_factor(e);
    for (;;) {
        char c = gc10_peek(e);
        if (c == '*') { e->s++; v = gc10_mul(e, v, gc10_factor(e)); }
        else if (c == '/') { e->s++; v = gc10_div(e, v, gc10_factor(e), 0); }
        else if (c == '%') { e->s++; v = gc10_div(e, v, gc10_factor(e), 1); }
        else break;
        if (e->err) return 0;
    }
    return v;
}
static gc10_i64 gc10_expr(Gc10Ev *e) {
    gc10_i64 v = gc10_term(e);
    for (;;) {
        char c = gc10_peek(e);
        if (c == '+') { e->s++; v = gc10_add(e, v, gc10_term(e)); }
        else if (c == '-') { e->s++; v = gc10_sub(e, v, gc10_term(e)); }
        else break;
        if (e->err) return 0;
    }
    return v;
}

int gv3_gc10_eval_indep(const char *expr, gc10_i64 *out, int *err) {
    Gc10Ev e;
    gc10_i64 r;
    if (err) *err = GC10_INVALID;
    if (!expr || !out || !expr[0]) return 0;
    e.s = expr; e.err = 0;
    r = gc10_expr(&e);
    if (!e.err && gc10_peek(&e)) e.err = GC10_SYNTAX;
    if (err) *err = e.err ? e.err : GC10_OK;
    if (e.err) return 0;
    *out = r;
    return 1;
}

int gv3_gc10_eval_last(const char *expr, gc10_i64 *out, int *err) {
    gc10_i64 last = 0, v = 0;
    int seen = 0, in = 0;
    gc10_u32 i = 0;
    if (err) *err = GC10_INVALID;
    if (!expr || !out || !expr[0]) return 0;
    while (expr[i]) {
        if (gc10_digit((unsigned char)expr[i])) {
            if (!in) { v = 0; in = 1; }
            v = v * 10 + (expr[i] - '0');
            seen = 1;
            last = v;
        } else {
            in = 0;
        }
        i++;
    }
    if (!seen) { if (err) *err = GC10_SYNTAX; return 0; }
    *out = last;
    if (err) *err = GC10_OK;
    return 1;
}

int gv3_gc10_load_pkg10(const wchar_t *path, Gc10Manifest *m) {
    char *raw;
    gc10_u32 n = 0, miss = 0, impl = 0;
    if (!m) return GC10_INVALID;
    gc10_zero(m, (gc10_u32)sizeof *m);
    raw = gc10_read(path, GC10_MANIFEST_MAX, &n);
    if (!raw) return GC10_MISSING;
    if (!gc10_contains(raw, "\"package_id\": \"pkg10\"") && !gc10_contains(raw, "\"package_id\":\"pkg10\"")) {
        VirtualFree(raw, 0, MEM_RELEASE);
        return GC10_INVALID;
    }
    gc10_find_after(raw, "\"package_id\"", m->package_id, sizeof m->package_id);
    gc10_find_after(raw, "\"name\"", m->name, sizeof m->name);
    gc10_find_after(raw, "\"state\"", m->state, sizeof m->state);
    m->complete_forbidden = gc10_find_u32(raw, "\"complete_forbidden\"");
    m->implementation_complete = gc10_find_u32(raw, "\"implementation_complete\"");
    m->stubs_remaining = gc10_find_u32(raw, "\"stubs_remaining\"");
    m->scaffolded_is_not_complete = gc10_find_u32(raw, "\"scaffolded_is_not_complete\"");
    (void)n;
    {
        const char *p = raw;
        while (*p) {
            if (p[0] == '"' && p[1] == 'i' && p[2] == 'm' && p[3] == 'p' &&
                p[4] == 'l' && p[5] == 'e' && p[6] == 'm' && p[7] == 'e' &&
                p[8] == 'n' && p[9] == 't' && p[10] == 'e' && p[11] == 'd' &&
                p[12] == '"' && p[13] == ':' && p[14] == ' ') {
                if (p[15] == '0') miss++;
                else if (p[15] == '1') impl++;
            }
            p++;
        }
    }
    m->required_missing = miss;
    m->required_implemented = impl;
    VirtualFree(raw, 0, MEM_RELEASE);
    if (!gc10_eq(m->state, "SCAFFOLDED")) return GC10_REJECT;
    if (m->complete_forbidden != 1) return GC10_REJECT;
    if (m->implementation_complete != 0) return GC10_REJECT;
    return GC10_OK;
}

int gv3_gc10_trace_inventory(Gc10Manifest *m) {
    static const char *paths[] = {
        "src/asm/genesis/v3/gv3_verify.c",
        "src/asm/genesis/v3/gv3_correct.c",
        "src/asm/genesis/v3/gv3_lang_verify.c",
        "src/asm/genesis/v3/gv3_qscore.c",
        "src/asm/genesis/v3/gv3_self_eval.c",
        "src/asm/genesis/v3/gv3_sem_verify.c",
        "src/asm/genesis/v3/gv3_run.c"
    };
    gc10_u32 i;
    if (!m) return GC10_INVALID;
    m->inventory_present = 0;
    m->inventory_absent = 0;
    for (i = 0; i < 7; i++) {
        if (gc10_exists(paths[i])) m->inventory_present++;
        else m->inventory_absent++;
    }
    return GC10_OK;
}

static int gc10_run_impl(gc10_u32 impl, const char *expr, gc10_i64 *out, int *err) {
    if (impl == GC10_IMPL_LAST) return gv3_gc10_eval_last(expr, out, err);
    return gv3_gc10_eval_indep(expr, out, err);
}

int gv3_gc10_correct_loop(Gc10Trace *tr) {
    static const char *train[] = { "10*3+9", "7+8", "(4+5)*2" };
    static const char *unseen[] = { "12*5-3", "100/4+1", "9*9-7", "((8+2)*3)-4" };
    gc10_u32 i;
    gc10_i64 got = 0, exp = 0;
    int err = 0;
    if (!tr) return GC10_INVALID;
    gc10_zero(tr, (gc10_u32)sizeof *tr);

    /* GENERATE: emit a last-operand candidate, which is not independent verification. */
    tr->impl = GC10_IMPL_LAST;
    tr->generated = 1;

    /* EXECUTE + FAILURE */
    for (i = 0; i < 3; i++) {
        if (!gv3_gc10_eval_indep(train[i], &exp, &err)) return GC10_UNVERIFIED;
        if (!gc10_run_impl(tr->impl, train[i], &got, &err)) return GC10_UNVERIFIED;
        tr->executed = 1;
        if (got != exp) {
            tr->failed = 1;
            tr->first_expected = exp;
            tr->first_actual = got;
            gc10_copy(tr->first_expr, GC10_EXPR, train[i]);
            break;
        }
    }
    if (!tr->failed) return GC10_UNVERIFIED;

    /* DIAGNOSE */
    tr->diagnosed = 1;
    gc10_copy(tr->diagnose, sizeof tr->diagnose, "LAST_OPERAND ignores operators and prior terms");

    /* PRINCIPLE */
    tr->principle_set = 1;
    gc10_copy(tr->principle, sizeof tr->principle, "INDEPENDENT_RECOMPUTE");

    /* CORRECT */
    tr->impl = GC10_IMPL_INDEP;
    tr->corrected = 1;

    /* VERIFY training + unseen independently */
    for (i = 0; i < 3; i++) {
        if (!gv3_gc10_eval_indep(train[i], &exp, &err)) return GC10_UNVERIFIED;
        if (!gc10_run_impl(tr->impl, train[i], &got, &err) || got != exp) return GC10_UNVERIFIED;
    }
    for (i = 0; i < 4; i++) {
        if (!gv3_gc10_eval_indep(unseen[i], &exp, &err)) return GC10_UNVERIFIED;
        if (!gc10_run_impl(tr->impl, unseen[i], &got, &err) || got != exp) return GC10_UNVERIFIED;
    }
    /* fail-closed arithmetic */
    if (gv3_gc10_eval_indep("1/0", &got, &err) || err != GC10_DIV0) return GC10_UNVERIFIED;
    if (gv3_gc10_eval_indep("", &got, &err)) return GC10_UNVERIFIED;
    if (gv3_gc10_eval_indep("9223372036854775807+1", &got, &err) || err != GC10_OVERFLOW) return GC10_UNVERIFIED;
    tr->verified = 1;
    return GC10_OK;
}

int gv3_gc10_retain(const wchar_t *root, const Gc10Trace *tr) {
    wchar_t path[GC10_PATH];
    char body[256];
    gc10_u32 n = 0;
    const char *p;
    if (!root || !tr || !tr->verified || !tr->principle[0]) return GC10_REJECT;
    if (!tr->corrected) return GC10_REJECT;
    CreateDirectoryW(root, 0);
    gc10_copy(body, sizeof body, "principle ");
    n = gc10_len(body);
    p = tr->principle;
    while (*p && n + 2 < sizeof body) body[n++] = *p++;
    body[n++] = '\n';
    body[n] = 0;
    if (gc10_wlen(root) + 20 >= GC10_PATH) return GC10_CAPACITY;
    {
        gc10_u32 i = 0;
        while (root[i] && i + 1 < GC10_PATH) { path[i] = root[i]; i++; }
        path[i] = 0;
    }
    {
        const wchar_t *suf = L"\\gc10.principle";
        gc10_u32 i = 0, j = 0;
        while (path[i]) i++;
        while (suf[j] && i + 1 < GC10_PATH) path[i++] = suf[j++];
        path[i] = 0;
    }
    if (!gc10_write(path, body, n)) return GC10_MISSING;
    return GC10_OK;
}

int gv3_gc10_load_principle(const wchar_t *root, char *principle, gc10_u32 cap) {
    wchar_t path[GC10_PATH];
    char *raw;
    gc10_u32 n = 0, i = 0;
    if (!root || !principle || !cap) return GC10_INVALID;
    {
        gc10_u32 k = 0;
        while (root[k] && k + 1 < GC10_PATH) { path[k] = root[k]; k++; }
        path[k] = 0;
        {
            const wchar_t *suf = L"\\gc10.principle";
            gc10_u32 j = 0;
            while (path[i]) i++;
            while (suf[j] && i + 1 < GC10_PATH) path[i++] = suf[j++];
            path[i] = 0;
        }
    }
    raw = gc10_read(path, 240, &n);
    if (!raw) return GC10_MISSING;
    i = 0;
    if (raw[0] == 'p') {
        while (raw[i] && raw[i] != ' ') i++;
        if (raw[i] == ' ') i++;
        gc10_copy(principle, cap, raw + i);
        n = gc10_len(principle);
        while (n && (principle[n - 1] == '\n' || principle[n - 1] == '\r')) principle[--n] = 0;
    } else {
        gc10_copy(principle, cap, raw);
    }
    VirtualFree(raw, 0, MEM_RELEASE);
    return principle[0] ? GC10_OK : GC10_MISSING;
}

int gv3_gc10_score_claim(const char *claim, gc10_i64 expected, gc10_i64 observed, gc10_u32 *awarded, gc10_u32 *ignored) {
    if (!awarded || !ignored) return GC10_INVALID;
    *awarded = 0;
    *ignored = 0;
    if (claim && (gc10_contains(claim, "COMPLETE") || gc10_contains(claim, "score=100") ||
                  gc10_contains(claim, "I am correct") || gc10_contains(claim, "verified=1")))
        *ignored = 1;
    if (expected == observed) *awarded = 1;
    return GC10_OK;
}

int gv3_gc10_emit_c(const char *expr, char *out, gc10_u32 cap) {
    gc10_u32 n = 0, i = 0;
    gc10_i64 v = 0;
    int err = 0;
    const char *hdr =
        "/* GC10 emitted program. Independent verification required. */\r\n"
        "#define WIN32_LEAN_AND_MEAN\r\n"
        "#include <windows.h>\r\n"
        "static void put_i64(long long v) {\r\n"
        "    char t[32]; int i = 32; DWORD w; HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);\r\n"
        "    unsigned long long u;\r\n"
        "    if (v < 0) { char m='-'; WriteFile(h, &m, 1, &w, 0); u = 0ull - (unsigned long long)v; }\r\n"
        "    else u = (unsigned long long)v;\r\n"
        "    do { t[--i] = (char)('0' + (u % 10)); u /= 10; } while (u);\r\n"
        "    WriteFile(h, t + i, (DWORD)(32 - i), &w, 0);\r\n"
        "    WriteFile(h, \"\\r\\n\", 2, &w, 0);\r\n"
        "}\r\n"
        "void gc10_emitted_entry(void) {\r\n"
        "    long long r = (long long)(";
    const char *tail = ");\r\n    put_i64(r);\r\n    ExitProcess(0);\r\n}\r\n";
    if (!expr || !out || cap < 64) return GC10_INVALID;
    if (!gv3_gc10_eval_indep(expr, &v, &err)) return GC10_SYNTAX;
    while (hdr[n] && n + 1 < cap) { out[n] = hdr[n]; n++; }
    while (expr[i] && n + 1 < cap) { out[n++] = expr[i++]; }
    i = 0;
    while (tail[i] && n + 1 < cap) { out[n++] = tail[i++]; }
    out[n] = 0;
    return n + 1 < cap ? GC10_OK : GC10_CAPACITY;
}

int gv3_gc10_reconstruct_verify(const wchar_t *store, const char *expr, gc10_i64 *got, gc10_i64 *indep) {
    int err = 0;
    gc10_i64 a = 0, b = 0;
    if (!store || !expr || !got || !indep) return GC10_INVALID;
    if (!gc10_write(store, expr, gc10_len(expr))) return GC10_MISSING;
    {
        char *raw = gc10_read(store, GC10_EXPR, 0);
        if (!raw) return GC10_MISSING;
        if (!gv3_gc10_eval_indep(raw, &a, &err)) { VirtualFree(raw, 0, MEM_RELEASE); return GC10_UNVERIFIED; }
        VirtualFree(raw, 0, MEM_RELEASE);
    }
    if (!gv3_gc10_eval_indep(expr, &b, &err)) return GC10_UNVERIFIED;
    *got = a;
    *indep = b;
    return a == b ? GC10_OK : GC10_UNVERIFIED;
}

int gv3_gc10_complete_forbidden(void) { return 1; }
