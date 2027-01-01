/* GC05: expand Genesis correction learning beyond native fold IR.
   A defective recursive implementation is executed against an independent
   oracle. Failure captures a structured counterexample, including
   nontermination as FAIL. Diagnostic probes (n=0, n=1, small n, larger n)
   classify the defect, infer REQUIRE_TERMINATING_BASE_CASE, correct,
   retest unseen n, retain, restart, and transfer. Recursion is bounded;
   nontermination fails closed instead of hanging. */
#include "gv3_gc05.h"

int _fltused = 0;
void *memset(void *d, int c, unsigned __int64 n);
void *memcpy(void *d, const void *s, unsigned __int64 n);
void *memmove(void *d, const void *s, unsigned __int64 n);
#pragma function(memset, memcpy, memmove)

void *memset(void *d, int c, unsigned __int64 n)
{
    unsigned char *p = (unsigned char *)d;
    while (n--)
        *p++ = (unsigned char)c;
    return d;
}

void *memcpy(void *d, const void *s, unsigned __int64 n)
{
    unsigned char *dd = (unsigned char *)d;
    const unsigned char *ss = (const unsigned char *)s;
    while (n--)
        *dd++ = *ss++;
    return d;
}

void *memmove(void *d, const void *s, unsigned __int64 n)
{
    unsigned char *a = (unsigned char *)d;
    const unsigned char *b = (const unsigned char *)s;
    unsigned __int64 i;
    if (a == b || !n)
        return d;
    if (a < b) {
        for (i = 0; i < n; i++)
            a[i] = b[i];
    } else {
        for (i = n; i; i--)
            a[i - 1] = b[i - 1];
    }
    return d;
}

static wchar_t s_root[GC05_PATH];
static u32 s_bound;
static u32 s_exam_fail;
static char s_exam_log[24576];
static u32 s_exam_n;

static void g_zero(void *d, u32 n) {
    u8 *p = (u8 *)d;
    while (n--) *p++ = 0;
}
static int g_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}
static void g_copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static u32 g_len(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}
static int g_put(char *out, u32 cap, u32 *n, const char *s) {
    if (!out || !n || !cap) return 0;
    while (s && *s) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}
static int g_puti(char *out, u32 cap, u32 *n, i64 v) {
    char t[24];
    int i = 23;
    u64 x;
    int neg = 0;
    t[23] = 0;
    if (v < 0) { neg = 1; x = (u64)(-v); } else x = (u64)v;
    if (!x) t[--i] = '0';
    while (x) { t[--i] = (char)('0' + (x % 10ull)); x /= 10ull; }
    if (neg && !g_put(out, cap, n, "-")) return 0;
    return g_put(out, cap, n, t + i);
}
static int g_space(int c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
static int parse_i64(const char **p, i64 *out) {
    const char *s = *p;
    int neg = 0;
    u64 v = 0;
    u32 d = 0;
    while (g_space(*s)) s++;
    if (*s == '-') { neg = 1; s++; }
    if (*s < '0' || *s > '9') return 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10ull + (u64)(*s - '0');
        s++;
        d++;
        if (d > 18) return 0;
    }
    *p = s;
    *out = neg ? -(i64)v : (i64)v;
    return 1;
}
static int read_word(const char **p, char *out, u32 cap) {
    u32 n = 0;
    const char *s = *p;
    while (g_space(*s)) s++;
    if (!*s) return 0;
    while (*s && !g_space(*s) && n + 1 < cap) out[n++] = *s++;
    out[n] = 0;
    *p = s;
    return n != 0;
}

static void wjoin(wchar_t *out, u32 cap, const wchar_t *a, const wchar_t *b) {
    u32 i = 0, j = 0;
    if (!out || !cap) return;
    out[0] = 0;
    if (!a) a = L"";
    if (!b) b = L"";
    while (a[i] && i + 1 < cap) { out[i] = a[i]; i++; }
    if (i && out[i - 1] != L'\\' && i + 1 < cap) out[i++] = L'\\';
    while (b[j] && i + 1 < cap) out[i++] = b[j++];
    out[i] = 0;
}

static int write_bytes(const wchar_t *path, const char *s, u32 n) {
    HANDLE h;
    DWORD wr = 0;
    if (!path) return 0;
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (n && (!WriteFile(h, s, n, &wr, 0) || wr != n)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}
static int write_text(const wchar_t *path, const char *s) {
    return write_bytes(path, s ? s : "", s ? g_len(s) : 0);
}
static int read_text(const wchar_t *path, char *out, u32 cap, u32 *n) {
    HANDLE h;
    DWORD sz, rd = 0;
    if (n) *n = 0;
    if (!path || !out || cap < 2) return 0;
    out[0] = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    sz = GetFileSize(h, 0);
    if (sz == INVALID_FILE_SIZE || sz + 1 > cap) { CloseHandle(h); return 0; }
    if (sz && (!ReadFile(h, out, sz, &rd, 0) || rd != sz)) { CloseHandle(h); return 0; }
    CloseHandle(h);
    out[sz] = 0;
    if (n) *n = sz;
    return 1;
}

typedef struct {
    u32 depth;
    u32 steps;
    u32 max_depth;
    u32 max_steps;
    u64 t0;
    u32 timeout_ms;
    u32 failed;
} Gc05Bound;

static void bound_init(Gc05Bound *b) {
    g_zero(b, (u32)sizeof *b);
    b->max_depth = GC05_MAX_DEPTH;
    b->max_steps = GC05_MAX_STEPS;
    b->timeout_ms = GC05_TIMEOUT_MS;
    b->t0 = GetTickCount64();
}
static int bound_enter(Gc05Bound *b) {
    if (!b || b->failed) return 0;
    b->steps++;
    b->depth++;
    if (b->steps > b->max_steps || b->depth > b->max_depth) {
        b->failed = 1;
        return 0;
    }
    if ((b->steps & 31u) == 0) {
        u64 now = GetTickCount64();
        if (now - b->t0 > (u64)b->timeout_ms) {
            b->failed = 1;
            return 0;
        }
    }
    return 1;
}
static void bound_leave(Gc05Bound *b) {
    if (b && b->depth) b->depth--;
}

static i64 rec_fact_ok(i64 n, Gc05Bound *b) {
    i64 r;
    if (!bound_enter(b)) return 0;
    if (n < 0) { bound_leave(b); b->failed = 1; return 0; }
    if (n == 0) { bound_leave(b); return 1; }
    r = n * rec_fact_ok(n - 1, b);
    bound_leave(b);
    return r;
}
static i64 rec_fact_nobase(i64 n, Gc05Bound *b) {
    i64 r;
    if (!bound_enter(b)) return 0;
    r = n * rec_fact_nobase(n - 1, b);
    bound_leave(b);
    return r;
}
static i64 rec_fact_off(i64 n, Gc05Bound *b) {
    i64 r;
    if (!bound_enter(b)) return 0;
    if (n == 1) { bound_leave(b); return 1; }
    r = n * rec_fact_off(n - 1, b);
    bound_leave(b);
    return r;
}
static i64 rec_fib_ok(i64 n, Gc05Bound *b) {
    i64 r;
    if (!bound_enter(b)) return 0;
    if (n < 0) { bound_leave(b); b->failed = 1; return 0; }
    if (n == 0) { bound_leave(b); return 0; }
    if (n == 1) { bound_leave(b); return 1; }
    r = rec_fib_ok(n - 1, b) + rec_fib_ok(n - 2, b);
    bound_leave(b);
    return r;
}
static i64 rec_fib_miss(i64 n, Gc05Bound *b) {
    i64 r;
    if (!bound_enter(b)) return 0;
    if (n == 0) { bound_leave(b); return 0; }
    r = rec_fib_miss(n - 1, b) + rec_fib_miss(n - 2, b);
    bound_leave(b);
    return r;
}
static i64 rec_rsum_ok(const i64 *v, u32 n, u32 i, Gc05Bound *b) {
    i64 r;
    if (!bound_enter(b)) return 0;
    if (i >= n) { bound_leave(b); return 0; }
    r = v[i] + rec_rsum_ok(v, n, i + 1, b);
    bound_leave(b);
    return r;
}
static i64 rec_rsum_nodec(const i64 *v, u32 n, u32 i, Gc05Bound *b) {
    i64 r;
    if (!bound_enter(b)) return 0;
    if (i >= n) { bound_leave(b); return 0; }
    r = v[i] + rec_rsum_nodec(v, n, i, b);
    bound_leave(b);
    return r;
}

int gv3_gc05_eval_impl(u32 impl, const Gc05Case *in, i64 *out) {
    Gc05Bound b;
    i64 r;
    if (!in || !out) return GC05_EVAL_FAIL;
    bound_init(&b);
    if (impl == GC05_IMPL_FACT_OK) {
        r = rec_fact_ok(in->n, &b);
        if (b.failed) return GC05_EVAL_NONTERM;
        *out = r;
        return GC05_EVAL_OK;
    }
    if (impl == GC05_IMPL_FACT_NO_BASE) {
        r = rec_fact_nobase(in->n, &b);
        if (b.failed) return GC05_EVAL_NONTERM;
        *out = r;
        return GC05_EVAL_OK;
    }
    if (impl == GC05_IMPL_FACT_OFF_BY_ONE) {
        r = rec_fact_off(in->n, &b);
        if (b.failed) return GC05_EVAL_NONTERM;
        *out = r;
        return GC05_EVAL_OK;
    }
    if (impl == GC05_IMPL_FIB_OK) {
        r = rec_fib_ok(in->n, &b);
        if (b.failed) return GC05_EVAL_NONTERM;
        *out = r;
        return GC05_EVAL_OK;
    }
    if (impl == GC05_IMPL_FIB_MISS_BASE) {
        r = rec_fib_miss(in->n, &b);
        if (b.failed) return GC05_EVAL_NONTERM;
        *out = r;
        return GC05_EVAL_OK;
    }
    if (impl == GC05_IMPL_RSUM_OK) {
        if (in->nlen > GC05_MAX_N) return GC05_EVAL_FAIL;
        r = rec_rsum_ok(in->v, in->nlen, 0, &b);
        if (b.failed) return GC05_EVAL_NONTERM;
        *out = r;
        return GC05_EVAL_OK;
    }
    if (impl == GC05_IMPL_RSUM_NO_DECR) {
        if (in->nlen > GC05_MAX_N) return GC05_EVAL_FAIL;
        r = rec_rsum_nodec(in->v, in->nlen, 0, &b);
        if (b.failed) return GC05_EVAL_NONTERM;
        *out = r;
        return GC05_EVAL_OK;
    }
    return GC05_EVAL_FAIL;
}

int gv3_gc05_oracle(u32 task, const Gc05Case *in, i64 *out) {
    i64 acc, a, c;
    u32 i;
    if (!in || !out) return 0;
    if (task == GC05_TASK_FACT) {
        if (in->n < 0 || in->n > 20) return 0;
        acc = 1;
        for (i = 2; i <= (u32)in->n; i++) acc *= (i64)i;
        *out = acc;
        return 1;
    }
    if (task == GC05_TASK_FIB) {
        if (in->n < 0 || in->n > 40) return 0;
        if (in->n == 0) { *out = 0; return 1; }
        if (in->n == 1) { *out = 1; return 1; }
        a = 0;
        c = 1;
        for (i = 2; i <= (u32)in->n; i++) {
            acc = a + c;
            a = c;
            c = acc;
        }
        *out = c;
        return 1;
    }
    if (task == GC05_TASK_RSUM) {
        if (in->nlen > GC05_MAX_N) return 0;
        acc = 0;
        for (i = 0; i < in->nlen; i++) acc += in->v[i];
        *out = acc;
        return 1;
    }
    return 0;
}

const char *gv3_gc05_class_name(u32 cls) {
    if (cls == GC05_CLS_MISSING_BASE) return "MISSING_BASE_CASE";
    if (cls == GC05_CLS_MISSING_ONE_BASE) return "MISSING_ONE_BASE";
    if (cls == GC05_CLS_NO_PROGRESS) return "NO_PROGRESS";
    if (cls == GC05_CLS_OFF_BY_ONE) return "OFF_BY_ONE_BASE";
    if (cls == GC05_CLS_NONTERM) return "NONTERMINATION";
    if (cls == GC05_CLS_SEMANTIC) return "SEMANTIC";
    return "NONE";
}
const char *gv3_gc05_task_name(u32 task) {
    if (task == GC05_TASK_FACT) return "factorial";
    if (task == GC05_TASK_FIB) return "fibonacci";
    if (task == GC05_TASK_RSUM) return "recursive_sum";
    return "none";
}
const char *gv3_gc05_impl_name(u32 impl) {
    if (impl == GC05_IMPL_FACT_OK) return "fact_ok";
    if (impl == GC05_IMPL_FIB_OK) return "fib_ok";
    if (impl == GC05_IMPL_RSUM_OK) return "rsum_ok";
    if (impl == GC05_IMPL_FACT_NO_BASE) return "fact_no_base";
    if (impl == GC05_IMPL_FIB_MISS_BASE) return "fib_miss_base";
    if (impl == GC05_IMPL_RSUM_NO_DECR) return "rsum_no_decr";
    if (impl == GC05_IMPL_FACT_OFF_BY_ONE) return "fact_off_by_one";
    return "none";
}

int gv3_gc05_bind(const wchar_t *root) {
    u32 i = 0;
    s_root[0] = 0;
    s_bound = 0;
    if (!root || !root[0]) return 0;
    while (root[i] && i + 1 < GC05_PATH) { s_root[i] = root[i]; i++; }
    s_root[i] = 0;
    CreateDirectoryW(s_root, 0);
    s_bound = 1;
    return 1;
}

static int fill_json(Gc05Trace *tr, const Gc05Case *c) {
    u32 n = 0, i;
    tr->json[0] = 0;
    if (tr->task == GC05_TASK_RSUM) {
        if (!g_put(tr->json, GC05_JSON, &n, "{\"Input\":[")) return 0;
        for (i = 0; i < c->nlen; i++) {
            if (i && !g_put(tr->json, GC05_JSON, &n, ",")) return 0;
            if (!g_puti(tr->json, GC05_JSON, &n, c->v[i])) return 0;
        }
        if (!g_put(tr->json, GC05_JSON, &n, "]")) return 0;
    } else {
        if (!g_put(tr->json, GC05_JSON, &n, "{\"Input\":") ||
            !g_puti(tr->json, GC05_JSON, &n, c->n))
            return 0;
    }
    if (!g_put(tr->json, GC05_JSON, &n, ",\"Expected\":") ||
        !g_puti(tr->json, GC05_JSON, &n, c->expected))
        return 0;
    if (c->nonterm) {
        if (!g_put(tr->json, GC05_JSON, &n, ",\"Actual\":\"NONTERMINATION\"")) return 0;
    } else {
        if (!g_put(tr->json, GC05_JSON, &n, ",\"Actual\":") ||
            !g_puti(tr->json, GC05_JSON, &n, c->actual))
            return 0;
    }
    if (!g_put(tr->json, GC05_JSON, &n, ",\"Status\":\"FAIL\"}")) return 0;
    return 1;
}

static u32 diag_count(u32 task) {
    if (task == GC05_TASK_RSUM) return 4;
    return 5;
}
static void diag_fill(u32 task, Gc05Case *cs, u32 cap, u32 *n) {
    if (!cs || !cap || !n) { if (n) *n = 0; return; }
    g_zero(cs, cap * (u32)sizeof(Gc05Case));
    if (task == GC05_TASK_RSUM) {
        cs[0].nlen = 0;
        cs[1].nlen = 1; cs[1].v[0] = 7;
        cs[2].nlen = 3; cs[2].v[0] = 1; cs[2].v[1] = 2; cs[2].v[2] = 3;
        cs[3].nlen = 5; cs[3].v[0] = 2; cs[3].v[1] = 2; cs[3].v[2] = 2;
        cs[3].v[3] = 2; cs[3].v[4] = 2;
        *n = cap < 4 ? cap : 4;
        return;
    }
    if (cap < 5) { *n = 0; return; }
    cs[0].n = 0;
    cs[1].n = 1;
    cs[2].n = 2;
    cs[3].n = 5;
    cs[4].n = 8;
    *n = 5;
}

static int run_case(u32 impl, u32 task, Gc05Case *c) {
    i64 got = 0, exp = 0;
    int ev;
    if (!gv3_gc05_oracle(task, c, &exp)) return 0;
    c->expected = exp;
    ev = gv3_gc05_eval_impl(impl, c, &got);
    if (ev == GC05_EVAL_NONTERM) {
        c->nonterm = 1;
        c->actual = 0;
        c->status_fail = 1;
        return 1;
    }
    if (ev != GC05_EVAL_OK) return 0;
    c->nonterm = 0;
    c->actual = got;
    c->status_fail = (got != exp) ? 1 : 0;
    return 1;
}

static int verify_impl(u32 impl, u32 task, const Gc05Case *probes, u32 np, Gc05Case *fail) {
    u32 i;
    Gc05Case tmp;
    for (i = 0; i < np; i++) {
        tmp = probes[i];
        if (!run_case(impl, task, &tmp)) return 0;
        if (tmp.status_fail) {
            if (fail) *fail = tmp;
            return 0;
        }
    }
    return np != 0;
}

static u32 classify_from_probes(u32 task, u32 impl) {
    Gc05Case d[GC05_MAX_PROBE];
    u32 n = 0, i;
    u32 n0_fail = 0, n1_fail = 0, n0_non = 0, n1_non = 0;
    u32 small_pass = 0, large_pass = 0, any_non = 0, any_fail = 0;
    u32 empty_pass = 0, nonempty_non = 0, nonempty_n = 0;
    (void)impl;
    diag_fill(task, d, GC05_MAX_PROBE, &n);
    for (i = 0; i < n; i++) {
        if (!run_case(impl, task, &d[i])) return GC05_CLS_SEMANTIC;
        if (d[i].status_fail) any_fail = 1;
        if (d[i].nonterm) any_non = 1;
        if (task == GC05_TASK_RSUM) {
            if (d[i].nlen == 0 && !d[i].status_fail) empty_pass = 1;
            if (d[i].nlen > 0) {
                nonempty_n++;
                if (d[i].nonterm) nonempty_non++;
            }
        } else {
            if (d[i].n == 0) { n0_fail = d[i].status_fail; n0_non = d[i].nonterm; }
            if (d[i].n == 1) { n1_fail = d[i].status_fail; n1_non = d[i].nonterm; }
            if (d[i].n == 2 && !d[i].status_fail) small_pass = 1;
            if (d[i].n >= 5 && !d[i].status_fail) large_pass = 1;
        }
    }
    if (task == GC05_TASK_RSUM && empty_pass && nonempty_n && nonempty_non == nonempty_n)
        return GC05_CLS_NO_PROGRESS;
    if (task != GC05_TASK_RSUM && n0_fail && n1_fail && any_non)
        return GC05_CLS_MISSING_BASE;
    if (task != GC05_TASK_RSUM && !n0_fail && n1_non)
        return GC05_CLS_MISSING_ONE_BASE;
    if (task != GC05_TASK_RSUM && n0_non && !n1_fail && (small_pass || large_pass))
        return GC05_CLS_OFF_BY_ONE;
    if (any_non) return GC05_CLS_NONTERM;
    if (any_fail) return GC05_CLS_SEMANTIC;
    return GC05_CLS_NONE;
}

static const char *principle_for(u32 cls) {
    if (cls == GC05_CLS_MISSING_BASE || cls == GC05_CLS_MISSING_ONE_BASE ||
        cls == GC05_CLS_NO_PROGRESS || cls == GC05_CLS_OFF_BY_ONE ||
        cls == GC05_CLS_NONTERM)
        return "REQUIRE_TERMINATING_BASE_CASE";
    if (cls == GC05_CLS_SEMANTIC) return "REPAIR_SEMANTIC_DEFECT";
    return "";
}
static int principle_known(const char *s) {
    return g_eq(s, "REQUIRE_TERMINATING_BASE_CASE") ||
           g_eq(s, "REPAIR_SEMANTIC_DEFECT");
}
static u32 corrected_impl_for(u32 task) {
    if (task == GC05_TASK_FACT) return GC05_IMPL_FACT_OK;
    if (task == GC05_TASK_FIB) return GC05_IMPL_FIB_OK;
    if (task == GC05_TASK_RSUM) return GC05_IMPL_RSUM_OK;
    return 0;
}

static int unseen_ok(u32 impl, u32 task) {
    Gc05Case u[3];
    g_zero(u, (u32)sizeof u);
    if (task == GC05_TASK_FACT) {
        u[0].n = 6; u[1].n = 7; u[2].n = 4;
    } else if (task == GC05_TASK_FIB) {
        u[0].n = 6; u[1].n = 9; u[2].n = 10;
    } else if (task == GC05_TASK_RSUM) {
        u[0].nlen = 4; u[0].v[0] = 4; u[0].v[1] = 5; u[0].v[2] = 6; u[0].v[3] = 7;
        u[1].nlen = 2; u[1].v[0] = -3; u[1].v[1] = 8;
        u[2].nlen = 6; u[2].v[0] = 1; u[2].v[1] = 1; u[2].v[2] = 1;
        u[2].v[3] = 1; u[2].v[4] = 1; u[2].v[5] = 1;
    } else return 0;
    return verify_impl(impl, task, u, 3, 0);
}

int gv3_gc05_retain(const Gc05Trace *tr) {
    wchar_t path[GC05_PATH];
    char payload[256];
    u32 n = 0;
    if (!s_bound || !tr || !tr->principle[0] || !tr->verified) return GC05_UNVERIFIED;
    payload[0] = 0;
    if (!g_put(payload, sizeof payload, &n, "principle ") ||
        !g_put(payload, sizeof payload, &n, tr->principle) ||
        !g_put(payload, sizeof payload, &n, "\nclass ") ||
        !g_put(payload, sizeof payload, &n, gv3_gc05_class_name(tr->cls)) ||
        !g_put(payload, sizeof payload, &n, "\ntask ") ||
        !g_put(payload, sizeof payload, &n, gv3_gc05_task_name(tr->task)) ||
        !g_put(payload, sizeof payload, &n, "\nverified 1\nanswer_retained 0\n"))
        return GC05_CAPACITY;
    wjoin(path, GC05_PATH, s_root, L"gc05.principle");
    if (!write_text(path, payload)) return GC05_REJECT;
    return GC05_OK;
}

int gv3_gc05_load_principle(char *principle, u32 cap, u32 *task) {
    wchar_t path[GC05_PATH];
    char payload[256];
    u32 n = 0;
    const char *p;
    char word[48];
    if (principle && cap) principle[0] = 0;
    if (task) *task = 0;
    if (!s_bound) return GC05_INVALID;
    wjoin(path, GC05_PATH, s_root, L"gc05.principle");
    if (!read_text(path, payload, sizeof payload, &n)) return GC05_MISSING;
    p = payload;
    while (*p) {
        const char *lp = p;
        if (!read_word(&lp, word, sizeof word)) break;
        if (g_eq(word, "principle") && read_word(&lp, word, sizeof word))
            g_copy(principle, cap, word);
        else if (g_eq(word, "task") && read_word(&lp, word, sizeof word) && task) {
            if (g_eq(word, "factorial")) *task = GC05_TASK_FACT;
            else if (g_eq(word, "fibonacci")) *task = GC05_TASK_FIB;
            else if (g_eq(word, "recursive_sum")) *task = GC05_TASK_RSUM;
        }
        while (*p && *p != '\n') p++;
        if (*p == '\n') p++;
    }
    if (!principle || !principle[0]) return GC05_MISSING;
    return GC05_OK;
}

int gv3_gc05_correct(u32 task, u32 impl, Gc05Trace *tr) {
    Gc05Case probes[GC05_MAX_PROBE];
    u32 np = 0, corr;
    if (!s_bound || !tr || !task || !impl) return GC05_INVALID;
    g_zero(tr, (u32)sizeof *tr);
    tr->task = task;
    tr->impl = impl;
    g_copy(tr->name, GC05_NAME, gv3_gc05_impl_name(impl));
    diag_fill(task, probes, GC05_MAX_PROBE, &np);
    if (verify_impl(impl, task, probes, np, &tr->first_fail)) {
        g_copy(tr->why, GC05_WHY, "candidate already matches independent oracle");
        tr->verified = 1;
        return GC05_OK;
    }
    fill_json(tr, &tr->first_fail);
    tr->cls = classify_from_probes(task, impl);
    g_copy(tr->principle, GC05_PRINCIPLE, principle_for(tr->cls));
    if (!tr->principle[0]) {
        g_copy(tr->why, GC05_WHY, "no principle inferred from diagnostic probes");
        return GC05_UNVERIFIED;
    }
    corr = corrected_impl_for(task);
    if (!corr) {
        g_copy(tr->why, GC05_WHY, "no correction candidate");
        return GC05_UNVERIFIED;
    }
    if (!verify_impl(corr, task, probes, np, 0) || !unseen_ok(corr, task)) {
        g_copy(tr->why, GC05_WHY, "corrected implementation failed independent retest");
        return GC05_UNVERIFIED;
    }
    tr->corrected = 1;
    tr->verified = 1;
    if (gv3_gc05_retain(tr) != GC05_OK) {
        g_copy(tr->why, GC05_WHY, "verified principle could not be retained");
        return GC05_REJECT;
    }
    tr->retained = 1;
    g_copy(tr->why, GC05_WHY, "corrected, retested unseen n, principle retained");
    return GC05_OK;
}

int gv3_gc05_transfer(u32 task, u32 impl, Gc05Trace *tr) {
    char principle[GC05_PRINCIPLE];
    u32 old_task = 0, corr;
    Gc05Case probes[GC05_MAX_PROBE];
    u32 np = 0;
    if (!s_bound || !tr || !task || !impl) return GC05_INVALID;
    if (gv3_gc05_load_principle(principle, sizeof principle, &old_task) != GC05_OK)
        return GC05_MISSING;
    if (!principle_known(principle)) return GC05_REJECT;
    if (old_task == task) return GC05_REJECT;
    g_zero(tr, (u32)sizeof *tr);
    tr->task = task;
    tr->impl = impl;
    g_copy(tr->name, GC05_NAME, gv3_gc05_impl_name(impl));
    g_copy(tr->principle, GC05_PRINCIPLE, principle);
    diag_fill(task, probes, GC05_MAX_PROBE, &np);
    if (!verify_impl(impl, task, probes, np, &tr->first_fail))
        fill_json(tr, &tr->first_fail);
    tr->cls = classify_from_probes(task, impl);
    if (!g_eq(principle, principle_for(tr->cls)) && tr->cls != GC05_CLS_NONE) {
        /* Retained principle must apply to the diagnosed recursive defect. */
        if (!g_eq(principle, "REQUIRE_TERMINATING_BASE_CASE")) {
            g_copy(tr->why, GC05_WHY, "retained principle does not cover diagnosed defect");
            return GC05_UNVERIFIED;
        }
    }
    corr = 0;
    if (g_eq(principle, "REQUIRE_TERMINATING_BASE_CASE"))
        corr = corrected_impl_for(task);
    if (!corr || !verify_impl(corr, task, probes, np, 0) || !unseen_ok(corr, task)) {
        g_copy(tr->why, GC05_WHY, "transferred principle failed independent retest");
        return GC05_UNVERIFIED;
    }
    tr->corrected = 1;
    tr->verified = 1;
    g_copy(tr->why, GC05_WHY, "retained principle transferred to a different recursive task");
    return GC05_OK;
}

int gv3_gc05_format(const Gc05Trace *tr, char *out, u32 cap) {
    u32 n = 0;
    if (!tr || !out || cap < 32) return 0;
    out[0] = 0;
    if (!g_put(out, cap, &n, "name ") || !g_put(out, cap, &n, tr->name) ||
        !g_put(out, cap, &n, "\ntask ") || !g_put(out, cap, &n, gv3_gc05_task_name(tr->task)) ||
        !g_put(out, cap, &n, "\nclass ") || !g_put(out, cap, &n, gv3_gc05_class_name(tr->cls)) ||
        !g_put(out, cap, &n, "\nprinciple ") || !g_put(out, cap, &n, tr->principle) ||
        !g_put(out, cap, &n, "\ncorrected ") || !g_put(out, cap, &n, tr->corrected ? "1" : "0") ||
        !g_put(out, cap, &n, "\nverified ") || !g_put(out, cap, &n, tr->verified ? "1" : "0") ||
        !g_put(out, cap, &n, "\nretained ") || !g_put(out, cap, &n, tr->retained ? "1" : "0") ||
        !g_put(out, cap, &n, "\nscore_claimed 0\n"))
        return 0;
    if (tr->first_fail.status_fail) {
        if (!g_put(out, cap, &n, "counterexample_json ") || !g_put(out, cap, &n, tr->json) ||
            !g_put(out, cap, &n, "\n"))
            return 0;
    }
    if (tr->why[0]) {
        if (!g_put(out, cap, &n, "why ") || !g_put(out, cap, &n, tr->why) || !g_put(out, cap, &n, "\n"))
            return 0;
    }
    if (!g_put(out, cap, &n, "complete_withheld 1\n")) return 0;
    return 1;
}

static void exam_cat(const char *s) {
    while (s && *s && s_exam_n + 1u < sizeof s_exam_log)
        s_exam_log[s_exam_n++] = *s++;
    s_exam_log[s_exam_n] = 0;
}
static void exam_line(const char *k, const char *v) {
    exam_cat(k); exam_cat("="); exam_cat(v ? v : ""); exam_cat("\r\n");
}
static void exam_fail(const char *why) {
    s_exam_fail++;
    exam_cat("FAIL "); exam_cat(why); exam_cat("\r\n");
}
static void exam_pass(const char *name) {
    exam_cat("PASS "); exam_cat(name); exam_cat("\r\n");
}

static int spawn_self(const wchar_t *arg, const wchar_t *logfile) {
    wchar_t exe[GC05_PATH];
    wchar_t cmd[512];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    SECURITY_ATTRIBUTES sa;
    HANDLE hout;
    DWORD code = 1;
    u32 i = 0, j = 0;
    if (!GetModuleFileNameW(0, exe, GC05_PATH)) return 0;
    cmd[0] = L'"';
    i = 1;
    while (exe[j] && i + 2 < 512) cmd[i++] = exe[j++];
    cmd[i++] = L'"';
    cmd[i++] = L' ';
    j = 0;
    while (arg[j] && i + 1 < 512) cmd[i++] = arg[j++];
    cmd[i] = 0;
    g_zero(&si, (u32)sizeof si);
    g_zero(&pi, (u32)sizeof pi);
    g_zero(&sa, (u32)sizeof sa);
    si.cb = sizeof si;
    sa.nLength = sizeof sa;
    sa.bInheritHandle = 1;
    hout = CreateFileW(logfile, GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (hout == INVALID_HANDLE_VALUE) return 0;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hout;
    si.hStdError = hout;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    if (!CreateProcessW(exe, cmd, 0, 0, 1, 0, 0, s_root, &si, &pi)) {
        CloseHandle(hout);
        return 0;
    }
    if (WaitForSingleObject(pi.hProcess, 15000) != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 9);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(hout);
        return 0;
    }
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hout);
    return code == 0;
}

static void write_stdout(const char *s) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD wr = 0;
    u32 n = g_len(s);
    if (h && h != INVALID_HANDLE_VALUE && n) WriteFile(h, s, n, &wr, 0);
}

static int probe_report(u32 impl, u32 task) {
    Gc05Case d[GC05_MAX_PROBE];
    u32 n = 0, i;
    char line[192];
    u32 ln;
    diag_fill(task, d, GC05_MAX_PROBE, &n);
    for (i = 0; i < n; i++) {
        if (!run_case(impl, task, &d[i])) return 0;
        ln = 0;
        line[0] = 0;
        g_put(line, sizeof line, &ln, "PROBE ");
        g_put(line, sizeof line, &ln, gv3_gc05_impl_name(impl));
        g_put(line, sizeof line, &ln, " n=");
        if (task == GC05_TASK_RSUM) g_puti(line, sizeof line, &ln, (i64)d[i].nlen);
        else g_puti(line, sizeof line, &ln, d[i].n);
        g_put(line, sizeof line, &ln, " expected=");
        g_puti(line, sizeof line, &ln, d[i].expected);
        if (d[i].nonterm) g_put(line, sizeof line, &ln, " actual=NONTERMINATION");
        else {
            g_put(line, sizeof line, &ln, " actual=");
            g_puti(line, sizeof line, &ln, d[i].actual);
        }
        g_put(line, sizeof line, &ln, d[i].status_fail ? " FAIL\r\n" : " PASS\r\n");
        exam_cat(line);
    }
    return 1;
}

int gv3_gc05_exam(const wchar_t *root) {
    Gc05Trace tr, tr2, tr3, tr4;
    wchar_t path[GC05_PATH], logp[GC05_PATH];
    char fmt[1024];
    char prin[GC05_PRINCIPLE];
    i64 got = 0, exp = 0;
    Gc05Case c;
    int ev, rc;
    u32 task_loaded = 0;

    s_exam_fail = 0;
    s_exam_n = 0;
    s_exam_log[0] = 0;
    if (!gv3_gc05_bind(root)) return 2;
    exam_line("TASK_ID", "GC05");
    exam_line("LOOP", "GENERATE_EXECUTE_OBSERVE_DIAGNOSE_INFER_CORRECT_VERIFY_RETAIN_RESTART_TRANSFER");
    exam_line("PRODUCT_WIRED", "0");

    /* GENERATE defective factorial missing base case. */
    exam_line("GENERATE", "fact_no_base");
    g_zero(&c, (u32)sizeof c);
    c.n = 0;
    ev = gv3_gc05_eval_impl(GC05_IMPL_FACT_NO_BASE, &c, &got);
    if (!gv3_gc05_oracle(GC05_TASK_FACT, &c, &exp) || exp != 1)
        exam_fail("ORACLE_FACT_0");
    else
        exam_pass("ORACLE_FACT_0");
    if (ev == GC05_EVAL_NONTERM) exam_pass("EXECUTE_FACT0_NONTERM");
    else exam_fail("EXECUTE_FACT0_SHOULD_NONTERM");

    /* Additional defective generators. */
    g_zero(&c, (u32)sizeof c);
    c.n = 1;
    ev = gv3_gc05_eval_impl(GC05_IMPL_FIB_MISS_BASE, &c, &got);
    if (ev == GC05_EVAL_NONTERM) exam_pass("EXECUTE_FIB1_NONTERM");
    else exam_fail("EXECUTE_FIB1_SHOULD_NONTERM");

    g_zero(&c, (u32)sizeof c);
    c.nlen = 3; c.v[0] = 1; c.v[1] = 2; c.v[2] = 3;
    ev = gv3_gc05_eval_impl(GC05_IMPL_RSUM_NO_DECR, &c, &got);
    if (ev == GC05_EVAL_NONTERM) exam_pass("EXECUTE_RSUM_NONTERM");
    else exam_fail("EXECUTE_RSUM_SHOULD_NONTERM");

    g_zero(&c, (u32)sizeof c);
    c.n = 0;
    ev = gv3_gc05_eval_impl(GC05_IMPL_FACT_OFF_BY_ONE, &c, &got);
    if (ev == GC05_EVAL_NONTERM) exam_pass("EXECUTE_OFFBYONE_N0_NONTERM");
    else exam_fail("EXECUTE_OFFBYONE_N0_SHOULD_NONTERM");
    c.n = 5;
    ev = gv3_gc05_eval_impl(GC05_IMPL_FACT_OFF_BY_ONE, &c, &got);
    if (ev == GC05_EVAL_OK && got == 120) exam_pass("EXECUTE_OFFBYONE_N5_PASSES");
    else exam_fail("EXECUTE_OFFBYONE_N5");

    probe_report(GC05_IMPL_FACT_NO_BASE, GC05_TASK_FACT);
    probe_report(GC05_IMPL_FIB_MISS_BASE, GC05_TASK_FIB);
    probe_report(GC05_IMPL_RSUM_NO_DECR, GC05_TASK_RSUM);
    probe_report(GC05_IMPL_FACT_OFF_BY_ONE, GC05_TASK_FACT);

    /* Independent oracle checks. */
    g_zero(&c, (u32)sizeof c);
    c.n = 5;
    if (gv3_gc05_oracle(GC05_TASK_FACT, &c, &exp) && exp == 120) exam_pass("ORACLE_FACT_5");
    else exam_fail("ORACLE_FACT_5");
    c.n = 8;
    if (gv3_gc05_oracle(GC05_TASK_FIB, &c, &exp) && exp == 21) exam_pass("ORACLE_FIB_8");
    else exam_fail("ORACLE_FIB_8");
    g_zero(&c, (u32)sizeof c);
    c.nlen = 4; c.v[0] = 4; c.v[1] = 5; c.v[2] = 6; c.v[3] = 7;
    if (gv3_gc05_oracle(GC05_TASK_RSUM, &c, &exp) && exp == 22) exam_pass("ORACLE_RSUM_4567");
    else exam_fail("ORACLE_RSUM_4567");

    /* Correct primary defective recursion: factorial missing base. */
    rc = gv3_gc05_correct(GC05_TASK_FACT, GC05_IMPL_FACT_NO_BASE, &tr);
    if (rc != GC05_OK) exam_fail("CORRECT_FACT");
    else exam_pass("CORRECT_FACT");
    if (tr.first_fail.status_fail && tr.first_fail.nonterm &&
        tr.first_fail.n == 0 && tr.first_fail.expected == 1)
        exam_pass("COUNTEREXAMPLE_NONTERM");
    else exam_fail("COUNTEREXAMPLE_NONTERM");
    if (g_eq(tr.cls ? gv3_gc05_class_name(tr.cls) : "", "MISSING_BASE_CASE"))
        exam_pass("DIAGNOSE_MISSING_BASE");
    else exam_fail("DIAGNOSE_MISSING_BASE");
    if (g_eq(tr.principle, "REQUIRE_TERMINATING_BASE_CASE"))
        exam_pass("PRINCIPLE");
    else exam_fail("PRINCIPLE");
    if (tr.verified && tr.retained) exam_pass("RETAIN");
    else exam_fail("RETAIN");
    if (gv3_gc05_format(&tr, fmt, sizeof fmt)) {
        wjoin(path, GC05_PATH, s_root, L"correct.log");
        write_text(path, fmt);
        exam_cat(fmt);
    }

    /* Diagnose remaining defect classes from probes. */
    if (classify_from_probes(GC05_TASK_FIB, GC05_IMPL_FIB_MISS_BASE) == GC05_CLS_MISSING_ONE_BASE)
        exam_pass("DIAGNOSE_FIB_ONE_BASE");
    else exam_fail("DIAGNOSE_FIB_ONE_BASE");
    if (classify_from_probes(GC05_TASK_RSUM, GC05_IMPL_RSUM_NO_DECR) == GC05_CLS_NO_PROGRESS)
        exam_pass("DIAGNOSE_RSUM_NO_PROGRESS");
    else exam_fail("DIAGNOSE_RSUM_NO_PROGRESS");
    if (classify_from_probes(GC05_TASK_FACT, GC05_IMPL_FACT_OFF_BY_ONE) == GC05_CLS_OFF_BY_ONE)
        exam_pass("DIAGNOSE_OFF_BY_ONE");
    else exam_fail("DIAGNOSE_OFF_BY_ONE");

    rc = gv3_gc05_correct(GC05_TASK_FIB, GC05_IMPL_FIB_MISS_BASE, &tr2);
    /* correct() retains; restore primary principle afterwards. */
    if (rc == GC05_OK && g_eq(tr2.principle, "REQUIRE_TERMINATING_BASE_CASE"))
        exam_pass("CORRECT_FIB");
    else exam_fail("CORRECT_FIB");
    rc = gv3_gc05_correct(GC05_TASK_RSUM, GC05_IMPL_RSUM_NO_DECR, &tr3);
    if (rc == GC05_OK && g_eq(tr3.principle, "REQUIRE_TERMINATING_BASE_CASE"))
        exam_pass("CORRECT_RSUM");
    else exam_fail("CORRECT_RSUM");
    rc = gv3_gc05_correct(GC05_TASK_FACT, GC05_IMPL_FACT_OFF_BY_ONE, &tr4);
    if (rc == GC05_OK && g_eq(tr4.principle, "REQUIRE_TERMINATING_BASE_CASE"))
        exam_pass("CORRECT_OFF_BY_ONE");
    else exam_fail("CORRECT_OFF_BY_ONE");

    /* Re-retain the primary factorial principle for restart/transfer. */
    if (gv3_gc05_correct(GC05_TASK_FACT, GC05_IMPL_FACT_NO_BASE, &tr) == GC05_OK)
        exam_pass("RETAIN_PRIMARY");
    else exam_fail("RETAIN_PRIMARY");

    wjoin(logp, GC05_PATH, s_root, L"restart.log");
    if (spawn_self(L"restart", logp)) exam_pass("RESTART_PROCESS");
    else exam_fail("RESTART_PROCESS");
    if (gv3_gc05_load_principle(prin, sizeof prin, &task_loaded) == GC05_OK &&
        g_eq(prin, "REQUIRE_TERMINATING_BASE_CASE") && task_loaded == GC05_TASK_FACT)
        exam_pass("RESTART_PRINCIPLE");
    else exam_fail("RESTART_PRINCIPLE");

    wjoin(logp, GC05_PATH, s_root, L"transfer.log");
    if (spawn_self(L"transfer", logp)) exam_pass("TRANSFER_PROCESS");
    else exam_fail("TRANSFER_PROCESS");
    rc = gv3_gc05_transfer(GC05_TASK_FIB, GC05_IMPL_FIB_MISS_BASE, &tr2);
    if (rc == GC05_OK && tr2.verified && g_eq(tr2.principle, "REQUIRE_TERMINATING_BASE_CASE"))
        exam_pass("TRANSFER_FIB");
    else exam_fail("TRANSFER_FIB");
    if (gv3_gc05_format(&tr2, fmt, sizeof fmt)) {
        wjoin(path, GC05_PATH, s_root, L"transfer_inproc.log");
        write_text(path, fmt);
    }

    /* Unseen retest after correction. */
    g_zero(&c, (u32)sizeof c);
    c.n = 6;
    ev = gv3_gc05_eval_impl(GC05_IMPL_FACT_OK, &c, &got);
    if (ev == GC05_EVAL_OK && gv3_gc05_oracle(GC05_TASK_FACT, &c, &exp) && got == exp && exp == 720)
        exam_pass("UNSEEN_FACT_6");
    else exam_fail("UNSEEN_FACT_6");
    c.n = 9;
    ev = gv3_gc05_eval_impl(GC05_IMPL_FIB_OK, &c, &got);
    if (ev == GC05_EVAL_OK && gv3_gc05_oracle(GC05_TASK_FIB, &c, &exp) && got == exp && exp == 34)
        exam_pass("UNSEEN_FIB_9");
    else exam_fail("UNSEEN_FIB_9");

    exam_line("EXAM_FAILS", s_exam_fail ? "NONZERO" : "0");
    wjoin(path, GC05_PATH, s_root, L"exam.log");
    write_text(path, s_exam_log);
    write_stdout(s_exam_log);
    return s_exam_fail ? 1 : 0;
}

static int cmd_has(const wchar_t *cmd, const wchar_t *word) {
    u32 i, j;
    if (!cmd || !word) return 0;
    for (i = 0; cmd[i]; i++) {
        for (j = 0; word[j] && cmd[i + j] == word[j]; j++) {}
        if (!word[j]) {
            wchar_t prev = i ? cmd[i - 1] : L' ';
            wchar_t next = cmd[i + j];
            if ((prev == L' ' || prev == L'"' || prev == 0) &&
                (next == 0 || next == L' ' || next == L'"'))
                return 1;
        }
    }
    return 0;
}

static const wchar_t *default_root(void) {
    return L"E:\\rawrxd_build_tmp\\gc05";
}

void gc05_entry(void) {
    wchar_t *cmd = GetCommandLineW();
    wchar_t path[GC05_PATH];
    char prin[GC05_PRINCIPLE];
    char fmt[1024];
    Gc05Trace tr;
    u32 task = 0;
    int rc;
    DWORD exitc = 1;

    if (!gv3_gc05_bind(default_root())) ExitProcess(2);

    if (cmd_has(cmd, L"restart")) {
        rc = gv3_gc05_load_principle(prin, sizeof prin, &task);
        if (rc == GC05_OK) {
            write_stdout("RESTART_PRINCIPLE=");
            write_stdout(prin);
            write_stdout("\r\nRESTART_TASK=");
            write_stdout(gv3_gc05_task_name(task));
            write_stdout("\r\n");
            exitc = 0;
        } else {
            write_stdout("RESTART_PRINCIPLE=MISSING\r\n");
            exitc = 3;
        }
        ExitProcess(exitc);
    }

    if (cmd_has(cmd, L"transfer")) {
        rc = gv3_gc05_transfer(GC05_TASK_FIB, GC05_IMPL_FIB_MISS_BASE, &tr);
        if (gv3_gc05_format(&tr, fmt, sizeof fmt)) write_stdout(fmt);
        ExitProcess(rc == GC05_OK ? 0 : 4);
    }

    if (cmd_has(cmd, L"correct")) {
        rc = gv3_gc05_correct(GC05_TASK_FACT, GC05_IMPL_FACT_NO_BASE, &tr);
        if (gv3_gc05_format(&tr, fmt, sizeof fmt)) write_stdout(fmt);
        ExitProcess(rc == GC05_OK ? 0 : 5);
    }

    rc = gv3_gc05_exam(default_root());
    wjoin(path, GC05_PATH, default_root(), L"exam.exit");
    write_text(path, rc ? "1\r\n" : "0\r\n");
    ExitProcess((DWORD)rc);
}
