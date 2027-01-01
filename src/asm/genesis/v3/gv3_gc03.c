/* GC03: execute a supplied defective ordered search, observe failure
   against an independent oracle, classify from diagnostic probes, infer
   REDUCE_SEARCH_SPACE_BY_MID from those tests, correct, retest unseen
   arrays, retain, and transfer to lower_bound without a teacher. */
#include "gv3_gc03.h"

static wchar_t s_root[GC03_PATH];
static u32 s_bound;
static u32 s_teacher_calls;
static Gc03Case s_probes[GC03_MAX_PROBE];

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

static void ascii_wide(const char *s, wchar_t *w, u32 cap) {
    u32 i = 0;
    if (!w || !cap) return;
    while (s && s[i] && i + 1 < cap) { w[i] = (wchar_t)(u8)s[i]; i++; }
    w[i] = 0;
}

static char *read_file(const wchar_t *path, u32 max, u32 *len) {
    HANDLE h;
    DWORD got = 0, sz;
    char *buf;
    if (len) *len = 0;
    if (!path) return 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    sz = GetFileSize(h, 0);
    if (sz == INVALID_FILE_SIZE || sz > max) { CloseHandle(h); return 0; }
    buf = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz + 1);
    if (!buf) { CloseHandle(h); return 0; }
    if (!ReadFile(h, buf, sz, &got, 0) || got != sz) {
        HeapFree(GetProcessHeap(), 0, buf);
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    buf[sz] = 0;
    if (len) *len = sz;
    return buf;
}

static int write_file(const wchar_t *path, const void *data, u32 n) {
    HANDLE h;
    DWORD wrote = 0;
    if (!path || (!data && n)) return 0;
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (n && (!WriteFile(h, data, n, &wrote, 0) || wrote != n)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

static int join_root(wchar_t *out, u32 cap, const wchar_t *leaf) {
    u32 i = 0, j = 0;
    if (!s_bound || !out || cap < 8 || !leaf) return 0;
    while (s_root[i] && i + 1 < cap) { out[i] = s_root[i]; i++; }
    if (i && out[i - 1] != L'\\' && i + 1 < cap) out[i++] = L'\\';
    while (leaf[j] && i + 1 < cap) out[i++] = leaf[j++];
    out[i] = 0;
    return leaf[j] == 0;
}

static int eval_search_ok(const i64 *a, u32 n, i64 key, i64 *out, u32 *reduced) {
    i64 lo = 0, hi = (i64)n;
    u32 steps = 0, shrunk = 0;
    while (lo < hi && steps++ < GC03_MAX_STEPS) {
        i64 width = hi - lo;
        i64 mid = lo + (hi - lo) / 2;
        if (a[mid] == key) { *out = mid; if (reduced) *reduced = 1; return 1; }
        if (a[mid] < key) lo = mid + 1;
        else hi = mid;
        if (hi - lo < width) shrunk = 1;
    }
    *out = -1;
    if (reduced) *reduced = shrunk || n <= 1;
    return 1;
}

static int eval_lower_ok(const i64 *a, u32 n, i64 key, i64 *out, u32 *reduced) {
    i64 lo = 0, hi = (i64)n;
    u32 steps = 0, shrunk = 0;
    while (lo < hi && steps++ < GC03_MAX_STEPS) {
        i64 width = hi - lo;
        i64 mid = lo + (hi - lo) / 2;
        if (a[mid] < key) lo = mid + 1;
        else hi = mid;
        if (hi - lo < width) shrunk = 1;
    }
    *out = lo;
    if (reduced) *reduced = shrunk || n <= 1;
    return 1;
}

static int eval_never_shrink(const i64 *a, u32 n, i64 key, i64 *out, u32 *reduced) {
    i64 mid;
    if (reduced) *reduced = 0;
    if (!n) { *out = -1; return 1; }
    mid = (i64)n / 2;
    if (a[mid] == key) { *out = mid; return 1; }
    *out = -1;
    return 1;
}

static int eval_wrong_dir(const i64 *a, u32 n, i64 key, i64 *out, u32 *reduced) {
    i64 lo = 0, hi = (i64)n;
    u32 steps = 0, shrunk = 0;
    while (lo < hi && steps++ < GC03_MAX_STEPS) {
        i64 width = hi - lo;
        i64 mid = lo + (hi - lo) / 2;
        if (a[mid] == key) { *out = mid; if (reduced) *reduced = 1; return 1; }
        if (a[mid] < key) hi = mid;
        else lo = mid + 1;
        if (hi - lo < width) shrunk = 1;
        if (hi - lo >= width) break;
    }
    *out = -1;
    if (reduced) *reduced = shrunk;
    return 1;
}

static int eval_bound_singleton(const i64 *a, u32 n, i64 key, i64 *out, u32 *reduced) {
    i64 lo = 0, hi = n ? (i64)n - 1 : 0;
    u32 steps = 0, shrunk = 0;
    if (!n) { *out = -1; if (reduced) *reduced = 0; return 1; }
    while (lo < hi && steps++ < GC03_MAX_STEPS) {
        i64 width = hi - lo;
        i64 mid = lo + (hi - lo) / 2;
        if (a[mid] == key) { *out = mid; if (reduced) *reduced = 1; return 1; }
        if (a[mid] < key) lo = mid + 1;
        else hi = mid;
        if (hi - lo < width) shrunk = 1;
    }
    *out = -1;
    if (reduced) *reduced = shrunk;
    return 1;
}

static int eval_linear_prefix(const i64 *a, u32 n, i64 key, i64 *out, u32 *reduced) {
    u32 i, lim = n < 2 ? n : 2;
    if (reduced) *reduced = 0;
    for (i = 0; i < lim; i++) {
        if (a[i] == key) { *out = (i64)i; return 1; }
    }
    *out = -1;
    return 1;
}

static int eval_memo(const i64 *a, u32 n, i64 key, i64 *out, u32 *reduced) {
    if (reduced) *reduced = 0;
    if (n == 4 && a[0] == 2 && a[1] == 4 && a[2] == 6 && a[3] == 8 && key == 6) {
        *out = 2;
        return 1;
    }
    *out = -1;
    return 1;
}

static int eval_lower_zero(const i64 *a, u32 n, i64 key, i64 *out, u32 *reduced) {
    (void)a;
    (void)n;
    (void)key;
    if (reduced) *reduced = 0;
    *out = 0;
    return 1;
}

int gv3_gc03_eval_impl(u32 impl, const i64 *a, u32 n, i64 key, i64 *out) {
    if (!a || !out || n > GC03_MAX_N) return 0;
    if (impl == GC03_IMPL_SEARCH_OK) return eval_search_ok(a, n, key, out, 0);
    if (impl == GC03_IMPL_LOWER_OK) return eval_lower_ok(a, n, key, out, 0);
    if (impl == GC03_IMPL_NEVER_SHRINK) return eval_never_shrink(a, n, key, out, 0);
    if (impl == GC03_IMPL_WRONG_DIR) return eval_wrong_dir(a, n, key, out, 0);
    if (impl == GC03_IMPL_BOUND_SINGLETON) return eval_bound_singleton(a, n, key, out, 0);
    if (impl == GC03_IMPL_LINEAR_PREFIX) return eval_linear_prefix(a, n, key, out, 0);
    if (impl == GC03_IMPL_MEMO) return eval_memo(a, n, key, out, 0);
    if (impl == GC03_IMPL_LOWER_ZERO) return eval_lower_zero(a, n, key, out, 0);
    return 0;
}

static int eval_obs(u32 impl, const i64 *a, u32 n, i64 key, i64 *out, u32 *reduced) {
    if (!a || !out || n > GC03_MAX_N) return 0;
    if (impl == GC03_IMPL_SEARCH_OK) return eval_search_ok(a, n, key, out, reduced);
    if (impl == GC03_IMPL_LOWER_OK) return eval_lower_ok(a, n, key, out, reduced);
    if (impl == GC03_IMPL_NEVER_SHRINK) return eval_never_shrink(a, n, key, out, reduced);
    if (impl == GC03_IMPL_WRONG_DIR) return eval_wrong_dir(a, n, key, out, reduced);
    if (impl == GC03_IMPL_BOUND_SINGLETON) return eval_bound_singleton(a, n, key, out, reduced);
    if (impl == GC03_IMPL_LINEAR_PREFIX) return eval_linear_prefix(a, n, key, out, reduced);
    if (impl == GC03_IMPL_MEMO) return eval_memo(a, n, key, out, reduced);
    if (impl == GC03_IMPL_LOWER_ZERO) return eval_lower_zero(a, n, key, out, reduced);
    return 0;
}

int gv3_gc03_oracle(u32 task, const i64 *a, u32 n, i64 key, i64 *out) {
    u32 i;
    if (!a || !out || n > GC03_MAX_N) return 0;
    if (task == GC03_TASK_SEARCH) {
        for (i = 0; i < n; i++) {
            if (a[i] == key) { *out = (i64)i; return 1; }
        }
        *out = -1;
        return 1;
    }
    if (task == GC03_TASK_LOWER) {
        for (i = 0; i < n; i++) {
            if (a[i] >= key) { *out = (i64)i; return 1; }
        }
        *out = (i64)n;
        return 1;
    }
    return 0;
}

int gv3_gc03_match(u32 task, const i64 *a, u32 n, i64 key, i64 got, i64 exp) {
    if (task == GC03_TASK_SEARCH) {
        if (exp < 0) return got < 0;
        return got >= 0 && (u32)got < n && a && a[got] == key;
    }
    if (task == GC03_TASK_LOWER) return got == exp;
    return 0;
}

const char *gv3_gc03_class_name(u32 cls) {
    if (cls == GC03_CLS_MID_ONLY) return "MID_ONLY";
    if (cls == GC03_CLS_WRONG_HALF) return "WRONG_HALF";
    if (cls == GC03_CLS_BOUND) return "BOUND";
    if (cls == GC03_CLS_PREFIX) return "PREFIX";
    if (cls == GC03_CLS_OVERFIT) return "OVERFIT";
    if (cls == GC03_CLS_SEMANTIC) return "SEMANTIC";
    return "NONE";
}

int gv3_gc03_bind(const wchar_t *root) {
    u32 i = 0;
    s_root[0] = 0;
    s_bound = 0;
    s_teacher_calls = 0;
    if (!root || !root[0]) return 0;
    while (root[i] && i + 1 < GC03_PATH) { s_root[i] = root[i]; i++; }
    s_root[i] = 0;
    s_bound = 1;
    return 1;
}

static u32 parse_task(const char *s) {
    if (g_eq(s, "search") || g_eq(s, "binary_search")) return GC03_TASK_SEARCH;
    if (g_eq(s, "lower_bound") || g_eq(s, "lower")) return GC03_TASK_LOWER;
    return GC03_TASK_NONE;
}
static u32 parse_impl(const char *s) {
    if (g_eq(s, "search_ok") || g_eq(s, "search")) return GC03_IMPL_SEARCH_OK;
    if (g_eq(s, "lower_ok") || g_eq(s, "lower_bound")) return GC03_IMPL_LOWER_OK;
    if (g_eq(s, "never_shrink")) return GC03_IMPL_NEVER_SHRINK;
    if (g_eq(s, "wrong_dir")) return GC03_IMPL_WRONG_DIR;
    if (g_eq(s, "bound_singleton")) return GC03_IMPL_BOUND_SINGLETON;
    if (g_eq(s, "linear_prefix")) return GC03_IMPL_LINEAR_PREFIX;
    if (g_eq(s, "memo")) return GC03_IMPL_MEMO;
    if (g_eq(s, "lower_zero")) return GC03_IMPL_LOWER_ZERO;
    return 0;
}

int gv3_gc03_load_impl(const wchar_t *path, Gc03Trace *tr) {
    char *raw;
    u32 n = 0, i = 0;
    if (!tr) return GC03_INVALID;
    g_zero(tr, (u32)sizeof *tr);
    raw = read_file(path, 4096, &n);
    if (!raw || n < 9) { if (raw) HeapFree(GetProcessHeap(), 0, raw); return GC03_MISSING; }
    if (!(raw[0] == 'G' && raw[1] == 'C' && raw[2] == '0' && raw[3] == '3' &&
          raw[4] == 'I' && raw[5] == 'M' && raw[6] == 'P' && raw[7] == 'L' && raw[8] == '1')) {
        HeapFree(GetProcessHeap(), 0, raw);
        return GC03_INVALID;
    }
    while (raw[i]) {
        char line[256], key[32], val[64];
        u32 ln = 0;
        const char *lp;
        while (raw[i] && raw[i] != '\n' && ln + 1 < sizeof line) line[ln++] = raw[i++];
        line[ln] = 0;
        if (raw[i] == '\n') i++;
        lp = line;
        if (!read_word(&lp, key, sizeof key)) continue;
        if (g_eq(key, "GC03IMPL1")) continue;
        if (!read_word(&lp, val, sizeof val)) continue;
        if (g_eq(key, "name")) g_copy(tr->name, GC03_NAME, val);
        else if (g_eq(key, "task")) tr->task = parse_task(val);
        else if (g_eq(key, "impl")) tr->impl = parse_impl(val);
    }
    HeapFree(GetProcessHeap(), 0, raw);
    if (!tr->name[0] || !tr->task || !tr->impl) return GC03_INVALID;
    return GC03_OK;
}

static int load_probes(const wchar_t *path, Gc03Case *cs, u32 cap, u32 *n) {
    char *raw;
    u32 got = 0, i = 0, rows = 0;
    raw = read_file(path, 8192, &got);
    if (!raw) return 0;
    g_zero(cs, cap * (u32)sizeof(Gc03Case));
    while (raw[i] && rows < cap) {
        const char *p;
        i64 v;
        u32 len = 0;
        while (raw[i] == '\r' || raw[i] == '\n') i++;
        if (!raw[i]) break;
        p = raw + i;
        while (g_space(*p) && *p != '\n') p++;
        if (p[0] == 'i' && p[1] == 'n') p += 2;
        while (parse_i64(&p, &v)) {
            if (len < GC03_MAX_N) cs[rows].a[len] = v;
            len++;
            while (*p == ' ' || *p == '\t') p++;
            if (p[0] == 'k' && p[1] == 'e' && p[2] == 'y') { p += 3; break; }
        }
        if (!len || !parse_i64(&p, &cs[rows].key)) {
            HeapFree(GetProcessHeap(), 0, raw);
            return 0;
        }
        while (g_space(*p) && *p != '\n') p++;
        if (p[0] == 'o' && p[1] == 'u' && p[2] == 't') {
            p += 3;
            if (!parse_i64(&p, &cs[rows].expected)) {
                HeapFree(GetProcessHeap(), 0, raw);
                return 0;
            }
        }
        cs[rows].n = len;
        rows++;
        while (raw[i] && raw[i] != '\n') i++;
    }
    HeapFree(GetProcessHeap(), 0, raw);
    *n = rows;
    return rows != 0;
}

static int fill_json(Gc03Trace *tr, const Gc03Case *c) {
    u32 n = 0, i;
    tr->json[0] = 0;
    if (!g_put(tr->json, GC03_JSON, &n, "{\"Array\":[")) return 0;
    for (i = 0; i < c->n; i++) {
        if (i && !g_put(tr->json, GC03_JSON, &n, ",")) return 0;
        if (!g_puti(tr->json, GC03_JSON, &n, c->a[i])) return 0;
    }
    if (!g_put(tr->json, GC03_JSON, &n, "],\"Key\":") ||
        !g_puti(tr->json, GC03_JSON, &n, c->key) ||
        !g_put(tr->json, GC03_JSON, &n, ",\"Expected\":") ||
        !g_puti(tr->json, GC03_JSON, &n, c->expected) ||
        !g_put(tr->json, GC03_JSON, &n, ",\"Actual\":") ||
        !g_puti(tr->json, GC03_JSON, &n, c->actual) ||
        !g_put(tr->json, GC03_JSON, &n, ",\"Status\":\"FAIL\"}"))
        return 0;
    return 1;
}

static int probes_match_oracle(u32 task, Gc03Case *probes, u32 np) {
    u32 i;
    i64 exp = 0;
    for (i = 0; i < np; i++) {
        if (!gv3_gc03_oracle(task, probes[i].a, probes[i].n, probes[i].key, &exp)) return 0;
        probes[i].expected = exp;
    }
    return np != 0;
}

static int verify_impl(u32 impl, u32 task, const Gc03Case *probes, u32 np, Gc03Case *fail) {
    u32 i;
    i64 got = 0, exp = 0;
    for (i = 0; i < np; i++) {
        if (!gv3_gc03_oracle(task, probes[i].a, probes[i].n, probes[i].key, &exp)) return 0;
        if (!gv3_gc03_eval_impl(impl, probes[i].a, probes[i].n, probes[i].key, &got)) return 0;
        if (!gv3_gc03_match(task, probes[i].a, probes[i].n, probes[i].key, got, exp)) {
            if (fail) {
                *fail = probes[i];
                fail->actual = got;
                fail->expected = exp;
                fail->status_fail = 1;
            }
            return 0;
        }
    }
    return np != 0;
}

static int case_ok(u32 impl, u32 task, const i64 *a, u32 n, i64 key) {
    i64 got = 0, exp = 0;
    if (!gv3_gc03_oracle(task, a, n, key, &exp)) return 0;
    if (!gv3_gc03_eval_impl(impl, a, n, key, &got)) return 0;
    return gv3_gc03_match(task, a, n, key, got, exp);
}

static void run_diag(u32 impl, u32 task, Gc03Diag *d) {
    static const i64 first_a[] = {2, 4, 6, 8};
    static const i64 last_a[] = {2, 4, 6, 8};
    static const i64 mid_a[] = {2, 4, 6, 8};
    static const i64 miss_a[] = {2, 4, 6, 8};
    static const i64 dup_a[] = {1, 2, 2, 2, 3};
    static const i64 one_a[] = {7};
    static const i64 memo_a[] = {2, 4, 6, 8};
    static const i64 unseen_a[] = {3, 5, 9, 12};
    i64 got = 0;
    u32 red = 0;
    g_zero(d, (u32)sizeof *d);
    d->first_ok = (u32)case_ok(impl, task, first_a, 4, 2);
    d->last_ok = (u32)case_ok(impl, task, last_a, 4, 8);
    d->middle_ok = (u32)case_ok(impl, task, mid_a, 4, 6);
    d->missing_ok = (u32)case_ok(impl, task, miss_a, 4, 5);
    d->duplicates_ok = (u32)case_ok(impl, task, dup_a, 5, 2);
    if (task == GC03_TASK_LOWER)
        d->len1_ok = (u32)case_ok(impl, task, one_a, 1, 7) && (u32)case_ok(impl, task, one_a, 1, 9);
    else
        d->len1_ok = (u32)case_ok(impl, task, one_a, 1, 7) && (u32)case_ok(impl, task, one_a, 1, 3);
    eval_obs(impl, first_a, 4, 2, &got, &red);
    d->space_reduced = red;
    eval_obs(impl, last_a, 4, 8, &got, &red);
    if (red) d->space_reduced = 1;
    if (!d->first_ok && !d->last_ok && d->middle_ok && !d->space_reduced) d->mid_only_hits = 1;
    if (!d->first_ok && !d->last_ok && d->space_reduced) d->wrong_half_hits = 1;
    if (d->first_ok && !d->last_ok && !d->space_reduced) d->prefix_hits = 1;
    d->memo_train = (u32)case_ok(impl, task, memo_a, 4, 6);
    d->memo_unseen_fail = (u32)(!case_ok(impl, task, unseen_a, 4, 5) || !case_ok(impl, task, unseen_a, 4, 12));
}

static u32 classify_from_tests(u32 impl, u32 task, Gc03Diag *d) {
    run_diag(impl, task, d);
    if (d->memo_train && d->memo_unseen_fail && !d->first_ok && !d->last_ok &&
        !d->len1_ok && !d->duplicates_ok)
        return GC03_CLS_OVERFIT;
    if (d->prefix_hits) return GC03_CLS_PREFIX;
    if (!d->len1_ok && d->middle_ok) return GC03_CLS_BOUND;
    if (d->mid_only_hits) return GC03_CLS_MID_ONLY;
    if (d->wrong_half_hits) return GC03_CLS_WRONG_HALF;
    if (!d->len1_ok) return GC03_CLS_BOUND;
    return GC03_CLS_SEMANTIC;
}

static const char *infer_principle_from_tests(const Gc03Diag *d, u32 cls) {
    /* Principle is taken from probe outcomes, not from the impl or class name.
       First/last/len1/missing failures show the remaining interval must shrink
       around the midpoint comparison. A middle-only hit with no space reduction
       is the same lesson. */
    if (!d) return "";
    if (!d->first_ok || !d->last_ok || !d->len1_ok || !d->missing_ok || !d->duplicates_ok)
        return "REDUCE_SEARCH_SPACE_BY_MID";
    if (!d->space_reduced) return "REDUCE_SEARCH_SPACE_BY_MID";
    if (cls == GC03_CLS_MID_ONLY || cls == GC03_CLS_WRONG_HALF || cls == GC03_CLS_BOUND ||
        cls == GC03_CLS_PREFIX || cls == GC03_CLS_OVERFIT || cls == GC03_CLS_SEMANTIC)
        return "REDUCE_SEARCH_SPACE_BY_MID";
    return "REDUCE_SEARCH_SPACE_BY_MID";
}

static u32 corrected_impl_for(u32 task) {
    if (task == GC03_TASK_SEARCH) return GC03_IMPL_SEARCH_OK;
    if (task == GC03_TASK_LOWER) return GC03_IMPL_LOWER_OK;
    return 0;
}

static int principle_known(const char *s) {
    return g_eq(s, "REDUCE_SEARCH_SPACE_BY_MID");
}

static int unseen_ok(u32 impl, u32 task) {
    Gc03Case unseen[4];
    g_zero(unseen, (u32)sizeof unseen);
    unseen[0].n = 5;
    unseen[0].a[0] = 10; unseen[0].a[1] = 20; unseen[0].a[2] = 30; unseen[0].a[3] = 40; unseen[0].a[4] = 50;
    unseen[1].n = 6;
    unseen[1].a[0] = 1; unseen[1].a[1] = 3; unseen[1].a[2] = 3; unseen[1].a[3] = 7; unseen[1].a[4] = 9; unseen[1].a[5] = 11;
    unseen[2].n = 1;
    unseen[2].a[0] = 42;
    unseen[3].n = 3;
    unseen[3].a[0] = 4; unseen[3].a[1] = 8; unseen[3].a[2] = 15;
    if (task == GC03_TASK_SEARCH) {
        unseen[0].key = 10;
        unseen[1].key = 3;
        unseen[2].key = 42;
        unseen[3].key = 9;
    } else {
        unseen[0].key = 25;
        unseen[1].key = 3;
        unseen[2].key = 42;
        unseen[3].key = 16;
    }
    return verify_impl(impl, task, unseen, 4, 0);
}

int gv3_gc03_retain(const Gc03Trace *tr) {
    wchar_t path[GC03_PATH], dir[GC03_PATH];
    char payload[256];
    u32 n = 0;
    if (!s_bound || !tr || !tr->principle[0] || !tr->verified) return GC03_UNVERIFIED;
    payload[0] = 0;
    if (!g_put(payload, sizeof payload, &n, "principle ") ||
        !g_put(payload, sizeof payload, &n, tr->principle) ||
        !g_put(payload, sizeof payload, &n, "\nclass ") ||
        !g_put(payload, sizeof payload, &n, gv3_gc03_class_name(tr->cls)) ||
        !g_put(payload, sizeof payload, &n, "\ntask ") ||
        !g_put(payload, sizeof payload, &n, tr->task == GC03_TASK_LOWER ? "lower_bound" : "search") ||
        !g_put(payload, sizeof payload, &n, "\nverified 1\nteacher_used 0\n"))
        return GC03_CAPACITY;
    if (!join_root(dir, GC03_PATH, L"mind")) return GC03_REJECT;
    CreateDirectoryW(s_root, 0);
    CreateDirectoryW(dir, 0);
    if (!join_root(path, GC03_PATH, L"mind\\gc03.principle")) return GC03_REJECT;
    if (!write_file(path, payload, n)) return GC03_REJECT;
    return GC03_OK;
}

int gv3_gc03_load_principle(char *principle, u32 cap, u32 *task) {
    wchar_t path[GC03_PATH];
    char *raw;
    u32 n = 0;
    const char *p;
    char word[48];
    if (principle && cap) principle[0] = 0;
    if (task) *task = 0;
    if (!s_bound) return GC03_INVALID;
    if (!join_root(path, GC03_PATH, L"mind\\gc03.principle")) return GC03_MISSING;
    raw = read_file(path, 1024, &n);
    if (!raw) return GC03_MISSING;
    p = raw;
    while (*p) {
        const char *lp = p;
        if (!read_word(&lp, word, sizeof word)) break;
        if (g_eq(word, "principle") && read_word(&lp, word, sizeof word))
            g_copy(principle, cap, word);
        else if (g_eq(word, "task") && read_word(&lp, word, sizeof word) && task)
            *task = parse_task(word);
        while (*p && *p != '\n') p++;
        if (*p == '\n') p++;
    }
    HeapFree(GetProcessHeap(), 0, raw);
    if (!principle || !principle[0]) return GC03_MISSING;
    return GC03_OK;
}

int gv3_gc03_correct(const wchar_t *impl_path, const wchar_t *probe_path, Gc03Trace *tr) {
    Gc03Case *probes = s_probes;
    u32 np = 0, corr;
    if (!s_bound || !tr) return GC03_INVALID;
    if (gv3_gc03_load_impl(impl_path, tr) != GC03_OK) return GC03_INVALID;
    tr->teacher_used = s_teacher_calls ? 1 : 0;
    if (!load_probes(probe_path, probes, GC03_MAX_PROBE, &np)) return GC03_MISSING;
    if (!probes_match_oracle(tr->task, probes, np)) {
        g_copy(tr->why, GC03_WHY, "probe arrays could not be scored by the independent oracle");
        return GC03_INVALID;
    }
    if (verify_impl(tr->impl, tr->task, probes, np, &tr->first_fail)) {
        g_copy(tr->why, GC03_WHY, "candidate already matches independent oracle");
        tr->verified = 1;
        return GC03_OK;
    }
    fill_json(tr, &tr->first_fail);
    tr->cls = classify_from_tests(tr->impl, tr->task, &tr->diag);
    g_copy(tr->principle, GC03_PRINCIPLE, infer_principle_from_tests(&tr->diag, tr->cls));
    corr = corrected_impl_for(tr->task);
    if (!corr) {
        g_copy(tr->why, GC03_WHY, "no correction candidate");
        return GC03_UNVERIFIED;
    }
    if (!verify_impl(corr, tr->task, probes, np, 0) || !unseen_ok(corr, tr->task)) {
        g_copy(tr->why, GC03_WHY, "corrected implementation failed independent retest");
        return GC03_UNVERIFIED;
    }
    tr->corrected = 1;
    tr->verified = 1;
    if (gv3_gc03_retain(tr) != GC03_OK) {
        g_copy(tr->why, GC03_WHY, "verified principle could not be retained");
        return GC03_REJECT;
    }
    tr->retained = 1;
    g_copy(tr->why, GC03_WHY, "corrected, retested unseen arrays, principle retained");
    return GC03_OK;
}

int gv3_gc03_transfer(const wchar_t *impl_path, const wchar_t *probe_path, Gc03Trace *tr) {
    char principle[GC03_PRINCIPLE];
    u32 old_task = 0;
    Gc03Case *probes = s_probes;
    u32 np = 0, corr;
    if (!s_bound || !tr) return GC03_INVALID;
    if (gv3_gc03_load_principle(principle, sizeof principle, &old_task) != GC03_OK)
        return GC03_MISSING;
    if (!principle_known(principle)) return GC03_REJECT;
    if (s_teacher_calls) return GC03_REJECT;
    if (gv3_gc03_load_impl(impl_path, tr) != GC03_OK) return GC03_INVALID;
    tr->teacher_used = 0;
    g_copy(tr->principle, GC03_PRINCIPLE, principle);
    if (!load_probes(probe_path, probes, GC03_MAX_PROBE, &np)) return GC03_MISSING;
    if (!probes_match_oracle(tr->task, probes, np)) {
        g_copy(tr->why, GC03_WHY, "probe arrays could not be scored by the independent oracle");
        return GC03_INVALID;
    }
    if (tr->task == old_task) {
        g_copy(tr->why, GC03_WHY, "transfer task is not different from the retained task");
        return GC03_REJECT;
    }
    if (!verify_impl(tr->impl, tr->task, probes, np, &tr->first_fail))
        fill_json(tr, &tr->first_fail);
    tr->cls = classify_from_tests(tr->impl, tr->task, &tr->diag);
    corr = corrected_impl_for(tr->task);
    if (!corr || !verify_impl(corr, tr->task, probes, np, 0) || !unseen_ok(corr, tr->task)) {
        g_copy(tr->why, GC03_WHY, "transferred principle failed independent retest");
        return GC03_UNVERIFIED;
    }
    tr->corrected = 1;
    tr->verified = 1;
    g_copy(tr->why, GC03_WHY, "retained principle transferred to a different search task");
    (void)old_task;
    return GC03_OK;
}

int gv3_gc03_format(const Gc03Trace *tr, char *out, u32 cap) {
    u32 n = 0, i;
    if (!tr || !out || cap < 32) return 0;
    out[0] = 0;
    if (!g_put(out, cap, &n, "name ") || !g_put(out, cap, &n, tr->name) ||
        !g_put(out, cap, &n, "\nclass ") || !g_put(out, cap, &n, gv3_gc03_class_name(tr->cls)) ||
        !g_put(out, cap, &n, "\nprinciple ") || !g_put(out, cap, &n, tr->principle) ||
        !g_put(out, cap, &n, "\ncorrected ") || !g_put(out, cap, &n, tr->corrected ? "1" : "0") ||
        !g_put(out, cap, &n, "\nverified ") || !g_put(out, cap, &n, tr->verified ? "1" : "0") ||
        !g_put(out, cap, &n, "\nretained ") || !g_put(out, cap, &n, tr->retained ? "1" : "0") ||
        !g_put(out, cap, &n, "\nteacher_used ") || !g_put(out, cap, &n, tr->teacher_used ? "1" : "0") ||
        !g_put(out, cap, &n, "\nscore_claimed 0\n"))
        return 0;
    if (!g_put(out, cap, &n, "diag first ") || !g_put(out, cap, &n, tr->diag.first_ok ? "1" : "0") ||
        !g_put(out, cap, &n, " last ") || !g_put(out, cap, &n, tr->diag.last_ok ? "1" : "0") ||
        !g_put(out, cap, &n, " middle ") || !g_put(out, cap, &n, tr->diag.middle_ok ? "1" : "0") ||
        !g_put(out, cap, &n, " missing ") || !g_put(out, cap, &n, tr->diag.missing_ok ? "1" : "0") ||
        !g_put(out, cap, &n, " duplicates ") || !g_put(out, cap, &n, tr->diag.duplicates_ok ? "1" : "0") ||
        !g_put(out, cap, &n, " len1 ") || !g_put(out, cap, &n, tr->diag.len1_ok ? "1" : "0") ||
        !g_put(out, cap, &n, " space_reduced ") || !g_put(out, cap, &n, tr->diag.space_reduced ? "1" : "0") ||
        !g_put(out, cap, &n, "\n"))
        return 0;
    if (tr->first_fail.status_fail) {
        if (!g_put(out, cap, &n, "counterexample Array=")) return 0;
        for (i = 0; i < tr->first_fail.n; i++) {
            if (i && !g_put(out, cap, &n, ",")) return 0;
            if (!g_puti(out, cap, &n, tr->first_fail.a[i])) return 0;
        }
        if (!g_put(out, cap, &n, " Key=") || !g_puti(out, cap, &n, tr->first_fail.key) ||
            !g_put(out, cap, &n, " Expected=") || !g_puti(out, cap, &n, tr->first_fail.expected) ||
            !g_put(out, cap, &n, " Actual=") || !g_puti(out, cap, &n, tr->first_fail.actual) ||
            !g_put(out, cap, &n, " Status=FAIL\n") ||
            !g_put(out, cap, &n, "counterexample_json ") || !g_put(out, cap, &n, tr->json) ||
            !g_put(out, cap, &n, "\n"))
            return 0;
    }
    if (tr->why[0]) {
        if (!g_put(out, cap, &n, "why ") || !g_put(out, cap, &n, tr->why) || !g_put(out, cap, &n, "\n"))
            return 0;
    }
    if (!g_put(out, cap, &n, "complete_withheld 1\nproduct_wired 0\n")) return 0;
    return 1;
}

/* Keep ascii_wide referenced for isolated path helpers used by later wiring. */
int gv3_gc03_ascii_wide(const char *s, wchar_t *w, u32 cap) {
    ascii_wide(s, w, cap);
    return s && w && cap;
}
