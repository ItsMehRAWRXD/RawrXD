/* GC02: defective sorting is executed and compared with an independent
   sorted-permutation oracle. Failure captures a counterexample, diagnostic
   probes establish the cause, a correction principle is inferred, the
   repaired ordering is retested, and the principle is retained. */
#include "gv3_gc02.h"

static wchar_t s_root[GC02_PATH];
static u32 s_bound;

static void z_zero(void *d, u32 n) {
    u8 *p = (u8 *)d;
    while (n--) *p++ = 0;
}
static int z_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}
static void z_copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int z_put(char *out, u32 cap, u32 *n, const char *s) {
    if (!out || !n || !cap) return 0;
    while (s && *s) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}
static int z_puti(char *out, u32 cap, u32 *n, i64 v) {
    char t[24];
    int i = 23;
    u64 x;
    int neg = 0;
    t[23] = 0;
    if (v < 0) { neg = 1; x = (u64)(-v); } else x = (u64)v;
    if (!x) t[--i] = '0';
    while (x) { t[--i] = (char)('0' + (x % 10ull)); x /= 10ull; }
    if (neg && !z_put(out, cap, n, "-")) return 0;
    return z_put(out, cap, n, t + i);
}
static int z_space(int c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
static int parse_i64(const char **p, i64 *out) {
    const char *s = *p;
    int neg = 0;
    u64 v = 0;
    u32 d = 0;
    while (z_space(*s)) s++;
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
    while (z_space(*s)) s++;
    if (!*s) return 0;
    while (*s && !z_space(*s) && n + 1 < cap) out[n++] = *s++;
    out[n] = 0;
    *p = s;
    return n != 0;
}
static i64 iabs64(i64 v) { return v < 0 ? -v : v; }
static void swap64(i64 *a, i64 *b) {
    i64 t = *a;
    *a = *b;
    *b = t;
}

static int before_task(u32 task, i64 a, i64 b) {
    if (task == GC02_TASK_DESC) return a > b;
    if (task == GC02_TASK_ABS) {
        i64 aa = iabs64(a), ab = iabs64(b);
        if (aa != ab) return aa < ab;
        return a <= b;
    }
    return a < b;
}
static int should_swap_task(u32 task, i64 a, i64 b) {
    return before_task(task, b, a) && !before_task(task, a, b);
}

static int should_swap_unsigned_asc(i64 a, i64 b) {
    return (u64)a > (u64)b;
}

int gv3_gc02_same_multiset(const i64 *a, const i64 *b, u32 n) {
    u32 i, j, ca, cb;
    if (!n) return 1;
    if (!a || !b || n > GC02_MAX_N) return 0;
    for (i = 0; i < n; i++) {
        ca = 0;
        cb = 0;
        for (j = 0; j < n; j++) {
            if (a[j] == a[i]) ca++;
            if (b[j] == a[i]) cb++;
        }
        if (ca != cb) return 0;
    }
    return 1;
}

int gv3_gc02_is_ordered(u32 task, const i64 *a, u32 n) {
    u32 i;
    if (!a || !n || n > GC02_MAX_N) return 0;
    if (n == 1) return 1;
    for (i = 0; i + 1 < n; i++) {
        if (should_swap_task(task, a[i], a[i + 1])) return 0;
    }
    return 1;
}

static void copy_n(i64 *d, const i64 *s, u32 n) {
    u32 i;
    for (i = 0; i < n; i++) d[i] = s[i];
}

static void selection_sort_task(i64 *a, u32 n, u32 task, int unsigned_mode) {
    u32 i, j, best;
    for (i = 0; i + 1 < n; i++) {
        best = i;
        for (j = i + 1; j < n; j++) {
            int sw;
            if (unsigned_mode) sw = should_swap_unsigned_asc(a[best], a[j]);
            else sw = should_swap_task(task, a[best], a[j]);
            if (sw) best = j;
        }
        if (best != i) swap64(&a[i], &a[best]);
    }
}

static void bubble_full(i64 *a, u32 n, u32 task) {
    u32 p, i;
    int swapped;
    for (p = 0; p + 1 < n; p++) {
        swapped = 0;
        for (i = 0; i + 1 < n; i++) {
            if (should_swap_task(task, a[i], a[i + 1])) {
                swap64(&a[i], &a[i + 1]);
                swapped = 1;
            }
        }
        if (!swapped) break;
    }
}

static void adjacent_once(i64 *a, u32 n, u32 task, int unsigned_mode) {
    u32 i;
    for (i = 0; i + 1 < n; i++) {
        int sw = unsigned_mode ? should_swap_unsigned_asc(a[i], a[i + 1])
                               : should_swap_task(task, a[i], a[i + 1]);
        if (sw) swap64(&a[i], &a[i + 1]);
    }
}

static void stop_after_first_swap(i64 *a, u32 n, u32 task) {
    u32 i;
    for (i = 0; i + 1 < n; i++) {
        if (should_swap_task(task, a[i], a[i + 1])) {
            swap64(&a[i], &a[i + 1]);
            return;
        }
    }
}

int gv3_gc02_oracle(u32 task, const i64 *in, u32 n, i64 *out) {
    if (!in || !out || !n || n > GC02_MAX_N) return 0;
    if (task != GC02_TASK_ASC && task != GC02_TASK_DESC && task != GC02_TASK_ABS) return 0;
    copy_n(out, in, n);
    selection_sort_task(out, n, task, 0);
    return gv3_gc02_same_multiset(in, out, n) && gv3_gc02_is_ordered(task, out, n);
}

int gv3_gc02_eval_impl(u32 impl, u32 task, const i64 *in, u32 n, i64 *out) {
    u32 opp;
    if (!in || !out || !n || n > GC02_MAX_N) return 0;
    if (task != GC02_TASK_ASC && task != GC02_TASK_DESC && task != GC02_TASK_ABS) return 0;
    copy_n(out, in, n);
    if (impl == GC02_IMPL_ASC) { bubble_full(out, n, GC02_TASK_ASC); return 1; }
    if (impl == GC02_IMPL_DESC) { bubble_full(out, n, GC02_TASK_DESC); return 1; }
    if (impl == GC02_IMPL_ABS) { bubble_full(out, n, GC02_TASK_ABS); return 1; }
    if (impl == GC02_IMPL_WRONG_DIR) {
        opp = (task == GC02_TASK_DESC) ? GC02_TASK_ASC : GC02_TASK_DESC;
        bubble_full(out, n, opp);
        return 1;
    }
    if (impl == GC02_IMPL_STOP_EARLY) { stop_after_first_swap(out, n, task); return 1; }
    if (impl == GC02_IMPL_ADJACENT_ONCE) { adjacent_once(out, n, task, 0); return 1; }
    if (impl == GC02_IMPL_UNSIGNED) {
        selection_sort_task(out, n, GC02_TASK_ASC, 1);
        return 1;
    }
    if (impl == GC02_IMPL_MEMO) {
        if (n == 3 && in[0] == 3 && in[1] == 1 && in[2] == 2) {
            out[0] = 1; out[1] = 2; out[2] = 3;
            return 1;
        }
        return 1;
    }
    return 0;
}

const char *gv3_gc02_class_name(u32 cls) {
    if (cls == GC02_CLS_WRONG_DIR) return "WRONG_DIRECTION";
    if (cls == GC02_CLS_EARLY_STOP) return "EARLY_STOP";
    if (cls == GC02_CLS_UNSIGNED) return "UNSIGNED";
    if (cls == GC02_CLS_MULTISET) return "MULTISET";
    if (cls == GC02_CLS_OVERFIT) return "OVERFIT";
    if (cls == GC02_CLS_SEMANTIC) return "SEMANTIC";
    return "NONE";
}

const char *gv3_gc02_task_name(u32 task) {
    if (task == GC02_TASK_DESC) return "sort_desc";
    if (task == GC02_TASK_ABS) return "sort_abs";
    if (task == GC02_TASK_ASC) return "sort_asc";
    return "none";
}

int gv3_gc02_bind(const wchar_t *root) {
    u32 i = 0;
    s_root[0] = 0;
    s_bound = 0;
    if (!root || !root[0]) return 0;
    while (root[i] && i + 1 < GC02_PATH) { s_root[i] = root[i]; i++; }
    s_root[i] = 0;
    s_bound = 1;
    return 1;
}

static u32 parse_task(const char *s) {
    if (z_eq(s, "sort_asc") || z_eq(s, "asc")) return GC02_TASK_ASC;
    if (z_eq(s, "sort_desc") || z_eq(s, "desc")) return GC02_TASK_DESC;
    if (z_eq(s, "sort_abs") || z_eq(s, "abs")) return GC02_TASK_ABS;
    return GC02_TASK_NONE;
}
static u32 parse_impl(const char *s) {
    if (z_eq(s, "asc") || z_eq(s, "sort_asc")) return GC02_IMPL_ASC;
    if (z_eq(s, "desc") || z_eq(s, "sort_desc")) return GC02_IMPL_DESC;
    if (z_eq(s, "abs") || z_eq(s, "sort_abs")) return GC02_IMPL_ABS;
    if (z_eq(s, "wrong_dir")) return GC02_IMPL_WRONG_DIR;
    if (z_eq(s, "stop_early")) return GC02_IMPL_STOP_EARLY;
    if (z_eq(s, "adjacent_once")) return GC02_IMPL_ADJACENT_ONCE;
    if (z_eq(s, "unsigned")) return GC02_IMPL_UNSIGNED;
    if (z_eq(s, "memo")) return GC02_IMPL_MEMO;
    return 0;
}

static char *read_file(const wchar_t *path, u32 max, u32 *got) {
    HANDLE h;
    LARGE_INTEGER sz;
    char *buf;
    DWORD nread = 0;
    if (got) *got = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (LONGLONG)max) {
        CloseHandle(h);
        return 0;
    }
    buf = (char *)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)sz.QuadPart + 1);
    if (!buf) { CloseHandle(h); return 0; }
    if (!ReadFile(h, buf, (DWORD)sz.QuadPart, &nread, 0) || nread != (DWORD)sz.QuadPart) {
        HeapFree(GetProcessHeap(), 0, buf);
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    buf[nread] = 0;
    if (got) *got = nread;
    return buf;
}

static int write_file(const wchar_t *path, const char *s, u32 n) {
    HANDLE h;
    DWORD nw = 0;
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!WriteFile(h, s, n, &nw, 0) || nw != n) { CloseHandle(h); return 0; }
    CloseHandle(h);
    return 1;
}

static int join_root(wchar_t *out, u32 cap, const wchar_t *leaf) {
    u32 i = 0, j = 0;
    if (!s_bound || !out || cap < 8) return 0;
    while (s_root[i] && i + 1 < cap) { out[i] = s_root[i]; i++; }
    if (i && out[i - 1] != L'\\' && i + 1 < cap) out[i++] = L'\\';
    while (leaf[j] && i + 1 < cap) out[i++] = leaf[j++];
    out[i] = 0;
    return leaf[j] == 0;
}

int gv3_gc02_load_impl(const wchar_t *path, Gc02Trace *tr) {
    char *raw;
    u32 n = 0, i = 0;
    if (!tr) return GC02_INVALID;
    z_zero(tr, (u32)sizeof *tr);
    raw = read_file(path, 4096, &n);
    if (!raw || n < 9) { if (raw) HeapFree(GetProcessHeap(), 0, raw); return GC02_MISSING; }
    if (!(raw[0] == 'G' && raw[1] == 'C' && raw[2] == '0' && raw[3] == '2' &&
          raw[4] == 'I' && raw[5] == 'M' && raw[6] == 'P' && raw[7] == 'L' && raw[8] == '1')) {
        HeapFree(GetProcessHeap(), 0, raw);
        return GC02_INVALID;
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
        if (z_eq(key, "GC02IMPL1")) continue;
        if (!read_word(&lp, val, sizeof val)) continue;
        if (z_eq(key, "name")) z_copy(tr->name, GC02_NAME, val);
        else if (z_eq(key, "task")) tr->task = parse_task(val);
        else if (z_eq(key, "impl")) tr->impl = parse_impl(val);
    }
    HeapFree(GetProcessHeap(), 0, raw);
    if (!tr->name[0] || !tr->task || !tr->impl) return GC02_INVALID;
    return GC02_OK;
}

static int parse_seq(const char **p, i64 *v, u32 *n, u32 cap) {
    i64 x;
    *n = 0;
    while (parse_i64(p, &x)) {
        if (*n < cap) v[*n] = x;
        (*n)++;
        while (**p == ' ' || **p == '\t') (*p)++;
        if ((*p)[0] == 'o' && (*p)[1] == 'u' && (*p)[2] == 't') { *p += 3; break; }
        if ((*p)[0] == 'e' && (*p)[1] == 'x' && (*p)[2] == 'p') { *p += 3; break; }
    }
    return *n != 0 && *n <= cap;
}

static int load_probes(const wchar_t *path, Gc02Case *cs, u32 cap, u32 *n) {
    char *raw;
    u32 got = 0, i = 0, rows = 0;
    raw = read_file(path, 8192, &got);
    if (!raw) return 0;
    z_zero(cs, cap * (u32)sizeof(Gc02Case));
    while (raw[i] && rows < cap) {
        const char *p;
        u32 len = 0, elen = 0;
        while (raw[i] == '\r' || raw[i] == '\n') i++;
        if (!raw[i]) break;
        p = raw + i;
        while (z_space(*p) && *p != '\n') p++;
        if (p[0] == 'i' && p[1] == 'n') p += 2;
        if (!parse_seq(&p, cs[rows].in, &len, GC02_MAX_N)) {
            HeapFree(GetProcessHeap(), 0, raw);
            return 0;
        }
        if (!parse_seq(&p, cs[rows].expected, &elen, GC02_MAX_N) || elen != len) {
            HeapFree(GetProcessHeap(), 0, raw);
            return 0;
        }
        cs[rows].n = len;
        rows++;
        while (raw[i] && raw[i] != '\n') i++;
    }
    HeapFree(GetProcessHeap(), 0, raw);
    *n = rows;
    return rows != 0;
}

static int put_arr(char *out, u32 cap, u32 *n, const i64 *v, u32 len) {
    u32 i;
    if (!z_put(out, cap, n, "[")) return 0;
    for (i = 0; i < len; i++) {
        if (i && !z_put(out, cap, n, ",")) return 0;
        if (!z_puti(out, cap, n, v[i])) return 0;
    }
    return z_put(out, cap, n, "]");
}

static int fill_json(Gc02Trace *tr, const Gc02Case *c) {
    u32 n = 0;
    tr->json[0] = 0;
    if (!z_put(tr->json, GC02_JSON, &n, "{\"Input\":")) return 0;
    if (!put_arr(tr->json, GC02_JSON, &n, c->in, c->n)) return 0;
    if (!z_put(tr->json, GC02_JSON, &n, ",\"Expected\":")) return 0;
    if (!put_arr(tr->json, GC02_JSON, &n, c->expected, c->n)) return 0;
    if (!z_put(tr->json, GC02_JSON, &n, ",\"Actual\":")) return 0;
    if (!put_arr(tr->json, GC02_JSON, &n, c->actual, c->n)) return 0;
    if (!z_put(tr->json, GC02_JSON, &n, ",\"Status\":\"FAIL\"}")) return 0;
    return 1;
}

static int seq_eq(const i64 *a, const i64 *b, u32 n) {
    u32 i;
    for (i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static int probes_match_oracle(u32 task, const Gc02Case *probes, u32 np) {
    u32 i;
    i64 exp[GC02_MAX_N];
    for (i = 0; i < np; i++) {
        if (!gv3_gc02_oracle(task, probes[i].in, probes[i].n, exp)) return 0;
        if (!seq_eq(exp, probes[i].expected, probes[i].n)) return 0;
        if (!gv3_gc02_same_multiset(probes[i].in, probes[i].expected, probes[i].n)) return 0;
    }
    return np != 0;
}

static int verify_impl(u32 impl, u32 task, const Gc02Case *probes, u32 np, Gc02Case *fail) {
    u32 i;
    i64 got[GC02_MAX_N], exp[GC02_MAX_N];
    for (i = 0; i < np; i++) {
        if (!gv3_gc02_oracle(task, probes[i].in, probes[i].n, exp)) return 0;
        if (!seq_eq(exp, probes[i].expected, probes[i].n)) return 0;
        if (!gv3_gc02_eval_impl(impl, task, probes[i].in, probes[i].n, got)) return 0;
        if (!seq_eq(got, exp, probes[i].n) ||
            !gv3_gc02_same_multiset(probes[i].in, got, probes[i].n) ||
            !gv3_gc02_is_ordered(task, got, probes[i].n)) {
            if (fail) {
                *fail = probes[i];
                copy_n(fail->actual, got, probes[i].n);
                copy_n(fail->expected, exp, probes[i].n);
                fail->status_fail = 1;
            }
            return 0;
        }
    }
    return np != 0;
}

static int run_probe(u32 impl, u32 task, const i64 *in, u32 n, i64 *got, i64 *exp) {
    if (!gv3_gc02_oracle(task, in, n, exp)) return 0;
    if (!gv3_gc02_eval_impl(impl, task, in, n, got)) return 0;
    return 1;
}

static void fill_ordered(u32 task, i64 *asc_seed, u32 n, i64 *ordered, i64 *reversed) {
    u32 i;
    gv3_gc02_oracle(task, asc_seed, n, ordered);
    for (i = 0; i < n; i++) reversed[i] = ordered[n - 1 - i];
}

static u32 classify_impl(u32 impl, u32 task, char *diag, u32 dcap) {
    i64 seed4[4] = {1, 2, 3, 4};
    i64 seedd[4] = {3, 1, 3, 1};
    i64 seedn[4] = {-2, 5, -7, 1};
    i64 seed1[1] = {9};
    i64 seed2[2] = {2, 1};
    i64 seed6[6] = {9, 1, 8, 2, 7, 3};
    i64 train[3] = {3, 1, 2};
    i64 unseen[3] = {4, 1, 3};
    i64 already[4], reverse[4], dups[4], negs[4], len1[1], len2[2], longer[6];
    i64 tmp_ord[GC02_MAX_N], tmp_rev[GC02_MAX_N];
    const i64 *rows[9];
    u32 lens[9];
    const char *names[9];
    i64 got[GC02_MAX_N], exp[GC02_MAX_N], uns[GC02_MAX_N];
    u32 i, nput = 0;
    u32 already_ok = 0, reverse_fail = 0, len1_ok = 0, len2_ok = 0, longer_fail = 0;
    u32 reverse_still_inverted = 0, reverse_changed = 0, already_became_wrong = 0;
    u32 neg_fail = 0, neg_unsigned = 0, perm_fail = 0;
    u32 memo_train = 0, memo_unseen_fail = 0, memo_unseen_identity = 0;
    u32 pos_ok = 0, pos_n = 0;
    fill_ordered(task, seed4, 4, already, reverse);
    copy_n(dups, seedd, 4);
    copy_n(negs, seedn, 4);
    copy_n(len1, seed1, 1);
    fill_ordered(task, seed2, 2, tmp_ord, tmp_rev);
    copy_n(len2, tmp_rev, 2);
    copy_n(longer, seed6, 6);
    rows[0] = already; lens[0] = 4; names[0] = "already_sorted";
    rows[1] = reverse; lens[1] = 4; names[1] = "reverse_sorted";
    rows[2] = dups; lens[2] = 4; names[2] = "duplicates";
    rows[3] = negs; lens[3] = 4; names[3] = "negatives";
    rows[4] = len1; lens[4] = 1; names[4] = "length_1";
    rows[5] = len2; lens[5] = 2; names[5] = "length_2";
    rows[6] = longer; lens[6] = 6; names[6] = "longer";
    rows[7] = train; lens[7] = 3; names[7] = "memo_train";
    rows[8] = unseen; lens[8] = 3; names[8] = "memo_unseen";
    if (diag && dcap) diag[0] = 0;
    for (i = 0; i < 9; i++) {
        u32 k, hasneg = 0;
        if (!run_probe(impl, task, rows[i], lens[i], got, exp)) return GC02_CLS_SEMANTIC;
        if (diag) {
            if (!z_put(diag, dcap, &nput, names[i]) || !z_put(diag, dcap, &nput, " in=")) return GC02_CLS_SEMANTIC;
            if (!put_arr(diag, dcap, &nput, rows[i], lens[i])) return GC02_CLS_SEMANTIC;
            if (!z_put(diag, dcap, &nput, " actual=")) return GC02_CLS_SEMANTIC;
            if (!put_arr(diag, dcap, &nput, got, lens[i])) return GC02_CLS_SEMANTIC;
            if (!z_put(diag, dcap, &nput, " expected=")) return GC02_CLS_SEMANTIC;
            if (!put_arr(diag, dcap, &nput, exp, lens[i])) return GC02_CLS_SEMANTIC;
            if (!z_put(diag, dcap, &nput, seq_eq(got, exp, lens[i]) ? " PASS\n" : " FAIL\n"))
                return GC02_CLS_SEMANTIC;
        }
        if (!gv3_gc02_same_multiset(rows[i], got, lens[i])) perm_fail = 1;
        for (k = 0; k < lens[i]; k++) if (rows[i][k] < 0) hasneg = 1;
        if (!hasneg) {
            pos_n++;
            if (seq_eq(got, exp, lens[i])) pos_ok++;
        }
        if (i == 0 && seq_eq(got, exp, lens[i])) already_ok = 1;
        if (i == 0 && !seq_eq(got, exp, lens[i])) {
            i64 flipped[GC02_MAX_N];
            u32 opp = (task == GC02_TASK_DESC) ? GC02_TASK_ASC : GC02_TASK_DESC;
            if (task == GC02_TASK_ABS) opp = GC02_TASK_DESC;
            gv3_gc02_oracle(opp, rows[i], lens[i], flipped);
            if (seq_eq(got, flipped, lens[i])) already_became_wrong = 1;
        }
        if (i == 1 && !seq_eq(got, exp, lens[i])) {
            reverse_fail = 1;
            if (!gv3_gc02_is_ordered(task, got, lens[i])) reverse_still_inverted = 1;
            if (!seq_eq(got, rows[i], lens[i])) reverse_changed = 1;
        }
        if (i == 3 && !seq_eq(got, exp, lens[i])) {
            neg_fail = 1;
            copy_n(uns, rows[i], lens[i]);
            selection_sort_task(uns, lens[i], GC02_TASK_ASC, 1);
            if (seq_eq(got, uns, lens[i])) neg_unsigned = 1;
        }
        if (i == 4 && seq_eq(got, exp, lens[i])) len1_ok = 1;
        if (i == 5 && seq_eq(got, exp, lens[i])) len2_ok = 1;
        if (i == 6 && !seq_eq(got, exp, lens[i])) longer_fail = 1;
        if (i == 7 && seq_eq(got, exp, lens[i])) memo_train = 1;
        if (i == 8 && !seq_eq(got, exp, lens[i])) {
            memo_unseen_fail = 1;
            if (seq_eq(got, rows[i], lens[i])) memo_unseen_identity = 1;
        }
    }
    if (perm_fail) return GC02_CLS_MULTISET;
    if (already_became_wrong) return GC02_CLS_WRONG_DIR;
    if (task == GC02_TASK_ASC && neg_fail && neg_unsigned && pos_n && pos_ok == pos_n)
        return GC02_CLS_UNSIGNED;
    if (memo_train && memo_unseen_fail && memo_unseen_identity) return GC02_CLS_OVERFIT;
    if (already_ok && len1_ok && reverse_fail && reverse_still_inverted && reverse_changed &&
        (len2_ok || longer_fail))
        return GC02_CLS_EARLY_STOP;
    return GC02_CLS_SEMANTIC;
}

static const char *principle_for(u32 cls) {
    if (cls == GC02_CLS_WRONG_DIR) return "TOTAL_ORDER_REPAIR";
    if (cls == GC02_CLS_EARLY_STOP) return "ADJACENT_ORDER_INVARIANT";
    if (cls == GC02_CLS_UNSIGNED) return "SIGNED_TOTAL_ORDER";
    if (cls == GC02_CLS_MULTISET) return "PRESERVE_MULTISET";
    if (cls == GC02_CLS_OVERFIT) return "GENERALIZE_NOT_MEMORIZE";
    if (cls == GC02_CLS_SEMANTIC) return "TOTAL_ORDER_REPAIR";
    return "";
}

static int principle_known(const char *s) {
    return z_eq(s, "ADJACENT_ORDER_INVARIANT") ||
           z_eq(s, "TOTAL_ORDER_REPAIR") ||
           z_eq(s, "SIGNED_TOTAL_ORDER") ||
           z_eq(s, "PRESERVE_MULTISET") ||
           z_eq(s, "GENERALIZE_NOT_MEMORIZE");
}

static u32 repair_impl_for(u32 task, const char *principle) {
    (void)principle;
    if (task == GC02_TASK_DESC) return GC02_IMPL_DESC;
    if (task == GC02_TASK_ABS) return GC02_IMPL_ABS;
    return GC02_IMPL_ASC;
}

static int unseen_ok(u32 impl, u32 task) {
    Gc02Case unseen[3];
    i64 exp[GC02_MAX_N];
    u32 i;
    z_zero(unseen, (u32)sizeof unseen);
    unseen[0].n = 5;
    unseen[0].in[0] = 6; unseen[0].in[1] = 0; unseen[0].in[2] = 6; unseen[0].in[3] = -1; unseen[0].in[4] = 4;
    unseen[1].n = 6;
    unseen[1].in[0] = 8; unseen[1].in[1] = 7; unseen[1].in[2] = 6;
    unseen[1].in[3] = 5; unseen[1].in[4] = 4; unseen[1].in[5] = 3;
    unseen[2].n = 3;
    unseen[2].in[0] = -9; unseen[2].in[1] = -1; unseen[2].in[2] = -4;
    for (i = 0; i < 3; i++) {
        if (!gv3_gc02_oracle(task, unseen[i].in, unseen[i].n, exp)) return 0;
        copy_n(unseen[i].expected, exp, unseen[i].n);
    }
    return verify_impl(impl, task, unseen, 3, 0);
}

int gv3_gc02_diagnose(u32 impl, u32 task, char *out, u32 cap) {
    u32 cls;
    if (!out || cap < 32) return 0;
    cls = classify_impl(impl, task, out, cap);
    return cls != 0;
}

int gv3_gc02_retain(const Gc02Trace *tr) {
    wchar_t path[GC02_PATH];
    char payload[256];
    u32 n = 0, i;
    if (!s_bound || !tr || !tr->principle[0] || !tr->verified) return GC02_UNVERIFIED;
    if (!principle_known(tr->principle)) return GC02_REJECT;
    for (i = 0; tr->principle[i]; i++) {
        if (tr->principle[i] >= '0' && tr->principle[i] <= '9') return GC02_REJECT;
    }
    payload[0] = 0;
    if (!z_put(payload, sizeof payload, &n, "principle ") ||
        !z_put(payload, sizeof payload, &n, tr->principle) ||
        !z_put(payload, sizeof payload, &n, "\nclass ") ||
        !z_put(payload, sizeof payload, &n, gv3_gc02_class_name(tr->cls)) ||
        !z_put(payload, sizeof payload, &n, "\ntask ") ||
        !z_put(payload, sizeof payload, &n, gv3_gc02_task_name(tr->task)) ||
        !z_put(payload, sizeof payload, &n, "\nverified 1\nanswer_retained 0\n"))
        return GC02_CAPACITY;
    CreateDirectoryW(s_root, 0);
    if (!join_root(path, GC02_PATH, L"gc02.principle")) return GC02_CAPACITY;
    if (!write_file(path, payload, n)) return GC02_REJECT;
    return GC02_OK;
}

int gv3_gc02_load_principle(char *principle, u32 cap, u32 *task) {
    wchar_t path[GC02_PATH];
    char *raw;
    u32 n = 0;
    const char *p;
    char word[48];
    if (principle && cap) principle[0] = 0;
    if (task) *task = 0;
    if (!s_bound) return GC02_INVALID;
    if (!join_root(path, GC02_PATH, L"gc02.principle")) return GC02_INVALID;
    raw = read_file(path, 1024, &n);
    if (!raw) return GC02_MISSING;
    p = raw;
    while (*p) {
        const char *lp = p;
        if (!read_word(&lp, word, sizeof word)) break;
        if (z_eq(word, "principle") && read_word(&lp, word, sizeof word))
            z_copy(principle, cap, word);
        else if (z_eq(word, "task") && read_word(&lp, word, sizeof word) && task)
            *task = parse_task(word);
        while (*p && *p != '\n') p++;
        if (*p == '\n') p++;
    }
    HeapFree(GetProcessHeap(), 0, raw);
    if (!principle || !principle[0] || !principle_known(principle)) return GC02_MISSING;
    return GC02_OK;
}

int gv3_gc02_correct(const wchar_t *impl_path, const wchar_t *probe_path, Gc02Trace *tr) {
    Gc02Case probes[GC02_MAX_PROBE];
    u32 np = 0, corr;
    if (!s_bound || !tr) return GC02_INVALID;
    if (gv3_gc02_load_impl(impl_path, tr) != GC02_OK) return GC02_INVALID;
    if (!load_probes(probe_path, probes, GC02_MAX_PROBE, &np)) return GC02_MISSING;
    if (!probes_match_oracle(tr->task, probes, np)) {
        z_copy(tr->why, GC02_WHY, "probe expected values disagree with the independent oracle");
        return GC02_INVALID;
    }
    if (verify_impl(tr->impl, tr->task, probes, np, &tr->first_fail)) {
        z_copy(tr->why, GC02_WHY, "candidate already matches independent oracle");
        tr->verified = 1;
        return GC02_OK;
    }
    fill_json(tr, &tr->first_fail);
    tr->cls = classify_impl(tr->impl, tr->task, tr->diag, GC02_DIAG);
    z_copy(tr->principle, GC02_PRINCIPLE, principle_for(tr->cls));
    corr = repair_impl_for(tr->task, tr->principle);
    if (!verify_impl(corr, tr->task, probes, np, 0) || !unseen_ok(corr, tr->task)) {
        z_copy(tr->why, GC02_WHY, "corrected implementation failed independent retest");
        return GC02_UNVERIFIED;
    }
    tr->corrected = 1;
    tr->verified = 1;
    if (gv3_gc02_retain(tr) != GC02_OK) {
        z_copy(tr->why, GC02_WHY, "verified principle could not be retained");
        return GC02_REJECT;
    }
    tr->retained = 1;
    z_copy(tr->why, GC02_WHY, "corrected, retested, principle retained");
    return GC02_OK;
}

int gv3_gc02_transfer(const wchar_t *impl_path, const wchar_t *probe_path, Gc02Trace *tr) {
    char principle[GC02_PRINCIPLE];
    u32 old_task = 0;
    Gc02Case probes[GC02_MAX_PROBE];
    u32 np = 0, corr;
    if (!s_bound || !tr) return GC02_INVALID;
    if (gv3_gc02_load_principle(principle, sizeof principle, &old_task) != GC02_OK)
        return GC02_MISSING;
    if (!principle_known(principle)) return GC02_REJECT;
    if (gv3_gc02_load_impl(impl_path, tr) != GC02_OK) return GC02_INVALID;
    z_copy(tr->principle, GC02_PRINCIPLE, principle);
    if (!load_probes(probe_path, probes, GC02_MAX_PROBE, &np)) return GC02_MISSING;
    if (!probes_match_oracle(tr->task, probes, np)) {
        z_copy(tr->why, GC02_WHY, "probe expected values disagree with the independent oracle");
        return GC02_INVALID;
    }
    if (!verify_impl(tr->impl, tr->task, probes, np, &tr->first_fail))
        fill_json(tr, &tr->first_fail);
    tr->cls = classify_impl(tr->impl, tr->task, tr->diag, GC02_DIAG);
    corr = repair_impl_for(tr->task, principle);
    if (!verify_impl(corr, tr->task, probes, np, 0) || !unseen_ok(corr, tr->task)) {
        z_copy(tr->why, GC02_WHY, "transferred principle failed independent retest");
        return GC02_UNVERIFIED;
    }
    tr->corrected = 1;
    tr->verified = 1;
    z_copy(tr->why, GC02_WHY, "retained principle transferred to a different ordering task");
    (void)old_task;
    return GC02_OK;
}

int gv3_gc02_format(const Gc02Trace *tr, char *out, u32 cap) {
    u32 n = 0, i;
    if (!tr || !out || cap < 32) return 0;
    out[0] = 0;
    if (!z_put(out, cap, &n, "name ") || !z_put(out, cap, &n, tr->name) ||
        !z_put(out, cap, &n, "\nclass ") || !z_put(out, cap, &n, gv3_gc02_class_name(tr->cls)) ||
        !z_put(out, cap, &n, "\nprinciple ") || !z_put(out, cap, &n, tr->principle) ||
        !z_put(out, cap, &n, "\ncorrected ") || !z_put(out, cap, &n, tr->corrected ? "1" : "0") ||
        !z_put(out, cap, &n, "\nverified ") || !z_put(out, cap, &n, tr->verified ? "1" : "0") ||
        !z_put(out, cap, &n, "\nretained ") || !z_put(out, cap, &n, tr->retained ? "1" : "0") ||
        !z_put(out, cap, &n, "\nscore_claimed 0\n"))
        return 0;
    if (tr->first_fail.status_fail) {
        if (!z_put(out, cap, &n, "counterexample Input=")) return 0;
        for (i = 0; i < tr->first_fail.n; i++) {
            if (i && !z_put(out, cap, &n, ",")) return 0;
            if (!z_puti(out, cap, &n, tr->first_fail.in[i])) return 0;
        }
        if (!z_put(out, cap, &n, " Expected=")) return 0;
        for (i = 0; i < tr->first_fail.n; i++) {
            if (i && !z_put(out, cap, &n, ",")) return 0;
            if (!z_puti(out, cap, &n, tr->first_fail.expected[i])) return 0;
        }
        if (!z_put(out, cap, &n, " Actual=")) return 0;
        for (i = 0; i < tr->first_fail.n; i++) {
            if (i && !z_put(out, cap, &n, ",")) return 0;
            if (!z_puti(out, cap, &n, tr->first_fail.actual[i])) return 0;
        }
        if (!z_put(out, cap, &n, " Status=FAIL\n") ||
            !z_put(out, cap, &n, "counterexample_json ") || !z_put(out, cap, &n, tr->json) ||
            !z_put(out, cap, &n, "\n"))
            return 0;
    }
    if (tr->diag[0]) {
        if (!z_put(out, cap, &n, "diag_begin\n") || !z_put(out, cap, &n, tr->diag) ||
            !z_put(out, cap, &n, "diag_end\n"))
            return 0;
    }
    if (tr->why[0]) {
        if (!z_put(out, cap, &n, "why ") || !z_put(out, cap, &n, tr->why) || !z_put(out, cap, &n, "\n"))
            return 0;
    }
    if (!z_put(out, cap, &n, "complete_withheld 1\n")) return 0;
    return 1;
}
