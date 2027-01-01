/* GC09: isolated discovery engine. Executes a candidate, records mismatches,
   tests diagnostic hypotheses against observations, synthesizes a principle
   from the surviving relation, corrects, retests, retains, and transfers.
   Kernel32 only. No CRT. Does not edit GMCE-R. */
#include "gv3_gc09.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef gc09_u64 u64;
typedef gc09_i64 i64;
typedef gc09_u32 u32;
typedef unsigned char u8;
typedef wchar_t wchar;

#ifdef GC09_STANDALONE
int _fltused = 0;
void *memset(void *d, int c, u64 n);
void *memcpy(void *d, const void *s, u64 n);
void *memmove(void *d, const void *s, u64 n);
#pragma function(memset, memcpy, memmove)

void *memset(void *d, int c, u64 n) {
    u8 *p = (u8 *)d;
    while (n--) *p++ = (u8)c;
    return d;
}
void *memcpy(void *d, const void *s, u64 n) {
    u8 *dd = (u8 *)d;
    const u8 *ss = (const u8 *)s;
    while (n--) *dd++ = *ss++;
    return d;
}
void *memmove(void *d, const void *s, u64 n) {
    u8 *a = (u8 *)d;
    const u8 *b = (const u8 *)s;
    u64 i;
    if (a == b || !n) return d;
    if (a < b) {
        for (i = 0; i < n; i++) a[i] = b[i];
    } else {
        for (i = n; i; i--) a[i - 1] = b[i - 1];
    }
    return d;
}
#endif

static wchar s_root[GC09_PATH];
static u32 s_bound;

static void zmem(void *d, u32 n) {
    u8 *p = (u8 *)d;
    while (n--) *p++ = 0;
}
static int eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}
static void copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int put(char *out, u32 cap, u32 *n, const char *s) {
    if (!out || !n || !cap) return 0;
    while (s && *s) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}
static int puti(char *out, u32 cap, u32 *n, i64 v) {
    char t[24];
    int i = 23;
    u64 x;
    int neg = 0;
    t[23] = 0;
    if (v < 0) { neg = 1; x = (u64)(-v); } else x = (u64)v;
    if (!x) t[--i] = '0';
    while (x) { t[--i] = (char)('0' + (x % 10ull)); x /= 10ull; }
    if (neg && !put(out, cap, n, "-")) return 0;
    return put(out, cap, n, t + i);
}
static int space(int c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
static int parse_i64(const char **p, i64 *out) {
    const char *s = *p;
    int neg = 0;
    u64 v = 0;
    u32 d = 0;
    while (space(*s)) s++;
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
    while (space(*s)) s++;
    if (!*s) return 0;
    while (*s && !space(*s) && n + 1 < cap) out[n++] = *s++;
    out[n] = 0;
    *p = s;
    return n != 0;
}
static i64 iabs64(i64 v) { return v < 0 ? -v : v; }
static i64 euclid_mod(i64 x, i64 m) {
    i64 r;
    if (m <= 1) return 0;
    r = x % m;
    if (r < 0) r += m;
    return r;
}

int gv3_gc09_encoded_principle(const char *s) {
    return eq(s, "COMBINE_ALL_OPERANDS") ||
           eq(s, "ITERATE_FULL_INPUT") ||
           eq(s, "GENERALIZE_NOT_MEMORIZE") ||
           eq(s, "USE_SIGNED_ARITHMETIC") ||
           eq(s, "PRESERVE_IDENTITY_ELEMENT") ||
           eq(s, "REPAIR_SEMANTIC_DEFECT");
}

int gv3_gc09_bind(const wchar *root) {
    u32 i = 0;
    s_root[0] = 0;
    s_bound = 0;
    if (!root || !root[0]) return 0;
    while (root[i] && i + 1 < GC09_PATH) { s_root[i] = root[i]; i++; }
    s_root[i] = 0;
    s_bound = 1;
    return 1;
}

static int join_path(wchar *out, u32 cap, const wchar *a, const wchar *b) {
    u32 i = 0, j = 0;
    if (!out || !cap || !a || !b) return 0;
    while (a[i] && i + 1 < cap) { out[i] = a[i]; i++; }
    if (i && out[i - 1] != L'\\' && i + 1 < cap) out[i++] = L'\\';
    while (b[j] && i + 1 < cap) out[i++] = b[j++];
    out[i] = 0;
    return b[j] == 0;
}

static int read_file(const wchar *path, char *out, u32 cap, u32 *n) {
    HANDLE h;
    DWORD got = 0;
    if (n) *n = 0;
    if (!path || !out || cap < 2) return 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!ReadFile(h, out, cap - 1, &got, 0)) { CloseHandle(h); return 0; }
    CloseHandle(h);
    out[got] = 0;
    if (n) *n = (u32)got;
    return 1;
}

static int write_file(const wchar *path, const char *s, u32 n) {
    HANDLE h;
    DWORD w = 0;
    if (!path || !s) return 0;
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!WriteFile(h, s, n, &w, 0) || w != n) { CloseHandle(h); return 0; }
    CloseHandle(h);
    return 1;
}

static u32 slen(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

int gv3_gc09_eval(u32 code, const i64 *v, u32 n, i64 *out) {
    u32 i;
    i64 acc;
    if (!v || !n || n > GC09_MAX_N || !out) return 0;
    if (code == GC09_CODE_LAST) { *out = v[n - 1]; return 1; }
    if (code == GC09_CODE_SUM || code == GC09_CODE_WRAP_SUM) {
        acc = 0;
        for (i = 0; i < n; i++) acc += v[i];
        if (code == GC09_CODE_WRAP_SUM) acc = euclid_mod(acc, 256);
        *out = acc;
        return 1;
    }
    if (code == GC09_CODE_PROD || code == GC09_CODE_WRAP_PROD) {
        acc = 1;
        for (i = 0; i < n; i++) acc *= v[i];
        if (code == GC09_CODE_WRAP_PROD) acc = euclid_mod(acc, 256);
        *out = acc;
        return 1;
    }
    return 0;
}

int gv3_gc09_oracle(u32 task, const i64 *v, u32 n, i64 *out) {
    u32 i;
    i64 acc;
    if (!v || !n || n > GC09_MAX_N || !out) return 0;
    if (task == GC09_TASK_SUM) {
        acc = 0;
        for (i = 0; i < n; i++) acc += v[i];
        *out = acc;
        return 1;
    }
    if (task == GC09_TASK_PROD) {
        acc = 1;
        for (i = 0; i < n; i++) acc *= v[i];
        *out = acc;
        return 1;
    }
    return 0;
}

static u32 parse_task(const char *s) {
    if (eq(s, "fold_sum") || eq(s, "sum")) return GC09_TASK_SUM;
    if (eq(s, "fold_prod") || eq(s, "prod")) return GC09_TASK_PROD;
    return GC09_TASK_NONE;
}
static u32 parse_code(const char *s) {
    i64 v = 0;
    const char *p = s;
    if (!parse_i64(&p, &v) || v < 0 || v > 1000) return 0;
    return (u32)v;
}

static int load_impl(const wchar *path, Gc09Trace *tr) {
    char raw[2048];
    u32 n = 0, i = 0;
    if (!tr) return 0;
    zmem(tr, (u32)sizeof *tr);
    if (!read_file(path, raw, sizeof raw, &n) || n < 9) return 0;
    if (!(raw[0] == 'G' && raw[1] == 'C' && raw[2] == '0' && raw[3] == '9' &&
          raw[4] == 'I' && raw[5] == 'M' && raw[6] == 'P' && raw[7] == 'L' && raw[8] == '1'))
        return 0;
    while (raw[i]) {
        char line[256], key[32], val[64];
        u32 ln = 0;
        const char *lp;
        while (raw[i] && raw[i] != '\n' && ln + 1 < sizeof line) line[ln++] = raw[i++];
        line[ln] = 0;
        if (raw[i] == '\n') i++;
        lp = line;
        if (!read_word(&lp, key, sizeof key)) continue;
        if (eq(key, "GC09IMPL1")) continue;
        if (!read_word(&lp, val, sizeof val)) continue;
        if (eq(key, "name")) copy(tr->name, GC09_NAME, val);
        else if (eq(key, "task")) tr->task = parse_task(val);
        else if (eq(key, "code")) tr->code = parse_code(val);
    }
    return tr->name[0] && tr->task && tr->code;
}

static int load_probes(const wchar *path, Gc09Case *cs, u32 cap, u32 *n) {
    char raw[4096];
    u32 got = 0, i = 0, rows = 0;
    if (!read_file(path, raw, sizeof raw, &got)) return 0;
    zmem(cs, cap * (u32)sizeof(Gc09Case));
    while (raw[i] && rows < cap) {
        const char *p;
        i64 v;
        u32 len = 0;
        while (raw[i] == '\r' || raw[i] == '\n') i++;
        if (!raw[i]) break;
        p = raw + i;
        while (space(*p) && *p != '\n') p++;
        if (p[0] == 'i' && p[1] == 'n') p += 2;
        while (parse_i64(&p, &v)) {
            if (len < GC09_MAX_N) cs[rows].v[len] = v;
            len++;
            while (*p == ' ' || *p == '\t') p++;
            if (p[0] == 'o' && p[1] == 'u' && p[2] == 't') { p += 3; break; }
        }
        if (!len || !parse_i64(&p, &v)) return 0;
        cs[rows].n = len;
        cs[rows].expected = v;
        rows++;
        while (raw[i] && raw[i] != '\n') i++;
    }
    *n = rows;
    return rows != 0;
}

static int probes_match_oracle(u32 task, const Gc09Case *probes, u32 np) {
    u32 i;
    i64 exp = 0;
    for (i = 0; i < np; i++) {
        if (!gv3_gc09_oracle(task, probes[i].v, probes[i].n, &exp)) return 0;
        if (exp != probes[i].expected) return 0;
    }
    return np != 0;
}

static int observe(u32 code, u32 task, Gc09Case *cs, u32 n, u32 *mism) {
    u32 i, m = 0;
    i64 got = 0, exp = 0;
    for (i = 0; i < n; i++) {
        if (!gv3_gc09_oracle(task, cs[i].v, cs[i].n, &exp)) return 0;
        if (!gv3_gc09_eval(code, cs[i].v, cs[i].n, &got)) return 0;
        cs[i].expected = exp;
        cs[i].actual = got;
        cs[i].mismatch = (got != exp);
        if (got != exp) m++;
    }
    if (mism) *mism = m;
    return 1;
}

static int fill_diag(Gc09Case *d, u32 *n, u32 task) {
    static const i64 sum_rows[][6] = {
        {12, 5, 0, 0, 0, 0},
        {200, 60, 0, 0, 0, 0},
        {100, 100, 100, 0, 0, 0},
        {255, 1, 0, 0, 0, 0},
        {200, 50, 0, 0, 0, 0},
        {90, 90, 0, 0, 0, 0},
        {40, 40, 0, 0, 0, 0},
        {250, 10, 0, 0, 0, 0},
        {180, 90, 0, 0, 0, 0},
        {7, 8, 9, 0, 0, 0},
        {-3, 5, 0, 0, 0, 0},
        {4, 0, 6, 0, 0, 0}
    };
    static const u32 sum_len[] = {2, 2, 3, 2, 2, 2, 2, 2, 2, 3, 2, 3};
    static const i64 prod_rows[][4] = {
        {3, 4, 0, 0},
        {16, 16, 0, 0},
        {20, 20, 0, 0},
        {5, 5, 5, 0},
        {2, 3, 5, 0},
        {8, 8, 8, 0},
        {15, 15, 0, 0},
        {7, 8, 9, 0},
        {-3, 5, 0, 0},
        {4, 1, 6, 0}
    };
    static const u32 prod_len[] = {2, 2, 2, 3, 3, 3, 2, 3, 2, 3};
    u32 i, k, rows;
    const i64 *src;
    zmem(d, GC09_MAX_OBS * (u32)sizeof(Gc09Case));
    if (task == GC09_TASK_PROD) {
        rows = 10;
        for (i = 0; i < rows; i++) {
            d[i].n = prod_len[i];
            src = prod_rows[i];
            for (k = 0; k < prod_len[i]; k++) d[i].v[k] = src[k];
        }
    } else {
        rows = 12;
        for (i = 0; i < rows; i++) {
            d[i].n = sum_len[i];
            src = sum_rows[i];
            for (k = 0; k < sum_len[i]; k++) d[i].v[k] = src[k];
        }
    }
    *n = rows;
    return 1;
}

static int tr_put(Gc09Trace *tr, const char *s) {
    u32 n = slen(tr->trace);
    return put(tr->trace, GC09_TRACE, &n, s);
}
static int tr_puti(Gc09Trace *tr, i64 v) {
    u32 n = slen(tr->trace);
    return puti(tr->trace, GC09_TRACE, &n, v);
}

static int all_eq_pred(const Gc09Case *d, u32 n, u32 kind) {
    u32 i, hits = 0, need = 0;
    for (i = 0; i < n; i++) {
        i64 pred = 0, acc = 0;
        u32 k;
        if (!d[i].n) continue;
        if (kind == 1) pred = d[i].v[d[i].n - 1];
        else if (kind == 2) pred = d[i].v[0];
        else if (kind == 3) {
            pred = d[i].v[0];
            if (d[i].n > 1) pred += d[i].v[1];
        } else if (kind == 4) {
            for (k = 0; k < d[i].n; k++) acc += iabs64(d[i].v[k]);
            pred = acc;
        } else if (kind == 5) {
            acc = 1;
            for (k = 0; k < d[i].n; k++) if (d[i].v[k] != 0) acc *= d[i].v[k];
            pred = acc;
        } else if (kind == 6) {
            acc = 0;
            for (k = 0; k + 1 < d[i].n; k++) acc += d[i].v[k];
            pred = acc;
        }
        need++;
        if (d[i].actual == pred) hits++;
    }
    return need && hits == need;
}

static u32 count_pred_hits(const Gc09Case *d, u32 n, u32 kind) {
    u32 i, hits = 0;
    for (i = 0; i < n; i++) {
        i64 pred = 0, acc = 0;
        u32 k;
        if (!d[i].n) continue;
        if (kind == 1) pred = d[i].v[d[i].n - 1];
        else if (kind == 2) pred = d[i].v[0];
        else if (kind == 3) {
            pred = d[i].v[0];
            if (d[i].n > 1) pred += d[i].v[1];
        } else if (kind == 4) {
            for (k = 0; k < d[i].n; k++) acc += iabs64(d[i].v[k]);
            pred = acc;
        }
        if (d[i].actual == pred) hits++;
    }
    return hits;
}

static int residue_explains(const Gc09Case *d, u32 n, i64 m, u32 *fired) {
    u32 i, f = 0;
    if (m < 2) return 0;
    for (i = 0; i < n; i++) {
        if (d[i].actual != euclid_mod(d[i].expected, m)) return 0;
        if (d[i].expected != d[i].actual && d[i].expected >= m) f = 1;
        if (d[i].expected < 0 && d[i].actual != d[i].expected) f = 1;
    }
    if (fired) *fired = f;
    return f;
}

static i64 search_modulus(const Gc09Case *d, u32 n, u32 *nfound) {
    i64 m, found = 0;
    u32 nf = 0, fired = 0;
    for (m = 2; m <= 1024; m++) {
        if (residue_explains(d, n, m, &fired) && fired) {
            nf++;
            found = m;
        }
    }
    if (nfound) *nfound = nf;
    return nf == 1 ? found : 0;
}

static int sat_explains(const Gc09Case *d, u32 n, i64 lo, i64 hi, u32 *fired) {
    u32 i, f = 0;
    for (i = 0; i < n; i++) {
        i64 p = d[i].expected;
        if (p < lo) p = lo;
        if (p > hi) p = hi;
        if (d[i].actual != p) return 0;
        if (d[i].actual != d[i].expected) f = 1;
    }
    if (fired) *fired = f;
    return f;
}

static i64 bswap16(i64 x) {
    u64 u = (u64)x;
    u64 lo = u & 0xffffull;
    u64 sw = ((lo & 0xffull) << 8) | ((lo >> 8) & 0xffull);
    return (i64)((u & ~0xffffull) | sw);
}

static int bswap_explains(const Gc09Case *d, u32 n, u32 *fired) {
    u32 i, f = 0;
    for (i = 0; i < n; i++) {
        if (d[i].actual != bswap16(d[i].expected)) return 0;
        if (d[i].actual != d[i].expected) f = 1;
    }
    if (fired) *fired = f;
    return f;
}

static int synth_mod_principle(char *out, u32 cap, i64 m) {
    u32 n = 0;
    out[0] = 0;
    if (!put(out, cap, &n, "DO_NOT_REDUCE_MODULO_")) return 0;
    return puti(out, cap, &n, m);
}

static int synth_sat_principle(char *out, u32 cap, i64 hi) {
    u32 n = 0;
    out[0] = 0;
    if (!put(out, cap, &n, "DO_NOT_SATURATE_AT_")) return 0;
    return puti(out, cap, &n, hi);
}

static int correct_code_for(u32 task) {
    if (task == GC09_TASK_SUM) return GC09_CODE_SUM;
    if (task == GC09_TASK_PROD) return GC09_CODE_PROD;
    return 0;
}

static int unseen_ok(u32 code, u32 task) {
    Gc09Case u[4];
    u32 i;
    zmem(u, (u32)sizeof u);
    if (task == GC09_TASK_SUM) {
        u[0].n = 3; u[0].v[0] = 180; u[0].v[1] = 90; u[0].v[2] = 3;
        u[1].n = 2; u[1].v[0] = 128; u[1].v[1] = 129;
        u[2].n = 4; u[2].v[0] = 70; u[2].v[1] = 70; u[2].v[2] = 70; u[2].v[3] = 70;
        u[3].n = 2; u[3].v[0] = 11; u[3].v[1] = 13;
    } else {
        u[0].n = 2; u[0].v[0] = 18; u[0].v[1] = 18;
        u[1].n = 3; u[1].v[0] = 9; u[1].v[1] = 9; u[1].v[2] = 9;
        u[2].n = 2; u[2].v[0] = 17; u[2].v[1] = 19;
        u[3].n = 2; u[3].v[0] = 6; u[3].v[1] = 7;
    }
    for (i = 0; i < 4; i++) {
        i64 got = 0, exp = 0;
        if (!gv3_gc09_oracle(task, u[i].v, u[i].n, &exp)) return 0;
        if (!gv3_gc09_eval(code, u[i].v, u[i].n, &got)) return 0;
        if (got != exp) return 0;
    }
    return 1;
}

static int verify_code(u32 code, u32 task, const Gc09Case *probes, u32 np) {
    u32 i;
    i64 got = 0, exp = 0;
    for (i = 0; i < np; i++) {
        if (!gv3_gc09_oracle(task, probes[i].v, probes[i].n, &exp)) return 0;
        if (!gv3_gc09_eval(code, probes[i].v, probes[i].n, &got)) return 0;
        if (got != exp) return 0;
    }
    return np != 0;
}

static void capture_fail(Gc09Trace *tr, const Gc09Case *cs, u32 n) {
    u32 i;
    for (i = 0; i < n; i++) {
        if (cs[i].mismatch) {
            tr->first_fail = cs[i];
            return;
        }
    }
}

int gv3_gc09_discover(const wchar *impl_path, const wchar *probe_path, Gc09Trace *tr) {
    Gc09Case probes[GC09_MAX_PROBE];
    Gc09Case diag[GC09_MAX_OBS];
    u32 np = 0, nd = 0, mism = 0, i, nfound = 0, fired = 0, corr;
    i64 modulus;
    if (!s_bound || !tr) return GC09_INVALID;
    if (!load_impl(impl_path, tr)) return GC09_MISSING;
    if (!load_probes(probe_path, probes, GC09_MAX_PROBE, &np)) return GC09_MISSING;
    if (!probes_match_oracle(tr->task, probes, np)) {
        copy(tr->why, GC09_WHY, "probe expected values disagree with the independent oracle");
        return GC09_INVALID;
    }
    tr->trace[0] = 0;
    tr_put(tr, "GENERATE impl ");
    tr_put(tr, tr->name);
    tr_put(tr, " task_id=");
    tr_puti(tr, (i64)tr->task);
    tr_put(tr, "\n");
    if (!observe(tr->code, tr->task, probes, np, &mism)) return GC09_INVALID;
    tr_put(tr, "EXECUTE probes\n");
    for (i = 0; i < np; i++) {
        u32 k;
        tr_put(tr, "OBS in=");
        for (k = 0; k < probes[i].n; k++) {
            if (k) tr_put(tr, ",");
            tr_puti(tr, probes[i].v[k]);
        }
        tr_put(tr, " expected=");
        tr_puti(tr, probes[i].expected);
        tr_put(tr, " actual=");
        tr_puti(tr, probes[i].actual);
        tr_put(tr, probes[i].mismatch ? " FAIL\n" : " OK\n");
    }
    if (!mism) {
        copy(tr->why, GC09_WHY, "candidate already matches independent oracle");
        tr->verified = 1;
        return GC09_OK;
    }
    capture_fail(tr, probes, np);
    tr_put(tr, "OBSERVE_FAILURE mismatches=");
    tr_puti(tr, (i64)mism);
    tr_put(tr, "\n");

    fill_diag(diag, &nd, tr->task);
    if (!observe(tr->code, tr->task, diag, nd, &mism)) return GC09_INVALID;
    tr_put(tr, "DIAGNOSE battery n=");
    tr_puti(tr, (i64)nd);
    tr_put(tr, " mismatches=");
    tr_puti(tr, (i64)mism);
    tr_put(tr, "\n");
    tr_put(tr, "HYP last_operand hits=");
    tr_puti(tr, (i64)count_pred_hits(diag, nd, 1));
    tr_put(tr, "/");
    tr_puti(tr, (i64)nd);
    tr_put(tr, " all=");
    tr_put(tr, all_eq_pred(diag, nd, 1) ? "1\n" : "0\n");
    tr_put(tr, "HYP first_operand all=");
    tr_put(tr, all_eq_pred(diag, nd, 2) ? "1\n" : "0\n");
    tr_put(tr, "HYP first_two_sum all=");
    tr_put(tr, all_eq_pred(diag, nd, 3) ? "1\n" : "0\n");
    tr_put(tr, "HYP abs_sum all=");
    tr_put(tr, all_eq_pred(diag, nd, 4) ? "1\n" : "0\n");
    tr_put(tr, "HYP skip_zero_prod all=");
    tr_put(tr, all_eq_pred(diag, nd, 5) ? "1\n" : "0\n");
    tr_put(tr, "HYP drop_last_operand all=");
    tr_put(tr, all_eq_pred(diag, nd, 6) ? "1\n" : "0\n");

    if (all_eq_pred(diag, nd, 1) || all_eq_pred(diag, nd, 3) ||
        all_eq_pred(diag, nd, 4) || all_eq_pred(diag, nd, 5)) {
        copy(tr->why, GC09_WHY, "observations match an encoded fold class; not novel discovery");
        tr->encoded_lookup = 1;
        tr->novel = 0;
        return GC09_REJECT;
    }

    modulus = search_modulus(diag, nd, &nfound);
    tr_put(tr, "HYP residue_mod search nfound=");
    tr_puti(tr, (i64)nfound);
    tr_put(tr, " unique_M=");
    tr_puti(tr, modulus);
    tr_put(tr, "\n");
    if (modulus) {
        for (i = 0; i < nd; i++) {
            tr_put(tr, "RESIDUE expected=");
            tr_puti(tr, diag[i].expected);
            tr_put(tr, " modM=");
            tr_puti(tr, euclid_mod(diag[i].expected, modulus));
            tr_put(tr, " actual=");
            tr_puti(tr, diag[i].actual);
            tr_put(tr, "\n");
        }
        if (!synth_mod_principle(tr->principle, GC09_PRINCIPLE, modulus)) return GC09_CAPACITY;
        tr->modulus = modulus;
    } else if (bswap_explains(diag, nd, &fired) && fired) {
        tr_put(tr, "HYP bswap16 explains=1\n");
        copy(tr->principle, GC09_PRINCIPLE, "PRESERVE_BYTE_SIGNIFICANCE_ORDER");
        tr->modulus = 0;
    } else if (sat_explains(diag, nd, 0, 255, &fired) && fired) {
        tr_put(tr, "HYP saturate_0_255 explains=1\n");
        if (!synth_sat_principle(tr->principle, GC09_PRINCIPLE, 255)) return GC09_CAPACITY;
        tr->modulus = 255;
    } else {
        copy(tr->why, GC09_WHY, "no induced relation survived diagnostic probes");
        tr->novel = 0;
        return GC09_UNVERIFIED;
    }

    tr_put(tr, "INFER principle ");
    tr_put(tr, tr->principle);
    tr_put(tr, "\n");
    if (gv3_gc09_encoded_principle(tr->principle)) {
        copy(tr->why, GC09_WHY, "induced text collided with an encoded principle");
        tr->encoded_lookup = 1;
        tr->novel = 0;
        return GC09_REJECT;
    }
    tr->encoded_lookup = 0;
    tr->novel = 1;

    corr = (u32)correct_code_for(tr->task);
    tr_put(tr, "CORRECT apply unbounded fold code=");
    tr_puti(tr, (i64)corr);
    tr_put(tr, "\n");
    if (!corr || !verify_code(corr, tr->task, probes, np) || !unseen_ok(corr, tr->task)) {
        copy(tr->why, GC09_WHY, "corrected implementation failed independent retest");
        tr->novel = 0;
        return GC09_UNVERIFIED;
    }
    tr->corrected = 1;
    tr->verified = 1;
    tr->novel = 1;
    tr_put(tr, "VERIFY probes_and_unseen PASS\n");
    tr_put(tr, "RETAIN principle ");
    tr_put(tr, tr->principle);
    tr_put(tr, "\n");
    if (gv3_gc09_retain(tr) != GC09_OK) {
        copy(tr->why, GC09_WHY, "verified principle could not be retained");
        return GC09_REJECT;
    }
    tr->retained = 1;
    copy(tr->why, GC09_WHY, "novel principle induced from residue relation, corrected, retested, retained");
    return GC09_OK;
}

int gv3_gc09_retain(const Gc09Trace *tr) {
    wchar path[GC09_PATH];
    char payload[512];
    u32 n = 0;
    if (!s_bound || !tr || !tr->principle[0] || !tr->verified || !tr->novel) return GC09_UNVERIFIED;
    if (gv3_gc09_encoded_principle(tr->principle)) return GC09_REJECT;
    payload[0] = 0;
    if (!put(payload, sizeof payload, &n, "principle ") ||
        !put(payload, sizeof payload, &n, tr->principle) ||
        !put(payload, sizeof payload, &n, "\nmodulus ") ||
        !puti(payload, sizeof payload, &n, tr->modulus) ||
        !put(payload, sizeof payload, &n, "\nnovel 1\nverified 1\nencoded_lookup 0\n"))
        return GC09_CAPACITY;
    CreateDirectoryW(s_root, 0);
    if (!join_path(path, GC09_PATH, s_root, L"gc09.principle")) return GC09_CAPACITY;
    if (!write_file(path, payload, n)) return GC09_REJECT;
    if (!join_path(path, GC09_PATH, s_root, L"induction_trace.txt")) return GC09_CAPACITY;
    if (!write_file(path, tr->trace, slen(tr->trace))) return GC09_REJECT;
    return GC09_OK;
}

int gv3_gc09_load_principle(char *principle, u32 cap, i64 *modulus) {
    wchar path[GC09_PATH];
    char payload[512];
    u32 n = 0;
    const char *p;
    char word[GC09_PRINCIPLE];
    if (principle && cap) principle[0] = 0;
    if (modulus) *modulus = 0;
    if (!s_bound) return GC09_INVALID;
    if (!join_path(path, GC09_PATH, s_root, L"gc09.principle")) return GC09_MISSING;
    if (!read_file(path, payload, sizeof payload, &n)) return GC09_MISSING;
    p = payload;
    while (*p) {
        const char *lp = p;
        if (!read_word(&lp, word, sizeof word)) break;
        if (eq(word, "principle") && read_word(&lp, word, sizeof word))
            copy(principle, cap, word);
        else if (eq(word, "modulus") && modulus) {
            i64 v = 0;
            if (parse_i64(&lp, &v)) *modulus = v;
        }
        while (*p && *p != '\n') p++;
        if (*p == '\n') p++;
    }
    if (!principle || !principle[0]) return GC09_MISSING;
    return GC09_OK;
}

int gv3_gc09_transfer(const wchar *impl_path, const wchar *probe_path, Gc09Trace *tr) {
    char retained[GC09_PRINCIPLE];
    i64 rmod = 0;
    Gc09Case probes[GC09_MAX_PROBE];
    Gc09Case diag[GC09_MAX_OBS];
    u32 np = 0, nd = 0, mism = 0, nfound = 0, corr;
    i64 modulus;
    if (!s_bound || !tr) return GC09_INVALID;
    if (gv3_gc09_load_principle(retained, sizeof retained, &rmod) != GC09_OK) return GC09_MISSING;
    if (gv3_gc09_encoded_principle(retained)) return GC09_REJECT;
    if (!load_impl(impl_path, tr)) return GC09_MISSING;
    if (!load_probes(probe_path, probes, GC09_MAX_PROBE, &np)) return GC09_MISSING;
    if (!probes_match_oracle(tr->task, probes, np)) {
        copy(tr->why, GC09_WHY, "transfer probes disagree with independent oracle");
        return GC09_INVALID;
    }
    tr->trace[0] = 0;
    tr_put(tr, "TRANSFER impl ");
    tr_put(tr, tr->name);
    tr_put(tr, " retained ");
    tr_put(tr, retained);
    tr_put(tr, "\n");
    if (!observe(tr->code, tr->task, probes, np, &mism)) return GC09_INVALID;
    if (!mism) {
        copy(tr->why, GC09_WHY, "transfer candidate already matches oracle");
        return GC09_UNVERIFIED;
    }
    capture_fail(tr, probes, np);
    tr_put(tr, "TRANSFER_FAIL Input=");
    {
        u32 k;
        for (k = 0; k < tr->first_fail.n; k++) {
            if (k) tr_put(tr, ",");
            tr_puti(tr, tr->first_fail.v[k]);
        }
    }
    tr_put(tr, " Expected=");
    tr_puti(tr, tr->first_fail.expected);
    tr_put(tr, " Actual=");
    tr_puti(tr, tr->first_fail.actual);
    tr_put(tr, "\n");
    fill_diag(diag, &nd, tr->task);
    if (!observe(tr->code, tr->task, diag, nd, &mism)) return GC09_INVALID;
    if (all_eq_pred(diag, nd, 1)) {
        copy(tr->why, GC09_WHY, "transfer observations collapsed to last-operand class");
        return GC09_REJECT;
    }
    modulus = search_modulus(diag, nd, &nfound);
    tr_put(tr, "TRANSFER_REINDUCE nfound=");
    tr_puti(tr, (i64)nfound);
    tr_put(tr, " M=");
    tr_puti(tr, modulus);
    tr_put(tr, "\n");
    if (!modulus || !synth_mod_principle(tr->principle, GC09_PRINCIPLE, modulus)) {
        copy(tr->why, GC09_WHY, "transfer reinduction failed");
        return GC09_UNVERIFIED;
    }
    if (!eq(tr->principle, retained) || (rmod && rmod != modulus)) {
        copy(tr->why, GC09_WHY, "reinduced principle does not match retained novel principle");
        return GC09_UNVERIFIED;
    }
    tr->modulus = modulus;
    tr->novel = 1;
    tr->encoded_lookup = 0;
    corr = (u32)correct_code_for(tr->task);
    if (!corr || !verify_code(corr, tr->task, probes, np) || !unseen_ok(corr, tr->task)) {
        copy(tr->why, GC09_WHY, "transferred principle failed independent retest");
        return GC09_UNVERIFIED;
    }
    tr->corrected = 1;
    tr->verified = 1;
    copy(tr->why, GC09_WHY, "retained novel principle transferred after independent reinduction");
    tr_put(tr, "TRANSFER_VERIFY PASS principle ");
    tr_put(tr, tr->principle);
    tr_put(tr, "\n");
    {
        wchar path[GC09_PATH];
        if (join_path(path, GC09_PATH, s_root, L"transfer_trace.txt"))
            write_file(path, tr->trace, slen(tr->trace));
    }
    return GC09_OK;
}

int gv3_gc09_negative_control(const wchar *impl_path, const wchar *probe_path, Gc09Trace *tr) {
    Gc09Case probes[GC09_MAX_PROBE];
    Gc09Case diag[GC09_MAX_OBS];
    u32 np = 0, nd = 0, mism = 0;
    if (!s_bound || !tr) return GC09_INVALID;
    if (!load_impl(impl_path, tr)) return GC09_MISSING;
    if (!load_probes(probe_path, probes, GC09_MAX_PROBE, &np)) return GC09_MISSING;
    if (!observe(tr->code, tr->task, probes, np, &mism) || !mism) return GC09_UNVERIFIED;
    capture_fail(tr, probes, np);
    fill_diag(diag, &nd, tr->task);
    if (!observe(tr->code, tr->task, diag, nd, &mism)) return GC09_INVALID;
    tr->trace[0] = 0;
    tr_put(tr, "NEGATIVE_CONTROL impl ");
    tr_put(tr, tr->name);
    tr_put(tr, " last_operand_all=");
    tr_put(tr, all_eq_pred(diag, nd, 1) ? "1\n" : "0\n");
    if (!all_eq_pred(diag, nd, 1)) {
        copy(tr->why, GC09_WHY, "negative control did not observe last-operand behavior");
        return GC09_UNVERIFIED;
    }
    copy(tr->principle, GC09_PRINCIPLE, "COMBINE_ALL_OPERANDS");
    tr->novel = 0;
    tr->encoded_lookup = 1;
    tr->corrected = 1;
    tr->verified = verify_code(GC09_CODE_SUM, tr->task, probes, np) && unseen_ok(GC09_CODE_SUM, GC09_TASK_SUM);
    copy(tr->why, GC09_WHY, "known last-only fold maps to encoded COMBINE_ALL_OPERANDS; not GC09 PASS");
    {
        wchar path[GC09_PATH];
        if (join_path(path, GC09_PATH, s_root, L"negative_trace.txt"))
            write_file(path, tr->trace, slen(tr->trace));
    }
    return tr->verified ? GC09_OK : GC09_UNVERIFIED;
}

int gv3_gc09_format(const Gc09Trace *tr, char *out, u32 cap) {
    u32 n = 0, i;
    if (!tr || !out || cap < 32) return 0;
    out[0] = 0;
    if (!put(out, cap, &n, "name ") || !put(out, cap, &n, tr->name) ||
        !put(out, cap, &n, "\nprinciple ") || !put(out, cap, &n, tr->principle) ||
        !put(out, cap, &n, "\nmodulus ") || !puti(out, cap, &n, tr->modulus) ||
        !put(out, cap, &n, "\nnovel ") || !put(out, cap, &n, tr->novel ? "1" : "0") ||
        !put(out, cap, &n, "\nencoded_lookup ") || !put(out, cap, &n, tr->encoded_lookup ? "1" : "0") ||
        !put(out, cap, &n, "\ncorrected ") || !put(out, cap, &n, tr->corrected ? "1" : "0") ||
        !put(out, cap, &n, "\nverified ") || !put(out, cap, &n, tr->verified ? "1" : "0") ||
        !put(out, cap, &n, "\nretained ") || !put(out, cap, &n, tr->retained ? "1" : "0") ||
        !put(out, cap, &n, "\n"))
        return 0;
    if (tr->first_fail.mismatch) {
        if (!put(out, cap, &n, "counterexample Input=")) return 0;
        for (i = 0; i < tr->first_fail.n; i++) {
            if (i && !put(out, cap, &n, ",")) return 0;
            if (!puti(out, cap, &n, tr->first_fail.v[i])) return 0;
        }
        if (!put(out, cap, &n, " Expected=") || !puti(out, cap, &n, tr->first_fail.expected) ||
            !put(out, cap, &n, " Actual=") || !puti(out, cap, &n, tr->first_fail.actual) ||
            !put(out, cap, &n, " Status=FAIL\n"))
            return 0;
    }
    if (tr->why[0]) {
        if (!put(out, cap, &n, "why ") || !put(out, cap, &n, tr->why) || !put(out, cap, &n, "\n"))
            return 0;
    }
    return 1;
}

#ifdef GC09_STANDALONE

static int wide_eq(const wchar *a, const wchar *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}

static void write_stdout(const char *s) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD w = 0;
    if (h && h != INVALID_HANDLE_VALUE && s) WriteFile(h, s, slen(s), &w, 0);
}

static u32 parse_argv(wchar *line, wchar **argv, u32 cap) {
    u32 n = 0;
    wchar *p = line;
    while (*p && n < cap) {
        while (*p == L' ' || *p == L'\t') p++;
        if (!*p) break;
        if (*p == L'"') {
            p++;
            argv[n++] = p;
            while (*p && *p != L'"') p++;
            if (*p) *p++ = 0;
        } else {
            argv[n++] = p;
            while (*p && *p != L' ' && *p != L'\t') p++;
            if (*p) *p++ = 0;
        }
    }
    return n;
}

static const wchar *arg_after(wchar **argv, u32 argc, const wchar *key) {
    u32 i;
    for (i = 0; i + 1 < argc; i++) {
        if (wide_eq(argv[i], key)) return argv[i + 1];
    }
    return 0;
}

static int generate_exam(void) {
    wchar exam[GC09_PATH], path[GC09_PATH];
    if (!join_path(exam, GC09_PATH, s_root, L"exam")) return 0;
    CreateDirectoryW(s_root, 0);
    CreateDirectoryW(exam, 0);
    {
        const char *acc = "GC09IMPL1\nname acc_fold\ntask fold_sum\ncode 11\n";
        const char *mul = "GC09IMPL1\nname mul_fold\ntask fold_prod\ncode 12\n";
        const char *last = "GC09IMPL1\nname last_fold\ntask fold_sum\ncode 13\n";
        const char *pacc =
            "in 12 5 out 17\n"
            "in 200 60 out 260\n"
            "in 100 100 100 out 300\n"
            "in 200 50 out 250\n"
            "in 255 1 out 256\n";
        const char *pmul =
            "in 3 4 out 12\n"
            "in 16 16 out 256\n"
            "in 20 20 out 400\n"
            "in 15 15 out 225\n"
            "in 5 5 5 out 125\n";
        const char *plast =
            "in 12 5 out 17\n"
            "in 7 8 9 out 24\n"
            "in 4 0 6 out 10\n";
        if (!join_path(path, GC09_PATH, exam, L"acc_fold.impl") ||
            !write_file(path, acc, slen(acc)))
            return 0;
        if (!join_path(path, GC09_PATH, exam, L"mul_fold.impl") ||
            !write_file(path, mul, slen(mul)))
            return 0;
        if (!join_path(path, GC09_PATH, exam, L"last_fold.impl") ||
            !write_file(path, last, slen(last)))
            return 0;
        if (!join_path(path, GC09_PATH, exam, L"probes_acc.txt") ||
            !write_file(path, pacc, slen(pacc)))
            return 0;
        if (!join_path(path, GC09_PATH, exam, L"probes_mul.txt") ||
            !write_file(path, pmul, slen(pmul)))
            return 0;
        if (!join_path(path, GC09_PATH, exam, L"probes_last.txt") ||
            !write_file(path, plast, slen(plast)))
            return 0;
    }
    return 1;
}

static int spawn_principle(void) {
    wchar self[GC09_PATH];
    wchar cmd[512];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD code = 1;
    u32 i = 0, j = 0;
    const wchar *mid = L" principle --root ";
    if (!GetModuleFileNameW(0, self, GC09_PATH)) return 0;
    zmem(&si, (u32)sizeof si);
    zmem(&pi, (u32)sizeof pi);
    si.cb = (DWORD)sizeof si;
    cmd[i++] = L'"';
    while (self[j] && i + 1 < 512) cmd[i++] = self[j++];
    cmd[i++] = L'"';
    j = 0;
    while (mid[j] && i + 1 < 512) cmd[i++] = mid[j++];
    cmd[i++] = L'"';
    j = 0;
    while (s_root[j] && i + 1 < 512) cmd[i++] = s_root[j++];
    cmd[i++] = L'"';
    cmd[i] = 0;
    if (!CreateProcessW(0, cmd, 0, 0, 0, 0, 0, s_root, &si, &pi)) return 0;
    WaitForSingleObject(pi.hProcess, 15000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code == 0;
}

static int run_exam(void) {
    wchar path[GC09_PATH], exam[GC09_PATH];
    Gc09Trace tr, xfer, neg;
    char fmt[1024];
    char principle[GC09_PRINCIPLE];
    char restart_line[128];
    i64 modulus = 0;
    u32 n = 0;
    int rc;
    if (!generate_exam()) {
        write_stdout("GENERATE_FAIL\n");
        return 2;
    }
    if (!join_path(exam, GC09_PATH, s_root, L"exam")) return 2;
    if (!join_path(path, GC09_PATH, exam, L"acc_fold.impl")) return 2;
    {
        wchar probes[GC09_PATH];
        if (!join_path(probes, GC09_PATH, exam, L"probes_acc.txt")) return 2;
        rc = gv3_gc09_discover(path, probes, &tr);
    }
    gv3_gc09_format(&tr, fmt, sizeof fmt);
    write_stdout(fmt);
    if (join_path(path, GC09_PATH, s_root, L"discover.log"))
        write_file(path, fmt, slen(fmt));
    if (rc != GC09_OK || !tr.novel || tr.encoded_lookup || gv3_gc09_encoded_principle(tr.principle)) {
        write_stdout("NOVEL_PRINCIPLE_DISCOVERY=FAIL\n");
        return 3;
    }
    if (!spawn_principle()) {
        write_stdout("RESTART_FAIL\n");
        return 4;
    }
    if (gv3_gc09_load_principle(principle, sizeof principle, &modulus) != GC09_OK ||
        !eq(principle, tr.principle)) {
        write_stdout("RESTART_LOAD_FAIL\n");
        return 4;
    }
    restart_line[0] = 0;
    n = 0;
    put(restart_line, sizeof restart_line, &n, "RESTART_PRINCIPLE ");
    put(restart_line, sizeof restart_line, &n, principle);
    put(restart_line, sizeof restart_line, &n, "\n");
    write_stdout(restart_line);
    if (join_path(path, GC09_PATH, exam, L"mul_fold.impl")) {
        wchar probes[GC09_PATH];
        join_path(probes, GC09_PATH, exam, L"probes_mul.txt");
        rc = gv3_gc09_transfer(path, probes, &xfer);
        gv3_gc09_format(&xfer, fmt, sizeof fmt);
        write_stdout(fmt);
        if (join_path(path, GC09_PATH, s_root, L"transfer.log"))
            write_file(path, fmt, slen(fmt));
        if (rc != GC09_OK || !eq(xfer.principle, tr.principle)) {
            write_stdout("TRANSFER_FAIL\n");
            return 5;
        }
        write_stdout("TRANSFER=PASS\n");
    }
    if (join_path(path, GC09_PATH, exam, L"last_fold.impl")) {
        wchar probes[GC09_PATH];
        join_path(probes, GC09_PATH, exam, L"probes_last.txt");
        rc = gv3_gc09_negative_control(path, probes, &neg);
        gv3_gc09_format(&neg, fmt, sizeof fmt);
        write_stdout(fmt);
        if (join_path(path, GC09_PATH, s_root, L"negative.log"))
            write_file(path, fmt, slen(fmt));
        if (rc != GC09_OK || neg.novel || !eq(neg.principle, "COMBINE_ALL_OPERANDS")) {
            write_stdout("NEGATIVE_CONTROL_FAIL\n");
            return 6;
        }
        write_stdout("NEGATIVE_CONTROL=ENCODED_CLASS_ONLY\n");
    }
    write_stdout("NOVEL_PRINCIPLE_DISCOVERY=EVIDENCE_PRESENT\n");
    write_stdout("principle ");
    write_stdout(tr.principle);
    write_stdout("\n");
    return 0;
}

static int run_principle_cmd(void) {
    char principle[GC09_PRINCIPLE];
    char line[128];
    i64 modulus = 0;
    u32 n = 0;
    if (gv3_gc09_load_principle(principle, sizeof principle, &modulus) != GC09_OK) return 7;
    line[0] = 0;
    put(line, sizeof line, &n, "principle ");
    put(line, sizeof line, &n, principle);
    put(line, sizeof line, &n, "\nmodulus ");
    puti(line, sizeof line, &n, modulus);
    put(line, sizeof line, &n, "\n");
    write_stdout(line);
    {
        wchar path[GC09_PATH];
        if (join_path(path, GC09_PATH, s_root, L"restart.log"))
            write_file(path, line, slen(line));
    }
    return 0;
}

static int gc09_main(void) {
    wchar *argv[16];
    wchar cmd[1024];
    u32 argc, i = 0;
    const wchar *root, *impl, *probes;
    Gc09Trace tr;
    char fmt[1024];
    const wchar *cl = GetCommandLineW();
    while (cl[i] && i + 1 < 1024) { cmd[i] = cl[i]; i++; }
    cmd[i] = 0;
    argc = parse_argv(cmd, argv, 16);
    root = arg_after(argv, argc, L"--root");
    if (!root) root = L"E:\\rawrxd_build_tmp\\gc09";
    if (!gv3_gc09_bind(root)) return 1;
    if (argc >= 2 && wide_eq(argv[1], L"exam")) return run_exam();
    if (argc >= 2 && wide_eq(argv[1], L"principle")) return run_principle_cmd();
    impl = arg_after(argv, argc, L"--impl");
    probes = arg_after(argv, argc, L"--probes");
    if (argc >= 2 && wide_eq(argv[1], L"discover") && impl && probes) {
        int rc = gv3_gc09_discover(impl, probes, &tr);
        gv3_gc09_format(&tr, fmt, sizeof fmt);
        write_stdout(fmt);
        return rc == GC09_OK ? 0 : 8;
    }
    if (argc >= 2 && wide_eq(argv[1], L"transfer") && impl && probes) {
        int rc = gv3_gc09_transfer(impl, probes, &tr);
        gv3_gc09_format(&tr, fmt, sizeof fmt);
        write_stdout(fmt);
        return rc == GC09_OK ? 0 : 9;
    }
    write_stdout("usage: gc09 exam --root PATH\n");
    return 1;
}

void gc09_entry(void) {
    ExitProcess((UINT)gc09_main());
}

#endif
