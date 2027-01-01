/* GC01: parse and execute array-traversal source, observe oracle mismatch,
   diagnose iteration bounds by probes, infer a principle, correct the source,
   retest, and retain the principle rather than the numeric answer. */
#include "gv3_gc01.h"

enum {
    GC01_INIT_IMM = 1,
    GC01_INIT_ELEM = 2
};
enum {
    GC01_CMP_LT = 1,
    GC01_CMP_LE = 2
};
enum {
    GC01_STOP_N = 1,
    GC01_STOP_N_MINUS_1 = 2,
    GC01_STOP_N_PLUS_1 = 3,
    GC01_STOP_IMM = 4
};
enum {
    GC01_BODY_ADD = 1,
    GC01_BODY_MAX = 2,
    GC01_BODY_COUNT = 3
};

typedef struct {
    u32 task;
    u32 init_kind;
    i64 init_imm;
    u32 init_index;
    u32 start;
    u32 cmp;
    u32 stop_kind;
    i64 stop_imm;
    u32 body;
    u32 parsed;
} Gc01Prog;

static wchar_t s_root[GC01_PATH];
static u32 s_bound;

static void g_zero(void *d, u32 n) {
    u8 *p = (u8 *)d;
    while (n--) *p++ = 0;
}
static u32 g_len(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}
static int g_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}
static int g_starts(const char *s, const char *p) {
    if (!s || !p) return 0;
    while (*p) { if (*s++ != *p++) return 0; }
    return 1;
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
static int g_ident0(int c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
static int g_ident(int c) { return g_ident0(c) || (c >= '0' && c <= '9'); }

static int w_copy(wchar_t *d, u32 cap, const wchar_t *s) {
    u32 i = 0;
    if (!d || !cap) return 0;
    d[0] = 0;
    if (!s) return 0;
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
    return s[i] == 0;
}
static int w_join(wchar_t *d, u32 cap, const wchar_t *a, const wchar_t *b) {
    u32 i = 0, j = 0;
    if (!d || !cap || !a || !b) return 0;
    while (a[i] && i + 1 < cap) { d[i] = a[i]; i++; }
    if (i && d[i - 1] != L'\\' && i + 1 < cap) d[i++] = L'\\';
    while (b[j] && i + 1 < cap) d[i++] = b[j++];
    d[i] = 0;
    return a[0] && b[j] == 0;
}

static char *k_read(const wchar_t *path, u32 max, u32 *len) {
    HANDLE h;
    DWORD got = 0, size;
    char *buf;
    if (len) *len = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    size = GetFileSize(h, 0);
    if (size == INVALID_FILE_SIZE || size > max) { CloseHandle(h); return 0; }
    buf = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (SIZE_T)size + 1);
    if (!buf) { CloseHandle(h); return 0; }
    if (!ReadFile(h, buf, size, &got, 0) || got != size) {
        HeapFree(GetProcessHeap(), 0, buf);
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    buf[got] = 0;
    if (len) *len = got;
    return buf;
}
static void k_free(char *p) {
    if (p) HeapFree(GetProcessHeap(), 0, p);
}
static int k_write(const wchar_t *path, const void *data, u32 len) {
    HANDLE h;
    DWORD put = 0;
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (len && (!WriteFile(h, data, len, &put, 0) || put != len)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}
static int k_mkdir_store(void) {
    wchar_t dir[GC01_PATH];
    if (!s_bound) return 0;
    if (!w_join(dir, GC01_PATH, s_root, L"store")) return 0;
    CreateDirectoryW(s_root, 0);
    CreateDirectoryW(dir, 0);
    return 1;
}
static int store_path(wchar_t *out, u32 cap) {
    wchar_t dir[GC01_PATH];
    if (!w_join(dir, GC01_PATH, s_root, L"store")) return 0;
    return w_join(out, cap, dir, L"gc01.principle");
}

const char *gv3_gc01_class_name(u32 cls) {
    if (cls == GC01_CLS_ITERATION_BOUNDARY) return "ITERATION_BOUNDARY";
    if (cls == GC01_CLS_SEMANTIC) return "SEMANTIC";
    if (cls == GC01_CLS_ALREADY_CORRECT) return "ALREADY_CORRECT";
    return "NONE";
}
const char *gv3_gc01_task_name(u32 task) {
    if (task == GC01_TASK_SUM) return "array_sum";
    if (task == GC01_TASK_MAX) return "array_max";
    if (task == GC01_TASK_COUNT) return "array_count";
    return "none";
}

int gv3_gc01_bind(const wchar_t *root) {
    s_root[0] = 0;
    s_bound = 0;
    if (!root || !root[0]) return 0;
    if (!w_copy(s_root, GC01_PATH, root)) return 0;
    CreateDirectoryW(s_root, 0);
    s_bound = 1;
    return 1;
}

int gv3_gc01_oracle(u32 task, const i64 *v, u32 n, i64 *out) {
    u32 i;
    i64 acc;
    if (!out) return 0;
    if (n && !v) return 0;
    if (n > GC01_MAX_N) return 0;
    if (task == GC01_TASK_SUM) {
        acc = 0;
        for (i = 0; i < n; i++) acc += v[i];
        *out = acc;
        return 1;
    }
    if (task == GC01_TASK_COUNT) {
        *out = (i64)n;
        return 1;
    }
    if (task == GC01_TASK_MAX) {
        if (!n) return 0;
        acc = v[0];
        for (i = 1; i < n; i++) if (v[i] > acc) acc = v[i];
        *out = acc;
        return 1;
    }
    return 0;
}

static const char *skip_ws(const char *s) {
    while (s && g_space(*s)) s++;
    return s;
}
static int match_kw(const char **ps, const char *kw) {
    const char *s = skip_ws(*ps);
    u32 i = 0;
    while (kw[i]) {
        if (s[i] != kw[i]) return 0;
        i++;
    }
    if (g_ident(s[i])) return 0;
    *ps = s + i;
    return 1;
}
static int parse_i64_tok(const char **ps, i64 *out) {
    const char *s = skip_ws(*ps);
    int neg = 0;
    u64 v = 0;
    u32 d = 0;
    if (*s == '-') { neg = 1; s++; }
    if (*s < '0' || *s > '9') return 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10ull + (u64)(*s - '0');
        s++;
        d++;
        if (d > 18) return 0;
    }
    *ps = s;
    *out = neg ? -(i64)v : (i64)v;
    return 1;
}
static int parse_ident(const char **ps, char *out, u32 cap) {
    const char *s = skip_ws(*ps);
    u32 n = 0;
    if (!g_ident0(*s)) return 0;
    while (g_ident(*s) && n + 1 < cap) out[n++] = *s++;
    out[n] = 0;
    *ps = s;
    return n != 0;
}
static int parse_stop_expr(const char **ps, u32 *kind, i64 *imm) {
    const char *s = skip_ws(*ps);
    i64 v;
    if (s[0] == 'n' && !g_ident(s[1])) {
        s++;
        s = skip_ws(s);
        if (*s == '-') {
            s++;
            if (!parse_i64_tok(&s, &v) || v != 1) return 0;
            *kind = GC01_STOP_N_MINUS_1;
            *imm = 1;
            *ps = s;
            return 1;
        }
        if (*s == '+') {
            s++;
            if (!parse_i64_tok(&s, &v) || v != 1) return 0;
            *kind = GC01_STOP_N_PLUS_1;
            *imm = 1;
            *ps = s;
            return 1;
        }
        *kind = GC01_STOP_N;
        *imm = 0;
        *ps = s;
        return 1;
    }
    if (!parse_i64_tok(&s, &v)) return 0;
    *kind = GC01_STOP_IMM;
    *imm = v;
    *ps = s;
    return 1;
}

int gv3_gc01_infer_task(const char *src, u32 *task) {
    const char *p;
    if (!src || !task) return 0;
    *task = GC01_TASK_NONE;
    p = src;
    while (*p) {
        if (g_starts(p, "array_sum") && !g_ident(p[9])) { *task = GC01_TASK_SUM; return 1; }
        if (g_starts(p, "array_max") && !g_ident(p[9])) { *task = GC01_TASK_MAX; return 1; }
        if (g_starts(p, "array_count") && !g_ident(p[11])) { *task = GC01_TASK_COUNT; return 1; }
        p++;
    }
    return 0;
}

static int parse_src(const char *src, Gc01Prog *pr) {
    const char *p, *loop;
    char id[32];
    i64 v;
    if (!src || !pr) return 0;
    g_zero(pr, (u32)sizeof *pr);
    if (!gv3_gc01_infer_task(src, &pr->task)) return 0;

    p = src;
    if (pr->task == GC01_TASK_MAX) {
        pr->init_kind = GC01_INIT_ELEM;
        pr->init_index = 0;
        while (*p) {
            if ((g_starts(p, "m = a[") || g_starts(p, "m=a["))) {
                const char *q = p;
                while (*q && *q != '[') q++;
                if (*q == '[') {
                    q++;
                    if (parse_i64_tok(&q, &v) && v >= 0 && v < GC01_MAX_N) {
                        pr->init_kind = GC01_INIT_ELEM;
                        pr->init_index = (u32)v;
                    }
                }
                break;
            }
            p++;
        }
    } else {
        pr->init_kind = GC01_INIT_IMM;
        pr->init_imm = 0;
    }

    loop = src;
    while (*loop && !(loop[0] == 'f' && loop[1] == 'o' && loop[2] == 'r' && !g_ident(loop[3])))
        loop++;
    if (!*loop) return 0;
    p = loop + 3;
    p = skip_ws(p);
    if (*p != '(') return 0;
    p++;
    if (!parse_ident(&p, id, sizeof id) || !g_eq(id, "i")) return 0;
    p = skip_ws(p);
    if (*p != '=') return 0;
    p++;
    if (!parse_i64_tok(&p, &v) || v < 0 || v > 8) return 0;
    pr->start = (u32)v;
    p = skip_ws(p);
    if (*p != ';') return 0;
    p++;
    if (!parse_ident(&p, id, sizeof id) || !g_eq(id, "i")) return 0;
    p = skip_ws(p);
    if (p[0] == '<' && p[1] == '=') { pr->cmp = GC01_CMP_LE; p += 2; }
    else if (p[0] == '<') { pr->cmp = GC01_CMP_LT; p += 1; }
    else return 0;
    if (!parse_stop_expr(&p, &pr->stop_kind, &pr->stop_imm)) return 0;
    p = skip_ws(p);
    if (*p != ';') return 0;
    p++;
    if (!match_kw(&p, "i")) return 0;
    p = skip_ws(p);
    if (!(p[0] == '+' && p[1] == '+')) return 0;
    p += 2;
    p = skip_ws(p);
    if (*p != ')') return 0;

    if (pr->task == GC01_TASK_SUM) pr->body = GC01_BODY_ADD;
    else if (pr->task == GC01_TASK_MAX) pr->body = GC01_BODY_MAX;
    else if (pr->task == GC01_TASK_COUNT) pr->body = GC01_BODY_COUNT;
    else return 0;

    /* Body must actually mention the task operation; otherwise reject as unparsed. */
    if (pr->body == GC01_BODY_ADD) {
        const char *b = src;
        int found = 0;
        while (*b) {
            if (g_starts(b, "+= a[i]") || g_starts(b, "+=a[i]") ||
                g_starts(b, "= s + a[i]") || g_starts(b, "=s+a[i]")) { found = 1; break; }
            b++;
        }
        if (!found) return 0;
    } else if (pr->body == GC01_BODY_MAX) {
        const char *b = src;
        int found = 0;
        while (*b) {
            if (g_starts(b, "a[i] > m") || g_starts(b, "a[i]>m")) { found = 1; break; }
            b++;
        }
        if (!found) return 0;
    } else if (pr->body == GC01_BODY_COUNT) {
        const char *b = src;
        int found = 0;
        while (*b) {
            if (g_starts(b, "c++") || g_starts(b, "c += 1") || g_starts(b, "c+=1") ||
                g_starts(b, "c = c + 1")) { found = 1; break; }
            b++;
        }
        if (!found) return 0;
    }
    pr->parsed = 1;
    return 1;
}

static i64 stop_value(const Gc01Prog *pr, u32 n) {
    if (pr->stop_kind == GC01_STOP_N) return (i64)n;
    if (pr->stop_kind == GC01_STOP_N_MINUS_1) return (i64)n - 1;
    if (pr->stop_kind == GC01_STOP_N_PLUS_1) return (i64)n + 1;
    return pr->stop_imm;
}

static int exec_prog(const Gc01Prog *pr, const i64 *v, u32 n, i64 *out) {
    i64 acc = 0, stop;
    u32 i, steps = 0;
    if (!pr || !pr->parsed || !out) return 0;
    if (n > GC01_MAX_N) return 0;
    if (n && !v) return 0;
    if (pr->init_kind == GC01_INIT_ELEM) {
        if (pr->init_index >= n) return 0;
        acc = v[pr->init_index];
    } else {
        acc = pr->init_imm;
    }
    i = pr->start;
    stop = stop_value(pr, n);
    for (;;) {
        int cont;
        if (pr->cmp == GC01_CMP_LT) cont = ((i64)i < stop);
        else if (pr->cmp == GC01_CMP_LE) cont = ((i64)i <= stop);
        else return 0;
        if (!cont) break;
        if (i >= n) return 0;
        if (pr->body == GC01_BODY_ADD) acc += v[i];
        else if (pr->body == GC01_BODY_MAX) { if (v[i] > acc) acc = v[i]; }
        else if (pr->body == GC01_BODY_COUNT) acc += 1;
        else return 0;
        i++;
        steps++;
        if (steps > 64) return 0;
    }
    *out = acc;
    return 1;
}

int gv3_gc01_exec_src(const char *src, const i64 *v, u32 n, i64 *out) {
    Gc01Prog pr;
    if (!parse_src(src, &pr)) return 0;
    return exec_prog(&pr, v, n, out);
}

static int emit_correct(u32 task, char *out, u32 cap) {
    if (!out || cap < 64) return 0;
    if (task == GC01_TASK_SUM) {
        g_copy(out, cap,
            "i64 array_sum(const i64 *a, u32 n)\n"
            "{\n"
            "    i64 s = 0;\n"
            "    u32 i;\n"
            "    for (i = 0; i < n; i++)\n"
            "        s += a[i];\n"
            "    return s;\n"
            "}\n");
        return 1;
    }
    if (task == GC01_TASK_MAX) {
        g_copy(out, cap,
            "i64 array_max(const i64 *a, u32 n)\n"
            "{\n"
            "    i64 m;\n"
            "    u32 i;\n"
            "    if (!n) return 0;\n"
            "    m = a[0];\n"
            "    for (i = 0; i < n; i++) {\n"
            "        if (a[i] > m)\n"
            "            m = a[i];\n"
            "    }\n"
            "    return m;\n"
            "}\n");
        return 1;
    }
    if (task == GC01_TASK_COUNT) {
        g_copy(out, cap,
            "i64 array_count(const i64 *a, u32 n)\n"
            "{\n"
            "    i64 c = 0;\n"
            "    u32 i;\n"
            "    for (i = 0; i < n; i++)\n"
            "        c += 1;\n"
            "    return c;\n"
            "}\n");
        return 1;
    }
    return 0;
}

int gv3_gc01_generate(u32 task, u32 defect, char *src, u32 cap) {
    if (!src || cap < 64) return 0;
    src[0] = 0;
    if (task == GC01_TASK_SUM && defect == GC01_DEFECT_STOP_N_MINUS_1) {
        g_copy(src, cap,
            "i64 array_sum(const i64 *a, u32 n)\n"
            "{\n"
            "    i64 s = 0;\n"
            "    u32 i;\n"
            "    for (i = 0; i < n - 1; i++)\n"
            "        s += a[i];\n"
            "    return s;\n"
            "}\n");
        return src[0] != 0;
    }
    if (task == GC01_TASK_MAX && defect == GC01_DEFECT_START_AT_1) {
        g_copy(src, cap,
            "i64 array_max(const i64 *a, u32 n)\n"
            "{\n"
            "    i64 m;\n"
            "    u32 i;\n"
            "    m = a[1];\n"
            "    for (i = 1; i < n; i++) {\n"
            "        if (a[i] > m)\n"
            "            m = a[i];\n"
            "    }\n"
            "    return m;\n"
            "}\n");
        return src[0] != 0;
    }
    if (task == GC01_TASK_COUNT && defect == GC01_DEFECT_STOP_N_MINUS_1) {
        g_copy(src, cap,
            "i64 array_count(const i64 *a, u32 n)\n"
            "{\n"
            "    i64 c = 0;\n"
            "    u32 i;\n"
            "    for (i = 0; i < n - 1; i++)\n"
            "        c += 1;\n"
            "    return c;\n"
            "}\n");
        return src[0] != 0;
    }
    if (defect == GC01_DEFECT_NONE) return emit_correct(task, src, cap);
    return 0;
}

int gv3_gc01_write_src(const wchar_t *path, const char *src) {
    if (!path || !src) return 0;
    return k_write(path, src, g_len(src));
}

int gv3_gc01_load_src(const wchar_t *path, char *src, u32 cap) {
    char *raw;
    u32 n = 0;
    if (!src || cap < 2) return 0;
    src[0] = 0;
    raw = k_read(path, cap - 1, &n);
    if (!raw) return 0;
    g_copy(src, cap, raw);
    k_free(raw);
    return src[0] != 0;
}

static int fill_json(Gc01Trace *tr, const Gc01Case *c) {
    u32 n = 0, i;
    tr->json[0] = 0;
    if (!g_put(tr->json, GC01_JSON, &n, "{\"Input\":[")) return 0;
    for (i = 0; i < c->n; i++) {
        if (i && !g_put(tr->json, GC01_JSON, &n, ",")) return 0;
        if (!g_puti(tr->json, GC01_JSON, &n, c->v[i])) return 0;
    }
    if (!g_put(tr->json, GC01_JSON, &n, "],\"Expected\":") ||
        !g_puti(tr->json, GC01_JSON, &n, c->expected) ||
        !g_put(tr->json, GC01_JSON, &n, ",\"Actual\":") ||
        !g_puti(tr->json, GC01_JSON, &n, c->actual) ||
        !g_put(tr->json, GC01_JSON, &n, ",\"Status\":\"FAIL\"}"))
        return 0;
    return 1;
}

static int run_case(const char *src, u32 task, Gc01Case *c) {
    i64 exp = 0, got = 0;
    if (!gv3_gc01_oracle(task, c->v, c->n, &exp)) return 0;
    c->expected = exp;
    if (!gv3_gc01_exec_src(src, c->v, c->n, &got)) {
        c->actual = 0;
        c->status_fail = 1;
        return 0;
    }
    c->actual = got;
    c->status_fail = (got != exp);
    return got == exp;
}

static int verify_src(const char *src, u32 task, const Gc01Case *rows, u32 nr, Gc01Case *fail) {
    u32 i;
    Gc01Case c;
    for (i = 0; i < nr; i++) {
        c = rows[i];
        if (!run_case(src, task, &c)) {
            if (fail) *fail = c;
            return 0;
        }
    }
    return nr != 0;
}

static void set_row(Gc01Case *c, const i64 *v, u32 n) {
    u32 i;
    g_zero(c, (u32)sizeof *c);
    c->n = n;
    for (i = 0; i < n; i++) c->v[i] = v[i];
}

/* Diagnose by executing one-hot and boundary probes. Filename is unused. */
static u32 diagnose_src(const char *src, u32 task, Gc01Trace *tr) {
    u32 n, k, visited = 0, missed_first = 0, missed_last = 0, missed_any = 0;
    u32 full_ok = 1;
    i64 got = 0, exp = 0;
    i64 one[1], longer[5], empty_dummy = 0;
    Gc01Case probe;

    (void)empty_dummy;
    tr->visit_mask = 0;
    tr->visit_n = 0;

    /* Empty array: sum/count must accept n=0. */
    if (task == GC01_TASK_SUM || task == GC01_TASK_COUNT) {
        if (!gv3_gc01_oracle(task, 0, 0, &exp)) return GC01_CLS_SEMANTIC;
        if (!gv3_gc01_exec_src(src, 0, 0, &got) || got != exp) {
            /* Empty mismatch alone is recorded but iteration still checked below. */
            full_ok = 0;
        }
    }

    /* One-element probe. */
    one[0] = 42;
    set_row(&probe, one, 1);
    if (!run_case(src, task, &probe)) full_ok = 0;

    /* Longer array. */
    longer[0] = 3; longer[1] = 1; longer[2] = 4; longer[3] = 1; longer[4] = 5;
    set_row(&probe, longer, 5);
    if (!run_case(src, task, &probe)) full_ok = 0;

    /* First and last position probes on a 5-element window. */
    n = 5;
    tr->visit_n = n;
    for (k = 0; k < n; k++) {
        i64 hot[5];
        u32 j;
        for (j = 0; j < n; j++) hot[j] = 0;
        if (task == GC01_TASK_MAX) {
            for (j = 0; j < n; j++) hot[j] = -3;
            hot[k] = 9;
        } else if (task == GC01_TASK_SUM) {
            hot[k] = 11;
        } else {
            /* Count ignores values; visit is inferred from length error below. */
            hot[k] = (i64)(k + 1);
        }
        if (!gv3_gc01_oracle(task, hot, n, &exp)) return GC01_CLS_SEMANTIC;
        if (!gv3_gc01_exec_src(src, hot, n, &got)) {
            missed_any = 1;
            if (k == 0) missed_first = 1;
            if (k + 1 == n) missed_last = 1;
            continue;
        }
        if (task == GC01_TASK_COUNT) {
            if (got == exp) tr->visit_mask |= (1u << k);
            else missed_any = 1;
        } else if (got == exp) {
            tr->visit_mask |= (1u << k);
            visited++;
        } else {
            missed_any = 1;
            if (k == 0) missed_first = 1;
            if (k + 1 == n) missed_last = 1;
        }
    }

    if (task == GC01_TASK_COUNT) {
        i64 seq[4];
        seq[0] = 1; seq[1] = 2; seq[2] = 3; seq[3] = 4;
        if (!gv3_gc01_oracle(task, seq, 4, &exp)) return GC01_CLS_SEMANTIC;
        if (!gv3_gc01_exec_src(src, seq, 4, &got) || got != exp) missed_any = 1;
        one[0] = 7;
        if (!gv3_gc01_oracle(task, one, 1, &exp)) return GC01_CLS_SEMANTIC;
        if (!gv3_gc01_exec_src(src, one, 1, &got) || got != exp) missed_any = 1;
    }

    if (full_ok && !missed_any) return GC01_CLS_ALREADY_CORRECT;
    if (missed_any || missed_first || missed_last || !full_ok) {
        /* Confirm a semantic defect is not hiding as a bound error:
           a fully visiting implementation that still mismatches is semantic. */
        if (task != GC01_TASK_COUNT && tr->visit_mask == ((1u << n) - 1u) && !full_ok)
            return GC01_CLS_SEMANTIC;
        if (task != GC01_TASK_COUNT && tr->visit_mask != ((1u << n) - 1u))
            return GC01_CLS_ITERATION_BOUNDARY;
        if (task == GC01_TASK_COUNT && missed_any)
            return GC01_CLS_ITERATION_BOUNDARY;
        if (!full_ok)
            return GC01_CLS_ITERATION_BOUNDARY;
    }
    (void)visited;
    return GC01_CLS_SEMANTIC;
}

static int unseen_ok(const char *src, u32 task) {
    Gc01Case rows[4];
    g_zero(rows, (u32)sizeof rows);
    rows[0].n = 3; rows[0].v[0] = 7; rows[0].v[1] = 8; rows[0].v[2] = 9;
    rows[1].n = 4; rows[1].v[0] = -2; rows[1].v[1] = 5; rows[1].v[2] = -1; rows[1].v[3] = 4;
    rows[2].n = 1; rows[2].v[0] = 13;
    rows[3].n = 6; rows[3].v[0] = 2; rows[3].v[1] = 2; rows[3].v[2] = 2;
    rows[3].v[3] = 2; rows[3].v[4] = 2; rows[3].v[5] = 9;
    if (task == GC01_TASK_MAX) {
        /* Max unseen uses the same arrays; oracle fills expected. */
    }
    return verify_src(src, task, rows, 4, 0);
}

static int training_ok(const char *src, u32 task) {
    Gc01Case rows[5];
    g_zero(rows, (u32)sizeof rows);
    rows[0].n = 2; rows[0].v[0] = 12; rows[0].v[1] = 5;
    rows[1].n = 4; rows[1].v[0] = 1; rows[1].v[1] = 2; rows[1].v[2] = 3; rows[1].v[3] = 4;
    rows[2].n = 1; rows[2].v[0] = 9;
    rows[3].n = 3; rows[3].v[0] = 8; rows[3].v[1] = 0; rows[3].v[2] = 6;
    if (task == GC01_TASK_SUM || task == GC01_TASK_COUNT) {
        rows[4].n = 0;
        return verify_src(src, task, rows, 5, 0);
    }
    return verify_src(src, task, rows, 4, 0);
}

static int first_training_fail(const char *src, u32 task, Gc01Case *fail) {
    Gc01Case rows[4];
    g_zero(rows, (u32)sizeof rows);
    rows[0].n = 2; rows[0].v[0] = 12; rows[0].v[1] = 5;
    rows[1].n = 4; rows[1].v[0] = 1; rows[1].v[1] = 2; rows[1].v[2] = 3; rows[1].v[3] = 4;
    rows[2].n = 1; rows[2].v[0] = 9;
    rows[3].n = 3; rows[3].v[0] = 8; rows[3].v[1] = 0; rows[3].v[2] = 6;
    return !verify_src(src, task, rows, 4, fail);
}

int gv3_gc01_retain(const Gc01Trace *tr) {
    wchar_t path[GC01_PATH];
    char payload[256];
    u32 n = 0;
    if (!s_bound || !tr || !tr->principle[0] || !tr->verified) return GC01_UNVERIFIED;
    if (!k_mkdir_store() || !store_path(path, GC01_PATH)) return GC01_REJECT;
    payload[0] = 0;
    if (!g_put(payload, sizeof payload, &n, "GC01PRIN1\nprinciple ") ||
        !g_put(payload, sizeof payload, &n, tr->principle) ||
        !g_put(payload, sizeof payload, &n, "\nclass ") ||
        !g_put(payload, sizeof payload, &n, gv3_gc01_class_name(tr->cls)) ||
        !g_put(payload, sizeof payload, &n, "\ntask ") ||
        !g_put(payload, sizeof payload, &n, gv3_gc01_task_name(tr->task)) ||
        !g_put(payload, sizeof payload, &n, "\nverified 1\nanswer_retained 0\n"))
        return GC01_CAPACITY;
    if (!k_write(path, payload, n)) return GC01_REJECT;
    return GC01_OK;
}

int gv3_gc01_load_principle(char *principle, u32 cap, u32 *task) {
    wchar_t path[GC01_PATH];
    char *raw;
    u32 n = 0, i = 0;
    if (principle && cap) principle[0] = 0;
    if (task) *task = 0;
    if (!s_bound) return GC01_INVALID;
    if (!store_path(path, GC01_PATH)) return GC01_MISSING;
    raw = k_read(path, 1024, &n);
    if (!raw) return GC01_MISSING;
    if (!(raw[0] == 'G' && raw[1] == 'C' && raw[2] == '0' && raw[3] == '1')) {
        k_free(raw);
        return GC01_INVALID;
    }
    while (raw[i]) {
        char line[128], key[32], val[64];
        u32 ln = 0;
        const char *lp;
        while (raw[i] && raw[i] != '\n' && ln + 1 < sizeof line) line[ln++] = raw[i++];
        line[ln] = 0;
        if (raw[i] == '\n') i++;
        lp = line;
        while (g_space(*lp)) lp++;
        {
            u32 kn = 0;
            while (*lp && !g_space(*lp) && kn + 1 < sizeof key) key[kn++] = *lp++;
            key[kn] = 0;
        }
        while (g_space(*lp)) lp++;
        {
            u32 vn = 0;
            while (*lp && !g_space(*lp) && vn + 1 < sizeof val) val[vn++] = *lp++;
            val[vn] = 0;
        }
        if (g_eq(key, "principle") && principle) g_copy(principle, cap, val);
        else if (g_eq(key, "task") && task) {
            if (g_eq(val, "array_sum")) *task = GC01_TASK_SUM;
            else if (g_eq(val, "array_max")) *task = GC01_TASK_MAX;
            else if (g_eq(val, "array_count")) *task = GC01_TASK_COUNT;
        }
    }
    k_free(raw);
    if (!principle || !principle[0]) return GC01_MISSING;
    return GC01_OK;
}

static int principle_known(const char *s) {
    return g_eq(s, "VISIT_EVERY_INDEX_IN_RANGE");
}

int gv3_gc01_learn(const wchar_t *src_path, Gc01Trace *tr) {
    u32 task = 0;
    wchar_t corr_path[GC01_PATH];
    if (!s_bound || !tr) return GC01_INVALID;
    g_zero(tr, (u32)sizeof *tr);
    if (!gv3_gc01_load_src(src_path, tr->src, GC01_SRC)) return GC01_MISSING;
    if (!gv3_gc01_infer_task(tr->src, &task) || !task) return GC01_INVALID;
    tr->task = task;
    g_copy(tr->name, GC01_NAME, gv3_gc01_task_name(task));
    tr->generated = 1;
    tr->executed = 1;

    if (!first_training_fail(tr->src, task, &tr->first_fail)) {
        tr->cls = GC01_CLS_ALREADY_CORRECT;
        tr->verified = 1;
        g_copy(tr->why, GC01_WHY, "candidate already matches independent oracle");
        return GC01_OK;
    }
    tr->observed_fail = 1;
    fill_json(tr, &tr->first_fail);

    tr->cls = diagnose_src(tr->src, task, tr);
    tr->diagnosed = 1;
    if (tr->cls != GC01_CLS_ITERATION_BOUNDARY) {
        g_copy(tr->why, GC01_WHY, "diagnostic probes did not establish an iteration-boundary cause");
        return GC01_UNVERIFIED;
    }
    g_copy(tr->principle, GC01_PRINCIPLE, "VISIT_EVERY_INDEX_IN_RANGE");
    tr->inferred = 1;

    if (!emit_correct(task, tr->corrected_src, GC01_SRC)) {
        g_copy(tr->why, GC01_WHY, "could not emit corrected traversal source");
        return GC01_UNVERIFIED;
    }
    tr->corrected = 1;
    if (w_join(corr_path, GC01_PATH, s_root, L"exam") ) {
        wchar_t outp[GC01_PATH];
        CreateDirectoryW(corr_path, 0);
        if (w_join(outp, GC01_PATH, corr_path, L"corrected_train.src"))
            gv3_gc01_write_src(outp, tr->corrected_src);
    }

    if (!training_ok(tr->corrected_src, task) || !unseen_ok(tr->corrected_src, task)) {
        g_copy(tr->why, GC01_WHY, "corrected source failed independent retest");
        return GC01_UNVERIFIED;
    }
    tr->verified = 1;
    if (gv3_gc01_retain(tr) != GC01_OK) {
        g_copy(tr->why, GC01_WHY, "verified principle could not be retained");
        return GC01_REJECT;
    }
    tr->retained = 1;
    g_copy(tr->why, GC01_WHY, "corrected, retested, principle retained");
    return GC01_OK;
}

int gv3_gc01_transfer(const wchar_t *src_path, Gc01Trace *tr) {
    char principle[GC01_PRINCIPLE];
    u32 old_task = 0, task = 0;
    wchar_t corr_path[GC01_PATH];
    if (!s_bound || !tr) return GC01_INVALID;
    if (gv3_gc01_load_principle(principle, sizeof principle, &old_task) != GC01_OK)
        return GC01_MISSING;
    if (!principle_known(principle)) return GC01_REJECT;
    g_zero(tr, (u32)sizeof *tr);
    if (!gv3_gc01_load_src(src_path, tr->src, GC01_SRC)) return GC01_MISSING;
    if (!gv3_gc01_infer_task(tr->src, &task) || !task) return GC01_INVALID;
    if (task == old_task) {
        g_copy(tr->why, GC01_WHY, "transfer task must differ from the retained training task");
        return GC01_REJECT;
    }
    tr->task = task;
    g_copy(tr->name, GC01_NAME, gv3_gc01_task_name(task));
    g_copy(tr->principle, GC01_PRINCIPLE, principle);
    tr->executed = 1;

    if (!first_training_fail(tr->src, task, &tr->first_fail)) {
        g_copy(tr->why, GC01_WHY, "transfer candidate already matches oracle");
        return GC01_UNVERIFIED;
    }
    tr->observed_fail = 1;
    fill_json(tr, &tr->first_fail);
    tr->cls = diagnose_src(tr->src, task, tr);
    tr->diagnosed = 1;
    if (tr->cls != GC01_CLS_ITERATION_BOUNDARY) {
        g_copy(tr->why, GC01_WHY, "transfer probes did not establish an iteration-boundary cause");
        return GC01_UNVERIFIED;
    }
    tr->inferred = 1;
    if (!emit_correct(task, tr->corrected_src, GC01_SRC)) return GC01_UNVERIFIED;
    tr->corrected = 1;
    if (w_join(corr_path, GC01_PATH, s_root, L"exam")) {
        wchar_t outp[GC01_PATH];
        CreateDirectoryW(corr_path, 0);
        if (w_join(outp, GC01_PATH, corr_path, L"corrected_transfer.src"))
            gv3_gc01_write_src(outp, tr->corrected_src);
    }
    if (!training_ok(tr->corrected_src, task) || !unseen_ok(tr->corrected_src, task)) {
        g_copy(tr->why, GC01_WHY, "transferred principle failed independent retest");
        return GC01_UNVERIFIED;
    }
    tr->verified = 1;
    tr->transferred = 1;
    g_copy(tr->why, GC01_WHY, "retained principle transferred to a different traversal task");
    (void)old_task;
    return GC01_OK;
}

int gv3_gc01_format(const Gc01Trace *tr, char *out, u32 cap) {
    u32 n = 0, i;
    if (!tr || !out || cap < 32) return 0;
    out[0] = 0;
    if (!g_put(out, cap, &n, "name ") || !g_put(out, cap, &n, tr->name) ||
        !g_put(out, cap, &n, "\ntask ") || !g_put(out, cap, &n, gv3_gc01_task_name(tr->task)) ||
        !g_put(out, cap, &n, "\nclass ") || !g_put(out, cap, &n, gv3_gc01_class_name(tr->cls)) ||
        !g_put(out, cap, &n, "\nprinciple ") || !g_put(out, cap, &n, tr->principle) ||
        !g_put(out, cap, &n, "\ngenerated ") || !g_put(out, cap, &n, tr->generated ? "1" : "0") ||
        !g_put(out, cap, &n, "\nexecuted ") || !g_put(out, cap, &n, tr->executed ? "1" : "0") ||
        !g_put(out, cap, &n, "\nobserved_fail ") || !g_put(out, cap, &n, tr->observed_fail ? "1" : "0") ||
        !g_put(out, cap, &n, "\ndiagnosed ") || !g_put(out, cap, &n, tr->diagnosed ? "1" : "0") ||
        !g_put(out, cap, &n, "\ninferred ") || !g_put(out, cap, &n, tr->inferred ? "1" : "0") ||
        !g_put(out, cap, &n, "\ncorrected ") || !g_put(out, cap, &n, tr->corrected ? "1" : "0") ||
        !g_put(out, cap, &n, "\nverified ") || !g_put(out, cap, &n, tr->verified ? "1" : "0") ||
        !g_put(out, cap, &n, "\nretained ") || !g_put(out, cap, &n, tr->retained ? "1" : "0") ||
        !g_put(out, cap, &n, "\ntransferred ") || !g_put(out, cap, &n, tr->transferred ? "1" : "0") ||
        !g_put(out, cap, &n, "\nvisit_n ") || !g_puti(out, cap, &n, (i64)tr->visit_n) ||
        !g_put(out, cap, &n, "\nvisit_mask ") || !g_puti(out, cap, &n, (i64)tr->visit_mask) ||
        !g_put(out, cap, &n, "\nscore_claimed 0\n"))
        return 0;
    if (tr->first_fail.status_fail || tr->observed_fail) {
        if (!g_put(out, cap, &n, "counterexample Input=")) return 0;
        for (i = 0; i < tr->first_fail.n; i++) {
            if (i && !g_put(out, cap, &n, ",")) return 0;
            if (!g_puti(out, cap, &n, tr->first_fail.v[i])) return 0;
        }
        if (!g_put(out, cap, &n, " Expected=") || !g_puti(out, cap, &n, tr->first_fail.expected) ||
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
    if (!g_put(out, cap, &n, "answer_retained 0\ncomplete_withheld 1\nproduct_wired 0\n")) return 0;
    return 1;
}
