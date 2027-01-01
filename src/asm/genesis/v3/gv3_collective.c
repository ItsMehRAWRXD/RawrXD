/* Consolidate independently verified discoveries from isolated sessions.
   Unverified claims never enter the retained store. Incompatible verified
   claims fail closed and are recorded as conflicts. Kernel32 persistence. */
#include "gv3_collective.h"

#define GC_EVAL_DEPTH 48
#define GC_EVAL_LEN 160
#define IMAX 0x7FFFFFFFFFFFFFFFll
#define IMIN (-IMAX - 1)

typedef struct {
    u32 kind;
    char key[GC_KEY];
    char value[GC_VAL];
    char session[GC_SESS];
    u32 method;
} Rec;

typedef struct {
    u32 used;
    u32 id;
    GcProposal p;
} Stage;

typedef struct {
    u32 used;
    char name[GC_SESS];
    Stage st[GC_STAGE_MAX];
    u32 nst;
} Sess;

typedef struct {
    const char *s;
    i64 x, y;
    int err, depth;
} Ev;

static wchar_t g_root[MAX_PATH], g_store[MAX_PATH], g_cpath[MAX_PATH];
static wchar_t g_stmp[MAX_PATH], g_ctmp[MAX_PATH];
static Rec g_rec[GC_REC_MAX];
static u32 g_nrec;
static Sess g_sess[GC_SESS_MAX];
static u32 g_bound, g_stage_seq;
static u64 g_bytes;

static u32 slen(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static int seq(const char *a, const char *b) {
    u32 i = 0;
    if (!a || !b) return 0;
    while (a[i] && b[i] && a[i] == b[i]) i++;
    return a[i] == 0 && b[i] == 0;
}

static void scopy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    while (s && s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}

static void whyset(char *why, u32 cap, const char *s) {
    scopy(why, cap, s);
}

static void zmem(void *p, u64 n) {
    u8 *b = (u8 *)p;
    while (n--) *b++ = 0;
}

static void *kalloc(u64 n) {
    return VirtualAlloc(0, n ? n : 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

static void kfree(void *p) {
    if (p) VirtualFree(p, 0, MEM_RELEASE);
}

static void path_join(wchar_t *d, const wchar_t *a, const wchar_t *b) {
    u32 n = 0;
    while (a && a[n] && n + 1 < MAX_PATH) { d[n] = a[n]; n++; }
    if (n && d[n - 1] != L'\\' && d[n - 1] != L'/' && n + 1 < MAX_PATH) d[n++] = L'\\';
    while (b && *b && n + 1 < MAX_PATH) d[n++] = *b++;
    d[n] = 0;
}

static u64 file_bytes(const wchar_t *path) {
    HANDLE h;
    LARGE_INTEGER sz;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0) { CloseHandle(h); return 0; }
    CloseHandle(h);
    return (u64)sz.QuadPart;
}

static char *kread(const wchar_t *path, u32 max, u32 *len) {
    HANDLE h;
    LARGE_INTEGER sz;
    char *b = 0;
    DWORD got = 0;
    if (len) *len = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (GetFileSizeEx(h, &sz) && sz.QuadPart >= 0 && (u64)sz.QuadPart <= max) {
        b = (char *)kalloc((u64)sz.QuadPart + 1);
        if (b && (!ReadFile(h, b, (DWORD)sz.QuadPart, &got, 0) || got != (DWORD)sz.QuadPart)) {
            kfree(b);
            b = 0;
        }
        if (b) b[got] = 0;
    }
    CloseHandle(h);
    if (b && len) *len = got;
    return b;
}

static int kreplace(const wchar_t *path, const wchar_t *tmp, const void *data, u32 len) {
    HANDLE h;
    DWORD w = 0;
    int ok, i;
    h = CreateFileW(tmp, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(h, data, len, &w, 0) && w == len && FlushFileBuffers(h);
    ok = CloseHandle(h) && ok;
    if (ok) {
        for (i = 0; !(ok = MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) && i < 20; i++)
            Sleep(25);
    }
    if (!ok) DeleteFileW(tmp);
    return ok;
}

static u32 crc32_of(const void *p, u32 n) {
    const u8 *b = (const u8 *)p;
    u32 c = 0xFFFFFFFFu, i, k;
    for (i = 0; i < n; i++) {
        c ^= b[i];
        for (k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return ~c;
}

static int sput(char *out, u32 cap, u32 *n, const char *s) {
    if (!out || !n || !s) return 0;
    while (*s) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}

static int sputu(char *out, u32 cap, u32 *n, u64 v) {
    char t[24];
    int i = 23;
    t[23] = 0;
    do { t[--i] = (char)('0' + (v % 10)); v /= 10; } while (v);
    return sput(out, cap, n, t + i);
}

static int sputi(char *out, u32 cap, u32 *n, i64 v) {
    if (v < 0) {
        if (!sput(out, cap, n, "-")) return 0;
        return sputu(out, cap, n, 0ull - (u64)v);
    }
    return sputu(out, cap, n, (u64)v);
}

static int puthex32(char *out, u32 cap, u32 *n, u32 v) {
    char t[9];
    int i;
    static const char *hex = "0123456789abcdef";
    for (i = 7; i >= 0; i--) {
        t[i] = hex[v & 15u];
        v >>= 4;
    }
    t[8] = 0;
    return sput(out, cap, n, t);
}

static int parse_u32(const char *s, u32 *out) {
    u32 v = 0;
    if (!s || !*s || !out) return 0;
    while (*s >= '0' && *s <= '9') {
        if (v > 429496729u) return 0;
        v = v * 10u + (u32)(*s - '0');
        s++;
    }
    if (*s) return 0;
    *out = v;
    return 1;
}

static int parse_hex32(const char *s, u32 *out) {
    u32 v = 0, i, d;
    if (!s || !out) return 0;
    for (i = 0; i < 8; i++) {
        char c = s[i];
        if (c >= '0' && c <= '9') d = (u32)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (u32)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (u32)(c - 'A' + 10);
        else return 0;
        v = (v << 4) | d;
    }
    if (s[8]) return 0;
    *out = v;
    return 1;
}

static int tab_field(char *line, u32 *pos, char *dst, u32 cap) {
    u32 i = 0;
    if (!line || !pos || !dst || !cap) return 0;
    while (line[*pos] && line[*pos] != '\t' && line[*pos] != '\r' && line[*pos] != '\n') {
        if (i + 1 >= cap) return 0;
        dst[i++] = line[(*pos)++];
    }
    dst[i] = 0;
    if (line[*pos] == '\t') (*pos)++;
    return 1;
}

static int is_ident(const char *s) {
    u32 i = 0;
    if (!s || !s[0]) return 0;
    if (!((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z'))) return 0;
    while (s[i]) {
        char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'))
            return 0;
        i++;
        if (i >= GC_KEY) return 0;
    }
    return 1;
}

static int no_tabnl(const char *s) {
    u32 i = 0;
    if (!s) return 0;
    while (s[i]) {
        if (s[i] == '\t' || s[i] == '\n' || s[i] == '\r') return 0;
        i++;
    }
    return 1;
}

static char peek(Ev *e) {
    while (*e->s == ' ' || *e->s == '\t') e->s++;
    return *e->s;
}

static i64 fail(Ev *e, int c) {
    if (!e->err) e->err = c;
    return 0;
}

static i64 addv(Ev *e, i64 a, i64 b) {
    if ((b > 0 && a > IMAX - b) || (b < 0 && a < IMIN - b)) return fail(e, 1);
    return a + b;
}

static i64 subv(Ev *e, i64 a, i64 b) {
    if ((b < 0 && a > IMAX + b) || (b > 0 && a < IMIN + b)) return fail(e, 1);
    return a - b;
}

static i64 mulv(Ev *e, i64 a, i64 b) {
    u64 ua = a < 0 ? 0ull - (u64)a : (u64)a;
    u64 ub = b < 0 ? 0ull - (u64)b : (u64)b;
    int neg = (a < 0) != (b < 0);
    u64 lim = neg ? (u64)IMAX + 1ull : (u64)IMAX;
    if (ub && ua > lim / ub) return fail(e, 1);
    return (i64)(neg ? 0ull - ua * ub : ua * ub);
}

static i64 divv(Ev *e, i64 a, i64 b, int mod) {
    if (!b) return fail(e, 1);
    if (a == IMIN && b == -1) return mod ? 0 : fail(e, 1);
    return mod ? a % b : a / b;
}

static i64 expr(Ev *e);

static i64 unary(Ev *e) {
    char c = peek(e);
    i64 r = 0;
    if (e->err) return 0;
    if (++e->depth > GC_EVAL_DEPTH) return fail(e, 1);
    if (c == '-' || c == '+') {
        e->s++;
        r = unary(e);
        if (c == '-') r = subv(e, 0, r);
    } else if (c == '(') {
        e->s++;
        r = expr(e);
        if (peek(e) != ')') fail(e, 1);
        else e->s++;
    } else if ((c >= '0' && c <= '9')) {
        u64 v = 0;
        while (*e->s >= '0' && *e->s <= '9') {
            if (v > 922337203685477580ull) return fail(e, 1);
            v = v * 10ull + (u64)(*e->s - '0');
            e->s++;
        }
        if (v > (u64)IMAX) return fail(e, 1);
        r = (i64)v;
    } else if (c == 'x' || c == 'y' || c == 'n' || c == 'a' || c == 'b') {
        char id = c;
        e->s++;
        if ((*e->s >= 'A' && *e->s <= 'Z') || (*e->s >= 'a' && *e->s <= 'z') || (*e->s >= '0' && *e->s <= '9'))
            return fail(e, 1);
        if (id == 'x' || id == 'n' || id == 'a') r = e->x;
        else r = e->y;
    } else {
        return fail(e, 1);
    }
    e->depth--;
    return r;
}

static i64 term(Ev *e) {
    i64 r = unary(e);
    for (;;) {
        char c = peek(e);
        i64 b;
        if (e->err) return 0;
        if (c != '*' && c != '/' && c != '%') break;
        e->s++;
        b = unary(e);
        if (c == '*') r = mulv(e, r, b);
        else r = divv(e, r, b, c == '%');
    }
    return r;
}

static i64 expr(Ev *e) {
    i64 r = term(e);
    for (;;) {
        char c = peek(e);
        i64 b;
        if (e->err) return 0;
        if (c != '+' && c != '-') break;
        e->s++;
        b = term(e);
        r = c == '+' ? addv(e, r, b) : subv(e, r, b);
    }
    return r;
}

static int eval_at(const char *formula, i64 x, i64 y, i64 *out) {
    Ev e;
    i64 r;
    const char *s;
    if (!formula || !formula[0] || !out) return 0;
    s = formula;
    while (*s == ' ') s++;
    if (*s == '(') {
        /* allow wrapping parentheses in stored formulas */
    }
    if (slen(formula) > GC_EVAL_LEN) return 0;
    zmem(&e, sizeof e);
    e.s = formula;
    e.x = x;
    e.y = y;
    r = expr(&e);
    if (e.err) return 0;
    if (peek(&e) != 0) return 0;
    *out = r;
    return 1;
}

static int format_i64(i64 v, char *out, u32 cap) {
    u32 n = 0;
    if (!out || cap < 2) return 0;
    out[0] = 0;
    return sputi(out, cap, &n, v);
}

static int find_sess(const char *name) {
    u32 i;
    if (!name || !name[0]) return -1;
    for (i = 0; i < GC_SESS_MAX; i++)
        if (g_sess[i].used && seq(g_sess[i].name, name)) return (int)i;
    return -1;
}

static int find_rec(u32 kind, const char *key) {
    u32 i;
    for (i = 0; i < g_nrec; i++)
        if (g_rec[i].kind == kind && seq(g_rec[i].key, key)) return (int)i;
    return -1;
}

static int method_ok(u32 m) {
    return m == GC_V_REEVAL || m == GC_V_HOLDOUT || m == GC_V_RECONSTRUCT;
}

static int verify_claim(const GcProposal *p, char *why, u32 wcap) {
    i64 got = 0;
    char formatted[32];
    const char *formula;
    if (!p) { whyset(why, wcap, "missing proposal"); return 0; }
    if (!method_ok(p->method)) {
        whyset(why, wcap, "unverified proposals are rejected");
        return 0;
    }
    if (!p->session[0] || !p->actor[0] || !seq(p->session, p->actor)) {
        whyset(why, wcap, "session cannot certify another session's claim");
        return 0;
    }
    if (find_sess(p->session) < 0) {
        whyset(why, wcap, "proposing session is not open");
        return 0;
    }
    formula = p->formula[0] ? p->formula : p->value;
    if (p->kind == GC_FACT) {
        const char *check = p->recon[0] ? p->recon : p->formula;
        if (!p->value[0]) { whyset(why, wcap, "fact needs a claimed value"); return 0; }
        if (!check || !check[0]) { whyset(why, wcap, "fact needs a re-evaluation or reconstruction expression"); return 0; }
        if (!eval_at(check, p->x, p->y, &got)) {
            whyset(why, wcap, p->method == GC_V_RECONSTRUCT ? "fact reconstruction failed" : "fact re-evaluation failed");
            return 0;
        }
        if (!format_i64(got, formatted, sizeof formatted) || !seq(formatted, p->value)) {
            whyset(why, wcap, "independent re-evaluation did not match the claimed fact");
            return 0;
        }
        if (p->method == GC_V_REEVAL && p->expect != got) {
            whyset(why, wcap, "claimed re-evaluation result does not match independent evaluation");
            return 0;
        }
        if (p->method == GC_V_HOLDOUT) {
            i64 hg = 0;
            if (p->hx == p->x && p->hy == p->y) {
                whyset(why, wcap, "holdout inputs must differ from the training example");
                return 0;
            }
            if (!eval_at(check, p->hx, p->hy, &hg) || hg != p->hexpect) {
                whyset(why, wcap, "holdout verification failed");
                return 0;
            }
        }
        if (p->method == GC_V_RECONSTRUCT && p->expect != got) {
            whyset(why, wcap, "reconstructed fact did not match the claimed result");
            return 0;
        }
        whyset(why, wcap, "");
        return 1;
    }
    if (p->kind != GC_RULE && p->kind != GC_PROCEDURE) {
        whyset(why, wcap, "unknown discovery kind");
        return 0;
    }
    if (!p->value[0] || !formula[0]) {
        whyset(why, wcap, "rule or procedure needs a formula");
        return 0;
    }
    if (!seq(p->value, formula) && p->formula[0] && !seq(p->value, p->formula)) {
        whyset(why, wcap, "stored formula must match the independently evaluated formula");
        return 0;
    }
    if (p->method == GC_V_REEVAL) {
        if (!eval_at(formula, p->x, p->y, &got) || got != p->expect) {
            whyset(why, wcap, "independent re-evaluation rejected the rule");
            return 0;
        }
    } else if (p->method == GC_V_HOLDOUT) {
        if (!eval_at(formula, p->x, p->y, &got) || got != p->expect) {
            whyset(why, wcap, "training re-evaluation rejected the rule");
            return 0;
        }
        if (p->hx == p->x && p->hy == p->y) {
            whyset(why, wcap, "holdout inputs must differ from the training example");
            return 0;
        }
        if (!p->train_used) {
            whyset(why, wcap, "holdout verification requires a marked training example");
            return 0;
        }
        if (!eval_at(formula, p->hx, p->hy, &got) || got != p->hexpect) {
            whyset(why, wcap, "holdout verification rejected the rule");
            return 0;
        }
    } else if (p->method == GC_V_RECONSTRUCT) {
        i64 rec = 0;
        if (!p->recon[0] || !eval_at(p->recon, p->x, p->y, &rec)) {
            whyset(why, wcap, "procedure reconstruction failed");
            return 0;
        }
        if (!eval_at(formula, p->x, p->y, &got) || got != rec || rec != p->expect) {
            whyset(why, wcap, "reconstructed result did not match the discovered formula");
            return 0;
        }
    }
    whyset(why, wcap, "");
    return 1;
}

static u32 emit_store(char *out, u32 cap) {
    u32 n = 0, i, crc;
    if (!out || cap < 16) return 0;
    out[0] = 0;
    if (!sput(out, cap, &n, "GV3COLLECTIVE1\n")) return 0;
    for (i = 0; i < g_nrec; i++) {
        if (!sput(out, cap, &n, "R\t")) return 0;
        if (!sputu(out, cap, &n, g_rec[i].kind)) return 0;
        if (!sput(out, cap, &n, "\t") || !sput(out, cap, &n, g_rec[i].key)) return 0;
        if (!sput(out, cap, &n, "\t") || !sput(out, cap, &n, g_rec[i].value)) return 0;
        if (!sput(out, cap, &n, "\t") || !sput(out, cap, &n, g_rec[i].session)) return 0;
        if (!sput(out, cap, &n, "\t") || !sputu(out, cap, &n, g_rec[i].method)) return 0;
        if (!sput(out, cap, &n, "\n")) return 0;
    }
    if (!sput(out, cap, &n, "END\n")) return 0;
    crc = crc32_of(out, n);
    if (!sput(out, cap, &n, "CRC ") || !puthex32(out, cap, &n, crc) || !sput(out, cap, &n, "\n")) return 0;
    return n;
}

static int parse_store(const char *text, u32 n) {
    u32 i = 0, pos, kind, method, crc, gotcrc, body_n;
    char line[512], f0[8], f1[16], f2[GC_KEY], f3[GC_VAL], f4[GC_SESS], f5[16];
    const char *crc_line;
    g_nrec = 0;
    if (!text || n < 15) return 0;
    while (i < 14 && text[i] && "GV3COLLECTIVE1"[i] == text[i]) i++;
    if (i != 14) return 0;
    if (text[i] == '\r') i++;
    if (text[i] != '\n') return 0;
    i++;
    crc_line = 0;
    body_n = 0;
    {
        u32 k = 0;
        while (k < n) {
            if (text[k] == 'C' && k + 3 < n && text[k + 1] == 'R' && text[k + 2] == 'C' && text[k + 3] == ' ') {
                crc_line = text + k;
                body_n = k;
                break;
            }
            k++;
        }
    }
    if (!crc_line || body_n < 15) return 0;
    crc = crc32_of(text, body_n);
    {
        char hex[12];
        u32 h = 0;
        const char *p = crc_line + 4;
        while (*p && *p != '\n' && *p != '\r' && h + 1 < sizeof hex) hex[h++] = *p++;
        hex[h] = 0;
        if (!parse_hex32(hex, &gotcrc) || gotcrc != crc) return 0;
    }
    while (i < body_n && text[i]) {
        u32 L = 0;
        while (i < body_n && text[i] && text[i] != '\n' && L + 1 < sizeof line) line[L++] = text[i++];
        if (i < body_n && text[i] == '\n') i++;
        if (L && line[L - 1] == '\r') L--;
        line[L] = 0;
        if (!L) continue;
        if (seq(line, "END")) break;
        pos = 0;
        if (!tab_field(line, &pos, f0, sizeof f0) || !seq(f0, "R")) return 0;
        if (!tab_field(line, &pos, f1, sizeof f1)) return 0;
        if (!tab_field(line, &pos, f2, sizeof f2)) return 0;
        if (!tab_field(line, &pos, f3, sizeof f3)) return 0;
        if (!tab_field(line, &pos, f4, sizeof f4)) return 0;
        if (!tab_field(line, &pos, f5, sizeof f5)) return 0;
        if (!parse_u32(f1, &kind) || !parse_u32(f5, &method)) return 0;
        if (g_nrec >= GC_REC_MAX) return 0;
        if (kind != GC_FACT && kind != GC_RULE && kind != GC_PROCEDURE) return 0;
        if (!is_ident(f2) || !no_tabnl(f3) || !is_ident(f4) || !method_ok(method)) return 0;
        g_rec[g_nrec].kind = kind;
        g_rec[g_nrec].method = method;
        scopy(g_rec[g_nrec].key, GC_KEY, f2);
        scopy(g_rec[g_nrec].value, GC_VAL, f3);
        scopy(g_rec[g_nrec].session, GC_SESS, f4);
        g_nrec++;
    }
    return 1;
}

static void recount_bytes(void) {
    g_bytes = file_bytes(g_store) + file_bytes(g_cpath);
}

int gv3_collective_save(void) {
    char *buf, *cbuf;
    u32 n, cn, cap = 1024 * 1024;
    if (!g_bound) return 0;
    buf = (char *)kalloc(cap);
    cbuf = (char *)kalloc(cap);
    if (!buf || !cbuf) { kfree(buf); kfree(cbuf); return 0; }
    n = emit_store(buf, cap);
    cn = gv3_conflict_emit(cbuf, cap);
    if (!n || !cn) { kfree(buf); kfree(cbuf); return 0; }
    if ((u64)n + (u64)cn > GV3_COLLECTIVE_BUDGET) { kfree(buf); kfree(cbuf); return 0; }
    if (!kreplace(g_store, g_stmp, buf, n) || !kreplace(g_cpath, g_ctmp, cbuf, cn)) {
        kfree(buf); kfree(cbuf); return 0;
    }
    kfree(buf); kfree(cbuf);
    recount_bytes();
    return g_bytes <= GV3_COLLECTIVE_BUDGET;
}

int gv3_collective_load(void) {
    char *text, *ctext;
    u32 n = 0, cn = 0;
    u64 sb, cb;
    if (!g_bound) return 0;
    g_nrec = 0;
    gv3_conflict_reset();
    sb = file_bytes(g_store);
    cb = file_bytes(g_cpath);
    if (sb + cb > GV3_COLLECTIVE_BUDGET) return 0;
    if (!sb && !cb) { recount_bytes(); return 1; }
    if (sb) {
        text = kread(g_store, (u32)GV3_COLLECTIVE_BUDGET, &n);
        if (!text || !parse_store(text, n)) { kfree(text); return 0; }
        kfree(text);
    }
    if (cb) {
        ctext = kread(g_cpath, (u32)GV3_COLLECTIVE_BUDGET, &cn);
        if (!ctext || !gv3_conflict_parse(ctext, cn)) { kfree(ctext); return 0; }
        kfree(ctext);
    }
    recount_bytes();
    return 1;
}

int gv3_collective_bind(const wchar_t *root) {
    u32 i = 0;
    if (!root || !root[0]) return 0;
    while (root[i] && i + 1 < MAX_PATH) { g_root[i] = root[i]; i++; }
    g_root[i] = 0;
    CreateDirectoryW(g_root, 0);
    path_join(g_store, g_root, L"collective.store");
    path_join(g_cpath, g_root, L"collective.conflict");
    path_join(g_stmp, g_root, L"collective.store.tmp");
    path_join(g_ctmp, g_root, L"collective.conflict.tmp");
    g_bound = 1;
    g_nrec = 0;
    g_stage_seq = 1;
    zmem(g_sess, sizeof g_sess);
    gv3_conflict_reset();
    return gv3_collective_load();
}

int gv3_collective_unbind(void) {
    if (g_bound) gv3_collective_save();
    g_bound = 0;
    g_nrec = 0;
    zmem(g_sess, sizeof g_sess);
    gv3_conflict_reset();
    g_bytes = 0;
    return 1;
}

int gv3_collective_restart(const wchar_t *root) {
    gv3_collective_unbind();
    return gv3_collective_bind(root ? root : g_root);
}

int gv3_collective_session_open(const char *session) {
    u32 i;
    if (!g_bound || !is_ident(session) || slen(session) >= GC_SESS) return 0;
    if (find_sess(session) >= 0) return 1;
    for (i = 0; i < GC_SESS_MAX; i++) {
        if (!g_sess[i].used) {
            zmem(&g_sess[i], sizeof g_sess[i]);
            g_sess[i].used = 1;
            scopy(g_sess[i].name, GC_SESS, session);
            return 1;
        }
    }
    return 0;
}

int gv3_collective_session_close(const char *session) {
    int ix = find_sess(session);
    if (ix < 0) return 0;
    zmem(&g_sess[ix], sizeof g_sess[ix]);
    return 1;
}

static int proposal_shape_ok(const GcProposal *p, char *why, u32 wcap) {
    if (!p) { whyset(why, wcap, "missing proposal"); return 0; }
    if (p->kind != GC_FACT && p->kind != GC_RULE && p->kind != GC_PROCEDURE) {
        whyset(why, wcap, "unknown discovery kind");
        return 0;
    }
    if (!is_ident(p->session) || !is_ident(p->key) || !no_tabnl(p->value) || !p->value[0]) {
        whyset(why, wcap, "proposal identity is invalid");
        return 0;
    }
    if (p->formula[0] && !no_tabnl(p->formula)) { whyset(why, wcap, "formula contains a forbidden character"); return 0; }
    if (p->recon[0] && !no_tabnl(p->recon)) { whyset(why, wcap, "reconstruction contains a forbidden character"); return 0; }
    return 1;
}

int gv3_collective_stage(const GcProposal *p, u32 *stage_id, char *why, u32 wcap) {
    int ix;
    u32 i;
    if (why && wcap) why[0] = 0;
    if (!g_bound) { whyset(why, wcap, "collective store is not bound"); return GC_INVALID; }
    if (!proposal_shape_ok(p, why, wcap)) return GC_INVALID;
    ix = find_sess(p->session);
    if (ix < 0) { whyset(why, wcap, "proposing session is not open"); return GC_INVALID; }
    if (p->actor[0] && !seq(p->actor, p->session)) {
        whyset(why, wcap, "session cannot stage another session's claim");
        return GC_ISOLATION;
    }
    if (g_sess[ix].nst >= GC_STAGE_MAX) { whyset(why, wcap, "session stage capacity exceeded"); return GC_CAPACITY; }
    for (i = 0; i < GC_STAGE_MAX; i++) {
        if (!g_sess[ix].st[i].used) {
            g_sess[ix].st[i].used = 1;
            g_sess[ix].st[i].id = g_stage_seq++;
            g_sess[ix].st[i].p = *p;
            scopy(g_sess[ix].st[i].p.actor, GC_SESS, p->session);
            g_sess[ix].st[i].p.method = GC_V_NONE;
            g_sess[ix].nst++;
            if (stage_id) *stage_id = g_sess[ix].st[i].id;
            whyset(why, wcap, "staged unverified claim");
            return GC_OK;
        }
    }
    whyset(why, wcap, "session stage capacity exceeded");
    return GC_CAPACITY;
}

static int find_stage(u32 stage_id, int *sess_ix, u32 *slot) {
    u32 s, i;
    for (s = 0; s < GC_SESS_MAX; s++) {
        if (!g_sess[s].used) continue;
        for (i = 0; i < GC_STAGE_MAX; i++) {
            if (g_sess[s].st[i].used && g_sess[s].st[i].id == stage_id) {
                if (sess_ix) *sess_ix = (int)s;
                if (slot) *slot = i;
                return 1;
            }
        }
    }
    return 0;
}

static int merge_verified(const GcProposal *p, char *why, u32 wcap) {
    int ix = find_rec(p->kind, p->key);
    if (ix >= 0) {
        if (seq(g_rec[ix].value, p->value)) {
            whyset(why, wcap, "compatible discovery already retained");
            return GC_OK;
        }
        if (gv3_conflict_record(p->kind, p->key, g_rec[ix].value, p->value, p->session, p->method) != GCFL_OK) {
            whyset(why, wcap, "conflict table is full");
            return GC_CAPACITY;
        }
        if (!gv3_collective_save()) {
            whyset(why, wcap, "cannot persist conflict record");
            return GC_IO;
        }
        whyset(why, wcap, "incompatible discovery rejected; retained knowledge unchanged");
        return GC_CONFLICT;
    }
    if (g_nrec >= GC_REC_MAX) { whyset(why, wcap, "retained record capacity exceeded"); return GC_CAPACITY; }
    g_rec[g_nrec].kind = p->kind;
    g_rec[g_nrec].method = p->method;
    scopy(g_rec[g_nrec].key, GC_KEY, p->key);
    scopy(g_rec[g_nrec].value, GC_VAL, p->value);
    scopy(g_rec[g_nrec].session, GC_SESS, p->session);
    g_nrec++;
    if (!gv3_collective_save()) {
        g_nrec--;
        whyset(why, wcap, "cannot persist retained discovery");
        return GC_IO;
    }
    if (g_bytes > GV3_COLLECTIVE_BUDGET) {
        g_nrec--;
        gv3_collective_save();
        whyset(why, wcap, "retention budget exceeded");
        return GC_CAPACITY;
    }
    whyset(why, wcap, "verified discovery retained");
    return GC_OK;
}

int gv3_collective_certify(const char *actor, u32 stage_id, const GcProposal *evidence,
    char *why, u32 wcap) {
    int six = -1, aix;
    u32 slot = 0;
    GcProposal p;
    if (why && wcap) why[0] = 0;
    if (!g_bound || !actor || !evidence) { whyset(why, wcap, "invalid certify request"); return GC_INVALID; }
    aix = find_sess(actor);
    if (aix < 0) { whyset(why, wcap, "certifying session is not open"); return GC_INVALID; }
    if (!find_stage(stage_id, &six, &slot)) { whyset(why, wcap, "unknown staged claim"); return GC_INVALID; }
    if (six != aix || !seq(g_sess[six].name, actor)) {
        whyset(why, wcap, "one session must not certify another session's unverified claim");
        return GC_ISOLATION;
    }
    p = g_sess[six].st[slot].p;
    p.method = evidence->method;
    p.expect = evidence->expect;
    p.x = evidence->x;
    p.y = evidence->y;
    p.hx = evidence->hx;
    p.hy = evidence->hy;
    p.hexpect = evidence->hexpect;
    p.train_used = evidence->train_used;
    if (evidence->formula[0]) scopy(p.formula, GC_FORMULA, evidence->formula);
    if (evidence->recon[0]) scopy(p.recon, GC_RECON, evidence->recon);
    scopy(p.actor, GC_SESS, actor);
    if (!verify_claim(&p, why, wcap)) return GC_REJECT_UNVERIFIED;
    g_sess[six].st[slot].used = 0;
    if (g_sess[six].nst) g_sess[six].nst--;
    return merge_verified(&p, why, wcap);
}

int gv3_collective_propose(const GcProposal *p, char *why, u32 wcap) {
    GcProposal q;
    if (why && wcap) why[0] = 0;
    if (!g_bound) { whyset(why, wcap, "collective store is not bound"); return GC_INVALID; }
    if (!proposal_shape_ok(p, why, wcap)) return GC_INVALID;
    q = *p;
    if (!q.actor[0]) scopy(q.actor, GC_SESS, q.session);
    if (!seq(q.actor, q.session)) {
        whyset(why, wcap, "session cannot propose as another session");
        return GC_ISOLATION;
    }
    if (!verify_claim(&q, why, wcap)) {
        if (!method_ok(q.method)) return GC_REJECT_UNVERIFIED;
        if (why && seq(why, "session cannot certify another session's claim")) return GC_ISOLATION;
        return GC_REJECT_UNVERIFIED;
    }
    return merge_verified(&q, why, wcap);
}

int gv3_collective_lookup(u32 kind, const char *key, char *value, u32 cap) {
    int ix;
    if (!g_bound || !value || !cap) return 0;
    ix = find_rec(kind, key);
    if (ix < 0) return 0;
    scopy(value, cap, g_rec[ix].value);
    return 1;
}

int gv3_collective_record(u32 i, GcRecord *out) {
    if (!out || i >= g_nrec) return 0;
    out->kind = g_rec[i].kind;
    out->method = g_rec[i].method;
    scopy(out->key, GC_KEY, g_rec[i].key);
    scopy(out->value, GC_VAL, g_rec[i].value);
    scopy(out->session, GC_SESS, g_rec[i].session);
    return 1;
}

u32 gv3_collective_count(void) { return g_nrec; }
u32 gv3_collective_conflicts(void) { return gv3_conflict_count(); }
u64 gv3_collective_bytes(void) { return g_bytes; }
u64 gv3_collective_budget(void) { return GV3_COLLECTIVE_BUDGET; }

u32 gv3_collective_conflict_list(char *out, u32 cap) {
    return gv3_conflict_emit(out, cap);
}
