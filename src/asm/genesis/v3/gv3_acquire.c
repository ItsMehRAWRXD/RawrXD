/* On-demand capability acquisition: parse, compose, verify, retain, reuse.
   Reentrant: each bound skills.acq root owns an independent skill table.
   Bind selects the calling thread's current acquire session. Kernel32 only. */
#include "gv3_acquire.h"
#include "gv3_telem.h"

#define ACQ_MAX 32
#define ACQ_NAME 48
#define ACQ_FORM 160
#define ACQ_VAR 8
#define ACQ_SCALE 1000000LL
#define ACQ_FILEMAX 65536
#define ACQ_TAB 16

typedef struct {
    char name[ACQ_NAME];
    char out[ACQ_VAR];
    char formula[ACQ_FORM];
    char alias[6][ACQ_VAR];
    char canon[6][ACQ_VAR];
    u32 nalias, verified, examples, integer;
} AcqSkill;

typedef struct {
    AcqSkill sk[ACQ_MAX];
    u32 nsk, mode, used;
    wchar_t root[MAX_PATH];
    wchar_t path[MAX_PATH];
    u64 acq_us, reuse_us;
    CRITICAL_SECTION cs;
} AcqSess;

static AcqSess g_tab[ACQ_TAB];
static CRITICAL_SECTION g_map;
static volatile LONG g_boot;
static DWORD g_tls = TLS_OUT_OF_INDEXES;

static char lowc(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int namech(char c) {
    c = lowc(c);
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
}
static void copy(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    if (!s) { d[0] = 0; return; }
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static void norm_name(char *d, u32 cap, const char *s) {
    u32 i = 0;
    if (!d || !cap) return;
    while (s && *s && i + 1 < cap) {
        char c = lowc(*s++);
        if (c == ' ' || c == '_') c = '-';
        if (namech(c) || c == '-') d[i++] = c;
    }
    d[i] = 0;
}
static int ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (lowc(*a) != lowc(*b)) return 0; a++; b++; }
    return !*a && !*b;
}
static int weq(const wchar_t *a, const wchar_t *b) {
    if (!a || !b) return 0;
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return !*a && !*b;
}
static int contains_norm(const char *text, const char *name) {
    char t[256], n[ACQ_NAME]; u32 i, j;
    norm_name(t, sizeof t, text); norm_name(n, sizeof n, name);
    if (!n[0]) return 0;
    for (i = 0; t[i]; i++) {
        for (j = 0; n[j] && t[i + j] == n[j]; j++) {}
        if (!n[j]) return 1;
    }
    return 0;
}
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
static void fmt_scaled(i64 v, char *out, u32 cap) {
    u32 n = 0; i64 whole, frac; char f[8]; int i;
    if (!out || cap < 4) return;
    out[0] = 0;
    if (v < 0) { put(out, cap, &n, "-"); v = -v; }
    whole = v / ACQ_SCALE; frac = v % ACQ_SCALE;
    puti(out, cap, &n, whole);
    if (!frac) return;
    put(out, cap, &n, ".");
    for (i = 5; i >= 0; i--) { f[i] = (char)('0' + frac % 10); frac /= 10; }
    f[6] = 0;
    i = 5; while (i > 0 && f[i] == '0') f[i--] = 0;
    put(out, cap, &n, f);
}
static int parse_scaled(const char *s, i64 *out) {
    i64 whole = 0, frac = 0, div = 1; int neg = 0, any = 0;
    if (!s || !out) return 0;
    while (*s == ' ') s++;
    if (*s == '-') { neg = 1; s++; }
    while (*s >= '0' && *s <= '9') { any = 1; whole = whole * 10 + (*s - '0'); s++; }
    if (*s == '.') {
        s++;
        while (*s >= '0' && *s <= '9' && div < ACQ_SCALE) {
            any = 1; frac = frac * 10 + (*s - '0'); div *= 10; s++;
        }
        while (*s >= '0' && *s <= '9') s++;
    }
    if (!any) return 0;
    *out = whole * ACQ_SCALE + (frac * ACQ_SCALE) / div;
    if (neg) *out = -*out;
    return 1;
}
static int mul_scaled(i64 a, i64 b, i64 *out) {
    i64 q, r;
    if (!out) return 0;
    q = a / ACQ_SCALE; r = a % ACQ_SCALE;
    if (q && b > 9223372036854775807LL / (q < 0 ? -q : q) && q != -1) return 0;
    *out = q * b + (r * b) / ACQ_SCALE;
    return 1;
}
static int div_scaled(i64 a, i64 b, i64 *out) {
    if (!out || !b) return 0;
    if (a > 9223372036854775807LL / ACQ_SCALE && a > 0) return 0;
    *out = (a * ACQ_SCALE) / b;
    return 1;
}
static int pow_scaled(i64 base, i64 exp, i64 *out) {
    i64 acc = ACQ_SCALE, e;
    if (!out || exp < 0 || exp % ACQ_SCALE) return 0;
    e = exp / ACQ_SCALE;
    if (e > 32) return 0;
    while (e--) if (!mul_scaled(acc, base, &acc)) return 0;
    *out = acc;
    return 1;
}

typedef struct { const char *p; i64 var[26]; u8 has[26]; int err; } Ev;

static void skip(Ev *e) { while (*e->p == ' ' || *e->p == '\t') e->p++; }
static i64 parse_expr(Ev *e);

static i64 parse_atom(Ev *e) {
    i64 v = 0;
    skip(e);
    if (*e->p == '(') {
        e->p++; v = parse_expr(e); skip(e);
        if (*e->p == ')') e->p++; else e->err = 1;
        return v;
    }
    if ((*e->p >= '0' && *e->p <= '9') || *e->p == '.') {
        char num[32]; u32 n = 0;
        while (((*e->p >= '0' && *e->p <= '9') || *e->p == '.') && n + 1 < sizeof num) num[n++] = *e->p++;
        num[n] = 0;
        if (*e->p == '%') { e->p++; if (!parse_scaled(num, &v) || !div_scaled(v, 100 * ACQ_SCALE, &v)) e->err = 1; return v; }
        if (!parse_scaled(num, &v)) e->err = 1;
        return v;
    }
    if ((*e->p >= 'A' && *e->p <= 'Z') || (*e->p >= 'a' && *e->p <= 'z')) {
        int id = lowc(*e->p) - 'a';
        e->p++;
        if (!e->has[id]) { e->err = 1; return 0; }
        return e->var[id];
    }
    e->err = 1; return 0;
}
static i64 parse_pow(Ev *e) {
    i64 v = parse_atom(e);
    skip(e);
    if (*e->p == '^') { e->p++; if (!pow_scaled(v, parse_pow(e), &v)) e->err = 1; }
    return v;
}
static i64 parse_unary(Ev *e) {
    skip(e);
    if (*e->p == '+') { e->p++; return parse_unary(e); }
    if (*e->p == '-') { e->p++; return -parse_unary(e); }
    return parse_pow(e);
}
static i64 parse_term(Ev *e) {
    i64 v = parse_unary(e), r;
    for (;;) {
        skip(e);
        if (*e->p == '*') { e->p++; if (!mul_scaled(v, parse_unary(e), &v)) e->err = 1; }
        else if (*e->p == '/') { e->p++; r = parse_unary(e); if (!div_scaled(v, r, &v)) e->err = 1; }
        else if (*e->p == '(' || (*e->p >= 'A' && *e->p <= 'Z') || (*e->p >= 'a' && *e->p <= 'z') || (*e->p >= '0' && *e->p <= '9')) {
            if (!mul_scaled(v, parse_unary(e), &v)) e->err = 1;
        } else break;
    }
    return v;
}
static i64 parse_expr(Ev *e) {
    i64 v = parse_term(e);
    for (;;) {
        skip(e);
        if (*e->p == '+') { e->p++; v += parse_term(e); }
        else if (*e->p == '-') { e->p++; v -= parse_term(e); }
        else break;
    }
    return v;
}
static int eval_formula(const char *formula, const i64 *var, const u8 *has, i64 *out) {
    Ev e; i64 v;
    gv_zero(&e, sizeof e);
    e.p = formula; gv_copy(e.var, var, sizeof e.var); gv_copy(e.has, has, sizeof e.has);
    v = parse_expr(&e); skip(&e);
    if (e.err || *e.p) return 0;
    *out = v; return 1;
}

static void add_alias(AcqSkill *s, const char *alias, const char *canon) {
    if (s->nalias >= 6) return;
    copy(s->alias[s->nalias], ACQ_VAR, alias);
    copy(s->canon[s->nalias], ACQ_VAR, canon);
    s->nalias++;
}
static void default_aliases(AcqSkill *s) {
    add_alias(s, "principal", "p"); add_alias(s, "amount", "a");
    add_alias(s, "rate", "r"); add_alias(s, "years", "t");
    add_alias(s, "time", "t"); add_alias(s, "periods", "t");
}
static int canon_of(const AcqSkill *s, const char *word, char *out) {
    u32 i; char n[ACQ_VAR];
    copy(n, sizeof n, word);
    for (i = 0; n[i]; i++) n[i] = lowc(n[i]);
    if (n[0] && !n[1]) { out[0] = n[0]; out[1] = 0; return 1; }
    for (i = 0; i < s->nalias; i++) if (ieq(s->alias[i], n)) { copy(out, ACQ_VAR, s->canon[i]); return 1; }
    if (ieq(n, "principal")) { copy(out, ACQ_VAR, "p"); return 1; }
    if (ieq(n, "rate") || ieq(n, "percent")) { copy(out, ACQ_VAR, "r"); return 1; }
    if (ieq(n, "years") || ieq(n, "year") || ieq(n, "time")) { copy(out, ACQ_VAR, "t"); return 1; }
    return 0;
}

static int bind_question(const AcqSkill *s, const char *q, i64 *var, u8 *has) {
    const char *p = q; u32 bound = 0;
    gv_zero(var, 26 * sizeof(i64)); gv_zero(has, 26);
    while (*p) {
        char word[24]; u32 n = 0; i64 v;
        while (*p && !((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '.')) p++;
        if (!*p) break;
        if ((*p >= '0' && *p <= '9') || *p == '.') {
            char num[32]; u32 k = 0; int pct = 0;
            while (((*p >= '0' && *p <= '9') || *p == '.') && k + 1 < sizeof num) num[k++] = *p++;
            num[k] = 0;
            while (*p == ' ') p++;
            if (*p == '%') { pct = 1; p++; }
            else if ((p[0] == 'p' || p[0] == 'P') && (p[1] == 'e' || p[1] == 'E')) pct = 1;
            if (parse_scaled(num, &v)) {
                if (pct) div_scaled(v, 100 * ACQ_SCALE, &v);
                if (!has['p' - 'a'] && !pct) { var['p' - 'a'] = v; has['p' - 'a'] = 1; bound++; }
                else if (!has['r' - 'a'] && (pct || v <= ACQ_SCALE)) { var['r' - 'a'] = pct || v <= ACQ_SCALE ? v : v; if (!pct && v > ACQ_SCALE) div_scaled(v, 100 * ACQ_SCALE, &var['r' - 'a']); has['r' - 'a'] = 1; bound++; }
                else if (!has['t' - 'a']) { var['t' - 'a'] = v; has['t' - 'a'] = 1; bound++; }
            }
            continue;
        }
        while (((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z')) && n + 1 < sizeof word) word[n++] = *p++;
        word[n] = 0;
        if (canon_of(s, word, word)) {
            const char *r = p; int pct = 0;
            while (*r && !((*r >= '0' && *r <= '9') || *r == '.' || ((*r >= 'A' && *r <= 'Z') || (*r >= 'a' && *r <= 'z')))) r++;
            if (parse_scaled(r, &v)) {
                const char *u = r; while (*u && ((*u >= '0' && *u <= '9') || *u == '.')) u++;
                while (*u == ' ') u++;
                if (*u == '%' || ((u[0] == 'p' || u[0] == 'P') && (u[1] == 'e' || u[1] == 'E'))) pct = 1;
                if (pct || (word[0] == 'r' && v > ACQ_SCALE)) div_scaled(v, 100 * ACQ_SCALE, &v);
                var[word[0] - 'a'] = v; has[word[0] - 'a'] = 1; bound++;
            }
        }
    }
    return bound >= 2;
}

static int acq_boot(void) {
    LONG prev; u32 i;
    prev = InterlockedCompareExchange(&g_boot, 1, 0);
    if (prev == 0) {
        InitializeCriticalSection(&g_map);
        g_tls = TlsAlloc();
        gv_zero(g_tab, sizeof g_tab);
        for (i = 0; i < ACQ_TAB; i++) InitializeCriticalSection(&g_tab[i].cs);
        InterlockedExchange(&g_boot, 2);
    } else {
        while (InterlockedCompareExchange(&g_boot, 2, 2) != 2) SwitchToThread();
    }
    return g_tls != TLS_OUT_OF_INDEXES;
}
static AcqSess *acq_cur(void) {
    AcqSess *s;
    if (!acq_boot()) return 0;
    s = (AcqSess *)TlsGetValue(g_tls);
    if (s) return s;
    return &g_tab[0];
}
static AcqSess *slot_for(const wchar_t *root) {
    u32 i;
    for (i = 1; i < ACQ_TAB; i++) if (g_tab[i].used && weq(g_tab[i].root, root)) return &g_tab[i];
    for (i = 1; i < ACQ_TAB; i++) if (!g_tab[i].used) {
        g_tab[i].used = 1;
        return &g_tab[i];
    }
    return 0;
}

static int find_skill(AcqSess *c, const char *name) {
    char n[ACQ_NAME]; u32 i;
    if (!c) return -1;
    norm_name(n, sizeof n, name);
    for (i = 0; i < c->nsk; i++) if (ieq(c->sk[i].name, n) || contains_norm(name, c->sk[i].name)) return (int)i;
    return -1;
}
static void note_cost(AcqSess *c) {
    if (c) gv3_telem_acq_cost(c->acq_us, c->reuse_us, 0);
}
static u64 elapsed_us(u64 t0) {
    u64 t1 = gv3_telem_now_us();
    if (!t0 || t1 < t0) return 0;
    return t1 - t0;
}
static int find_in_question(AcqSess *c, const char *q) {
    u32 i;
    if (!c) return -1;
    for (i = 0; i < c->nsk; i++) if (contains_norm(q, c->sk[i].name)) return (int)i;
    if (contains_norm(q, "compound-interest") || contains_norm(q, "compound interest"))
        return find_skill(c, "compound-interest");
    return -1;
}

static void skill_path(AcqSess *c) {
    u32 i = 0;
    if (!c) return;
    while (c->root[i] && i + 1 < MAX_PATH) { c->path[i] = c->root[i]; i++; }
    c->path[i] = 0;
    if (i + 12 < MAX_PATH) {
        c->path[i++] = L'\\'; c->path[i++] = L's'; c->path[i++] = L'k'; c->path[i++] = L'i';
        c->path[i++] = L'l'; c->path[i++] = L'l'; c->path[i++] = L's'; c->path[i++] = L'.';
        c->path[i++] = L'a'; c->path[i++] = L'c'; c->path[i++] = L'q'; c->path[i] = 0;
    }
}
static int save_skills(AcqSess *c) {
    char *buf; u32 n = 0, i; int ok;
    if (!c) return 0;
    buf = (char *)gv_alloc(ACQ_FILEMAX);
    if (!buf) return 0;
    buf[0] = 0;
    put(buf, ACQ_FILEMAX, &n, "ACQ1\nmode ");
    put(buf, ACQ_FILEMAX, &n, c->mode ? "1111x\n" : "off\n");
    for (i = 0; i < c->nsk; i++) {
        put(buf, ACQ_FILEMAX, &n, "skill "); put(buf, ACQ_FILEMAX, &n, c->sk[i].name);
        put(buf, ACQ_FILEMAX, &n, " "); put(buf, ACQ_FILEMAX, &n, c->sk[i].out);
        put(buf, ACQ_FILEMAX, &n, " "); put(buf, ACQ_FILEMAX, &n, c->sk[i].formula);
        put(buf, ACQ_FILEMAX, &n, " verified "); puti(buf, ACQ_FILEMAX, &n, c->sk[i].verified);
        put(buf, ACQ_FILEMAX, &n, " examples "); puti(buf, ACQ_FILEMAX, &n, c->sk[i].examples);
        if (c->sk[i].integer) put(buf, ACQ_FILEMAX, &n, " integer 1");
        put(buf, ACQ_FILEMAX, &n, "\n");
    }
    skill_path(c);
    ok = gv_write(c->path, buf, n);
    gv_free(buf);
    return ok;
}
static void load_skills(AcqSess *c) {
    char *text, *cur, *line; u32 n = 0;
    if (!c) return;
    c->nsk = 0; c->mode = 0;
    skill_path(c);
    text = gv_read(c->path, ACQ_FILEMAX - 1, &n);
    if (!text) return;
    cur = text;
    while ((line = gv_line(&cur)) != 0) {
        if (gv_starts(line, "mode ")) c->mode = gv_starts(line + 5, "1111x");
        else if (gv_starts(line, "skill ") && c->nsk < ACQ_MAX) {
            char *t[12]; int k = gv_split(line + 6, t, 12, "");
            if (k >= 3) {
                AcqSkill *s = &c->sk[c->nsk++];
                gv_zero(s, sizeof *s);
                norm_name(s->name, ACQ_NAME, t[0]);
                copy(s->out, ACQ_VAR, t[1]);
                copy(s->formula, ACQ_FORM, t[2]);
                if (k >= 5 && ieq(t[3], "verified")) { u64 v; if (gv_u64(t[4], &v)) s->verified = (u32)v; }
                if (k >= 7 && ieq(t[5], "examples")) { u64 v; if (gv_u64(t[6], &v)) s->examples = (u32)v; }
                if (k >= 9 && ieq(t[7], "integer")) { u64 v; if (gv_u64(t[8], &v)) s->integer = v ? 1 : 0; }
                default_aliases(s);
            }
        }
    }
    gv_free(text);
}

int gv3_acquire_bind(const wchar_t *root) {
    AcqSess *s; u32 i = 0;
    if (!root || !acq_boot()) return 0;
    EnterCriticalSection(&g_map);
    s = slot_for(root);
    if (!s) { LeaveCriticalSection(&g_map); return 0; }
    while (root[i] && i + 1 < MAX_PATH) { s->root[i] = root[i]; i++; }
    s->root[i] = 0;
    LeaveCriticalSection(&g_map);
    if (!TlsSetValue(g_tls, s)) return 0;
    EnterCriticalSection(&s->cs);
    load_skills(s);
    LeaveCriticalSection(&s->cs);
    return 1;
}
u32 gv3_acquire_bound(void) {
    AcqSess *c = acq_cur();
    return c && c->root[0] ? 1 : 0;
}
int gv3_acquire_mode(const char *name) {
    AcqSess *c = acq_cur(); int ok;
    if (!c) return 0;
    EnterCriticalSection(&c->cs);
    if (!name || !name[0] || ieq(name, "off") || ieq(name, "0")) c->mode = 0;
    else if (ieq(name, "1111x") || ieq(name, "on") || ieq(name, "acquire")) c->mode = 1;
    else { LeaveCriticalSection(&c->cs); return 0; }
    ok = save_skills(c);
    LeaveCriticalSection(&c->cs);
    return ok;
}
u32 gv3_acquire_mode_on(void) {
    AcqSess *c = acq_cur(); u32 m;
    if (!c) return 0;
    EnterCriticalSection(&c->cs);
    m = c->mode;
    LeaveCriticalSection(&c->cs);
    return m;
}
const char *gv3_acquire_mode_name(void) {
    return gv3_acquire_mode_on() ? "1111X" : "OFF";
}

#define ACQ_IVARS 8
typedef struct { char name[ACQ_IVARS][ACQ_VAR]; i64 val[ACQ_IVARS]; u8 has[ACQ_IVARS]; u32 n; } IBind;
typedef struct { const char *p; IBind *b; int err; } IEv;

static int ibind_find(IBind *b, const char *name, i64 *out, int create) {
    u32 i;
    if (!b || !name || !name[0]) return 0;
    for (i = 0; i < b->n; i++) if (ieq(b->name[i], name)) {
        if (out) *out = b->val[i];
        return b->has[i] || create;
    }
    if (!create || b->n >= ACQ_IVARS) return 0;
    copy(b->name[b->n], ACQ_VAR, name);
    b->val[b->n] = 0; b->has[b->n] = 0; b->n++;
    return 1;
}
static int ibind_set(IBind *b, const char *name, i64 v) {
    u32 i;
    if (!ibind_find(b, name, 0, 1)) return 0;
    for (i = 0; i < b->n; i++) if (ieq(b->name[i], name)) { b->val[i] = v; b->has[i] = 1; return 1; }
    return 0;
}
static int parse_i64_tok(const char *s, i64 *out) {
    int neg = 0; u64 v = 0, lim, d;
    if (!s || !out) return 0;
    while (*s == ' ') s++;
    if (*s == '-') { neg = 1; s++; }
    if (*s < '0' || *s > '9') return 0;
    lim = neg ? 0x8000000000000000ull : 0x7FFFFFFFFFFFFFFFull;
    while (*s >= '0' && *s <= '9') {
        d = (u64)(*s - '0');
        if (d > lim || v > (lim - d) / 10ull) return 0;
        v = v * 10ull + d; s++;
    }
    if (*s && *s != ' ' && *s != '|' && *s != ';' && *s != '\n') return 0;
    if (neg) *out = (v == 0x8000000000000000ull) ? (i64)0x8000000000000000ull : -(i64)v;
    else *out = (i64)v;
    return 1;
}
static void iskip(IEv *e) { while (*e->p == ' ' || *e->p == '\t') e->p++; }
static i64 iparse_expr(IEv *e);
static int iadd(i64 a, i64 b, i64 *r) {
    if (b > 0 && a > 0x7FFFFFFFFFFFFFFFll - b) return 0;
    if (b < 0 && a < (-0x7FFFFFFFFFFFFFFFll - 1) - b) return 0;
    *r = a + b; return 1;
}
static int isub(i64 a, i64 b, i64 *r) {
    if (b > 0 && a < (-0x7FFFFFFFFFFFFFFFll - 1) + b) return 0;
    if (b < 0 && a > 0x7FFFFFFFFFFFFFFFll + b) return 0;
    *r = a - b; return 1;
}
static int imul(i64 a, i64 b, i64 *r) {
    u64 ua, ub, lim, p; int neg;
    if (!a || !b) { *r = 0; return 1; }
    neg = (a < 0) != (b < 0);
    ua = a < 0 ? (u64)(-(a + 1)) + 1 : (u64)a;
    ub = b < 0 ? (u64)(-(b + 1)) + 1 : (u64)b;
    lim = neg ? 0x8000000000000000ull : 0x7FFFFFFFFFFFFFFFull;
    if (ua > lim / ub) return 0;
    p = ua * ub;
    if (!neg) *r = (i64)p;
    else if (p == 0x8000000000000000ull) *r = (i64)0x8000000000000000ull;
    else *r = -(i64)p;
    return 1;
}
static i64 iparse_atom(IEv *e) {
    i64 v = 0;
    iskip(e);
    if (*e->p == '(') {
        e->p++; v = iparse_expr(e); iskip(e);
        if (*e->p == ')') e->p++; else e->err = 1;
        return v;
    }
    if (*e->p >= '0' && *e->p <= '9') {
        char num[24]; u32 n = 0;
        while (*e->p >= '0' && *e->p <= '9' && n + 1 < sizeof num) num[n++] = *e->p++;
        num[n] = 0;
        if (!parse_i64_tok(num, &v)) e->err = 1;
        return v;
    }
    if ((*e->p >= 'A' && *e->p <= 'Z') || (*e->p >= 'a' && *e->p <= 'z')) {
        char name[ACQ_VAR]; u32 n = 0;
        while (((*e->p >= 'A' && *e->p <= 'Z') || (*e->p >= 'a' && *e->p <= 'z') || (*e->p >= '0' && *e->p <= '9')) && n + 1 < ACQ_VAR)
            name[n++] = lowc(*e->p++);
        name[n] = 0;
        if (!ibind_find(e->b, name, &v, 0)) { e->err = 1; return 0; }
        return v;
    }
    e->err = 1; return 0;
}
static i64 iparse_unary(IEv *e) {
    iskip(e);
    if (*e->p == '+') { e->p++; return iparse_unary(e); }
    if (*e->p == '-') {
        i64 v, r;
        e->p++;
        v = iparse_unary(e);
        if (!isub(0, v, &r)) { e->err = 1; return 0; }
        return r;
    }
    return iparse_atom(e);
}
static i64 iparse_term(IEv *e) {
    i64 v = iparse_unary(e), r;
    for (;;) {
        iskip(e);
        if (*e->p == '*') { e->p++; if (!imul(v, iparse_unary(e), &v)) e->err = 1; }
        else if (*e->p == '/') {
            e->p++; r = iparse_unary(e);
            if (!r || (v == (i64)0x8000000000000000ull && r == -1) || v % r) e->err = 1;
            else v = v / r;
        } else if (*e->p == '%') {
            e->p++; r = iparse_unary(e);
            if (!r || (v == (i64)0x8000000000000000ull && r == -1)) e->err = 1;
            else v = v % r;
        } else break;
    }
    return v;
}
static i64 iparse_expr(IEv *e) {
    i64 v = iparse_term(e), r;
    for (;;) {
        iskip(e);
        if (*e->p == '+') { e->p++; if (!iadd(v, iparse_term(e), &r)) e->err = 1; else v = r; }
        else if (*e->p == '-') { e->p++; if (!isub(v, iparse_term(e), &r)) e->err = 1; else v = r; }
        else break;
    }
    return v;
}
static int eval_integer_formula(const char *formula, IBind *b, i64 *out) {
    IEv e; i64 v;
    if (!formula || !b || !out) return 0;
    gv_zero(&e, sizeof e);
    e.p = formula; e.b = b;
    v = iparse_expr(&e); iskip(&e);
    if (e.err || *e.p) return 0;
    *out = v; return 1;
}
static int integer_formula_ok(const char *f) {
    u32 i;
    if (!f || !f[0]) return 0;
    for (i = 0; f[i]; i++) {
        char c = f[i];
        if (!((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '*' || c == '/' || c == '%' ||
              c == '(' || c == ')' || c == ' ' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')))
            return 0;
    }
    return 1;
}
static int collect_formula_vars(const char *f, IBind *b) {
    const char *p = f;
    gv_zero(b, sizeof *b);
    while (*p) {
        if ((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z')) {
            char name[ACQ_VAR]; u32 n = 0;
            while (((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9')) && n + 1 < ACQ_VAR)
                name[n++] = lowc(*p++);
            name[n] = 0;
            if (!ibind_find(b, name, 0, 1)) return 0;
        } else p++;
    }
    return b->n != 0;
}
static int bind_integer_question(const AcqSkill *s, const char *q, IBind *b) {
    const char *p = q; u32 i, bound = 0;
    if (!collect_formula_vars(s->formula, b)) return 0;
    while (*p) {
        while (*p && !((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z'))) p++;
        if (!*p) break;
        {
            char name[ACQ_VAR]; u32 n = 0; i64 v; const char *r;
            while (((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9')) && n + 1 < ACQ_VAR)
                name[n++] = lowc(*p++);
            name[n] = 0;
            r = p;
            while (*r == ' ' || *r == '=' || *r == ':') r++;
            if (parse_i64_tok(r, &v) && ibind_set(b, name, v)) bound++;
        }
    }
    for (i = 0; i < b->n; i++) if (!b->has[i]) return 0;
    return bound != 0;
}

int gv3_acquire_learn_integer(const char *name, const char *formula, char *why, u32 wcap) {
    char n[ACQ_NAME], f[ACQ_FORM], outv[ACQ_VAR]; const char *p, *eq; int id, rc;
    AcqSkill *s; AcqSess *c; u64 t0 = gv3_telem_now_us();
    if (why && wcap) why[0] = 0;
    if (!name || !formula || !name[0] || !formula[0]) { copy(why, wcap, "acquire needs a skill name and formula"); return ACQ_INVALID; }
    c = acq_cur();
    if (!c) { copy(why, wcap, "acquire session is unavailable"); return ACQ_INVALID; }
    EnterCriticalSection(&c->cs);
    norm_name(n, sizeof n, name);
    p = formula; while (*p == ' ') p++;
    eq = p; while (*eq && *eq != '=') eq++;
    if (*eq == '=' && eq > p) {
        u32 k = 0; const char *q = p;
        while (q < eq && *q == ' ') q++;
        while (q < eq && k + 1 < ACQ_VAR) outv[k++] = lowc(*q++);
        outv[k] = 0; p = eq + 1;
    } else copy(outv, sizeof outv, "y");
    while (*p == ' ') p++;
    copy(f, sizeof f, p);
    if (!integer_formula_ok(f)) { copy(why, wcap, "the formula uses an unsupported symbol"); LeaveCriticalSection(&c->cs); return ACQ_INVALID; }
    id = find_skill(c, n);
    if (id >= 0 && c->sk[id].verified) {
        if (ieq(c->sk[id].formula, f) && ieq(c->sk[id].out, outv) && c->sk[id].integer) {
            c->acq_us += elapsed_us(t0); note_cost(c); LeaveCriticalSection(&c->cs); return ACQ_OK;
        }
        copy(why, wcap, "a verified skill cannot be overwritten without independent re-verification");
        LeaveCriticalSection(&c->cs); return ACQ_UNVERIFIED;
    }
    if (id < 0) {
        if (c->nsk == ACQ_MAX) { copy(why, wcap, "skill capacity exhausted"); LeaveCriticalSection(&c->cs); return ACQ_CAPACITY; }
        id = (int)c->nsk++;
    }
    s = &c->sk[id];
    gv_zero(s, sizeof *s);
    copy(s->name, ACQ_NAME, n); copy(s->out, ACQ_VAR, outv); copy(s->formula, ACQ_FORM, f);
    default_aliases(s);
    s->verified = 0; s->examples = 0; s->integer = 1;
    if (!save_skills(c)) { copy(why, wcap, "cannot persist acquired skill"); LeaveCriticalSection(&c->cs); return ACQ_INVALID; }
    c->acq_us += elapsed_us(t0); note_cost(c);
    rc = ACQ_OK;
    LeaveCriticalSection(&c->cs);
    return rc;
}

int gv3_acquire_learn(const char *name, const char *formula, char *why, u32 wcap) {
    char n[ACQ_NAME], f[ACQ_FORM], outv[ACQ_VAR]; const char *p, *eq; u32 i; int id;
    AcqSkill *s; AcqSess *c; u64 t0 = gv3_telem_now_us();
    if (why && wcap) why[0] = 0;
    if (!name || !formula || !name[0] || !formula[0]) { copy(why, wcap, "acquire needs a skill name and formula"); return ACQ_INVALID; }
    c = acq_cur();
    if (!c) { copy(why, wcap, "acquire session is unavailable"); return ACQ_INVALID; }
    EnterCriticalSection(&c->cs);
    norm_name(n, sizeof n, name);
    p = formula; while (*p == ' ') p++;
    eq = p; while (*eq && *eq != '=') eq++;
    if (*eq == '=' && eq > p) {
        u32 k = 0; const char *q = p;
        while (q < eq && *q == ' ') q++;
        while (q < eq && k + 1 < ACQ_VAR) outv[k++] = lowc(*q++);
        outv[k] = 0; p = eq + 1;
    } else copy(outv, sizeof outv, "a");
    while (*p == ' ') p++;
    copy(f, sizeof f, p);
    if (!f[0]) { copy(why, wcap, "the formula is empty"); LeaveCriticalSection(&c->cs); return ACQ_INVALID; }
    for (i = 0; f[i]; i++) {
        char ch = f[i];
        if (!((ch >= '0' && ch <= '9') || ch == '.' || ch == '+' || ch == '-' || ch == '*' || ch == '/' || ch == '^' ||
              ch == '(' || ch == ')' || ch == '%' || ch == ' ' || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z'))) {
            copy(why, wcap, "the formula uses an unsupported symbol"); LeaveCriticalSection(&c->cs); return ACQ_INVALID;
        }
    }
    id = find_skill(c, n);
    if (id >= 0 && c->sk[id].verified) {
        if (ieq(c->sk[id].formula, f) && ieq(c->sk[id].out, outv)) {
            c->acq_us += elapsed_us(t0);
            note_cost(c);
            LeaveCriticalSection(&c->cs);
            return ACQ_OK;
        }
        copy(why, wcap, "a verified skill cannot be overwritten without independent re-verification");
        LeaveCriticalSection(&c->cs);
        return ACQ_UNVERIFIED;
    }
    if (id < 0) {
        if (c->nsk == ACQ_MAX) { copy(why, wcap, "skill capacity exhausted"); LeaveCriticalSection(&c->cs); return ACQ_CAPACITY; }
        id = (int)c->nsk++;
    }
    s = &c->sk[id];
    gv_zero(s, sizeof *s);
    copy(s->name, ACQ_NAME, n); copy(s->out, ACQ_VAR, outv); copy(s->formula, ACQ_FORM, f);
    default_aliases(s);
    s->verified = 0; s->examples = 0;
    if (!save_skills(c)) { copy(why, wcap, "cannot persist acquired skill"); LeaveCriticalSection(&c->cs); return ACQ_INVALID; }
    c->acq_us += elapsed_us(t0);
    note_cost(c);
    LeaveCriticalSection(&c->cs);
    return ACQ_OK;
}

int gv3_acquire_verify(const char *name, const char *examples, char *why, u32 wcap) {
    int id; AcqSkill *s; const char *p; u32 ok = 0, seen = 0;
    AcqSess *c; u64 t0 = gv3_telem_now_us();
    if (why && wcap) why[0] = 0;
    c = acq_cur();
    if (!c) { copy(why, wcap, "acquire session is unavailable"); return ACQ_INVALID; }
    EnterCriticalSection(&c->cs);
    id = find_skill(c, name);
    if (id < 0) { copy(why, wcap, "that skill has not been acquired"); LeaveCriticalSection(&c->cs); return ACQ_GAP; }
    s = &c->sk[id];
    p = examples;
    if (s->integer) {
        while (p && *p) {
            IBind b; i64 got, expect; char chunk[160]; u32 n = 0; const char *q;
            while (*p == ' ' || *p == '|' || *p == ';' || *p == '\n') p++;
            if (!*p) break;
            while (*p && *p != '|' && *p != ';' && *p != '\n' && n + 1 < sizeof chunk) chunk[n++] = *p++;
            chunk[n] = 0; seen++;
            gv_zero(&b, sizeof b);
            q = chunk;
            while (*q) {
                char vn[ACQ_VAR]; u32 k = 0; i64 v;
                while (*q && !((*q >= 'A' && *q <= 'Z') || (*q >= 'a' && *q <= 'z'))) q++;
                if (!*q) break;
                while (((*q >= 'A' && *q <= 'Z') || (*q >= 'a' && *q <= 'z') || (*q >= '0' && *q <= '9')) && k + 1 < sizeof vn) vn[k++] = *q++;
                vn[k] = 0;
                while (*q && *q != '=' && *q != ':') q++;
                if (*q) q++;
                if (!parse_i64_tok(q, &v) || !ibind_set(&b, vn, v)) break;
                while (*q && *q != ' ') q++;
            }
            if (!ibind_find(&b, s->out, &expect, 0) || !eval_integer_formula(s->formula, &b, &got)) {
                copy(why, wcap, "an independent example could not be evaluated"); LeaveCriticalSection(&c->cs); return ACQ_INVALID;
            }
            if (got != expect) {
                copy(why, wcap, "the acquired formula disagrees with an independent example");
                s->verified = 0; save_skills(c);
                c->acq_us += elapsed_us(t0);
                note_cost(c);
                LeaveCriticalSection(&c->cs);
                return ACQ_UNVERIFIED;
            }
            ok++;
        }
        if (seen < 2) { copy(why, wcap, "verification needs at least two independent examples"); LeaveCriticalSection(&c->cs); return ACQ_INVALID; }
        s->verified = 1; s->examples = ok;
        if (!save_skills(c)) { copy(why, wcap, "cannot persist verification"); LeaveCriticalSection(&c->cs); return ACQ_INVALID; }
        c->acq_us += elapsed_us(t0);
        note_cost(c);
        LeaveCriticalSection(&c->cs);
        return ACQ_OK;
    }
    while (p && *p) {
        i64 var[26]; u8 has[26]; i64 got, expect; char chunk[160]; u32 n = 0;
        while (*p == ' ' || *p == '|' || *p == ';' || *p == '\n') p++;
        if (!*p) break;
        while (*p && *p != '|' && *p != ';' && *p != '\n' && n + 1 < sizeof chunk) chunk[n++] = *p++;
        chunk[n] = 0; seen++;
        gv_zero(var, sizeof var); gv_zero(has, sizeof has);
        {
            const char *q = chunk;
            while (*q) {
                char vn[8]; u32 k = 0; i64 v;
                while (*q && !((*q >= 'A' && *q <= 'Z') || (*q >= 'a' && *q <= 'z'))) q++;
                if (!*q) break;
                while (((*q >= 'A' && *q <= 'Z') || (*q >= 'a' && *q <= 'z')) && k + 1 < sizeof vn) vn[k++] = *q++;
                vn[k] = 0;
                while (*q && *q != '=' && *q != ':') q++;
                if (*q) q++;
                if (!parse_scaled(q, &v)) break;
                if (vn[0] && !vn[1]) { var[lowc(vn[0]) - 'a'] = v; has[lowc(vn[0]) - 'a'] = 1; }
                while (*q && *q != ' ') q++;
            }
        }
        if (!has[s->out[0] - 'a'] || !eval_formula(s->formula, var, has, &got)) {
            copy(why, wcap, "an independent example could not be evaluated"); LeaveCriticalSection(&c->cs); return ACQ_INVALID;
        }
        expect = var[s->out[0] - 'a'];
        if (got != expect && (got > expect ? got - expect : expect - got) > 2) {
            copy(why, wcap, "the acquired formula disagrees with an independent example");
            s->verified = 0; save_skills(c);
            c->acq_us += elapsed_us(t0);
            note_cost(c);
            LeaveCriticalSection(&c->cs);
            return ACQ_UNVERIFIED;
        }
        ok++;
    }
    if (seen < 2) { copy(why, wcap, "verification needs at least two independent examples"); LeaveCriticalSection(&c->cs); return ACQ_INVALID; }
    s->verified = 1; s->examples = ok;
    if (!save_skills(c)) { copy(why, wcap, "cannot persist verification"); LeaveCriticalSection(&c->cs); return ACQ_INVALID; }
    c->acq_us += elapsed_us(t0);
    note_cost(c);
    LeaveCriticalSection(&c->cs);
    return ACQ_OK;
}

int gv3_acquire_ask(const char *question, char *answer, u32 acap, char *trace, u32 tcap) {
    int id; AcqSkill *s; i64 var[26], got; u8 has[26]; u32 n = 0;
    AcqSess *c; u64 t0 = gv3_telem_now_us();
    if (answer && acap) answer[0] = 0;
    if (trace && tcap) trace[0] = 0;
    if (!question) return ACQ_INVALID;
    c = acq_cur();
    if (!c) return ACQ_INVALID;
    EnterCriticalSection(&c->cs);
    if (c->root[0] && !c->nsk)
        load_skills(c);
    id = find_in_question(c, question);
    if (id < 0) { LeaveCriticalSection(&c->cs); return ACQ_GAP; }
    s = &c->sk[id];
    if (!s->verified) { LeaveCriticalSection(&c->cs); return ACQ_UNVERIFIED; }
    if (s->integer) {
        IBind b;
        if (!bind_integer_question(s, question, &b)) { LeaveCriticalSection(&c->cs); return ACQ_GAP; }
        if (!eval_integer_formula(s->formula, &b, &got)) { LeaveCriticalSection(&c->cs); return ACQ_INVALID; }
        puti(answer, acap, &n, got);
        n = 0;
        put(trace, tcap, &n, "skill "); put(trace, tcap, &n, s->name); put(trace, tcap, &n, "\n");
        put(trace, tcap, &n, "formula "); put(trace, tcap, &n, s->out); put(trace, tcap, &n, "="); put(trace, tcap, &n, s->formula); put(trace, tcap, &n, "\n");
        put(trace, tcap, &n, "verified 1\nexamples "); puti(trace, tcap, &n, s->examples); put(trace, tcap, &n, "\ninteger 1\n");
        c->reuse_us += elapsed_us(t0);
        note_cost(c);
        LeaveCriticalSection(&c->cs);
        return ACQ_OK;
    }
    if (!bind_question(s, question, var, has)) { LeaveCriticalSection(&c->cs); return ACQ_GAP; }
    if (!eval_formula(s->formula, var, has, &got)) { LeaveCriticalSection(&c->cs); return ACQ_INVALID; }
    fmt_scaled(got, answer, acap);
    put(trace, tcap, &n, "skill "); put(trace, tcap, &n, s->name); put(trace, tcap, &n, "\n");
    put(trace, tcap, &n, "formula "); put(trace, tcap, &n, s->out); put(trace, tcap, &n, "="); put(trace, tcap, &n, s->formula); put(trace, tcap, &n, "\n");
    put(trace, tcap, &n, "verified 1\nexamples "); puti(trace, tcap, &n, s->examples); put(trace, tcap, &n, "\n");
    c->reuse_us += elapsed_us(t0);
    note_cost(c);
    LeaveCriticalSection(&c->cs);
    return ACQ_OK;
}

int gv3_acquire_gap(const char *question, char *gap, u32 cap) {
    int id; u32 n = 0; AcqSess *c;
    if (!gap || cap < 16) return ACQ_INVALID;
    gap[0] = 0;
    c = acq_cur();
    if (!c) return ACQ_INVALID;
    EnterCriticalSection(&c->cs);
    id = find_in_question(c, question);
    if (id >= 0 && c->sk[id].verified) { LeaveCriticalSection(&c->cs); return ACQ_OK; }
    if (id >= 0) { put(gap, cap, &n, "unverified_skill "); put(gap, cap, &n, c->sk[id].name); LeaveCriticalSection(&c->cs); return ACQ_UNVERIFIED; }
    if (contains_norm(question, "compound-interest") || contains_norm(question, "compound interest")) {
        put(gap, cap, &n, "missing_procedure compound-interest");
        LeaveCriticalSection(&c->cs);
        return ACQ_GAP;
    }
    put(gap, cap, &n, "missing_procedure unknown");
    LeaveCriticalSection(&c->cs);
    return ACQ_GAP;
}

u32 gv3_acquire_count(void) {
    AcqSess *c = acq_cur(); u32 n;
    if (!c) return 0;
    EnterCriticalSection(&c->cs);
    n = c->nsk;
    LeaveCriticalSection(&c->cs);
    return n;
}
u32 gv3_acquire_verified(void) {
    AcqSess *c = acq_cur(); u32 i, n = 0;
    if (!c) return 0;
    EnterCriticalSection(&c->cs);
    for (i = 0; i < c->nsk; i++) if (c->sk[i].verified) n++;
    LeaveCriticalSection(&c->cs);
    return n;
}
u32 gv3_acquire_skill_verified(const char *name) {
    AcqSess *c = acq_cur(); int id; u32 v;
    if (!c) return 0;
    EnterCriticalSection(&c->cs);
    id = find_skill(c, name);
    v = (id >= 0 && c->sk[id].verified) ? 1 : 0;
    LeaveCriticalSection(&c->cs);
    return v;
}
u64 gv3_acquire_last_acq_us(void) {
    AcqSess *c = acq_cur(); u64 v;
    if (!c) return 0;
    EnterCriticalSection(&c->cs);
    v = c->acq_us;
    LeaveCriticalSection(&c->cs);
    return v;
}
u64 gv3_acquire_last_reuse_us(void) {
    AcqSess *c = acq_cur(); u64 v;
    if (!c) return 0;
    EnterCriticalSection(&c->cs);
    v = c->reuse_us;
    LeaveCriticalSection(&c->cs);
    return v;
}
u32 gv3_acquire_list(char *out, u32 cap) {
    u32 n = 0, i; AcqSess *c = acq_cur();
    if (!out || cap < 8) return 0;
    out[0] = 0;
    if (!c) return 0;
    EnterCriticalSection(&c->cs);
    for (i = 0; i < c->nsk; i++) {
        put(out, cap, &n, "skill "); put(out, cap, &n, c->sk[i].name);
        put(out, cap, &n, " formula "); put(out, cap, &n, c->sk[i].formula);
        put(out, cap, &n, c->sk[i].verified ? " verified\n" : " unverified\n");
    }
    LeaveCriticalSection(&c->cs);
    return n;
}
u64 gv3_acquire_bytes(void) {
    AcqSess *c = acq_cur();
    if (!c) return 0;
    EnterCriticalSection(&c->cs);
    skill_path(c);
    {
        HANDLE h = CreateFileW(c->path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
        LARGE_INTEGER sz; u64 n = 0;
        if (h == INVALID_HANDLE_VALUE) { LeaveCriticalSection(&c->cs); return 0; }
        if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0) n = (u64)sz.QuadPart;
        CloseHandle(h);
        LeaveCriticalSection(&c->cs);
        return n;
    }
}
