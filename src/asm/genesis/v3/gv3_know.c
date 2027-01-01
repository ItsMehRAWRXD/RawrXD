/* Product functional knowledge for educational sentences beyond conversions. */
#include "gv3_know.h"
#include "gv3_ctrl.h"
#include "gv3_reverse.h"
#include "gv3_skill_memory.h"

#define K_MAX 64
#define K_WORD 48
#define K_TEXT 96
#define K_TOK 32
#define K_ANS 192
#define K_DEPTH 8

enum { REL_ISA = 1, REL_IMP = 2, REL_BEF = 3 };

typedef struct { u32 kind; char a[K_WORD]; char b[K_WORD]; } RelRec;
typedef struct { char cond[K_TEXT]; char cons[K_TEXT]; } RuleRec;
typedef struct { char name[K_WORD]; i64 mul; i64 add; } ProcRec;
typedef struct { char ev[K_WORD]; i64 n; char unit[K_WORD]; } DurRec;

static RelRec g_rel[K_MAX];
static RuleRec g_rule[K_MAX];
static ProcRec g_proc[K_MAX];
static DurRec g_dur[K_MAX];
static char g_sq[K_MAX][K_WORD];
static u32 g_nrel, g_nrule, g_nproc, g_ndur, g_nsq;
static wchar_t g_mind_know[MAX_PATH];

static u32 slen(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static char lowc(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c + 32);
    return c;
}

static int ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (lowc(*a) != lowc(*b)) return 0;
        a++; b++;
    }
    return *a == 0 && *b == 0;
}

static void i64_dec(i64 v, char *out, u32 cap);

static void scpy(char *d, u32 cap, const char *s) {
    u32 n = 0;
    if (!d || cap == 0) return;
    if (!s) { d[0] = 0; return; }
    while (s[n] && n + 1 < cap) { d[n] = s[n]; n++; }
    d[n] = 0;
}

static void slower(char *d, u32 cap, const char *s) {
    u32 n = 0;
    if (!d || cap == 0) return;
    if (!s) { d[0] = 0; return; }
    while (s[n] && n + 1 < cap) { d[n] = lowc(s[n]); n++; }
    d[n] = 0;
}

static int is_alnum(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

static int parse_i64(const char *s, i64 *out) {
    u64 v = 0;
    int any = 0, neg = 0;
    if (!s || !out || !s[0]) return 0;
    if (*s == '-') { neg = 1; s++; }
    while (*s) {
        if (*s < '0' || *s > '9') return 0;
        if (v > 922337203685477580ull) return 0;
        v = v * 10ull + (u64)(*s - '0');
        any = 1;
        s++;
    }
    if (!any) return 0;
    *out = neg ? -(i64)v : (i64)v;
    return 1;
}

static int tokenize(const char *s, char tok[][K_WORD], int max) {
    int n = 0;
    if (!s) return 0;
    while (*s && n < max) {
        u32 k = 0;
        while (*s && !is_alnum(*s) && *s != '+' && *s != '-' && *s != '*' && *s != '/' &&
               *s != '(' && *s != ')') s++;
        if (!*s) break;
        if (*s == '+' || *s == '-' || *s == '*' || *s == '/' || *s == '(' || *s == ')') {
            tok[n][0] = *s++;
            tok[n][1] = 0;
            n++;
            continue;
        }
        while (*s && is_alnum(*s) && k + 1 < K_WORD) tok[n][k++] = lowc(*s++);
        tok[n][k] = 0;
        while (*s && is_alnum(*s)) s++;
        if (tok[n][0]) n++;
    }
    return n;
}

static void join_tok(char tok[][K_WORD], int a, int b, char *out, u32 cap) {
    u32 n = 0;
    int i;
    out[0] = 0;
    for (i = a; i < b; i++) {
        u32 k = 0;
        if (i > a && n + 1 < cap) out[n++] = ' ';
        while (tok[i][k] && n + 1 < cap) out[n++] = tok[i][k++];
    }
    out[n] = 0;
}

static int skip_art(char tok[][K_WORD], int i, int n) {
    while (i < n && (ieq(tok[i], "a") || ieq(tok[i], "an") || ieq(tok[i], "the"))) i++;
    return i;
}

static int add_rel(u32 kind, const char *a, const char *b) {
    u32 i;
    char na[K_WORD], nb[K_WORD];
    slower(na, K_WORD, a);
    slower(nb, K_WORD, b);
    if (!na[0] || !nb[0] || ieq(na, nb)) return 0;
    for (i = 0; i < g_nrel; i++) {
        if (g_rel[i].kind == kind && ieq(g_rel[i].a, na) && ieq(g_rel[i].b, nb)) return 1;
    }
    if (g_nrel >= K_MAX) return 0;
    g_rel[g_nrel].kind = kind;
    scpy(g_rel[g_nrel].a, K_WORD, na);
    scpy(g_rel[g_nrel].b, K_WORD, nb);
    g_nrel++;
    return 1;
}

static int add_rule(const char *cond, const char *cons) {
    u32 i;
    char nc[K_TEXT], ns[K_TEXT];
    slower(nc, K_TEXT, cond);
    slower(ns, K_TEXT, cons);
    if (!nc[0] || !ns[0]) return 0;
    for (i = 0; i < g_nrule; i++) {
        if (ieq(g_rule[i].cond, nc) && ieq(g_rule[i].cons, ns)) return 1;
        if (ieq(g_rule[i].cond, nc) && !ieq(g_rule[i].cons, ns)) {
            /* conflicting consequents for the same condition */
            scpy(g_rule[i].cons, K_TEXT, "");
            return 1;
        }
    }
    if (g_nrule >= K_MAX) return 0;
    scpy(g_rule[g_nrule].cond, K_TEXT, nc);
    scpy(g_rule[g_nrule].cons, K_TEXT, ns);
    g_nrule++;
    return 1;
}

static int add_proc(const char *name, i64 mul, i64 add) {
    u32 i;
    char nn[K_WORD];
    slower(nn, K_WORD, name);
    if (!nn[0]) return 0;
    for (i = 0; i < g_nproc; i++) {
        if (ieq(g_proc[i].name, nn)) {
            if (g_proc[i].mul != mul || g_proc[i].add != add) {
                g_proc[i].mul = 0;
                g_proc[i].add = 0;
            }
            return 1;
        }
    }
    if (g_nproc >= K_MAX) return 0;
    scpy(g_proc[g_nproc].name, K_WORD, nn);
    g_proc[g_nproc].mul = mul;
    g_proc[g_nproc].add = add;
    g_nproc++;
    {
        char spec[64], why[96], ms[24], as[24];
        u32 n = 0;
        i64_dec(mul, ms, sizeof ms);
        i64_dec(add, as, sizeof as);
        spec[0] = 0;
        while ("mul "[n]) { spec[n] = "mul "[n]; n++; }
        {
            u32 i = 0;
            while (ms[i] && n + 1 < sizeof spec) spec[n++] = ms[i++];
        }
        if (n + 5 < sizeof spec) { spec[n++] = ' '; spec[n++] = 'a'; spec[n++] = 'd'; spec[n++] = 'd'; spec[n++] = ' '; }
        {
            u32 i = 0;
            while (as[i] && n + 1 < sizeof spec) spec[n++] = as[i++];
        }
        spec[n] = 0;
        gv3_skill_memory_retain_verified(GV3_SKILL_MECHANISM, nn, spec, "know-proc", 1, why, sizeof why);
    }
    return 1;
}

static int add_square(const char *name) {
    u32 i;
    char nn[K_WORD], why[96];
    slower(nn, K_WORD, name);
    if (!nn[0]) return 0;
    for (i = 0; i < g_nsq; i++) if (ieq(g_sq[i], nn)) {
        gv3_skill_memory_retain_verified(GV3_SKILL_MECHANISM, nn, "square", "know-square", 1, why, sizeof why);
        return 1;
    }
    if (g_nsq >= K_MAX) return 0;
    scpy(g_sq[g_nsq], K_WORD, nn);
    g_nsq++;
    gv3_skill_memory_retain_verified(GV3_SKILL_MECHANISM, nn, "square", "know-square", 1, why, sizeof why);
    return 1;
}

static int add_dur(const char *ev, i64 n, const char *unit) {
    u32 i;
    char ne[K_WORD], nu[K_WORD];
    slower(ne, K_WORD, ev);
    slower(nu, K_WORD, unit);
    if (!ne[0] || n <= 0 || !nu[0]) return 0;
    for (i = 0; i < g_ndur; i++) {
        if (ieq(g_dur[i].ev, ne)) {
            if (g_dur[i].n != n || !ieq(g_dur[i].unit, nu)) g_dur[i].n = 0;
            return 1;
        }
    }
    if (g_ndur >= K_MAX) return 0;
    scpy(g_dur[g_ndur].ev, K_WORD, ne);
    g_dur[g_ndur].n = n;
    scpy(g_dur[g_ndur].unit, K_WORD, nu);
    g_ndur++;
    return 1;
}

static int reach(u32 kind, const char *src, const char *dst) {
    char q[K_MAX][K_WORD];
    u32 n = 0, head = 0, i, r;
    char ns[K_WORD], nd[K_WORD];
    slower(ns, K_WORD, src);
    slower(nd, K_WORD, dst);
    if (ieq(ns, nd)) return 1;
    scpy(q[0], K_WORD, ns);
    n = 1;
    while (head < n) {
        for (r = 0; r < g_nrel; r++) {
            if (g_rel[r].kind != kind) continue;
            if (!ieq(g_rel[r].a, q[head])) continue;
            if (ieq(g_rel[r].b, nd)) return 1;
            for (i = 0; i < n; i++) if (ieq(q[i], g_rel[r].b)) break;
            if (i < n) continue;
            if (n >= K_MAX) return 0;
            scpy(q[n], K_WORD, g_rel[r].b);
            n++;
        }
        head++;
    }
    return 0;
}

int gv3_know_learn_sentence(const char *sent) {
    char tok[K_TOK][K_WORD];
    int n, i, then = -1, is = -1;
    i64 q = 0;
    n = tokenize(sent, tok, K_TOK);
    if (n < 3) return 0;

    if (ieq(tok[0], "if") || ieq(tok[0], "when")) {
        for (i = 1; i < n; i++) if (ieq(tok[i], "then")) { then = i; break; }
        if (then > 1 && then + 1 < n) {
            char cond[K_TEXT], cons[K_TEXT];
            join_tok(tok, 1, then, cond, K_TEXT);
            join_tok(tok, then + 1, n, cons, K_TEXT);
            return add_rule(cond, cons);
        }
    }

    if (ieq(tok[0], "to") && n >= 5) {
        /* To double a number multiply it by 2. */
        int by = -1;
        for (i = 2; i < n; i++) if (ieq(tok[i], "by")) { by = i; break; }
        if (by > 0 && by + 1 < n && parse_i64(tok[by + 1], &q)) {
            if (ieq(tok[by - 1], "multiply") || (by >= 2 && ieq(tok[by - 2], "multiply")))
                return add_proc(tok[1], q, 0);
            if (ieq(tok[by - 1], "add") || (by >= 2 && ieq(tok[by - 2], "add")))
                return add_proc(tok[1], 1, q);
        }
        for (i = 2; i < n; i++) {
            if (ieq(tok[i], "square"))
                return add_square(tok[1]);
        }
    }

    for (i = 0; i < n; i++) if (ieq(tok[i], "is") || ieq(tok[i], "are")) { is = i; break; }
    if (is > 0 && is + 1 < n) {
        int j = skip_art(tok, is + 1, n);
        if (j < n) return add_rel(REL_ISA, tok[is - 1], tok[j]);
    }

    for (i = 1; i + 1 < n; i++) {
        if (ieq(tok[i], "implies") || ieq(tok[i], "imply"))
            return add_rel(REL_IMP, tok[i - 1], tok[i + 1]);
    }

    for (i = 0; i + 1 < n; i++) {
        if (ieq(tok[i], "before") && i > 0) return add_rel(REL_BEF, tok[i - 1], tok[i + 1]);
        if (ieq(tok[i], "after") && i > 0) return add_rel(REL_BEF, tok[i + 1], tok[i - 1]);
    }

    for (i = 0; i + 2 < n; i++) {
        if (ieq(tok[i], "lasts") && parse_i64(tok[i + 1], &q) && i > 0)
            return add_dur(tok[i - 1], q, tok[i + 2]);
    }
    return 0;
}

u32 gv3_know_learn_text(const char *text) {
    const char *p = text;
    u32 wrote = 0;
    if (!text) return 0;
    while (*p) {
        char sent[512];
        u32 n = 0;
        while (*p && (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t')) p++;
        if (!*p) break;
        while (*p && *p != '.' && *p != '\n' && *p != '?' && *p != '!' && n + 1 < sizeof sent)
            sent[n++] = *p++;
        sent[n] = 0;
        if (*p) p++;
        if (gv3_know_learn_sentence(sent)) wrote++;
    }
    return wrote;
}

static const char *g_ep;
static int g_eok;

static void espace(void) {
    while (*g_ep == ' ' || *g_ep == '\t') g_ep++;
}

static i64 eparse_expr(void);

#define K_IMAX 9223372036854775807LL
#define K_IMIN (-K_IMAX - 1)

static int k_add(i64 a, i64 b, i64 *out) {
    if ((b > 0 && a > K_IMAX - b) || (b < 0 && a < K_IMIN - b)) return 0;
    *out = a + b;
    return 1;
}
static int k_sub(i64 a, i64 b, i64 *out) {
    if ((b < 0 && a > K_IMAX + b) || (b > 0 && a < K_IMIN + b)) return 0;
    *out = a - b;
    return 1;
}
static int k_mul(i64 a, i64 b, i64 *out) {
    u64 ua = a < 0 ? 0 - (u64)a : (u64)a, ub = b < 0 ? 0 - (u64)b : (u64)b;
    int neg = (a < 0) != (b < 0);
    u64 lim = neg ? (u64)K_IMAX + 1ull : (u64)K_IMAX;
    if (ub && ua > lim / ub) return 0;
    *out = (i64)(neg ? 0 - ua * ub : ua * ub);
    return 1;
}
static int k_div(i64 a, i64 b, i64 *out) {
    if (!b) return 0;
    if (a == K_IMIN && b == -1) return 0;
    *out = a / b;
    return 1;
}
static int k_neg(i64 v, i64 *out) {
    if (v == K_IMIN) return 0;
    *out = -v;
    return 1;
}

static i64 eparse_factor(void) {
    u64 u = 0;
    i64 v = 0;
    int neg = 0, digits = 0;
    espace();
    if (*g_ep == '+') g_ep++;
    else if (*g_ep == '-') { neg = 1; g_ep++; }
    espace();
    if (*g_ep == '(') {
        g_ep++;
        v = eparse_expr();
        espace();
        if (*g_ep == ')') g_ep++;
        else g_eok = 0;
        if (neg && !k_neg(v, &v)) { g_eok = 0; return 0; }
        return v;
    }
    if (*g_ep < '0' || *g_ep > '9') { g_eok = 0; return 0; }
    while (*g_ep >= '0' && *g_ep <= '9') {
        u32 d = (u32)(*g_ep - '0');
        if (u > 1844674407370955161ull || (u == 1844674407370955161ull && d > 5)) { g_eok = 0; return 0; }
        u = u * 10ull + d;
        digits = 1;
        g_ep++;
    }
    if (!digits) { g_eok = 0; return 0; }
    if (neg && u == 9223372036854775808ull) return K_IMIN;
    if (u > (u64)K_IMAX) { g_eok = 0; return 0; }
    v = (i64)u;
    if (neg && !k_neg(v, &v)) { g_eok = 0; return 0; }
    return v;
}

static i64 eparse_term(void) {
    i64 v = eparse_factor();
    for (;;) {
        i64 r, n;
        espace();
        if (*g_ep == '*') {
            g_ep++; r = eparse_factor();
            if (!g_eok || !k_mul(v, r, &n)) { g_eok = 0; return 0; }
            v = n;
        } else if (*g_ep == '/') {
            g_ep++;
            r = eparse_factor();
            if (!g_eok || !k_div(v, r, &n)) { g_eok = 0; return 0; }
            v = n;
        } else break;
    }
    return v;
}

static i64 eparse_expr(void) {
    i64 v = eparse_term();
    for (;;) {
        i64 r, n;
        espace();
        if (*g_ep == '+') {
            g_ep++; r = eparse_term();
            if (!g_eok || !k_add(v, r, &n)) { g_eok = 0; return 0; }
            v = n;
        } else if (*g_ep == '-') {
            g_ep++; r = eparse_term();
            if (!g_eok || !k_sub(v, r, &n)) { g_eok = 0; return 0; }
            v = n;
        } else break;
    }
    return v;
}

static int math_inverse_ok(const char *expr, i64 v) {
    char buf[128];
    u32 n = 0, w = 0, op = 0;
    i64 a = 0, b = 0, chk = 0;
    int sa = 1, sb = 1, seen = 0;
    const char *p;
    if (!expr) return 0;
    while (expr[n] && w + 1 < sizeof buf) {
        if (expr[n] != ' ' && expr[n] != '\t') buf[w++] = expr[n];
        n++;
    }
    buf[w] = 0;
    p = buf;
    if (*p == '-') { sa = -1; p++; }
    if (*p < '0' || *p > '9') return 1;
    while (*p >= '0' && *p <= '9') { a = a * 10 + (*p - '0'); p++; seen = 1; }
    if (!seen || !*p) return 1;
    if (*p != '+' && *p != '-' && *p != '*' && *p != '/') return 1;
    op = (u32)*p++;
    if (*p == '-') { sb = -1; p++; }
    if (*p < '0' || *p > '9') return 1;
    while (*p >= '0' && *p <= '9') { b = b * 10 + (*p - '0'); p++; }
    if (*p) return 1;
    a *= sa; b *= sb;
    if (op == '+') return k_sub(v, a, &chk) && chk == b && k_sub(v, b, &chk) && chk == a;
    if (op == '-') return k_add(v, b, &chk) && chk == a && k_sub(a, v, &chk) && chk == b;
    if (op == '*') {
        if (a && (v % a)) return 0;
        if (b && (v % b)) return 0;
        if (a && !k_div(v, a, &chk)) return 0;
        if (a && chk != b) return 0;
        if (b && !k_div(v, b, &chk)) return 0;
        if (b && chk != a) return 0;
        return 1;
    }
    if (op == '/') {
        if (!b) return 0;
        return k_mul(v, b, &chk) && chk == a;
    }
    return 1;
}

static int looks_math(const char *q) {
    const char *p = q;
    int digits = 0, ops = 0;
    if (!q) return 0;
    while (*p) {
        if (*p >= '0' && *p <= '9') digits = 1;
        if (*p == '+' || *p == '*' || *p == '/' || *p == '(') ops = 1;
        if (*p == '-' && p > q && p[-1] != ' ') ops = 1;
        p++;
    }
    return digits && ops;
}

static int extract_expr(const char *q, char *out, u32 cap) {
    const char *p = q;
    u32 n = 0;
    if (!q || !out) return 0;
    while (*p) {
        if ((p[0] == 'i' || p[0] == 'I') && (p[1] == 's' || p[1] == 'S') &&
            (p == q || p[-1] == ' ')) {
            p += 2;
            break;
        }
        p++;
    }
    if (!*p) p = q;
    while (*p == ' ' || *p == '?') p++;
    while (*p && n + 1 < cap) {
        char c = *p++;
        if ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '*' || c == '/' ||
            c == '(' || c == ')' || c == ' ')
            out[n++] = c;
        else if (c == '?' || c == '.') break;
        else if (n) break;
    }
    out[n] = 0;
    return n > 0;
}

static void i64_dec(i64 v, char *out, u32 cap) {
    char t[24];
    int i = 24;
    u32 n = 0;
    u64 x;
    int neg = 0;
    if (!out || cap < 2) return;
    if (v < 0) { neg = 1; x = (u64)(-v); }
    else x = (u64)v;
    if (!x) { out[0] = '0'; out[1] = 0; return; }
    while (x && i) { t[--i] = (char)('0' + (x % 10)); x /= 10; }
    if (neg && n + 1 < cap) out[n++] = '-';
    while (i < 24 && n + 1 < cap) out[n++] = t[i++];
    out[n] = 0;
}

static void append(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s && *n + 1 < cap) out[(*n)++] = *s++;
    if (out && cap) out[*n] = 0;
}

static int find_rule(const char *cond, const char **cons) {
    u32 i;
    char nc[K_TEXT];
    slower(nc, K_TEXT, cond);
    for (i = 0; i < g_nrule; i++) {
        if (ieq(g_rule[i].cond, nc)) {
            if (!g_rule[i].cons[0]) return -1;
            *cons = g_rule[i].cons;
            return 1;
        }
    }
    return 0;
}

static void append(char *out, u32 cap, u32 *n, const char *s);

static int find_proc(const char *name, ProcRec **out) {
    u32 i;
    char nn[K_WORD];
    slower(nn, K_WORD, name);
    for (i = 0; i < g_nproc; i++) if (ieq(g_proc[i].name, nn)) { *out = &g_proc[i]; return 1; }
    return 0;
}

static int concept_known(const char *name) {
    u32 i;
    if (!name || !name[0]) return 0;
    for (i = 0; i < g_nrel; i++) {
        if (ieq(g_rel[i].a, name) || ieq(g_rel[i].b, name)) return 1;
    }
    return 0;
}

static int walk_isa(const char *src, char *out, u32 cap) {
    char qn[K_MAX][K_WORD];
    u32 depth[K_MAX];
    u32 n = 0, head = 0, i, r, k = 0;
    int hops, seen = 0;
    char ns[K_WORD];
    if (!src || !out || cap < 16) return 0;
    slower(ns, K_WORD, src);
    if (!concept_known(ns)) return 0;
    hops = Gv3_CtrlHopLimit();
    if (hops < 1) hops = 1;
    scpy(qn[0], K_WORD, ns);
    depth[0] = 0;
    n = 1;
    append(out, cap, &k, "Query reached:");
    while (head < n) {
        if ((int)depth[head] < hops) {
            for (r = 0; r < g_nrel; r++) {
                if (g_rel[r].kind != REL_ISA) continue;
                if (!ieq(g_rel[r].a, qn[head])) continue;
                for (i = 0; i < n; i++) if (ieq(qn[i], g_rel[r].b)) break;
                if (i < n) continue;
                if (n >= K_MAX) break;
                scpy(qn[n], K_WORD, g_rel[r].b);
                depth[n] = depth[head] + 1;
                if (k + 1 < cap) out[k++] = ' ';
                append(out, cap, &k, g_rel[r].b);
                seen = 1;
                n++;
            }
        }
        head++;
    }
    (void)seen;
    return 1;
}

int gv3_know_query(const char *q, char *out, u32 cap) {
    char tok[K_TOK][K_WORD];
    char expr[128], num[24];
    int n, i;
    u32 k = 0;
    i64 v = 0;
    if (!out || cap < 8) return -1;
    out[0] = 0;
    if (!q) return 0;
    n = tokenize(q, tok, K_TOK);

    if (n == 1 && walk_isa(tok[0], out, cap)) return 1;

    {
        int rr = gv3_reverse_query(q, out, cap);
        if (rr == RV_OK) {
            char key[96], why[96];
            u32 i = 0;
            while (q[i] && i < 95) { key[i] = q[i]; i++; }
            key[i] = 0;
            gv3_skill_memory_retain_verified(GV3_SKILL_COMPOSITION, key, out, "know-reverse", 1, why, sizeof why);
            return 1;
        }
        if (rr != RV_NONE) return -1;
    }

    if (looks_math(q) && extract_expr(q, expr, sizeof expr)) {
        g_ep = expr;
        g_eok = 1;
        v = eparse_expr();
        espace();
        if (!g_eok || *g_ep) {
            scpy(out, cap, "FAIL_CLOSED expression could not be evaluated.");
            return -1;
        }
        {
            i64 ev = 0;
            int erc = gv3_eval(expr, 0, &ev);
            if (erc == EV_OVERFLOW || erc == EV_DIV0) {
                scpy(out, cap, "FAIL_CLOSED expression could not be evaluated.");
                return -1;
            }
            if (erc == EV_OK && ev != v) {
                scpy(out, cap, "FAIL_CLOSED independent evaluation disagreed.");
                return -1;
            }
            if (!math_inverse_ok(expr, v)) {
                scpy(out, cap, "FAIL_CLOSED inverse check rejected the result.");
                return -1;
            }
        }
        i64_dec(v, num, sizeof num);
        append(out, cap, &k, num);
        append(out, cap, &k, ".");
        return 1;
    }

    if (n >= 2) {
        ProcRec *pr = 0;
        if (find_proc(tok[0], &pr) && parse_i64(tok[n - 1], &v)) {
            if (pr->mul == 0 && pr->add == 0) {
                scpy(out, cap, "FAIL_CLOSED conflicting procedure.");
                return -1;
            }
            i64_dec(v * pr->mul + pr->add, num, sizeof num);
            append(out, cap, &k, tok[0]);
            append(out, cap, &k, " ");
            append(out, cap, &k, tok[n - 1]);
            append(out, cap, &k, " equals ");
            append(out, cap, &k, num);
            append(out, cap, &k, ".");
            return 1;
        }
    }

    if (n >= 4 && ieq(tok[0], "is") && (ieq(tok[1], "a") || ieq(tok[1], "an") || 1)) {
        int subj = skip_art(tok, 1, n);
        int obj = -1;
        for (i = subj + 1; i < n; i++) if (ieq(tok[i], "a") || ieq(tok[i], "an")) { obj = skip_art(tok, i, n); break; }
        if (obj < 0) obj = n - 1;
        if (subj < n && obj < n) {
            if (reach(REL_ISA, tok[subj], tok[obj])) {
                append(out, cap, &k, "Yes, ");
                append(out, cap, &k, tok[subj]);
                append(out, cap, &k, " is a ");
                append(out, cap, &k, tok[obj]);
                append(out, cap, &k, ".");
                return 1;
            }
            scpy(out, cap, "FAIL_CLOSED classification is not established.");
            return -1;
        }
    }

    if (n >= 4 && (ieq(tok[0], "does") || ieq(tok[0], "do"))) {
        if (n >= 4 && (ieq(tok[2], "imply") || ieq(tok[2], "implies"))) {
            if (reach(REL_IMP, tok[1], tok[n - 1]) || reach(REL_ISA, tok[1], tok[n - 1])) {
                append(out, cap, &k, "Yes, ");
                append(out, cap, &k, tok[1]);
                append(out, cap, &k, " implies ");
                append(out, cap, &k, tok[n - 1]);
                append(out, cap, &k, ".");
                return 1;
            }
            scpy(out, cap, "FAIL_CLOSED implication is not established.");
            return -1;
        }
        for (i = 1; i < n; i++) {
            if (ieq(tok[i], "before") && i > 1) {
                if (reach(REL_BEF, tok[1], tok[n - 1])) {
                    append(out, cap, &k, "Yes, ");
                    append(out, cap, &k, tok[1]);
                    append(out, cap, &k, " happens before ");
                    append(out, cap, &k, tok[n - 1]);
                    append(out, cap, &k, ".");
                    return 1;
                }
                scpy(out, cap, "FAIL_CLOSED temporal order is not established.");
                return -1;
            }
        }
    }

    if (n >= 4 && ieq(tok[0], "if")) {
        int then = -1;
        char cond[K_TEXT];
        const char *cons = 0;
        int fr;
        for (i = 1; i < n; i++) if (ieq(tok[i], "then") || ieq(tok[i], "is")) { then = i; break; }
        if (then > 1) {
            join_tok(tok, 1, then, cond, K_TEXT);
            fr = find_rule(cond, &cons);
            if (fr < 0) {
                scpy(out, cap, "FAIL_CLOSED conflicting conditional rules.");
                return -1;
            }
            if (fr > 0) {
                append(out, cap, &k, "Yes, ");
                append(out, cap, &k, cons);
                append(out, cap, &k, ".");
                return 1;
            }
            scpy(out, cap, "FAIL_CLOSED condition is not established.");
            return -1;
        }
    }

    if (n >= 4 && ieq(tok[0], "how") && ieq(tok[1], "long")) {
        for (i = 0; i < (int)g_ndur; i++) {
            if (ieq(g_dur[i].ev, tok[n - 1]) || (n >= 2 && ieq(g_dur[i].ev, tok[n - 2]))) {
                if (g_dur[i].n <= 0) {
                    scpy(out, cap, "FAIL_CLOSED conflicting duration.");
                    return -1;
                }
                i64_dec(g_dur[i].n, num, sizeof num);
                append(out, cap, &k, g_dur[i].ev);
                append(out, cap, &k, " lasts ");
                append(out, cap, &k, num);
                append(out, cap, &k, " ");
                append(out, cap, &k, g_dur[i].unit);
                append(out, cap, &k, ".");
                return 1;
            }
        }
        if (n >= 3) {
            scpy(out, cap, "FAIL_CLOSED duration is not established.");
            return -1;
        }
    }

    return 0;
}

static void know_path_from_ramf(const wchar_t *ramf, wchar_t *out) {
    u32 n = 0;
    out[0] = 0;
    if (!ramf) return;
    while (ramf[n] && n + 6 < MAX_PATH) { out[n] = ramf[n]; n++; }
    if (n + 5 < MAX_PATH) {
        out[n++] = L'.'; out[n++] = L'k'; out[n++] = L'n'; out[n++] = L'o'; out[n++] = L'w';
    }
    out[n] = 0;
}

static void mind_know_path(const wchar_t *root, wchar_t *out) {
    u32 n = 0;
    const wchar_t *leaf = L"know.fact";
    out[0] = 0;
    if (!root) return;
    while (root[n] && n + 1 < MAX_PATH) { out[n] = root[n]; n++; }
    if (n && out[n - 1] != L'\\' && out[n - 1] != L'/' && n + 1 < MAX_PATH) out[n++] = L'\\';
    while (*leaf && n + 1 < MAX_PATH) out[n++] = *leaf++;
    out[n] = 0;
}

static void put_line(char *buf, u32 cap, u32 *n, const char *s) {
    while (s && *s && *n + 1 < cap) buf[(*n)++] = *s++;
}

static int save_path(const wchar_t *path) {
    char buf[8192];
    u32 n = 0, i;
    const char *hdr = "GV3KNOW 1\n";
    if (!path || !path[0]) return 0;
    while (hdr[n]) { buf[n] = hdr[n]; n++; }
    for (i = 0; i < g_nrel; i++) {
        char line[160];
        u32 k = 0;
        const char *p = g_rel[i].kind == REL_ISA ? "isa " : (g_rel[i].kind == REL_IMP ? "imp " : "bef ");
        put_line(line, sizeof line, &k, p);
        put_line(line, sizeof line, &k, g_rel[i].a);
        if (k + 1 < sizeof line) line[k++] = ' ';
        put_line(line, sizeof line, &k, g_rel[i].b);
        if (k + 1 < sizeof line) line[k++] = '\n';
        line[k] = 0;
        put_line(buf, sizeof buf, &n, line);
    }
    for (i = 0; i < g_nrule; i++) {
        char line[240];
        u32 k = 0;
        put_line(line, sizeof line, &k, "rule ");
        put_line(line, sizeof line, &k, g_rule[i].cond);
        put_line(line, sizeof line, &k, " => ");
        put_line(line, sizeof line, &k, g_rule[i].cons);
        if (k + 1 < sizeof line) line[k++] = '\n';
        line[k] = 0;
        put_line(buf, sizeof buf, &n, line);
    }
    for (i = 0; i < g_nproc; i++) {
        char line[128], ms[24], as[24];
        u32 k = 0;
        i64_dec(g_proc[i].mul, ms, sizeof ms);
        i64_dec(g_proc[i].add, as, sizeof as);
        put_line(line, sizeof line, &k, "proc ");
        put_line(line, sizeof line, &k, g_proc[i].name);
        if (k + 1 < sizeof line) line[k++] = ' ';
        put_line(line, sizeof line, &k, ms);
        if (k + 1 < sizeof line) line[k++] = ' ';
        put_line(line, sizeof line, &k, as);
        if (k + 1 < sizeof line) line[k++] = '\n';
        line[k] = 0;
        put_line(buf, sizeof buf, &n, line);
    }
    for (i = 0; i < g_nsq; i++) {
        char line[80];
        u32 k = 0;
        put_line(line, sizeof line, &k, "square ");
        put_line(line, sizeof line, &k, g_sq[i]);
        if (k + 1 < sizeof line) line[k++] = '\n';
        line[k] = 0;
        put_line(buf, sizeof buf, &n, line);
    }
    for (i = 0; i < g_ndur; i++) {
        char line[128], ns[24];
        u32 k = 0;
        i64_dec(g_dur[i].n, ns, sizeof ns);
        put_line(line, sizeof line, &k, "dur ");
        put_line(line, sizeof line, &k, g_dur[i].ev);
        if (k + 1 < sizeof line) line[k++] = ' ';
        put_line(line, sizeof line, &k, ns);
        if (k + 1 < sizeof line) line[k++] = ' ';
        put_line(line, sizeof line, &k, g_dur[i].unit);
        if (k + 1 < sizeof line) line[k++] = '\n';
        line[k] = 0;
        put_line(buf, sizeof buf, &n, line);
    }
    buf[n] = 0;
    return gv_write(path, buf, n);
}

static int load_path(const wchar_t *path, int replace) {
    u32 len = 0;
    char *b, *cur;
    if (!path || !path[0]) return 0;
    b = gv_read(path, 1u << 20, &len);
    if (!b) return 0;
    b[len] = 0;
    if (replace) { g_nrel = g_nrule = g_nproc = g_ndur = g_nsq = 0; }
    cur = b;
    while (cur && *cur) {
        char *line = gv_line(&cur);
        char copy[256], *t[12];
        int k;
        i64 q, a;
        if (!line) break;
        scpy(copy, sizeof copy, line);
        k = gv_split(copy, t, 12, "");
        if (k >= 3 && ieq(t[0], "isa")) add_rel(REL_ISA, t[1], t[2]);
        else if (k >= 3 && ieq(t[0], "imp")) add_rel(REL_IMP, t[1], t[2]);
        else if (k >= 3 && ieq(t[0], "bef")) add_rel(REL_BEF, t[1], t[2]);
        else if (k >= 4 && ieq(t[0], "rule")) {
            /* rule cond words => cons words. Reconstruct from original line. */
            char *arrow = line;
            while (*arrow && !(arrow[0] == '=' && arrow[1] == '>')) arrow++;
            if (*arrow) {
                char cond[K_TEXT], cons[K_TEXT];
                char *c = line + 5;
                u32 n = 0;
                while (*c == ' ') c++;
                while (c < arrow && n + 1 < K_TEXT) cond[n++] = *c++;
                while (n && cond[n - 1] == ' ') n--;
                cond[n] = 0;
                arrow += 2;
                while (*arrow == ' ') arrow++;
                scpy(cons, K_TEXT, arrow);
                add_rule(cond, cons);
            }
        }         else if (k >= 4 && ieq(t[0], "proc") && parse_i64(t[2], &q) && parse_i64(t[3], &a))
            add_proc(t[1], q, a);
        else if (k >= 2 && ieq(t[0], "square"))
            add_square(t[1]);
        else if (k >= 4 && ieq(t[0], "dur") && parse_i64(t[2], &q))
            add_dur(t[1], q, t[3]);
    }
    gv_free(b);
    return 1;
}

int gv3_know_bind_mind(const wchar_t *root) {
    mind_know_path(root, g_mind_know);
    return gv3_know_load_mind();
}

int gv3_know_save_mind(void) {
    if (!g_mind_know[0]) return 1;
    return save_path(g_mind_know);
}

int gv3_know_load_mind(void) {
    DWORD a;
    if (!g_mind_know[0]) return 1;
    a = GetFileAttributesW(g_mind_know);
    if (a == INVALID_FILE_ATTRIBUTES) return 1;
    return load_path(g_mind_know, 0);
}

static int learn_file(const wchar_t *path) {
    u32 n = 0;
    char *b = gv_read(path, 1u << 20, &n);
    if (!b) return 0;
    b[n] = 0;
    gv3_know_learn_text(b);
    gv_free(b);
    return 1;
}

static int ends_txt(const wchar_t *name) {
    u32 n = 0;
    wchar_t a, b, c, d;
    if (!name) return 0;
    while (name[n]) n++;
    if (n < 4) return 0;
    a = name[n - 4]; b = name[n - 3]; c = name[n - 2]; d = name[n - 1];
    if (a == L'.' && (b == L't' || b == L'T') && (c == L'x' || c == L'X') && (d == L't' || d == L'T')) return 1;
    if (n >= 3) {
        a = name[n - 3]; b = name[n - 2]; c = name[n - 1];
        if (a == L'.' && (b == L'm' || b == L'M') && (c == L'd' || c == L'D')) return 1;
    }
    return 0;
}

static int learn_dir(const wchar_t *dir, u32 depth) {
    WIN32_FIND_DATAW fd;
    HANDLE h;
    wchar_t pat[MAX_PATH], child[MAX_PATH];
    u32 n = 0, i;
    if (!dir || depth > K_DEPTH) return 1;
    while (dir[n] && n + 3 < MAX_PATH) { pat[n] = dir[n]; n++; }
    if (n && pat[n - 1] != L'\\' && pat[n - 1] != L'/') pat[n++] = L'\\';
    pat[n++] = L'*';
    pat[n] = 0;
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] == L'.' && (!fd.cFileName[1] || (fd.cFileName[1] == L'.' && !fd.cFileName[2])))
            continue;
        n = 0;
        while (dir[n] && n + 1 < MAX_PATH) { child[n] = dir[n]; n++; }
        if (n && child[n - 1] != L'\\' && child[n - 1] != L'/' && n + 1 < MAX_PATH) child[n++] = L'\\';
        i = 0;
        while (fd.cFileName[i] && n + 1 < MAX_PATH) child[n++] = fd.cFileName[i++];
        child[n] = 0;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) learn_dir(child, depth + 1);
        else if (ends_txt(fd.cFileName)) learn_file(child);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return 1;
}

int Gv3_KnowLearnW(const wchar_t *path) {
    if (!path) return 1;
    return learn_file(path) ? 0 : 1;
}

int Gv3_KnowLearnSourceW(const wchar_t *path) {
    DWORD a;
    if (!path) return 1;
    a = GetFileAttributesW(path);
    if (a == INVALID_FILE_ATTRIBUTES) return 1;
    if (a & FILE_ATTRIBUTE_DIRECTORY) return learn_dir(path, 0) ? 0 : 1;
    return learn_file(path) ? 0 : 1;
}

int Gv3_KnowSaveW(const wchar_t *ramf) {
    wchar_t path[MAX_PATH];
    if (!ramf) return 1;
    know_path_from_ramf(ramf, path);
    if (g_mind_know[0]) save_path(g_mind_know);
    return save_path(path) ? 0 : 1;
}

static void bind_skill_beside_ramf(const wchar_t *ramf) {
    wchar_t root[MAX_PATH];
    u32 i = 0, cut = 0;
    if (!ramf) return;
    while (ramf[i] && i + 1 < MAX_PATH) { root[i] = ramf[i]; i++; }
    root[i] = 0;
    while (i) {
        i--;
        if (root[i] == L'\\' || root[i] == L'/') { cut = i; break; }
    }
    if (cut) root[cut] = 0;
    if (root[0]) gv3_correct_bind(root);
}

int Gv3_KnowLoadW(const wchar_t *ramf) {
    wchar_t path[MAX_PATH];
    DWORD a;
    if (!ramf) return 0;
    bind_skill_beside_ramf(ramf);
    know_path_from_ramf(ramf, path);
    a = GetFileAttributesW(path);
    if (a == INVALID_FILE_ATTRIBUTES) return 0;
    return load_path(path, 1) ? 0 : 1;
}

int Gv3_KnowAskW(const wchar_t *query) {
    char *q, ans[K_ANS];
    int r;
    if (!query) return 0;
    q = gv_utf8(query);
    if (!q) return 0;
    r = gv3_know_query(q, ans, sizeof ans);
    gv_free(q);
    if (r == 0) return 0;
    gv_puts(ans);
    gv_puts("\r\n");
    gv_flush();
    return r > 0 ? 1 : 2;
}
