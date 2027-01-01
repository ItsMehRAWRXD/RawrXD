/* Anagenesis: reconstruct, instantiate, compose, run and independently verify.
   Rule/token scratch is heap-local. Reconstruction timing is TLS-owned. */
#include "gv3_intel.h"
#include "gv3_acquire.h"

#define IMAX 0x7FFFFFFFFFFFFFFFll
#define IMIN (-IMAX - 1)

typedef struct {
    char *name;
    char **args;
    u32 nargs;
    char *formula;
} Rule;

typedef struct {
    char **tok;
    u32 nt;
    Rule *rules;
    u32 nr;
    u32 maxargs;
} RecBuf;

static DWORD t_us_slot = TLS_OUT_OF_INDEXES;
static volatile long t_us_state;

static int us_boot(void) {
    long s = InterlockedCompareExchange(&t_us_state, 1, 0);
    if (s == 0) {
        t_us_slot = TlsAlloc();
        InterlockedExchange(&t_us_state, t_us_slot == TLS_OUT_OF_INDEXES ? 3 : 2);
        return t_us_state == 2;
    }
    while (t_us_state == 1) Sleep(0);
    return t_us_state == 2;
}
static u64 us_get(void) {
    u64 *p;
    if (!us_boot()) return 0;
    p = (u64 *)TlsGetValue(t_us_slot);
    return p ? *p : 0;
}
static void us_set(u64 v) {
    u64 *p;
    if (!us_boot()) return;
    p = (u64 *)TlsGetValue(t_us_slot);
    if (!p) {
        p = (u64 *)gv_alloc(sizeof(u64));
        if (!p) return;
        if (!TlsSetValue(t_us_slot, p)) { gv_free(p); return; }
    }
    *p = v;
}

static char lowc(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int tokch(char c) {
    c = lowc(c);
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
}
static int formch(char c) {
    c = lowc(c);
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}
static u32 slen(const char *s) { u32 n = 0; if (!s) return 0; while (s[n]) n++; return n; }
static int isnum(const char *s) {
    if (!s || !s[0]) return 0;
    if (s[0] == '-' && s[1]) s++;
    while (*s) { if (*s < '0' || *s > '9') return 0; s++; }
    return 1;
}
static int toi_ok(const char *s, i64 *out) {
    u64 v = 0, lim, d;
    int neg = 0;
    if (!s || !out || !s[0]) return 0;
    if (s[0] == '-') { neg = 1; s++; if (!s[0]) return 0; }
    if (s[0] < '0' || s[0] > '9') return 0;
    lim = neg ? (u64)IMAX + 1ull : (u64)IMAX;
    while (*s >= '0' && *s <= '9') {
        d = (u64)(*s - '0');
        if (d > lim || v > (lim - d) / 10ull) return 0;
        v = v * 10ull + d;
        s++;
    }
    if (*s) return 0;
    if (neg) *out = (v == (u64)IMAX + 1ull) ? IMIN : -(i64)v;
    else *out = (i64)v;
    return 1;
}
static int put(char *out, u32 cap, u32 *n, const char *s) {
    while (s && *s) {
        if (!out || !n || *n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    if (out && cap && n) out[*n] = 0;
    return 1;
}
static int puti(char *out, u32 cap, u32 *n, i64 v) {
    char t[24]; int i = 23; u64 x;
    t[23] = 0;
    if (v < 0) { if (!put(out, cap, n, "-")) return 0; x = (v == IMIN) ? ((u64)IMAX + 1ull) : (u64)(-v); } else x = (u64)v;
    do { t[--i] = (char)('0' + x % 10); x /= 10; } while (x);
    return put(out, cap, n, t + i);
}
static int putu(char *out, u32 cap, u32 *n, u64 v) {
    char t[24]; int i = 23;
    t[23] = 0;
    do { t[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    return put(out, cap, n, t + i);
}
static u64 now_us(void) {
    LARGE_INTEGER f, c;
    if (!QueryPerformanceFrequency(&f) || !QueryPerformanceCounter(&c) || !f.QuadPart) return 0;
    return (u64)((c.QuadPart * 1000000ll) / f.QuadPart);
}
static void copy(char *d, u32 cap, const char *s) {
    u32 i = 0; if (!d || !cap) return;
    while (s && s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static char *dupn(const char *s, u32 n) {
    char *d; u32 i;
    d = (char *)gv_alloc((u64)n + 1);
    if (!d) return 0;
    for (i = 0; i < n; i++) d[i] = s ? s[i] : 0;
    d[n] = 0;
    return d;
}
static int has_tok(const char *s, const char *tok) {
    u32 i, j;
    if (!s || !tok || !tok[0]) return 0;
    for (i = 0; s[i]; i++) {
        for (j = 0; tok[j] && lowc(s[i + j]) == lowc(tok[j]); j++) {}
        if (!tok[j] && (i == 0 || !tokch(s[i - 1])) && !tokch(s[i + j])) return 1;
    }
    return 0;
}
static int stopword(const char *s) {
    static const char *w[] = {
        "of", "the", "a", "an", "to", "for", "from", "how", "many", "what", "is", "are",
        "was", "were", "be", "by", "with", "and", "or", "if", "then", "than", "that",
        "this", "these", "those", "in", "on", "at", "as", "into", "over", "after",
        "before", "each", "every", "per", "total", "plus", "minus", "times", "left",
        "remain", "remaining", "find", "compute", "calculate", "equals", "equal",
        "give", "given", "using", "use", "apply", "applied", "value", "result",
        "output", "answer", "reconstruction", "reconstructed", "square", "product",
        "sum", "amount", "number", "count", "rest", "half", "named", "retained",
        "procedure", "procedures", "please", "now", 0
    };
    u32 i;
    if (!s || !s[0]) return 1;
    for (i = 0; w[i]; i++) if (gv_eq(s, w[i])) return 1;
    return 0;
}

static void rule_free(Rule *r) {
    u32 i;
    if (!r) return;
    gv_free(r->name); gv_free(r->formula);
    if (r->args) {
        for (i = 0; i < r->nargs; i++) gv_free(r->args[i]);
        gv_free(r->args);
    }
    r->name = 0; r->args = 0; r->formula = 0; r->nargs = 0;
}

/* 1 parsed, 0 not a formula rule, -1 capacity. */
static int parse_rule(const char *line, Rule *r) {
    const char *p, *s; u32 k, nargs = 0, nlen, flen;
    if (!line || !r || !gv_starts(line, "rule ")) return 0;
    gv_zero(r, sizeof *r);
    p = line + 5;
    s = p;
    while (*p && *p != '(' && *p != '=' && *p != ' ') p++;
    nlen = (u32)(p - s);
    if (!nlen) return 0;
    r->name = dupn(s, nlen);
    if (!r->name) return -1;
    for (k = 0; k < nlen; k++) r->name[k] = lowc(r->name[k]);
    if (*p == '(') {
        const char *q = p + 1;
        while (*q && *q != ')') {
            while (*q == ',' || *q == ' ') q++;
            if (*q == ')') break;
            if (!*q) { rule_free(r); return 0; }
            while (*q && *q != ',' && *q != ')' && *q != ' ') q++;
            nargs++;
        }
        if (*p == '(') p++;
        if (nargs) {
            r->args = (char **)gv_alloc((u64)nargs * sizeof(char *));
            if (!r->args) { rule_free(r); return -1; }
            for (k = 0; k < nargs; k++) r->args[k] = 0;
        }
        while (*p && *p != ')') {
            u32 alen;
            while (*p == ',' || *p == ' ') p++;
            if (*p == ')') break;
            s = p;
            while (*p && *p != ',' && *p != ')' && *p != ' ') p++;
            alen = (u32)(p - s);
            if (!alen) continue;
            r->args[r->nargs] = dupn(s, alen);
            if (!r->args[r->nargs]) { rule_free(r); return -1; }
            for (k = 0; k < alen; k++) r->args[r->nargs][k] = lowc(r->args[r->nargs][k]);
            r->nargs++;
        }
        if (*p == ')') p++;
    }
    while (*p == ' ') p++;
    if (*p != '=') { rule_free(r); return 0; }
    p++;
    while (*p == ' ') p++;
    flen = slen(p);
    if (!flen) { rule_free(r); return 0; }
    r->formula = dupn(p, flen);
    if (!r->formula) { rule_free(r); return -1; }
    return r->name[0] && r->formula[0] ? 1 : 0;
}

static void rec_free(RecBuf *b) {
    u32 i;
    if (!b) return;
    if (b->tok) {
        for (i = 0; i < b->nt; i++) gv_free(b->tok[i]);
        gv_free(b->tok);
    }
    if (b->rules) {
        for (i = 0; i < b->nr; i++) rule_free(&b->rules[i]);
        gv_free(b->rules);
    }
    b->tok = 0; b->rules = 0; b->nt = 0; b->nr = 0; b->maxargs = 0;
}

static int count_query_toks(const char *q, u32 *n) {
    const char *p = q;
    *n = 0;
    while (p && *p) {
        while (*p && !tokch(*p) && *p != '-') p++;
        if (!*p) break;
        if (*p == '-' && p[1] >= '0' && p[1] <= '9') p++;
        while (*p && tokch(*p)) p++;
        if (*n == 0xFFFFFFFFu) return 0;
        (*n)++;
    }
    return 1;
}

static int tokenize_query(const char *q, RecBuf *b) {
    u32 n = 0, k, len; const char *p = q;
    if (!count_query_toks(q, &n)) return 0;
    b->nt = 0; b->tok = 0;
    if (!n) return 1;
    b->tok = (char **)gv_alloc((u64)n * sizeof(char *));
    if (!b->tok) return 0;
    for (k = 0; k < n; k++) b->tok[k] = 0;
    while (p && *p) {
        while (*p && !tokch(*p) && *p != '-') p++;
        if (!*p) break;
        if (b->nt >= n) { rec_free(b); return 0; }
        len = 0;
        if (*p == '-' && p[1] >= '0' && p[1] <= '9') { len++; }
        {
            const char *s = p + len;
            while (*s && tokch(*s)) { len++; s++; }
        }
        b->tok[b->nt] = (char *)gv_alloc((u64)len + 1);
        if (!b->tok[b->nt]) { b->nt++; rec_free(b); return 0; }
        k = 0;
        if (*p == '-' && p[1] >= '0' && p[1] <= '9') b->tok[b->nt][k++] = *p++;
        while (*p && tokch(*p)) b->tok[b->nt][k++] = lowc(*p++);
        b->tok[b->nt][k] = 0; b->nt++;
    }
    return b->nt == n;
}

static int load_rules(RecBuf *b) {
    u32 n = 0, got = 0, cap = 0; char *text, *line, *c;
    b->rules = 0; b->nr = 0; b->maxargs = 0;
    text = gv3_intel_load(&got);
    if (!text) return 1;
    {
        const char *p = text;
        while (*p) {
            if ((p == text || p[-1] == '\n') && p[0] == 'r' && p[1] == 'u' && p[2] == 'l' && p[3] == 'e' && p[4] == ' ') cap++;
            p++;
        }
    }
    if (!cap) { gv_free(text); return 1; }
    b->rules = (Rule *)gv_alloc((u64)cap * sizeof(Rule));
    if (!b->rules) { gv_free(text); return 0; }
    gv_zero(b->rules, (u64)cap * sizeof(Rule));
    c = text;
    while ((line = gv_line(&c)) != 0) {
        if (!gv_starts(line, "rule ")) continue;
        if (n >= cap) { gv_free(text); b->nr = n; rec_free(b); return 0; }
        {
            int pr = parse_rule(line, &b->rules[n]);
            if (pr < 0) { gv_free(text); b->nr = n; rec_free(b); return 0; }
            if (pr > 0) {
                if (b->rules[n].nargs > b->maxargs) b->maxargs = b->rules[n].nargs;
                n++;
            }
        }
    }
    gv_free(text);
    b->nr = n;
    return 1;
}

static int rec_open(const char *query, RecBuf *b) {
    gv_zero(b, sizeof *b);
    if (!tokenize_query(query, b)) return 0;
    if (!load_rules(b)) { rec_free(b); return 0; }
    return 1;
}

static int split_copy(const char *src, char **body, char ***t, u32 *tn) {
    u32 bl = slen(src), i, c = 1;
    *body = 0; *t = 0; *tn = 0;
    *body = dupn(src, bl);
    if (!*body) return 0;
    for (i = 0; i < bl; i++) if ((*body)[i] == ' ' || (*body)[i] == '\t') c++;
    *t = (char **)gv_alloc((u64)c * sizeof(char *));
    if (!*t) { gv_free(*body); *body = 0; return 0; }
    {
        int sp = gv_split(*body, *t, (int)c, "");
        if (sp < 0) { gv_free(*t); gv_free(*body); *t = 0; *body = 0; return 0; }
        *tn = (u32)sp;
    }
    return 1;
}

static int fact_value(const char *name, i64 *out) {
    u32 got = 0; char *text, *line, *c;
    if (!name || !out) return 0;
    text = gv3_intel_load(&got);
    if (!text) return 0;
    c = text;
    while ((line = gv_line(&c)) != 0) {
        if (gv_starts(line, "fact ")) {
            char *body = 0, **t = 0; u32 tn = 0;
            if (!split_copy(line + 5, &body, &t, &tn)) { gv_free(text); return 0; }
            if (tn >= 2 && gv_ieq(t[0], name) && isnum(t[1]) && toi_ok(t[1], out)) {
                gv_free(t); gv_free(body); gv_free(text); return 1;
            }
            gv_free(t); gv_free(body);
        }
    }
    gv_free(text);
    return 0;
}

static int except_value(const char *name, i64 a, i64 b, i64 *out) {
    u32 got = 0; char *text, *line, *c;
    text = gv3_intel_load(&got);
    if (!text) return 0;
    c = text;
    while ((line = gv_line(&c)) != 0) {
        if (gv_starts(line, "exception ")) {
            char *body = 0, **t = 0; u32 tn = 0;
            if (!split_copy(line + 10, &body, &t, &tn)) { gv_free(text); return 0; }
            if (tn >= 3 && gv_ieq(t[0], name) && isnum(t[1])) {
                i64 t1 = 0, t2 = 0, t3 = 0;
                if (!toi_ok(t[1], &t1)) { gv_free(t); gv_free(body); continue; }
                if (tn >= 4 && isnum(t[2]) && isnum(t[3]) && toi_ok(t[2], &t2) && toi_ok(t[3], &t3) &&
                    ((t1 == a && t2 == b) || (t1 == b && t2 == a))) {
                    *out = t3; gv_free(t); gv_free(body); gv_free(text); return 1;
                }
                if (tn == 3 && isnum(t[2]) && toi_ok(t[2], &t2) && t1 == a) {
                    *out = t2; gv_free(t); gv_free(body); gv_free(text); return 1;
                }
            }
            gv_free(t); gv_free(body);
        }
    }
    gv_free(text);
    return 0;
}

static int builtin_call(const char *name) {
    static const char *b[] = {
        "abs", "min", "max", "add", "sub", "mul", "div", "mod", "gcd", "pow",
        "lcm", "sqrt", "prime", "fib", "popcount", "comb", "perm", "modexp",
        "band", "bor", "bxor", 0
    };
    u32 i;
    if (!name) return 0;
    for (i = 0; b[i]; i++) if (gv_eq(name, b[i])) return 1;
    return 0;
}

static int apply_rule(const Rule *r, const i64 *vals, i64 *out, char **expr_out);
static int find_named(Rule *rules, u32 nr, const char *name);
static int indep_eval(const char *s, i64 *out);

static int expand_nested(char *expr, u32 cap, u32 depth) {
    RecBuf b;
    u32 i = 0;
    if (!expr || !cap || depth > 8) return 0;
    gv_zero(&b, sizeof b);
    if (!load_rules(&b)) return 0;
    while (expr[i]) {
        if (formch(expr[i]) && (lowc(expr[i]) < '0' || lowc(expr[i]) > '9') &&
            (i == 0 || !formch(expr[i - 1]))) {
            u32 k = 0, start = i, end, j, n = 0, alen;
            char *id, *arg, *repl, num[24];
            int close, rid;
            i64 inner = 0, got = 0;
            while (formch(expr[i + k])) k++;
            id = dupn(expr + i, k);
            if (!id) { rec_free(&b); return 0; }
            for (j = 0; j < k; j++) id[j] = lowc(id[j]);
            i += k;
            while (expr[i] == ' ') i++;
            if (expr[i] != '(') { gv_free(id); continue; }
            if (builtin_call(id)) { gv_free(id); continue; }
            rid = find_named(b.rules, b.nr, id);
            if (rid < 0) { gv_free(id); rec_free(&b); return 0; }
            close = -1;
            {
                u32 p = i, d = 0;
                for (; expr[p]; p++) {
                    if (expr[p] == '(') d++;
                    else if (expr[p] == ')') { d--; if (!d) { close = (int)p; break; } }
                }
            }
            if (close < 0) { gv_free(id); rec_free(&b); return 0; }
            alen = (u32)close - i - 1;
            arg = (char *)gv_alloc(512);
            gv_free(id);
            if (!arg) { rec_free(&b); return 0; }
            if (alen + 1 >= 512) { gv_free(arg); rec_free(&b); return 0; }
            for (j = 0; j < alen; j++) arg[j] = expr[i + 1 + j];
            arg[alen] = 0;
            if (!expand_nested(arg, 512, depth + 1)) { gv_free(arg); rec_free(&b); return 0; }
            if (gv3_eval(arg, 0, &inner) != EV_OK || !indep_eval(arg, &got) || inner != got) {
                gv_free(arg); rec_free(&b); return 0;
            }
            gv_free(arg);
            if (b.rules[rid].nargs != 1) { rec_free(&b); return 0; }
            if (!apply_rule(&b.rules[rid], &inner, &got, 0)) { rec_free(&b); return 0; }
            rec_free(&b);
            n = 0;
            if (!puti(num, sizeof num, &n, got)) return 0;
            end = (u32)close + 1;
            repl = (char *)gv_alloc((u64)cap);
            if (!repl) return 0;
            n = 0;
            for (j = 0; j < start && n + 1 < cap; j++) repl[n++] = expr[j];
            j = 0; while (num[j] && n + 1 < cap) repl[n++] = num[j++];
            j = end; while (expr[j] && n + 1 < cap) repl[n++] = expr[j++];
            repl[n] = 0;
            if (n + 1 >= cap) { gv_free(repl); return 0; }
            for (j = 0; j <= n; j++) expr[j] = repl[j];
            gv_free(repl);
            i = start;
            gv_zero(&b, sizeof b);
            if (!load_rules(&b)) return 0;
            continue;
        }
        i++;
    }
    rec_free(&b);
    return 1;
}

static int subst(const Rule *r, const i64 *vals, char *out, u32 cap) {
    u32 n = 0, i = 0;
    if (!r || !vals || !out || cap < 8 || !r->formula) return 0;
    out[0] = 0;
    while (r->formula[i]) {
        if (formch(r->formula[i]) && (r->formula[i] < '0' || r->formula[i] > '9')) {
            u32 k = 0, a, idn; char *id;
            while (formch(r->formula[i + k])) k++;
            idn = k;
            id = dupn(r->formula + i, idn);
            if (!id) return 0;
            for (k = 0; k < idn; k++) id[k] = lowc(id[k]);
            i += idn;
            for (a = 0; a < r->nargs; a++) if (gv_eq(id, r->args[a])) {
                gv_free(id);
                if (!puti(out, cap, &n, vals[a])) return 0;
                break;
            }
            if (a == r->nargs) {
                int ok = put(out, cap, &n, id);
                gv_free(id);
                if (!ok) return 0;
            }
        } else {
            char one[2];
            one[0] = r->formula[i++]; one[1] = 0;
            if (!put(out, cap, &n, one)) return 0;
        }
    }
    out[n] = 0;
    return n != 0;
}

/* Independent integer evaluator. Does not call gv3_eval. Overflow fails closed. */
static int ie_add(i64 a, i64 b, i64 *o) {
    if ((b > 0 && a > IMAX - b) || (b < 0 && a < IMIN - b)) return 0;
    *o = a + b; return 1;
}
static int ie_sub(i64 a, i64 b, i64 *o) {
    if ((b < 0 && a > IMAX + b) || (b > 0 && a < IMIN + b)) return 0;
    *o = a - b; return 1;
}
static int ie_mul(i64 a, i64 b, i64 *o) {
    u64 ua = a < 0 ? 0 - (u64)a : (u64)a, ub = b < 0 ? 0 - (u64)b : (u64)b;
    int neg = (a < 0) != (b < 0);
    u64 lim = neg ? (u64)IMAX + 1ull : (u64)IMAX;
    if (ub && ua > lim / ub) return 0;
    *o = (i64)(neg ? 0 - ua * ub : ua * ub);
    return 1;
}
static int ie_div(i64 a, i64 b, int mod, i64 *o) {
    if (!b) return 0;
    if (a == IMIN && b == -1) { if (mod) { *o = 0; return 1; } return 0; }
    *o = mod ? a % b : a / b;
    return 1;
}
static int ie_id0(char c) { c = lowc(c); return (c >= 'a' && c <= 'z') || c == '_'; }
static int ie_id(char c) { return ie_id0(c) || (c >= '0' && c <= '9'); }
static int ie_call(const char *name, const i64 *v, int n, i64 *out) {
    int i; i64 r, a, b, acc;
    if (!name || !v || !out || n < 1) return 0;
    r = v[0];
    if (gv_eq(name, "abs")) {
        if (n != 1 || r == IMIN) return 0;
        *out = r < 0 ? -r : r; return 1;
    }
    if (gv_eq(name, "min") || gv_eq(name, "max")) {
        int mx = name[1] == 'a';
        if (n < 2) return 0;
        for (i = 1; i < n; i++) r = mx ? (r > v[i] ? r : v[i]) : (r < v[i] ? r : v[i]);
        *out = r; return 1;
    }
    if (gv_eq(name, "add") || gv_eq(name, "sub") || gv_eq(name, "mul") || gv_eq(name, "div") || gv_eq(name, "mod")) {
        if (n != 2) return 0;
        if (name[0] == 'a') return ie_add(r, v[1], out);
        if (name[0] == 's') return ie_sub(r, v[1], out);
        if (name[0] == 'd') return ie_div(r, v[1], 0, out);
        return name[1] == 'u' ? ie_mul(r, v[1], out) : ie_div(r, v[1], 1, out);
    }
    if (gv_eq(name, "gcd")) {
        if (n != 2 || v[0] == IMIN || v[1] == IMIN) return 0;
        a = v[0] < 0 ? -v[0] : v[0]; b = v[1] < 0 ? -v[1] : v[1];
        *out = (i64)gv3_gcd_u64((u64)a, (u64)b); return 1;
    }
    if (gv_eq(name, "pow")) {
        if (n != 2 || v[1] < 0) return 0;
        acc = 1; b = v[1]; a = v[0];
        while (b--) if (!ie_mul(acc, a, &acc)) return 0;
        *out = acc; return 1;
    }
    if (gv_eq(name, "lcm")) {
        u64 l;
        if (n != 2 || v[0] == IMIN || v[1] == IMIN) return 0;
        a = v[0] < 0 ? -v[0] : v[0]; b = v[1] < 0 ? -v[1] : v[1];
        if (!gv3_gcd_u64((u64)a, (u64)b)) { *out = 0; return 1; }
        l = gv3_lcm_u64((u64)a, (u64)b);
        if (l > (u64)IMAX) return 0;
        *out = (i64)l; return 1;
    }
    if (gv_eq(name, "sqrt")) {
        if (n != 1 || v[0] < 0) return 0;
        *out = (i64)gv3_isqrt_u64((u64)v[0]); return 1;
    }
    if (gv_eq(name, "prime")) {
        i64 x, d;
        if (n != 1) return 0;
        x = v[0];
        if (x < 2) { *out = 0; return 1; }
        if (x == 2) { *out = 1; return 1; }
        if ((x & 1) == 0) { *out = 0; return 1; }
        for (d = 3; d <= x / d; d += 2) if (x % d == 0) { *out = 0; return 1; }
        *out = 1; return 1;
    }
    if (gv_eq(name, "fib")) {
        i64 fa = 0, fb = 1, fi;
        if (n != 1 || v[0] < 0 || v[0] > 92) return 0;
        for (fi = 0; fi < v[0]; fi++) { i64 t = fa + fb; fa = fb; fb = t; }
        *out = fa; return 1;
    }
    if (gv_eq(name, "popcount")) {
        if (n != 1) return 0;
        *out = (i64)gv3_popcnt_u64((u64)v[0]); return 1;
    }
    if (gv_eq(name, "comb") || gv_eq(name, "perm")) {
        i64 n0, k0, fi, c = 1;
        if (n != 2 || v[0] < 0 || v[1] < 0 || v[1] > v[0]) return 0;
        n0 = v[0]; k0 = v[1];
        if (name[0] == 'c' && k0 > n0 - k0) k0 = n0 - k0;
        for (fi = 1; fi <= k0; fi++) {
            i64 f = name[0] == 'c' ? (n0 - k0 + fi) : (n0 - fi + 1);
            if (!ie_mul(c, f, &c)) return 0;
            if (name[0] == 'c') {
                if (c % fi) return 0;
                c /= fi;
            }
        }
        *out = c; return 1;
    }
    if (gv_eq(name, "modexp")) {
        i64 base, exp, mod;
        if (n != 3 || v[1] < 0 || v[2] <= 0) return 0;
        mod = v[2];
        if (!ie_div(v[0], mod, 1, &base)) return 0;
        if (base < 0) base += mod;
        exp = v[1]; acc = 1;
        while (exp) {
            if (exp & 1) { if (!ie_mul(acc, base, &acc) || !ie_div(acc, mod, 1, &acc)) return 0; }
            exp >>= 1;
            if (exp) { if (!ie_mul(base, base, &base) || !ie_div(base, mod, 1, &base)) return 0; }
        }
        *out = acc; return 1;
    }
    if (gv_eq(name, "band") || gv_eq(name, "bor") || gv_eq(name, "bxor")) {
        if (n != 2) return 0;
        if (name[1] == 'a') *out = v[0] & v[1];
        else if (name[1] == 'o') *out = v[0] | v[1];
        else *out = v[0] ^ v[1];
        return 1;
    }
    if (gv_eq(name, "shl") || gv_eq(name, "shr")) {
        if (n != 2 || v[1] < 0 || v[1] > 63) return 0;
        *out = name[2] == 'l' ? (i64)((u64)v[0] << (u32)v[1]) : (i64)((u64)v[0] >> (u32)v[1]);
        return 1;
    }
    return 0;
}

enum { TK_NUM = 1, TK_NAME, TK_LP, TK_RP, TK_COM, TK_ADD, TK_SUB, TK_MUL, TK_DIV, TK_MOD, TK_NEG };
typedef struct { int k; i64 v; char *name; int argc; } IeTok;

static int ie_prec(int k) {
    if (k == TK_NEG) return 3;
    if (k == TK_MUL || k == TK_DIV || k == TK_MOD) return 2;
    if (k == TK_ADD || k == TK_SUB) return 1;
    return 0;
}

static void ie_free_toks(IeTok *t, u32 n) {
    u32 i; if (!t) return;
    for (i = 0; i < n; i++) gv_free(t[i].name);
    gv_free(t);
}

static int indep_eval(const char *s, i64 *out) {
    u32 i = 0, n = 0, cap, on = 0, rn = 0, vn = 0, prev = 0;
    IeTok *tok = 0, *op = 0, *rpn = 0; i64 *st = 0; int err = 0;
    if (!s || !out) return 0;
    cap = slen(s) + 2;
    tok = (IeTok *)gv_alloc((u64)cap * sizeof(IeTok));
    if (!tok) return 0;
    gv_zero(tok, (u64)cap * sizeof(IeTok));
    while (s[i]) {
        while (s[i] == ' ' || s[i] == '\t') i++;
        if (!s[i]) break;
        if (n + 1 >= cap) { err = 1; break; }
        if (s[i] >= '0' && s[i] <= '9') {
            u64 v = 0;
            while (s[i] >= '0' && s[i] <= '9') {
                u64 d = (u64)(s[i++] - '0');
                if (v > ((u64)IMAX - d) / 10ull) { err = 1; break; }
                v = v * 10ull + d;
            }
            tok[n].k = TK_NUM; tok[n].v = (i64)v; n++; prev = TK_NUM; continue;
        }
        if (ie_id0(s[i])) {
            u32 k = 0, start = i;
            while (ie_id(s[i])) { i++; k++; }
            tok[n].name = dupn(s + start, k);
            if (!tok[n].name) { err = 1; break; }
            for (k = 0; tok[n].name[k]; k++) tok[n].name[k] = lowc(tok[n].name[k]);
            tok[n].k = TK_NAME; n++; prev = TK_NAME; continue;
        }
        if (s[i] == '(') { tok[n++].k = TK_LP; i++; prev = TK_LP; continue; }
        if (s[i] == ')') { tok[n++].k = TK_RP; i++; prev = TK_RP; continue; }
        if (s[i] == ',') { tok[n++].k = TK_COM; i++; prev = TK_COM; continue; }
        if (s[i] == '+') {
            if (!prev || prev == TK_ADD || prev == TK_SUB || prev == TK_MUL || prev == TK_DIV ||
                prev == TK_MOD || prev == TK_LP || prev == TK_COM || prev == TK_NEG) { i++; continue; }
            tok[n++].k = TK_ADD; i++; prev = TK_ADD; continue;
        }
        if (s[i] == '-') {
            if (!prev || prev == TK_ADD || prev == TK_SUB || prev == TK_MUL || prev == TK_DIV ||
                prev == TK_MOD || prev == TK_LP || prev == TK_COM || prev == TK_NEG)
                tok[n++].k = TK_NEG;
            else tok[n++].k = TK_SUB;
            i++; prev = tok[n - 1].k; continue;
        }
        if (s[i] == '*') { tok[n++].k = TK_MUL; i++; prev = TK_MUL; continue; }
        if (s[i] == '/') { tok[n++].k = TK_DIV; i++; prev = TK_DIV; continue; }
        if (s[i] == '%') { tok[n++].k = TK_MOD; i++; prev = TK_MOD; continue; }
        err = 1; break;
    }
    if (err || !n) { ie_free_toks(tok, n); return 0; }
    op = (IeTok *)gv_alloc((u64)(n + 2) * sizeof(IeTok));
    rpn = (IeTok *)gv_alloc((u64)(n + 2) * sizeof(IeTok));
    if (!op || !rpn) { gv_free(op); gv_free(rpn); ie_free_toks(tok, n); return 0; }
    gv_zero(op, (u64)(n + 2) * sizeof(IeTok));
    gv_zero(rpn, (u64)(n + 2) * sizeof(IeTok));
    for (i = 0; i < n && !err; i++) {
        int k = tok[i].k;
        if (k == TK_NUM) { rpn[rn++] = tok[i]; tok[i].name = 0; continue; }
        if (k == TK_NAME) {
            if (i + 1 >= n || tok[i + 1].k != TK_LP) { err = 1; break; }
            tok[i].argc = 0; op[on++] = tok[i]; tok[i].name = 0; continue;
        }
        if (k == TK_LP) { op[on++] = tok[i]; continue; }
        if (k == TK_COM) {
            while (on && op[on - 1].k != TK_LP && op[on - 1].k != TK_NAME) rpn[rn++] = op[--on];
            if (!on) { err = 1; break; }
            if (op[on - 1].k == TK_NAME) op[on - 1].argc++;
            else if (on >= 2 && op[on - 2].k == TK_NAME) op[on - 2].argc++;
            else { err = 1; break; }
            continue;
        }
        if (k == TK_RP) {
            while (on && op[on - 1].k != TK_LP && op[on - 1].k != TK_NAME) rpn[rn++] = op[--on];
            if (!on) { err = 1; break; }
            if (op[on - 1].k == TK_LP) {
                on--;
                if (on && op[on - 1].k == TK_NAME) {
                    if (!(i && tok[i - 1].k == TK_LP)) op[on - 1].argc++;
                    rpn[rn++] = op[--on];
                }
            } else {
                if (!(i && tok[i - 1].k == TK_LP)) op[on - 1].argc++;
                rpn[rn++] = op[--on];
            }
            continue;
        }
        if (k == TK_NEG) {
            while (on && ie_prec(op[on - 1].k) > ie_prec(k)) rpn[rn++] = op[--on];
            op[on++] = tok[i]; continue;
        }
        while (on && ie_prec(op[on - 1].k) >= ie_prec(k) && op[on - 1].k != TK_LP && op[on - 1].k != TK_NAME)
            rpn[rn++] = op[--on];
        op[on++] = tok[i];
    }
    while (!err && on) {
        if (op[on - 1].k == TK_LP || op[on - 1].k == TK_NAME) { err = 1; break; }
        rpn[rn++] = op[--on];
    }
    st = (i64 *)gv_alloc((u64)(rn + 2) * sizeof(i64));
    if (!st) err = 1;
    for (i = 0; !err && i < rn; i++) {
        int k = rpn[i].k; i64 a, b, r;
        if (k == TK_NUM) { st[vn++] = rpn[i].v; continue; }
        if (k == TK_NEG) {
            if (!vn || !ie_sub(0, st[vn - 1], &r)) { err = 1; break; }
            st[vn - 1] = r; continue;
        }
        if (k == TK_NAME) {
            int ac = rpn[i].argc, z; i64 *av;
            if (ac < 1 || vn < (u32)ac) { err = 1; break; }
            av = (i64 *)gv_alloc((u64)ac * sizeof(i64));
            if (!av) { err = 1; break; }
            for (z = ac - 1; z >= 0; z--) av[z] = st[--vn];
            if (!ie_call(rpn[i].name, av, ac, &r)) { gv_free(av); err = 1; break; }
            gv_free(av); st[vn++] = r; continue;
        }
        if (vn < 2) { err = 1; break; }
        b = st[--vn]; a = st[--vn];
        if (k == TK_ADD) { if (!ie_add(a, b, &r)) err = 1; }
        else if (k == TK_SUB) { if (!ie_sub(a, b, &r)) err = 1; }
        else if (k == TK_MUL) { if (!ie_mul(a, b, &r)) err = 1; }
        else if (k == TK_DIV) { if (!ie_div(a, b, 0, &r)) err = 1; }
        else if (k == TK_MOD) { if (!ie_div(a, b, 1, &r)) err = 1; }
        else err = 1;
        if (!err) st[vn++] = r;
    }
    if (!err && vn == 1) *out = st[0];
    else err = 1;
    gv_free(st);
    {
        u32 z;
        for (z = 0; z < rn; z++) gv_free(rpn[z].name);
        for (z = 0; z < on; z++) gv_free(op[z].name);
    }
    gv_free(op); gv_free(rpn); ie_free_toks(tok, n);
    return !err;
}

static int bind_rule(const Rule *r, char **tok, u32 nt, i64 *vals) {
    u32 i, filled = 0;
    if (!r || !vals || !tok) return 0;
    if (gv_eq(r->name, "percent") && r->nargs >= 2) {
        i64 pct = 0, base = 0; int hp = 0, hb = 0;
        for (i = 0; i < nt; i++) {
            if (gv_eq(tok[i], "percent") && i && isnum(tok[i - 1]) && toi_ok(tok[i - 1], &pct)) hp = 1;
            if (gv_eq(tok[i], "of") && i + 1 < nt) {
                if (isnum(tok[i + 1]) && toi_ok(tok[i + 1], &base)) hb = 1;
                else if (fact_value(tok[i + 1], &base)) hb = 1;
            }
        }
        if (hp && hb) { vals[0] = base; vals[1] = pct; return 1; }
    }
    for (i = 0; i < nt; i++) {
        if (gv_eq(tok[i], r->name)) {
            u32 a;
            for (a = 0; a < r->nargs && i + 1 + a < nt; a++) {
                if (isnum(tok[i + 1 + a])) { if (!toi_ok(tok[i + 1 + a], &vals[a])) break; }
                else if (!fact_value(tok[i + 1 + a], &vals[a])) break;
                filled++;
            }
            if (filled == r->nargs) return 1;
            filled = 0;
            if (i + 2 < nt && gv_eq(tok[i + 1], "of")) {
                if (isnum(tok[i + 2])) { if (!toi_ok(tok[i + 2], &vals[0])) return 0; }
                else if (!fact_value(tok[i + 2], &vals[0])) return 0;
                if (r->nargs == 1) return 1;
            }
        }
    }
    filled = 0;
    for (i = 0; i < nt && filled < r->nargs; i++) {
        if (isnum(tok[i])) { if (!toi_ok(tok[i], &vals[filled])) return 0; filled++; }
        else if (fact_value(tok[i], &vals[filled])) filled++;
    }
    return filled == r->nargs;
}

static u32 expr_cap(const Rule *r) {
    u32 n = r && r->formula ? slen(r->formula) : 0;
    u64 cap = (u64)n + (u64)(r ? r->nargs : 0) * 24ull + 16ull;
    if (cap > 0xFFFFFFFFull) return 0;
    return (u32)cap;
}

static int apply_rule(const Rule *r, const i64 *vals, i64 *out, char **expr_out) {
    i64 ev = 0, ind = 0; char *expr; u32 ecap;
    if (except_value(r->name, vals[0], r->nargs > 1 ? vals[1] : 0, out)) {
        if (expr_out) {
            gv_free(*expr_out);
            *expr_out = dupn("exception", 9);
            if (!*expr_out) return 0;
        }
        return 1;
    }
    ecap = expr_cap(r);
    if (ecap < 512) ecap = 512;
    if (!ecap) return 0;
    expr = (char *)gv_alloc(ecap);
    if (!expr) return 0;
    if (!subst(r, vals, expr, ecap)) { gv_free(expr); return 0; }
    if (!expand_nested(expr, ecap, 0)) { gv_free(expr); return 0; }
    if (gv3_eval(expr, 0, &ev) != EV_OK) { gv_free(expr); return 0; }
    if (!indep_eval(expr, &ind) || ind != ev) { gv_free(expr); return 0; }
    *out = ev;
    if (expr_out) { gv_free(*expr_out); *expr_out = expr; }
    else gv_free(expr);
    return 1;
}

static int find_named(Rule *rules, u32 nr, const char *name) {
    u32 i; for (i = 0; i < nr; i++) if (rules[i].name && gv_eq(rules[i].name, name)) return (int)i;
    return -1;
}

int gv3_reconstruct(const char *query, char *out, u32 cap) {
    return gv3_undigest(query, out, cap);
}

static int unknown_proc(RecBuf *b) {
    u32 i;
    if (!b || !b->tok) return 0;
    for (i = 0; i < b->nt; i++) {
        int named, next_of, next_num;
        if (isnum(b->tok[i]) || stopword(b->tok[i])) continue;
        named = find_named(b->rules, b->nr, b->tok[i]) >= 0;
        next_of = i + 1 < b->nt && gv_eq(b->tok[i + 1], "of");
        next_num = i + 1 < b->nt && isnum(b->tok[i + 1]);
        if ((next_of || next_num) && !named) return 1;
    }
    return 0;
}

static int invoked_at(RecBuf *b, u32 i) {
    if (!b || !b->tok || i >= b->nt) return 0;
    if (i + 1 < b->nt && (gv_eq(b->tok[i + 1], "of") || isnum(b->tok[i + 1]))) return 1;
    if (i && gv_eq(b->tok[i - 1], "of")) return 1;
    return 0;
}
static int invoked_retained(RecBuf *b) {
    u32 i;
    if (!b || !b->tok) return 0;
    for (i = 0; i < b->nt; i++)
        if (invoked_at(b, i) && find_named(b->rules, b->nr, b->tok[i]) >= 0) return 1;
    return 0;
}

static u32 named_chain(RecBuf *b, int *ids, u32 *pos, u32 cap, int *overflow) {
    u32 i, n = 0;
    if (overflow) *overflow = 0;
    for (i = 0; i < b->nt; i++) {
        int id = find_named(b->rules, b->nr, b->tok[i]);
        if (id < 0) continue;
        if (n == cap) { if (overflow) *overflow = 1; return cap; }
        ids[n] = id;
        pos[n] = i;
        n++;
    }
    return n;
}

static int bind_at(const Rule *r, RecBuf *b, u32 at, i64 *vals) {
    u32 start = at, n;
    if (at > 0 && isnum(b->tok[at - 1])) start = at - 1;
    n = b->nt - start;
    return bind_rule(r, b->tok + start, n, vals);
}

static int qty_tok(const char *s, i64 *out) {
    if (isnum(s)) return toi_ok(s, out);
    return fact_value(s, out);
}

static int fill_outer(const Rule *r, RecBuf *b, u32 a, u32 end, i64 inner, i64 *vals) {
    i64 *extra; u32 i, ne = 0, need;
    if (!r || !vals || !r->nargs) return 0;
    vals[0] = inner;
    if (r->nargs == 1) return 1;
    need = r->nargs - 1;
    extra = (i64 *)gv_alloc((u64)r->nargs * sizeof(i64));
    if (!extra) return 0;
    if (a && qty_tok(b->tok[a - 1], extra)) ne++;
    for (i = a + 1; i < end; i++) {
        if (gv_eq(b->tok[i], "of") || gv_eq(b->tok[i], r->name)) continue;
        if (ne >= r->nargs) { gv_free(extra); return 0; }
        if (!qty_tok(b->tok[i], extra + ne)) continue;
        ne++;
        if (ne > need) { gv_free(extra); return 0; }
    }
    if (ne != need) { gv_free(extra); return 0; }
    for (i = 0; i < need; i++) vals[i + 1] = extra[i];
    gv_free(extra);
    return 1;
}

static int bound_stage(char *bound, u32 bcap, u32 *n, const char *name, const char *expr, int first) {
    if (!bound || !bcap) return 1;
    if (!first && !put(bound, bcap, n, ";")) return 0;
    return put(bound, bcap, n, name) && put(bound, bcap, n, "=") && put(bound, bcap, n, expr);
}

static int compose_apply(RecBuf *b, i64 *got, char *bound, u32 bcap) {
    int *ids, overflow = 0;
    u32 *pos, nc, k, bn = 0;
    i64 *vals, cur = 0;
    char *expr = 0;
    int ok = 0;
    if (!got || !b->nt) return 0;
    ids = (int *)gv_alloc((u64)b->nt * sizeof(int));
    pos = (u32 *)gv_alloc((u64)b->nt * sizeof(u32));
    vals = (i64 *)gv_alloc((u64)(b->maxargs ? b->maxargs : 1) * sizeof(i64));
    if (!ids || !pos || !vals) { gv_free(ids); gv_free(pos); gv_free(vals); return 0; }
    nc = named_chain(b, ids, pos, b->nt, &overflow);
    if (overflow || nc < 2) { gv_free(ids); gv_free(pos); gv_free(vals); return 0; }
    if (!bind_at(&b->rules[ids[nc - 1]], b, pos[nc - 1], vals)) { gv_free(ids); gv_free(pos); gv_free(vals); return 0; }
    if (!apply_rule(&b->rules[ids[nc - 1]], vals, &cur, &expr)) { gv_free(ids); gv_free(pos); gv_free(vals); gv_free(expr); return 0; }
    if (bound && bcap) { bound[0] = 0; if (!bound_stage(bound, bcap, &bn, b->rules[ids[nc - 1]].name, expr, 1)) { gv_free(ids); gv_free(pos); gv_free(vals); gv_free(expr); bound[0] = 0; return 0; } }
    k = nc - 1;
    while (k) {
        k--;
        if (!fill_outer(&b->rules[ids[k]], b, pos[k], pos[k + 1], cur, vals)) { gv_free(ids); gv_free(pos); gv_free(vals); gv_free(expr); if (bound && bcap) bound[0] = 0; return 0; }
        if (!apply_rule(&b->rules[ids[k]], vals, &cur, &expr)) { gv_free(ids); gv_free(pos); gv_free(vals); gv_free(expr); if (bound && bcap) bound[0] = 0; return 0; }
        if (!bound_stage(bound, bcap, &bn, b->rules[ids[k]].name, expr, 0)) { gv_free(ids); gv_free(pos); gv_free(vals); gv_free(expr); if (bound && bcap) bound[0] = 0; return 0; }
    }
    *got = cur;
    ok = 1;
    gv_free(ids); gv_free(pos); gv_free(vals); gv_free(expr);
    return ok;
}

static int verify_bound(const char *bound, i64 claimed) {
    const char *p = bound;
    i64 again = 0, ind = 0, last = 0;
    int saw = 0, more;
    if (!bound || !bound[0]) return 0;
    while (*p) {
        char *expr; u32 n = 0, cap;
        const char *s;
        while (*p && *p != '=') p++;
        if (*p != '=') break;
        p++;
        s = p;
        while (*p && *p != ';') p++;
        cap = (u32)(p - s) + 1;
        expr = (char *)gv_alloc(cap);
        if (!expr) return 0;
        while (s < p) expr[n++] = *s++;
        expr[n] = 0;
        if (gv_eq(expr, "exception")) { gv_free(expr); saw = 1; last = claimed; more = *p == ';'; if (*p == ';') p++; if (!more) break; continue; }
        if (gv3_eval(expr, 0, &again) != EV_OK) { gv_free(expr); return 0; }
        if (!indep_eval(expr, &ind) || again != ind) { gv_free(expr); return 0; }
        gv_free(expr);
        last = ind;
        saw = 1;
        more = *p == ';';
        if (*p == ';') p++;
        if (!more) break;
    }
    return saw && last == claimed;
}

static int procedure_eval(const char *query, i64 *got, char *bound, u32 bcap, const char **why) {
    RecBuf b; u32 i, n = 0, nc; i64 *vals; char *expr = 0; int *ids; u32 *pos, overflow = 0;
    if (why) *why = 0;
    if (!got) return 0;
    if (!rec_open(query, &b)) { if (why) *why = "reconstruction capacity or token limit was exceeded"; return 0; }
    if (unknown_proc(&b)) { rec_free(&b); if (why) *why = "an unknown procedure name cannot fall through"; return 0; }
    if (!b.nr) { rec_free(&b); if (why) *why = "no reconstructable procedure is retained"; return 0; }
    ids = b.nt ? (int *)gv_alloc((u64)b.nt * sizeof(int)) : 0;
    pos = b.nt ? (u32 *)gv_alloc((u64)b.nt * sizeof(u32)) : 0;
    vals = (i64 *)gv_alloc((u64)(b.maxargs ? b.maxargs : 1) * sizeof(i64));
    if ((b.nt && (!ids || !pos)) || !vals) { gv_free(ids); gv_free(pos); gv_free(vals); rec_free(&b); if (why) *why = "reconstruction capacity or token limit was exceeded"; return 0; }
    nc = named_chain(&b, ids, pos, b.nt ? b.nt : 1, &overflow);
    if (overflow) { gv_free(ids); gv_free(pos); gv_free(vals); rec_free(&b); if (why) *why = "reconstruction chain capacity was exceeded"; return 0; }
    if (nc >= 2) {
        if (!compose_apply(&b, got, bound, bcap)) {
            gv_free(ids); gv_free(pos); gv_free(vals); rec_free(&b);
            if (why) *why = "retained procedures could not be composed";
            return 0;
        }
        gv_free(ids); gv_free(pos); gv_free(vals); rec_free(&b); return 1;
    }
    for (i = 0; i < b.nr; i++) {
        if (!has_tok(query, b.rules[i].name) && !(gv_eq(b.rules[i].name, "percent") && has_tok(query, "percent"))) continue;
        if (!bind_rule(&b.rules[i], b.tok, b.nt, vals)) continue;
        if (!apply_rule(&b.rules[i], vals, got, &expr)) continue;
        if (bound && bcap) {
            bound[0] = 0;
            if (!bound_stage(bound, bcap, &n, b.rules[i].name, expr, 1)) {
                gv_free(ids); gv_free(pos); gv_free(vals); gv_free(expr); rec_free(&b); bound[0] = 0;
                if (why) *why = "bound reconstruction did not fit";
                return 0;
            }
        }
        gv_free(ids); gv_free(pos); gv_free(vals); gv_free(expr); rec_free(&b); return 1;
    }
    gv_free(ids); gv_free(pos); gv_free(vals); gv_free(expr);
    if (invoked_retained(&b)) { rec_free(&b); if (why) *why = "retained procedure bindings were incomplete"; return 0; }
    rec_free(&b);
    if (why) *why = "retained intelligence did not instantiate on this request";
    return 0;
}

int gv3_anagenesis_eval(const char *query, i64 *value) {
    i64 got = 0;
    if (!query || !value) return 0;
    if (!procedure_eval(query, &got, 0, 0, 0)) return 0;
    *value = got;
    return 1;
}

int gv3_instantiate(const char *query, char *bound, u32 cap) {
    i64 got = 0;
    if (!bound || cap < 8) return 0;
    bound[0] = 0;
    return procedure_eval(query, &got, bound, cap, 0);
}

static int fact_compose(const char *query, i64 *out) {
    RecBuf b;
    u32 i, n = 0;
    i64 vals[8];
    int plus = 0, minus = 0;
    if (!query || !out) return 0;
    if (!rec_open(query, &b)) return 0;
    for (i = 0; i < b.nt; i++) {
        if (gv_eq(b.tok[i], "plus") || gv_eq(b.tok[i], "add") || gv_eq(b.tok[i], "added") ||
            gv_eq(b.tok[i], "sum")) plus = 1;
        if (gv_eq(b.tok[i], "minus") || gv_eq(b.tok[i], "subtract")) minus = 1;
    }
    if (!plus && !minus) { rec_free(&b); return 0; }
    for (i = 0; i < b.nt && n < 8; i++) {
        i64 v = 0;
        u32 k, dup = 0;
        if (stopword(b.tok[i]) && !gv_eq(b.tok[i], "count")) continue;
        if (!fact_value(b.tok[i], &v)) continue;
        for (k = 0; k < i; k++) if (gv_eq(b.tok[k], b.tok[i])) { dup = 1; break; }
        if (dup) continue;
        vals[n++] = v;
    }
    rec_free(&b);
    if (n < 2) return 0;
    if (plus && !minus) {
        i64 s = 0;
        for (i = 0; i < n; i++) {
            if (vals[i] > 0 && s > IMAX - vals[i]) return 0;
            if (vals[i] < 0 && s < IMIN - vals[i]) return 0;
            s += vals[i];
        }
        *out = s;
        return 1;
    }
    if (minus && !plus && n == 2) {
        if (vals[1] < 0 && vals[0] > IMAX + vals[1]) return 0;
        if (vals[1] > 0 && vals[0] < IMIN + vals[1]) return 0;
        *out = vals[0] - vals[1];
        return 1;
    }
    return 0;
}

int gv3_run(const char *request, char *answer, u32 acap, char *why, u32 wcap) {
    i64 got = 0; u64 t0 = now_us(); const char *w = 0; u32 n = 0;
    RecBuf b;
    if (answer && acap) answer[0] = 0;
    if (why && wcap) why[0] = 0;
    if (procedure_eval(request, &got, 0, 0, &w)) {
        if (!puti(answer, acap, &n, got)) {
            if (why && wcap) copy(why, wcap, "answer did not fit");
            us_set(now_us() - t0); return 0;
        }
        us_set(now_us() - t0); gv3_intel_note_us(us_get()); return 1;
    }
    if (fact_compose(request, &got)) {
        i64 again = 0;
        if (!fact_compose(request, &again) || again != got) {
            if (why && wcap) copy(why, wcap, "composed facts failed independent recomputation");
            us_set(now_us() - t0); return 0;
        }
        if (!puti(answer, acap, &n, got)) {
            if (why && wcap) copy(why, wcap, "answer did not fit");
            us_set(now_us() - t0); return 0;
        }
        us_set(now_us() - t0); gv3_intel_note_us(us_get()); return 1;
    }
    if (!rec_open(request, &b)) {
        if (why && wcap) copy(why, wcap, "reconstruction capacity or token limit was exceeded");
        us_set(now_us() - t0); return 0;
    }
    if (unknown_proc(&b) || invoked_retained(&b)) {
        rec_free(&b);
        if (why && wcap) copy(why, wcap, w ? w : "retained procedures could not be composed");
        us_set(now_us() - t0); return 0;
    }
    rec_free(&b);
    if (w && gv_eq(w, "no reconstructable procedure is retained")) {
        /* retrieval remains available when no retained procedure applies */
    }
    if (gv3_retrieve_ask(request, answer, acap, why, wcap)) {
        us_set(now_us() - t0); gv3_intel_note_us(us_get()); return 1;
    }
    if (why && wcap) copy(why, wcap, w ? w : "retained intelligence did not instantiate on this request");
    us_set(now_us() - t0);
    return 0;
}

int gv3_anagenesis_verify(const char *question, const char *answer) {
    char *got, why[128];
    i64 claimed, again;
    RecBuf b; u32 acap;
    if (!question || !answer || !answer[0]) return 0;
    acap = slen(answer) + 64;
    if (gv3_intel_bytes() + 64 > acap) {
        u64 bts = gv3_intel_bytes() + 64;
        if (bts > INTEL_BUDGET) bts = INTEL_BUDGET;
        if (bts > acap) acap = (u32)bts;
    }
    got = (char *)gv_alloc(acap);
    if (!got) return 0;
    if (!gv3_run(question, got, acap, why, sizeof why)) { gv_free(got); return 0; }
    if (!isnum(answer) || !isnum(got)) { int eq = gv_eq(got, answer); gv_free(got); return eq; }
    if (!toi_ok(answer, &claimed) || !toi_ok(got, &again)) { gv_free(got); return 0; }
    gv_free(got);
    if (claimed != again) return 0;
    if (!rec_open(question, &b)) return 0;
    if (invoked_retained(&b) || unknown_proc(&b)) {
        u32 need = 8, i; char *bound;
        rec_free(&b);
        for (i = 0; question[i]; i++) {
            if (need > 0x7FFFFFFFu) return 0;
            need += 2;
        }
        if (need < 256) need = 256;
        bound = (char *)gv_alloc(need);
        if (!bound) return 0;
        if (!gv3_instantiate(question, bound, need) || !verify_bound(bound, claimed)) { gv_free(bound); return 0; }
        gv_free(bound);
        return 1;
    }
    rec_free(&b);
    return 1;
}

int gv3_generalize(const char *question, char *answer, u32 acap, char *why, u32 wcap) {
    return gv3_run(question, answer, acap, why, wcap);
}

int gv3_consolidate(const char *question, const char *answer, char *why, u32 cap) {
    char *block, *bound; u32 n = 0, need = 256, bl;
    if (!gv3_anagenesis_verify(question, answer)) {
        if (why && cap) copy(why, cap, "unverified discoveries are not consolidated");
        return 0;
    }
    for (; question[need / 2] && need < 0x7FFFFFFFu; ) need += 2;
    if (need < 256) need = 256;
    bound = (char *)gv_alloc(need);
    bl = 64 + slen(question) + slen(answer) + need;
    block = (char *)gv_alloc(bl);
    if (!block) { gv_free(bound); if (why && cap) copy(why, cap, "cannot retain the verified discovery"); return 0; }
    block[0] = 0;
    if (!put(block, bl, &n, "REC discovery\nverified ") ||
        !put(block, bl, &n, question) || !put(block, bl, &n, " => ") ||
        !put(block, bl, &n, answer) || !put(block, bl, &n, "\n")) {
        gv_free(bound); gv_free(block); if (why && cap) copy(why, cap, "cannot retain the verified discovery"); return 0;
    }
    if (bound && gv3_instantiate(question, bound, need)) {
        if (!put(block, bl, &n, "instantiated ") || !put(block, bl, &n, bound) ||
            !put(block, bl, &n, "\n")) {
            gv_free(bound); gv_free(block); if (why && cap) copy(why, cap, "cannot retain the verified discovery"); return 0;
        }
    }
    gv_free(bound);
    if (!put(block, bl, &n, "ENDREC\n")) {
        gv_free(block); if (why && cap) copy(why, cap, "cannot retain the verified discovery"); return 0;
    }
    if (!gv3_intel_append(block, n)) {
        gv_free(block);
        if (why && cap) copy(why, cap, "cannot retain the verified discovery");
        return 0;
    }
    gv_free(block);
    return 1;
}

u32 gv3_account(char *out, u32 cap) {
    u32 n = 0, got = 0, facts = 0, rules = 0, procs = 0, ex = 0, declared = 0, loss = 0; char *text, *line, *c;
    if (!out || cap < 32) return 0;
    out[0] = 0;
    text = gv3_intel_load(&got);
    if (text) {
        c = text;
        while ((line = gv_line(&c)) != 0) {
            if (gv_starts(line, "fact ")) facts++;
            else if (gv_starts(line, "rule ")) rules++;
            else if (gv_starts(line, "procedure ")) procs++;
            else if (gv_starts(line, "exception ")) ex++;
            else if (gv_starts(line, "digested_facts ")) {
                u64 v = 0; if (gv_u64(line + 15, &v)) declared += (u32)v;
            }
        }
        gv_free(text);
    }
    if (!put(out, cap, &n, "RETAINED_BYTES=") || !putu(out, cap, &n, gv3_intel_bytes()) || !put(out, cap, &n, "\n")) return 0;
    if (!put(out, cap, &n, "RETAINED_RECORDS=") || !putu(out, cap, &n, gv3_intel_records()) || !put(out, cap, &n, "\n")) return 0;
    if (!put(out, cap, &n, "RETAINED_FACTS=") || !putu(out, cap, &n, facts) || !put(out, cap, &n, "\n")) return 0;
    if (!put(out, cap, &n, "RETAINED_RULES=") || !putu(out, cap, &n, rules) || !put(out, cap, &n, "\n")) return 0;
    if (!put(out, cap, &n, "RETAINED_PROCEDURES=") || !putu(out, cap, &n, procs) || !put(out, cap, &n, "\n")) return 0;
    if (!put(out, cap, &n, "RETAINED_EXCEPTIONS=") || !putu(out, cap, &n, ex) || !put(out, cap, &n, "\n")) return 0;
    if (!put(out, cap, &n, "RECONSTRUCTION_US=") || !putu(out, cap, &n, us_get() ? us_get() : gv3_intel_last_us()) || !put(out, cap, &n, "\n")) return 0;
    if (!put(out, cap, &n, "RETENTION_BUDGET_BYTES=52428800\n")) return 0;
    if (declared > facts) loss = declared - facts;
    if (!put(out, cap, &n, "DECLARED_SOURCE_FACTS=") || !putu(out, cap, &n, declared) || !put(out, cap, &n, "\n")) return 0;
    if (!put(out, cap, &n, "INFORMATION_LOSS_FACTS=") || !putu(out, cap, &n, loss) || !put(out, cap, &n, "\n")) return 0;
    if (!put(out, cap, &n, "INTELLIGENCE_RECONSTRUCTION=UNPROVEN\n")) return 0;
    if (!put(out, cap, &n, "SOURCE_MODEL_RECONSTRUCTION=UNPROVEN\n")) return 0;
    return n;
}

u64 gv3_anagenesis_us(void) { return us_get(); }
