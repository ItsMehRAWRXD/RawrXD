/* Recursive reverse reconstruction of one integer unknown.
   Inverse steps recover a candidate; gv3_eval independently verifies it.
   Nonunique, impossible, remainder, overflow and divide-by-zero fail closed. */
#include "gv3_reverse.h"

#define RV_NODES 64
#define RV_TEXT 192
#define IMAX 9223372036854775807LL
#define IMIN (-IMAX - 1)

enum { RN_NUM = 1, RN_UNK, RN_ADD, RN_SUB, RN_MUL, RN_DIV, RN_NEG };

typedef struct { u8 k; i64 v; unsigned short a; unsigned short b; } Rn;

static Rn g_n[RV_NODES];
static unsigned short g_nn;
static const char *g_p;
static int g_err;
static unsigned short g_unkn;

static int r_add(i64 a, i64 b, i64 *o) {
    if ((b > 0 && a > IMAX - b) || (b < 0 && a < IMIN - b)) return 0;
    *o = a + b; return 1;
}
static int r_sub(i64 a, i64 b, i64 *o) {
    if ((b < 0 && a > IMAX + b) || (b > 0 && a < IMIN + b)) return 0;
    *o = a - b; return 1;
}
static int r_mul(i64 a, i64 b, i64 *o) {
    u64 ua = a < 0 ? 0 - (u64)a : (u64)a, ub = b < 0 ? 0 - (u64)b : (u64)b;
    int neg = (a < 0) != (b < 0);
    u64 lim = neg ? (u64)IMAX + 1ull : (u64)IMAX;
    if (ub && ua > lim / ub) return 0;
    *o = (i64)(neg ? 0 - ua * ub : ua * ub);
    return 1;
}
static int r_div(i64 a, i64 b, i64 *o) {
    if (!b) return 0;
    if (a == IMIN && b == -1) return 0;
    *o = a / b; return 1;
}
static int r_neg(i64 v, i64 *o) {
    if (v == IMIN) return 0;
    *o = -v; return 1;
}

static void skip(void) { while (*g_p == ' ' || *g_p == '\t') g_p++; }

static unsigned short node(u8 k, i64 v, unsigned short a, unsigned short b) {
    if (g_nn >= RV_NODES) { g_err = RV_SYNTAX; return 0; }
    g_n[g_nn].k = k; g_n[g_nn].v = v; g_n[g_nn].a = a; g_n[g_nn].b = b;
    return g_nn++;
}

static unsigned short parse_expr(void);

static unsigned short parse_factor(void) {
    unsigned short n;
    i64 v = 0;
    int digits = 0, neg = 0;
    skip();
    if (*g_p == '+') g_p++;
    else if (*g_p == '-') { neg = 1; g_p++; }
    skip();
    if (*g_p == '(') {
        g_p++;
        n = parse_expr();
        skip();
        if (*g_p != ')') { g_err = RV_SYNTAX; return 0; }
        g_p++;
        if (neg) n = node(RN_NEG, 0, n, 0);
        return n;
    }
    if (*g_p == 'x' || *g_p == 'X' || *g_p == '?') {
        g_p++;
        g_unkn++;
        n = node(RN_UNK, 0, 0, 0);
        if (neg) n = node(RN_NEG, 0, n, 0);
        return n;
    }
    if (*g_p < '0' || *g_p > '9') { g_err = RV_SYNTAX; return 0; }
    while (*g_p >= '0' && *g_p <= '9') {
        int d = *g_p - '0';
        if (v > (IMAX - d) / 10) { g_err = RV_OVERFLOW; return 0; }
        v = v * 10 + d;
        digits = 1;
        g_p++;
    }
    if (!digits) { g_err = RV_SYNTAX; return 0; }
    if (neg) { if (!r_neg(v, &v)) { g_err = RV_OVERFLOW; return 0; } }
    return node(RN_NUM, v, 0, 0);
}

static unsigned short parse_term(void) {
    unsigned short n = parse_factor();
    for (;;) {
        unsigned short r;
        char op;
        skip();
        op = *g_p;
        if (op != '*' && op != '/') break;
        g_p++;
        r = parse_factor();
        n = node(op == '*' ? RN_MUL : RN_DIV, 0, n, r);
    }
    return n;
}

static unsigned short parse_expr(void) {
    unsigned short n = parse_term();
    for (;;) {
        unsigned short r;
        char op;
        skip();
        op = *g_p;
        if (op != '+' && op != '-') break;
        g_p++;
        r = parse_term();
        n = node(op == '+' ? RN_ADD : RN_SUB, 0, n, r);
    }
    return n;
}

static int has_unk(unsigned short i) {
    if (i >= g_nn) return 0;
    if (g_n[i].k == RN_UNK) return 1;
    if (g_n[i].k == RN_NUM) return 0;
    if (g_n[i].k == RN_NEG) return has_unk(g_n[i].a);
    return has_unk(g_n[i].a) || has_unk(g_n[i].b);
}

static int eval_known(unsigned short i, i64 *out) {
    i64 a = 0, b = 0, r = 0;
    if (i >= g_nn || !out) return RV_SYNTAX;
    if (g_n[i].k == RN_UNK) return RV_INSUFFICIENT;
    if (g_n[i].k == RN_NUM) { *out = g_n[i].v; return RV_OK; }
    if (g_n[i].k == RN_NEG) {
        int rc = eval_known(g_n[i].a, &a);
        if (rc != RV_OK) return rc;
        if (!r_neg(a, out)) return RV_OVERFLOW;
        return RV_OK;
    }
    {
        int rc = eval_known(g_n[i].a, &a);
        if (rc != RV_OK) return rc;
        rc = eval_known(g_n[i].b, &b);
        if (rc != RV_OK) return rc;
    }
    if (g_n[i].k == RN_ADD) { if (!r_add(a, b, &r)) return RV_OVERFLOW; }
    else if (g_n[i].k == RN_SUB) { if (!r_sub(a, b, &r)) return RV_OVERFLOW; }
    else if (g_n[i].k == RN_MUL) { if (!r_mul(a, b, &r)) return RV_OVERFLOW; }
    else if (g_n[i].k == RN_DIV) {
        if (!b) return RV_DIV0;
        if (!r_div(a, b, &r)) return RV_OVERFLOW;
    } else return RV_SYNTAX;
    *out = r;
    return RV_OK;
}

static int unique_div_left(i64 b, i64 t, i64 *x, int *amb) {
    /* x / b = t. Toward-zero division yields a range of width |b|. */
    i64 lo, hi, prod;
    *amb = 0;
    if (!b) return RV_DIV0;
    if (!r_mul(t, b, &prod)) return RV_OVERFLOW;
    if (b > 0 && t >= 0) { lo = prod; if (!r_add(prod, b - 1, &hi)) return RV_OVERFLOW; }
    else if (b > 0 && t < 0) { hi = prod; if (!r_sub(prod, b - 1, &lo)) return RV_OVERFLOW; }
    else if (b < 0 && t >= 0) { hi = prod; if (!r_add(prod, b + 1, &lo)) return RV_OVERFLOW; }
    else { lo = prod; if (!r_sub(prod, b + 1, &hi)) return RV_OVERFLOW; }
    if (lo > hi) { i64 tmp = lo; lo = hi; hi = tmp; }
    if (lo == hi) { *x = lo; return RV_OK; }
    *amb = 1;
    *x = lo;
    return RV_AMBIGUOUS;
}

static int unique_div_right(i64 a, i64 t, i64 *x) {
    /* a / x = t. Count matching nonzero divisors by scanning the feasible band. */
    i64 lo, hi, q, best = 0, span;
    u32 hits = 0;
    if (!t) return RV_AMBIGUOUS;
    if (!a) return t ? RV_IMPOSSIBLE : RV_AMBIGUOUS;
    if (!r_div(a, t, &q)) return RV_OVERFLOW;
    span = a < 0 ? -a : a;
    if (t < 0) { if (t == IMIN) return RV_OVERFLOW; }
    if (span > 100000) {
        i64 got;
        if (a % t) return RV_REMAINDER;
        if (!q || !r_div(a, q, &got) || got != t) return RV_IMPOSSIBLE;
        if ((q > IMIN && r_div(a, q - 1, &got) && got == t) ||
            (q < IMAX && r_div(a, q + 1, &got) && got == t))
            return RV_AMBIGUOUS;
        *x = q;
        return RV_OK;
    }
    lo = q - span;
    hi = q + span;
    if (lo > hi) { i64 tmp = lo; lo = hi; hi = tmp; }
    if (lo == IMIN) lo++;
    for (q = lo; q <= hi; q++) {
        i64 got;
        if (!q) continue;
        if (!r_div(a, q, &got)) continue;
        if (got == t) {
            hits++;
            best = q;
            if (hits > 1) return RV_AMBIGUOUS;
        }
        if (q == hi) break;
    }
    if (hits == 1) { *x = best; return RV_OK; }
    if (hits == 0) return (a % t) ? RV_REMAINDER : RV_IMPOSSIBLE;
    return RV_AMBIGUOUS;
}

static int reverse(unsigned short i, i64 target, i64 *unk) {
    i64 known = 0, next = 0;
    int rc, amb = 0;
    if (i >= g_nn) return RV_SYNTAX;
    if (g_n[i].k == RN_UNK) { *unk = target; return RV_OK; }
    if (g_n[i].k == RN_NUM) return g_n[i].v == target ? RV_OK : RV_IMPOSSIBLE;
    if (g_n[i].k == RN_NEG) {
        if (!r_neg(target, &next)) return RV_OVERFLOW;
        return reverse(g_n[i].a, next, unk);
    }
    if (has_unk(g_n[i].a) && has_unk(g_n[i].b)) {
        unsigned short a = g_n[i].a, b = g_n[i].b;
        i64 half = 0;
        u64 mag, root, sq;
        if (g_n[a].k != RN_UNK || g_n[b].k != RN_UNK) return RV_INSUFFICIENT;
        if (g_n[i].k == RN_ADD) {
            if (target % 2) return RV_REMAINDER;
            if (!r_div(target, 2, &half)) return RV_OVERFLOW;
            *unk = half;
            return RV_OK;
        }
        if (g_n[i].k == RN_SUB) return target ? RV_IMPOSSIBLE : RV_AMBIGUOUS;
        if (g_n[i].k == RN_MUL) {
            if (target < 0) return RV_IMPOSSIBLE;
            if (!target) { *unk = 0; return RV_OK; }
            mag = (u64)target;
            root = gv3_isqrt_u64(mag);
            if (root > 3037000499ull) return RV_OVERFLOW;
            sq = root * root;
            if (sq != mag) return RV_IMPOSSIBLE;
            return RV_AMBIGUOUS;
        }
        if (g_n[i].k == RN_DIV) return target == 1 ? RV_AMBIGUOUS : RV_IMPOSSIBLE;
        return RV_INSUFFICIENT;
    }
    if (g_n[i].k == RN_ADD) {
        if (has_unk(g_n[i].a)) {
            rc = eval_known(g_n[i].b, &known); if (rc != RV_OK) return rc;
            if (!r_sub(target, known, &next)) return RV_OVERFLOW;
            return reverse(g_n[i].a, next, unk);
        }
        rc = eval_known(g_n[i].a, &known); if (rc != RV_OK) return rc;
        if (!r_sub(target, known, &next)) return RV_OVERFLOW;
        return reverse(g_n[i].b, next, unk);
    }
    if (g_n[i].k == RN_SUB) {
        if (has_unk(g_n[i].a)) {
            rc = eval_known(g_n[i].b, &known); if (rc != RV_OK) return rc;
            if (!r_add(target, known, &next)) return RV_OVERFLOW;
            return reverse(g_n[i].a, next, unk);
        }
        rc = eval_known(g_n[i].a, &known); if (rc != RV_OK) return rc;
        if (!r_sub(known, target, &next)) return RV_OVERFLOW;
        return reverse(g_n[i].b, next, unk);
    }
    if (g_n[i].k == RN_MUL) {
        if (has_unk(g_n[i].a)) {
            rc = eval_known(g_n[i].b, &known); if (rc != RV_OK) return rc;
            if (!known) return target ? RV_IMPOSSIBLE : RV_AMBIGUOUS;
            if (target % known) return RV_REMAINDER;
            if (!r_div(target, known, &next)) return RV_OVERFLOW;
            return reverse(g_n[i].a, next, unk);
        }
        rc = eval_known(g_n[i].a, &known); if (rc != RV_OK) return rc;
        if (!known) return target ? RV_IMPOSSIBLE : RV_AMBIGUOUS;
        if (target % known) return RV_REMAINDER;
        if (!r_div(target, known, &next)) return RV_OVERFLOW;
        return reverse(g_n[i].b, next, unk);
    }
    if (g_n[i].k == RN_DIV) {
        if (has_unk(g_n[i].a)) {
            rc = eval_known(g_n[i].b, &known); if (rc != RV_OK) return rc;
            rc = unique_div_left(known, target, &next, &amb);
            if (rc != RV_OK) return rc;
            return reverse(g_n[i].a, next, unk);
        }
        rc = eval_known(g_n[i].a, &known); if (rc != RV_OK) return rc;
        rc = unique_div_right(known, target, &next);
        if (rc != RV_OK) return rc;
        return reverse(g_n[i].b, next, unk);
    }
    return RV_SYNTAX;
}

static int ieq_word(const char *s, const char *w) {
    while (*s && *w) {
        char a = *s, b = *w;
        if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
        if (a != b) return 0;
        s++; w++;
    }
    return !*w && (!*s || *s == ' ' || *s == '?' || *s == '=' || *s == '+' || *s == '-' || *s == '*' || *s == '/');
}

static int looks_reverse(const char *q) {
    int unk = 0, eq = 0, op = 0, digit = 0;
    const char *p = q;
    if (!q) return 0;
    while (*p) {
        if (*p >= '0' && *p <= '9') digit = 1;
        if (*p == '=' ) eq = 1;
        if (*p == '+' || *p == '*' || *p == '/' || *p == '-' || *p == '(') op = 1;
        if (*p == '?' || *p == 'x' || *p == 'X') unk = 1;
        p++;
    }
    p = q;
    while (*p) {
        if ((p == q || p[-1] == ' ') && ieq_word(p, "what")) unk = 1;
        if ((p == q || p[-1] == ' ') && (ieq_word(p, "equals") || ieq_word(p, "equal"))) eq = 1;
        if ((p == q || p[-1] == ' ') && (ieq_word(p, "plus") || ieq_word(p, "minus") || ieq_word(p, "times"))) op = 1;
        p++;
    }
    return unk && eq && op && digit;
}

static u32 put(char *d, u32 n, u32 cap, const char *s) {
    while (*s && n + 1 < cap) d[n++] = *s++;
    d[n] = 0;
    return n;
}

static int query_has_symbol_unk(const char *q) {
    const char *p = q, *last = 0;
    if (!q) return 0;
    while (*p) {
        if (*p != ' ' && *p != '\t') last = p;
        p++;
    }
    p = q;
    while (*p) {
        if (*p == 'x' || *p == 'X') return 1;
        if (*p == '?' && p != last) return 1;
        p++;
    }
    return 0;
}

static int filler_word(const char *p) {
    return ieq_word(p, "is") || ieq_word(p, "if") || ieq_word(p, "the") || ieq_word(p, "a") ||
           ieq_word(p, "an") || ieq_word(p, "find") || ieq_word(p, "solve") || ieq_word(p, "for") ||
           ieq_word(p, "when") || ieq_word(p, "then") || ieq_word(p, "of") || ieq_word(p, "to") ||
           ieq_word(p, "value") || ieq_word(p, "number");
}

static int math_token(const char *p) {
    if (!p || !*p) return 0;
    if ((*p >= '0' && *p <= '9') || *p == '+' || *p == '-' || *p == '*' || *p == '/' ||
        *p == '(' || *p == ')' || *p == 'x' || *p == 'X' || *p == '?') return 1;
    return ieq_word(p, "what") || ieq_word(p, "unknown") || ieq_word(p, "plus") ||
           ieq_word(p, "minus") || ieq_word(p, "times");
}

static int reserved_reverse_word(const char *s, u32 n) {
    char tmp[24];
    u32 i;
    if (!s || !n || n >= sizeof tmp) return 0;
    for (i = 0; i < n; i++) {
        char c = s[i];
        tmp[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    }
    tmp[n] = 0;
    if (n == 1 && (tmp[0] == 'x' || tmp[0] == '?')) return 1;
    return math_token(tmp) || filler_word(tmp) || ieq_word(tmp, "equals") || ieq_word(tmp, "equal") ||
           ieq_word(tmp, "nonnegative") || ieq_word(tmp, "non") || ieq_word(tmp, "negative") ||
           ieq_word(tmp, "hold") || ieq_word(tmp, "train") || ieq_word(tmp, "observe") ||
           ieq_word(tmp, "after") || ieq_word(tmp, "on") || ieq_word(tmp, "and") || ieq_word(tmp, "or");
}

static int has_foreign_name(const char *q) {
    u32 i = 0;
    if (!q) return 0;
    while (q[i]) {
        u32 n = 0, start;
        char c = q[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_')) { i++; continue; }
        start = i;
        while (q[i] && (((q[i] >= 'a' && q[i] <= 'z') || (q[i] >= 'A' && q[i] <= 'Z') ||
                         (q[i] >= '0' && q[i] <= '9') || q[i] == '_'))) {
            i++; n++;
        }
        if (!reserved_reverse_word(q + start, n)) return 1;
    }
    return 0;
}

static int emit_math(const char *p, char *eq, u32 *n, u32 cap, int map_what) {
    if (*p >= '0' && *p <= '9') {
        while (*p >= '0' && *p <= '9') {
            if (*n + 1 >= cap) return 0;
            eq[(*n)++] = *p++;
        }
        return 1;
    }
    if (*p == '+' || *p == '-' || *p == '*' || *p == '/' || *p == '(' || *p == ')') {
        if (*n + 1 >= cap) return 0;
        eq[(*n)++] = *p;
        return 1;
    }
    if (*p == 'x' || *p == 'X' || *p == '?') {
        if (*n + 1 >= cap) return 0;
        eq[(*n)++] = 'x';
        return 1;
    }
    if ((ieq_word(p, "what") || ieq_word(p, "unknown")) && map_what) {
        if (*n + 1 >= cap) return 0;
        eq[(*n)++] = 'x';
        return 1;
    }
    if (ieq_word(p, "plus")) { if (*n + 1 >= cap) return 0; eq[(*n)++] = '+'; return 1; }
    if (ieq_word(p, "minus")) { if (*n + 1 >= cap) return 0; eq[(*n)++] = '-'; return 1; }
    if (ieq_word(p, "times")) { if (*n + 1 >= cap) return 0; eq[(*n)++] = '*'; return 1; }
    return 0;
}

static const char *next_tok(const char *p, const char **start, u32 *len) {
    while (*p == ' ' || *p == '\t' || *p == ',' || *p == '.') p++;
    *start = p;
    if (!*p) { *len = 0; return p; }
    if ((*p >= '0' && *p <= '9') || *p == '+' || *p == '-' || *p == '*' || *p == '/' ||
        *p == '(' || *p == ')' || *p == '=' || *p == 'x' || *p == 'X' || *p == '?') {
        *len = 1;
        return p + 1;
    }
    while (*p && *p != ' ' && *p != '\t' && *p != '=' && *p != '?' && *p != '.') p++;
    *len = (u32)(p - *start);
    return p;
}

static int tok_eq(const char *s, u32 n, const char *w) {
    u32 i = 0;
    while (w[i]) {
        char a, b;
        if (i >= n) return 0;
        a = s[i]; b = w[i];
        if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
        if (a != b) return 0;
        i++;
    }
    return i == n;
}

static int normalize(const char *q, char *eq, u32 cap) {
    const char *p = q, *eqpos = 0;
    const char *toks[48];
    u32 lens[48], nt = 0, i, n = 0, left0;
    int map_what, seen_eq = 0;
    if (!q || !eq || cap < 8) return 0;
    map_what = !query_has_symbol_unk(q);
    while (*p) {
        const char *st; u32 ln;
        p = next_tok(p, &st, &ln);
        if (!ln) break;
        if (ln == 1 && st[0] == '=') { eqpos = st; seen_eq = 1; break; }
        if (tok_eq(st, ln, "equals") || tok_eq(st, ln, "equal")) { eqpos = st; seen_eq = 1; break; }
        if (nt < 48) { toks[nt] = st; lens[nt] = ln; nt++; }
    }
    if (!seen_eq) return 0;
    left0 = 0;
    i = nt;
    while (i) {
        const char *st = toks[i - 1];
        char tmp[24];
        u32 k;
        i--;
        if (lens[i] >= sizeof tmp) { left0 = i + 1; break; }
        for (k = 0; k < lens[i]; k++) tmp[k] = st[k];
        tmp[lens[i]] = 0;
        if (!math_token(tmp) && !(map_what && (tok_eq(st, lens[i], "what") || tok_eq(st, lens[i], "unknown")))) {
            left0 = i + 1;
            break;
        }
        left0 = i;
    }
    for (i = left0; i < nt; i++) {
        char tmp[24];
        u32 k;
        if (lens[i] >= sizeof tmp) return 0;
        for (k = 0; k < lens[i]; k++) tmp[k] = toks[i][k];
        tmp[lens[i]] = 0;
        if (!emit_math(tmp, eq, &n, cap, map_what)) return 0;
    }
    if (n + 1 >= cap) return 0;
    eq[n++] = '=';
    p = eqpos;
    if (*p == '=') p++;
    else while (*p && *p != ' ' && *p != '\t') p++;
    while (*p) {
        const char *st; u32 ln;
        char tmp[24];
        u32 k;
        p = next_tok(p, &st, &ln);
        if (!ln) break;
        if (ln >= sizeof tmp) break;
        for (k = 0; k < ln; k++) tmp[k] = st[k];
        tmp[ln] = 0;
        if (ln == 1 && st[0] == '?') break;
        if (!math_token(tmp) && !(map_what && (tok_eq(st, ln, "what") || tok_eq(st, ln, "unknown")))) break;
        if (!emit_math(tmp, eq, &n, cap, map_what)) return 0;
    }
    eq[n] = 0;
    return n > 1;
}

static void i64_txt(i64 v, char *out, u32 cap) {
    char t[24];
    int i = 24;
    u32 n = 0;
    u64 x;
    int neg = 0;
    if (!out || cap < 2) return;
    if (v == IMIN) {
        const char *s = "-9223372036854775808";
        while (*s && n + 1 < cap) out[n++] = *s++;
        out[n] = 0;
        return;
    }
    if (v < 0) { neg = 1; x = (u64)(-v); }
    else x = (u64)v;
    if (!x) { out[0] = '0'; out[1] = 0; return; }
    while (x && i) { t[--i] = (char)('0' + (x % 10)); x /= 10; }
    if (neg && n + 1 < cap) out[n++] = '-';
    while (i < 24 && n + 1 < cap) out[n++] = t[i++];
    out[n] = 0;
}

static int subst_eval(const char *side, i64 x, i64 *out) {
    char buf[RV_TEXT], num[24];
    u32 n = 0;
    i64_txt(x, num, sizeof num);
    while (*side && n + 1 < sizeof buf) {
        if (*side == 'x' || *side == 'X') {
            const char *q = num;
            if (*q == '-') { if (n + 1 >= sizeof buf) return RV_OVERFLOW; buf[n++] = *q++; }
            while (*q) { if (n + 1 >= sizeof buf) return RV_OVERFLOW; buf[n++] = *q++; }
            side++;
            continue;
        }
        buf[n++] = *side++;
    }
    buf[n] = 0;
    {
        int rc = gv3_eval(buf, 0, out);
        if (rc == EV_OVERFLOW) return RV_OVERFLOW;
        if (rc == EV_DIV0) return RV_DIV0;
        if (rc != EV_OK) return RV_VERIFY;
    }
    return RV_OK;
}

static const char *status_text(int rc) {
    if (rc == RV_AMBIGUOUS) return "FAIL_CLOSED reverse reconstruction is ambiguous.";
    if (rc == RV_IMPOSSIBLE) return "FAIL_CLOSED reverse reconstruction is impossible.";
    if (rc == RV_OVERFLOW) return "FAIL_CLOSED reverse reconstruction overflowed.";
    if (rc == RV_DIV0) return "FAIL_CLOSED reverse reconstruction divided by zero.";
    if (rc == RV_REMAINDER) return "FAIL_CLOSED reverse reconstruction left a remainder.";
    if (rc == RV_INSUFFICIENT) return "FAIL_CLOSED reverse reconstruction needs more information.";
    if (rc == RV_VERIFY) return "FAIL_CLOSED independent reverse verification disagreed.";
    return "FAIL_CLOSED reverse reconstruction could not parse the equation.";
}

int gv3_reverse_query(const char *q, char *out, u32 cap) {
    char eq[RV_TEXT], lefts[RV_TEXT], rights[RV_TEXT];
    unsigned short L, R;
    i64 lv = 0, rv = 0, unk = 0, chkL = 0, chkR = 0;
    int rc;
    u32 i = 0, n = 0;
    char num[24];
    if (!out || cap < 8) return RV_SYNTAX;
    out[0] = 0;
    if (!looks_reverse(q)) return RV_NONE;
    if (has_foreign_name(q)) return RV_NONE;
    if (!normalize(q, eq, sizeof eq)) {
        put(out, 0, cap, status_text(RV_SYNTAX));
        return RV_SYNTAX;
    }
    while (eq[i] && eq[i] != '=') { if (n + 1 < sizeof lefts) lefts[n++] = eq[i]; i++; }
    lefts[n] = 0;
    if (eq[i] != '=') { put(out, 0, cap, status_text(RV_SYNTAX)); return RV_SYNTAX; }
    i++;
    n = 0;
    while (eq[i]) { if (n + 1 < sizeof rights) rights[n++] = eq[i]; i++; }
    rights[n] = 0;
    g_nn = 0; g_err = 0; g_unkn = 0; g_p = lefts;
    L = parse_expr();
    skip();
    if (g_err || *g_p) { put(out, 0, cap, status_text(g_err ? g_err : RV_SYNTAX)); return g_err ? g_err : RV_SYNTAX; }
    g_p = rights;
    R = parse_expr();
    skip();
    if (g_err || *g_p) { put(out, 0, cap, status_text(g_err ? g_err : RV_SYNTAX)); return g_err ? g_err : RV_SYNTAX; }
    if (g_unkn == 0) return RV_NONE;
    if (g_unkn > 1 && !(has_unk(L) && !has_unk(R)) && !(!has_unk(L) && has_unk(R))) {
        put(out, 0, cap, status_text(RV_INSUFFICIENT));
        return RV_INSUFFICIENT;
    }
    if (has_unk(L) && has_unk(R)) {
        put(out, 0, cap, status_text(RV_INSUFFICIENT));
        return RV_INSUFFICIENT;
    }
    if (has_unk(L)) {
        rc = eval_known(R, &rv);
        if (rc != RV_OK) { put(out, 0, cap, status_text(rc)); return rc; }
        rc = reverse(L, rv, &unk);
    } else {
        rc = eval_known(L, &lv);
        if (rc != RV_OK) { put(out, 0, cap, status_text(rc)); return rc; }
        rc = reverse(R, lv, &unk);
    }
    if (rc != RV_OK) { put(out, 0, cap, status_text(rc)); return rc; }
    rc = subst_eval(lefts, unk, &chkL);
    if (rc != RV_OK) { put(out, 0, cap, status_text(rc)); return rc; }
    rc = subst_eval(rights, unk, &chkR);
    if (rc != RV_OK) { put(out, 0, cap, status_text(rc)); return rc; }
    if (chkL != chkR) { put(out, 0, cap, status_text(RV_VERIFY)); return RV_VERIFY; }
    i64_txt(unk, num, sizeof num);
    n = put(out, 0, cap, num);
    put(out, n, cap, ".");
    return RV_OK;
}
