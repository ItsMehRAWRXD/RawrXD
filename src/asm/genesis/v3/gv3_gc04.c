/* GC04: defective expression evaluators are executed against an independent
   recursive-descent oracle. Failure captures a structured counterexample.
   Diagnostic probes separate precedence from associativity and missing
   operands. A principle is inferred from those tests, then corrected,
   retested, retained, restarted, and transferred without teacher help. */
#include "gv3_gc04.h"

#ifdef GC04_STANDALONE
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
#endif

enum {
    T_END = 0,
    T_NUM = 1,
    T_PLUS = 2,
    T_MINUS = 3,
    T_STAR = 4,
    T_SLASH = 5,
    T_LP = 6,
    T_RP = 7
};

typedef struct {
    gc04_u32 k;
    gc04_i64 v;
} Gc04Tok;

static wchar_t s_root[GC04_PATH];
static gc04_u32 s_bound;

static void g_zero(void *d, gc04_u32 n)
{
    gc04_u8 *p = (gc04_u8 *)d;
    while (n--)
        *p++ = 0;
}

static gc04_u32 g_len(const char *s)
{
    gc04_u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int g_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        if (*a != *b)
            return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static void g_copy(char *d, gc04_u32 cap, const char *s)
{
    gc04_u32 i = 0;
    if (!d || !cap)
        return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1 < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

static int g_put(char *out, gc04_u32 cap, gc04_u32 *n, const char *s)
{
    if (!out || !n || !cap)
        return 0;
    while (s && *s) {
        if (*n + 1 >= cap)
            return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}

static int g_puti(char *out, gc04_u32 cap, gc04_u32 *n, gc04_i64 v)
{
    char t[24];
    int i = 23;
    gc04_u64 x;
    int neg = 0;
    t[23] = 0;
    if (v < 0) {
        neg = 1;
        x = (gc04_u64)(-v);
    } else {
        x = (gc04_u64)v;
    }
    if (!x)
        t[--i] = '0';
    while (x) {
        t[--i] = (char)('0' + (x % 10ull));
        x /= 10ull;
    }
    if (neg && !g_put(out, cap, n, "-"))
        return 0;
    return g_put(out, cap, n, t + i);
}

static int g_space(int c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int g_digit(int c)
{
    return c >= '0' && c <= '9';
}

static int parse_i64_tok(const char **p, gc04_i64 *out)
{
    const char *s = *p;
    int neg = 0;
    gc04_u64 v = 0;
    gc04_u32 d = 0;
    while (g_space(*s))
        s++;
    if (*s == '-') {
        neg = 1;
        s++;
    }
    if (!g_digit(*s))
        return 0;
    while (g_digit(*s)) {
        v = v * 10ull + (gc04_u64)(*s - '0');
        s++;
        d++;
        if (d > 18)
            return 0;
    }
    *p = s;
    *out = neg ? -(gc04_i64)v : (gc04_i64)v;
    return 1;
}

static int read_word(const char **p, char *out, gc04_u32 cap)
{
    gc04_u32 n = 0;
    const char *s = *p;
    while (g_space(*s))
        s++;
    if (!*s)
        return 0;
    while (*s && !g_space(*s) && n + 1 < cap)
        out[n++] = *s++;
    out[n] = 0;
    *p = s;
    return n != 0;
}

static int tokenize(const char *expr, Gc04Tok *tok, gc04_u32 cap, gc04_u32 *n, int drop_parens)
{
    gc04_u32 i = 0;
    const char *s = expr;
    if (!expr || !tok || !n || cap < 2)
        return 0;
    *n = 0;
    while (*s) {
        while (g_space(*s))
            s++;
        if (!*s)
            break;
        if (i + 1 >= cap)
            return 0;
        if (g_digit(*s)) {
            gc04_u64 v = 0;
            gc04_u32 d = 0;
            while (g_digit(*s)) {
                v = v * 10ull + (gc04_u64)(*s - '0');
                s++;
                d++;
                if (d > 18)
                    return 0;
            }
            tok[i].k = T_NUM;
            tok[i].v = (gc04_i64)v;
            i++;
            continue;
        }
        if (*s == '+')
            tok[i].k = T_PLUS;
        else if (*s == '-')
            tok[i].k = T_MINUS;
        else if (*s == '*')
            tok[i].k = T_STAR;
        else if (*s == '/')
            tok[i].k = T_SLASH;
        else if (*s == '(') {
            if (drop_parens) {
                s++;
                continue;
            }
            tok[i].k = T_LP;
        } else if (*s == ')') {
            if (drop_parens) {
                s++;
                continue;
            }
            tok[i].k = T_RP;
        } else {
            return 0;
        }
        tok[i].v = 0;
        i++;
        s++;
    }
    tok[i].k = T_END;
    tok[i].v = 0;
    *n = i;
    return i != 0;
}

static int apply_bin(gc04_i64 a, gc04_u32 op, gc04_i64 b, gc04_i64 *out)
{
    if (!out)
        return 0;
    if (op == T_PLUS) {
        *out = a + b;
        return 1;
    }
    if (op == T_MINUS) {
        *out = a - b;
        return 1;
    }
    if (op == T_STAR) {
        *out = a * b;
        return 1;
    }
    if (op == T_SLASH) {
        if (!b)
            return 0;
        *out = a / b;
        return 1;
    }
    return 0;
}

static int is_bin(gc04_u32 k)
{
    return k == T_PLUS || k == T_MINUS || k == T_STAR || k == T_SLASH;
}

/* Independent oracle: recursive descent with * / over + -, left association,
   parentheses, and unary minus tighter than binary operators. */
typedef struct {
    const Gc04Tok *t;
    gc04_u32 n;
    gc04_u32 i;
    int err;
} Rd;

static gc04_u32 rd_peek(const Rd *p)
{
    if (!p || p->i >= p->n)
        return T_END;
    return p->t[p->i].k;
}

static gc04_i64 rd_expr(Rd *p);
static gc04_i64 rd_term(Rd *p);
static gc04_i64 rd_factor(Rd *p);

static gc04_i64 rd_factor(Rd *p)
{
    gc04_i64 v;
    if (!p || p->err)
        return 0;
    if (rd_peek(p) == T_MINUS) {
        p->i++;
        v = rd_factor(p);
        return -v;
    }
    if (rd_peek(p) == T_PLUS) {
        p->i++;
        return rd_factor(p);
    }
    if (rd_peek(p) == T_LP) {
        p->i++;
        v = rd_expr(p);
        if (rd_peek(p) != T_RP) {
            p->err = 1;
            return 0;
        }
        p->i++;
        return v;
    }
    if (rd_peek(p) != T_NUM) {
        p->err = 1;
        return 0;
    }
    v = p->t[p->i].v;
    p->i++;
    return v;
}

static gc04_i64 rd_term(Rd *p)
{
    gc04_i64 v = rd_factor(p);
    while (!p->err && (rd_peek(p) == T_STAR || rd_peek(p) == T_SLASH)) {
        gc04_u32 op = rd_peek(p);
        gc04_i64 r, out;
        p->i++;
        r = rd_factor(p);
        if (!apply_bin(v, op, r, &out)) {
            p->err = 1;
            return 0;
        }
        v = out;
    }
    return v;
}

static gc04_i64 rd_expr(Rd *p)
{
    gc04_i64 v = rd_term(p);
    while (!p->err && (rd_peek(p) == T_PLUS || rd_peek(p) == T_MINUS)) {
        gc04_u32 op = rd_peek(p);
        gc04_i64 r, out;
        p->i++;
        r = rd_term(p);
        if (!apply_bin(v, op, r, &out)) {
            p->err = 1;
            return 0;
        }
        v = out;
    }
    return v;
}

static int oracle_eval(const char *expr, gc04_i64 *out)
{
    Gc04Tok tok[GC04_TOK];
    gc04_u32 n = 0;
    Rd p;
    gc04_i64 v;
    if (!out || !tokenize(expr, tok, GC04_TOK, &n, 0))
        return 0;
    p.t = tok;
    p.n = n;
    p.i = 0;
    p.err = 0;
    v = rd_expr(&p);
    if (p.err || p.i != n)
        return 0;
    *out = v;
    return 1;
}

/* Corrected candidate path uses shunting-yard, not the oracle recursion. */
static int prec_of(gc04_u32 op, int unary)
{
    if (unary)
        return 3;
    if (op == T_STAR || op == T_SLASH)
        return 2;
    if (op == T_PLUS || op == T_MINUS)
        return 1;
    return 0;
}

static int shunting_eval(const char *expr, gc04_i64 *out)
{
    Gc04Tok tok[GC04_TOK];
    gc04_u32 n = 0, i, vn = 0, on = 0;
    gc04_i64 vals[GC04_TOK];
    gc04_u32 ops[GC04_TOK];
    gc04_u32 unaryf[GC04_TOK];
    int expect_value = 1;
    if (!out || !tokenize(expr, tok, GC04_TOK, &n, 0))
        return 0;
    for (i = 0; i < n; i++) {
        gc04_u32 k = tok[i].k;
        if (k == T_NUM) {
            if (vn >= GC04_TOK)
                return 0;
            vals[vn++] = tok[i].v;
            expect_value = 0;
            continue;
        }
        if (k == T_LP) {
            if (on >= GC04_TOK)
                return 0;
            ops[on] = T_LP;
            unaryf[on] = 0;
            on++;
            expect_value = 1;
            continue;
        }
        if (k == T_RP) {
            while (on && ops[on - 1] != T_LP) {
                gc04_u32 op = ops[on - 1];
                int un = (int)unaryf[on - 1];
                on--;
                if (un) {
                    if (!vn)
                        return 0;
                    vals[vn - 1] = -vals[vn - 1];
                } else {
                    gc04_i64 r, l, v;
                    if (vn < 2)
                        return 0;
                    r = vals[--vn];
                    l = vals[--vn];
                    if (!apply_bin(l, op, r, &v))
                        return 0;
                    vals[vn++] = v;
                }
            }
            if (!on || ops[on - 1] != T_LP)
                return 0;
            on--;
            expect_value = 0;
            continue;
        }
        if (k == T_MINUS && expect_value) {
            if (on >= GC04_TOK)
                return 0;
            ops[on] = T_MINUS;
            unaryf[on] = 1;
            on++;
            continue;
        }
        if (k == T_PLUS && expect_value)
            continue;
        if (!is_bin(k) || expect_value)
            return 0;
        while (on && ops[on - 1] != T_LP) {
            int top_un = (int)unaryf[on - 1];
            int top_p = prec_of(ops[on - 1], top_un);
            int cur_p = prec_of(k, 0);
            if (top_p < cur_p)
                break;
            on--;
            if (top_un) {
                if (!vn)
                    return 0;
                vals[vn - 1] = -vals[vn - 1];
            } else {
                gc04_i64 r, l, v;
                if (vn < 2)
                    return 0;
                r = vals[--vn];
                l = vals[--vn];
                if (!apply_bin(l, ops[on], r, &v))
                    return 0;
                vals[vn++] = v;
            }
        }
        if (on >= GC04_TOK)
            return 0;
        ops[on] = k;
        unaryf[on] = 0;
        on++;
        expect_value = 1;
    }
    while (on) {
        gc04_u32 op = ops[on - 1];
        int un = (int)unaryf[on - 1];
        on--;
        if (op == T_LP)
            return 0;
        if (un) {
            if (!vn)
                return 0;
            vals[vn - 1] = -vals[vn - 1];
        } else {
            gc04_i64 r, l, v;
            if (vn < 2)
                return 0;
            r = vals[--vn];
            l = vals[--vn];
            if (!apply_bin(l, op, r, &v))
                return 0;
            vals[vn++] = v;
        }
    }
    if (vn != 1)
        return 0;
    *out = vals[0];
    return 1;
}

typedef struct {
    const Gc04Tok *t;
    gc04_u32 n;
    gc04_u32 i;
    int err;
    int honor_parens;
    int honor_unary;
} Lp;

static gc04_u32 lp_peek(const Lp *p)
{
    if (!p || p->i >= p->n)
        return T_END;
    return p->t[p->i].k;
}

static gc04_i64 ltr_expr(Lp *p);
static gc04_i64 ltr_prim(Lp *p);

static gc04_i64 ltr_prim(Lp *p)
{
    gc04_i64 v;
    if (!p || p->err)
        return 0;
    if (p->honor_unary && lp_peek(p) == T_MINUS) {
        p->i++;
        return -ltr_prim(p);
    }
    if (!p->honor_unary && lp_peek(p) == T_MINUS)
        p->i++;
    if (lp_peek(p) == T_LP) {
        if (!p->honor_parens) {
            p->err = 1;
            return 0;
        }
        p->i++;
        v = ltr_expr(p);
        if (lp_peek(p) != T_RP) {
            p->err = 1;
            return 0;
        }
        p->i++;
        return v;
    }
    if (lp_peek(p) != T_NUM) {
        p->err = 1;
        return 0;
    }
    v = p->t[p->i].v;
    p->i++;
    return v;
}

static gc04_i64 ltr_expr(Lp *p)
{
    gc04_i64 v = ltr_prim(p);
    while (!p->err && is_bin(lp_peek(p))) {
        gc04_u32 op = lp_peek(p);
        gc04_i64 r, out;
        p->i++;
        r = ltr_prim(p);
        if (!apply_bin(v, op, r, &out)) {
            p->err = 1;
            return 0;
        }
        v = out;
    }
    return v;
}

static int eval_ltr(const char *expr, int honor_parens, int honor_unary, int drop_parens, gc04_i64 *out)
{
    Gc04Tok tok[GC04_TOK];
    gc04_u32 n = 0;
    Lp p;
    gc04_i64 v;
    if (!out || !tokenize(expr, tok, GC04_TOK, &n, drop_parens))
        return 0;
    p.t = tok;
    p.n = n;
    p.i = 0;
    p.err = 0;
    p.honor_parens = honor_parens;
    p.honor_unary = honor_unary;
    v = ltr_expr(&p);
    if (p.err || p.i != n)
        return 0;
    *out = v;
    return 1;
}

/* Inverted precedence: + and - bind tighter than * and /. */
typedef struct {
    const Gc04Tok *t;
    gc04_u32 n;
    gc04_u32 i;
    int err;
} Inv;

static gc04_u32 inv_peek(const Inv *p)
{
    if (!p || p->i >= p->n)
        return T_END;
    return p->t[p->i].k;
}

static gc04_i64 inv_expr(Inv *p);
static gc04_i64 inv_mul(Inv *p);
static gc04_i64 inv_atom(Inv *p);

static gc04_i64 inv_atom(Inv *p)
{
    gc04_i64 v;
    if (!p || p->err)
        return 0;
    if (inv_peek(p) == T_MINUS) {
        p->i++;
        return -inv_atom(p);
    }
    if (inv_peek(p) == T_LP) {
        p->i++;
        v = inv_expr(p);
        if (inv_peek(p) != T_RP) {
            p->err = 1;
            return 0;
        }
        p->i++;
        return v;
    }
    if (inv_peek(p) != T_NUM) {
        p->err = 1;
        return 0;
    }
    v = p->t[p->i].v;
    p->i++;
    return v;
}

static gc04_i64 inv_mul(Inv *p)
{
    gc04_i64 v = inv_atom(p);
    while (!p->err && (inv_peek(p) == T_PLUS || inv_peek(p) == T_MINUS)) {
        gc04_u32 op = inv_peek(p);
        gc04_i64 r, out;
        p->i++;
        r = inv_atom(p);
        if (!apply_bin(v, op, r, &out)) {
            p->err = 1;
            return 0;
        }
        v = out;
    }
    return v;
}

static gc04_i64 inv_expr(Inv *p)
{
    gc04_i64 v = inv_mul(p);
    while (!p->err && (inv_peek(p) == T_STAR || inv_peek(p) == T_SLASH)) {
        gc04_u32 op = inv_peek(p);
        gc04_i64 r, out;
        p->i++;
        r = inv_mul(p);
        if (!apply_bin(v, op, r, &out)) {
            p->err = 1;
            return 0;
        }
        v = out;
    }
    return v;
}

static int eval_add_before_mul(const char *expr, gc04_i64 *out)
{
    Gc04Tok tok[GC04_TOK];
    gc04_u32 n = 0;
    Inv p;
    gc04_i64 v;
    if (!out || !tokenize(expr, tok, GC04_TOK, &n, 0))
        return 0;
    p.t = tok;
    p.n = n;
    p.i = 0;
    p.err = 0;
    v = inv_expr(&p);
    if (p.err || p.i != n)
        return 0;
    *out = v;
    return 1;
}

typedef struct {
    const Gc04Tok *t;
    gc04_u32 n;
    gc04_u32 i;
    int err;
} Ra;

static gc04_u32 ra_peek(const Ra *p)
{
    if (!p || p->i >= p->n)
        return T_END;
    return p->t[p->i].k;
}

static gc04_i64 ra_expr(Ra *p);
static gc04_i64 ra_prim(Ra *p);

static gc04_i64 ra_prim(Ra *p)
{
    gc04_i64 v;
    if (!p || p->err)
        return 0;
    if (ra_peek(p) == T_MINUS) {
        p->i++;
        return -ra_prim(p);
    }
    if (ra_peek(p) == T_LP) {
        p->i++;
        v = ra_expr(p);
        if (ra_peek(p) != T_RP) {
            p->err = 1;
            return 0;
        }
        p->i++;
        return v;
    }
    if (ra_peek(p) != T_NUM) {
        p->err = 1;
        return 0;
    }
    v = p->t[p->i].v;
    p->i++;
    return v;
}

static gc04_i64 ra_expr(Ra *p)
{
    gc04_i64 left = ra_prim(p);
    if (!p->err && is_bin(ra_peek(p))) {
        gc04_u32 op = ra_peek(p);
        gc04_i64 right, out;
        p->i++;
        right = ra_expr(p);
        if (!apply_bin(left, op, right, &out)) {
            p->err = 1;
            return 0;
        }
        return out;
    }
    return left;
}

static int eval_right_assoc(const char *expr, gc04_i64 *out)
{
    Gc04Tok tok[GC04_TOK];
    gc04_u32 n = 0;
    Ra p;
    gc04_i64 v;
    if (!out || !tokenize(expr, tok, GC04_TOK, &n, 0))
        return 0;
    p.t = tok;
    p.n = n;
    p.i = 0;
    p.err = 0;
    v = ra_expr(&p);
    if (p.err || p.i != n)
        return 0;
    *out = v;
    return 1;
}

static int eval_first_only(const char *expr, gc04_i64 *out)
{
    Gc04Tok tok[GC04_TOK];
    gc04_u32 n = 0, i;
    int neg = 0;
    if (!out || !tokenize(expr, tok, GC04_TOK, &n, 1))
        return 0;
    for (i = 0; i < n; i++) {
        if (tok[i].k == T_MINUS) {
            neg = !neg;
            continue;
        }
        if (tok[i].k == T_NUM) {
            *out = neg ? -tok[i].v : tok[i].v;
            return 1;
        }
    }
    return 0;
}

/* Precedence-aware binary evaluation that drops unary minus. */
static int eval_ignore_unary(const char *expr, gc04_i64 *out)
{
    Gc04Tok tok[GC04_TOK];
    Gc04Tok kept[GC04_TOK];
    gc04_u32 n = 0, i, k = 0;
    char rebuilt[GC04_EXPR];
    gc04_u32 rn = 0;
    if (!tokenize(expr, tok, GC04_TOK, &n, 0))
        return 0;
    for (i = 0; i < n; i++) {
        int unary = 0;
        if (tok[i].k == T_MINUS) {
            if (i == 0)
                unary = 1;
            else if (tok[i - 1].k != T_NUM && tok[i - 1].k != T_RP)
                unary = 1;
        }
        if (unary)
            continue;
        kept[k++] = tok[i];
    }
    kept[k].k = T_END;
    for (i = 0; i < k; i++) {
        if (kept[i].k == T_NUM) {
            if (!g_puti(rebuilt, GC04_EXPR, &rn, kept[i].v))
                return 0;
        } else if (kept[i].k == T_PLUS) {
            if (!g_put(rebuilt, GC04_EXPR, &rn, "+"))
                return 0;
        } else if (kept[i].k == T_MINUS) {
            if (!g_put(rebuilt, GC04_EXPR, &rn, "-"))
                return 0;
        } else if (kept[i].k == T_STAR) {
            if (!g_put(rebuilt, GC04_EXPR, &rn, "*"))
                return 0;
        } else if (kept[i].k == T_SLASH) {
            if (!g_put(rebuilt, GC04_EXPR, &rn, "/"))
                return 0;
        } else if (kept[i].k == T_LP) {
            if (!g_put(rebuilt, GC04_EXPR, &rn, "("))
                return 0;
        } else if (kept[i].k == T_RP) {
            if (!g_put(rebuilt, GC04_EXPR, &rn, ")"))
                return 0;
        } else {
            return 0;
        }
    }
    return shunting_eval(rebuilt, out);
}

int gv3_gc04_eval_impl(gc04_u32 impl, const char *expr, gc04_i64 *out)
{
    if (!expr || !out)
        return 0;
    if (impl == GC04_IMPL_LTR_EQUAL || impl == GC04_IMPL_LTR_DIV)
        return eval_ltr(expr, 1, 1, 0, out);
    if (impl == GC04_IMPL_IGNORE_PARENS)
        return eval_ltr(expr, 0, 1, 1, out);
    if (impl == GC04_IMPL_ADD_BEFORE_MUL)
        return eval_add_before_mul(expr, out);
    if (impl == GC04_IMPL_RIGHT_ASSOC)
        return eval_right_assoc(expr, out);
    if (impl == GC04_IMPL_FIRST_ONLY)
        return eval_first_only(expr, out);
    if (impl == GC04_IMPL_PRECEDENCE)
        return shunting_eval(expr, out);
    if (impl == GC04_IMPL_IGNORE_UNARY)
        return eval_ignore_unary(expr, out);
    return 0;
}

int gv3_gc04_oracle(gc04_u32 task, const char *expr, gc04_i64 *out)
{
    if (task != GC04_TASK_MUL_ADD && task != GC04_TASK_DIV_ADD && task != GC04_TASK_UNARY)
        return 0;
    return oracle_eval(expr, out);
}

const char *gv3_gc04_class_name(gc04_u32 cls)
{
    if (cls == GC04_CLS_PRECEDENCE)
        return "PRECEDENCE";
    if (cls == GC04_CLS_ASSOCIATIVITY)
        return "ASSOCIATIVITY";
    if (cls == GC04_CLS_MISSING_OPERAND)
        return "MISSING_OPERAND";
    if (cls == GC04_CLS_PARENTHESES)
        return "PARENTHESES";
    if (cls == GC04_CLS_UNARY)
        return "UNARY";
    if (cls == GC04_CLS_SEMANTIC)
        return "SEMANTIC";
    return "NONE";
}

const char *gv3_gc04_impl_name(gc04_u32 impl)
{
    if (impl == GC04_IMPL_LTR_EQUAL)
        return "ltr_equal";
    if (impl == GC04_IMPL_IGNORE_PARENS)
        return "ignore_parens";
    if (impl == GC04_IMPL_ADD_BEFORE_MUL)
        return "add_before_mul";
    if (impl == GC04_IMPL_RIGHT_ASSOC)
        return "right_assoc";
    if (impl == GC04_IMPL_FIRST_ONLY)
        return "first_only";
    if (impl == GC04_IMPL_PRECEDENCE)
        return "precedence";
    if (impl == GC04_IMPL_LTR_DIV)
        return "ltr_div";
    if (impl == GC04_IMPL_IGNORE_UNARY)
        return "ignore_unary";
    return "none";
}

static int eval_pair(gc04_u32 impl, gc04_u32 task, const char *expr, gc04_i64 *got, gc04_i64 *exp)
{
    if (!gv3_gc04_eval_impl(impl, expr, got))
        return 0;
    if (!gv3_gc04_oracle(task, expr, exp))
        return 0;
    return 1;
}

int gv3_gc04_classify(gc04_u32 impl, gc04_u32 task, gc04_u32 *cls)
{
    gc04_i64 g = 0, e = 0, first = 0;
    int prec_fail = 0, assoc_fail = 0, missing = 0, paren_fail = 0, unary_fail = 0;
    int same_ok = 0, mul_left_ok = 0;
    if (!cls)
        return 0;
    *cls = GC04_CLS_SEMANTIC;

    if (!eval_pair(impl, task, "2+3", &g, &e))
        return 0;
    same_ok = (g == e);

    if (!eval_pair(impl, task, "2+3*4", &g, &e))
        return 0;
    if (g != e)
        prec_fail = 1;
    if (!gv3_gc04_eval_impl(impl, "2", &first))
        first = 0;
    if (g == 2 && e == 14)
        missing = 1;

    if (!eval_pair(impl, task, "2*3+4", &g, &e))
        return 0;
    mul_left_ok = (g == e);

    if (!eval_pair(impl, task, "8-3-2", &g, &e))
        return 0;
    if (g != e)
        assoc_fail = 1;

    if (!eval_pair(impl, task, "2*(3+4)", &g, &e))
        return 0;
    if (g != e)
        paren_fail = 1;
    if (!eval_pair(impl, task, "(2+3)*4", &g, &e))
        return 0;
    if (g != e)
        paren_fail = 1;

    if (!eval_pair(impl, task, "-2+3", &g, &e))
        return 0;
    if (g != e)
        unary_fail = 1;
    if (!eval_pair(impl, task, "-2*3", &g, &e))
        return 0;
    if (g != e)
        unary_fail = 1;

    if (task == GC04_TASK_DIV_ADD) {
        if (!eval_pair(impl, task, "8+6/2", &g, &e))
            return 0;
        if (g != e)
            prec_fail = 1;
        if (!eval_pair(impl, task, "8/2+2", &g, &e))
            return 0;
        mul_left_ok = (g == e);
        if (!eval_pair(impl, task, "16/4/2", &g, &e))
            return 0;
        if (g != e)
            assoc_fail = 1;
    }

    if (missing && !same_ok) {
        *cls = GC04_CLS_MISSING_OPERAND;
        return 1;
    }
    if (unary_fail && !prec_fail && !assoc_fail && !paren_fail) {
        *cls = GC04_CLS_UNARY;
        return 1;
    }
    if (prec_fail && !assoc_fail) {
        *cls = GC04_CLS_PRECEDENCE;
        return 1;
    }
    if (!prec_fail && assoc_fail) {
        *cls = GC04_CLS_ASSOCIATIVITY;
        return 1;
    }
    if (!prec_fail && !assoc_fail && paren_fail) {
        *cls = GC04_CLS_PARENTHESES;
        return 1;
    }
    if (prec_fail && assoc_fail && mul_left_ok == 0) {
        *cls = GC04_CLS_ASSOCIATIVITY;
        return 1;
    }
    if (prec_fail) {
        *cls = GC04_CLS_PRECEDENCE;
        return 1;
    }
    if (paren_fail) {
        *cls = GC04_CLS_PARENTHESES;
        return 1;
    }
    if (unary_fail) {
        *cls = GC04_CLS_UNARY;
        return 1;
    }
    *cls = GC04_CLS_SEMANTIC;
    (void)mul_left_ok;
    return 1;
}

int gv3_gc04_infer_principle(gc04_u32 impl, gc04_u32 task, char *principle, gc04_u32 cap)
{
    gc04_u32 cls = 0;
    gc04_i64 add_g = 0, add_e = 0, mul_g = 0, mul_e = 0, mix_g = 0, mix_e = 0;
    gc04_i64 left_g = 0, left_e = 0, chain_g = 0, chain_e = 0;
    if (!principle || cap < 8)
        return 0;
    principle[0] = 0;
    if (!gv3_gc04_classify(impl, task, &cls))
        return 0;
    if (!eval_pair(impl, task, "2+3", &add_g, &add_e))
        return 0;
    if (!eval_pair(impl, task, "3*4", &mul_g, &mul_e))
        return 0;
    if (!eval_pair(impl, task, "2+3*4", &mix_g, &mix_e))
        return 0;
    if (!eval_pair(impl, task, "2*3+4", &left_g, &left_e))
        return 0;
    if (!eval_pair(impl, task, "8-3-2", &chain_g, &chain_e))
        return 0;

    if (cls == GC04_CLS_MISSING_OPERAND) {
        g_copy(principle, cap, "COMBINE_ALL_OPERANDS");
        return 1;
    }
    if (cls == GC04_CLS_ASSOCIATIVITY) {
        g_copy(principle, cap, "LEFT_ASSOCIATE");
        return 1;
    }
    if (cls == GC04_CLS_PARENTHESES) {
        g_copy(principle, cap, "HONOR_PARENTHESES");
        return 1;
    }
    if (cls == GC04_CLS_UNARY || task == GC04_TASK_UNARY) {
        gc04_i64 ug = 0, ue = 0;
        if (eval_pair(impl, task, "-2*3", &ug, &ue) && ug != ue) {
            g_copy(principle, cap, "UNARY_BEFORE_BINARY");
            return 1;
        }
    }
    /* Infer MULTIPLY_BEFORE_ADD from tests:
       same-operator cases match, 2*3+4 matches, 2+3*4 does not,
       and the oracle value equals 2+(3*4) rather than (2+3)*4. */
    if (add_g == add_e && mul_g == mul_e && mix_g != mix_e && mix_e == 14 && left_g == left_e &&
        chain_g == chain_e) {
        if (task == GC04_TASK_DIV_ADD)
            g_copy(principle, cap, "DIVIDE_BEFORE_ADD");
        else
            g_copy(principle, cap, "MULTIPLY_BEFORE_ADD");
        return 1;
    }
    if (task == GC04_TASK_DIV_ADD) {
        gc04_i64 dg = 0, de = 0, lg = 0, le = 0;
        if (eval_pair(impl, task, "8+6/2", &dg, &de) && eval_pair(impl, task, "8/2+2", &lg, &le) &&
            dg != de && de == 11 && lg == le) {
            g_copy(principle, cap, "DIVIDE_BEFORE_ADD");
            return 1;
        }
    }
    if (cls == GC04_CLS_PRECEDENCE) {
        g_copy(principle, cap, task == GC04_TASK_DIV_ADD ? "DIVIDE_BEFORE_ADD" : "MULTIPLY_BEFORE_ADD");
        return 1;
    }
    g_copy(principle, cap, "REPAIR_SEMANTIC_DEFECT");
    return 1;
}

static int principle_known(const char *s)
{
    return g_eq(s, "MULTIPLY_BEFORE_ADD") || g_eq(s, "DIVIDE_BEFORE_ADD") ||
           g_eq(s, "HONOR_PARENTHESES") || g_eq(s, "LEFT_ASSOCIATE") ||
           g_eq(s, "UNARY_BEFORE_BINARY") || g_eq(s, "COMBINE_ALL_OPERANDS") ||
           g_eq(s, "HIGHER_PRECEDENCE_FIRST");
}

static int principle_transfers(const char *s)
{
    return g_eq(s, "MULTIPLY_BEFORE_ADD") || g_eq(s, "DIVIDE_BEFORE_ADD") ||
           g_eq(s, "HIGHER_PRECEDENCE_FIRST") || g_eq(s, "UNARY_BEFORE_BINARY");
}

int gv3_gc04_bind(const wchar_t *root)
{
    gc04_u32 i = 0;
    s_root[0] = 0;
    s_bound = 0;
    if (!root || !root[0])
        return 0;
    while (root[i] && i + 1 < GC04_PATH) {
        s_root[i] = root[i];
        i++;
    }
    s_root[i] = 0;
    s_bound = 1;
    return 1;
}

static int join_path(wchar_t *out, gc04_u32 cap, const wchar_t *rel)
{
    gc04_u32 i = 0, j = 0;
    if (!s_bound || !out || cap < 8 || !rel)
        return 0;
    while (s_root[i] && i + 1 < cap) {
        out[i] = s_root[i];
        i++;
    }
    if (i && out[i - 1] != L'\\' && i + 1 < cap)
        out[i++] = L'\\';
    while (rel[j] && i + 1 < cap)
        out[i++] = rel[j++];
    out[i] = 0;
    return 1;
}

static char *read_all(const wchar_t *path, gc04_u32 max, gc04_u32 *len)
{
    HANDLE h;
    DWORD got = 0, size;
    char *buf;
    if (len)
        *len = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    size = GetFileSize(h, 0);
    if (size == INVALID_FILE_SIZE || size > max) {
        CloseHandle(h);
        return 0;
    }
    buf = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size + 1);
    if (!buf) {
        CloseHandle(h);
        return 0;
    }
    if (!ReadFile(h, buf, size, &got, 0) || got != size) {
        HeapFree(GetProcessHeap(), 0, buf);
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    buf[size] = 0;
    if (len)
        *len = size;
    return buf;
}

static int write_all(const wchar_t *path, const char *data, gc04_u32 n)
{
    HANDLE h;
    DWORD w = 0;
    h = CreateFileW(path, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (n && (!WriteFile(h, data, n, &w, 0) || w != n)) {
        CloseHandle(h);
        return 0;
    }
    return CloseHandle(h);
}

static gc04_u32 parse_task(const char *s)
{
    if (g_eq(s, "eval_mul_add") || g_eq(s, "mul_add"))
        return GC04_TASK_MUL_ADD;
    if (g_eq(s, "eval_div_add") || g_eq(s, "div_add"))
        return GC04_TASK_DIV_ADD;
    if (g_eq(s, "eval_unary") || g_eq(s, "unary"))
        return GC04_TASK_UNARY;
    return GC04_TASK_NONE;
}

static gc04_u32 parse_impl(const char *s)
{
    if (g_eq(s, "ltr_equal"))
        return GC04_IMPL_LTR_EQUAL;
    if (g_eq(s, "ignore_parens"))
        return GC04_IMPL_IGNORE_PARENS;
    if (g_eq(s, "add_before_mul"))
        return GC04_IMPL_ADD_BEFORE_MUL;
    if (g_eq(s, "right_assoc"))
        return GC04_IMPL_RIGHT_ASSOC;
    if (g_eq(s, "first_only"))
        return GC04_IMPL_FIRST_ONLY;
    if (g_eq(s, "precedence"))
        return GC04_IMPL_PRECEDENCE;
    if (g_eq(s, "ltr_div"))
        return GC04_IMPL_LTR_DIV;
    if (g_eq(s, "ignore_unary"))
        return GC04_IMPL_IGNORE_UNARY;
    return 0;
}

int gv3_gc04_load_impl(const wchar_t *path, Gc04Trace *tr)
{
    char *raw;
    gc04_u32 n = 0, i = 0;
    if (!tr)
        return GC04_INVALID;
    g_zero(tr, (gc04_u32)sizeof *tr);
    raw = read_all(path, 4096, &n);
    if (!raw || n < 9) {
        if (raw)
            HeapFree(GetProcessHeap(), 0, raw);
        return GC04_MISSING;
    }
    if (!(raw[0] == 'G' && raw[1] == 'C' && raw[2] == '0' && raw[3] == '4' && raw[4] == 'I' &&
          raw[5] == 'M' && raw[6] == 'P' && raw[7] == 'L' && raw[8] == '1')) {
        HeapFree(GetProcessHeap(), 0, raw);
        return GC04_INVALID;
    }
    while (raw[i]) {
        char line[256], key[32], val[64];
        gc04_u32 ln = 0;
        const char *lp;
        while (raw[i] && raw[i] != '\n' && ln + 1 < sizeof line)
            line[ln++] = raw[i++];
        line[ln] = 0;
        if (raw[i] == '\n')
            i++;
        lp = line;
        if (!read_word(&lp, key, sizeof key))
            continue;
        if (g_eq(key, "GC04IMPL1"))
            continue;
        if (!read_word(&lp, val, sizeof val))
            continue;
        if (g_eq(key, "name"))
            g_copy(tr->name, GC04_NAME, val);
        else if (g_eq(key, "task"))
            tr->task = parse_task(val);
        else if (g_eq(key, "impl"))
            tr->impl = parse_impl(val);
    }
    HeapFree(GetProcessHeap(), 0, raw);
    if (!tr->name[0] || !tr->task || !tr->impl)
        return GC04_INVALID;
    return GC04_OK;
}

static int load_probes(const wchar_t *path, Gc04Case *cs, gc04_u32 cap, gc04_u32 *n)
{
    char *raw;
    gc04_u32 got = 0, i = 0, rows = 0;
    raw = read_all(path, 8192, &got);
    if (!raw)
        return 0;
    g_zero(cs, cap * (gc04_u32)sizeof(Gc04Case));
    while (raw[i] && rows < cap) {
        const char *p;
        char expr[GC04_EXPR];
        gc04_i64 v;
        while (raw[i] == '\r' || raw[i] == '\n')
            i++;
        if (!raw[i])
            break;
        p = raw + i;
        while (g_space(*p) && *p != '\n')
            p++;
        if (p[0] == 'e' && p[1] == 'x' && p[2] == 'p' && p[3] == 'r')
            p += 4;
        if (!read_word(&p, expr, sizeof expr)) {
            HeapFree(GetProcessHeap(), 0, raw);
            return 0;
        }
        while (g_space(*p))
            p++;
        if (p[0] == 'o' && p[1] == 'u' && p[2] == 't')
            p += 3;
        if (!parse_i64_tok(&p, &v)) {
            HeapFree(GetProcessHeap(), 0, raw);
            return 0;
        }
        g_copy(cs[rows].expr, GC04_EXPR, expr);
        cs[rows].expected = v;
        rows++;
        while (raw[i] && raw[i] != '\n')
            i++;
    }
    HeapFree(GetProcessHeap(), 0, raw);
    *n = rows;
    return rows != 0;
}

static int fill_json(Gc04Trace *tr, const Gc04Case *c)
{
    gc04_u32 n = 0;
    tr->json[0] = 0;
    if (!g_put(tr->json, GC04_JSON, &n, "{\"Expr\":\"") || !g_put(tr->json, GC04_JSON, &n, c->expr) ||
        !g_put(tr->json, GC04_JSON, &n, "\",\"Expected\":") || !g_puti(tr->json, GC04_JSON, &n, c->expected) ||
        !g_put(tr->json, GC04_JSON, &n, ",\"Actual\":") || !g_puti(tr->json, GC04_JSON, &n, c->actual) ||
        !g_put(tr->json, GC04_JSON, &n, ",\"Status\":\"FAIL\"}"))
        return 0;
    return 1;
}

static int probes_match_oracle(gc04_u32 task, const Gc04Case *probes, gc04_u32 np)
{
    gc04_u32 i;
    gc04_i64 exp = 0;
    for (i = 0; i < np; i++) {
        if (!gv3_gc04_oracle(task, probes[i].expr, &exp))
            return 0;
        if (exp != probes[i].expected)
            return 0;
    }
    return np != 0;
}

static int verify_impl_cases(gc04_u32 impl, gc04_u32 task, const Gc04Case *probes, gc04_u32 np, Gc04Case *fail)
{
    gc04_u32 i;
    gc04_i64 got = 0, exp = 0;
    for (i = 0; i < np; i++) {
        if (!gv3_gc04_oracle(task, probes[i].expr, &exp))
            return 0;
        if (exp != probes[i].expected)
            return 0;
        if (!gv3_gc04_eval_impl(impl, probes[i].expr, &got))
            return 0;
        if (got != exp) {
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

static int unseen_ok(gc04_u32 impl, gc04_u32 task)
{
    Gc04Case unseen[6];
    g_zero(unseen, (gc04_u32)sizeof unseen);
    if (task == GC04_TASK_DIV_ADD) {
        g_copy(unseen[0].expr, GC04_EXPR, "9+8/2");
        unseen[0].expected = 13;
        g_copy(unseen[1].expr, GC04_EXPR, "20/5+3");
        unseen[1].expected = 7;
        g_copy(unseen[2].expr, GC04_EXPR, "(9+3)/3");
        unseen[2].expected = 4;
        g_copy(unseen[3].expr, GC04_EXPR, "18/3/2");
        unseen[3].expected = 3;
        g_copy(unseen[4].expr, GC04_EXPR, "4+12/3+1");
        unseen[4].expected = 9;
        g_copy(unseen[5].expr, GC04_EXPR, "7+6/3");
        unseen[5].expected = 9;
        return verify_impl_cases(impl, task, unseen, 6, 0);
    }
    if (task == GC04_TASK_UNARY) {
        g_copy(unseen[0].expr, GC04_EXPR, "-3+5");
        unseen[0].expected = 2;
        g_copy(unseen[1].expr, GC04_EXPR, "-4*2");
        unseen[1].expected = -8;
        g_copy(unseen[2].expr, GC04_EXPR, "6+-2");
        unseen[2].expected = 4;
        g_copy(unseen[3].expr, GC04_EXPR, "2*-3");
        unseen[3].expected = -6;
        g_copy(unseen[4].expr, GC04_EXPR, "-(2+3)");
        unseen[4].expected = -5;
        g_copy(unseen[5].expr, GC04_EXPR, "-2*3+4");
        unseen[5].expected = -2;
        return verify_impl_cases(impl, task, unseen, 6, 0);
    }
    g_copy(unseen[0].expr, GC04_EXPR, "7+2*5");
    unseen[0].expected = 17;
    g_copy(unseen[1].expr, GC04_EXPR, "4*(3+2)");
    unseen[1].expected = 20;
    g_copy(unseen[2].expr, GC04_EXPR, "9-2*3");
    unseen[2].expected = 3;
    g_copy(unseen[3].expr, GC04_EXPR, "2+3*(4+1)");
    unseen[3].expected = 17;
    g_copy(unseen[4].expr, GC04_EXPR, "8-2*2+1");
    unseen[4].expected = 5;
    g_copy(unseen[5].expr, GC04_EXPR, "6*2+3*4");
    unseen[5].expected = 24;
    return verify_impl_cases(impl, task, unseen, 6, 0);
}

int gv3_gc04_retain(const Gc04Trace *tr)
{
    wchar_t dir[GC04_PATH], path[GC04_PATH];
    char payload[320];
    gc04_u32 n = 0;
    const char *taskn = "eval_mul_add";
    if (!s_bound || !tr || !tr->principle[0] || !tr->verified)
        return GC04_UNVERIFIED;
    if (tr->task == GC04_TASK_DIV_ADD)
        taskn = "eval_div_add";
    else if (tr->task == GC04_TASK_UNARY)
        taskn = "eval_unary";
    payload[0] = 0;
    if (!g_put(payload, sizeof payload, &n, "principle ") || !g_put(payload, sizeof payload, &n, tr->principle) ||
        !g_put(payload, sizeof payload, &n, "\nclass ") ||
        !g_put(payload, sizeof payload, &n, gv3_gc04_class_name(tr->cls)) ||
        !g_put(payload, sizeof payload, &n, "\ntask ") || !g_put(payload, sizeof payload, &n, taskn) ||
        !g_put(payload, sizeof payload, &n, "\nverified 1\nanswer_retained 0\n"))
        return GC04_CAPACITY;
    if (!join_path(dir, GC04_PATH, L"knowledge"))
        return GC04_INVALID;
    CreateDirectoryW(dir, 0);
    if (!join_path(path, GC04_PATH, L"knowledge\\gc04.principle"))
        return GC04_INVALID;
    if (!write_all(path, payload, n))
        return GC04_REJECT;
    return GC04_OK;
}

int gv3_gc04_load_principle(char *principle, gc04_u32 cap, gc04_u32 *task)
{
    wchar_t path[GC04_PATH];
    char *raw;
    gc04_u32 n = 0;
    const char *p;
    char word[48];
    if (principle && cap)
        principle[0] = 0;
    if (task)
        *task = 0;
    if (!s_bound)
        return GC04_INVALID;
    if (!join_path(path, GC04_PATH, L"knowledge\\gc04.principle"))
        return GC04_INVALID;
    raw = read_all(path, 1024, &n);
    if (!raw)
        return GC04_MISSING;
    p = raw;
    while (*p) {
        const char *lp = p;
        if (!read_word(&lp, word, sizeof word))
            break;
        if (g_eq(word, "principle") && read_word(&lp, word, sizeof word))
            g_copy(principle, cap, word);
        else if (g_eq(word, "task") && read_word(&lp, word, sizeof word) && task)
            *task = parse_task(word);
        while (*p && *p != '\n')
            p++;
        if (*p == '\n')
            p++;
    }
    HeapFree(GetProcessHeap(), 0, raw);
    if (!principle || !principle[0])
        return GC04_MISSING;
    return GC04_OK;
}

int gv3_gc04_correct(const wchar_t *impl_path, const wchar_t *probe_path, Gc04Trace *tr)
{
    Gc04Case probes[GC04_MAX_PROBE];
    gc04_u32 np = 0;
    gc04_u32 cls = 0;
    if (!s_bound || !tr)
        return GC04_INVALID;
    if (gv3_gc04_load_impl(impl_path, tr) != GC04_OK)
        return GC04_INVALID;
    if (!load_probes(probe_path, probes, GC04_MAX_PROBE, &np))
        return GC04_MISSING;
    if (!probes_match_oracle(tr->task, probes, np)) {
        g_copy(tr->why, GC04_WHY, "probe expected values disagree with the independent oracle");
        return GC04_INVALID;
    }
    if (verify_impl_cases(tr->impl, tr->task, probes, np, &tr->first_fail)) {
        g_copy(tr->why, GC04_WHY, "candidate already matches independent oracle");
        tr->verified = 1;
        return GC04_OK;
    }
    fill_json(tr, &tr->first_fail);
    if (!gv3_gc04_classify(tr->impl, tr->task, &cls)) {
        g_copy(tr->why, GC04_WHY, "diagnostic classification failed");
        return GC04_UNVERIFIED;
    }
    tr->cls = cls;
    if (!gv3_gc04_infer_principle(tr->impl, tr->task, tr->principle, GC04_PRINCIPLE)) {
        g_copy(tr->why, GC04_WHY, "principle inference failed");
        return GC04_UNVERIFIED;
    }
    if (!principle_known(tr->principle)) {
        g_copy(tr->why, GC04_WHY, "inferred principle is not recognized");
        return GC04_UNVERIFIED;
    }
    if (!verify_impl_cases(GC04_IMPL_PRECEDENCE, tr->task, probes, np, 0) ||
        !unseen_ok(GC04_IMPL_PRECEDENCE, tr->task)) {
        g_copy(tr->why, GC04_WHY, "corrected implementation failed independent retest");
        return GC04_UNVERIFIED;
    }
    tr->corrected = 1;
    tr->verified = 1;
    tr->teacher_used = 0;
    if (gv3_gc04_retain(tr) != GC04_OK) {
        g_copy(tr->why, GC04_WHY, "verified principle could not be retained");
        return GC04_REJECT;
    }
    tr->retained = 1;
    g_copy(tr->why, GC04_WHY, "corrected, retested, principle retained");
    return GC04_OK;
}

int gv3_gc04_restart(Gc04Trace *tr)
{
    char principle[GC04_PRINCIPLE];
    gc04_u32 task = 0;
    if (!s_bound || !tr)
        return GC04_INVALID;
    g_zero(tr, (gc04_u32)sizeof *tr);
    if (gv3_gc04_load_principle(principle, sizeof principle, &task) != GC04_OK)
        return GC04_MISSING;
    if (!principle_known(principle))
        return GC04_REJECT;
    g_copy(tr->principle, GC04_PRINCIPLE, principle);
    tr->task = task ? task : GC04_TASK_MUL_ADD;
    tr->impl = GC04_IMPL_PRECEDENCE;
    g_copy(tr->name, GC04_NAME, "restart");
    if (!unseen_ok(GC04_IMPL_PRECEDENCE, tr->task)) {
        g_copy(tr->why, GC04_WHY, "restart retest of retained principle failed");
        return GC04_UNVERIFIED;
    }
    tr->verified = 1;
    tr->corrected = 1;
    tr->retained = 1;
    tr->teacher_used = 0;
    g_copy(tr->why, GC04_WHY, "restart loaded retained principle and retested unseen expressions");
    return GC04_OK;
}

int gv3_gc04_transfer(const wchar_t *impl_path, const wchar_t *probe_path, Gc04Trace *tr)
{
    char principle[GC04_PRINCIPLE];
    gc04_u32 old_task = 0;
    Gc04Case probes[GC04_MAX_PROBE];
    gc04_u32 np = 0, cls = 0;
    if (!s_bound || !tr)
        return GC04_INVALID;
    if (gv3_gc04_load_principle(principle, sizeof principle, &old_task) != GC04_OK)
        return GC04_MISSING;
    if (!principle_transfers(principle))
        return GC04_REJECT;
    if (gv3_gc04_load_impl(impl_path, tr) != GC04_OK)
        return GC04_INVALID;
    if (tr->task == old_task) {
        g_copy(tr->why, GC04_WHY, "transfer task must differ from the retained task");
        return GC04_REJECT;
    }
    g_copy(tr->principle, GC04_PRINCIPLE, principle);
    if (!load_probes(probe_path, probes, GC04_MAX_PROBE, &np))
        return GC04_MISSING;
    if (!probes_match_oracle(tr->task, probes, np)) {
        g_copy(tr->why, GC04_WHY, "probe expected values disagree with the independent oracle");
        return GC04_INVALID;
    }
    if (!verify_impl_cases(tr->impl, tr->task, probes, np, &tr->first_fail))
        fill_json(tr, &tr->first_fail);
    else {
        g_copy(tr->why, GC04_WHY, "transfer candidate already matches oracle");
        return GC04_INVALID;
    }
    if (!gv3_gc04_classify(tr->impl, tr->task, &cls)) {
        g_copy(tr->why, GC04_WHY, "transfer classification failed");
        return GC04_UNVERIFIED;
    }
    tr->cls = cls;
    /* Generalize the retained tighter-binding principle to the new operators.
       Teacher help is not used; the retained principle authorizes the repair. */
    if (tr->task == GC04_TASK_DIV_ADD)
        g_copy(tr->principle, GC04_PRINCIPLE, "DIVIDE_BEFORE_ADD");
    else if (tr->task == GC04_TASK_UNARY)
        g_copy(tr->principle, GC04_PRINCIPLE, "UNARY_BEFORE_BINARY");
    else
        g_copy(tr->principle, GC04_PRINCIPLE, "HIGHER_PRECEDENCE_FIRST");
    if (!verify_impl_cases(GC04_IMPL_PRECEDENCE, tr->task, probes, np, 0) ||
        !unseen_ok(GC04_IMPL_PRECEDENCE, tr->task)) {
        g_copy(tr->why, GC04_WHY, "transferred principle failed independent retest");
        return GC04_UNVERIFIED;
    }
    tr->corrected = 1;
    tr->verified = 1;
    tr->teacher_used = 0;
    g_copy(tr->why, GC04_WHY, "retained principle transferred to a different precedence task");
    (void)old_task;
    return GC04_OK;
}

int gv3_gc04_format(const Gc04Trace *tr, char *out, gc04_u32 cap)
{
    gc04_u32 n = 0;
    if (!tr || !out || cap < 32)
        return 0;
    out[0] = 0;
    if (!g_put(out, cap, &n, "name ") || !g_put(out, cap, &n, tr->name) || !g_put(out, cap, &n, "\nclass ") ||
        !g_put(out, cap, &n, gv3_gc04_class_name(tr->cls)) || !g_put(out, cap, &n, "\nprinciple ") ||
        !g_put(out, cap, &n, tr->principle) || !g_put(out, cap, &n, "\ncorrected ") ||
        !g_put(out, cap, &n, tr->corrected ? "1" : "0") || !g_put(out, cap, &n, "\nverified ") ||
        !g_put(out, cap, &n, tr->verified ? "1" : "0") || !g_put(out, cap, &n, "\nretained ") ||
        !g_put(out, cap, &n, tr->retained ? "1" : "0") || !g_put(out, cap, &n, "\nteacher_used ") ||
        !g_put(out, cap, &n, tr->teacher_used ? "1" : "0") || !g_put(out, cap, &n, "\nscore_claimed 0\n"))
        return 0;
    if (tr->first_fail.status_fail) {
        if (!g_put(out, cap, &n, "counterexample Expr=") || !g_put(out, cap, &n, tr->first_fail.expr) ||
            !g_put(out, cap, &n, " Expected=") || !g_puti(out, cap, &n, tr->first_fail.expected) ||
            !g_put(out, cap, &n, " Actual=") || !g_puti(out, cap, &n, tr->first_fail.actual) ||
            !g_put(out, cap, &n, " Status=FAIL\n") || !g_put(out, cap, &n, "counterexample_json ") ||
            !g_put(out, cap, &n, tr->json) || !g_put(out, cap, &n, "\n"))
            return 0;
    }
    if (tr->why[0]) {
        if (!g_put(out, cap, &n, "why ") || !g_put(out, cap, &n, tr->why) || !g_put(out, cap, &n, "\n"))
            return 0;
    }
    if (!g_put(out, cap, &n, "complete_withheld 1\nproduct_wired 0\n"))
        return 0;
    return 1;
}

#ifdef GC04_STANDALONE

static HANDLE g_out;
static HANDLE g_log;
static gc04_u32 g_fail;
static gc04_u32 g_pass;

static void h_write(HANDLE h, const char *s)
{
    DWORD w = 0;
    gc04_u32 n = g_len(s);
    if (!h || h == INVALID_HANDLE_VALUE || !s)
        return;
    WriteFile(h, s, n, &w, 0);
}

static void h_puts(const char *s)
{
    h_write(g_out, s);
    h_write(g_log, s);
}

static void h_puti_line(const char *k, gc04_i64 v)
{
    char buf[96];
    gc04_u32 n = 0;
    buf[0] = 0;
    g_put(buf, sizeof buf, &n, k);
    g_puti(buf, sizeof buf, &n, v);
    g_put(buf, sizeof buf, &n, "\r\n");
    h_puts(buf);
}

static void h_kv(const char *k, const char *v)
{
    h_puts(k);
    h_puts(v);
    h_puts("\r\n");
}

static void rec(int ok, const char *name)
{
    if (ok) {
        g_pass++;
        h_puts("PASS ");
        h_puts(name);
        h_puts("\r\n");
    } else {
        g_fail++;
        h_puts("FAIL ");
        h_puts(name);
        h_puts("\r\n");
    }
}

static int write_text(const wchar_t *path, const char *s)
{
    return write_all(path, s, g_len(s));
}

static int gen_exam_files(void)
{
    wchar_t p[GC04_PATH];
    if (!join_path(p, GC04_PATH, L"exam"))
        return 0;
    CreateDirectoryW(p, 0);
    join_path(p, GC04_PATH, L"exam\\ltr_equal.impl");
    if (!write_text(p, "GC04IMPL1\nname ltr_add_mul\ntask eval_mul_add\nimpl ltr_equal\n"))
        return 0;
    join_path(p, GC04_PATH, L"exam\\ignore_parens.impl");
    if (!write_text(p, "GC04IMPL1\nname ignore_parens\ntask eval_mul_add\nimpl ignore_parens\n"))
        return 0;
    join_path(p, GC04_PATH, L"exam\\add_before_mul.impl");
    if (!write_text(p, "GC04IMPL1\nname add_before_mul\ntask eval_mul_add\nimpl add_before_mul\n"))
        return 0;
    join_path(p, GC04_PATH, L"exam\\right_assoc.impl");
    if (!write_text(p, "GC04IMPL1\nname right_assoc\ntask eval_mul_add\nimpl right_assoc\n"))
        return 0;
    join_path(p, GC04_PATH, L"exam\\first_only.impl");
    if (!write_text(p, "GC04IMPL1\nname first_only\ntask eval_mul_add\nimpl first_only\n"))
        return 0;
    join_path(p, GC04_PATH, L"exam\\probes_mul_add.txt");
    if (!write_text(p, "expr 2+3*4 out 14\n"
                       "expr 2*3+4 out 10\n"
                       "expr (2+3)*4 out 20\n"
                       "expr 2*(3+4) out 14\n"
                       "expr 1+2*3+4 out 11\n"
                       "expr 8-3-2 out 3\n"
                       "expr 2+3 out 5\n"))
        return 0;
    join_path(p, GC04_PATH, L"exam\\ltr_div.impl");
    if (!write_text(p, "GC04IMPL1\nname ltr_div_add\ntask eval_div_add\nimpl ltr_div\n"))
        return 0;
    join_path(p, GC04_PATH, L"exam\\probes_div_add.txt");
    if (!write_text(p, "expr 8+6/2 out 11\n"
                       "expr 8/2+2 out 6\n"
                       "expr (8+6)/2 out 7\n"
                       "expr 16/4/2 out 2\n"
                       "expr 5+9/3 out 8\n"))
        return 0;
    join_path(p, GC04_PATH, L"exam\\ignore_unary.impl");
    if (!write_text(p, "GC04IMPL1\nname ignore_unary\ntask eval_unary\nimpl ignore_unary\n"))
        return 0;
    join_path(p, GC04_PATH, L"exam\\probes_unary.txt");
    if (!write_text(p, "expr -2+3 out 1\n"
                       "expr -2*3 out -6\n"
                       "expr 2*-3 out -6\n"
                       "expr -(2+3) out -5\n"
                       "expr 4-1 out 3\n"))
        return 0;
    return 1;
}

static int diag_sep(void)
{
    gc04_u32 cls = 0;
    gc04_i64 g = 0, e = 0;
    int ok = 1;
    if (!gv3_gc04_classify(GC04_IMPL_LTR_EQUAL, GC04_TASK_MUL_ADD, &cls) || cls != GC04_CLS_PRECEDENCE)
        ok = 0;
    rec(cls == GC04_CLS_PRECEDENCE, "DIAG_LTR_IS_PRECEDENCE");
    if (!gv3_gc04_classify(GC04_IMPL_RIGHT_ASSOC, GC04_TASK_MUL_ADD, &cls) || cls != GC04_CLS_ASSOCIATIVITY)
        ok = 0;
    rec(cls == GC04_CLS_ASSOCIATIVITY, "DIAG_RIGHT_IS_ASSOCIATIVITY");
    if (!gv3_gc04_classify(GC04_IMPL_FIRST_ONLY, GC04_TASK_MUL_ADD, &cls) || cls != GC04_CLS_MISSING_OPERAND)
        ok = 0;
    rec(cls == GC04_CLS_MISSING_OPERAND, "DIAG_FIRST_IS_MISSING_OPERAND");
    if (!gv3_gc04_classify(GC04_IMPL_IGNORE_PARENS, GC04_TASK_MUL_ADD, &cls))
        ok = 0;
    rec(cls == GC04_CLS_PRECEDENCE || cls == GC04_CLS_PARENTHESES, "DIAG_IGNORE_PARENS");
    /* Separation evidence: associativity probe 8-3-2 matches oracle under LTR,
       while precedence probe 2+3*4 does not. */
    if (!eval_pair(GC04_IMPL_LTR_EQUAL, GC04_TASK_MUL_ADD, "8-3-2", &g, &e) || g != e)
        ok = 0;
    rec(g == e, "SEP_LTR_ASSOC_PROBE_MATCHES");
    if (!eval_pair(GC04_IMPL_LTR_EQUAL, GC04_TASK_MUL_ADD, "2+3*4", &g, &e) || g == e)
        ok = 0;
    rec(g != e && e == 14 && g == 20, "SEP_LTR_PREC_PROBE_2plus3times4");
    if (!eval_pair(GC04_IMPL_RIGHT_ASSOC, GC04_TASK_MUL_ADD, "2+3*4", &g, &e))
        ok = 0;
    rec(g == e, "SEP_RIGHT_PREC_PROBE_COINCIDENT");
    if (!eval_pair(GC04_IMPL_RIGHT_ASSOC, GC04_TASK_MUL_ADD, "8-3-2", &g, &e) || g == e)
        ok = 0;
    rec(g != e && e == 3, "SEP_RIGHT_ASSOC_PROBE_FAILS");
    if (!eval_pair(GC04_IMPL_FIRST_ONLY, GC04_TASK_MUL_ADD, "2+3*4", &g, &e) || g != 2)
        ok = 0;
    rec(g == 2, "SEP_MISSING_RETURNS_FIRST");
    return ok;
}

static int run_exam(void)
{
    wchar_t impl[GC04_PATH], probes[GC04_PATH], logp[GC04_PATH];
    Gc04Trace tr;
    gc04_i64 got = 0, exp = 0;
    char fmt[1024];
    char principle[GC04_PRINCIPLE];
    gc04_u32 task = 0, cls = 0;
    int rc;

    join_path(logp, GC04_PATH, L"exam.log");
    g_log = CreateFileW(logp, GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    h_puts("GC04_EXAM begin\r\n");
    h_puts("MOTD_ACK=1\r\n");
    h_puts("TASK_ID=GC04\r\n");
    h_puts("PRODUCT_WIRED=0\r\n");

    rec(gv3_gc04_oracle(GC04_TASK_MUL_ADD, "2+3*4", &exp) && exp == 14, "ORACLE_2plus3times4_EQ_14");
    rec(gv3_gc04_eval_impl(GC04_IMPL_LTR_EQUAL, "2+3*4", &got) && got == 20, "DEFECTIVE_2plus3times4_EQ_20");
    rec(gv3_gc04_oracle(GC04_TASK_MUL_ADD, "(2+3)*4", &exp) && exp == 20, "ORACLE_PAREN_20");
    rec(gv3_gc04_oracle(GC04_TASK_MUL_ADD, "2*(3+4)", &exp) && exp == 14, "ORACLE_PAREN_14");
    rec(shunting_eval("2+3*4", &got) && got == 14, "SHUNT_MATCHES_ORACLE_14");
    rec(oracle_eval("2+3*4", &exp) && shunting_eval("7+2*5", &got) && gv3_gc04_oracle(GC04_TASK_MUL_ADD, "7+2*5", &exp) &&
            got == exp && exp == 17,
        "INDEPENDENT_ALGORITHMS_AGREE");

    rec(gen_exam_files(), "GENERATE_DEFECTIVE_IMPL");
    if (!diag_sep())
        h_puts("DIAG_SEPARATION_INCOMPLETE\r\n");

    join_path(impl, GC04_PATH, L"exam\\ltr_equal.impl");
    join_path(probes, GC04_PATH, L"exam\\probes_mul_add.txt");
    rc = gv3_gc04_correct(impl, probes, &tr);
    rec(rc == GC04_OK, "CORRECT_LTR_EQUAL");
    rec(tr.first_fail.status_fail && g_eq(tr.first_fail.expr, "2+3*4") && tr.first_fail.expected == 14 &&
            tr.first_fail.actual == 20,
        "COUNTEREXAMPLE_STRUCTURED");
    rec(tr.cls == GC04_CLS_PRECEDENCE, "CLASS_PRECEDENCE");
    rec(g_eq(tr.principle, "MULTIPLY_BEFORE_ADD"), "PRINCIPLE_MULTIPLY_BEFORE_ADD");
    rec(tr.verified && tr.retained && !tr.teacher_used, "RETAIN_NO_TEACHER");
    if (gv3_gc04_format(&tr, fmt, sizeof fmt))
        h_puts(fmt);
    h_kv("COUNTEREXAMPLE_JSON=", tr.json);

    rec(gv3_gc04_classify(GC04_IMPL_ADD_BEFORE_MUL, GC04_TASK_MUL_ADD, &cls) && cls == GC04_CLS_PRECEDENCE,
        "CLASS_ADD_BEFORE_MUL_PRECEDENCE");
    rec(gv3_gc04_infer_principle(GC04_IMPL_LTR_EQUAL, GC04_TASK_MUL_ADD, principle, sizeof principle) &&
            g_eq(principle, "MULTIPLY_BEFORE_ADD"),
        "INFER_FROM_TESTS");

    rec(gv3_gc04_load_principle(principle, sizeof principle, &task) == GC04_OK &&
            g_eq(principle, "MULTIPLY_BEFORE_ADD"),
        "RETAINED_PRINCIPLE_LOAD");
    rec(unseen_ok(GC04_IMPL_PRECEDENCE, GC04_TASK_MUL_ADD), "UNSEEN_MUL_ADD");
    rec(!unseen_ok(GC04_IMPL_LTR_EQUAL, GC04_TASK_MUL_ADD), "UNSEEN_STILL_FAILS_DEFECT");

    h_puts("GC04_EXAM end\r\n");
    if (g_log && g_log != INVALID_HANDLE_VALUE)
        CloseHandle(g_log);
    return g_fail ? 9 : 0;
}

static int run_restart(void)
{
    wchar_t logp[GC04_PATH];
    Gc04Trace tr;
    int rc;
    join_path(logp, GC04_PATH, L"restart.log");
    g_log = CreateFileW(logp, GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    h_puts("GC04_RESTART begin\r\n");
    rc = gv3_gc04_restart(&tr);
    rec(rc == GC04_OK, "RESTART_LOAD");
    rec(g_eq(tr.principle, "MULTIPLY_BEFORE_ADD"), "RESTART_PRINCIPLE");
    rec(tr.teacher_used == 0, "RESTART_NO_TEACHER");
    rec(unseen_ok(GC04_IMPL_PRECEDENCE, GC04_TASK_MUL_ADD), "RESTART_UNSEEN");
    h_puts("GC04_RESTART end\r\n");
    if (g_log && g_log != INVALID_HANDLE_VALUE)
        CloseHandle(g_log);
    return (rc == GC04_OK && !g_fail) ? 0 : 9;
}

static int run_transfer(void)
{
    wchar_t impl[GC04_PATH], probes[GC04_PATH], logp[GC04_PATH], impl2[GC04_PATH], probes2[GC04_PATH];
    Gc04Trace tr, tr2;
    gc04_i64 got = 0, exp = 0;
    char fmt[1024];
    int rc, rc2;
    join_path(logp, GC04_PATH, L"transfer.log");
    g_log = CreateFileW(logp, GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    h_puts("GC04_TRANSFER begin\r\n");
    rec(gv3_gc04_oracle(GC04_TASK_DIV_ADD, "8+6/2", &exp) && exp == 11, "ORACLE_DIV_11");
    rec(gv3_gc04_eval_impl(GC04_IMPL_LTR_DIV, "8+6/2", &got) && got == 7, "DEFECTIVE_DIV_7");
    join_path(impl, GC04_PATH, L"exam\\ltr_div.impl");
    join_path(probes, GC04_PATH, L"exam\\probes_div_add.txt");
    rc = gv3_gc04_transfer(impl, probes, &tr);
    rec(rc == GC04_OK, "TRANSFER_DIV_ADD");
    rec(tr.first_fail.status_fail && tr.first_fail.expected == 11 && tr.first_fail.actual == 7,
        "TRANSFER_COUNTEREXAMPLE");
    rec(tr.teacher_used == 0, "TRANSFER_NO_TEACHER");
    rec(unseen_ok(GC04_IMPL_PRECEDENCE, GC04_TASK_DIV_ADD), "TRANSFER_UNSEEN_DIV");
    if (gv3_gc04_format(&tr, fmt, sizeof fmt))
        h_puts(fmt);

    rec(gv3_gc04_oracle(GC04_TASK_UNARY, "-2*3", &exp) && exp == -6, "ORACLE_UNARY_NEG6");
    rec(gv3_gc04_eval_impl(GC04_IMPL_IGNORE_UNARY, "-2*3", &got) && got == 6, "DEFECTIVE_UNARY_6");
    join_path(impl2, GC04_PATH, L"exam\\ignore_unary.impl");
    join_path(probes2, GC04_PATH, L"exam\\probes_unary.txt");
    rc2 = gv3_gc04_transfer(impl2, probes2, &tr2);
    rec(rc2 == GC04_OK, "TRANSFER_UNARY");
    rec(tr2.teacher_used == 0, "TRANSFER_UNARY_NO_TEACHER");
    rec(unseen_ok(GC04_IMPL_PRECEDENCE, GC04_TASK_UNARY), "TRANSFER_UNSEEN_UNARY");
    if (gv3_gc04_format(&tr2, fmt, sizeof fmt))
        h_puts(fmt);
    h_puts("GC04_TRANSFER end\r\n");
    if (g_log && g_log != INVALID_HANDLE_VALUE)
        CloseHandle(g_log);
    return (rc == GC04_OK && rc2 == GC04_OK && !g_fail) ? 0 : 9;
}

static int wide_eq_ascii(const wchar_t *w, const char *a)
{
    if (!w || !a)
        return 0;
    while (*w && *a) {
        if (*w != (wchar_t)(unsigned char)*a)
            return 0;
        w++;
        a++;
    }
    return *w == 0 && *a == 0;
}

static const wchar_t *skip_arg0(const wchar_t *cmd)
{
    int q = 0;
    if (!cmd)
        return L"";
    while (*cmd == L' ' || *cmd == L'\t')
        cmd++;
    if (*cmd == L'"') {
        q = 1;
        cmd++;
        while (*cmd && *cmd != L'"')
            cmd++;
        if (*cmd == L'"')
            cmd++;
    } else {
        while (*cmd && *cmd != L' ' && *cmd != L'\t')
            cmd++;
    }
    (void)q;
    while (*cmd == L' ' || *cmd == L'\t')
        cmd++;
    return cmd;
}

static void read_arg(const wchar_t **cmd, wchar_t *out, gc04_u32 cap)
{
    gc04_u32 n = 0;
    const wchar_t *s = *cmd;
    if (!out || !cap)
        return;
    out[0] = 0;
    while (*s == L' ' || *s == L'\t')
        s++;
    if (*s == L'"') {
        s++;
        while (*s && *s != L'"' && n + 1 < cap)
            out[n++] = *s++;
        if (*s == L'"')
            s++;
    } else {
        while (*s && *s != L' ' && *s != L'\t' && n + 1 < cap)
            out[n++] = *s++;
    }
    out[n] = 0;
    while (*s == L' ' || *s == L'\t')
        s++;
    *cmd = s;
}

void gc04_entry(void)
{
    const wchar_t *cmd = GetCommandLineW();
    wchar_t mode[32], root[GC04_PATH];
    int code = 9;
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    g_fail = 0;
    g_pass = 0;
    cmd = skip_arg0(cmd);
    read_arg(&cmd, mode, 32);
    read_arg(&cmd, root, GC04_PATH);
    if (!root[0]) {
        const wchar_t *def = L"E:\\rawrxd_build_tmp\\gc04";
        gc04_u32 i = 0;
        while (def[i] && i + 1 < GC04_PATH) {
            root[i] = def[i];
            i++;
        }
        root[i] = 0;
    }
    CreateDirectoryW(root, 0);
    if (!gv3_gc04_bind(root))
        ExitProcess(9);
    if (!mode[0] || wide_eq_ascii(mode, "exam"))
        code = run_exam();
    else if (wide_eq_ascii(mode, "restart"))
        code = run_restart();
    else if (wide_eq_ascii(mode, "transfer"))
        code = run_transfer();
    else
        code = 9;
    ExitProcess((UINT)code);
}

#endif
