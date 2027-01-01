/* Bounded integer constraint solver: unary/binary relations and
 * all-different over small domains. Propagation plus exhaustive
 * search. Fail closed on unsatisfiable, unique-required but
 * underdetermined, oversize, and malformed problems.
 * Kernel32 only. No CRT. Held-out answers are not stored here.
 * Not a general SAT/SMT engine.
 */
#include "gv3_cx_solve.h"

#define CX_I64_MAX ((i64)0x7FFFFFFFFFFFFFFFll)
#define CX_I64_MIN (-CX_I64_MAX - 1)

typedef struct {
    i64 lo;
    u32 width;
    u32 mask;
} CxDom;

typedef struct {
    CxDom d[CX_VAR_MAX];
    u32 nvar;
    u32 nodes;
    u32 nsol;
    u32 flags;
    i64 first[CX_VAR_MAX];
    int rc;
} CxState;

static void cx_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 cx_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int cx_eq(const char *a, const char *b)
{
    u32 i = 0;
    if (!a || !b)
        return 0;
    while (a[i] && b[i] && a[i] == b[i])
        i++;
    return a[i] == 0 && b[i] == 0;
}

static int cx_space(int c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int cx_digit(int c)
{
    return c >= '0' && c <= '9';
}

static int cx_id0(int c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static int cx_id(int c)
{
    return cx_id0(c) || cx_digit(c);
}

static u32 cx_pop(u32 m)
{
    u32 n = 0;
    while (m) {
        n += m & 1u;
        m >>= 1;
    }
    return n;
}

static int cx_sub_ok(i64 a, i64 b, i64 *o)
{
    if (b > 0 && a < CX_I64_MIN + b)
        return 0;
    if (b < 0 && a > CX_I64_MAX + b)
        return 0;
    *o = a - b;
    return 1;
}

static int cx_add_ok(i64 a, i64 b, i64 *o)
{
    if (b > 0 && a > CX_I64_MAX - b)
        return 0;
    if (b < 0 && a < CX_I64_MIN - b)
        return 0;
    *o = a + b;
    return 1;
}

static int cx_in_dom(const CxDom *d, i64 v)
{
    i64 off;
    if (!cx_sub_ok(v, d->lo, &off))
        return 0;
    if (off < 0 || off >= (i64)d->width)
        return 0;
    return (d->mask & (1u << (u32)off)) != 0;
}

static void cx_kill(CxDom *d, i64 v)
{
    i64 off;
    if (!cx_sub_ok(v, d->lo, &off))
        return;
    if (off < 0 || off >= (i64)d->width)
        return;
    d->mask &= ~(1u << (u32)off);
}

static int cx_only(const CxDom *d, i64 *v)
{
    u32 i;
    if (cx_pop(d->mask) != 1u)
        return 0;
    for (i = 0; i < d->width; i++) {
        if (d->mask & (1u << i)) {
            if (!cx_add_ok(d->lo, (i64)i, v))
                return 0;
            return 1;
        }
    }
    return 0;
}

static i64 cx_val_at(const CxDom *d, u32 bit)
{
    return d->lo + (i64)bit;
}

void gv3_cx_init(Gv3CxProb *p)
{
    if (p)
        cx_zero(p, sizeof(*p));
}

int gv3_cx_find_var(const Gv3CxProb *p, const char *name, u32 *idx)
{
    u32 i;
    if (!p || !name || !idx)
        return CX_INVALID;
    for (i = 0; i < p->nvar; i++) {
        if (cx_eq(p->var[i].name, name)) {
            *idx = i;
            return CX_OK;
        }
    }
    return CX_INVALID;
}

int gv3_cx_add_var(Gv3CxProb *p, const char *name, i64 lo, i64 hi)
{
    u32 i, n;
    i64 span;
    if (!p || !name || !name[0])
        return CX_INVALID;
    n = cx_len(name);
    if (n >= CX_NAME)
        return CX_INVALID;
    if (!cx_id0((unsigned char)name[0]))
        return CX_INVALID;
    for (i = 1; i < n; i++) {
        if (!cx_id((unsigned char)name[i]))
            return CX_INVALID;
    }
    if (p->nvar >= CX_VAR_MAX)
        return CX_CAPACITY;
    if (gv3_cx_find_var(p, name, &i) == CX_OK)
        return CX_INVALID;
    if (lo > hi)
        return CX_INVALID;
    if (!cx_sub_ok(hi, lo, &span))
        return CX_OVERFLOW;
    if (!cx_add_ok(span, 1, &span))
        return CX_OVERFLOW;
    if (span > (i64)CX_DOM_MAX)
        return CX_CAPACITY;
    for (i = 0; i < n; i++)
        p->var[p->nvar].name[i] = name[i];
    p->var[p->nvar].name[n] = 0;
    p->var[p->nvar].lo = lo;
    p->var[p->nvar].hi = hi;
    p->nvar++;
    return CX_OK;
}

static int cx_push_con(Gv3CxProb *p, const Gv3CxCon *c)
{
    if (!p || !c)
        return CX_INVALID;
    if (p->ncon >= CX_CON_MAX)
        return CX_CAPACITY;
    p->con[p->ncon] = *c;
    p->ncon++;
    return CX_OK;
}

int gv3_cx_add_rel_c(Gv3CxProb *p, u32 kind, u32 v, i64 c)
{
    Gv3CxCon con;
    if (!p || v >= p->nvar)
        return CX_INVALID;
    if (kind < CX_EQ_C || kind > CX_GE_C)
        return CX_INVALID;
    cx_zero(&con, sizeof(con));
    con.kind = kind;
    con.a = v;
    con.c = c;
    return cx_push_con(p, &con);
}

int gv3_cx_add_rel_v(Gv3CxProb *p, u32 kind, u32 a, u32 b)
{
    Gv3CxCon con;
    if (!p || a >= p->nvar || b >= p->nvar)
        return CX_INVALID;
    if (kind < CX_EQ_V || kind > CX_GE_V)
        return CX_INVALID;
    cx_zero(&con, sizeof(con));
    con.kind = kind;
    con.a = a;
    con.b = b;
    return cx_push_con(p, &con);
}

int gv3_cx_add_alldiff(Gv3CxProb *p, const u32 *vars, u32 n)
{
    Gv3CxCon con;
    u32 i, j, nad = 0;
    if (!p || !vars || n < 2u)
        return CX_INVALID;
    if (n > CX_AD_MAX)
        return CX_CAPACITY;
    for (i = 0; i < p->ncon; i++) {
        if (p->con[i].kind == CX_ALLDIFF)
            nad++;
    }
    if (nad >= CX_ADSET_MAX)
        return CX_CAPACITY;
    for (i = 0; i < n; i++) {
        if (vars[i] >= p->nvar)
            return CX_INVALID;
        for (j = 0; j < i; j++) {
            if (vars[j] == vars[i])
                return CX_INVALID;
        }
    }
    cx_zero(&con, sizeof(con));
    con.kind = CX_ALLDIFF;
    con.n = n;
    for (i = 0; i < n; i++)
        con.set[i] = vars[i];
    return cx_push_con(p, &con);
}

static int cx_rel_holds(u32 kind, i64 x, i64 y)
{
    switch (kind) {
    case CX_EQ_C:
    case CX_EQ_V:
        return x == y;
    case CX_NE_C:
    case CX_NE_V:
        return x != y;
    case CX_LT_C:
    case CX_LT_V:
        return x < y;
    case CX_LE_C:
    case CX_LE_V:
        return x <= y;
    case CX_GT_C:
    case CX_GT_V:
        return x > y;
    case CX_GE_C:
    case CX_GE_V:
        return x >= y;
    default:
        return 0;
    }
}

static int cx_prune_unary(CxDom *d, u32 kind, i64 c)
{
    u32 i;
    i64 v;
    u32 before = d->mask;
    for (i = 0; i < d->width; i++) {
        if (!(d->mask & (1u << i)))
            continue;
        v = cx_val_at(d, i);
        if (!cx_rel_holds(kind, v, c))
            d->mask &= ~(1u << i);
    }
    if (!d->mask)
        return CX_UNSAT;
    return d->mask != before ? 1 : 0;
}

static int cx_prune_binary(CxDom *da, CxDom *db, u32 kind)
{
    u32 i, j, keep_a = 0, keep_b = 0;
    i64 va, vb;
    int found;
    for (i = 0; i < da->width; i++) {
        if (!(da->mask & (1u << i)))
            continue;
        va = cx_val_at(da, i);
        found = 0;
        for (j = 0; j < db->width; j++) {
            if (!(db->mask & (1u << j)))
                continue;
            vb = cx_val_at(db, j);
            if (cx_rel_holds(kind, va, vb)) {
                found = 1;
                break;
            }
        }
        if (found)
            keep_a |= 1u << i;
    }
    for (j = 0; j < db->width; j++) {
        if (!(db->mask & (1u << j)))
            continue;
        vb = cx_val_at(db, j);
        found = 0;
        for (i = 0; i < da->width; i++) {
            if (!(da->mask & (1u << i)))
                continue;
            va = cx_val_at(da, i);
            if (cx_rel_holds(kind, va, vb)) {
                found = 1;
                break;
            }
        }
        if (found)
            keep_b |= 1u << j;
    }
    if (!keep_a || !keep_b)
        return CX_UNSAT;
    if (keep_a == da->mask && keep_b == db->mask)
        return 0;
    da->mask = keep_a;
    db->mask = keep_b;
    return 1;
}

static int cx_prune_alldiff(CxState *st, const Gv3CxCon *c)
{
    u32 i, j, b, k, nun = 0, ch = 0;
    i64 v;
    i64 uniq[CX_DOM_MAX * CX_VAR_MAX];
    u32 before[CX_AD_MAX];

    for (i = 0; i < c->n; i++)
        before[i] = st->d[c->set[i]].mask;

    for (i = 0; i < c->n; i++) {
        if (!cx_only(&st->d[c->set[i]], &v))
            continue;
        for (j = 0; j < c->n; j++) {
            if (j == i)
                continue;
            if (cx_in_dom(&st->d[c->set[j]], v)) {
                cx_kill(&st->d[c->set[j]], v);
                if (!st->d[c->set[j]].mask)
                    return CX_UNSAT;
            }
        }
    }

    for (i = 0; i < c->n; i++) {
        CxDom *d = &st->d[c->set[i]];
        for (b = 0; b < d->width; b++) {
            int seen = 0;
            if (!(d->mask & (1u << b)))
                continue;
            v = cx_val_at(d, b);
            for (k = 0; k < nun; k++) {
                if (uniq[k] == v) {
                    seen = 1;
                    break;
                }
            }
            if (!seen) {
                if (nun >= CX_DOM_MAX * CX_VAR_MAX)
                    return CX_CAPACITY;
                uniq[nun++] = v;
            }
        }
    }
    if (nun < c->n)
        return CX_UNSAT;

    for (i = 0; i < c->n; i++) {
        if (st->d[c->set[i]].mask != before[i])
            ch = 1;
    }
    return (int)ch;
}

static int cx_propagate(const Gv3CxProb *p, CxState *st)
{
    u32 pass, i;
    int ch, r;
    for (pass = 0; pass < 64u; pass++) {
        ch = 0;
        for (i = 0; i < p->ncon; i++) {
            const Gv3CxCon *c = &p->con[i];
            if (c->kind >= CX_EQ_C && c->kind <= CX_GE_C) {
                r = cx_prune_unary(&st->d[c->a], c->kind, c->c);
                if (r == CX_UNSAT)
                    return CX_UNSAT;
                if (r > 0)
                    ch = 1;
            } else if (c->kind >= CX_EQ_V && c->kind <= CX_GE_V) {
                r = cx_prune_binary(&st->d[c->a], &st->d[c->b], c->kind);
                if (r == CX_UNSAT)
                    return CX_UNSAT;
                if (r > 0)
                    ch = 1;
            } else if (c->kind == CX_ALLDIFF) {
                r = cx_prune_alldiff(st, c);
                if (r < 0)
                    return r;
                if (r > 0)
                    ch = 1;
            } else {
                return CX_INVALID;
            }
        }
        if (!ch)
            return CX_OK;
    }
    return CX_CAPACITY;
}

static int cx_assigned_ok(const Gv3CxProb *p, const i64 *val)
{
    u32 i, j, k;
    for (i = 0; i < p->nvar; i++) {
        if (val[i] < p->var[i].lo || val[i] > p->var[i].hi)
            return 0;
    }
    for (i = 0; i < p->ncon; i++) {
        const Gv3CxCon *c = &p->con[i];
        if (c->kind >= CX_EQ_C && c->kind <= CX_GE_C) {
            if (!cx_rel_holds(c->kind, val[c->a], c->c))
                return 0;
        } else if (c->kind >= CX_EQ_V && c->kind <= CX_GE_V) {
            if (!cx_rel_holds(c->kind, val[c->a], val[c->b]))
                return 0;
        } else if (c->kind == CX_ALLDIFF) {
            for (j = 0; j < c->n; j++) {
                for (k = j + 1; k < c->n; k++) {
                    if (val[c->set[j]] == val[c->set[k]])
                        return 0;
                }
            }
        } else {
            return 0;
        }
    }
    return 1;
}

static int cx_pick(const CxState *st)
{
    u32 i, bestn = 99;
    int idx = -1;
    for (i = 0; i < st->nvar; i++) {
        u32 n = cx_pop(st->d[i].mask);
        if (n == 0)
            return -2;
        if (n > 1u && n < bestn) {
            bestn = n;
            idx = (int)i;
        }
    }
    return idx;
}

static int cx_search(const Gv3CxProb *p, CxState *st)
{
    int pick, r;
    u32 b, i;
    CxDom save;
    i64 val[CX_VAR_MAX];

    if (st->nodes >= CX_NODE_MAX) {
        st->rc = CX_CAPACITY;
        return CX_CAPACITY;
    }
    st->nodes++;
    r = cx_propagate(p, st);
    if (r != CX_OK) {
        if (r == CX_UNSAT)
            return CX_UNSAT;
        st->rc = r;
        return r;
    }
    pick = cx_pick(st);
    if (pick == -2)
        return CX_UNSAT;
    if (pick < 0) {
        for (i = 0; i < st->nvar; i++) {
            if (!cx_only(&st->d[i], &val[i]))
                return CX_UNSAT;
        }
        if (!cx_assigned_ok(p, val))
            return CX_UNSAT;
        if (st->nsol == 0) {
            for (i = 0; i < st->nvar; i++)
                st->first[i] = val[i];
        }
        st->nsol++;
        if (!(st->flags & CX_REQUIRE_UNIQUE))
            return CX_OK;
        if (st->nsol >= 2u) {
            st->rc = CX_UNDERDET;
            return CX_UNDERDET;
        }
        return CX_UNSAT;
    }
    save = st->d[pick];
    for (b = 0; b < save.width; b++) {
        CxState next;
        if (!(save.mask & (1u << b)))
            continue;
        next = *st;
        next.d[pick].mask = 1u << b;
        r = cx_search(p, &next);
        st->nodes = next.nodes;
        st->nsol = next.nsol;
        for (i = 0; i < st->nvar; i++)
            st->first[i] = next.first[i];
        if (r == CX_OK && !(st->flags & CX_REQUIRE_UNIQUE))
            return CX_OK;
        if (r == CX_UNDERDET || r == CX_CAPACITY || r == CX_INVALID || r == CX_OVERFLOW) {
            st->rc = r;
            return r;
        }
    }
    return CX_UNSAT;
}

static int cx_validate_prob(const Gv3CxProb *p)
{
    u32 i, j;
    i64 span;
    if (!p)
        return CX_INVALID;
    if (p->nvar == 0)
        return CX_INVALID;
    if (p->nvar > CX_VAR_MAX)
        return CX_CAPACITY;
    if (p->ncon > CX_CON_MAX)
        return CX_CAPACITY;
    for (i = 0; i < p->nvar; i++) {
        if (!p->var[i].name[0] || p->var[i].lo > p->var[i].hi)
            return CX_INVALID;
        if (!cx_sub_ok(p->var[i].hi, p->var[i].lo, &span) || !cx_add_ok(span, 1, &span))
            return CX_OVERFLOW;
        if (span > (i64)CX_DOM_MAX)
            return CX_CAPACITY;
    }
    for (i = 0; i < p->ncon; i++) {
        const Gv3CxCon *c = &p->con[i];
        if (c->kind >= CX_EQ_C && c->kind <= CX_GE_C) {
            if (c->a >= p->nvar)
                return CX_INVALID;
        } else if (c->kind >= CX_EQ_V && c->kind <= CX_GE_V) {
            if (c->a >= p->nvar || c->b >= p->nvar)
                return CX_INVALID;
        } else if (c->kind == CX_ALLDIFF) {
            if (c->n < 2u)
                return CX_INVALID;
            if (c->n > CX_AD_MAX)
                return CX_CAPACITY;
            for (j = 0; j < c->n; j++) {
                if (c->set[j] >= p->nvar)
                    return CX_INVALID;
            }
        } else {
            return CX_INVALID;
        }
    }
    return CX_OK;
}

int gv3_cx_solve(const Gv3CxProb *p, u32 flags, Gv3CxSol *out)
{
    CxState st;
    u32 i, w;
    int r;
    i64 span;

    if (out)
        cx_zero(out, sizeof(*out));
    r = cx_validate_prob(p);
    if (r != CX_OK)
        return r;
    if (!out)
        return CX_INVALID;
    if (flags & ~CX_REQUIRE_UNIQUE)
        return CX_INVALID;

    cx_zero(&st, sizeof(st));
    st.nvar = p->nvar;
    st.flags = flags;
    for (i = 0; i < p->nvar; i++) {
        if (!cx_sub_ok(p->var[i].hi, p->var[i].lo, &span) || !cx_add_ok(span, 1, &span))
            return CX_OVERFLOW;
        w = (u32)span;
        if (w == 0 || w > CX_DOM_MAX)
            return CX_CAPACITY;
        st.d[i].lo = p->var[i].lo;
        st.d[i].width = w;
        st.d[i].mask = (1u << w) - 1u;
    }

    r = cx_search(p, &st);
    out->nvar = p->nvar;
    out->nsol = st.nsol;
    if (flags & CX_REQUIRE_UNIQUE) {
        if (st.rc == CX_CAPACITY || r == CX_CAPACITY)
            return CX_CAPACITY;
        if (st.nsol == 0)
            return CX_UNSAT;
        if (st.nsol >= 2u || r == CX_UNDERDET)
            return CX_UNDERDET;
        for (i = 0; i < p->nvar; i++)
            out->val[i] = st.first[i];
        if (!cx_assigned_ok(p, out->val))
            return CX_UNSAT;
        return CX_OK;
    }
    if (st.nsol == 0)
        return (r == CX_CAPACITY || st.rc == CX_CAPACITY) ? CX_CAPACITY : CX_UNSAT;
    for (i = 0; i < p->nvar; i++)
        out->val[i] = st.first[i];
    if (!cx_assigned_ok(p, out->val))
        return CX_UNSAT;
    return CX_OK;
}

static int cx_parse_i64(const char *s, u32 *used, i64 *out)
{
    u32 i = 0;
    int neg = 0;
    i64 v = 0;
    if (!s || !s[0] || !used || !out)
        return 0;
    if (s[0] == '-') {
        neg = 1;
        i = 1;
        if (!cx_digit((unsigned char)s[i]))
            return 0;
    }
    while (cx_digit((unsigned char)s[i])) {
        int d = s[i] - '0';
        if (v > (CX_I64_MAX - (i64)d) / 10)
            return 0;
        v = v * 10 + d;
        i++;
    }
    if (i == 0 || (neg && i == 1))
        return 0;
    if (neg)
        v = -v;
    *used = i;
    *out = v;
    return 1;
}

typedef struct {
    const char *s;
    u32 i;
} CxPx;

static void cx_skip(CxPx *x)
{
    while (x->s[x->i] && cx_space((unsigned char)x->s[x->i]))
        x->i++;
}

static int cx_tok(CxPx *x, char *out, u32 cap)
{
    u32 n = 0;
    cx_skip(x);
    if (!x->s[x->i])
        return 0;
    while (x->s[x->i] && !cx_space((unsigned char)x->s[x->i])) {
        if (n + 1 >= cap)
            return -1;
        out[n++] = x->s[x->i++];
    }
    out[n] = 0;
    return 1;
}

static int cx_kind_c(const char *t, u32 *k)
{
    if (cx_eq(t, "eqc")) {
        *k = CX_EQ_C;
        return 1;
    }
    if (cx_eq(t, "nec")) {
        *k = CX_NE_C;
        return 1;
    }
    if (cx_eq(t, "ltc")) {
        *k = CX_LT_C;
        return 1;
    }
    if (cx_eq(t, "lec")) {
        *k = CX_LE_C;
        return 1;
    }
    if (cx_eq(t, "gtc")) {
        *k = CX_GT_C;
        return 1;
    }
    if (cx_eq(t, "gec")) {
        *k = CX_GE_C;
        return 1;
    }
    return 0;
}

static int cx_kind_v(const char *t, u32 *k)
{
    if (cx_eq(t, "eqv")) {
        *k = CX_EQ_V;
        return 1;
    }
    if (cx_eq(t, "nev")) {
        *k = CX_NE_V;
        return 1;
    }
    if (cx_eq(t, "ltv")) {
        *k = CX_LT_V;
        return 1;
    }
    if (cx_eq(t, "lev")) {
        *k = CX_LE_V;
        return 1;
    }
    if (cx_eq(t, "gtv")) {
        *k = CX_GT_V;
        return 1;
    }
    if (cx_eq(t, "gev")) {
        *k = CX_GE_V;
        return 1;
    }
    return 0;
}

static int cx_is_kw(const char *name)
{
    u32 dummy = 0;
    return cx_eq(name, "v") || cx_eq(name, "ad") || cx_kind_c(name, &dummy) ||
           cx_kind_v(name, &dummy);
}

int gv3_cx_parse(const char *text, Gv3CxProb *p)
{
    CxPx x;
    char tok[24];
    int t;
    if (!text || !p)
        return CX_INVALID;
    if (cx_len(text) >= CX_TEXT_MAX)
        return CX_CAPACITY;
    gv3_cx_init(p);
    x.s = text;
    x.i = 0;
    for (;;) {
        t = cx_tok(&x, tok, 24);
        if (t == 0)
            break;
        if (t < 0)
            return CX_INVALID;
        if (cx_eq(tok, "v")) {
            char name[CX_NAME];
            char n1[24], n2[24];
            u32 u;
            i64 lo, hi;
            if (cx_tok(&x, name, CX_NAME) != 1)
                return CX_INVALID;
            if (cx_tok(&x, n1, 24) != 1 || cx_tok(&x, n2, 24) != 1)
                return CX_INVALID;
            if (!cx_parse_i64(n1, &u, &lo) || n1[u])
                return CX_INVALID;
            if (!cx_parse_i64(n2, &u, &hi) || n2[u])
                return CX_INVALID;
            t = gv3_cx_add_var(p, name, lo, hi);
            if (t != CX_OK)
                return t;
        } else {
            u32 kind = 0;
            if (cx_kind_c(tok, &kind)) {
                u32 idx, u;
                char name[CX_NAME], num[24];
                i64 c;
                if (cx_tok(&x, name, CX_NAME) != 1)
                    return CX_INVALID;
                if (cx_tok(&x, num, 24) != 1)
                    return CX_INVALID;
                if (gv3_cx_find_var(p, name, &idx) != CX_OK)
                    return CX_INVALID;
                if (!cx_parse_i64(num, &u, &c) || num[u])
                    return CX_INVALID;
                t = gv3_cx_add_rel_c(p, kind, idx, c);
                if (t != CX_OK)
                    return t;
            } else if (cx_kind_v(tok, &kind)) {
                u32 ia, ib;
                char na[CX_NAME], nb[CX_NAME];
                if (cx_tok(&x, na, CX_NAME) != 1 || cx_tok(&x, nb, CX_NAME) != 1)
                    return CX_INVALID;
                if (gv3_cx_find_var(p, na, &ia) != CX_OK ||
                    gv3_cx_find_var(p, nb, &ib) != CX_OK)
                    return CX_INVALID;
                t = gv3_cx_add_rel_v(p, kind, ia, ib);
                if (t != CX_OK)
                    return t;
            } else if (cx_eq(tok, "ad")) {
                u32 vars[CX_AD_MAX];
                u32 n = 0;
                for (;;) {
                    char name[CX_NAME];
                    u32 save = x.i;
                    int r = cx_tok(&x, name, CX_NAME);
                    if (r == 0)
                        break;
                    if (r < 0)
                        return CX_INVALID;
                    if (cx_is_kw(name)) {
                        x.i = save;
                        break;
                    }
                    if (n >= CX_AD_MAX)
                        return CX_CAPACITY;
                    if (gv3_cx_find_var(p, name, &vars[n]) != CX_OK)
                        return CX_INVALID;
                    n++;
                }
                t = gv3_cx_add_alldiff(p, vars, n);
                if (t != CX_OK)
                    return t;
            } else {
                return CX_INVALID;
            }
        }
    }
    if (p->nvar == 0)
        return CX_INVALID;
    return CX_OK;
}

int gv3_cx_solve_text(const char *text, u32 flags, Gv3CxProb *prob, Gv3CxSol *out)
{
    int r;
    Gv3CxProb local;
    Gv3CxProb *p = prob ? prob : &local;
    r = gv3_cx_parse(text, p);
    if (r != CX_OK)
        return r;
    return gv3_cx_solve(p, flags, out);
}

int gv3_cx_solve_calibrated(const Gv3CxProb *p, Gv3CxSol *out, u32 *conf, u32 *nsol)
{
    int r;
    if (conf)
        *conf = 0;
    if (nsol)
        *nsol = 0;
    r = gv3_cx_solve(p, CX_REQUIRE_UNIQUE, out);
    if (out && nsol)
        *nsol = out->nsol;
    if (r == CX_OK) {
        if (conf)
            *conf = 1000;
        return CX_OK;
    }
    if (r == CX_UNDERDET) {
        if (conf)
            *conf = 0;
        return CX_UNDERDET;
    }
    return r;
}

static int cx_nl_ieq(const char *a, const char *b)
{
    u32 i = 0;
    if (!a || !b)
        return 0;
    while (a[i] && b[i]) {
        char ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb + 32);
        if (ca != cb)
            return 0;
        i++;
    }
    return a[i] == 0 && b[i] == 0;
}

int gv3_cx_parse_nl(const char *text, Gv3CxProb *p)
{
    /* Bounded constraint English:
         VAR from LO to HI
         VAR equals N
         VAR less than VAR
         VAR greater than VAR
       Unknown leftover fails closed. */
    char tok[32][CX_NAME + 8];
    u32 n = 0, i = 0, k;
    if (!text || !p)
        return CX_INVALID;
    gv3_cx_init(p);
    while (text[i]) {
        while (text[i] && cx_space((unsigned char)text[i]))
            i++;
        if (!text[i])
            break;
        if (n >= 32)
            return CX_CAPACITY;
        k = 0;
        while (text[i] && !cx_space((unsigned char)text[i]) && text[i] != ',' && text[i] != '.') {
            if (k + 1 >= CX_NAME + 8)
                return CX_INVALID;
            tok[n][k++] = text[i++];
        }
        tok[n][k] = 0;
        if (text[i] == ',' || text[i] == '.')
            i++;
        if (k)
            n++;
    }
    if (!n)
        return CX_INVALID;
    for (i = 0; i + 4 < n; i++) {
        if (cx_nl_ieq(tok[i + 1], "from") && cx_nl_ieq(tok[i + 3], "to")) {
            u32 u;
            i64 lo, hi;
            int r;
            if (!cx_parse_i64(tok[i + 2], &u, &lo) || tok[i + 2][u])
                return CX_INVALID;
            if (!cx_parse_i64(tok[i + 4], &u, &hi) || tok[i + 4][u])
                return CX_INVALID;
            r = gv3_cx_add_var(p, tok[i], lo, hi);
            if (r != CX_OK)
                return r;
        }
    }
    for (i = 0; i + 2 < n; i++) {
        u32 ia, ib, u;
        i64 c;
        int r;
        if (cx_nl_ieq(tok[i + 1], "equals") || cx_nl_ieq(tok[i + 1], "equal")) {
            if (gv3_cx_find_var(p, tok[i], &ia) != CX_OK)
                return CX_INVALID;
            if (cx_parse_i64(tok[i + 2], &u, &c) && !tok[i + 2][u]) {
                r = gv3_cx_add_rel_c(p, CX_EQ_C, ia, c);
                if (r != CX_OK)
                    return r;
            } else if (gv3_cx_find_var(p, tok[i + 2], &ib) == CX_OK) {
                r = gv3_cx_add_rel_v(p, CX_EQ_V, ia, ib);
                if (r != CX_OK)
                    return r;
            } else {
                return CX_INVALID;
            }
        }
        if (cx_nl_ieq(tok[i + 1], "less") && i + 3 < n && cx_nl_ieq(tok[i + 2], "than")) {
            if (gv3_cx_find_var(p, tok[i], &ia) != CX_OK)
                return CX_INVALID;
            if (cx_parse_i64(tok[i + 3], &u, &c) && !tok[i + 3][u])
                r = gv3_cx_add_rel_c(p, CX_LT_C, ia, c);
            else if (gv3_cx_find_var(p, tok[i + 3], &ib) == CX_OK)
                r = gv3_cx_add_rel_v(p, CX_LT_V, ia, ib);
            else
                return CX_INVALID;
            if (r != CX_OK)
                return r;
        }
        if (cx_nl_ieq(tok[i + 1], "greater") && i + 3 < n && cx_nl_ieq(tok[i + 2], "than")) {
            if (gv3_cx_find_var(p, tok[i], &ia) != CX_OK)
                return CX_INVALID;
            if (cx_parse_i64(tok[i + 3], &u, &c) && !tok[i + 3][u])
                r = gv3_cx_add_rel_c(p, CX_GT_C, ia, c);
            else if (gv3_cx_find_var(p, tok[i + 3], &ib) == CX_OK)
                r = gv3_cx_add_rel_v(p, CX_GT_V, ia, ib);
            else
                return CX_INVALID;
            if (r != CX_OK)
                return r;
        }
    }
    if (p->nvar == 0)
        return CX_INVALID;
    return CX_OK;
}

const char *gv3_cx_error(int code)
{
    switch (code) {
    case CX_OK:
        return "ok";
    case CX_UNKNOWN:
        return "unknown";
    case CX_UNSAT:
        return "unsat";
    case CX_UNDERDET:
        return "underdet";
    case CX_CAPACITY:
        return "capacity";
    case CX_INVALID:
        return "invalid";
    case CX_OVERFLOW:
        return "overflow";
    default:
        return "error";
    }
}
