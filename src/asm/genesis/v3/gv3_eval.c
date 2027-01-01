/* Bounded signed 64-bit expression evaluator and counterexample revision. */
#include "gv3.h"

#define EV_MAXLEN 4096
#define EV_MAXDEPTH 64
#define IMAX 0x7FFFFFFFFFFFFFFFll
#define IMIN (-IMAX - 1)

typedef struct { const char *s; GvReg *reg; int err, depth; } Ev;

static i64 expr(Ev *e);
static i64 fail(Ev *e, int c) { if (!e->err) e->err = c; return 0; }
static char peek(Ev *e) { while (gv_isspace(*e->s)) e->s++; return *e->s; }

static i64 add(Ev *e, i64 a, i64 b) {
    if ((b > 0 && a > IMAX - b) || (b < 0 && a < IMIN - b)) return fail(e, EV_OVERFLOW);
    return a + b;
}
static i64 sub(Ev *e, i64 a, i64 b) {
    if ((b < 0 && a > IMAX + b) || (b > 0 && a < IMIN + b)) return fail(e, EV_OVERFLOW);
    return a - b;
}
static i64 mul(Ev *e, i64 a, i64 b) {
    u64 ua = a < 0 ? 0 - (u64)a : (u64)a, ub = b < 0 ? 0 - (u64)b : (u64)b;
    int neg = (a < 0) != (b < 0);
    u64 lim = neg ? (u64)IMAX + 1 : (u64)IMAX;
    if (ub && ua > lim / ub) return fail(e, EV_OVERFLOW);
    return (i64)(neg ? 0 - ua * ub : ua * ub);
}
static i64 dv(Ev *e, i64 a, i64 b, int mod) {
    if (!b) return fail(e, EV_DIV0);
    if (a == IMIN && b == -1) return mod ? 0 : fail(e, EV_OVERFLOW);
    return mod ? a % b : a / b;
}

static i64 call(Ev *e, const char *name, const i64 *v, int n) {
    int i; i64 r = v[0];
    if (gv_eq(name, "abs")) {
        if (n != 1) return fail(e, EV_SYNTAX);
        if (r == (i64)0x8000000000000000LL) return fail(e, EV_OVERFLOW);
        return gv3_abs_i64(r);
    }
    if (gv_eq(name, "min") || gv_eq(name, "max")) {
        int mx = name[1] == 'a';
        if (n < 2) return fail(e, EV_SYNTAX);
        for (i = 1; i < n; i++) r = mx ? gv3_max_i64(r, v[i]) : gv3_min_i64(r, v[i]);
        return r;
    }
    if (gv_eq(name, "add") || gv_eq(name, "sub") || gv_eq(name, "mul") || gv_eq(name, "div") || gv_eq(name, "mod")) {
        if (n != 2) return fail(e, EV_SYNTAX);
        if (name[0] == 'a') return add(e, r, v[1]);
        if (name[0] == 's') return sub(e, r, v[1]);
        if (name[0] == 'd') return dv(e, r, v[1], 0);
        return name[1] == 'u' ? mul(e, r, v[1]) : dv(e, r, v[1], 1);
    }
    if (gv_eq(name, "gcd")) {
        i64 a, b;
        if (n != 2) return fail(e, EV_SYNTAX);
        if (v[0] == IMIN || v[1] == IMIN) return fail(e, EV_OVERFLOW);
        a = gv3_abs_i64(v[0]); b = gv3_abs_i64(v[1]);
        return (i64)gv3_gcd_u64((u64)a, (u64)b);
    }
    if (gv_eq(name, "pow")) {
        i64 base, exp, acc = 1;
        if (n != 2 || v[1] < 0) return fail(e, EV_SYNTAX);
        base = v[0]; exp = v[1];
        while (exp--) acc = mul(e, acc, base);
        return acc;
    }
    if (gv_eq(name, "lcm")) {
        i64 g, aa, bb;
        if (n != 2) return fail(e, EV_SYNTAX);
        if (v[0] == IMIN || v[1] == IMIN) return fail(e, EV_OVERFLOW);
        aa = v[0] < 0 ? -v[0] : v[0]; bb = v[1] < 0 ? -v[1] : v[1];
        g = (i64)gv3_gcd_u64((u64)aa, (u64)bb);
        if (!g) return 0;
        {
            u64 l = gv3_lcm_u64((u64)aa, (u64)bb);
            if (l > (u64)IMAX) return fail(e, EV_OVERFLOW);
            return (i64)l;
        }
    }
    if (gv_eq(name, "sqrt")) {
        i64 x, r = 0;
        if (n != 1 || v[0] < 0) return fail(e, EV_SYNTAX);
        x = v[0];
        return (i64)gv3_isqrt_u64((u64)x);
    }
    if (gv_eq(name, "prime")) {
        i64 x, d;
        if (n != 1) return fail(e, EV_SYNTAX);
        x = v[0];
        if (x < 2) return 0;
        if (x == 2) return 1;
        if ((x & 1) == 0) return 0;
        for (d = 3; d <= x / d; d += 2) if (x % d == 0) return 0;
        return 1;
    }
    if (gv_eq(name, "modexp")) {
        i64 base, exp, mod, acc = 1;
        if (n != 3 || v[1] < 0 || v[2] <= 0) return fail(e, EV_SYNTAX);
        mod = v[2];
        base = v[0] % mod;
        if (base < 0) base += mod;
        exp = v[1];
        while (exp) {
            if (exp & 1) acc = mul(e, acc, base) % mod;
            if (e->err) return 0;
            exp >>= 1;
            if (exp) { base = mul(e, base, base) % mod; if (e->err) return 0; }
        }
        return acc;
    }
    if (gv_eq(name, "fib")) {
        i64 a = 0, b = 1, i;
        if (n != 1 || v[0] < 0 || v[0] > 92) return fail(e, EV_SYNTAX);
        for (i = 0; i < v[0]; i++) { i64 t = a + b; a = b; b = t; }
        return a;
    }
    if (gv_eq(name, "comb") || gv_eq(name, "perm")) {
        i64 n0, k0, i, c = 1;
        if (n != 2 || v[0] < 0 || v[1] < 0 || v[1] > v[0]) return fail(e, EV_SYNTAX);
        n0 = v[0]; k0 = v[1];
        if (name[0] == 'c' && k0 > n0 - k0) k0 = n0 - k0;
        for (i = 1; i <= k0; i++) {
            i64 f = name[0] == 'c' ? (n0 - k0 + i) : (n0 - i + 1);
            c = mul(e, c, f);
            if (e->err) return 0;
            if (name[0] == 'c') {
                if (c % i) return fail(e, EV_OVERFLOW);
                c /= i;
            }
        }
        return c;
    }
    if (gv_eq(name, "band") || gv_eq(name, "bor") || gv_eq(name, "bxor")) {
        if (n != 2) return fail(e, EV_SYNTAX);
        if (name[1] == 'a') return v[0] & v[1];
        if (name[1] == 'o') return v[0] | v[1];
        return v[0] ^ v[1];
    }
    if (gv_eq(name, "shl") || gv_eq(name, "shr")) {
        if (n != 2 || v[1] < 0 || v[1] > 63) return fail(e, EV_SYNTAX);
        if (name[2] == 'l') return (i64)((u64)v[0] << (u32)v[1]);
        return (i64)((u64)v[0] >> (u32)v[1]);
    }
    if (gv_eq(name, "popcount")) {
        if (n != 1) return fail(e, EV_SYNTAX);
        return (i64)gv3_popcnt_u64((u64)v[0]);
    }
    if (e->reg && SkillLookup(e->reg, name)) {
        u64 a[8], out;
        for (i = 0; i < n; i++) a[i] = (u64)v[i];
        if (!SkillDispatch(e->reg, name, a, n, &out)) return fail(e, EV_SYNTAX);
        return (i64)out;
    }
    return fail(e, EV_UNKNOWN);
}

static i64 unary(Ev *e) {
    char c = peek(e); i64 r = 0;
    if (e->err) return 0;
    if (++e->depth > EV_MAXDEPTH) return fail(e, EV_DEPTH);
    if (c == '-' || c == '+') {
        e->s++;
        r = unary(e);
        if (c == '-') r = sub(e, 0, r);
    } else if (c == '(') {
        e->s++;
        r = expr(e);
        if (peek(e) != ')') r = fail(e, EV_SYNTAX); else e->s++;
    } else if (c >= '0' && c <= '9') {
        u64 v = 0;
        while (*e->s >= '0' && *e->s <= '9') {
            v = v * 10 + (*e->s++ - '0');
            if (v > (u64)IMAX) { r = fail(e, EV_OVERFLOW); break; }
        }
        if (!e->err) r = (i64)v;
    } else if (gv_isid0(c)) {
        char name[32]; i64 v[8]; int k = 0, n = 0;
        while (gv_isid(*e->s)) { if (k == 31) return fail(e, EV_SYNTAX); name[k++] = *e->s++; }
        name[k] = 0;
        if (peek(e) != '(') return fail(e, EV_SYNTAX);
        e->s++;
        for (;;) {
            if (n == 8) return fail(e, EV_SYNTAX);
            v[n++] = expr(e);
            if (e->err) return 0;
            c = peek(e);
            if (c == ',') { e->s++; continue; }
            if (c != ')') return fail(e, EV_SYNTAX);
            e->s++;
            break;
        }
        r = call(e, name, v, n);
    } else r = fail(e, EV_SYNTAX);
    e->depth--;
    return r;
}

static i64 term(Ev *e) {
    i64 r = unary(e);
    while (!e->err) {
        char c = peek(e); i64 b;
        if (c != '*' && c != '/' && c != '%') break;
        e->s++;
        b = unary(e);
        if (e->err) break;
        r = c == '*' ? mul(e, r, b) : dv(e, r, b, c == '%');
    }
    return r;
}

static i64 expr(Ev *e) {
    i64 r = term(e);
    while (!e->err) {
        char c = peek(e); i64 b;
        if (c != '+' && c != '-') break;
        e->s++;
        b = term(e);
        if (e->err) break;
        r = c == '+' ? add(e, r, b) : sub(e, r, b);
    }
    return r;
}

/* Legacy forms such as "min 20 9" go through ExprParse. */
static int legacy(Ev *e, const char *s, i64 *out) {
    GvCall c; i64 v[8]; int i;
    while (*s) { if (*s == '(' || *s == ')' || *s == '-' || *s == '+' || *s == '*' || *s == '/' || *s == '%') return 0; s++; }
    if (!ExprParse(e->s, &c, sizeof c) || !c.argc || !c.len) return 0;
    for (i = 0; i < c.argc; i++) {
        if (c.args[i] > (u64)IMAX) return 0;
        v[i] = (i64)c.args[i];
    }
    *out = call(e, c.op, v, c.argc);
    return !e->err;
}

int gv3_eval(const char *s, GvReg *reg, i64 *out) {
    Ev e; i64 r; u32 n = 0;
    if (!s || !out) return EV_SYNTAX;
    while (s[n]) if (++n > EV_MAXLEN) return EV_DEPTH;
    e.s = s; e.reg = reg; e.err = 0; e.depth = 0;
    r = expr(&e);
    if (!e.err && peek(&e)) e.err = EV_SYNTAX;
    if (e.err == EV_SYNTAX) {
        Ev l; l.s = s; l.reg = reg; l.err = 0; l.depth = 0;
        if (legacy(&l, s, &r)) e.err = 0;
        else if (l.err) e.err = l.err;
    }
    if (!e.err) *out = r;
    return e.err;
}

const char *gv3_eval_error(int c) {
    switch (c) {
    case EV_SYNTAX: return "malformed expression";
    case EV_DIV0: return "division by zero";
    case EV_OVERFLOW: return "integer overflow";
    case EV_DEPTH: return "expression too long or too deeply nested";
    case EV_UNKNOWN: return "unknown function or skill";
    }
    return "ok";
}

/* Checks a program against one more example. On disagreement the example
   joins the training set and the program is refitted.
   Returns 1 already consistent, 2 revised, 0 cannot be revised. */
int gv3_revise(GvDesc *d, GvProg *p, const GvEx *ex) {
    u64 out; GvDesc nd; GvProg np; u32 i;
    if (!d || !p || !ex || !gs_eval(p, ex->x, ex->y, &out)) return 0;
    if (out == ex->out) return 1;
    if (d->ntrain >= 8) return 0;
    gv_copy(&nd, d, sizeof nd);
    nd.train[nd.ntrain++] = *ex;
    for (i = 0; i < nd.ntest; i++)
        if (nd.test[i].x == ex->x && nd.test[i].y == ex->y) return 0;
    if (gs_fit(&nd, sizeof nd, &np) != 1) return 0;
    gv_copy(d, &nd, sizeof nd);
    gv_copy(p, &np, sizeof np);
    return 2;
}
