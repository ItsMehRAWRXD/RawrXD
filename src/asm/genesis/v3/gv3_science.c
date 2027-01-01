/* Bounded scientific reasoning: unit-aware quantities, conversion,
 * conservation and simple linear relations. Kernel32 only.
 * Uses integer/rational arithmetic only. No CRT, no libm.
 * Does not embed held-out problem statements or answers.
 */
#include "gv3_science.h"

typedef signed char sci_i8;

#define SCI_I64_MAX ((i64)0x7FFFFFFFFFFFFFFFll)
#define SCI_I64_MIN (-SCI_I64_MAX - 1)
#define SCI_TOK_MAX 96
#define SCI_WORD 40
#define SCI_QTY_MAX 12
#define SCI_UNIT_MAX 48
#define SCI_DIM 5

enum {
    TK_END, TK_NUM, TK_WORD, TK_EQ, TK_PLUS, TK_MINUS, TK_STAR, TK_SLASH,
    TK_HAT, TK_Q, TK_COLON, TK_COMMA, TK_LP, TK_RP
};
enum { ROLE_NONE, ROLE_LENGTH, ROLE_TIME, ROLE_SPEED, ROLE_MASS, ROLE_ACCEL,
       ROLE_FORCE, ROLE_CURRENT, ROLE_VOLT, ROLE_RESIST, ROLE_POWER, ROLE_WORK,
       ROLE_VOLUME, ROLE_DENSITY, ROLE_TEMP, ROLE_INIT, ROLE_REMOVED, ROLE_ADDED };
enum { ASK_NONE, ASK_CONVERT, ASK_SPEED, ASK_LENGTH, ASK_TIME, ASK_FORCE,
       ASK_MASS, ASK_ACCEL, ASK_VOLT, ASK_CURRENT, ASK_RESIST, ASK_POWER,
       ASK_WORK, ASK_DENSITY, ASK_VOLUME, ASK_SUM, ASK_DIFF, ASK_REMAIN,
       ASK_QTY };

typedef struct { i64 n, d; } Rat;
typedef struct {
    u32 kind;
    Rat val;
    char text[SCI_WORD];
} Tok;
typedef struct {
    const char *name;
    const char *a1;
    const char *a2;
    const char *a3;
    i64 fn, fd;
    sci_i8 dim[SCI_DIM];
    u8 affine;
} UnitDef;
typedef struct {
    Rat si;
    sci_i8 dim[SCI_DIM];
    u32 role;
    u8 affine;
    char unit[SCI_UNIT_NAME];
} Qty;

static const UnitDef g_units[] = {
    { "1", "one", "dimensionless", 0, 1, 1, { 0, 0, 0, 0, 0 }, 0 },
    { "m", "meter", "meters", "metre", 1, 1, { 1, 0, 0, 0, 0 }, 0 },
    { "cm", "centimeter", "centimeters", "centimetre", 1, 100, { 1, 0, 0, 0, 0 }, 0 },
    { "mm", "millimeter", "millimeters", "millimetre", 1, 1000, { 1, 0, 0, 0, 0 }, 0 },
    { "km", "kilometer", "kilometers", "kilometre", 1000, 1, { 1, 0, 0, 0, 0 }, 0 },
    { "in", "inch", "inches", 0, 127, 5000, { 1, 0, 0, 0, 0 }, 0 },
    { "ft", "foot", "feet", 0, 381, 1250, { 1, 0, 0, 0, 0 }, 0 },
    { "yd", "yard", "yards", 0, 1143, 1250, { 1, 0, 0, 0, 0 }, 0 },
    { "mi", "mile", "miles", 0, 201168, 125, { 1, 0, 0, 0, 0 }, 0 },
    { "s", "sec", "second", "seconds", 1, 1, { 0, 0, 1, 0, 0 }, 0 },
    { "ms", "millisecond", "milliseconds", 0, 1, 1000, { 0, 0, 1, 0, 0 }, 0 },
    { "min", "minute", "minutes", 0, 60, 1, { 0, 0, 1, 0, 0 }, 0 },
    { "h", "hr", "hour", "hours", 3600, 1, { 0, 0, 1, 0, 0 }, 0 },
    { "d", "day", "days", 0, 86400, 1, { 0, 0, 1, 0, 0 }, 0 },
    { "kg", "kilogram", "kilograms", 0, 1, 1, { 0, 1, 0, 0, 0 }, 0 },
    { "g", "gram", "grams", 0, 1, 1000, { 0, 1, 0, 0, 0 }, 0 },
    { "mg", "milligram", "milligrams", 0, 1, 1000000, { 0, 1, 0, 0, 0 }, 0 },
    { "t", "tonne", "tonnes", "metricton", 1000, 1, { 0, 1, 0, 0, 0 }, 0 },
    { "lb", "pound", "pounds", 0, 45359237, 100000000, { 0, 1, 0, 0, 0 }, 0 },
    { "A", "amp", "ampere", "amperes", 1, 1, { 0, 0, 0, 1, 0 }, 0 },
    { "mA", "milliamp", "milliamps", "milliampere", 1, 1000, { 0, 0, 0, 1, 0 }, 0 },
    { "N", "newton", "newtons", 0, 1, 1, { 1, 1, -2, 0, 0 }, 0 },
    { "J", "joule", "joules", 0, 1, 1, { 2, 1, -2, 0, 0 }, 0 },
    { "kJ", "kilojoule", "kilojoules", 0, 1000, 1, { 2, 1, -2, 0, 0 }, 0 },
    { "W", "watt", "watts", 0, 1, 1, { 2, 1, -3, 0, 0 }, 0 },
    { "kW", "kilowatt", "kilowatts", 0, 1000, 1, { 2, 1, -3, 0, 0 }, 0 },
    { "V", "volt", "volts", 0, 1, 1, { 2, 1, -3, -1, 0 }, 0 },
    { "ohm", "ohms", 0, 0, 1, 1, { 2, 1, -3, -2, 0 }, 0 },
    { "m/s", "mps", 0, 0, 1, 1, { 1, 0, -1, 0, 0 }, 0 },
    { "km/h", "kph", "kmh", 0, 5, 18, { 1, 0, -1, 0, 0 }, 0 },
    { "mph", 0, 0, 0, 1397, 3125, { 1, 0, -1, 0, 0 }, 0 },
    { "m/s^2", "m/s2", 0, 0, 1, 1, { 1, 0, -2, 0, 0 }, 0 },
    { "m^3", "m3", 0, 0, 1, 1, { 3, 0, 0, 0, 0 }, 0 },
    { "cm^3", "cm3", "cc", 0, 1, 1000000, { 3, 0, 0, 0, 0 }, 0 },
    { "L", "liter", "liters", "litre", 1, 1000, { 3, 0, 0, 0, 0 }, 0 },
    { "ml", "milliliter", "milliliters", "millilitre", 1, 1000000, { 3, 0, 0, 0, 0 }, 0 },
    { "kg/m^3", "kg/m3", 0, 0, 1, 1, { -3, 1, 0, 0, 0 }, 0 },
    { "g/cm^3", "g/cm3", "g/cc", 0, 1000, 1, { -3, 1, 0, 0, 0 }, 0 },
    { "C", "degC", "celsius", 0, 1, 1, { 0, 0, 0, 0, 1 }, 1 },
    { "F", "degF", "fahrenheit", 0, 5, 9, { 0, 0, 0, 0, 1 }, 1 },
    { "K", "kelvin", 0, 0, 1, 1, { 0, 0, 0, 0, 1 }, 1 }
};

static u32 slen(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb + 32);
        if (ca != cb)
            return 0;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static void scopy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (!s)
        s = "";
    while (s[i] && i + 1 < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

static int is_space(int c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}
static int is_digit(int c) { return c >= '0' && c <= '9'; }
static int is_alpha(int c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}
static int is_wordch(int c)
{
    return is_alpha(c) || is_digit(c) || c == '_' || c == '/' || c == '^';
}

static u64 gcd_u(u64 a, u64 b)
{
    while (b) {
        u64 t = a % b;
        a = b;
        b = t;
    }
    return a;
}

static i64 iabs64(i64 v)
{
    if (v >= 0)
        return v;
    if (v == SCI_I64_MIN)
        return SCI_I64_MIN;
    return -v;
}

static int rat_norm(Rat *r)
{
    u64 g, an, ad;
    if (!r || r->d == 0)
        return 0;
    if (r->d < 0) {
        if (r->n == SCI_I64_MIN || r->d == SCI_I64_MIN)
            return 0;
        r->n = -r->n;
        r->d = -r->d;
    }
    if (r->n == 0) {
        r->d = 1;
        return 1;
    }
    if (r->n == SCI_I64_MIN)
        return 0;
    an = (u64)iabs64(r->n);
    ad = (u64)r->d;
    g = gcd_u(an, ad);
    if (!g)
        return 0;
    r->n /= (i64)g;
    r->d /= (i64)g;
    return 1;
}

static int mul_ok(i64 a, i64 b, i64 *out)
{
    u64 ua, ub, lim;
    int neg;
    if (!out)
        return 0;
    if (!a || !b) {
        *out = 0;
        return 1;
    }
    if (a == SCI_I64_MIN || b == SCI_I64_MIN)
        return 0;
    ua = a < 0 ? (u64)(-a) : (u64)a;
    ub = b < 0 ? (u64)(-b) : (u64)b;
    neg = (a < 0) != (b < 0);
    lim = neg ? (u64)SCI_I64_MAX + 1ull : (u64)SCI_I64_MAX;
    if (ub && ua > lim / ub)
        return 0;
    *out = neg ? -(i64)(ua * ub) : (i64)(ua * ub);
    if (neg && ua * ub == (u64)SCI_I64_MAX + 1ull)
        *out = SCI_I64_MIN;
    return 1;
}

static int add_ok(i64 a, i64 b, i64 *out)
{
    if (b > 0 && a > SCI_I64_MAX - b)
        return 0;
    if (b < 0 && a < SCI_I64_MIN - b)
        return 0;
    *out = a + b;
    return 1;
}

static int rat_mul(Rat a, Rat b, Rat *o)
{
    Rat r;
    if (!o || !rat_norm(&a) || !rat_norm(&b))
        return 0;
    if (!mul_ok(a.n, b.n, &r.n) || !mul_ok(a.d, b.d, &r.d))
        return 0;
    if (!rat_norm(&r))
        return 0;
    *o = r;
    return 1;
}

static int rat_div(Rat a, Rat b, Rat *o)
{
    Rat r;
    if (!o || b.n == 0)
        return 0;
    r.n = b.d;
    r.d = b.n;
    return rat_mul(a, r, o);
}

static int rat_add(Rat a, Rat b, Rat *o)
{
    i64 g, a1, b1, n1, n2, den;
    if (!o || !rat_norm(&a) || !rat_norm(&b))
        return 0;
    g = (i64)gcd_u((u64)a.d, (u64)b.d);
    if (!g)
        return 0;
    a1 = a.d / g;
    b1 = b.d / g;
    if (!mul_ok(a.n, b1, &n1) || !mul_ok(b.n, a1, &n2))
        return 0;
    if (!add_ok(n1, n2, &o->n) || !mul_ok(a.d, b1, &den))
        return 0;
    o->d = den;
    return rat_norm(o);
}

static int rat_sub(Rat a, Rat b, Rat *o)
{
    if (b.n == SCI_I64_MIN)
        return 0;
    b.n = -b.n;
    return rat_add(a, b, o);
}

static int rat_eq(Rat a, Rat b)
{
    if (!rat_norm(&a) || !rat_norm(&b))
        return 0;
    return a.n == b.n && a.d == b.d;
}

static int dim_eq(const sci_i8 *a, const sci_i8 *b)
{
    u32 i;
    for (i = 0; i < SCI_DIM; i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}

static void dim_copy(sci_i8 *d, const sci_i8 *s)
{
    u32 i;
    for (i = 0; i < SCI_DIM; i++)
        d[i] = s[i];
}

static int dim_mul(sci_i8 *o, const sci_i8 *a, const sci_i8 *b, int sign)
{
    u32 i;
    for (i = 0; i < SCI_DIM; i++) {
        int v = (int)a[i] + sign * (int)b[i];
        if (v < -8 || v > 8)
            return 0;
        o[i] = (sci_i8)v;
    }
    return 1;
}

static const UnitDef *unit_find(const char *name)
{
    u32 i;
    if (!name || !name[0])
        return 0;
    for (i = 0; i < (u32)(sizeof g_units / sizeof g_units[0]); i++) {
        const UnitDef *u = &g_units[i];
        if (ieq(name, u->name) || (u->a1 && ieq(name, u->a1)) ||
            (u->a2 && ieq(name, u->a2)) || (u->a3 && ieq(name, u->a3)))
            return u;
    }
    if (ieq(name, "metres") || ieq(name, "metres"))
        return unit_find("m");
    if (ieq(name, "ohms"))
        return unit_find("ohm");
    if (ieq(name, "litres"))
        return unit_find("L");
    return 0;
}

static int unit_si_factor(const UnitDef *u, Rat *f)
{
    if (!u || !f)
        return 0;
    f->n = u->fn;
    f->d = u->fd;
    return rat_norm(f);
}

static int to_si(Rat q, const UnitDef *u, Rat *si)
{
    Rat f, scaled, off;
    if (!u || !si)
        return 0;
    if (!unit_si_factor(u, &f) || !rat_mul(q, f, &scaled))
        return 0;
    if (!u->affine) {
        *si = scaled;
        return 1;
    }
    if (ieq(u->name, "C")) {
        off.n = 27315;
        off.d = 100;
        return rat_add(scaled, off, si);
    }
    if (ieq(u->name, "F")) {
        Rat c, shifted;
        off.n = 32;
        off.d = 1;
        if (!rat_sub(q, off, &shifted))
            return 0;
        f.n = 5;
        f.d = 9;
        if (!rat_mul(shifted, f, &c))
            return 0;
        off.n = 27315;
        off.d = 100;
        return rat_add(c, off, si);
    }
    *si = scaled;
    return 1;
}

static int from_si(Rat si, const UnitDef *u, Rat *q)
{
    Rat f, off, t;
    if (!u || !q)
        return 0;
    if (!u->affine) {
        if (!unit_si_factor(u, &f))
            return 0;
        return rat_div(si, f, q);
    }
    if (ieq(u->name, "K")) {
        *q = si;
        return 1;
    }
    off.n = 27315;
    off.d = 100;
    if (!rat_sub(si, off, &t))
        return 0;
    if (ieq(u->name, "C")) {
        *q = t;
        return 1;
    }
    f.n = 9;
    f.d = 5;
    if (!rat_mul(t, f, q))
        return 0;
    off.n = 32;
    off.d = 1;
    return rat_add(*q, off, q);
}

static int parse_i64_span(const char *s, u32 n, i64 *out)
{
    u32 i = 0;
    i64 v = 0;
    int neg = 0;
    if (!s || !n || !out)
        return 0;
    if (s[0] == '-') {
        neg = 1;
        i = 1;
        if (i >= n)
            return 0;
    }
    for (; i < n; i++) {
        if (!is_digit(s[i]))
            return 0;
        if (v > (SCI_I64_MAX - (s[i] - '0')) / 10)
            return 0;
        v = v * 10 + (s[i] - '0');
    }
    *out = neg ? -v : v;
    return 1;
}

static int parse_number(const char *s, u32 *used, Rat *out)
{
    u32 i = 0, whole_n, frac_n = 0;
    i64 whole = 0, frac = 0, den = 1;
    int neg = 0;
    Rat a, b;
    if (!s || !used || !out)
        return 0;
    if (s[0] == '-') {
        neg = 1;
        i = 1;
    }
    if (!is_digit(s[i]))
        return 0;
    whole_n = i;
    while (is_digit(s[i]))
        i++;
    if (!parse_i64_span(s + whole_n, i - whole_n, &whole))
        return 0;
    if (s[i] == '.' && is_digit(s[i + 1])) {
        i++;
        while (is_digit(s[i])) {
            if (den > SCI_I64_MAX / 10)
                return 0;
            if (frac > (SCI_I64_MAX - (s[i] - '0')) / 10)
                return 0;
            frac = frac * 10 + (s[i] - '0');
            den *= 10;
            i++;
        }
        a.n = whole;
        a.d = 1;
        b.n = frac;
        b.d = den;
        if (!rat_add(a, b, out))
            return 0;
    } else if (s[i] == '/' && (is_digit(s[i + 1]) || (s[i + 1] == '-' && is_digit(s[i + 2])))) {
        u32 j = i + 1, d0;
        i64 denv;
        i++;
        d0 = j;
        if (s[j] == '-')
            j++;
        while (is_digit(s[j]))
            j++;
        if (!parse_i64_span(s + d0, j - d0, &denv) || denv == 0)
            return 0;
        out->n = whole;
        out->d = denv;
        if (!rat_norm(out))
            return 0;
        i = j;
    } else {
        out->n = whole;
        out->d = 1;
    }
    if (neg) {
        if (out->n == SCI_I64_MIN)
            return 0;
        out->n = -out->n;
    }
    *used = i;
    return rat_norm(out);
}

static int tokenize(const char *s, Tok *tok, u32 cap, u32 *n)
{
    u32 i = 0, k = 0;
    if (!s || !tok || !n || !cap)
        return SCI_INVALID;
    while (s[i]) {
        u32 used = 0, w = 0;
        while (s[i] && is_space(s[i]))
            i++;
        if (!s[i])
            break;
        if (k + 1 >= cap)
            return SCI_CAPACITY;
        tok[k].kind = TK_WORD;
        tok[k].val.n = 0;
        tok[k].val.d = 1;
        tok[k].text[0] = 0;
        if (s[i] == '=' || (s[i] == ':' && s[i + 1] == '=')) {
            tok[k].kind = TK_EQ;
            tok[k].text[0] = '=';
            tok[k].text[1] = 0;
            i += (s[i] == ':') ? 2u : 1u;
            k++;
            continue;
        }
        if (s[i] == '+') { tok[k].kind = TK_PLUS; tok[k].text[0] = '+'; tok[k].text[1] = 0; i++; k++; continue; }
        if (s[i] == '*') { tok[k].kind = TK_STAR; tok[k].text[0] = '*'; tok[k].text[1] = 0; i++; k++; continue; }
        if (s[i] == '^') { tok[k].kind = TK_HAT; tok[k].text[0] = '^'; tok[k].text[1] = 0; i++; k++; continue; }
        if (s[i] == '?') { tok[k].kind = TK_Q; tok[k].text[0] = '?'; tok[k].text[1] = 0; i++; k++; continue; }
        if (s[i] == ':') { tok[k].kind = TK_COLON; tok[k].text[0] = ':'; tok[k].text[1] = 0; i++; k++; continue; }
        if (s[i] == ',') { tok[k].kind = TK_COMMA; tok[k].text[0] = ','; tok[k].text[1] = 0; i++; k++; continue; }
        if (s[i] == '(') { tok[k].kind = TK_LP; tok[k].text[0] = '('; tok[k].text[1] = 0; i++; k++; continue; }
        if (s[i] == ')') { tok[k].kind = TK_RP; tok[k].text[0] = ')'; tok[k].text[1] = 0; i++; k++; continue; }
        if (s[i] == '/') { tok[k].kind = TK_SLASH; tok[k].text[0] = '/'; tok[k].text[1] = 0; i++; k++; continue; }
        if (s[i] == '-' && !is_digit(s[i + 1]) && s[i + 1] != '.') {
            tok[k].kind = TK_MINUS;
            tok[k].text[0] = '-';
            tok[k].text[1] = 0;
            i++;
            k++;
            continue;
        }
        if (is_digit(s[i]) || ((s[i] == '-' || s[i] == '.') && is_digit(s[i + 1])) ||
            (s[i] == '-' && s[i + 1] == '.' && is_digit(s[i + 2]))) {
            const char *p = s + i;
            if (p[0] == '.' ) {
                /* leading-dot decimals handled below via parse after inserting 0 - reject */
                return SCI_INVALID;
            }
            if (!parse_number(p, &used, &tok[k].val))
                return SCI_INVALID;
            tok[k].kind = TK_NUM;
            {
                u32 c;
                for (c = 0; c < used && c + 1 < SCI_WORD; c++)
                    tok[k].text[c] = p[c];
                tok[k].text[c] = 0;
            }
            i += used;
            k++;
            continue;
        }
        if (is_alpha(s[i]) || s[i] == '_') {
            while (s[i] && is_wordch(s[i]) && w + 1 < SCI_WORD) {
                char c = s[i++];
                if (c >= 'A' && c <= 'Z')
                    c = (char)(c + 32);
                tok[k].text[w++] = c;
            }
            tok[k].text[w] = 0;
            tok[k].kind = TK_WORD;
            k++;
            continue;
        }
        if (s[i] == '.') {
            i++;
            continue;
        }
        i++;
    }
    tok[k].kind = TK_END;
    *n = k;
    return SCI_OK;
}

static int word_is(const Tok *t, const char *w) { return t && t->kind == TK_WORD && ieq(t->text, w); }

static int unit_from_tokens(const Tok *tok, u32 n, u32 i, char *unit, u32 cap, u32 *consumed)
{
    char buf[SCI_WORD];
    u32 w = 0, c = 0;
    if (!tok || i >= n || !unit || !consumed)
        return 0;
    if (tok[i].kind != TK_WORD)
        return 0;
    scopy(buf, SCI_WORD, tok[i].text);
    c = 1;
    if (i + 2 < n && tok[i + 1].kind == TK_SLASH && tok[i + 2].kind == TK_WORD) {
        w = slen(buf);
        if (w + 1 + slen(tok[i + 2].text) + 1 < SCI_WORD) {
            buf[w++] = '/';
            scopy(buf + w, SCI_WORD - w, tok[i + 2].text);
            c = 3;
            if (i + 4 < n && tok[i + 3].kind == TK_HAT && tok[i + 4].kind == TK_NUM &&
                tok[i + 4].val.d == 1 && tok[i + 4].val.n >= 0 && tok[i + 4].val.n <= 9) {
                w = slen(buf);
                if (w + 2 < SCI_WORD) {
                    buf[w++] = '^';
                    buf[w++] = (char)('0' + tok[i + 4].val.n);
                    buf[w] = 0;
                    c = 5;
                }
            }
        }
    } else if (i + 3 < n && word_is(&tok[i + 1], "per") && tok[i + 2].kind == TK_WORD) {
        w = slen(buf);
        if (w + 1 + slen(tok[i + 2].text) + 1 < SCI_WORD) {
            buf[w++] = '/';
            scopy(buf + w, SCI_WORD - w, tok[i + 2].text);
            c = 3;
        }
    }
    if (!unit_find(buf)) {
        if (word_is(&tok[i], "meters") && i + 2 < n && word_is(&tok[i + 1], "per") &&
            word_is(&tok[i + 2], "second")) {
            scopy(unit, cap, "m/s");
            *consumed = 3;
            if (i + 3 < n && (word_is(&tok[i + 3], "squared") || word_is(&tok[i + 3], "square"))) {
                scopy(unit, cap, "m/s^2");
                *consumed = 4;
            }
            return 1;
        }
        if ((word_is(&tok[i], "kilometers") || word_is(&tok[i], "kilometres")) && i + 2 < n &&
            word_is(&tok[i + 1], "per") && (word_is(&tok[i + 2], "hour") || word_is(&tok[i + 2], "hours"))) {
            scopy(unit, cap, "km/h");
            *consumed = 3;
            return 1;
        }
        if (word_is(&tok[i], "square") && i + 1 < n && (word_is(&tok[i + 1], "meters") || word_is(&tok[i + 1], "metres")))
            return 0;
        if (word_is(&tok[i], "cubic") && i + 1 < n &&
            (word_is(&tok[i + 1], "meters") || word_is(&tok[i + 1], "metres") || word_is(&tok[i + 1], "meter"))) {
            scopy(unit, cap, "m^3");
            *consumed = 2;
            return 1;
        }
        if (!unit_find(tok[i].text))
            return 0;
        scopy(unit, cap, tok[i].text);
        *consumed = 1;
        return 1;
    }
    scopy(unit, cap, buf);
    *consumed = c;
    return 1;
}

static u32 role_from_unit(const UnitDef *u)
{
    if (!u)
        return ROLE_NONE;
    if (u->dim[0] == 1 && u->dim[1] == 0 && u->dim[2] == 0 && u->dim[3] == 0)
        return ROLE_LENGTH;
    if (u->dim[0] == 0 && u->dim[1] == 0 && u->dim[2] == 1 && u->dim[3] == 0)
        return ROLE_TIME;
    if (u->dim[0] == 1 && u->dim[1] == 0 && u->dim[2] == -1)
        return ROLE_SPEED;
    if (u->dim[0] == 0 && u->dim[1] == 1 && u->dim[2] == 0)
        return ROLE_MASS;
    if (u->dim[0] == 1 && u->dim[2] == -2 && u->dim[1] == 0)
        return ROLE_ACCEL;
    if (u->dim[0] == 1 && u->dim[1] == 1 && u->dim[2] == -2)
        return ROLE_FORCE;
    if (u->dim[3] == 1 && u->dim[0] == 0 && u->dim[1] == 0)
        return ROLE_CURRENT;
    if (u->dim[0] == 2 && u->dim[1] == 1 && u->dim[2] == -3 && u->dim[3] == -1)
        return ROLE_VOLT;
    if (u->dim[0] == 2 && u->dim[1] == 1 && u->dim[2] == -3 && u->dim[3] == -2)
        return ROLE_RESIST;
    if (u->dim[0] == 2 && u->dim[1] == 1 && u->dim[2] == -3 && u->dim[3] == 0)
        return ROLE_POWER;
    if (u->dim[0] == 2 && u->dim[1] == 1 && u->dim[2] == -2 && u->dim[3] == 0)
        return ROLE_WORK;
    if (u->dim[0] == 3 && u->dim[1] == 0)
        return ROLE_VOLUME;
    if (u->dim[0] == -3 && u->dim[1] == 1)
        return ROLE_DENSITY;
    if (u->affine)
        return ROLE_TEMP;
    return ROLE_NONE;
}

static u32 role_from_word(const char *w)
{
    if (!w)
        return ROLE_NONE;
    if (ieq(w, "distance") || ieq(w, "length") || ieq(w, "displacement") || ieq(w, "width") || ieq(w, "height"))
        return ROLE_LENGTH;
    if (ieq(w, "time") || ieq(w, "duration") || ieq(w, "elapsed"))
        return ROLE_TIME;
    if (ieq(w, "speed") || ieq(w, "velocity"))
        return ROLE_SPEED;
    if (ieq(w, "mass") || ieq(w, "weight"))
        return ROLE_MASS;
    if (ieq(w, "acceleration") || ieq(w, "accel"))
        return ROLE_ACCEL;
    if (ieq(w, "force"))
        return ROLE_FORCE;
    if (ieq(w, "current"))
        return ROLE_CURRENT;
    if (ieq(w, "voltage") || ieq(w, "potential") || ieq(w, "emf"))
        return ROLE_VOLT;
    if (ieq(w, "resistance"))
        return ROLE_RESIST;
    if (ieq(w, "power"))
        return ROLE_POWER;
    if (ieq(w, "work") || ieq(w, "energy"))
        return ROLE_WORK;
    if (ieq(w, "volume"))
        return ROLE_VOLUME;
    if (ieq(w, "density"))
        return ROLE_DENSITY;
    if (ieq(w, "temperature") || ieq(w, "temp"))
        return ROLE_TEMP;
    if (ieq(w, "initial") || ieq(w, "start") || ieq(w, "starting"))
        return ROLE_INIT;
    if (ieq(w, "removed") || ieq(w, "lost") || ieq(w, "consumed") || ieq(w, "outflow"))
        return ROLE_REMOVED;
    if (ieq(w, "added") || ieq(w, "gained") || ieq(w, "inflow"))
        return ROLE_ADDED;
    return ROLE_NONE;
}

static int window_has(const Tok *tok, u32 n, u32 i, int radius, const char *w)
{
    u32 a = (i > (u32)radius) ? i - (u32)radius : 0;
    u32 b = i + (u32)radius + 1;
    u32 k;
    if (b > n)
        b = n;
    for (k = a; k < b; k++)
        if (word_is(&tok[k], w))
            return 1;
    return 0;
}

static int qty_push(Qty *q, u32 *nq, Rat si, const sci_i8 *dim, u32 role, u8 affine, const char *unit)
{
    if (*nq >= SCI_QTY_MAX)
        return SCI_CAPACITY;
    q[*nq].si = si;
    dim_copy(q[*nq].dim, dim);
    q[*nq].role = role;
    q[*nq].affine = affine;
    scopy(q[*nq].unit, SCI_UNIT_NAME, unit);
    (*nq)++;
    return SCI_OK;
}

static int extract_qty(const Tok *tok, u32 n, Qty *qty, u32 *nq)
{
    u32 i;
    *nq = 0;
    for (i = 0; i < n; i++) {
        char unit[SCI_UNIT_NAME];
        u32 cons = 0, role, j;
        const UnitDef *u;
        Rat si;
        if (tok[i].kind != TK_NUM)
            continue;
        if (i + 1 >= n || !unit_from_tokens(tok, n, i + 1, unit, SCI_UNIT_NAME, &cons))
            continue;
        u = unit_find(unit);
        if (!u)
            return SCI_UNKNOWN;
        if (!to_si(tok[i].val, u, &si))
            return SCI_OVERFLOW;
        role = role_from_unit(u);
        if (i > 0 && tok[i - 1].kind == TK_WORD) {
            u32 r = role_from_word(tok[i - 1].text);
            if (r)
                role = r;
        }
        if (i > 1 && (tok[i - 1].kind == TK_EQ || word_is(&tok[i - 1], "is") || word_is(&tok[i - 1], "of")) &&
            tok[i - 2].kind == TK_WORD) {
            u32 r = role_from_word(tok[i - 2].text);
            if (r)
                role = r;
        }
        if (window_has(tok, n, i, 4, "removed") || window_has(tok, n, i, 4, "lost") ||
            window_has(tok, n, i, 4, "consumed") || window_has(tok, n, i, 4, "discarded") ||
            window_has(tok, n, i, 4, "leaked") || window_has(tok, n, i, 3, "outflow"))
            role = ROLE_REMOVED;
        else if (window_has(tok, n, i, 4, "added") || window_has(tok, n, i, 4, "gained") ||
                 window_has(tok, n, i, 3, "inflow"))
            role = ROLE_ADDED;
        else if ((window_has(tok, n, i, 5, "holds") || window_has(tok, n, i, 5, "contains") ||
                  window_has(tok, n, i, 4, "initial") || window_has(tok, n, i, 4, "starts") ||
                  window_has(tok, n, i, 4, "originally") || window_has(tok, n, i, 4, "starting")) &&
                 role_from_unit(u) == ROLE_MASS)
            role = ROLE_INIT;
        if ((window_has(tok, n, i, 6, "travels") || window_has(tok, n, i, 6, "travelled") ||
             window_has(tok, n, i, 6, "traveled") || window_has(tok, n, i, 6, "covers") ||
             window_has(tok, n, i, 6, "moves") || window_has(tok, n, i, 6, "moved")) &&
            role_from_unit(u) == ROLE_LENGTH)
            role = ROLE_LENGTH;
        if (role_from_unit(u) == ROLE_TIME && i > 0 &&
            (word_is(&tok[i - 1], "in") || word_is(&tok[i - 1], "for") || word_is(&tok[i - 1], "after")))
            role = ROLE_TIME;
        for (j = 0; j < *nq; j++) {
            if (qty[j].role == role && role != ROLE_NONE && role != ROLE_LENGTH && role != ROLE_MASS &&
                role != ROLE_TIME && !rat_eq(qty[j].si, si))
                return SCI_CONFLICT;
        }
        {
            int rc = qty_push(qty, nq, si, u->dim, role, u->affine, u->name);
            if (rc != SCI_OK)
                return rc;
        }
        i += cons;
    }
    return SCI_OK;
}

static int find_role(const Qty *q, u32 nq, u32 role, Rat *si, sci_i8 *dim, u32 *count)
{
    u32 i, c = 0;
    int found = 0;
    for (i = 0; i < nq; i++) {
        if (q[i].role == role) {
            if (!found) {
                *si = q[i].si;
                if (dim)
                    dim_copy(dim, q[i].dim);
                found = 1;
            } else if (!rat_eq(*si, q[i].si))
                return SCI_CONFLICT;
            c++;
        }
    }
    if (count)
        *count = c;
    return found ? SCI_OK : SCI_UNKNOWN;
}

static int find_dim(const Qty *q, u32 nq, const sci_i8 *dim, Rat *si, u32 *index, u32 skip_role_a, u32 skip_role_b)
{
    u32 i, c = 0, idx = 0;
    for (i = 0; i < nq; i++) {
        if (!dim_eq(q[i].dim, dim))
            continue;
        if (q[i].role == skip_role_a || q[i].role == skip_role_b)
            continue;
        c++;
        idx = i;
        *si = q[i].si;
    }
    if (c == 1) {
        if (index)
            *index = idx;
        return SCI_OK;
    }
    if (c == 0)
        return SCI_UNKNOWN;
    return SCI_CONFLICT;
}

static int detect_ask(const Tok *tok, u32 n, u32 *ask, char *target, u32 tcap)
{
    u32 i;
    int saw_find = 0;
    *ask = ASK_NONE;
    target[0] = 0;
    for (i = 0; i < n; i++) {
        if (word_is(&tok[i], "convert") || word_is(&tok[i], "conversion"))
            *ask = ASK_CONVERT;
        if (word_is(&tok[i], "find") || word_is(&tok[i], "what") || word_is(&tok[i], "compute") ||
            word_is(&tok[i], "calculate") || word_is(&tok[i], "determine") || word_is(&tok[i], "how"))
            saw_find = 1;
        if (word_is(&tok[i], "speed") || word_is(&tok[i], "velocity"))
            *ask = ASK_SPEED;
        if (word_is(&tok[i], "force"))
            *ask = ASK_FORCE;
        if (word_is(&tok[i], "voltage") || word_is(&tok[i], "potential"))
            *ask = ASK_VOLT;
        if (word_is(&tok[i], "current") && saw_find)
            *ask = ASK_CURRENT;
        if (word_is(&tok[i], "resistance") && saw_find)
            *ask = ASK_RESIST;
        if (word_is(&tok[i], "power") && (saw_find || *ask == ASK_NONE))
            *ask = ASK_POWER;
        if (word_is(&tok[i], "work") || (word_is(&tok[i], "energy") && saw_find))
            *ask = ASK_WORK;
        if (word_is(&tok[i], "density"))
            *ask = ASK_DENSITY;
        if (word_is(&tok[i], "volume") && saw_find)
            *ask = ASK_VOLUME;
        if ((word_is(&tok[i], "distance") || word_is(&tok[i], "length")) && saw_find)
            *ask = ASK_LENGTH;
        if ((word_is(&tok[i], "time") || word_is(&tok[i], "duration")) && saw_find)
            *ask = ASK_TIME;
        if (word_is(&tok[i], "mass") && saw_find)
            *ask = ASK_MASS;
        if ((word_is(&tok[i], "acceleration") || word_is(&tok[i], "accel")) && saw_find)
            *ask = ASK_ACCEL;
        if (word_is(&tok[i], "total") || word_is(&tok[i], "sum") || word_is(&tok[i], "combined"))
            *ask = ASK_SUM;
        if (word_is(&tok[i], "difference") || word_is(&tok[i], "minus"))
            *ask = ASK_DIFF;
        if (word_is(&tok[i], "remain") || word_is(&tok[i], "remains") || word_is(&tok[i], "remaining") ||
            word_is(&tok[i], "leftover") || word_is(&tok[i], "left"))
            *ask = ASK_REMAIN;
        if ((word_is(&tok[i], "in") || word_is(&tok[i], "to") || word_is(&tok[i], "into")) && i + 1 < n) {
            char u[SCI_UNIT_NAME];
            u32 cons = 0;
            if (unit_from_tokens(tok, n, i + 1, u, SCI_UNIT_NAME, &cons))
                scopy(target, tcap, u);
        }
    }
    if (*ask == ASK_NONE && target[0] && n >= 2)
        *ask = ASK_CONVERT;
    if (*ask == ASK_NONE && saw_find && !target[0])
        *ask = ASK_QTY;
    if (*ask == ASK_CONVERT && !target[0]) {
        for (i = 0; i < n; i++) {
            if ((word_is(&tok[i], "in") || word_is(&tok[i], "to")) && i + 1 < n) {
                char u[SCI_UNIT_NAME];
                u32 cons = 0;
                if (unit_from_tokens(tok, n, i + 1, u, SCI_UNIT_NAME, &cons))
                    scopy(target, tcap, u);
            }
        }
    }
    return SCI_OK;
}

static int unknown_measure_words(const Tok *tok, u32 n)
{
    u32 i;
    for (i = 0; i + 1 < n; i++) {
        if (tok[i].kind == TK_NUM && tok[i + 1].kind == TK_WORD) {
            char u[SCI_UNIT_NAME];
            u32 cons = 0;
            if (!unit_from_tokens(tok, n, i + 1, u, SCI_UNIT_NAME, &cons) &&
                !role_from_word(tok[i + 1].text) &&
                !ieq(tok[i + 1].text, "and") && !ieq(tok[i + 1].text, "plus"))
                return 1;
        }
    }
    return 0;
}

static int format_answer(Rat si, const UnitDef *u, char *out, u32 cap)
{
    Rat q;
    char tmp[SCI_ANS];
    u32 n = 0, i;
    i64 v, d;
    char digs[24];
    int nd = 0, neg = 0;
    if (!u || !out || cap < 4)
        return SCI_INVALID;
    if (!from_si(si, u, &q) || !rat_norm(&q))
        return SCI_OVERFLOW;
    v = q.n;
    d = q.d;
    if (v < 0) {
        neg = 1;
        if (v == SCI_I64_MIN)
            return SCI_OVERFLOW;
        v = -v;
    }
    if (v == 0) {
        digs[nd++] = '0';
    } else {
        while (v) {
            digs[nd++] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    if (neg)
        tmp[n++] = '-';
    while (nd--)
        tmp[n++] = digs[nd];
    if (d != 1) {
        tmp[n++] = '/';
        nd = 0;
        v = d;
        while (v) {
            digs[nd++] = (char)('0' + (v % 10));
            v /= 10;
        }
        while (nd--)
            tmp[n++] = digs[nd];
    }
    tmp[n++] = ' ';
    for (i = 0; u->name[i] && n + 1 < SCI_ANS; i++)
        tmp[n++] = u->name[i];
    tmp[n] = 0;
    if (n + 1 > cap)
        return SCI_CAPACITY;
    scopy(out, cap, tmp);
    return SCI_OK;
}

static int put_trace(char *trace, u32 tcap, const char *s)
{
    if (!trace || !tcap)
        return SCI_OK;
    scopy(trace, tcap, s);
    return SCI_OK;
}

static const UnitDef *default_unit_for_ask(u32 ask, const char *target)
{
    const UnitDef *u;
    if (target && target[0]) {
        u = unit_find(target);
        return u;
    }
    if (ask == ASK_SPEED)
        return unit_find("m/s");
    if (ask == ASK_LENGTH)
        return unit_find("m");
    if (ask == ASK_TIME)
        return unit_find("s");
    if (ask == ASK_FORCE)
        return unit_find("N");
    if (ask == ASK_MASS || ask == ASK_REMAIN)
        return unit_find("kg");
    if (ask == ASK_ACCEL)
        return unit_find("m/s^2");
    if (ask == ASK_VOLT)
        return unit_find("V");
    if (ask == ASK_CURRENT)
        return unit_find("A");
    if (ask == ASK_RESIST)
        return unit_find("ohm");
    if (ask == ASK_POWER)
        return unit_find("W");
    if (ask == ASK_WORK)
        return unit_find("J");
    if (ask == ASK_DENSITY)
        return unit_find("kg/m^3");
    if (ask == ASK_VOLUME)
        return unit_find("m^3");
    return 0;
}

static int dim_matches_ask(u32 ask, const UnitDef *u)
{
    sci_i8 want[SCI_DIM];
    u32 i;
    if (!u)
        return 0;
    for (i = 0; i < SCI_DIM; i++)
        want[i] = 0;
    if (ask == ASK_SPEED) { want[0] = 1; want[2] = -1; }
    else if (ask == ASK_LENGTH || ask == ASK_SUM || ask == ASK_DIFF) { want[0] = 1; }
    else if (ask == ASK_TIME) { want[2] = 1; }
    else if (ask == ASK_FORCE) { want[0] = 1; want[1] = 1; want[2] = -2; }
    else if (ask == ASK_MASS || ask == ASK_REMAIN) { want[1] = 1; }
    else if (ask == ASK_ACCEL) { want[0] = 1; want[2] = -2; }
    else if (ask == ASK_VOLT) { want[0] = 2; want[1] = 1; want[2] = -3; want[3] = -1; }
    else if (ask == ASK_CURRENT) { want[3] = 1; }
    else if (ask == ASK_RESIST) { want[0] = 2; want[1] = 1; want[2] = -3; want[3] = -2; }
    else if (ask == ASK_POWER) { want[0] = 2; want[1] = 1; want[2] = -3; }
    else if (ask == ASK_WORK) { want[0] = 2; want[1] = 1; want[2] = -2; }
    else if (ask == ASK_DENSITY) { want[0] = -3; want[1] = 1; }
    else if (ask == ASK_VOLUME) { want[0] = 3; }
    else
        return 1;
    return dim_eq(want, u->dim);
}

static int collect_same_dim(const Qty *q, u32 nq, const sci_i8 *dim, Rat *vals, u32 *nv, u32 cap)
{
    u32 i;
    *nv = 0;
    for (i = 0; i < nq; i++) {
        if (dim_eq(q[i].dim, dim) && !q[i].affine) {
            if (*nv >= cap)
                return SCI_CAPACITY;
            vals[(*nv)++] = q[i].si;
        }
    }
    return SCI_OK;
}

int gv3_science_unit_known(const char *unit)
{
    return unit_find(unit) ? 1 : 0;
}

const char *gv3_science_error(int code)
{
    if (code == SCI_OK)
        return "ok";
    if (code == SCI_UNKNOWN)
        return "unknown";
    if (code == SCI_INVALID)
        return "invalid";
    if (code == SCI_CAPACITY)
        return "capacity";
    if (code == SCI_CONFLICT)
        return "conflict";
    if (code == SCI_UNIT)
        return "unit";
    if (code == SCI_UNDERDET)
        return "underdetermined";
    if (code == SCI_OVERFLOW)
        return "overflow";
    return "error";
}

int gv3_science_convert(i64 num, i64 den, const char *from, const char *to, i64 *onum, i64 *oden)
{
    const UnitDef *a, *b;
    Rat q, si, out;
    if (!from || !to || !onum || !oden || den == 0)
        return SCI_INVALID;
    a = unit_find(from);
    b = unit_find(to);
    if (!a || !b)
        return SCI_UNKNOWN;
    if (!dim_eq(a->dim, b->dim) || a->affine != b->affine)
        return SCI_UNIT;
    q.n = num;
    q.d = den;
    if (!rat_norm(&q) || !to_si(q, a, &si) || !from_si(si, b, &out))
        return SCI_OVERFLOW;
    *onum = out.n;
    *oden = out.d;
    return SCI_OK;
}

int gv3_science_solve(const char *problem, char *answer, u32 acap, char *trace, u32 tcap)
{
    Tok tok[SCI_TOK_MAX];
    Qty qty[SCI_QTY_MAX];
    u32 n = 0, nq = 0, ask = ASK_NONE, i, nv = 0;
    char target[SCI_UNIT_NAME];
    const UnitDef *tu;
    Rat dist, time, speed, mass, accel, force, volt, cur, res, power, vol, dens, work, init, rem, add, tmp, vals[SCI_QTY_MAX];
    sci_i8 dim[SCI_DIM];
    int rc, have;
    u32 c;

    if (!problem || !answer || acap < 4)
        return SCI_INVALID;
    answer[0] = 0;
    if (trace && tcap)
        trace[0] = 0;
    rc = tokenize(problem, tok, SCI_TOK_MAX, &n);
    if (rc != SCI_OK)
        return rc;
    if (!n)
        return SCI_INVALID;
    if (unknown_measure_words(tok, n))
        return SCI_UNKNOWN;
    detect_ask(tok, n, &ask, target, SCI_UNIT_NAME);
    rc = extract_qty(tok, n, qty, &nq);
    if (rc != SCI_OK)
        return rc;
    if (!nq)
        return SCI_UNKNOWN;

    if (target[0] && !unit_find(target))
        return SCI_UNKNOWN;

    /* mismatched addends: same ask of sum/total but incompatible dimensions */
    if (ask == ASK_SUM || (ask == ASK_NONE && nq >= 2 && target[0])) {
        int dims_differ = 0;
        for (i = 1; i < nq; i++)
            if (!dim_eq(qty[0].dim, qty[i].dim) || qty[0].affine != qty[i].affine)
                dims_differ = 1;
        if (dims_differ && (ask == ASK_SUM || window_has(tok, n, 0, (int)n, "add") ||
                            window_has(tok, n, 0, (int)n, "plus") || window_has(tok, n, 0, (int)n, "and")))
            return SCI_UNIT;
    }
    for (i = 0; i < n; i++) {
        if (word_is(&tok[i], "add") || word_is(&tok[i], "plus") || tok[i].kind == TK_PLUS) {
            if (nq >= 2) {
                u32 k;
                for (k = 1; k < nq; k++)
                    if (!dim_eq(qty[0].dim, qty[k].dim) || qty[0].affine)
                        return SCI_UNIT;
                ask = ASK_SUM;
            }
        }
    }

    tu = default_unit_for_ask(ask == ASK_NONE ? ASK_CONVERT : ask, target);
    if (ask == ASK_CONVERT || (ask == ASK_NONE && target[0] && nq == 1)) {
        if (!target[0] && nq == 1)
            scopy(target, SCI_UNIT_NAME, qty[0].unit);
        tu = unit_find(target[0] ? target : qty[0].unit);
        if (!tu)
            return SCI_UNKNOWN;
        if (nq != 1)
            return nq ? SCI_UNDERDET : SCI_UNKNOWN;
        if (!dim_eq(qty[0].dim, tu->dim) || qty[0].affine != tu->affine)
            return SCI_UNIT;
        rc = format_answer(qty[0].si, tu, answer, acap);
        if (rc == SCI_OK)
            put_trace(trace, tcap, "unit-conversion");
        return rc;
    }

    if (ask != ASK_NONE && tu && !dim_matches_ask(ask, tu) && ask != ASK_CONVERT)
        return SCI_UNIT;

    have = find_role(qty, nq, ROLE_LENGTH, &dist, dim, &c);
    if (have == SCI_CONFLICT && ask == ASK_SUM) {
        /* multiple lengths handled below */
    } else if (have == SCI_UNKNOWN) {
        sci_i8 ld[SCI_DIM] = { 1, 0, 0, 0, 0 };
        have = find_dim(qty, nq, ld, &dist, 0, ROLE_REMOVED, ROLE_ADDED);
    }
    if (find_role(qty, nq, ROLE_TIME, &time, 0, &c) != SCI_OK) {
        sci_i8 td[SCI_DIM] = { 0, 0, 1, 0, 0 };
        find_dim(qty, nq, td, &time, 0, 0, 0);
    }
    find_role(qty, nq, ROLE_SPEED, &speed, 0, &c);
    if (find_role(qty, nq, ROLE_MASS, &mass, 0, &c) != SCI_OK) {
        sci_i8 md[SCI_DIM] = { 0, 1, 0, 0, 0 };
        find_dim(qty, nq, md, &mass, 0, ROLE_INIT, ROLE_REMOVED);
    }
    find_role(qty, nq, ROLE_ACCEL, &accel, 0, &c);
    find_role(qty, nq, ROLE_FORCE, &force, 0, &c);
    find_role(qty, nq, ROLE_VOLT, &volt, 0, &c);
    find_role(qty, nq, ROLE_CURRENT, &cur, 0, &c);
    find_role(qty, nq, ROLE_RESIST, &res, 0, &c);
    find_role(qty, nq, ROLE_POWER, &power, 0, &c);
    find_role(qty, nq, ROLE_VOLUME, &vol, 0, &c);
    find_role(qty, nq, ROLE_DENSITY, &dens, 0, &c);
    find_role(qty, nq, ROLE_WORK, &work, 0, &c);
    find_role(qty, nq, ROLE_INIT, &init, 0, &c);
    find_role(qty, nq, ROLE_REMOVED, &rem, 0, &c);
    find_role(qty, nq, ROLE_ADDED, &add, 0, &c);

    if (ask == ASK_SPEED) {
        int hd = 0, ht = 0, hs = 0;
        sci_i8 ld[SCI_DIM] = { 1, 0, 0, 0, 0 };
        sci_i8 td[SCI_DIM] = { 0, 0, 1, 0, 0 };
        sci_i8 sd[SCI_DIM] = { 1, 0, -1, 0, 0 };
        hs = find_dim(qty, nq, sd, &speed, 0, 0, 0) == SCI_OK;
        hd = find_dim(qty, nq, ld, &dist, 0, 0, 0) == SCI_OK;
        ht = find_dim(qty, nq, td, &time, 0, 0, 0) == SCI_OK;
        if (hs) {
            tu = default_unit_for_ask(ASK_SPEED, target);
            rc = format_answer(speed, tu, answer, acap);
            if (rc == SCI_OK)
                put_trace(trace, tcap, "known-speed");
            return rc;
        }
        if (!hd || !ht)
            return SCI_UNDERDET;
        if (!rat_div(dist, time, &tmp))
            return time.n == 0 ? SCI_INVALID : SCI_OVERFLOW;
        tu = default_unit_for_ask(ASK_SPEED, target);
        if (!tu || !dim_matches_ask(ASK_SPEED, tu))
            return SCI_UNIT;
        rc = format_answer(tmp, tu, answer, acap);
        if (rc == SCI_OK)
            put_trace(trace, tcap, "relation speed=distance/time");
        return rc;
    }

    if (ask == ASK_LENGTH) {
        sci_i8 ld[SCI_DIM] = { 1, 0, 0, 0, 0 };
        sci_i8 td[SCI_DIM] = { 0, 0, 1, 0, 0 };
        sci_i8 sd[SCI_DIM] = { 1, 0, -1, 0, 0 };
        int hd = find_dim(qty, nq, ld, &dist, 0, 0, 0) == SCI_OK;
        int ht = find_dim(qty, nq, td, &time, 0, 0, 0) == SCI_OK;
        int hs = find_dim(qty, nq, sd, &speed, 0, 0, 0) == SCI_OK;
        if (hd) {
            tu = default_unit_for_ask(ASK_LENGTH, target);
            rc = format_answer(dist, tu, answer, acap);
            if (rc == SCI_OK)
                put_trace(trace, tcap, "known-length");
            return rc;
        }
        if (!hs || !ht)
            return SCI_UNDERDET;
        if (!rat_mul(speed, time, &tmp))
            return SCI_OVERFLOW;
        tu = default_unit_for_ask(ASK_LENGTH, target);
        rc = format_answer(tmp, tu, answer, acap);
        if (rc == SCI_OK)
            put_trace(trace, tcap, "relation distance=speed*time");
        return rc;
    }

    if (ask == ASK_TIME) {
        sci_i8 ld[SCI_DIM] = { 1, 0, 0, 0, 0 };
        sci_i8 td[SCI_DIM] = { 0, 0, 1, 0, 0 };
        sci_i8 sd[SCI_DIM] = { 1, 0, -1, 0, 0 };
        int hd = find_dim(qty, nq, ld, &dist, 0, 0, 0) == SCI_OK;
        int ht = find_dim(qty, nq, td, &time, 0, 0, 0) == SCI_OK;
        int hs = find_dim(qty, nq, sd, &speed, 0, 0, 0) == SCI_OK;
        if (ht) {
            tu = default_unit_for_ask(ASK_TIME, target);
            rc = format_answer(time, tu, answer, acap);
            if (rc == SCI_OK)
                put_trace(trace, tcap, "known-time");
            return rc;
        }
        if (!hs || !hd)
            return SCI_UNDERDET;
        if (!rat_div(dist, speed, &tmp))
            return speed.n == 0 ? SCI_INVALID : SCI_OVERFLOW;
        tu = default_unit_for_ask(ASK_TIME, target);
        rc = format_answer(tmp, tu, answer, acap);
        if (rc == SCI_OK)
            put_trace(trace, tcap, "relation time=distance/speed");
        return rc;
    }

    if (ask == ASK_FORCE) {
        sci_i8 md[SCI_DIM] = { 0, 1, 0, 0, 0 };
        sci_i8 ad[SCI_DIM] = { 1, 0, -2, 0, 0 };
        sci_i8 fd[SCI_DIM] = { 1, 1, -2, 0, 0 };
        int hf = find_dim(qty, nq, fd, &force, 0, 0, 0) == SCI_OK;
        int hm = find_dim(qty, nq, md, &mass, 0, 0, 0) == SCI_OK;
        int ha = find_dim(qty, nq, ad, &accel, 0, 0, 0) == SCI_OK;
        if (hf) {
            tu = default_unit_for_ask(ASK_FORCE, target);
            rc = format_answer(force, tu, answer, acap);
            if (rc == SCI_OK)
                put_trace(trace, tcap, "known-force");
            return rc;
        }
        if (!hm || !ha)
            return SCI_UNDERDET;
        if (!rat_mul(mass, accel, &tmp))
            return SCI_OVERFLOW;
        tu = default_unit_for_ask(ASK_FORCE, target);
        rc = format_answer(tmp, tu, answer, acap);
        if (rc == SCI_OK)
            put_trace(trace, tcap, "relation force=mass*acceleration");
        return rc;
    }

    if (ask == ASK_MASS) {
        sci_i8 md[SCI_DIM] = { 0, 1, 0, 0, 0 };
        sci_i8 fd[SCI_DIM] = { 1, 1, -2, 0, 0 };
        sci_i8 ad[SCI_DIM] = { 1, 0, -2, 0, 0 };
        sci_i8 vd[SCI_DIM] = { 3, 0, 0, 0, 0 };
        sci_i8 dd[SCI_DIM] = { -3, 1, 0, 0, 0 };
        int hm = find_dim(qty, nq, md, &mass, 0, 0, 0) == SCI_OK;
        if (hm) {
            tu = default_unit_for_ask(ASK_MASS, target);
            rc = format_answer(mass, tu, answer, acap);
            if (rc == SCI_OK)
                put_trace(trace, tcap, "known-mass");
            return rc;
        }
        if (find_dim(qty, nq, fd, &force, 0, 0, 0) == SCI_OK && find_dim(qty, nq, ad, &accel, 0, 0, 0) == SCI_OK) {
            if (!rat_div(force, accel, &tmp))
                return SCI_OVERFLOW;
        } else if (find_dim(qty, nq, dd, &dens, 0, 0, 0) == SCI_OK && find_dim(qty, nq, vd, &vol, 0, 0, 0) == SCI_OK) {
            if (!rat_mul(dens, vol, &tmp))
                return SCI_OVERFLOW;
        } else
            return SCI_UNDERDET;
        tu = default_unit_for_ask(ASK_MASS, target);
        rc = format_answer(tmp, tu, answer, acap);
        if (rc == SCI_OK)
            put_trace(trace, tcap, "relation-mass");
        return rc;
    }

    if (ask == ASK_ACCEL) {
        sci_i8 md[SCI_DIM] = { 0, 1, 0, 0, 0 };
        sci_i8 fd[SCI_DIM] = { 1, 1, -2, 0, 0 };
        sci_i8 ad[SCI_DIM] = { 1, 0, -2, 0, 0 };
        if (find_dim(qty, nq, ad, &accel, 0, 0, 0) == SCI_OK) {
            tu = default_unit_for_ask(ASK_ACCEL, target);
            rc = format_answer(accel, tu, answer, acap);
            if (rc == SCI_OK)
                put_trace(trace, tcap, "known-acceleration");
            return rc;
        }
        if (find_dim(qty, nq, fd, &force, 0, 0, 0) != SCI_OK || find_dim(qty, nq, md, &mass, 0, 0, 0) != SCI_OK)
            return SCI_UNDERDET;
        if (!rat_div(force, mass, &tmp))
            return SCI_OVERFLOW;
        tu = default_unit_for_ask(ASK_ACCEL, target);
        rc = format_answer(tmp, tu, answer, acap);
        if (rc == SCI_OK)
            put_trace(trace, tcap, "relation acceleration=force/mass");
        return rc;
    }

    if (ask == ASK_VOLT) {
        sci_i8 vd[SCI_DIM] = { 2, 1, -3, -1, 0 };
        sci_i8 id[SCI_DIM] = { 0, 0, 0, 1, 0 };
        sci_i8 rd[SCI_DIM] = { 2, 1, -3, -2, 0 };
        sci_i8 pd[SCI_DIM] = { 2, 1, -3, 0, 0 };
        if (find_dim(qty, nq, vd, &volt, 0, 0, 0) == SCI_OK) {
            tu = default_unit_for_ask(ASK_VOLT, target);
            rc = format_answer(volt, tu, answer, acap);
            if (rc == SCI_OK)
                put_trace(trace, tcap, "known-voltage");
            return rc;
        }
        if (find_dim(qty, nq, id, &cur, 0, 0, 0) == SCI_OK && find_dim(qty, nq, rd, &res, 0, 0, 0) == SCI_OK) {
            if (!rat_mul(cur, res, &tmp))
                return SCI_OVERFLOW;
        } else if (find_dim(qty, nq, pd, &power, 0, 0, 0) == SCI_OK && find_dim(qty, nq, id, &cur, 0, 0, 0) == SCI_OK) {
            if (!rat_div(power, cur, &tmp))
                return SCI_OVERFLOW;
        } else
            return SCI_UNDERDET;
        tu = default_unit_for_ask(ASK_VOLT, target);
        rc = format_answer(tmp, tu, answer, acap);
        if (rc == SCI_OK)
            put_trace(trace, tcap, "relation voltage=current*resistance");
        return rc;
    }

    if (ask == ASK_CURRENT) {
        sci_i8 vd[SCI_DIM] = { 2, 1, -3, -1, 0 };
        sci_i8 id[SCI_DIM] = { 0, 0, 0, 1, 0 };
        sci_i8 rd[SCI_DIM] = { 2, 1, -3, -2, 0 };
        sci_i8 pd[SCI_DIM] = { 2, 1, -3, 0, 0 };
        if (find_dim(qty, nq, id, &cur, 0, 0, 0) == SCI_OK) {
            tu = default_unit_for_ask(ASK_CURRENT, target);
            rc = format_answer(cur, tu, answer, acap);
            if (rc == SCI_OK)
                put_trace(trace, tcap, "known-current");
            return rc;
        }
        if (find_dim(qty, nq, vd, &volt, 0, 0, 0) == SCI_OK && find_dim(qty, nq, rd, &res, 0, 0, 0) == SCI_OK) {
            if (!rat_div(volt, res, &tmp))
                return SCI_OVERFLOW;
        } else if (find_dim(qty, nq, pd, &power, 0, 0, 0) == SCI_OK && find_dim(qty, nq, vd, &volt, 0, 0, 0) == SCI_OK) {
            if (!rat_div(power, volt, &tmp))
                return SCI_OVERFLOW;
        } else
            return SCI_UNDERDET;
        tu = default_unit_for_ask(ASK_CURRENT, target);
        rc = format_answer(tmp, tu, answer, acap);
        if (rc == SCI_OK)
            put_trace(trace, tcap, "relation current=voltage/resistance");
        return rc;
    }

    if (ask == ASK_RESIST) {
        sci_i8 vd[SCI_DIM] = { 2, 1, -3, -1, 0 };
        sci_i8 id[SCI_DIM] = { 0, 0, 0, 1, 0 };
        sci_i8 rd[SCI_DIM] = { 2, 1, -3, -2, 0 };
        if (find_dim(qty, nq, rd, &res, 0, 0, 0) == SCI_OK) {
            tu = default_unit_for_ask(ASK_RESIST, target);
            rc = format_answer(res, tu, answer, acap);
            if (rc == SCI_OK)
                put_trace(trace, tcap, "known-resistance");
            return rc;
        }
        if (find_dim(qty, nq, vd, &volt, 0, 0, 0) != SCI_OK || find_dim(qty, nq, id, &cur, 0, 0, 0) != SCI_OK)
            return SCI_UNDERDET;
        if (!rat_div(volt, cur, &tmp))
            return SCI_OVERFLOW;
        tu = default_unit_for_ask(ASK_RESIST, target);
        rc = format_answer(tmp, tu, answer, acap);
        if (rc == SCI_OK)
            put_trace(trace, tcap, "relation resistance=voltage/current");
        return rc;
    }

    if (ask == ASK_POWER) {
        sci_i8 vd[SCI_DIM] = { 2, 1, -3, -1, 0 };
        sci_i8 id[SCI_DIM] = { 0, 0, 0, 1, 0 };
        sci_i8 pd[SCI_DIM] = { 2, 1, -3, 0, 0 };
        if (find_dim(qty, nq, pd, &power, 0, 0, 0) == SCI_OK) {
            tu = default_unit_for_ask(ASK_POWER, target);
            rc = format_answer(power, tu, answer, acap);
            if (rc == SCI_OK)
                put_trace(trace, tcap, "known-power");
            return rc;
        }
        if (find_dim(qty, nq, vd, &volt, 0, 0, 0) != SCI_OK || find_dim(qty, nq, id, &cur, 0, 0, 0) != SCI_OK)
            return SCI_UNDERDET;
        if (!rat_mul(volt, cur, &tmp))
            return SCI_OVERFLOW;
        tu = default_unit_for_ask(ASK_POWER, target);
        rc = format_answer(tmp, tu, answer, acap);
        if (rc == SCI_OK)
            put_trace(trace, tcap, "relation power=voltage*current");
        return rc;
    }

    if (ask == ASK_WORK) {
        sci_i8 fd[SCI_DIM] = { 1, 1, -2, 0, 0 };
        sci_i8 ld[SCI_DIM] = { 1, 0, 0, 0, 0 };
        sci_i8 wd[SCI_DIM] = { 2, 1, -2, 0, 0 };
        if (find_dim(qty, nq, wd, &work, 0, 0, 0) == SCI_OK) {
            tu = default_unit_for_ask(ASK_WORK, target);
            rc = format_answer(work, tu, answer, acap);
            if (rc == SCI_OK)
                put_trace(trace, tcap, "known-work");
            return rc;
        }
        if (find_dim(qty, nq, fd, &force, 0, 0, 0) != SCI_OK || find_dim(qty, nq, ld, &dist, 0, 0, 0) != SCI_OK)
            return SCI_UNDERDET;
        if (!rat_mul(force, dist, &tmp))
            return SCI_OVERFLOW;
        tu = default_unit_for_ask(ASK_WORK, target);
        rc = format_answer(tmp, tu, answer, acap);
        if (rc == SCI_OK)
            put_trace(trace, tcap, "relation work=force*distance");
        return rc;
    }

    if (ask == ASK_DENSITY) {
        sci_i8 md[SCI_DIM] = { 0, 1, 0, 0, 0 };
        sci_i8 vd[SCI_DIM] = { 3, 0, 0, 0, 0 };
        sci_i8 dd[SCI_DIM] = { -3, 1, 0, 0, 0 };
        if (find_dim(qty, nq, dd, &dens, 0, 0, 0) == SCI_OK) {
            tu = default_unit_for_ask(ASK_DENSITY, target);
            rc = format_answer(dens, tu, answer, acap);
            if (rc == SCI_OK)
                put_trace(trace, tcap, "known-density");
            return rc;
        }
        if (find_dim(qty, nq, md, &mass, 0, 0, 0) != SCI_OK || find_dim(qty, nq, vd, &vol, 0, 0, 0) != SCI_OK)
            return SCI_UNDERDET;
        if (!rat_div(mass, vol, &tmp))
            return SCI_OVERFLOW;
        tu = default_unit_for_ask(ASK_DENSITY, target);
        rc = format_answer(tmp, tu, answer, acap);
        if (rc == SCI_OK)
            put_trace(trace, tcap, "relation density=mass/volume");
        return rc;
    }

    if (ask == ASK_VOLUME) {
        sci_i8 md[SCI_DIM] = { 0, 1, 0, 0, 0 };
        sci_i8 vd[SCI_DIM] = { 3, 0, 0, 0, 0 };
        sci_i8 dd[SCI_DIM] = { -3, 1, 0, 0, 0 };
        if (find_dim(qty, nq, vd, &vol, 0, 0, 0) == SCI_OK) {
            tu = default_unit_for_ask(ASK_VOLUME, target);
            rc = format_answer(vol, tu, answer, acap);
            if (rc == SCI_OK)
                put_trace(trace, tcap, "known-volume");
            return rc;
        }
        if (find_dim(qty, nq, md, &mass, 0, 0, 0) != SCI_OK || find_dim(qty, nq, dd, &dens, 0, 0, 0) != SCI_OK)
            return SCI_UNDERDET;
        if (!rat_div(mass, dens, &tmp))
            return SCI_OVERFLOW;
        tu = default_unit_for_ask(ASK_VOLUME, target);
        rc = format_answer(tmp, tu, answer, acap);
        if (rc == SCI_OK)
            put_trace(trace, tcap, "relation volume=mass/density");
        return rc;
    }

    if (ask == ASK_SUM || ask == ASK_DIFF) {
        tu = target[0] ? unit_find(target) : 0;
        if (!tu && nq)
            tu = unit_find(qty[0].unit);
        if (!tu)
            return SCI_UNKNOWN;
        if (tu->affine)
            return SCI_UNIT;
        rc = collect_same_dim(qty, nq, tu->dim, vals, &nv, SCI_QTY_MAX);
        if (rc != SCI_OK)
            return rc;
        if (nv < 2)
            return SCI_UNDERDET;
        tmp = vals[0];
        for (i = 1; i < nv; i++) {
            if (ask == ASK_SUM) {
                if (!rat_add(tmp, vals[i], &tmp))
                    return SCI_OVERFLOW;
            } else {
                if (!rat_sub(tmp, vals[i], &tmp))
                    return SCI_OVERFLOW;
            }
        }
        rc = format_answer(tmp, tu, answer, acap);
        if (rc == SCI_OK)
            put_trace(trace, tcap, ask == ASK_SUM ? "linear-sum" : "linear-difference");
        return rc;
    }

    if (ask == ASK_REMAIN) {
        sci_i8 md[SCI_DIM] = { 0, 1, 0, 0, 0 };
        int hi = find_role(qty, nq, ROLE_INIT, &init, 0, &c) == SCI_OK;
        int hr = find_role(qty, nq, ROLE_REMOVED, &rem, 0, &c) == SCI_OK;
        int ha = find_role(qty, nq, ROLE_ADDED, &add, 0, &c) == SCI_OK;
        u32 mass_n = 0;
        Rat masses[SCI_QTY_MAX];
        if (!hi) {
            for (i = 0; i < nq; i++) {
                if (dim_eq(qty[i].dim, md) && qty[i].role != ROLE_REMOVED && qty[i].role != ROLE_ADDED) {
                    if (mass_n >= SCI_QTY_MAX)
                        return SCI_CAPACITY;
                    masses[mass_n++] = qty[i].si;
                }
            }
            if (mass_n == 1) {
                init = masses[0];
                hi = 1;
            }
        }
        if (!hi || (!hr && !ha))
            return SCI_UNDERDET;
        tmp = init;
        if (hr && !rat_sub(tmp, rem, &tmp))
            return SCI_OVERFLOW;
        if (ha && !rat_add(tmp, add, &tmp))
            return SCI_OVERFLOW;
        if (tmp.n < 0)
            return SCI_CONFLICT;
        tu = default_unit_for_ask(ASK_REMAIN, target);
        if (!tu || tu->dim[1] != 1)
            return SCI_UNIT;
        rc = format_answer(tmp, tu, answer, acap);
        if (rc == SCI_OK)
            put_trace(trace, tcap, "conservation remaining=initial-removed+added");
        return rc;
    }

    /* leftover: single quantity conversion if target present */
    if (nq == 1 && target[0]) {
        tu = unit_find(target);
        if (!tu)
            return SCI_UNKNOWN;
        if (!dim_eq(qty[0].dim, tu->dim) || qty[0].affine != tu->affine)
            return SCI_UNIT;
        rc = format_answer(qty[0].si, tu, answer, acap);
        if (rc == SCI_OK)
            put_trace(trace, tcap, "unit-conversion");
        return rc;
    }

    if (ask == ASK_QTY)
        return SCI_UNKNOWN;
    if (ask == ASK_NONE)
        return SCI_UNDERDET;
    return SCI_UNKNOWN;
}
