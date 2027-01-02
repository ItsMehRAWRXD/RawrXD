/* Ten-language independent synthesis from semantic specs. Kernel32 only, no CRT.
   Spec text is parsed into AixdIr. Each language emitter walks that IR.
   No complete program is keyed by a task name. */
#include "gv3_lang_synth.h"

#define LS_DEPTH 32
#define LS_SLOT_MAX 24
#define LS_LAB_MAX 256

typedef struct {
    char *out;
    u32 cap, n;
    int over;
} LsOut;

typedef struct {
    const char *s;
    u32 i;
    int err;
    AixdIr *ir;
    char pname[AIXD_PARAM_MAX][AIXD_WORD];
    u32 pty[AIXD_PARAM_MAX];
    u32 pety[AIXD_PARAM_MAX];
    u32 nparam;
    char lname[AIXD_LOCAL_MAX][AIXD_WORD];
    u32 lty[AIXD_LOCAL_MAX];
    u32 nlocal;
    u32 depth;
} LsP;

typedef struct {
    const AixdIr *ir;
    u32 lang;
    LsOut o;
    u32 lab;
    u32 nslot;
    char slot[LS_SLOT_MAX][AIXD_WORD];
    int slot_off[LS_SLOT_MAX];
    u32 slot_reg[LS_SLOT_MAX];
    u32 nparam;
    u32 frame;
    u32 py_ind;
    u32 assigned[AIXD_LOCAL_MAX + AIXD_PARAM_MAX];
    char aname[AIXD_LOCAL_MAX + AIXD_PARAM_MAX][AIXD_WORD];
    u32 nassign;
} LsE;

static void ls_zero(void *d, u32 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 ls_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int ls_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static char ls_low(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int ls_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && ls_low(*a) == ls_low(*b)) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static void ls_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (s) {
        while (s[i] && i + 1 < cap) {
            d[i] = s[i];
            i++;
        }
    }
    d[i] = 0;
}

static int ls_id0(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static int ls_id(char c)
{
    return ls_id0(c) || (c >= '0' && c <= '9');
}

static int ls_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f';
}

static int ls_digit(char c)
{
    return c >= '0' && c <= '9';
}

static int ls_idok(const char *s)
{
    u32 i;
    if (!s || !s[0] || !ls_id0(s[0]))
        return 0;
    for (i = 1; s[i]; i++) {
        if (i + 1 >= AIXD_WORD)
            return 0;
        if (!ls_id(s[i]))
            return 0;
    }
    return 1;
}

static int ls_put(LsOut *o, const char *s)
{
    if (!o || !o->out || !s)
        return 0;
    while (*s) {
        if (o->n + 1 >= o->cap) {
            o->over = 1;
            return 0;
        }
        o->out[o->n++] = *s++;
    }
    o->out[o->n] = 0;
    return 1;
}

static int ls_putc(LsOut *o, char c)
{
    char t[2];
    t[0] = c;
    t[1] = 0;
    return ls_put(o, t);
}

static int ls_i64(LsOut *o, i64 v)
{
    char t[24], u[24];
    u32 i = 24, k = 0;
    u64 x;
    int neg = 0;
    if (v < 0) {
        neg = 1;
        x = (v == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (u64)(-v);
    } else
        x = (u64)v;
    if (!x)
        t[--i] = '0';
    else
        while (x) {
            t[--i] = (char)('0' + (x % 10));
            x /= 10;
        }
    if (neg)
        t[--i] = '-';
    while (i < 24)
        u[k++] = t[i++];
    u[k] = 0;
    return ls_put(o, u);
}

static int ls_u32(LsOut *o, u32 v)
{
    return ls_i64(o, (i64)v);
}

static double ls_f64_of(u64 bits) {
    double d;
    u8 *dst = (u8 *)&d;
    const u8 *src = (const u8 *)&bits;
    for (u32 i = 0; i < sizeof d; ++i) dst[i] = src[i];
    return d;
}

static u64 ls_bits_of(double d) {
    u64 bits;
    u8 *dst = (u8 *)&bits;
    const u8 *src = (const u8 *)&d;
    for (u32 i = 0; i < sizeof bits; ++i) dst[i] = src[i];
    return bits;
}

static int ls_f64_put(LsOut *o, u64 bits)
{
    double d = ls_f64_of(bits);
    i64 ip, frac, scale;
    u32 i;
    int neg = 0;
    if (d < 0.0) {
        neg = 1;
        d = -d;
    }
    if (d != d || d >= 9223372036854775808.0) return 0;
    ip = (i64)d;
    d = d - (double)ip;
    scale = 1000000;
    frac = (i64)(d * (double)scale + 0.5);
    if (frac >= scale) {
        ip += 1;
        frac -= scale;
    }
    if (neg && !ls_put(o, "-"))
        return 0;
    if (!ls_i64(o, ip) || !ls_put(o, "."))
        return 0;
    for (i = 0; i < 6; i++) {
        scale /= 10;
        if (!ls_putc(o, (char)('0' + (frac / scale) % 10)))
            return 0;
    }
    return 1;
}

static int ls_empty(char *out, u32 cap)
{
    if (out && cap)
        out[0] = 0;
    return 1;
}

static int ls_node_ok(const AixdIr *ir, int id)
{
    return ir && id >= 0 && (u32)id < ir->count;
}

static int ls_fn_at(const AixdIr *ir, u32 index)
{
    u32 i, n = 0;
    if (!ir)
        return -1;
    for (i = 0; i < ir->count; i++) {
        if (ir->node[i].kind == AIXD_FN) {
            if (n == index)
                return (int)i;
            n++;
        }
    }
    return -1;
}

static u32 ls_nparam(const AixdIr *ir, int fn)
{
    u32 n = 0;
    int p;
    if (!ls_node_ok(ir, fn) || ir->node[fn].kind != AIXD_FN)
        return 0;
    p = ir->node[fn].a;
    while (ls_node_ok(ir, p) && ir->node[p].kind == AIXD_PARAM && n < AIXD_PARAM_MAX) {
        n++;
        p = ir->node[p].c;
    }
    return n;
}

static int ls_has_kind(const AixdIr *ir, u32 kind)
{
    u32 i;
    if (!ir)
        return 0;
    for (i = 0; i < ir->count; i++) {
        if (ir->node[i].kind == kind)
            return 1;
    }
    return 0;
}

static int ls_has_ty(const AixdIr *ir, u32 ty)
{
    u32 i;
    if (!ir)
        return 0;
    for (i = 0; i < ir->count; i++) {
        if (ir->node[i].ty == ty || ir->node[i].ety == ty)
            return 1;
    }
    return 0;
}

static int ls_has_array(const AixdIr *ir)
{
    return ls_has_ty(ir, AIXD_TY_ARRAY) || ls_has_kind(ir, AIXD_INDEX) ||
           ls_has_kind(ir, AIXD_LEN) || ls_has_kind(ir, AIXD_STORE);
}

/* ---------- spec lexer / parser ---------- */

static void ls_skip(LsP *p)
{
    for (;;) {
        while (p->s[p->i] && ls_space(p->s[p->i]))
            p->i++;
        if (p->s[p->i] == '#') {
            while (p->s[p->i] && p->s[p->i] != '\n')
                p->i++;
            continue;
        }
        if (p->s[p->i] == '/' && p->s[p->i + 1] == '/') {
            p->i += 2;
            while (p->s[p->i] && p->s[p->i] != '\n')
                p->i++;
            continue;
        }
        break;
    }
}

static int ls_peekc(LsP *p)
{
    ls_skip(p);
    return (unsigned char)p->s[p->i];
}

static int ls_eatc(LsP *p, char c)
{
    ls_skip(p);
    if (p->s[p->i] != c)
        return 0;
    p->i++;
    return 1;
}

static int ls_eat2(LsP *p, char a, char b)
{
    ls_skip(p);
    if (p->s[p->i] != a || p->s[p->i + 1] != b)
        return 0;
    p->i += 2;
    return 1;
}

static int ls_ident(LsP *p, char *out, u32 cap)
{
    u32 n = 0;
    ls_skip(p);
    if (!ls_id0(p->s[p->i]))
        return 0;
    while (ls_id(p->s[p->i])) {
        if (n + 1 >= cap)
            return 0;
        out[n++] = p->s[p->i++];
    }
    out[n] = 0;
    return 1;
}

static int ls_kw(LsP *p, const char *kw)
{
    u32 n = 0, save;
    ls_skip(p);
    save = p->i;
    while (kw[n]) {
        if (p->s[p->i] != kw[n]) {
            p->i = save;
            return 0;
        }
        p->i++;
        n++;
    }
    if (ls_id(p->s[p->i])) {
        p->i = save;
        return 0;
    }
    return 1;
}

static int ls_parse_ty(LsP *p, u32 *ty, u32 *ety)
{
    char id[AIXD_WORD];
    *ety = AIXD_TY_I64;
    if (!ls_ident(p, id, AIXD_WORD))
        return 0;
    if (ls_eq(id, "i64") || ls_eq(id, "i32") || ls_eq(id, "int") || ls_eq(id, "long")) {
        *ty = AIXD_TY_I64;
        return 1;
    }
    if (ls_eq(id, "u32") || ls_eq(id, "unsigned")) {
        *ty = AIXD_TY_U32;
        return 1;
    }
    if (ls_eq(id, "f64") || ls_eq(id, "float") || ls_eq(id, "f32")) {
        *ty = AIXD_TY_F64;
        return 1;
    }
    if (ls_eq(id, "bool")) {
        *ty = AIXD_TY_BOOL;
        return 1;
    }
    if (ls_eq(id, "array") || ls_eq(id, "i64[]") || ls_eq(id, "list")) {
        *ty = AIXD_TY_ARRAY;
        *ety = AIXD_TY_I64;
        return 1;
    }
    return 0;
}

static int ls_lookup_ty(LsP *p, const char *name, u32 *ty)
{
    u32 i;
    for (i = 0; i < p->nparam; i++) {
        if (ls_eq(p->pname[i], name)) {
            *ty = p->pty[i];
            return 1;
        }
    }
    for (i = 0; i < p->nlocal; i++) {
        if (ls_eq(p->lname[i], name)) {
            *ty = p->lty[i];
            return 1;
        }
    }
    return 0;
}

static int ls_add_local(LsP *p, const char *name, u32 ty)
{
    u32 t;
    if (ls_lookup_ty(p, name, &t))
        return 1;
    if (p->nlocal >= AIXD_LOCAL_MAX)
        return 0;
    ls_copy(p->lname[p->nlocal], AIXD_WORD, name);
    p->lty[p->nlocal] = ty;
    p->nlocal++;
    return 1;
}

static int ls_pexpr(LsP *p);

/* Parse the complete checked signed literal without a platform dependency.
   Magnitude is unsigned so INT64_MIN is representable and never negated. */
static int ls_parse_i64_lit(LsP *p, i64 *out)
{
    u64 value = 0, limit;
    int neg = 0;
    ls_skip(p);
    if (p->s[p->i] == '-') {
        neg = 1;
        ++p->i;
    }
    if (!ls_digit(p->s[p->i])) return 0;
    limit = 9223372036854775807ull + (neg ? 1ull : 0ull);
    while (ls_digit(p->s[p->i])) {
        u64 digit = (u64)(p->s[p->i++] - '0');
        if (value > (limit - digit) / 10ull) return 0;
        value = value * 10ull + digit;
    }
    if (neg && value == 9223372036854775808ull)
        *out = (-9223372036854775807LL - 1LL);
    else
        *out = neg ? -(i64)value : (i64)value;
    return 1;
}

static int ls_parse_f64_lit(LsP *p, u64 *bits)
{
    i64 ip = 0, frac = 0, scale = 1;
    int neg = 0, any = 0;
    double d;
    ls_skip(p);
    if (p->s[p->i] == '-') {
        neg = 1;
        p->i++;
    }
    while (ls_digit(p->s[p->i])) {
        any = 1;
        int digit = p->s[p->i] - '0';
        if (ip > (9223372036854775807LL - digit) / 10LL) return 0;
        ip = ip * 10 + digit;
        p->i++;
    }
    if (p->s[p->i] == '.') {
        p->i++;
        while (ls_digit(p->s[p->i]) && scale < 1000000000LL) {
            any = 1;
            frac = frac * 10 + (p->s[p->i] - '0');
            scale *= 10;
            p->i++;
        }
    }
    if (!any)
        return 0;
    d = (double)ip + (scale > 1 ? (double)frac / (double)scale : 0.0);
    if (neg)
        d = -d;
    *bits = ls_bits_of(d);
    return 1;
}

static int ls_pprimary(LsP *p)
{
    char name[AIXD_WORD];
    u32 ty = AIXD_TY_I64;
    int a, b, first, last, id;
    u64 bits;
    i64 v;
    u32 save;
    ls_skip(p);
    if (ls_eatc(p, '(')) {
        a = ls_pexpr(p);
        if (a < 0 || !ls_eatc(p, ')'))
            return -1;
        return a;
    }
    save = p->i;
    if (ls_digit(p->s[p->i]) ||
        (p->s[p->i] == '-' && ls_digit(p->s[p->i + 1])) ||
        (p->s[p->i] == '.' && ls_digit(p->s[p->i + 1]))) {
        u32 j = p->i + (p->s[p->i] == '-' ? 1u : 0u);
        int isf = 0;
        if (p->s[j] == '.')
            isf = 1;
        while (ls_digit(p->s[j]))
            j++;
        if (p->s[j] == '.')
            isf = 1;
        if (isf) {
            if (!ls_parse_f64_lit(p, &bits)) {
                p->err = SEM_INVALID;
                return -1;
            }
            id = gv3_aixd_const_f64(p->ir, bits);
            if (id < 0)
                p->err = SEM_CAPACITY;
            return id;
        }
        if (!ls_parse_i64_lit(p, &v)) {
            p->err = SEM_INVALID;
            return -1;
        }
        id = gv3_aixd_const_i64(p->ir, v, AIXD_TY_I64);
        if (id < 0)
            p->err = SEM_CAPACITY;
        return id;
    }
    p->i = save;
    if (!ls_ident(p, name, AIXD_WORD)) {
        p->err = SEM_INVALID;
        return -1;
    }
    if (ls_eq(name, "len") && ls_eatc(p, '(')) {
        if (!ls_ident(p, name, AIXD_WORD) || !ls_eatc(p, ')')) {
            p->err = SEM_INVALID;
            return -1;
        }
        if (!ls_lookup_ty(p, name, &ty) || ty != AIXD_TY_ARRAY) {
            p->err = SEM_UNKNOWN;
            return -1;
        }
        a = gv3_aixd_var(p->ir, name, AIXD_TY_ARRAY);
        id = gv3_aixd_len(p->ir, a);
        if (a < 0 || id < 0)
            p->err = SEM_CAPACITY;
        return id;
    }
    if (ls_eatc(p, '(')) {
        first = -1;
        last = -1;
        if (ls_peekc(p) != ')') {
            for (;;) {
                a = ls_pexpr(p);
                if (a < 0)
                    return -1;
                if (first < 0)
                    first = a;
                else if (gv3_aixd_set_c(p->ir, last, a) != SEM_OK) {
                    p->err = SEM_INVALID;
                    return -1;
                }
                last = a;
                if (!ls_eatc(p, ','))
                    break;
            }
        }
        if (!ls_eatc(p, ')')) {
            p->err = SEM_INVALID;
            return -1;
        }
        id = gv3_aixd_call(p->ir, name, first, AIXD_TY_I64);
        if (id < 0)
            p->err = SEM_CAPACITY;
        return id;
    }
    if (!ls_lookup_ty(p, name, &ty)) {
        p->err = SEM_UNKNOWN;
        return -1;
    }
    a = gv3_aixd_var(p->ir, name, ty);
    if (a < 0) {
        p->err = SEM_CAPACITY;
        return -1;
    }
    if (ls_eatc(p, '[')) {
        if (ty != AIXD_TY_ARRAY) {
            p->err = SEM_UNKNOWN;
            return -1;
        }
        b = ls_pexpr(p);
        if (b < 0 || !ls_eatc(p, ']')) {
            p->err = SEM_INVALID;
            return -1;
        }
        id = gv3_aixd_index(p->ir, a, b, AIXD_TY_I64);
        if (id < 0)
            p->err = SEM_CAPACITY;
        return id;
    }
    return a;
}

static int ls_punary(LsP *p)
{
    int a, id;
    ls_skip(p);
    if (p->s[p->i] == '-' && !ls_digit(p->s[p->i + 1])) {
        p->i++;
        a = ls_punary(p);
        if (a < 0)
            return -1;
        id = gv3_aixd_unary(p->ir, AIXD_OP_NEG, a, p->ir->node[a].ty ? p->ir->node[a].ty : AIXD_TY_I64);
        if (id < 0)
            p->err = SEM_CAPACITY;
        return id;
    }
    if (p->s[p->i] == '!') {
        p->i++;
        a = ls_punary(p);
        if (a < 0)
            return -1;
        id = gv3_aixd_unary(p->ir, AIXD_OP_NOT, a, AIXD_TY_BOOL);
        if (id < 0)
            p->err = SEM_CAPACITY;
        return id;
    }
    if (p->s[p->i] == '+') {
        p->i++;
        return ls_punary(p);
    }
    return ls_pprimary(p);
}

static int ls_pmul(LsP *p)
{
    int a, b, id;
    u32 op, ty;
    a = ls_punary(p);
    if (a < 0)
        return -1;
    for (;;) {
        ls_skip(p);
        if (p->s[p->i] == '*')
            op = AIXD_OP_MUL;
        else if (p->s[p->i] == '/')
            op = AIXD_OP_DIV;
        else if (p->s[p->i] == '%')
            op = AIXD_OP_MOD;
        else
            break;
        p->i++;
        b = ls_punary(p);
        if (b < 0)
            return -1;
        ty = p->ir->node[a].ty;
        if (p->ir->node[b].ty == AIXD_TY_F64)
            ty = AIXD_TY_F64;
        if (!ty)
            ty = AIXD_TY_I64;
        id = gv3_aixd_binary(p->ir, op, a, b, ty);
        if (id < 0) {
            p->err = SEM_CAPACITY;
            return -1;
        }
        a = id;
    }
    return a;
}

static int ls_padd(LsP *p)
{
    int a, b, id;
    u32 op, ty;
    a = ls_pmul(p);
    if (a < 0)
        return -1;
    for (;;) {
        ls_skip(p);
        if (p->s[p->i] == '+')
            op = AIXD_OP_ADD;
        else if (p->s[p->i] == '-')
            op = AIXD_OP_SUB;
        else
            break;
        p->i++;
        b = ls_pmul(p);
        if (b < 0)
            return -1;
        ty = p->ir->node[a].ty;
        if (p->ir->node[b].ty == AIXD_TY_F64)
            ty = AIXD_TY_F64;
        if (!ty)
            ty = AIXD_TY_I64;
        id = gv3_aixd_binary(p->ir, op, a, b, ty);
        if (id < 0) {
            p->err = SEM_CAPACITY;
            return -1;
        }
        a = id;
    }
    return a;
}

static int ls_pcmp(LsP *p)
{
    int a, b, id;
    u32 op = 0;
    a = ls_padd(p);
    if (a < 0)
        return -1;
    ls_skip(p);
    if (ls_eat2(p, '=', '='))
        op = AIXD_OP_EQ;
    else if (ls_eat2(p, '!', '='))
        op = AIXD_OP_NE;
    else if (ls_eat2(p, '<', '='))
        op = AIXD_OP_LE;
    else if (ls_eat2(p, '>', '='))
        op = AIXD_OP_GE;
    else if (p->s[p->i] == '<') {
        p->i++;
        op = AIXD_OP_LT;
    } else if (p->s[p->i] == '>') {
        p->i++;
        op = AIXD_OP_GT;
    }
    if (!op)
        return a;
    b = ls_padd(p);
    if (b < 0)
        return -1;
    id = gv3_aixd_binary(p->ir, op, a, b, AIXD_TY_BOOL);
    if (id < 0) {
        p->err = SEM_CAPACITY;
        return -1;
    }
    return id;
}

static int ls_pand(LsP *p)
{
    int a, b, id;
    a = ls_pcmp(p);
    if (a < 0)
        return -1;
    while (ls_eat2(p, '&', '&')) {
        b = ls_pcmp(p);
        if (b < 0)
            return -1;
        id = gv3_aixd_binary(p->ir, AIXD_OP_AND, a, b, AIXD_TY_BOOL);
        if (id < 0) {
            p->err = SEM_CAPACITY;
            return -1;
        }
        a = id;
    }
    return a;
}

static int ls_pexpr(LsP *p)
{
    int a, b, id;
    if (p->depth >= LS_DEPTH) {
        p->err = SEM_CAPACITY;
        return -1;
    }
    p->depth++;
    a = ls_pand(p);
    if (a < 0) {
        p->depth--;
        return -1;
    }
    while (ls_eat2(p, '|', '|')) {
        b = ls_pand(p);
        if (b < 0) {
            p->depth--;
            return -1;
        }
        id = gv3_aixd_binary(p->ir, AIXD_OP_OR, a, b, AIXD_TY_BOOL);
        if (id < 0) {
            p->err = SEM_CAPACITY;
            p->depth--;
            return -1;
        }
        a = id;
    }
    p->depth--;
    return a;
}

static int ls_pstmt(LsP *p);
static int ls_pblock(LsP *p);

static int ls_chain(LsP *p, int *head, int *tail, int st)
{
    if (st < 0)
        return 0;
    if (*head < 0)
        *head = st;
    else if (gv3_aixd_set_c(p->ir, *tail, st) != SEM_OK)
        return 0;
    *tail = st;
    return 1;
}

static int ls_pblock(LsP *p)
{
    int head = -1, tail = -1, st;
    if (!ls_eatc(p, '{')) {
        p->err = SEM_INVALID;
        return -1;
    }
    while (ls_peekc(p) && ls_peekc(p) != '}') {
        st = ls_pstmt(p);
        if (st < 0)
            return -1;
        if (!ls_chain(p, &head, &tail, st)) {
            p->err = SEM_CAPACITY;
            return -1;
        }
    }
    if (!ls_eatc(p, '}')) {
        p->err = SEM_INVALID;
        return -1;
    }
    return head;
}

static int ls_pstmt(LsP *p)
{
    char name[AIXD_WORD];
    u32 ty = AIXD_TY_I64, ety = AIXD_TY_I64;
    int e, idx, then_s, else_s, body, id;
    ls_skip(p);
    if (ls_kw(p, "let")) {
        if (!ls_ident(p, name, AIXD_WORD) || !ls_idok(name)) {
            p->err = SEM_INVALID;
            return -1;
        }
        if (ls_eatc(p, ':')) {
            if (!ls_parse_ty(p, &ty, &ety)) {
                p->err = SEM_INVALID;
                return -1;
            }
        }
        if (!ls_eatc(p, '=')) {
            p->err = SEM_INVALID;
            return -1;
        }
        e = ls_pexpr(p);
        if (e < 0 || !ls_eatc(p, ';')) {
            p->err = SEM_INVALID;
            return -1;
        }
        if (!ls_add_local(p, name, ty)) {
            p->err = SEM_CAPACITY;
            return -1;
        }
        id = gv3_aixd_decl(p->ir, name, ty, e, -1);
        if (id < 0)
            p->err = SEM_CAPACITY;
        return id;
    }
    if (ls_kw(p, "return")) {
        e = ls_pexpr(p);
        if (e < 0 || !ls_eatc(p, ';')) {
            p->err = SEM_INVALID;
            return -1;
        }
        id = gv3_aixd_return(p->ir, e, -1);
        if (id < 0)
            p->err = SEM_CAPACITY;
        return id;
    }
    if (ls_kw(p, "if")) {
        e = ls_pexpr(p);
        if (e < 0)
            return -1;
        then_s = ls_pblock(p);
        if (then_s < 0)
            return -1;
        else_s = -1;
        if (ls_kw(p, "else")) {
            if (ls_peekc(p) == '{')
                else_s = ls_pblock(p);
            else
                else_s = ls_pstmt(p);
            if (else_s < 0)
                return -1;
        }
        id = gv3_aixd_if(p->ir, e, then_s, else_s, -1);
        if (id < 0)
            p->err = SEM_CAPACITY;
        return id;
    }
    if (ls_kw(p, "while")) {
        e = ls_pexpr(p);
        if (e < 0)
            return -1;
        body = ls_pblock(p);
        if (body < 0)
            return -1;
        id = gv3_aixd_while(p->ir, e, body, -1);
        if (id < 0)
            p->err = SEM_CAPACITY;
        return id;
    }
    if (!ls_ident(p, name, AIXD_WORD) || !ls_idok(name)) {
        p->err = SEM_INVALID;
        return -1;
    }
    if (ls_eatc(p, '[')) {
        int arr;
        if (!ls_lookup_ty(p, name, &ty) || ty != AIXD_TY_ARRAY) {
            p->err = SEM_UNKNOWN;
            return -1;
        }
        idx = ls_pexpr(p);
        if (idx < 0 || !ls_eatc(p, ']') || !ls_eatc(p, '=')) {
            p->err = SEM_INVALID;
            return -1;
        }
        e = ls_pexpr(p);
        if (e < 0 || !ls_eatc(p, ';')) {
            p->err = SEM_INVALID;
            return -1;
        }
        arr = gv3_aixd_var(p->ir, name, AIXD_TY_ARRAY);
        id = gv3_aixd_store(p->ir, arr, idx, e, -1);
        if (arr < 0 || id < 0)
            p->err = SEM_CAPACITY;
        return id;
    }
    if (!ls_eatc(p, '=')) {
        p->err = SEM_INVALID;
        return -1;
    }
    e = ls_pexpr(p);
    if (e < 0 || !ls_eatc(p, ';')) {
        p->err = SEM_INVALID;
        return -1;
    }
    if (!ls_lookup_ty(p, name, &ty)) {
        if (!ls_add_local(p, name, AIXD_TY_I64)) {
            p->err = SEM_CAPACITY;
            return -1;
        }
        id = gv3_aixd_decl(p->ir, name, AIXD_TY_I64, e, -1);
        if (id < 0)
            p->err = SEM_CAPACITY;
        return id;
    }
    id = gv3_aixd_assign(p->ir, name, e, -1);
    if (id < 0)
        p->err = SEM_CAPACITY;
    return id;
}

static int ls_pfn(LsP *p)
{
    char fname[AIXD_WORD], pname[AIXD_WORD];
    u32 rty = AIXD_TY_I64, ty, ety, i;
    int first = -1, last = -1, body, id, prm;
    ls_zero(p->pname, (u32)sizeof p->pname);
    ls_zero(p->lname, (u32)sizeof p->lname);
    p->nparam = 0;
    p->nlocal = 0;
    if (!ls_kw(p, "fn") && !ls_kw(p, "function")) {
        p->err = SEM_INVALID;
        return -1;
    }
    if (!ls_ident(p, fname, AIXD_WORD) || !ls_idok(fname) || !ls_eatc(p, '(')) {
        p->err = SEM_INVALID;
        return -1;
    }
    if (ls_peekc(p) != ')') {
        for (;;) {
            if (p->nparam >= AIXD_PARAM_MAX) {
                p->err = SEM_CAPACITY;
                return -1;
            }
            if (!ls_ident(p, pname, AIXD_WORD) || !ls_idok(pname) || !ls_eatc(p, ':') ||
                !ls_parse_ty(p, &ty, &ety)) {
                p->err = SEM_INVALID;
                return -1;
            }
            ls_copy(p->pname[p->nparam], AIXD_WORD, pname);
            p->pty[p->nparam] = ty;
            p->pety[p->nparam] = ety;
            prm = gv3_aixd_param(p->ir, pname, ty, -1);
            if (prm < 0) {
                p->err = SEM_CAPACITY;
                return -1;
            }
            if (ty == AIXD_TY_ARRAY)
                gv3_aixd_set_ety(p->ir, prm, ety);
            if (first < 0)
                first = prm;
            else if (gv3_aixd_set_c(p->ir, last, prm) != SEM_OK) {
                p->err = SEM_INVALID;
                return -1;
            }
            last = prm;
            p->nparam++;
            if (!ls_eatc(p, ','))
                break;
        }
    }
    if (!ls_eatc(p, ')') || !ls_eatc(p, '-') || !ls_eatc(p, '>')) {
        p->err = SEM_INVALID;
        return -1;
    }
    if (!ls_parse_ty(p, &rty, &ety)) {
        p->err = SEM_INVALID;
        return -1;
    }
    body = ls_pblock(p);
    if (body < 0)
        return -1;
    id = gv3_aixd_fn(p->ir, fname, rty, first, body);
    if (id < 0) {
        p->err = SEM_CAPACITY;
        return -1;
    }
    if (p->ir->root < 0)
        p->ir->root = id;
    (void)i;
    return id;
}

int gv3_lang_synth_parse(const char *spec, AixdIr *ir)
{
    LsP p;
    int nfn = 0, rc;
    if (!spec || !ir)
        return SEM_INVALID;
    if (ls_len(spec) >= GV3_LS_SPEC_MAX)
        return SEM_CAPACITY;
    if (gv3_aixd_init(ir) != SEM_OK)
        return SEM_INVALID;
    ls_zero(&p, (u32)sizeof p);
    p.s = spec;
    p.ir = ir;
    ls_skip(&p);
    if (!p.s[p.i])
        return SEM_INVALID;
    while (ls_peekc(&p)) {
        if (ls_pfn(&p) < 0) {
            gv3_aixd_init(ir);
            return p.err ? p.err : SEM_INVALID;
        }
        nfn++;
        if (nfn > (int)AIXD_FN_MAX) {
            gv3_aixd_init(ir);
            return SEM_CAPACITY;
        }
        ls_skip(&p);
    }
    if (!nfn) {
        gv3_aixd_init(ir);
        return SEM_INVALID;
    }
    rc = gv3_aixd_validate(ir);
    if (rc != SEM_OK) {
        gv3_aixd_init(ir);
        return rc;
    }
    rc = gv3_aixd_typecheck(ir);
    if (rc != SEM_OK) {
        gv3_aixd_init(ir);
        return rc;
    }
    return SEM_OK;
}

/* ---------- emitters ---------- */

static const char *ls_cty(u32 ty)
{
    if (ty == AIXD_TY_U32)
        return "unsigned";
    if (ty == AIXD_TY_ARRAY)
        return "long long *";
    return "long long";
}

static const char *ls_jty(u32 ty)
{
    if (ty == AIXD_TY_ARRAY)
        return "long[]";
    return "long";
}

static const char *ls_rsty(u32 ty)
{
    if (ty == AIXD_TY_U32)
        return "u32";
    if (ty == AIXD_TY_ARRAY)
        return "&[i64]";
    return "i64";
}

static int ls_indent_c(LsE *e, u32 ind)
{
    u32 i;
    for (i = 0; i < ind; i++) {
        if (!ls_put(&e->o, "    "))
            return 0;
    }
    return 1;
}

static int ls_eexpr(LsE *e, int id, u32 depth);

static int ls_eargs(LsE *e, int arg, u32 depth)
{
    u32 n = 0;
    while (ls_node_ok(e->ir, arg)) {
        if (n && !ls_put(&e->o, ", "))
            return 0;
        if (!ls_eexpr(e, arg, depth + 1))
            return 0;
        n++;
        arg = e->ir->node[arg].c;
        if (n > AIXD_PARAM_MAX)
            return 0;
    }
    return 1;
}

static int ls_eexpr(LsE *e, int id, u32 depth)
{
    const AixdNode *n;
    const char *op = 0;
    if (!ls_node_ok(e->ir, id) || depth > LS_DEPTH)
        return 0;
    n = &e->ir->node[id];
    if (n->kind == AIXD_CONST) {
        if (n->ty == AIXD_TY_F64)
            return ls_f64_put(&e->o, n->fbits);
        if (e->lang == GV3_LS_JAVA)
            return ls_i64(&e->o, n->num) && ls_put(&e->o, "L");
        if ((e->lang == GV3_LS_C || e->lang == GV3_LS_CPP) &&
            n->num == (-9223372036854775807LL - 1LL))
            return ls_put(&e->o, "(-9223372036854775807LL - 1LL)");
        return ls_i64(&e->o, n->num);
    }
    if (n->kind == AIXD_VAR)
        return ls_put(&e->o, n->name);
    if (n->kind == AIXD_UNARY) {
        if (n->op == AIXD_OP_NEG) {
            if (!ls_put(&e->o, "(-"))
                return 0;
        } else if (n->op == AIXD_OP_NOT) {
            if (!ls_put(&e->o, e->lang == GV3_LS_PY ? "(not " : "(!"))
                return 0;
        } else
            return 0;
        if (!ls_eexpr(e, n->a, depth + 1) || !ls_put(&e->o, ")"))
            return 0;
        return 1;
    }
    if (n->kind == AIXD_BINARY) {
        if (n->op == AIXD_OP_ADD)
            op = "+";
        else if (n->op == AIXD_OP_SUB)
            op = "-";
        else if (n->op == AIXD_OP_MUL)
            op = "*";
        else if (n->op == AIXD_OP_DIV)
            op = "/";
        else if (n->op == AIXD_OP_MOD)
            op = "%";
        else if (n->op == AIXD_OP_EQ)
            op = "==";
        else if (n->op == AIXD_OP_NE)
            op = "!=";
        else if (n->op == AIXD_OP_LT)
            op = "<";
        else if (n->op == AIXD_OP_LE)
            op = "<=";
        else if (n->op == AIXD_OP_GT)
            op = ">";
        else if (n->op == AIXD_OP_GE)
            op = ">=";
        else if (n->op == AIXD_OP_AND)
            op = e->lang == GV3_LS_PY ? "and" : "&&";
        else if (n->op == AIXD_OP_OR)
            op = e->lang == GV3_LS_PY ? "or" : "||";
        else
            return 0;
        /* AixdIr uses truncation toward zero. Python uses floor division
           and divisor-signed remainder, so lower these to an expression
           with single evaluation of both operands. It needs no globals. */
        if (e->lang == GV3_LS_PY &&
            (n->op == AIXD_OP_DIV || n->op == AIXD_OP_MOD)) {
            const char *prefix = n->op == AIXD_OP_DIV ?
                "((lambda a,b: a//b + ((a%b != 0) and ((a<0) != (b<0))))(" :
                "((lambda a,b: a%b - (b if (a%b != 0 and ((a<0) != (b<0))) else 0))(";
            return ls_put(&e->o, prefix) && ls_eexpr(e,n->a,depth+1) &&
                ls_put(&e->o,", ") && ls_eexpr(e,n->b,depth+1) && ls_put(&e->o,"))");
        }
        if (e->lang == GV3_LS_PY &&
            (n->op == AIXD_OP_AND || n->op == AIXD_OP_OR)) {
            return ls_put(&e->o,"(not not (") && ls_eexpr(e,n->a,depth+1) &&
                ls_put(&e->o,n->op == AIXD_OP_AND ? " and " : " or ") &&
                ls_eexpr(e,n->b,depth+1) && ls_put(&e->o,"))");
        }
        if ((e->lang == GV3_LS_JS || e->lang == GV3_LS_TS) && n->op == AIXD_OP_DIV) {
            return ls_put(&e->o,"Math.trunc(") && ls_eexpr(e,n->a,depth+1) &&
                ls_put(&e->o," / ") && ls_eexpr(e,n->b,depth+1) && ls_put(&e->o,")");
        }
        if ((e->lang == GV3_LS_JS || e->lang == GV3_LS_TS) &&
            (n->op == AIXD_OP_AND || n->op == AIXD_OP_OR)) {
            return ls_put(&e->o,"(!!(") && ls_eexpr(e,n->a,depth+1) &&
                ls_put(&e->o,n->op == AIXD_OP_AND ? " && " : " || ") &&
                ls_eexpr(e,n->b,depth+1) && ls_put(&e->o,"))");
        }
        if (!ls_put(&e->o, "(") || !ls_eexpr(e, n->a, depth + 1) || !ls_put(&e->o, " ") ||
            !ls_put(&e->o, op) || !ls_put(&e->o, " ") || !ls_eexpr(e, n->b, depth + 1) ||
            !ls_put(&e->o, ")"))
            return 0;
        return 1;
    }
    if (n->kind == AIXD_CALL) {
        if (e->lang == GV3_LS_JAVA || e->lang == GV3_LS_CS) {
            if (!ls_put(&e->o, e->lang == GV3_LS_JAVA ? "Gv3Synth." : "Gv3Synth."))
                return 0;
        }
        if (!ls_put(&e->o, n->name) || !ls_put(&e->o, "(") || !ls_eargs(e, n->a, depth) ||
            !ls_put(&e->o, ")"))
            return 0;
        return 1;
    }
    if (n->kind == AIXD_INDEX) {
        if (e->lang == GV3_LS_PY)
            return ls_put(&e->o,"__gv3_index(") && ls_eexpr(e,n->a,depth+1) &&
                ls_put(&e->o,", ") && ls_eexpr(e,n->b,depth+1) && ls_put(&e->o,")");
        if (!ls_eexpr(e, n->a, depth + 1) || !ls_put(&e->o, "[") ||
            !ls_eexpr(e, n->b, depth + 1) || !ls_put(&e->o, "]"))
            return 0;
        return 1;
    }
    if (n->kind == AIXD_LEN) {
        if (e->lang == GV3_LS_PY) {
            if (!ls_put(&e->o, "len(") || !ls_eexpr(e, n->a, depth + 1) || !ls_put(&e->o, ")"))
                return 0;
            return 1;
        }
        if (e->lang == GV3_LS_RUST) {
            if (!ls_eexpr(e, n->a, depth + 1) || !ls_put(&e->o, ".len() as i64"))
                return 0;
            return 1;
        }
        if (!ls_eexpr(e, n->a, depth + 1))
            return 0;
        if (e->lang == GV3_LS_JAVA || e->lang == GV3_LS_CS)
            return ls_put(&e->o, ".length");
        return ls_put(&e->o, ".length");
    }
    return 0;
}

static int ls_estmt(LsE *e, int id, u32 ind, u32 depth);

static int ls_estmts(LsE *e, int id, u32 ind, u32 depth)
{
    if (!ls_node_ok(e->ir, id))
        return 1;
    if (e->ir->node[id].kind == AIXD_SEQ) {
        if (!ls_estmts(e, e->ir->node[id].a, ind, depth + 1))
            return 0;
        return ls_estmts(e, e->ir->node[id].b, ind, depth + 1);
    }
    while (ls_node_ok(e->ir, id)) {
        if (!ls_estmt(e, id, ind, depth))
            return 0;
        if (e->ir->node[id].kind == AIXD_SEQ)
            break;
        id = e->ir->node[id].c;
    }
    return 1;
}

static int ls_mark_assign_walk(LsE *e, int id)
{
    u32 i;
    if (!ls_node_ok(e->ir, id))
        return 1;
    if (e->ir->node[id].kind == AIXD_ASSIGN) {
        for (i = 0; i < e->nassign; i++) {
            if (ls_eq(e->aname[i], e->ir->node[id].name)) {
                e->assigned[i] = 1;
                break;
            }
        }
        if (i == e->nassign && e->nassign < AIXD_LOCAL_MAX + AIXD_PARAM_MAX) {
            ls_copy(e->aname[e->nassign], AIXD_WORD, e->ir->node[id].name);
            e->assigned[e->nassign] = 1;
            e->nassign++;
        }
    }
    if (e->ir->node[id].kind == AIXD_SEQ) {
        ls_mark_assign_walk(e, e->ir->node[id].a);
        ls_mark_assign_walk(e, e->ir->node[id].b);
        return 1;
    }
    if (e->ir->node[id].kind == AIXD_IF) {
        ls_mark_assign_walk(e, e->ir->node[id].b);
        if (e->ir->node[id].num >= 0)
            ls_mark_assign_walk(e, (int)e->ir->node[id].num);
    }
    if (e->ir->node[id].kind == AIXD_WHILE)
        ls_mark_assign_walk(e, e->ir->node[id].b);
    if (e->ir->node[id].c >= 0)
        ls_mark_assign_walk(e, e->ir->node[id].c);
    return 1;
}

static int ls_is_assigned(LsE *e, const char *name)
{
    u32 i;
    for (i = 0; i < e->nassign; i++) {
        if (e->assigned[i] && ls_eq(e->aname[i], name))
            return 1;
    }
    return 0;
}

static int ls_estmt(LsE *e, int id, u32 ind, u32 depth)
{
    const AixdNode *n;
    if (!ls_node_ok(e->ir, id) || depth > LS_DEPTH)
        return 0;
    n = &e->ir->node[id];
    if (n->kind == AIXD_SEQ)
        return ls_estmts(e, id, ind, depth);
    if (e->lang == GV3_LS_PY) {
        u32 i;
        for (i = 0; i < ind; i++) {
            if (!ls_put(&e->o, "    "))
                return 0;
        }
    } else if (!ls_indent_c(e, ind))
        return 0;
    if (n->kind == AIXD_DECL) {
        if (e->lang == GV3_LS_PY) {
            if (!ls_put(&e->o, n->name) || !ls_put(&e->o, " = "))
                return 0;
        } else if (e->lang == GV3_LS_JS) {
            if (!ls_put(&e->o, "let ") || !ls_put(&e->o, n->name) || !ls_put(&e->o, " = "))
                return 0;
        } else if (e->lang == GV3_LS_TS) {
            if (!ls_put(&e->o, "let ") || !ls_put(&e->o, n->name) || !ls_put(&e->o, ": number = "))
                return 0;
        } else if (e->lang == GV3_LS_RUST) {
            if (!ls_put(&e->o, ls_is_assigned(e, n->name) ? "let mut " : "let ") ||
                !ls_put(&e->o, n->name) || !ls_put(&e->o, ": ") || !ls_put(&e->o, ls_rsty(n->ty)) ||
                !ls_put(&e->o, " = "))
                return 0;
        } else if (e->lang == GV3_LS_HLSL) {
            if (!ls_put(&e->o, n->ty == AIXD_TY_I64 ? "int " : "float ") || !ls_put(&e->o, n->name) ||
                !ls_put(&e->o, " = "))
                return 0;
        } else {
            const char *ty = ls_cty(n->ty);
            if (e->lang == GV3_LS_JAVA || e->lang == GV3_LS_CS)
                ty = ls_jty(n->ty);
            if (e->lang == GV3_LS_CPP && n->ty != AIXD_TY_U32)
                ty = "long long";
            if (!ls_put(&e->o, ty) || !ls_put(&e->o, " ") || !ls_put(&e->o, n->name) ||
                !ls_put(&e->o, " = "))
                return 0;
        }
        if (n->a >= 0) {
            if (!ls_eexpr(e, n->a, 0))
                return 0;
        } else if (!ls_put(&e->o, "0"))
            return 0;
        return ls_put(&e->o, e->lang == GV3_LS_PY ? "\n" : ";\n");
    }
    if (n->kind == AIXD_ASSIGN) {
        if (!ls_put(&e->o, n->name) || !ls_put(&e->o, " = ") || !ls_eexpr(e, n->a, 0))
            return 0;
        return ls_put(&e->o, e->lang == GV3_LS_PY ? "\n" : ";\n");
    }
    if (n->kind == AIXD_STORE) {
        if (!ls_eexpr(e, n->a, 0) || !ls_put(&e->o, "[") || !ls_eexpr(e, n->b, 0) ||
            !ls_put(&e->o, "] = ") || !ls_eexpr(e, (int)n->num, 0))
            return 0;
        return ls_put(&e->o, e->lang == GV3_LS_PY ? "\n" : ";\n");
    }
    if (n->kind == AIXD_RETURN) {
        if (!ls_put(&e->o, "return") || (n->a >= 0 && (!ls_put(&e->o, " ") || !ls_eexpr(e, n->a, 0))))
            return 0;
        return ls_put(&e->o, e->lang == GV3_LS_PY ? "\n" : ";\n");
    }
    if (n->kind == AIXD_IF) {
        if (e->lang == GV3_LS_PY) {
            if (!ls_put(&e->o, "if ") || !ls_eexpr(e, n->a, 0) || !ls_put(&e->o, ":\n"))
                return 0;
            if (!ls_estmts(e, n->b, ind + 1, depth + 1))
                return 0;
            if (n->num >= 0) {
                u32 i;
                for (i = 0; i < ind; i++) {
                    if (!ls_put(&e->o, "    "))
                        return 0;
                }
                if (!ls_put(&e->o, "else:\n") || !ls_estmts(e, (int)n->num, ind + 1, depth + 1))
                    return 0;
            }
            return 1;
        }
        if (!ls_put(&e->o, "if (") || !ls_eexpr(e, n->a, 0) || !ls_put(&e->o, ") {\n"))
            return 0;
        if (!ls_estmts(e, n->b, ind + 1, depth + 1) || !ls_indent_c(e, ind) || !ls_put(&e->o, "}"))
            return 0;
        if (n->num >= 0) {
            if (!ls_put(&e->o, " else {\n") || !ls_estmts(e, (int)n->num, ind + 1, depth + 1) ||
                !ls_indent_c(e, ind) || !ls_put(&e->o, "}"))
                return 0;
        }
        return ls_put(&e->o, "\n");
    }
    if (n->kind == AIXD_WHILE) {
        if (e->lang == GV3_LS_PY) {
            /* Unique per-loop counter: nested loops cannot share flags.
               Evaluate the condition before each body, just like AixdIr;
               a live condition after the last permitted iteration raises. */
            if (!ls_put(&e->o, "__gv3_steps_") || !ls_u32(&e->o,(u32)id) ||
                !ls_put(&e->o," = 0\n") || !ls_indent_c(e,ind) ||
                !ls_put(&e->o,"while ") || !ls_eexpr(e,n->a,0) ||
                !ls_put(&e->o,":\n") || !ls_indent_c(e,ind+1) ||
                !ls_put(&e->o,"if __gv3_steps_") || !ls_u32(&e->o,(u32)id) ||
                !ls_put(&e->o," >= ") || !ls_u32(&e->o,AIXD_LOOP_MAX) ||
                !ls_put(&e->o,":\n") || !ls_indent_c(e,ind+2) ||
                !ls_put(&e->o,"raise RuntimeError('Genesis loop limit')\n") ||
                !ls_indent_c(e,ind+1) || !ls_put(&e->o,"__gv3_steps_") ||
                !ls_u32(&e->o,(u32)id) || !ls_put(&e->o," += 1\n"))
                return 0;
            return ls_estmts(e,n->b,ind+1,depth+1);
        }
        if (!ls_put(&e->o, "while (") || !ls_eexpr(e, n->a, 0) || !ls_put(&e->o, ") {\n"))
            return 0;
        if (!ls_estmts(e, n->b, ind + 1, depth + 1) || !ls_indent_c(e, ind) || !ls_put(&e->o, "}\n"))
            return 0;
        return 1;
    }
    if (n->kind == AIXD_CALL) {
        if (!ls_eexpr(e, id, 0))
            return 0;
        return ls_put(&e->o, e->lang == GV3_LS_PY ? "\n" : ";\n");
    }
    return 0;
}

static int ls_fn_sig_c(LsE *e, int fn)
{
    const AixdNode *f = &e->ir->node[fn];
    int p;
    u32 n = 0;
    const char *rty = ls_cty(f->ty);
    if (e->lang == GV3_LS_CPP)
        rty = f->ty == AIXD_TY_U32 ? "unsigned" : "long long";
    if (!ls_put(&e->o, rty) || !ls_put(&e->o, " ") || !ls_put(&e->o, f->name) || !ls_put(&e->o, "("))
        return 0;
    p = f->a;
    while (ls_node_ok(e->ir, p) && e->ir->node[p].kind == AIXD_PARAM) {
        const char *ty = ls_cty(e->ir->node[p].ty);
        if (n && !ls_put(&e->o, ", "))
            return 0;
        if (e->lang == GV3_LS_CPP)
            ty = e->ir->node[p].ty == AIXD_TY_U32 ? "unsigned" : "long long";
        if (e->ir->node[p].ty == AIXD_TY_ARRAY) {
            if (!ls_put(&e->o, "long long *") || !ls_put(&e->o, e->ir->node[p].name) ||
                !ls_put(&e->o, ", long long n_") || !ls_put(&e->o, e->ir->node[p].name))
                return 0;
        } else if (!ls_put(&e->o, ty) || !ls_put(&e->o, " ") || !ls_put(&e->o, e->ir->node[p].name))
            return 0;
        n++;
        p = e->ir->node[p].c;
    }
    if (!n && !ls_put(&e->o,"void")) return 0;
    return ls_put(&e->o, ")");
}

static int ls_eexpr_c(LsE *e, int id, u32 depth);

static int ls_eargs_c(LsE *e, int arg, u32 depth)
{
    u32 n = 0;
    int a = arg;
    /* Pass array pointer and its synthesized length name. */
    while (ls_node_ok(e->ir, a)) {
        if (n && !ls_put(&e->o, ", "))
            return 0;
        if (e->ir->node[a].kind == AIXD_VAR && e->ir->node[a].ty == AIXD_TY_ARRAY) {
            if (!ls_put(&e->o, e->ir->node[a].name) || !ls_put(&e->o, ", n_") ||
                !ls_put(&e->o, e->ir->node[a].name))
                return 0;
        } else if (!ls_eexpr_c(e, a, depth + 1))
            return 0;
        n++;
        a = e->ir->node[a].c;
    }
    return 1;
}

static int ls_eexpr_c(LsE *e, int id, u32 depth)
{
    const AixdNode *n;
    const char *op = 0;
    if (!ls_node_ok(e->ir, id) || depth > LS_DEPTH)
        return 0;
    n = &e->ir->node[id];
    if (n->kind == AIXD_LEN) {
        if (n->a < 0 || e->ir->node[n->a].kind != AIXD_VAR)
            return 0;
        return ls_put(&e->o, "n_") && ls_put(&e->o, e->ir->node[n->a].name);
    }
    if (n->kind == AIXD_CONST) {
        if (n->num == (-9223372036854775807LL - 1LL))
            return ls_put(&e->o,"(-9223372036854775807LL - 1LL)");
        return ls_i64(&e->o, n->num);
    }
    if (n->kind == AIXD_VAR)
        return ls_put(&e->o, n->name);
    if (n->kind == AIXD_UNARY) {
        if (!ls_put(&e->o, n->op == AIXD_OP_NOT ? "(!" : "(-") || !ls_eexpr_c(e, n->a, depth + 1) ||
            !ls_put(&e->o, ")"))
            return 0;
        return 1;
    }
    if (n->kind == AIXD_BINARY) {
        if (n->op == AIXD_OP_ADD)
            op = "+";
        else if (n->op == AIXD_OP_SUB)
            op = "-";
        else if (n->op == AIXD_OP_MUL)
            op = "*";
        else if (n->op == AIXD_OP_DIV)
            op = "/";
        else if (n->op == AIXD_OP_MOD)
            op = "%";
        else if (n->op == AIXD_OP_EQ)
            op = "==";
        else if (n->op == AIXD_OP_NE)
            op = "!=";
        else if (n->op == AIXD_OP_LT)
            op = "<";
        else if (n->op == AIXD_OP_LE)
            op = "<=";
        else if (n->op == AIXD_OP_GT)
            op = ">";
        else if (n->op == AIXD_OP_GE)
            op = ">=";
        else if (n->op == AIXD_OP_AND)
            op = "&&";
        else if (n->op == AIXD_OP_OR)
            op = "||";
        else
            return 0;
        if (!ls_put(&e->o, "(") || !ls_eexpr_c(e, n->a, depth + 1) || !ls_put(&e->o, " ") ||
            !ls_put(&e->o, op) || !ls_put(&e->o, " ") || !ls_eexpr_c(e, n->b, depth + 1) ||
            !ls_put(&e->o, ")"))
            return 0;
        return 1;
    }
    if (n->kind == AIXD_CALL) {
        if (!ls_put(&e->o, n->name) || !ls_put(&e->o, "(") || !ls_eargs_c(e, n->a, depth) ||
            !ls_put(&e->o, ")"))
            return 0;
        return 1;
    }
    if (n->kind == AIXD_INDEX) {
        if (!ls_eexpr_c(e, n->a, depth + 1) || !ls_put(&e->o, "[") || !ls_eexpr_c(e, n->b, depth + 1) ||
            !ls_put(&e->o, "]"))
            return 0;
        return 1;
    }
    return 0;
}

/* Binary and unary expressions already emit their own parentheses. Reuse
   that pair as the control statement delimiter instead of wrapping it twice.
   Clang diagnoses redundant equality parentheses under -Wall -Werror. */
static int ls_econdition_c(LsE *e, int id)
{
    int kind;
    if (!ls_node_ok(e->ir, id)) return 0;
    kind = e->ir->node[id].kind;
    if (kind == AIXD_BINARY || kind == AIXD_UNARY)
        return ls_eexpr_c(e, id, 0);
    return ls_put(&e->o, "(") && ls_eexpr_c(e, id, 0) && ls_put(&e->o, ")");
}

static int ls_estmt_c(LsE *e, int id, u32 ind, u32 depth);

static int ls_estmts_c(LsE *e, int id, u32 ind, u32 depth)
{
    if (!ls_node_ok(e->ir, id))
        return 1;
    if (e->ir->node[id].kind == AIXD_SEQ) {
        if (!ls_estmts_c(e, e->ir->node[id].a, ind, depth + 1))
            return 0;
        return ls_estmts_c(e, e->ir->node[id].b, ind, depth + 1);
    }
    while (ls_node_ok(e->ir, id)) {
        if (!ls_estmt_c(e, id, ind, depth))
            return 0;
        id = e->ir->node[id].c;
    }
    return 1;
}

static int ls_estmt_c(LsE *e, int id, u32 ind, u32 depth)
{
    const AixdNode *n;
    if (!ls_node_ok(e->ir, id) || depth > LS_DEPTH)
        return 0;
    n = &e->ir->node[id];
    if (n->kind == AIXD_SEQ)
        return ls_estmts_c(e, id, ind, depth);
    if (!ls_indent_c(e, ind))
        return 0;
    if (n->kind == AIXD_DECL) {
        const char *ty = e->lang == GV3_LS_CPP ? (n->ty == AIXD_TY_U32 ? "unsigned" : "long long")
                                               : ls_cty(n->ty);
        if (!ls_put(&e->o, ty) || !ls_put(&e->o, " ") || !ls_put(&e->o, n->name) || !ls_put(&e->o, " = "))
            return 0;
        if (n->a >= 0) {
            if (!ls_eexpr_c(e, n->a, 0))
                return 0;
        } else if (!ls_put(&e->o, "0"))
            return 0;
        return ls_put(&e->o, ";\n");
    }
    if (n->kind == AIXD_ASSIGN) {
        if (!ls_put(&e->o, n->name) || !ls_put(&e->o, " = ") || !ls_eexpr_c(e, n->a, 0))
            return 0;
        return ls_put(&e->o, ";\n");
    }
    if (n->kind == AIXD_STORE) {
        if (!ls_eexpr_c(e, n->a, 0) || !ls_put(&e->o, "[") || !ls_eexpr_c(e, n->b, 0) ||
            !ls_put(&e->o, "] = ") || !ls_eexpr_c(e, (int)n->num, 0))
            return 0;
        return ls_put(&e->o, ";\n");
    }
    if (n->kind == AIXD_RETURN) {
        if (!ls_put(&e->o, "return ") || !ls_eexpr_c(e, n->a, 0))
            return 0;
        return ls_put(&e->o, ";\n");
    }
    if (n->kind == AIXD_IF) {
        if (!ls_put(&e->o, "if ") || !ls_econdition_c(e, n->a) || !ls_put(&e->o, " {\n"))
            return 0;
        if (!ls_estmts_c(e, n->b, ind + 1, depth + 1) || !ls_indent_c(e, ind) || !ls_put(&e->o, "}"))
            return 0;
        if (n->num >= 0) {
            if (!ls_put(&e->o, " else {\n") || !ls_estmts_c(e, (int)n->num, ind + 1, depth + 1) ||
                !ls_indent_c(e, ind) || !ls_put(&e->o, "}"))
                return 0;
        }
        return ls_put(&e->o, "\n");
    }
    if (n->kind == AIXD_WHILE) {
        if (!ls_put(&e->o, "while ") || !ls_econdition_c(e, n->a) || !ls_put(&e->o, " {\n"))
            return 0;
        if (!ls_estmts_c(e, n->b, ind + 1, depth + 1) || !ls_indent_c(e, ind) || !ls_put(&e->o, "}\n"))
            return 0;
        return 1;
    }
    if (n->kind == AIXD_CALL) {
        if (!ls_eexpr_c(e, id, 0))
            return 0;
        return ls_put(&e->o, ";\n");
    }
    return 0;
}

static int ls_emit_c(LsE *e)
{
    u32 i;
    int fn;
    for (i = 0; i < gv3_aixd_fn_count(e->ir); ++i) {
        fn = ls_fn_at(e->ir,i);
        if (fn < 0 || !ls_fn_sig_c(e,fn) || !ls_put(&e->o,";\n"))
            return 0;
    }
    if (!ls_put(&e->o,"\n")) return 0;
    for (i = 0; i < gv3_aixd_fn_count(e->ir); i++) {
        fn = ls_fn_at(e->ir, i);
        if (fn < 0 || !ls_fn_sig_c(e, fn) || !ls_put(&e->o, " {\n"))
            return 0;
        if (!ls_estmts_c(e, e->ir->node[fn].b, 1, 0) || !ls_put(&e->o, "}\n\n"))
            return 0;
    }
    return 1;
}

static int ls_emit_java_cs(LsE *e)
{
    u32 i, nfn = gv3_aixd_fn_count(e->ir);
    int fn, p;
    if (e->lang == GV3_LS_JAVA) {
        if (!ls_put(&e->o, "public class Gv3Synth {\n"))
            return 0;
    } else {
        if (!ls_put(&e->o, "using System;\npublic static class Gv3Synth {\n"))
            return 0;
    }
    for (i = 0; i < nfn; i++) {
        u32 n = 0;
        fn = ls_fn_at(e->ir, i);
        if (fn < 0)
            return 0;
        if (!ls_put(&e->o, "    public static ") || !ls_put(&e->o, ls_jty(e->ir->node[fn].ty)) ||
            !ls_put(&e->o, " ") || !ls_put(&e->o, e->ir->node[fn].name) || !ls_put(&e->o, "("))
            return 0;
        p = e->ir->node[fn].a;
        while (ls_node_ok(e->ir, p) && e->ir->node[p].kind == AIXD_PARAM) {
            if (n && !ls_put(&e->o, ", "))
                return 0;
            if (!ls_put(&e->o, ls_jty(e->ir->node[p].ty)) || !ls_put(&e->o, " ") ||
                !ls_put(&e->o, e->ir->node[p].name))
                return 0;
            n++;
            p = e->ir->node[p].c;
        }
        if (!ls_put(&e->o, ") {\n") || !ls_estmts(e, e->ir->node[fn].b, 2, 0) ||
            !ls_put(&e->o, "    }\n"))
            return 0;
    }
    return ls_put(&e->o, "}\n");
}

static int ls_emit_js_ts(LsE *e)
{
    u32 i, nfn = gv3_aixd_fn_count(e->ir);
    int fn, p;
    for (i = 0; i < nfn; i++) {
        u32 n = 0;
        fn = ls_fn_at(e->ir, i);
        if (fn < 0)
            return 0;
        if (!ls_put(&e->o, "function ") || !ls_put(&e->o, e->ir->node[fn].name) || !ls_put(&e->o, "("))
            return 0;
        p = e->ir->node[fn].a;
        while (ls_node_ok(e->ir, p) && e->ir->node[p].kind == AIXD_PARAM) {
            if (n && !ls_put(&e->o, ", "))
                return 0;
            if (!ls_put(&e->o, e->ir->node[p].name))
                return 0;
            if (e->lang == GV3_LS_TS) {
                if (!ls_put(&e->o, e->ir->node[p].ty == AIXD_TY_ARRAY ? ": number[]" : ": number"))
                    return 0;
            }
            n++;
            p = e->ir->node[p].c;
        }
        if (!ls_put(&e->o, ")"))
            return 0;
        if (e->lang == GV3_LS_TS && !ls_put(&e->o, ": number"))
            return 0;
        if (!ls_put(&e->o, " {\n") || !ls_estmts(e, e->ir->node[fn].b, 1, 0) || !ls_put(&e->o, "}\n"))
            return 0;
    }
    return 1;
}

static int ls_emit_py(LsE *e)
{
    u32 i, nfn = gv3_aixd_fn_count(e->ir);
    int fn, p;
    if (ls_has_kind(e->ir,AIXD_INDEX) &&
        !ls_put(&e->o,
            "def __gv3_index(a, i):\n"
            "    if i < 0 or i >= len(a):\n"
            "        raise IndexError('Genesis array index')\n"
            "    return a[i]\n\n")) return 0;
    for (i = 0; i < nfn; i++) {
        u32 n = 0;
        fn = ls_fn_at(e->ir, i);
        if (fn < 0)
            return 0;
        ls_mark_assign_walk(e, e->ir->node[fn].b);
        if (!ls_put(&e->o, "def ") || !ls_put(&e->o, e->ir->node[fn].name) || !ls_put(&e->o, "("))
            return 0;
        p = e->ir->node[fn].a;
        while (ls_node_ok(e->ir, p) && e->ir->node[p].kind == AIXD_PARAM) {
            if (n && !ls_put(&e->o, ", "))
                return 0;
            if (!ls_put(&e->o, e->ir->node[p].name))
                return 0;
            n++;
            p = e->ir->node[p].c;
        }
        if (!ls_put(&e->o, "):\n") || !ls_estmts(e, e->ir->node[fn].b, 1, 0))
            return 0;
    }
    return 1;
}

static int ls_emit_rust(LsE *e)
{
    u32 i, nfn = gv3_aixd_fn_count(e->ir);
    int fn, p;
    for (i = 0; i < nfn; i++) {
        u32 n = 0;
        fn = ls_fn_at(e->ir, i);
        if (fn < 0)
            return 0;
        e->nassign = 0;
        ls_mark_assign_walk(e, e->ir->node[fn].b);
        if (!ls_put(&e->o, "fn ") || !ls_put(&e->o, e->ir->node[fn].name) || !ls_put(&e->o, "("))
            return 0;
        p = e->ir->node[fn].a;
        while (ls_node_ok(e->ir, p) && e->ir->node[p].kind == AIXD_PARAM) {
            if (n && !ls_put(&e->o, ", "))
                return 0;
            if (!ls_put(&e->o, e->ir->node[p].name) || !ls_put(&e->o, ": ") ||
                !ls_put(&e->o, ls_rsty(e->ir->node[p].ty)))
                return 0;
            n++;
            p = e->ir->node[p].c;
        }
        if (!ls_put(&e->o, ") -> ") || !ls_put(&e->o, ls_rsty(e->ir->node[fn].ty)) ||
            !ls_put(&e->o, " {\n") || !ls_estmts(e, e->ir->node[fn].b, 1, 0) || !ls_put(&e->o, "}\n"))
            return 0;
    }
    return 1;
}

static int ls_emit_hlsl(LsE *e)
{
    u32 i, nfn = gv3_aixd_fn_count(e->ir);
    int fn, p;
    for (i = 0; i < nfn; i++) {
        u32 n = 0;
        fn = ls_fn_at(e->ir, i);
        if (fn < 0)
            return 0;
        if (!ls_put(&e->o, e->ir->node[fn].ty == AIXD_TY_I64 ? "int " : "float ") ||
            !ls_put(&e->o, e->ir->node[fn].name) || !ls_put(&e->o, "("))
            return 0;
        p = e->ir->node[fn].a;
        while (ls_node_ok(e->ir, p) && e->ir->node[p].kind == AIXD_PARAM) {
            if (n && !ls_put(&e->o, ", "))
                return 0;
            if (!ls_put(&e->o, e->ir->node[p].ty == AIXD_TY_I64 ? "int " : "float ") ||
                !ls_put(&e->o, e->ir->node[p].name))
                return 0;
            n++;
            p = e->ir->node[p].c;
        }
        if (!ls_put(&e->o, ") {\n") || !ls_estmts(e, e->ir->node[fn].b, 1, 0) || !ls_put(&e->o, "}\n"))
            return 0;
    }
    return 1;
}

/* MASM emitter */
static int ls_slot_find(LsE *e, const char *name)
{
    u32 i;
    for (i = 0; i < e->nslot; i++) {
        if (ls_eq(e->slot[i], name))
            return (int)i;
    }
    return -1;
}

static int ls_slot_add(LsE *e, const char *name)
{
    if (!ls_idok(name) || ls_slot_find(e, name) >= 0)
        return ls_slot_find(e, name) >= 0;
    if (e->nslot >= LS_SLOT_MAX)
        return 0;
    ls_copy(e->slot[e->nslot], AIXD_WORD, name);
    e->nslot++;
    return 1;
}

static int ls_collect_slots_stmt(LsE *e, int id);

static int ls_collect_slots_expr(LsE *e, int id)
{
    int a;
    if (!ls_node_ok(e->ir, id))
        return 1;
    if (e->ir->node[id].kind == AIXD_VAR)
        return ls_slot_add(e, e->ir->node[id].name);
    if (e->ir->node[id].kind == AIXD_CALL) {
        a = e->ir->node[id].a;
        while (ls_node_ok(e->ir, a)) {
            if (!ls_collect_slots_expr(e, a))
                return 0;
            a = e->ir->node[a].c;
        }
        return 1;
    }
    if (e->ir->node[id].a >= 0 && !ls_collect_slots_expr(e, e->ir->node[id].a))
        return 0;
    if (e->ir->node[id].b >= 0 && e->ir->node[id].kind != AIXD_IF &&
        e->ir->node[id].kind != AIXD_WHILE && !ls_collect_slots_expr(e, e->ir->node[id].b))
        return 0;
    return 1;
}

static int ls_collect_slots_stmt(LsE *e, int id)
{
    while (ls_node_ok(e->ir, id)) {
        const AixdNode *n = &e->ir->node[id];
        if (n->kind == AIXD_SEQ) {
            if (!ls_collect_slots_stmt(e, n->a) || !ls_collect_slots_stmt(e, n->b))
                return 0;
            return 1;
        }
        if ((n->kind == AIXD_DECL || n->kind == AIXD_ASSIGN) && !ls_slot_add(e, n->name))
            return 0;
        if (n->a >= 0 && n->kind != AIXD_DECL && n->kind != AIXD_ASSIGN && n->kind != AIXD_RETURN &&
            n->kind != AIXD_IF && n->kind != AIXD_WHILE) {
            if (!ls_collect_slots_expr(e, id))
                return 0;
        }
        if (n->kind == AIXD_DECL || n->kind == AIXD_ASSIGN || n->kind == AIXD_RETURN) {
            if (n->a >= 0 && !ls_collect_slots_expr(e, n->a))
                return 0;
        }
        if (n->kind == AIXD_IF) {
            if (!ls_collect_slots_expr(e, n->a) || !ls_collect_slots_stmt(e, n->b))
                return 0;
            if (n->num >= 0 && !ls_collect_slots_stmt(e, (int)n->num))
                return 0;
        }
        if (n->kind == AIXD_WHILE) {
            if (!ls_collect_slots_expr(e, n->a) || !ls_collect_slots_stmt(e, n->b))
                return 0;
        }
        id = n->c;
    }
    return 1;
}

static const char *ls_m_rname(u32 r)
{
    static const char *const n[] = { "rax", "rcx", "rdx", "r8", "r9", "r10", "r11" };
    return r < 7 ? n[r] : "rax";
}

static int ls_m_load_slot(LsE *e, int slot)
{
    if (slot < 0 || (u32)slot >= e->nslot)
        return 0;
    if (!ls_put(&e->o, "    mov rax, ") || !ls_put(&e->o, ls_m_rname(e->slot_reg[slot])) ||
        !ls_put(&e->o, "\r\n"))
        return 0;
    return 1;
}

static int ls_m_store_slot(LsE *e, int slot)
{
    if (slot < 0 || (u32)slot >= e->nslot)
        return 0;
    if (!ls_put(&e->o, "    mov ") || !ls_put(&e->o, ls_m_rname(e->slot_reg[slot])) ||
        !ls_put(&e->o, ", rax\r\n"))
        return 0;
    return 1;
}

static int ls_m_expr(LsE *e, int id, u32 depth);

static int ls_m_expr(LsE *e, int id, u32 depth)
{
    const AixdNode *n;
    int slot;
    if (!ls_node_ok(e->ir, id) || depth > LS_DEPTH)
        return 0;
    n = &e->ir->node[id];
    if (n->kind == AIXD_CONST) {
        if (!ls_put(&e->o, "    mov rax, ") || !ls_i64(&e->o, n->num) || !ls_put(&e->o, "\r\n"))
            return 0;
        return 1;
    }
    if (n->kind == AIXD_VAR) {
        slot = ls_slot_find(e, n->name);
        return ls_m_load_slot(e, slot);
    }
    if (n->kind == AIXD_UNARY) {
        if (!ls_m_expr(e, n->a, depth + 1))
            return 0;
        if (n->op == AIXD_OP_NEG)
            return ls_put(&e->o, "    neg rax\r\n");
        if (n->op == AIXD_OP_NOT) {
            if (e->lab + 2 >= LS_LAB_MAX)
                return 0;
            if (!ls_put(&e->o, "    test rax, rax\r\n    jz L") || !ls_u32(&e->o, e->lab) ||
                !ls_put(&e->o, "\r\n    mov rax, 0\r\n    jmp L") || !ls_u32(&e->o, e->lab + 1) ||
                !ls_put(&e->o, "\r\nL") || !ls_u32(&e->o, e->lab) ||
                !ls_put(&e->o, ":\r\n    mov rax, 1\r\nL") || !ls_u32(&e->o, e->lab + 1) ||
                !ls_put(&e->o, ":\r\n"))
                return 0;
            e->lab += 2;
            return 1;
        }
        return 0;
    }
    if (n->kind == AIXD_BINARY) {
        if (!ls_m_expr(e, n->b, depth + 1) || !ls_put(&e->o, "    push rax\r\n") ||
            !ls_m_expr(e, n->a, depth + 1) || !ls_put(&e->o, "    pop rcx\r\n"))
            return 0;
        if (n->op == AIXD_OP_ADD)
            return ls_put(&e->o, "    add rax, rcx\r\n");
        if (n->op == AIXD_OP_SUB)
            return ls_put(&e->o, "    sub rax, rcx\r\n");
        if (n->op == AIXD_OP_MUL)
            return ls_put(&e->o, "    imul rax, rcx\r\n");
        if (n->op == AIXD_OP_DIV || n->op == AIXD_OP_MOD) {
            if (!ls_put(&e->o, "    cqo\r\n    idiv rcx\r\n"))
                return 0;
            if (n->op == AIXD_OP_MOD)
                return ls_put(&e->o, "    mov rax, rdx\r\n");
            return 1;
        }
        if (n->op == AIXD_OP_AND) {
            if (e->lab + 2 >= LS_LAB_MAX)
                return 0;
            if (!ls_put(&e->o, "    test rax, rax\r\n    jz L") || !ls_u32(&e->o, e->lab) ||
                !ls_put(&e->o, "\r\n    test rcx, rcx\r\n    jz L") || !ls_u32(&e->o, e->lab) ||
                !ls_put(&e->o, "\r\n    mov rax, 1\r\n    jmp L") || !ls_u32(&e->o, e->lab + 1) ||
                !ls_put(&e->o, "\r\nL") || !ls_u32(&e->o, e->lab) ||
                !ls_put(&e->o, ":\r\n    mov rax, 0\r\nL") || !ls_u32(&e->o, e->lab + 1) ||
                !ls_put(&e->o, ":\r\n"))
                return 0;
            e->lab += 2;
            return 1;
        }
        if (n->op == AIXD_OP_OR) {
            if (e->lab + 2 >= LS_LAB_MAX)
                return 0;
            if (!ls_put(&e->o, "    test rax, rax\r\n    jnz L") || !ls_u32(&e->o, e->lab) ||
                !ls_put(&e->o, "\r\n    test rcx, rcx\r\n    jnz L") || !ls_u32(&e->o, e->lab) ||
                !ls_put(&e->o, "\r\n    mov rax, 0\r\n    jmp L") || !ls_u32(&e->o, e->lab + 1) ||
                !ls_put(&e->o, "\r\nL") || !ls_u32(&e->o, e->lab) ||
                !ls_put(&e->o, ":\r\n    mov rax, 1\r\nL") || !ls_u32(&e->o, e->lab + 1) ||
                !ls_put(&e->o, ":\r\n"))
                return 0;
            e->lab += 2;
            return 1;
        }
        if (e->lab + 2 >= LS_LAB_MAX)
            return 0;
        if (!ls_put(&e->o, "    cmp rax, rcx\r\n"))
            return 0;
        if (n->op == AIXD_OP_EQ) {
            if (!ls_put(&e->o, "    je L"))
                return 0;
        } else if (n->op == AIXD_OP_NE) {
            if (!ls_put(&e->o, "    jne L"))
                return 0;
        } else if (n->op == AIXD_OP_LT) {
            if (!ls_put(&e->o, "    jl L"))
                return 0;
        } else if (n->op == AIXD_OP_LE) {
            if (!ls_put(&e->o, "    jle L"))
                return 0;
        } else if (n->op == AIXD_OP_GT) {
            if (!ls_put(&e->o, "    jg L"))
                return 0;
        } else if (n->op == AIXD_OP_GE) {
            if (!ls_put(&e->o, "    jge L"))
                return 0;
        } else
            return 0;
        if (!ls_u32(&e->o, e->lab) || !ls_put(&e->o, "\r\n    mov rax, 0\r\n    jmp L") ||
            !ls_u32(&e->o, e->lab + 1) || !ls_put(&e->o, "\r\nL") || !ls_u32(&e->o, e->lab) ||
            !ls_put(&e->o, ":\r\n    mov rax, 1\r\nL") || !ls_u32(&e->o, e->lab + 1) ||
            !ls_put(&e->o, ":\r\n"))
            return 0;
        e->lab += 2;
        return 1;
    }
    if (n->kind == AIXD_CALL) {
        int args[4];
        int a = n->a, narg = 0, i;
        while (ls_node_ok(e->ir, a) && narg < 4) {
            args[narg++] = a;
            a = e->ir->node[a].c;
        }
        for (i = 0; i < narg; i++) {
            if (!ls_m_expr(e, args[i], depth + 1) || !ls_put(&e->o, "    push rax\r\n"))
                return 0;
        }
        i = narg;
        while (i) {
            i--;
            if (i == 0 && !ls_put(&e->o, "    pop rcx\r\n"))
                return 0;
            if (i == 1 && !ls_put(&e->o, "    pop rdx\r\n"))
                return 0;
            if (i == 2 && !ls_put(&e->o, "    pop r8\r\n"))
                return 0;
            if (i == 3 && !ls_put(&e->o, "    pop r9\r\n"))
                return 0;
        }
        if ((narg & 1) && !ls_put(&e->o, "    sub rsp, 8\r\n"))
            return 0;
        if (!ls_put(&e->o, "    call ") || !ls_put(&e->o, n->name) || !ls_put(&e->o, "\r\n"))
            return 0;
        if ((narg & 1) && !ls_put(&e->o, "    add rsp, 8\r\n"))
            return 0;
        return 1;
    }
    return 0;
}

static int ls_m_epilog(LsE *e)
{
    (void)e;
    return ls_put(&e->o, "    ret\r\n");
}

static int ls_m_stmt(LsE *e, int id, u32 depth);

static int ls_m_stmts(LsE *e, int id, u32 depth)
{
    if (!ls_node_ok(e->ir, id))
        return 1;
    if (e->ir->node[id].kind == AIXD_SEQ) {
        if (!ls_m_stmts(e, e->ir->node[id].a, depth + 1))
            return 0;
        return ls_m_stmts(e, e->ir->node[id].b, depth + 1);
    }
    while (ls_node_ok(e->ir, id)) {
        if (!ls_m_stmt(e, id, depth))
            return 0;
        id = e->ir->node[id].c;
    }
    return 1;
}

static int ls_m_stmt(LsE *e, int id, u32 depth)
{
    const AixdNode *n;
    u32 lelse, lend, ltop;
    int slot;
    if (!ls_node_ok(e->ir, id) || depth > LS_DEPTH)
        return 0;
    n = &e->ir->node[id];
    if (n->kind == AIXD_SEQ)
        return ls_m_stmts(e, id, depth);
    if (n->kind == AIXD_DECL || n->kind == AIXD_ASSIGN) {
        slot = ls_slot_find(e, n->name);
        if (n->a >= 0) {
            if (!ls_m_expr(e, n->a, 0))
                return 0;
        } else if (!ls_put(&e->o, "    xor rax, rax\r\n"))
            return 0;
        return ls_m_store_slot(e, slot);
    }
    if (n->kind == AIXD_RETURN) {
        if (!ls_m_expr(e, n->a, 0))
            return 0;
        return ls_m_epilog(e);
    }
    if (n->kind == AIXD_IF) {
        if (e->lab + 2 >= LS_LAB_MAX)
            return 0;
        lelse = e->lab++;
        lend = e->lab++;
        if (!ls_m_expr(e, n->a, 0) || !ls_put(&e->o, "    test rax, rax\r\n    jz L") ||
            !ls_u32(&e->o, lelse) || !ls_put(&e->o, "\r\n"))
            return 0;
        if (!ls_m_stmts(e, n->b, depth + 1))
            return 0;
        if (!ls_put(&e->o, "    jmp L") || !ls_u32(&e->o, lend) || !ls_put(&e->o, "\r\nL") ||
            !ls_u32(&e->o, lelse) || !ls_put(&e->o, ":\r\n"))
            return 0;
        if (n->num >= 0 && !ls_m_stmts(e, (int)n->num, depth + 1))
            return 0;
        if (!ls_put(&e->o, "L") || !ls_u32(&e->o, lend) || !ls_put(&e->o, ":\r\n"))
            return 0;
        return 1;
    }
    if (n->kind == AIXD_WHILE) {
        if (e->lab + 2 >= LS_LAB_MAX)
            return 0;
        ltop = e->lab++;
        lend = e->lab++;
        if (!ls_put(&e->o, "L") || !ls_u32(&e->o, ltop) || !ls_put(&e->o, ":\r\n"))
            return 0;
        if (!ls_m_expr(e, n->a, 0) || !ls_put(&e->o, "    test rax, rax\r\n    jz L") ||
            !ls_u32(&e->o, lend) || !ls_put(&e->o, "\r\n"))
            return 0;
        if (!ls_m_stmts(e, n->b, depth + 1))
            return 0;
        if (!ls_put(&e->o, "    jmp L") || !ls_u32(&e->o, ltop) || !ls_put(&e->o, "\r\nL") ||
            !ls_u32(&e->o, lend) || !ls_put(&e->o, ":\r\n"))
            return 0;
        return 1;
    }
    if (n->kind == AIXD_CALL)
        return ls_m_expr(e, id, 0);
    return 0;
}

static int ls_masm_reserved(const char *s)
{
    static const char *const r[] = {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "eax", "ebx", "ecx", "edx",
        "r8",  "r9",  "r10", "r11", "proc", "endp", "end", "code", "public", 0};
    u32 i;
    if (!s)
        return 1;
    for (i = 0; r[i]; i++) {
        if (ls_ieq(s, r[i]))
            return 1;
    }
    return 0;
}

static int ls_emit_masm_fn(LsE *e, int fn)
{
    int p;
    u32 i, np = 0;
    e->nslot = 0;
    e->nparam = 0;
    p = e->ir->node[fn].a;
    while (ls_node_ok(e->ir, p) && e->ir->node[p].kind == AIXD_PARAM) {
        if (e->ir->node[p].ty == AIXD_TY_ARRAY || ls_masm_reserved(e->ir->node[p].name))
            return 0;
        if (!ls_slot_add(e, e->ir->node[p].name))
            return 0;
        np++;
        p = e->ir->node[p].c;
    }
    e->nparam = np;
    if (np > 4 || ls_masm_reserved(e->ir->node[fn].name))
        return 0;
    if (!ls_collect_slots_stmt(e, e->ir->node[fn].b))
        return 0;
    {
        u32 used[7];
        u32 next;
        ls_zero(used, (u32)sizeof used);
        used[0] = 1;
        used[1] = 1;
        used[2] = 1;
        for (i = 0; i < np; i++) {
            if (np <= 2)
                e->slot_reg[i] = 5 + i;
            else if (i < 2)
                e->slot_reg[i] = 5 + i;
            else
                e->slot_reg[i] = i + 1;
            used[e->slot_reg[i]] = 1;
        }
        next = 3;
        for (i = np; i < e->nslot; i++) {
            while (next < 7 && used[next])
                next++;
            if (next >= 7)
                return 0;
            e->slot_reg[i] = next;
            used[next] = 1;
            next++;
        }
    }
    if (!ls_put(&e->o, "PUBLIC ") || !ls_put(&e->o, e->ir->node[fn].name) || !ls_put(&e->o, "\r\n") ||
        !ls_put(&e->o, e->ir->node[fn].name) || !ls_put(&e->o, " PROC\r\n"))
        return 0;
    if (np >= 1 && np <= 2) {
        if (!ls_put(&e->o, "    mov r10, rcx\r\n"))
            return 0;
    } else if (np >= 3) {
        if (!ls_put(&e->o, "    mov r10, rcx\r\n"))
            return 0;
    }
    if (np >= 2 && !ls_put(&e->o, "    mov r11, rdx\r\n"))
        return 0;
    if (!ls_m_stmts(e, e->ir->node[fn].b, 0))
        return 0;
    if (!ls_m_epilog(e))
        return 0;
    if (!ls_put(&e->o, e->ir->node[fn].name) || !ls_put(&e->o, " ENDP\r\n"))
        return 0;
    return 1;
}

static int ls_emit_masm(LsE *e)
{
    u32 i, nfn = gv3_aixd_fn_count(e->ir);
    int fn;
    e->lab = 0;
    if (!ls_put(&e->o, "; generated from AixdIr semantic spec\r\noption casemap:none\r\n.code\r\n"))
        return 0;
    for (i = 0; i < nfn; i++) {
        fn = ls_fn_at(e->ir, i);
        if (fn < 0 || !ls_emit_masm_fn(e, fn))
            return 0;
    }
    return ls_put(&e->o, "END\r\n");
}

static int ls_python_name_ok(const char *name) {
    static const char *const keywords[] = {
        "False","None","True","and","as","assert","async","await","break","class",
        "continue","def","del","elif","else","except","finally","for","from",
        "global","if","import","in","is","lambda","nonlocal","not","or",
        "pass","raise","return","try","while","with","yield"
    };
    for (u32 i=0; i<sizeof keywords/sizeof keywords[0]; ++i)
        if (ls_eq(name,keywords[i])) return 0;
    return 1;
}

static int ls_subset_ok(const AixdIr *ir, u32 lang)
{
    if (ls_has_ty(ir, AIXD_TY_OBJECT) || ls_has_kind(ir, AIXD_OBJECT) || ls_has_kind(ir, AIXD_ALLOC))
        return 0;
    if (lang == GV3_LS_HLSL) {
        if (ls_has_kind(ir, AIXD_IF) || ls_has_kind(ir, AIXD_WHILE) || ls_has_array(ir))
            return 0;
        return 1;
    }
    if (ls_has_ty(ir, AIXD_TY_F64) && lang != GV3_LS_HLSL)
        return 0;
    if (lang == GV3_LS_CPP && (ls_has_kind(ir, AIXD_WHILE) || ls_has_array(ir)))
        return 0;
    if (lang == GV3_LS_MASM && ls_has_array(ir))
        return 0;
    /* Read-only sequence indexing and length already have real Python
       emitters. Keep writes out of this subset: evaluators copy array input. */
    if (lang == GV3_LS_PY) {
        u32 i;
        int indexed=ls_has_kind(ir,AIXD_INDEX);
        int loop=ls_has_kind(ir,AIXD_WHILE);
        int length=ls_has_kind(ir,AIXD_LEN);
        if (ls_has_array(ir) && ls_has_kind(ir, AIXD_STORE)) return 0;
        for (i = 0; i < ir->count; ++i) {
            const char *name = ir->node[i].name;
            if (!ls_python_name_ok(name)) return 0;
            if ((indexed && (ls_eq(name,"__gv3_index") || ls_eq(name,"IndexError"))) ||
                (loop && ls_eq(name,"RuntimeError")) ||
                ((indexed || length) && ls_eq(name,"len"))) return 0;
            if (loop && ls_len(name) >= 12 && name[0]=='_' && name[1]=='_' &&
                name[2]=='g' && name[3]=='v' && name[4]=='3' &&
                name[5]=='_' && name[6]=='s' && name[7]=='t' &&
                name[8]=='e' && name[9]=='p' && name[10]=='s' && name[11]=='_') return 0;
        }
    }
    /* The JS/TS integer division lowering uses Math.trunc. Only reserve
       this name when the actual IR contains division. */
    if (lang == GV3_LS_JS || lang == GV3_LS_TS) {
        u32 i;
        int div=0;
        for (i = 0; i < ir->count; ++i)
            if (ir->node[i].kind == AIXD_BINARY && ir->node[i].op == AIXD_OP_DIV) div=1;
        if (div)
            for (i = 0; i < ir->count; ++i)
                if (ls_eq(ir->node[i].name,"Math")) return 0;
    }
    if ((lang == GV3_LS_C || lang == GV3_LS_CPP) && ls_has_ty(ir, AIXD_TY_F64))
        return 0;
    return 1;
}

int gv3_lang_synth_id(const char *name, u32 *lang)
{
    if (!name || !lang)
        return SEM_INVALID;
    if (ls_ieq(name, "c")) {
        *lang = GV3_LS_C;
        return SEM_OK;
    }
    if (ls_ieq(name, "cpp") || ls_ieq(name, "c++") || ls_ieq(name, "cxx")) {
        *lang = GV3_LS_CPP;
        return SEM_OK;
    }
    if (ls_ieq(name, "cs") || ls_ieq(name, "csharp") || ls_ieq(name, "c#")) {
        *lang = GV3_LS_CS;
        return SEM_OK;
    }
    if (ls_ieq(name, "java")) {
        *lang = GV3_LS_JAVA;
        return SEM_OK;
    }
    if (ls_ieq(name, "js") || ls_ieq(name, "javascript")) {
        *lang = GV3_LS_JS;
        return SEM_OK;
    }
    if (ls_ieq(name, "ts") || ls_ieq(name, "typescript")) {
        *lang = GV3_LS_TS;
        return SEM_OK;
    }
    if (ls_ieq(name, "py") || ls_ieq(name, "python")) {
        *lang = GV3_LS_PY;
        return SEM_OK;
    }
    if (ls_ieq(name, "rust") || ls_ieq(name, "rs")) {
        *lang = GV3_LS_RUST;
        return SEM_OK;
    }
    if (ls_ieq(name, "masm") || ls_ieq(name, "asm") || ls_ieq(name, "ml64")) {
        *lang = GV3_LS_MASM;
        return SEM_OK;
    }
    if (ls_ieq(name, "hlsl")) {
        *lang = GV3_LS_HLSL;
        return SEM_OK;
    }
    return SEM_UNKNOWN;
}

const char *gv3_lang_synth_name(u32 lang)
{
    if (lang == GV3_LS_C)
        return "c";
    if (lang == GV3_LS_CPP)
        return "cpp";
    if (lang == GV3_LS_CS)
        return "csharp";
    if (lang == GV3_LS_JAVA)
        return "java";
    if (lang == GV3_LS_JS)
        return "javascript";
    if (lang == GV3_LS_TS)
        return "typescript";
    if (lang == GV3_LS_PY)
        return "python";
    if (lang == GV3_LS_RUST)
        return "rust";
    if (lang == GV3_LS_MASM)
        return "masm";
    if (lang == GV3_LS_HLSL)
        return "hlsl";
    return "";
}

int gv3_lang_synth_emit(const AixdIr *ir, u32 lang, char *out, u32 cap)
{
    LsE e;
    int rc, ok = 0;
    ls_empty(out, cap);
    if (!ir || !out || cap < 8)
        return SEM_INVALID;
    if (lang < GV3_LS_C || lang > GV3_LS_HLSL)
        return SEM_UNKNOWN;
    rc = gv3_aixd_validate(ir);
    if (rc != SEM_OK)
        return rc;
    rc = gv3_aixd_typecheck(ir);
    if (rc != SEM_OK)
        return rc;
    if (!ls_subset_ok(ir, lang))
        return SEM_UNKNOWN;
    ls_zero(&e, (u32)sizeof e);
    e.ir = ir;
    e.lang = lang;
    e.o.out = out;
    e.o.cap = cap;
    if (lang == GV3_LS_C || lang == GV3_LS_CPP)
        ok = ls_emit_c(&e);
    else if (lang == GV3_LS_CS || lang == GV3_LS_JAVA)
        ok = ls_emit_java_cs(&e);
    else if (lang == GV3_LS_JS || lang == GV3_LS_TS)
        ok = ls_emit_js_ts(&e);
    else if (lang == GV3_LS_PY)
        ok = ls_emit_py(&e);
    else if (lang == GV3_LS_RUST)
        ok = ls_emit_rust(&e);
    else if (lang == GV3_LS_HLSL)
        ok = ls_emit_hlsl(&e);
    else if (lang == GV3_LS_MASM)
        ok = ls_emit_masm(&e);
    if (!ok || e.o.over) {
        ls_empty(out, cap);
        return e.o.over ? SEM_CAPACITY : SEM_UNKNOWN;
    }
    return SEM_OK;
}

int gv3_lang_synth(const char *spec, const char *lang, char *out, u32 cap)
{
    AixdIr ir;
    u32 id = 0;
    int rc;
    ls_empty(out, cap);
    rc = gv3_lang_synth_id(lang, &id);
    if (rc != SEM_OK)
        return rc;
    rc = gv3_lang_synth_parse(spec, &ir);
    if (rc != SEM_OK)
        return rc;
    return gv3_lang_synth_emit(&ir, id, out, cap);
}

int gv3_lang_synth_lang(const char *spec, u32 lang, char *out, u32 cap)
{
    AixdIr ir;
    int rc;
    ls_empty(out, cap);
    rc = gv3_lang_synth_parse(spec, &ir);
    if (rc != SEM_OK)
        return rc;
    return gv3_lang_synth_emit(&ir, lang, out, cap);
}

int gv3_lang_synth_eval(const AixdIr *ir, u32 fn, const i64 *args, u32 nargs, i64 *out)
{
    return gv3_aixd_eval_i64(ir, fn, args, nargs, out);
}

int gv3_lang_synth_eval_arr(const AixdIr *ir, u32 fn, const i64 *vals, u32 n, i64 *out)
{
    return gv3_aixd_eval_array(ir,fn,vals,n,out);
}

int gv3_lang_synth_eval_f64(const AixdIr *ir, u32 fn, const u64 *argbits, u32 nargs, u64 *outbits)
{
    AixdVal av[AIXD_PARAM_MAX], ov;
    u32 i;
    int rc;
    if (!outbits)
        return SEM_INVALID;
    if (nargs > AIXD_PARAM_MAX)
        return SEM_CAPACITY;
    if (nargs && !argbits)
        return SEM_INVALID;
    for (i = 0; i < nargs; i++) {
        ls_zero(&av[i], (u32)sizeof av[i]);
        av[i].ty = AIXD_TY_F64;
        av[i].fbits = argbits[i];
    }
    rc = gv3_aixd_eval(ir, fn, av, nargs, &ov);
    if (rc != SEM_OK)
        return rc;
    if (ov.ty == AIXD_TY_F64)
        *outbits = ov.fbits;
    else
        *outbits = ls_bits_of((double)ov.i);
    return SEM_OK;
}

u32 gv3_lang_synth_nfn(const AixdIr *ir)
{
    return gv3_aixd_fn_count(ir);
}

int gv3_lang_synth_fn_name(const AixdIr *ir, u32 index, char *name, u32 cap)
{
    return gv3_aixd_fn_name(ir, index, name, cap);
}

int gv3_lang_synth_fn_nparam(const AixdIr *ir, u32 index, u32 *nparam)
{
    int fn;
    if (!nparam)
        return SEM_INVALID;
    fn = ls_fn_at(ir, index);
    if (fn < 0)
        return SEM_UNKNOWN;
    *nparam = ls_nparam(ir, fn);
    return SEM_OK;
}

int gv3_lang_synth_subset(u32 lang, char *out, u32 cap)
{
    const char *s = "unknown";
    u32 i = 0;
    ls_empty(out, cap);
    if (!out || cap < 8)
        return SEM_INVALID;
    if (lang == GV3_LS_C)
        s = "c:i64,if,while,array-ptr";
    else if (lang == GV3_LS_CPP)
        s = "cpp:i64,if,no-while,no-array";
    else if (lang == GV3_LS_CS)
        s = "csharp:long,if,while,array";
    else if (lang == GV3_LS_JAVA)
        s = "java:long,if,while,array";
    else if (lang == GV3_LS_JS)
        s = "javascript:number,if,while,array";
    else if (lang == GV3_LS_TS)
        s = "typescript:number,if,while,array";
    else if (lang == GV3_LS_PY)
        s = "python:int,if,while,read-only-array";
    else if (lang == GV3_LS_RUST)
        s = "rust:i64,if,while,slice";
    else if (lang == GV3_LS_MASM)
        s = "masm:x64-i64,if,while,no-array";
    else if (lang == GV3_LS_HLSL)
        s = "hlsl:float,arith,no-if,no-loop";
    else
        return SEM_UNKNOWN;
    while (s[i] && i + 1 < cap) {
        out[i] = s[i];
        i++;
    }
    out[i] = 0;
    return SEM_OK;
}
