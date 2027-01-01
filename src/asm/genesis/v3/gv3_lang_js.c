/* Bounded JavaScript frontend and emitter. Kernel32 only, no CRT.
   Parses a real integer/number function subset into a module IR and
   emits JavaScript from that IR. Unsupported syntax fails closed.
   Expected answers are not stored in this module. */
#include "gv3_lang_js.h"

typedef struct {
    const char *s;
    js_u32 i;
    Gv3JsFn *fn;
    int err;
    js_u32 depth;
} JsP;

typedef struct {
    js_i64 v[64];
    js_u32 n;
    js_u32 is_arr;
} JsVal;

typedef struct {
    const Gv3JsMod *mod;
    const Gv3JsFn *fn;
    char name[16][GV3_JS_NAME];
    JsVal val[16];
    js_u32 nslot;
    js_u32 steps;
    int err;
    int returned;
    js_i64 ret;
} JsEv;

static void js_zero(void *d, js_u32 n)
{
    js_u8 *p = (js_u8 *)d;
    while (n--)
        *p++ = 0;
}

static js_u32 js_len(const char *s)
{
    js_u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static int js_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static char js_low(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int js_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && js_low(*a) == js_low(*b)) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static void js_copy(char *d, js_u32 cap, const char *s)
{
    js_u32 i = 0;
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

static int js_id0(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
}

static int js_id(char c)
{
    return js_id0(c) || (c >= '0' && c <= '9');
}

static int js_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

static int js_digit(char c)
{
    return c >= '0' && c <= '9';
}

static int js_reserved(const char *s)
{
    static const char *const r[] = {
        "break", "case", "catch", "class", "const", "continue", "debugger", "default",
        "delete", "do", "else", "enum", "export", "extends", "false", "finally", "for",
        "function", "if", "implements", "import", "in", "instanceof", "interface", "let",
        "new", "null", "package", "private", "protected", "public", "return", "static",
        "super", "switch", "this", "throw", "true", "try", "typeof", "var", "void",
        "while", "with", "yield", "await", "async", "of", "undefined", "NaN", "Infinity",
        "eval", "arguments", 0
    };
    js_u32 i;
    if (!s)
        return 1;
    for (i = 0; r[i]; i++) {
        if (js_eq(s, r[i]))
            return 1;
    }
    return 0;
}

static int js_idok(const char *s)
{
    js_u32 i;
    if (!s || !s[0] || !js_id0(s[0]) || js_reserved(s))
        return 0;
    for (i = 1; s[i]; i++) {
        if (i + 1 >= GV3_JS_NAME)
            return 0;
        if (!js_id(s[i]))
            return 0;
    }
    return i < GV3_JS_NAME;
}

static int js_fail(JsP *p, int code)
{
    if (p && !p->err)
        p->err = code;
    return -1;
}

static void js_skip(JsP *p)
{
    for (;;) {
        while (js_space(p->s[p->i]))
            p->i++;
        if (p->s[p->i] == '/' && p->s[p->i + 1] == '/') {
            p->i += 2;
            while (p->s[p->i] && p->s[p->i] != '\n')
                p->i++;
            continue;
        }
        if (p->s[p->i] == '/' && p->s[p->i + 1] == '*') {
            p->i += 2;
            while (p->s[p->i] && !(p->s[p->i] == '*' && p->s[p->i + 1] == '/'))
                p->i++;
            if (p->s[p->i])
                p->i += 2;
            else
                js_fail(p, GV3_JS_INVALID);
            continue;
        }
        break;
    }
}

static int js_kw_at(const JsP *p, const char *kw)
{
    js_u32 n = 0;
    while (kw[n]) {
        if (p->s[p->i + n] != kw[n])
            return 0;
        n++;
    }
    return !js_id(p->s[p->i + n]);
}

static int js_eat_kw(JsP *p, const char *kw)
{
    js_skip(p);
    if (!js_kw_at(p, kw))
        return 0;
    while (*kw) {
        p->i++;
        kw++;
    }
    return 1;
}

static int js_eat(JsP *p, char c)
{
    js_skip(p);
    if (p->s[p->i] != c)
        return 0;
    p->i++;
    return 1;
}

static int js_peek(JsP *p, char c)
{
    js_skip(p);
    return p->s[p->i] == c;
}

static int js_read_ident(JsP *p, char *out)
{
    js_u32 n = 0;
    js_skip(p);
    if (!js_id0(p->s[p->i]))
        return 0;
    while (js_id(p->s[p->i])) {
        if (n + 1 >= GV3_JS_NAME)
            return 0;
        out[n++] = p->s[p->i++];
    }
    out[n] = 0;
    return 1;
}

static int js_fn_ok(const Gv3JsFn *f, int id)
{
    return f && id >= 0 && (js_u32)id < f->count && f->count <= GV3_JS_NODE_MAX;
}

static int js_add(JsP *p, js_u32 kind, js_u32 op, js_i64 num, int a, int b, int c,
                  const char *name, js_u32 ty)
{
    Gv3JsFn *f;
    js_u32 i;
    if (!p || !p->fn)
        return js_fail(p, GV3_JS_INVALID);
    f = p->fn;
    if (f->count >= GV3_JS_NODE_MAX)
        return js_fail(p, GV3_JS_CAPACITY);
    i = f->count++;
    js_zero(&f->node[i], (js_u32)sizeof(f->node[i]));
    f->node[i].kind = kind;
    f->node[i].op = op;
    f->node[i].ty = ty;
    f->node[i].num = num;
    f->node[i].a = a;
    f->node[i].b = b;
    f->node[i].c = c;
    if (name)
        js_copy(f->node[i].name, GV3_JS_NAME, name);
    return (int)i;
}

static int js_find_param(const Gv3JsFn *f, const char *name)
{
    js_u32 i;
    if (!f || !name)
        return -1;
    for (i = 0; i < f->nparam; i++) {
        if (js_eq(f->pname[i], name))
            return (int)i;
    }
    return -1;
}

static int js_declared(const Gv3JsFn *f, const char *name)
{
    js_u32 i;
    if (js_find_param(f, name) >= 0)
        return 1;
    for (i = 0; i < f->count; i++) {
        if (f->node[i].kind == GV3_JS_DECL && js_eq(f->node[i].name, name))
            return 1;
    }
    return 0;
}

static void js_mark_arr(Gv3JsFn *f, const char *name)
{
    int pi = js_find_param(f, name);
    if (pi >= 0)
        f->ptype[pi] = GV3_JS_TY_ARR;
}

static int js_parse_expr(JsP *p);
static int js_parse_stmt(JsP *p);
static int js_parse_block(JsP *p);

static int js_parse_number(JsP *p)
{
    char lex[GV3_JS_NAME];
    js_u32 n = 0;
    js_i64 v = 0;
    int frac = 0;
    js_skip(p);
    if (!js_digit(p->s[p->i]) && !(p->s[p->i] == '.' && js_digit(p->s[p->i + 1])))
        return js_fail(p, GV3_JS_INVALID);
    if (p->s[p->i] == '0' && js_digit(p->s[p->i + 1]))
        return js_fail(p, GV3_JS_UNSUPPORTED);
    while (js_digit(p->s[p->i]) || p->s[p->i] == '.') {
        if (n + 1 >= GV3_JS_NAME)
            return js_fail(p, GV3_JS_CAPACITY);
        if (p->s[p->i] == '.') {
            if (frac)
                return js_fail(p, GV3_JS_INVALID);
            frac = 1;
        } else if (!frac) {
            if (v > (9223372036854775807LL - (p->s[p->i] - '0')) / 10)
                return js_fail(p, GV3_JS_CAPACITY);
            v = v * 10 + (p->s[p->i] - '0');
        }
        lex[n++] = p->s[p->i++];
    }
    lex[n] = 0;
    if (p->s[p->i] == 'e' || p->s[p->i] == 'E' || p->s[p->i] == 'x' || p->s[p->i] == 'X' ||
        p->s[p->i] == 'n' || p->s[p->i] == 'b' || p->s[p->i] == 'o')
        return js_fail(p, GV3_JS_UNSUPPORTED);
    if (frac) {
        if (n < 2 || lex[n - 1] == '.')
            return js_fail(p, GV3_JS_INVALID);
        return js_add(p, GV3_JS_NUM, 1, 0, -1, -1, -1, lex, GV3_JS_TY_NUM);
    }
    return js_add(p, GV3_JS_NUM, 0, v, -1, -1, -1, 0, GV3_JS_TY_NUM);
}

static int js_parse_primary(JsP *p)
{
    char id[GV3_JS_NAME];
    int node, arg, last, idx;
    js_skip(p);
    if (p->depth >= GV3_JS_DEPTH)
        return js_fail(p, GV3_JS_CAPACITY);
    p->depth++;
    if (js_digit(p->s[p->i]) || (p->s[p->i] == '.' && js_digit(p->s[p->i + 1]))) {
        node = js_parse_number(p);
        p->depth--;
        return node;
    }
    if (js_eat(p, '(')) {
        node = js_parse_expr(p);
        if (node < 0 || !js_eat(p, ')')) {
            p->depth--;
            return js_fail(p, p->err ? p->err : GV3_JS_INVALID);
        }
        p->depth--;
        return node;
    }
    if (!js_read_ident(p, id)) {
        p->depth--;
        if (p->s[p->i] == '\'' || p->s[p->i] == '"' || p->s[p->i] == '`' || p->s[p->i] == '{' ||
            p->s[p->i] == '[')
            return js_fail(p, GV3_JS_UNSUPPORTED);
        return js_fail(p, GV3_JS_INVALID);
    }
    if (js_reserved(id) && !js_eq(id, "true") && !js_eq(id, "false")) {
        p->depth--;
        return js_fail(p, GV3_JS_UNSUPPORTED);
    }
    if (js_eq(id, "true")) {
        p->depth--;
        return js_add(p, GV3_JS_NUM, 0, 1, -1, -1, -1, 0, GV3_JS_TY_NUM);
    }
    if (js_eq(id, "false")) {
        p->depth--;
        return js_add(p, GV3_JS_NUM, 0, 0, -1, -1, -1, 0, GV3_JS_TY_NUM);
    }
    if (!js_idok(id)) {
        p->depth--;
        return js_fail(p, GV3_JS_INVALID);
    }
    js_skip(p);
    if (p->s[p->i] == '(') {
        p->i++;
        last = -1;
        arg = -1;
        js_skip(p);
        if (p->s[p->i] != ')') {
            for (;;) {
                node = js_parse_expr(p);
                if (node < 0) {
                    p->depth--;
                    return node;
                }
                if (last < 0)
                    arg = node;
                else
                    p->fn->node[last].c = node;
                last = node;
                js_skip(p);
                if (p->s[p->i] == ')')
                    break;
                if (!js_eat(p, ',')) {
                    p->depth--;
                    return js_fail(p, GV3_JS_INVALID);
                }
            }
        }
        if (!js_eat(p, ')')) {
            p->depth--;
            return js_fail(p, GV3_JS_INVALID);
        }
        p->depth--;
        return js_add(p, GV3_JS_CALL, 0, 0, arg, -1, -1, id, GV3_JS_TY_NUM);
    }
    if (!js_declared(p->fn, id)) {
        p->depth--;
        return js_fail(p, GV3_JS_INVALID);
    }
    node = js_add(p, GV3_JS_VAR, 0, 0, -1, -1, -1, id, GV3_JS_TY_NUM);
    for (;;) {
        js_skip(p);
        if (p->s[p->i] == '[') {
            p->i++;
            idx = js_parse_expr(p);
            if (idx < 0 || !js_eat(p, ']')) {
                p->depth--;
                return js_fail(p, p->err ? p->err : GV3_JS_INVALID);
            }
            js_mark_arr(p->fn, id);
            node = js_add(p, GV3_JS_IDX, 0, 0, node, idx, -1, id, GV3_JS_TY_NUM);
            continue;
        }
        if (p->s[p->i] == '.' ) {
            p->i++;
            if (!js_read_ident(p, id) || !js_eq(id, "length")) {
                p->depth--;
                return js_fail(p, GV3_JS_UNSUPPORTED);
            }
            if (p->fn->node[node].kind != GV3_JS_VAR) {
                p->depth--;
                return js_fail(p, GV3_JS_UNSUPPORTED);
            }
            js_mark_arr(p->fn, p->fn->node[node].name);
            node = js_add(p, GV3_JS_LEN, 0, 0, node, -1, -1, p->fn->node[node].name, GV3_JS_TY_NUM);
            continue;
        }
        break;
    }
    p->depth--;
    return node;
}

static int js_parse_unary(JsP *p)
{
    int a;
    js_skip(p);
    if (p->s[p->i] == '+') {
        p->i++;
        return js_parse_unary(p);
    }
    if (p->s[p->i] == '-') {
        p->i++;
        a = js_parse_unary(p);
        if (a < 0)
            return a;
        if (p->fn->node[a].kind == GV3_JS_NUM && p->fn->node[a].op == 0) {
            if (p->fn->node[a].num == (-9223372036854775807LL - 1))
                return js_fail(p, GV3_JS_CAPACITY);
            p->fn->node[a].num = -p->fn->node[a].num;
            return a;
        }
        if (p->fn->node[a].kind == GV3_JS_NUM && p->fn->node[a].op == 1) {
            char tmp[GV3_JS_NAME];
            js_u32 n = js_len(p->fn->node[a].name);
            if (n + 1 >= GV3_JS_NAME)
                return js_fail(p, GV3_JS_CAPACITY);
            tmp[0] = '-';
            js_copy(tmp + 1, GV3_JS_NAME - 1, p->fn->node[a].name);
            js_copy(p->fn->node[a].name, GV3_JS_NAME, tmp);
            return a;
        }
        return js_add(p, GV3_JS_UN, GV3_JS_NEG, 0, a, -1, -1, 0, GV3_JS_TY_NUM);
    }
    if (p->s[p->i] == '!') {
        p->i++;
        a = js_parse_unary(p);
        if (a < 0)
            return a;
        return js_add(p, GV3_JS_UN, GV3_JS_NOT, 0, a, -1, -1, 0, GV3_JS_TY_NUM);
    }
    if (p->s[p->i] == '+' && p->s[p->i + 1] == '+') {
        char id[GV3_JS_NAME];
        p->i += 2;
        if (!js_read_ident(p, id) || !js_declared(p->fn, id))
            return js_fail(p, GV3_JS_INVALID);
        return js_add(p, GV3_JS_INC, 1, 0, -1, -1, -1, id, GV3_JS_TY_NUM);
    }
    a = js_parse_primary(p);
    if (a < 0)
        return a;
    js_skip(p);
    if (p->s[p->i] == '+' && p->s[p->i + 1] == '+') {
        if (p->fn->node[a].kind != GV3_JS_VAR)
            return js_fail(p, GV3_JS_UNSUPPORTED);
        p->i += 2;
        return js_add(p, GV3_JS_INC, 0, 0, a, -1, -1, p->fn->node[a].name, GV3_JS_TY_NUM);
    }
    return a;
}

static int js_parse_mul(JsP *p)
{
    int a = js_parse_unary(p), b;
    js_u32 op;
    if (a < 0)
        return a;
    for (;;) {
        js_skip(p);
        if (p->s[p->i] == '*')
            op = GV3_JS_MUL;
        else if (p->s[p->i] == '/')
            op = GV3_JS_DIV;
        else if (p->s[p->i] == '%')
            op = GV3_JS_MOD;
        else
            break;
        if (p->s[p->i + 1] == '=')
            break;
        p->i++;
        b = js_parse_unary(p);
        if (b < 0)
            return b;
        a = js_add(p, GV3_JS_BIN, op, 0, a, b, -1, 0, GV3_JS_TY_NUM);
    }
    return a;
}

static int js_parse_add(JsP *p)
{
    int a = js_parse_mul(p), b;
    js_u32 op;
    if (a < 0)
        return a;
    for (;;) {
        js_skip(p);
        if (p->s[p->i] == '+')
            op = GV3_JS_ADD;
        else if (p->s[p->i] == '-')
            op = GV3_JS_SUB;
        else
            break;
        if (p->s[p->i + 1] == '=' || p->s[p->i + 1] == p->s[p->i])
            break;
        p->i++;
        b = js_parse_mul(p);
        if (b < 0)
            return b;
        a = js_add(p, GV3_JS_BIN, op, 0, a, b, -1, 0, GV3_JS_TY_NUM);
    }
    return a;
}

static int js_parse_cmp(JsP *p)
{
    int a = js_parse_add(p), b;
    js_u32 op = 0;
    if (a < 0)
        return a;
    js_skip(p);
    if (p->s[p->i] == '=' && p->s[p->i + 1] == '=' && p->s[p->i + 2] == '=') {
        p->i += 3;
        op = GV3_JS_EQ;
    } else if (p->s[p->i] == '!' && p->s[p->i + 1] == '=' && p->s[p->i + 2] == '=') {
        p->i += 3;
        op = GV3_JS_NE;
    } else if (p->s[p->i] == '=' && p->s[p->i + 1] == '=') {
        p->i += 2;
        op = GV3_JS_EQ;
    } else if (p->s[p->i] == '!' && p->s[p->i + 1] == '=') {
        p->i += 2;
        op = GV3_JS_NE;
    } else if (p->s[p->i] == '<' && p->s[p->i + 1] == '=') {
        p->i += 2;
        op = GV3_JS_LE;
    } else if (p->s[p->i] == '>' && p->s[p->i + 1] == '=') {
        p->i += 2;
        op = GV3_JS_GE;
    } else if (p->s[p->i] == '<') {
        p->i++;
        op = GV3_JS_LT;
    } else if (p->s[p->i] == '>') {
        p->i++;
        op = GV3_JS_GT;
    } else {
        return a;
    }
    b = js_parse_add(p);
    if (b < 0)
        return b;
    return js_add(p, GV3_JS_CMP, op, 0, a, b, -1, 0, GV3_JS_TY_NUM);
}

static int js_parse_and(JsP *p)
{
    int a = js_parse_cmp(p), b;
    if (a < 0)
        return a;
    for (;;) {
        js_skip(p);
        if (!(p->s[p->i] == '&' && p->s[p->i + 1] == '&'))
            break;
        p->i += 2;
        b = js_parse_cmp(p);
        if (b < 0)
            return b;
        a = js_add(p, GV3_JS_LOGIC, GV3_JS_AND, 0, a, b, -1, 0, GV3_JS_TY_NUM);
    }
    return a;
}

static int js_parse_or(JsP *p)
{
    int a = js_parse_and(p), b;
    if (a < 0)
        return a;
    for (;;) {
        js_skip(p);
        if (!(p->s[p->i] == '|' && p->s[p->i + 1] == '|'))
            break;
        p->i += 2;
        b = js_parse_and(p);
        if (b < 0)
            return b;
        a = js_add(p, GV3_JS_LOGIC, GV3_JS_OR, 0, a, b, -1, 0, GV3_JS_TY_NUM);
    }
    return a;
}

static int js_parse_expr(JsP *p)
{
    return js_parse_or(p);
}

static int js_seq(JsP *p, int a, int b)
{
    if (a < 0)
        return b;
    if (b < 0)
        return a;
    return js_add(p, GV3_JS_SEQ, 0, 0, a, b, -1, 0, 0);
}

static int js_parse_assign_stmt(JsP *p, const char *id)
{
    int rhs;
    js_u32 op = 0;
    js_skip(p);
    if (p->s[p->i] == '+' && p->s[p->i + 1] == '+') {
        p->i += 2;
        return js_add(p, GV3_JS_INC, 0, 1, -1, -1, -1, id, GV3_JS_TY_NUM);
    }
    if (p->s[p->i] == '+' && p->s[p->i + 1] == '=') {
        p->i += 2;
        op = GV3_JS_ADD;
    } else if (p->s[p->i] == '-' && p->s[p->i + 1] == '=') {
        p->i += 2;
        op = GV3_JS_SUB;
    } else if (p->s[p->i] == '*' && p->s[p->i + 1] == '=') {
        p->i += 2;
        op = GV3_JS_MUL;
    } else if (p->s[p->i] == '=') {
        p->i++;
        op = 0;
    } else {
        return js_fail(p, GV3_JS_INVALID);
    }
    rhs = js_parse_expr(p);
    if (rhs < 0)
        return rhs;
    return js_add(p, GV3_JS_ASSIGN, op, 0, rhs, -1, -1, id, GV3_JS_TY_NUM);
}

static int js_parse_decl(JsP *p, int need_init)
{
    char id[GV3_JS_NAME];
    int init = -1;
    if (!js_read_ident(p, id) || !js_idok(id))
        return js_fail(p, GV3_JS_INVALID);
    if (js_declared(p->fn, id))
        return js_fail(p, GV3_JS_INVALID);
    js_skip(p);
    if (p->s[p->i] == '=') {
        p->i++;
        init = js_parse_expr(p);
        if (init < 0)
            return init;
    } else if (need_init) {
        return js_fail(p, GV3_JS_INVALID);
    }
    return js_add(p, GV3_JS_DECL, 0, 0, init, -1, -1, id, GV3_JS_TY_NUM);
}

static int js_parse_if(JsP *p)
{
    int cond, th, el = -1;
    if (!js_eat(p, '('))
        return js_fail(p, GV3_JS_INVALID);
    cond = js_parse_expr(p);
    if (cond < 0 || !js_eat(p, ')'))
        return js_fail(p, p->err ? p->err : GV3_JS_INVALID);
    th = js_peek(p, '{') ? js_parse_block(p) : js_parse_stmt(p);
    if (th < 0)
        return th;
    if (js_eat_kw(p, "else"))
        el = js_peek(p, '{') ? js_parse_block(p) : js_parse_stmt(p);
    if (el < -1)
        return el;
    return js_add(p, GV3_JS_IF, 0, 0, cond, th, el, 0, 0);
}

static int js_parse_while(JsP *p)
{
    int cond, body;
    if (!js_eat(p, '('))
        return js_fail(p, GV3_JS_INVALID);
    cond = js_parse_expr(p);
    if (cond < 0 || !js_eat(p, ')'))
        return js_fail(p, p->err ? p->err : GV3_JS_INVALID);
    body = js_peek(p, '{') ? js_parse_block(p) : js_parse_stmt(p);
    if (body < 0)
        return body;
    return js_add(p, GV3_JS_WHILE, 0, 0, cond, body, -1, 0, 0);
}

static int js_parse_for(JsP *p)
{
    int init = -1, cond, step = -1, body, loop;
    char id[GV3_JS_NAME];
    if (!js_eat(p, '('))
        return js_fail(p, GV3_JS_INVALID);
    js_skip(p);
    if (p->s[p->i] != ';') {
        if (js_eat_kw(p, "let") || js_eat_kw(p, "var"))
            init = js_parse_decl(p, 0);
        else if (js_eat_kw(p, "const"))
            init = js_parse_decl(p, 1);
        else {
            if (!js_read_ident(p, id) || !js_declared(p->fn, id))
                return js_fail(p, GV3_JS_INVALID);
            init = js_parse_assign_stmt(p, id);
        }
        if (init < 0)
            return init;
    }
    if (!js_eat(p, ';'))
        return js_fail(p, GV3_JS_INVALID);
    js_skip(p);
    if (p->s[p->i] == ';')
        return js_fail(p, GV3_JS_UNSUPPORTED);
    cond = js_parse_expr(p);
    if (cond < 0 || !js_eat(p, ';'))
        return js_fail(p, p->err ? p->err : GV3_JS_INVALID);
    js_skip(p);
    if (p->s[p->i] != ')') {
        if (!js_read_ident(p, id) || !js_declared(p->fn, id))
            return js_fail(p, GV3_JS_INVALID);
        step = js_parse_assign_stmt(p, id);
        if (step < 0)
            return step;
    }
    if (!js_eat(p, ')'))
        return js_fail(p, GV3_JS_INVALID);
    body = js_peek(p, '{') ? js_parse_block(p) : js_parse_stmt(p);
    if (body < 0)
        return body;
    if (step >= 0)
        body = js_seq(p, body, step);
    loop = js_add(p, GV3_JS_WHILE, 0, 0, cond, body, -1, 0, 0);
    return js_seq(p, init, loop);
}

static int js_opt_semi(JsP *p)
{
    js_skip(p);
    if (p->s[p->i] == ';')
        p->i++;
    return 1;
}

static int js_parse_stmt(JsP *p)
{
    char id[GV3_JS_NAME];
    int e;
    js_skip(p);
    if (!p->s[p->i] || p->s[p->i] == '}')
        return js_fail(p, GV3_JS_INVALID);
    if (js_eat_kw(p, "return")) {
        js_skip(p);
        if (p->s[p->i] == ';' || p->s[p->i] == '}')
            return js_fail(p, GV3_JS_UNSUPPORTED);
        e = js_parse_expr(p);
        if (e < 0)
            return e;
        js_opt_semi(p);
        return js_add(p, GV3_JS_RET, 0, 0, e, -1, -1, 0, 0);
    }
    if (js_eat_kw(p, "if"))
        return js_parse_if(p);
    if (js_eat_kw(p, "while"))
        return js_parse_while(p);
    if (js_eat_kw(p, "for"))
        return js_parse_for(p);
    if (js_eat_kw(p, "let") || js_eat_kw(p, "var")) {
        e = js_parse_decl(p, 0);
        if (e < 0)
            return e;
        js_opt_semi(p);
        return e;
    }
    if (js_eat_kw(p, "const")) {
        e = js_parse_decl(p, 1);
        if (e < 0)
            return e;
        js_opt_semi(p);
        return e;
    }
    if (js_kw_at(p, "function") || js_kw_at(p, "class") || js_kw_at(p, "import") ||
        js_kw_at(p, "export") || js_kw_at(p, "async") || js_kw_at(p, "try") ||
        js_kw_at(p, "switch") || js_kw_at(p, "throw") || js_kw_at(p, "do") ||
        js_kw_at(p, "with") || js_kw_at(p, "debugger") || js_kw_at(p, "break") ||
        js_kw_at(p, "continue"))
        return js_fail(p, GV3_JS_UNSUPPORTED);
    if (p->s[p->i] == '{')
        return js_parse_block(p);
    if (!js_read_ident(p, id) || !js_declared(p->fn, id))
        return js_fail(p, p->err ? p->err : GV3_JS_INVALID);
    js_skip(p);
    if (p->s[p->i] == '=' || (p->s[p->i] == '+' && (p->s[p->i + 1] == '=' || p->s[p->i + 1] == '+')) ||
        (p->s[p->i] == '-' && p->s[p->i + 1] == '=') || (p->s[p->i] == '*' && p->s[p->i + 1] == '=')) {
        e = js_parse_assign_stmt(p, id);
        if (e < 0)
            return e;
        js_opt_semi(p);
        return e;
    }
    return js_fail(p, GV3_JS_UNSUPPORTED);
}

static int js_parse_block(JsP *p)
{
    int seq = -1, st;
    if (!js_eat(p, '{'))
        return js_fail(p, GV3_JS_INVALID);
    js_skip(p);
    while (p->s[p->i] && p->s[p->i] != '}') {
        st = js_parse_stmt(p);
        if (st < 0)
            return st;
        seq = js_seq(p, seq, st);
        js_skip(p);
    }
    if (!js_eat(p, '}'))
        return js_fail(p, GV3_JS_INVALID);
    if (seq < 0)
        return js_fail(p, GV3_JS_INVALID);
    return seq;
}

static int js_parse_function(JsP *p, Gv3JsFn *fn)
{
    char id[GV3_JS_NAME];
    js_u32 i;
    js_zero(fn, (js_u32)sizeof(*fn));
    fn->body = -1;
    p->fn = fn;
    p->err = 0;
    p->depth = 0;
    if (!js_eat_kw(p, "function"))
        return GV3_JS_UNSUPPORTED;
    if (!js_read_ident(p, id) || !js_idok(id))
        return GV3_JS_INVALID;
    js_copy(fn->name, GV3_JS_NAME, id);
    if (!js_eat(p, '('))
        return GV3_JS_INVALID;
    js_skip(p);
    if (p->s[p->i] != ')') {
        for (;;) {
            if (fn->nparam >= GV3_JS_PARAM_MAX)
                return GV3_JS_CAPACITY;
            if (!js_read_ident(p, id) || !js_idok(id))
                return GV3_JS_INVALID;
            for (i = 0; i < fn->nparam; i++) {
                if (js_eq(fn->pname[i], id))
                    return GV3_JS_INVALID;
            }
            js_copy(fn->pname[fn->nparam], GV3_JS_NAME, id);
            fn->ptype[fn->nparam] = GV3_JS_TY_NUM;
            fn->nparam++;
            js_skip(p);
            if (p->s[p->i] == ')')
                break;
            if (!js_eat(p, ','))
                return GV3_JS_INVALID;
        }
    }
    if (!js_eat(p, ')'))
        return GV3_JS_INVALID;
    fn->body = js_parse_block(p);
    if (fn->body < 0)
        return p->err ? p->err : GV3_JS_INVALID;
    return GV3_JS_OK;
}

int gv3_lang_js_id(const char *name, js_u32 *lang)
{
    if (!name || !lang)
        return GV3_JS_INVALID;
    if (js_ieq(name, "js") || js_ieq(name, "javascript")) {
        *lang = GV3_JS_LANG;
        return GV3_JS_OK;
    }
    return GV3_JS_UNKNOWN;
}

void gv3_js_mod_init(Gv3JsMod *m)
{
    if (m)
        js_zero(m, (js_u32)sizeof(*m));
}

int gv3_js_fn_add(Gv3JsMod *m, const char *name)
{
    Gv3JsFn *fn;
    if (!m || !js_idok(name) || m->nfn >= GV3_JS_FN_MAX)
        return GV3_JS_INVALID;
    fn = &m->fn[m->nfn];
    js_zero(fn, (js_u32)sizeof(*fn));
    js_copy(fn->name, GV3_JS_NAME, name);
    fn->body = -1;
    m->nfn++;
    return GV3_JS_OK;
}

int gv3_js_fn_param(Gv3JsMod *m, const char *name, js_u32 ty)
{
    Gv3JsFn *fn;
    js_u32 i;
    if (!m || !m->nfn || !js_idok(name))
        return GV3_JS_INVALID;
    if (ty != GV3_JS_TY_NUM && ty != GV3_JS_TY_ARR)
        return GV3_JS_INVALID;
    fn = &m->fn[m->nfn - 1];
    if (fn->nparam >= GV3_JS_PARAM_MAX)
        return GV3_JS_CAPACITY;
    for (i = 0; i < fn->nparam; i++) {
        if (js_eq(fn->pname[i], name))
            return GV3_JS_INVALID;
    }
    js_copy(fn->pname[fn->nparam], GV3_JS_NAME, name);
    fn->ptype[fn->nparam] = ty;
    fn->nparam++;
    return GV3_JS_OK;
}

int gv3_js_node(Gv3JsMod *m, js_u32 kind, js_u32 op, js_i64 num, int a, int b, int c,
                const char *name, js_u32 ty)
{
    Gv3JsFn *fn;
    js_u32 i;
    if (!m || !m->nfn)
        return GV3_JS_INVALID;
    fn = &m->fn[m->nfn - 1];
    if (fn->count >= GV3_JS_NODE_MAX)
        return GV3_JS_CAPACITY;
    i = fn->count++;
    js_zero(&fn->node[i], (js_u32)sizeof(fn->node[i]));
    fn->node[i].kind = kind;
    fn->node[i].op = op;
    fn->node[i].ty = ty;
    fn->node[i].num = num;
    fn->node[i].a = a;
    fn->node[i].b = b;
    fn->node[i].c = c;
    if (name)
        js_copy(fn->node[i].name, GV3_JS_NAME, name);
    return (int)i;
}

int gv3_js_fn_body(Gv3JsMod *m, int body)
{
    if (!m || !m->nfn || body < 0)
        return GV3_JS_INVALID;
    m->fn[m->nfn - 1].body = body;
    return GV3_JS_OK;
}

int gv3_lang_js_parse(const char *src, Gv3JsMod *mod)
{
    JsP p;
    js_u32 nfn, i;
    int rc;
    if (!src || !mod)
        return GV3_JS_INVALID;
    if (js_len(src) >= GV3_JS_SRC_MAX)
        return GV3_JS_CAPACITY;
    gv3_js_mod_init(mod);
    js_zero(&p, (js_u32)sizeof(p));
    p.s = src;
    js_skip(&p);
    if (!p.s[p.i])
        return GV3_JS_INVALID;
    while (p.s[p.i]) {
        if (mod->nfn >= GV3_JS_FN_MAX)
            return GV3_JS_CAPACITY;
        rc = js_parse_function(&p, &mod->fn[mod->nfn]);
        if (rc != GV3_JS_OK) {
            gv3_js_mod_init(mod);
            return rc;
        }
        for (nfn = 0; nfn < mod->nfn; nfn++) {
            if (js_eq(mod->fn[nfn].name, mod->fn[mod->nfn].name)) {
                gv3_js_mod_init(mod);
                return GV3_JS_INVALID;
            }
        }
        mod->nfn++;
        js_skip(&p);
    }
    for (i = 0; i < mod->nfn; i++) {
        if (mod->fn[i].body < 0) {
            gv3_js_mod_init(mod);
            return GV3_JS_INVALID;
        }
    }
    return GV3_JS_OK;
}

typedef struct {
    char *out;
    js_u32 cap, n;
    int over;
} JsOut;

static int js_put(JsOut *o, const char *s)
{
    if (!o || !s)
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

static int js_put_i64(JsOut *o, js_i64 v)
{
    char t[24], u[24];
    js_u32 i = 24, k = 0;
    js_u64 x;
    int neg = 0;
    if (v < 0) {
        neg = 1;
        x = (v == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (js_u64)(-v);
    } else {
        x = (js_u64)v;
    }
    if (!x)
        t[--i] = '0';
    else {
        while (x) {
            t[--i] = (char)('0' + (x % 10));
            x /= 10;
        }
    }
    if (neg)
        t[--i] = '-';
    while (i < 24)
        u[k++] = t[i++];
    u[k] = 0;
    return js_put(o, u);
}

static int js_indent(JsOut *o, js_u32 n)
{
    while (n--) {
        if (!js_put(o, "    "))
            return 0;
    }
    return 1;
}

static int js_emit_expr(JsOut *o, const Gv3JsFn *f, int id, js_u32 depth);
static int js_emit_stmt(JsOut *o, const Gv3JsFn *f, int id, js_u32 ind, js_u32 depth);

static const char *js_opstr(js_u32 op)
{
    if (op == GV3_JS_ADD)
        return " + ";
    if (op == GV3_JS_SUB)
        return " - ";
    if (op == GV3_JS_MUL)
        return " * ";
    if (op == GV3_JS_DIV)
        return " / ";
    if (op == GV3_JS_MOD)
        return " % ";
    if (op == GV3_JS_EQ)
        return " === ";
    if (op == GV3_JS_NE)
        return " !== ";
    if (op == GV3_JS_LT)
        return " < ";
    if (op == GV3_JS_GT)
        return " > ";
    if (op == GV3_JS_LE)
        return " <= ";
    if (op == GV3_JS_GE)
        return " >= ";
    if (op == GV3_JS_AND)
        return " && ";
    if (op == GV3_JS_OR)
        return " || ";
    return 0;
}

static int js_emit_expr(JsOut *o, const Gv3JsFn *f, int id, js_u32 depth)
{
    const Gv3JsNode *n;
    int arg;
    const char *op;
    if (!js_fn_ok(f, id) || depth > GV3_JS_DEPTH)
        return 0;
    n = &f->node[id];
    if (n->kind == GV3_JS_NUM) {
        if (n->op == 1)
            return n->name[0] && js_put(o, n->name);
        return js_put_i64(o, n->num);
    }
    if (n->kind == GV3_JS_VAR)
        return js_idok(n->name) && js_put(o, n->name);
    if (n->kind == GV3_JS_UN) {
        if (!js_put(o, n->op == GV3_JS_NOT ? "(!" : "(-") || !js_emit_expr(o, f, n->a, depth + 1) ||
            !js_put(o, ")"))
            return 0;
        return 1;
    }
    if (n->kind == GV3_JS_BIN || n->kind == GV3_JS_CMP || n->kind == GV3_JS_LOGIC) {
        op = js_opstr(n->op);
        if (!op)
            return 0;
        if (!js_put(o, "(") || !js_emit_expr(o, f, n->a, depth + 1) || !js_put(o, op) ||
            !js_emit_expr(o, f, n->b, depth + 1) || !js_put(o, ")"))
            return 0;
        return 1;
    }
    if (n->kind == GV3_JS_CALL) {
        if (!js_idok(n->name) || !js_put(o, n->name) || !js_put(o, "("))
            return 0;
        arg = n->a;
        while (js_fn_ok(f, arg)) {
            if (!js_emit_expr(o, f, arg, depth + 1))
                return 0;
            arg = f->node[arg].c;
            if (js_fn_ok(f, arg) && !js_put(o, ", "))
                return 0;
        }
        return js_put(o, ")");
    }
    if (n->kind == GV3_JS_IDX) {
        if (!js_emit_expr(o, f, n->a, depth + 1) || !js_put(o, "[") ||
            !js_emit_expr(o, f, n->b, depth + 1) || !js_put(o, "]"))
            return 0;
        return 1;
    }
    if (n->kind == GV3_JS_LEN) {
        if (!js_emit_expr(o, f, n->a, depth + 1) || !js_put(o, ".length"))
            return 0;
        return 1;
    }
    if (n->kind == GV3_JS_INC) {
        if (!js_idok(n->name))
            return 0;
        if (n->op == 1)
            return js_put(o, "++") && js_put(o, n->name);
        return js_put(o, n->name) && js_put(o, "++");
    }
    return 0;
}

static int js_emit_stmt(JsOut *o, const Gv3JsFn *f, int id, js_u32 ind, js_u32 depth)
{
    const Gv3JsNode *n;
    if (!js_fn_ok(f, id) || depth > GV3_JS_DEPTH)
        return 0;
    n = &f->node[id];
    if (n->kind == GV3_JS_SEQ) {
        if (!js_emit_stmt(o, f, n->a, ind, depth + 1))
            return 0;
        return js_emit_stmt(o, f, n->b, ind, depth + 1);
    }
    if (!js_indent(o, ind))
        return 0;
    if (n->kind == GV3_JS_RET) {
        if (!js_put(o, "return ") || !js_emit_expr(o, f, n->a, 0) || !js_put(o, ";\n"))
            return 0;
        return 1;
    }
    if (n->kind == GV3_JS_DECL) {
        if (!js_idok(n->name) || !js_put(o, "let ") || !js_put(o, n->name))
            return 0;
        if (n->a >= 0) {
            if (!js_put(o, " = ") || !js_emit_expr(o, f, n->a, 0))
                return 0;
        } else if (!js_put(o, " = 0")) {
            return 0;
        }
        return js_put(o, ";\n");
    }
    if (n->kind == GV3_JS_ASSIGN) {
        if (!js_idok(n->name) || !js_put(o, n->name))
            return 0;
        if (n->op == GV3_JS_ADD) {
            if (!js_put(o, " += "))
                return 0;
        } else if (n->op == GV3_JS_SUB) {
            if (!js_put(o, " -= "))
                return 0;
        } else if (n->op == GV3_JS_MUL) {
            if (!js_put(o, " *= "))
                return 0;
        } else if (!js_put(o, " = ")) {
            return 0;
        }
        if (!js_emit_expr(o, f, n->a, 0) || !js_put(o, ";\n"))
            return 0;
        return 1;
    }
    if (n->kind == GV3_JS_INC) {
        if (!js_idok(n->name))
            return 0;
        if (n->op == 1) {
            if (!js_put(o, "++") || !js_put(o, n->name) || !js_put(o, ";\n"))
                return 0;
        } else if (!js_put(o, n->name) || !js_put(o, "++;\n")) {
            return 0;
        }
        return 1;
    }
    if (n->kind == GV3_JS_IF) {
        if (!js_put(o, "if (") || !js_emit_expr(o, f, n->a, 0) || !js_put(o, ") {\n"))
            return 0;
        if (!js_emit_stmt(o, f, n->b, ind + 1, depth + 1))
            return 0;
        if (!js_indent(o, ind) || !js_put(o, "}"))
            return 0;
        if (n->c >= 0) {
            if (!js_put(o, " else {\n") || !js_emit_stmt(o, f, n->c, ind + 1, depth + 1) ||
                !js_indent(o, ind) || !js_put(o, "}"))
                return 0;
        }
        return js_put(o, "\n");
    }
    if (n->kind == GV3_JS_WHILE) {
        if (!js_put(o, "while (") || !js_emit_expr(o, f, n->a, 0) || !js_put(o, ") {\n"))
            return 0;
        if (!js_emit_stmt(o, f, n->b, ind + 1, depth + 1))
            return 0;
        return js_indent(o, ind) && js_put(o, "}\n");
    }
    return 0;
}

static int js_validate_fn(const Gv3JsMod *mod, const Gv3JsFn *f)
{
    js_u32 i, j;
    if (!mod || !f || !js_idok(f->name) || f->body < 0 || !js_fn_ok(f, f->body))
        return 0;
    if (f->nparam > GV3_JS_PARAM_MAX || f->count > GV3_JS_NODE_MAX)
        return 0;
    for (i = 0; i < f->nparam; i++) {
        if (!js_idok(f->pname[i]))
            return 0;
        if (f->ptype[i] != GV3_JS_TY_NUM && f->ptype[i] != GV3_JS_TY_ARR)
            return 0;
        for (j = i + 1; j < f->nparam; j++) {
            if (js_eq(f->pname[i], f->pname[j]))
                return 0;
        }
    }
    for (i = 0; i < mod->nfn; i++) {
        if (&mod->fn[i] != f && js_eq(mod->fn[i].name, f->name))
            return 0;
    }
    return 1;
}

int gv3_lang_js_emit(const Gv3JsMod *mod, char *out, js_u32 cap)
{
    JsOut o;
    js_u32 i, p;
    if (!out || cap < 2)
        return GV3_JS_INVALID;
    out[0] = 0;
    if (!mod || !mod->nfn || mod->nfn > GV3_JS_FN_MAX)
        return GV3_JS_INVALID;
    o.out = out;
    o.cap = cap;
    o.n = 0;
    o.over = 0;
    if (!js_put(&o, "\"use strict\";\n"))
        goto fail;
    for (i = 0; i < mod->nfn; i++) {
        const Gv3JsFn *f = &mod->fn[i];
        if (!js_validate_fn(mod, f))
            goto fail;
        if (!js_put(&o, "function ") || !js_put(&o, f->name) || !js_put(&o, "("))
            goto fail;
        for (p = 0; p < f->nparam; p++) {
            if (p && !js_put(&o, ", "))
                goto fail;
            if (!js_put(&o, f->pname[p]))
                goto fail;
        }
        if (!js_put(&o, ") {\n") || !js_emit_stmt(&o, f, f->body, 1, 0) || !js_put(&o, "}\n"))
            goto fail;
    }
    if (!js_put(&o, "if (typeof module !== \"undefined\") module.exports = { "))
        goto fail;
    for (i = 0; i < mod->nfn; i++) {
        if (i && !js_put(&o, ", "))
            goto fail;
        if (!js_put(&o, mod->fn[i].name))
            goto fail;
    }
    if (!js_put(&o, " };\n"))
        goto fail;
    if (o.over)
        goto fail;
    return GV3_JS_OK;
fail:
    out[0] = 0;
    return o.over ? GV3_JS_CAPACITY : GV3_JS_INVALID;
}

int gv3_lang_js_parse_emit(const char *src, char *out, js_u32 cap)
{
    Gv3JsMod mod;
    int rc;
    if (out && cap)
        out[0] = 0;
    rc = gv3_lang_js_parse(src, &mod);
    if (rc != GV3_JS_OK)
        return rc;
    return gv3_lang_js_emit(&mod, out, cap);
}

static int js_ev_slot(JsEv *e, const char *name)
{
    js_u32 i;
    for (i = 0; i < e->nslot; i++) {
        if (js_eq(e->name[i], name))
            return (int)i;
    }
    return -1;
}

static int js_ev_add(JsEv *e, const char *name)
{
    if (e->nslot >= 16)
        return -1;
    js_copy(e->name[e->nslot], GV3_JS_NAME, name);
    js_zero(&e->val[e->nslot], (js_u32)sizeof(e->val[e->nslot]));
    return (int)e->nslot++;
}

static int js_truth(js_i64 v)
{
    return v != 0;
}

static int js_ev_expr(JsEv *e, int id, JsVal *out, js_u32 depth);

static int js_ev_num(JsEv *e, int id, js_i64 *out)
{
    JsVal v;
    if (!js_ev_expr(e, id, &v, 0) || v.is_arr)
        return 0;
    *out = v.v[0];
    return 1;
}

static const Gv3JsFn *js_find_fn(const Gv3JsMod *mod, const char *name)
{
    js_u32 i;
    for (i = 0; i < mod->nfn; i++) {
        if (js_eq(mod->fn[i].name, name))
            return &mod->fn[i];
    }
    return 0;
}

static int js_eval_fn(const Gv3JsMod *mod, const Gv3JsFn *fn, const JsVal *args, js_u32 nargs,
                      js_i64 *out);

static int js_ev_expr(JsEv *e, int id, JsVal *out, js_u32 depth)
{
    const Gv3JsNode *n;
    JsVal a, b;
    js_i64 x, y, r = 0;
    int slot, arg;
    js_u32 i;
    const Gv3JsFn *callee;
    JsVal cargs[GV3_JS_PARAM_MAX];
    js_u32 nc = 0;
    if (!e || !out || !js_fn_ok(e->fn, id) || depth > GV3_JS_DEPTH)
        return 0;
    if (++e->steps > 100000)
        return 0;
    js_zero(out, (js_u32)sizeof(*out));
    n = &e->fn->node[id];
    if (n->kind == GV3_JS_NUM) {
        if (n->op == 1)
            return 0;
        out->v[0] = n->num;
        return 1;
    }
    if (n->kind == GV3_JS_VAR) {
        slot = js_ev_slot(e, n->name);
        if (slot < 0)
            return 0;
        *out = e->val[slot];
        return 1;
    }
    if (n->kind == GV3_JS_UN) {
        if (!js_ev_num(e, n->a, &x))
            return 0;
        if (n->op == GV3_JS_NEG) {
            if (x == (-9223372036854775807LL - 1))
                return 0;
            out->v[0] = -x;
            return 1;
        }
        if (n->op == GV3_JS_NOT) {
            out->v[0] = js_truth(x) ? 0 : 1;
            return 1;
        }
        return 0;
    }
    if (n->kind == GV3_JS_BIN || n->kind == GV3_JS_CMP || n->kind == GV3_JS_LOGIC) {
        if (n->kind == GV3_JS_LOGIC && n->op == GV3_JS_AND) {
            if (!js_ev_num(e, n->a, &x))
                return 0;
            if (!js_truth(x)) {
                out->v[0] = 0;
                return 1;
            }
            if (!js_ev_num(e, n->b, &y))
                return 0;
            out->v[0] = js_truth(y) ? 1 : 0;
            return 1;
        }
        if (n->kind == GV3_JS_LOGIC && n->op == GV3_JS_OR) {
            if (!js_ev_num(e, n->a, &x))
                return 0;
            if (js_truth(x)) {
                out->v[0] = 1;
                return 1;
            }
            if (!js_ev_num(e, n->b, &y))
                return 0;
            out->v[0] = js_truth(y) ? 1 : 0;
            return 1;
        }
        if (!js_ev_num(e, n->a, &x) || !js_ev_num(e, n->b, &y))
            return 0;
        if (n->op == GV3_JS_ADD) {
            r = x + y;
            if ((y > 0 && r < x) || (y < 0 && r > x))
                return 0;
        } else if (n->op == GV3_JS_SUB) {
            r = x - y;
            if ((y < 0 && r < x) || (y > 0 && r > x))
                return 0;
        } else if (n->op == GV3_JS_MUL) {
            if (x && y) {
                r = x * y;
                if (r / x != y)
                    return 0;
            }
        } else if (n->op == GV3_JS_DIV) {
            if (!y || (x == (-9223372036854775807LL - 1) && y == -1) || (x % y))
                return 0;
            r = x / y;
        } else if (n->op == GV3_JS_MOD) {
            if (!y || (x == (-9223372036854775807LL - 1) && y == -1))
                return 0;
            r = x % y;
        } else if (n->op == GV3_JS_EQ)
            r = x == y;
        else if (n->op == GV3_JS_NE)
            r = x != y;
        else if (n->op == GV3_JS_LT)
            r = x < y;
        else if (n->op == GV3_JS_GT)
            r = x > y;
        else if (n->op == GV3_JS_LE)
            r = x <= y;
        else if (n->op == GV3_JS_GE)
            r = x >= y;
        else
            return 0;
        out->v[0] = r;
        return 1;
    }
    if (n->kind == GV3_JS_IDX) {
        if (!js_ev_expr(e, n->a, &a, depth + 1) || !a.is_arr || !js_ev_num(e, n->b, &x))
            return 0;
        if (x < 0 || (js_u32)x >= a.n)
            return 0;
        out->v[0] = a.v[x];
        return 1;
    }
    if (n->kind == GV3_JS_LEN) {
        if (!js_ev_expr(e, n->a, &a, depth + 1) || !a.is_arr)
            return 0;
        out->v[0] = (js_i64)a.n;
        return 1;
    }
    if (n->kind == GV3_JS_INC) {
        slot = js_ev_slot(e, n->name);
        if (slot < 0 || e->val[slot].is_arr)
            return 0;
        x = e->val[slot].v[0];
        if (x == 9223372036854775807LL)
            return 0;
        e->val[slot].v[0] = x + 1;
        out->v[0] = n->op == 1 ? x + 1 : x;
        return 1;
    }
    if (n->kind == GV3_JS_CALL) {
        callee = js_find_fn(e->mod, n->name);
        if (!callee)
            return 0;
        arg = n->a;
        while (js_fn_ok(e->fn, arg)) {
            if (nc >= GV3_JS_PARAM_MAX || !js_ev_expr(e, arg, &cargs[nc], depth + 1))
                return 0;
            nc++;
            arg = e->fn->node[arg].c;
        }
        if (nc != callee->nparam)
            return 0;
        for (i = 0; i < nc; i++) {
            if (callee->ptype[i] == GV3_JS_TY_ARR && !cargs[i].is_arr)
                return 0;
            if (callee->ptype[i] == GV3_JS_TY_NUM && cargs[i].is_arr)
                return 0;
        }
        if (!js_eval_fn(e->mod, callee, cargs, nc, &x))
            return 0;
        out->v[0] = x;
        (void)b;
        return 1;
    }
    return 0;
}

static int js_ev_stmt(JsEv *e, int id, js_u32 depth)
{
    const Gv3JsNode *n;
    JsVal v;
    js_i64 x, cur;
    int slot;
    if (e->returned)
        return 1;
    if (!js_fn_ok(e->fn, id) || depth > GV3_JS_DEPTH)
        return 0;
    if (++e->steps > 100000)
        return 0;
    n = &e->fn->node[id];
    if (n->kind == GV3_JS_SEQ)
        return js_ev_stmt(e, n->a, depth + 1) && (e->returned || js_ev_stmt(e, n->b, depth + 1));
    if (n->kind == GV3_JS_RET) {
        if (!js_ev_num(e, n->a, &x))
            return 0;
        e->ret = x;
        e->returned = 1;
        return 1;
    }
    if (n->kind == GV3_JS_DECL) {
        slot = js_ev_slot(e, n->name);
        if (slot < 0)
            slot = js_ev_add(e, n->name);
        if (slot < 0)
            return 0;
        if (n->a >= 0) {
            if (!js_ev_expr(e, n->a, &v, 0) || v.is_arr)
                return 0;
            e->val[slot] = v;
        } else {
            e->val[slot].v[0] = 0;
        }
        return 1;
    }
    if (n->kind == GV3_JS_ASSIGN) {
        slot = js_ev_slot(e, n->name);
        if (slot < 0 || e->val[slot].is_arr || !js_ev_num(e, n->a, &x))
            return 0;
        cur = e->val[slot].v[0];
        if (n->op == GV3_JS_ADD)
            x = cur + x;
        else if (n->op == GV3_JS_SUB)
            x = cur - x;
        else if (n->op == GV3_JS_MUL)
            x = cur * x;
        e->val[slot].v[0] = x;
        e->val[slot].is_arr = 0;
        e->val[slot].n = 0;
        return 1;
    }
    if (n->kind == GV3_JS_INC)
        return js_ev_expr(e, id, &v, 0);
    if (n->kind == GV3_JS_IF) {
        if (!js_ev_num(e, n->a, &x))
            return 0;
        if (js_truth(x))
            return js_ev_stmt(e, n->b, depth + 1);
        if (n->c >= 0)
            return js_ev_stmt(e, n->c, depth + 1);
        return 1;
    }
    if (n->kind == GV3_JS_WHILE) {
        while (!e->returned) {
            if (!js_ev_num(e, n->a, &x))
                return 0;
            if (!js_truth(x))
                break;
            if (!js_ev_stmt(e, n->b, depth + 1))
                return 0;
            if (++e->steps > 100000)
                return 0;
        }
        return 1;
    }
    return 0;
}

static int js_eval_fn(const Gv3JsMod *mod, const Gv3JsFn *fn, const JsVal *args, js_u32 nargs,
                      js_i64 *out)
{
    JsEv e;
    js_u32 i;
    int slot;
    if (!mod || !fn || !out || nargs != fn->nparam)
        return 0;
    js_zero(&e, (js_u32)sizeof(e));
    e.mod = mod;
    e.fn = fn;
    for (i = 0; i < nargs; i++) {
        slot = js_ev_add(&e, fn->pname[i]);
        if (slot < 0)
            return 0;
        e.val[slot] = args[i];
    }
    if (!js_ev_stmt(&e, fn->body, 0) || !e.returned)
        return 0;
    *out = e.ret;
    return 1;
}

int gv3_lang_js_eval(const Gv3JsMod *mod, const char *fn, const js_i64 *args, js_u32 nargs, js_i64 *out)
{
    const Gv3JsFn *f;
    JsVal av[GV3_JS_PARAM_MAX];
    js_u32 i;
    if (!mod || !fn || !out)
        return GV3_JS_INVALID;
    f = js_find_fn(mod, fn);
    if (!f || nargs != f->nparam)
        return GV3_JS_INVALID;
    js_zero(av, (js_u32)sizeof(av));
    for (i = 0; i < nargs; i++) {
        if (f->ptype[i] != GV3_JS_TY_NUM)
            return GV3_JS_INVALID;
        av[i].v[0] = args ? args[i] : 0;
    }
    if (!js_eval_fn(mod, f, av, nargs, out))
        return GV3_JS_INVALID;
    return GV3_JS_OK;
}

int gv3_lang_js_eval_arr(const Gv3JsMod *mod, const char *fn, const js_i64 *a, js_u32 n, js_i64 *out)
{
    const Gv3JsFn *f;
    JsVal av[1];
    js_u32 i;
    if (!mod || !fn || !out || n > GV3_JS_ARR_MAX)
        return GV3_JS_INVALID;
    if (n && !a)
        return GV3_JS_INVALID;
    f = js_find_fn(mod, fn);
    if (!f || f->nparam != 1 || f->ptype[0] != GV3_JS_TY_ARR)
        return GV3_JS_INVALID;
    js_zero(av, (js_u32)sizeof(av));
    av[0].is_arr = 1;
    av[0].n = n;
    for (i = 0; i < n; i++)
        av[0].v[i] = a[i];
    if (!js_eval_fn(mod, f, av, 1, out))
        return GV3_JS_INVALID;
    return GV3_JS_OK;
}

const char *gv3_lang_js_subset(void)
{
    return "function,number,let,if,else,while,for,return,index,length,call";
}
