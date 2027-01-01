/* Bounded program-ask adapter: parse or synthesize, then independently evaluate. */
#include "gv3.h"
#include "gv3_program_ask.h"
#include "gv3_synthesis.h"

static int ask_id(char c);
static int ask_looks_program(const char *s) {
    u32 i;
    int brace = 0, paren = 0, proc = 0;
    if (!s) return 0;
    for (i = 0; s[i]; i++) {
        if (s[i] == '{') brace = 1;
        if (s[i] == '(') paren = 1;
        if ((s[i] == 'P' || s[i] == 'p') && (s[i + 1] == 'R' || s[i + 1] == 'r') &&
            (s[i + 2] == 'O' || s[i + 2] == 'o') && (s[i + 3] == 'C' || s[i + 3] == 'c') &&
            !ask_id(s[i + 4]) && (i == 0 || !ask_id(s[i - 1])))
            proc = 1;
    }
    return proc || (brace && paren);
}

#define ASK_PARAM_MAX 4
#define ASK_LOCAL_MAX 8
#define ASK_FN_MAX 8
#define ASK_BIND_MAX 12
#define ASK_DEPTH_MAX 32
#define ASK_CALL_MAX 16
#define ASK_LOOP_MAX 4096
#define ASK_SRC_MAX 8192

typedef struct {
    char name[SEM_WORD];
    char pname[ASK_PARAM_MAX][SEM_WORD];
    u32 ptype[ASK_PARAM_MAX];
    u32 nparam, rty;
    u32 body0, body1;
} AskFn;

typedef struct {
    char name[ASK_BIND_MAX][SEM_WORD];
    i64 val[ASK_BIND_MAX];
    u32 ty[ASK_BIND_MAX];
    u32 n;
} AskEnv;

typedef struct {
    const char *s;
    u32 i;
    AskFn fn[ASK_FN_MAX];
    u32 nfn;
    int err;
    u32 depth;
} AskVm;

static int ask_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}
static int ask_id0(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
static int ask_id(char c) {
    return ask_id0(c) || (c >= '0' && c <= '9');
}
static i64 ask_cast(i64 v, u32 ty) {
    if (ty == SEM_TY_U32) return (i64)(u32)v;
    return v;
}
static int ask_mul_ok(i64 a, i64 b, i64 *out) {
    if (!a || !b) { *out = 0; return 1; }
    if (a > 0) {
        if (b > 0 && a > 9223372036854775807LL / b) return 0;
        if (b < 0 && b < (-9223372036854775807LL - 1) / a) return 0;
    } else {
        if (b > 0 && a < (-9223372036854775807LL - 1) / b) return 0;
        if (b < 0 && a < 9223372036854775807LL / b) return 0;
    }
    *out = a * b;
    return 1;
}
static int ask_add_ok(i64 a, i64 b, i64 *out) {
    if (b > 0 && a > 9223372036854775807LL - b) return 0;
    if (b < 0 && a < (-9223372036854775807LL - 1) - b) return 0;
    *out = a + b;
    return 1;
}
static int ask_sub_ok(i64 a, i64 b, i64 *out) {
    if (b < 0 && a > 9223372036854775807LL + b) return 0;
    if (b > 0 && a < (-9223372036854775807LL - 1) + b) return 0;
    *out = a - b;
    return 1;
}
static int ask_binop(u32 op, i64 l, i64 r, i64 *out) {
    i64 p;
    if (op == SEM_OP_ADD) return ask_add_ok(l, r, out);
    if (op == SEM_OP_SUB) return ask_sub_ok(l, r, out);
    if (op == SEM_OP_MUL) { if (!ask_mul_ok(l, r, &p)) return 0; *out = p; return 1; }
    if (op == SEM_OP_DIV) {
        if (!r) return 0;
        if (l == (-9223372036854775807LL - 1) && r == -1) return 0;
        *out = l / r; return 1;
    }
    if (op == SEM_OP_MOD) {
        if (!r) return 0;
        if (l == (-9223372036854775807LL - 1) && r == -1) return 0;
        *out = l % r; return 1;
    }
    if (op == SEM_OP_EQ) { *out = l == r; return 1; }
    if (op == SEM_OP_NE) { *out = l != r; return 1; }
    if (op == SEM_OP_LT) { *out = l < r; return 1; }
    if (op == SEM_OP_LE) { *out = l <= r; return 1; }
    if (op == SEM_OP_GT) { *out = l > r; return 1; }
    if (op == SEM_OP_GE) { *out = l >= r; return 1; }
    return 0;
}
static void ask_skip(AskVm *v) {
    for (;;) {
        while (ask_space(v->s[v->i])) v->i++;
        if (v->s[v->i] == '/' && v->s[v->i + 1] == '/') {
            v->i += 2;
            while (v->s[v->i] && v->s[v->i] != '\n') v->i++;
            continue;
        }
        if (v->s[v->i] == '/' && v->s[v->i + 1] == '*') {
            v->i += 2;
            while (v->s[v->i] && !(v->s[v->i] == '*' && v->s[v->i + 1] == '/')) v->i++;
            if (v->s[v->i]) v->i += 2;
            continue;
        }
        break;
    }
}
static int ask_kw(AskVm *v, const char *kw) {
    u32 n = 0, i;
    ask_skip(v);
    i = v->i;
    while (kw[n]) {
        if (v->s[i + n] != kw[n]) return 0;
        n++;
    }
    if (ask_id(v->s[i + n])) return 0;
    v->i = i + n;
    return 1;
}
static int ask_ident(AskVm *v, char *out) {
    u32 n = 0;
    ask_skip(v);
    if (!ask_id0(v->s[v->i])) return 0;
    while (ask_id(v->s[v->i]) && n + 1 < SEM_WORD) out[n++] = v->s[v->i++];
    while (ask_id(v->s[v->i])) v->i++;
    out[n] = 0;
    return n != 0;
}
static int ask_type(AskVm *v, u32 *ty) {
    char id[SEM_WORD];
    u32 save;
    ask_skip(v);
    save = v->i;
    if (!ask_ident(v, id)) { v->i = save; return 0; }
    if (sem_eq(id, "i64") || sem_eq(id, "int") || sem_eq(id, "long") || sem_eq(id, "bool")) { *ty = SEM_TY_I64; return 1; }
    if (sem_eq(id, "u32") || sem_eq(id, "unsigned")) { *ty = SEM_TY_U32; return 1; }
    v->i = save;
    return 0;
}
static int ask_find(AskEnv *e, const char *name) {
    u32 i;
    for (i = 0; i < e->n; i++) if (sem_eq(e->name[i], name)) return (int)i;
    return -1;
}
static int ask_bind(AskEnv *e, const char *name, i64 v, u32 ty) {
    int id = ask_find(e, name);
    if (id >= 0) {
        e->val[id] = ask_cast(v, ty ? ty : e->ty[id]);
        return 1;
    }
    if (e->n >= ASK_BIND_MAX) return 0;
    sem_copy(e->name[e->n], SEM_WORD, name);
    e->ty[e->n] = ty;
    e->val[e->n] = ask_cast(v, ty);
    e->n++;
    return 1;
}
static int ask_find_fn(AskVm *v, const char *name) {
    u32 i;
    for (i = 0; i < v->nfn; i++) if (sem_eq(v->fn[i].name, name)) return (int)i;
    return -1;
}
static int ask_src_ok(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) {
        if (n >= ASK_SRC_MAX) return 0;
        n++;
    }
    return n != 0;
}

static int ask_expr(AskVm *v, AskEnv *e, u32 calls, i64 *out);
static int ask_stmt(AskVm *v, AskEnv *e, u32 calls, i64 *ret, int *returned);
static int ask_block(AskVm *v, AskEnv *e, u32 calls, i64 *ret, int *returned);
static int ask_call(AskVm *v, AskEnv *e, u32 calls, const char *name, i64 *out);

static int ask_args_eval(AskVm *v, AskEnv *e, u32 calls, i64 *args, u32 *nargs) {
    *nargs = 0;
    ask_skip(v);
    if (v->s[v->i] == ')') return 1;
    for (;;) {
        if (*nargs >= ASK_PARAM_MAX) { v->err = SEM_CAPACITY; return 0; }
        if (!ask_expr(v, e, calls, &args[*nargs])) return 0;
        (*nargs)++;
        ask_skip(v);
        if (v->s[v->i] == ',') { v->i++; continue; }
        return v->s[v->i] == ')';
    }
}
static int ask_primary(AskVm *v, AskEnv *e, u32 calls, i64 *out) {
    char id[SEM_WORD], num[SEM_WORD];
    u32 n = 0;
    i64 val = 0;
    int slot;
    ask_skip(v);
    if (v->depth >= ASK_DEPTH_MAX) { v->err = SEM_CAPACITY; return 0; }
    v->depth++;
    if (v->s[v->i] == '(') {
        v->i++;
        if (!ask_expr(v, e, calls, out)) { v->depth--; return 0; }
        ask_skip(v);
        if (v->s[v->i] != ')') { v->err = SEM_INVALID; v->depth--; return 0; }
        v->i++;
        v->depth--;
        return 1;
    }
    if (v->s[v->i] == '-' || (v->s[v->i] >= '0' && v->s[v->i] <= '9')) {
        if (v->s[v->i] == '-') num[n++] = v->s[v->i++];
        if (v->s[v->i] < '0' || v->s[v->i] > '9') { v->err = SEM_INVALID; v->depth--; return 0; }
        while (v->s[v->i] >= '0' && v->s[v->i] <= '9' && n + 1 < SEM_WORD) num[n++] = v->s[v->i++];
        num[n] = 0;
        if (!sem_parse_i64(num, &val)) { v->err = SEM_INVALID; v->depth--; return 0; }
        *out = val;
        v->depth--;
        return 1;
    }
    if (!ask_ident(v, id)) { v->err = SEM_INVALID; v->depth--; return 0; }
    ask_skip(v);
    if (v->s[v->i] == '(') {
        v->i++;
        if (!ask_call(v, e, calls, id, out)) { v->depth--; return 0; }
        v->depth--;
        return 1;
    }
    slot = ask_find(e, id);
    if (slot < 0) { v->err = SEM_UNKNOWN; v->depth--; return 0; }
    *out = ask_cast(e->val[slot], e->ty[slot]);
    v->depth--;
    return 1;
}
static int ask_unary(AskVm *v, AskEnv *e, u32 calls, i64 *out) {
    i64 inner;
    ask_skip(v);
    if (v->s[v->i] == '+') { v->i++; return ask_unary(v, e, calls, out); }
    if (v->s[v->i] == '!') {
        v->i++;
        if (!ask_unary(v, e, calls, &inner)) return 0;
        *out = inner ? 0 : 1;
        return 1;
    }
    if (v->s[v->i] == '-') {
        v->i++;
        if (!ask_unary(v, e, calls, &inner)) return 0;
        if (!ask_sub_ok(0, inner, out)) { v->err = SEM_CAPACITY; return 0; }
        return 1;
    }
    return ask_primary(v, e, calls, out);
}
static int ask_mul(AskVm *v, AskEnv *e, u32 calls, i64 *out) {
    i64 right;
    u32 op;
    if (!ask_unary(v, e, calls, out)) return 0;
    for (;;) {
        ask_skip(v);
        if (v->s[v->i] == '*') op = SEM_OP_MUL;
        else if (v->s[v->i] == '/') op = SEM_OP_DIV;
        else if (v->s[v->i] == '%') op = SEM_OP_MOD;
        else break;
        v->i++;
        if (!ask_unary(v, e, calls, &right) || !ask_binop(op, *out, right, out)) {
            if (!v->err) v->err = SEM_INVALID;
            return 0;
        }
        *out = ask_cast(*out, SEM_TY_I64);
    }
    return 1;
}
static int ask_add(AskVm *v, AskEnv *e, u32 calls, i64 *out) {
    i64 right;
    u32 op;
    if (!ask_mul(v, e, calls, out)) return 0;
    for (;;) {
        ask_skip(v);
        if (v->s[v->i] == '+') op = SEM_OP_ADD;
        else if (v->s[v->i] == '-') op = SEM_OP_SUB;
        else break;
        v->i++;
        if (!ask_mul(v, e, calls, &right) || !ask_binop(op, *out, right, out)) {
            if (!v->err) v->err = SEM_CAPACITY;
            return 0;
        }
    }
    return 1;
}
static int ask_cmp(AskVm *v, AskEnv *e, u32 calls, i64 *out) {
    i64 right;
    u32 op;
    if (!ask_add(v, e, calls, out)) return 0;
    for (;;) {
        ask_skip(v);
        if (v->s[v->i] == '=' && v->s[v->i + 1] == '=') { op = SEM_OP_EQ; v->i += 2; }
        else if (v->s[v->i] == '!' && v->s[v->i + 1] == '=') { op = SEM_OP_NE; v->i += 2; }
        else if (v->s[v->i] == '<' && v->s[v->i + 1] == '=') { op = SEM_OP_LE; v->i += 2; }
        else if (v->s[v->i] == '>' && v->s[v->i + 1] == '=') { op = SEM_OP_GE; v->i += 2; }
        else if (v->s[v->i] == '<') { op = SEM_OP_LT; v->i++; }
        else if (v->s[v->i] == '>') { op = SEM_OP_GT; v->i++; }
        else break;
        if (!ask_add(v, e, calls, &right) || !ask_binop(op, *out, right, out)) {
            if (!v->err) v->err = SEM_INVALID;
            return 0;
        }
    }
    return 1;
}
static int ask_and(AskVm *v, AskEnv *e, u32 calls, i64 *out) {
    i64 right;
    if (!ask_cmp(v, e, calls, out)) return 0;
    for (;;) {
        ask_skip(v);
        if (!(v->s[v->i] == '&' && v->s[v->i + 1] == '&')) break;
        v->i += 2;
        if (!*out) {
            *out = 0;
            if (!ask_cmp(v, e, calls, &right)) return 0;
            continue;
        }
        if (!ask_cmp(v, e, calls, &right)) return 0;
        *out = right ? 1 : 0;
    }
    return 1;
}
static int ask_expr(AskVm *v, AskEnv *e, u32 calls, i64 *out) {
    i64 right;
    if (!ask_and(v, e, calls, out)) return 0;
    for (;;) {
        ask_skip(v);
        if (!(v->s[v->i] == '|' && v->s[v->i + 1] == '|')) break;
        v->i += 2;
        if (*out) {
            *out = 1;
            if (!ask_and(v, e, calls, &right)) return 0;
            continue;
        }
        if (!ask_and(v, e, calls, &right)) return 0;
        *out = right ? 1 : 0;
    }
    return 1;
}

static int ask_skip_stmt(AskVm *v);

static int ask_skip_balanced(AskVm *v, char open, char close) {
    u32 depth;
    ask_skip(v);
    if (v->s[v->i] != open) return 0;
    v->i++;
    depth = 1;
    while (v->s[v->i] && depth) {
        if (v->s[v->i] == '/' && v->s[v->i + 1] == '/') {
            v->i += 2;
            while (v->s[v->i] && v->s[v->i] != '\n') v->i++;
            continue;
        }
        if (v->s[v->i] == '/' && v->s[v->i + 1] == '*') {
            v->i += 2;
            while (v->s[v->i] && !(v->s[v->i] == '*' && v->s[v->i + 1] == '/')) v->i++;
            if (v->s[v->i]) v->i += 2;
            continue;
        }
        if (v->s[v->i] == open) depth++;
        else if (v->s[v->i] == close) depth--;
        v->i++;
    }
    return depth == 0;
}
static int ask_skip_stmt(AskVm *v) {
    ask_skip(v);
    if (!v->s[v->i]) return 0;
    if (v->s[v->i] == '{') return ask_skip_balanced(v, '{', '}');
    if (ask_kw(v, "return")) {
        while (v->s[v->i] && v->s[v->i] != ';') v->i++;
        if (v->s[v->i] == ';') v->i++;
        return 1;
    }
    if (ask_kw(v, "if")) {
        if (!ask_skip_balanced(v, '(', ')')) return 0;
        if (!ask_skip_stmt(v)) return 0;
        if (ask_kw(v, "else") && !ask_skip_stmt(v)) return 0;
        return 1;
    }
    if (ask_kw(v, "while")) {
        if (!ask_skip_balanced(v, '(', ')')) return 0;
        return ask_skip_stmt(v);
    }
    if (ask_kw(v, "for")) {
        if (!ask_skip_balanced(v, '(', ')')) return 0;
        return ask_skip_stmt(v);
    }
    while (v->s[v->i] && v->s[v->i] != ';') v->i++;
    if (v->s[v->i] == ';') v->i++;
    return 1;
}

static int ask_stmt_or_block(AskVm *v, AskEnv *e, u32 calls, i64 *ret, int *returned) {
    ask_skip(v);
    if (v->s[v->i] == '{') return ask_block(v, e, calls, ret, returned);
    return ask_stmt(v, e, calls, ret, returned);
}

static int ask_assign_or_decl(AskVm *v, AskEnv *e, u32 calls) {
    char id[SEM_WORD];
    u32 ty = SEM_TY_I64, save;
    i64 val = 0;
    save = v->i;
    if (ask_type(v, &ty) && ask_ident(v, id)) {
        if (ask_find(e, id) >= 0) { v->err = SEM_INVALID; return 0; }
        ask_skip(v);
        if (v->s[v->i] == '=') {
            v->i++;
            if (!ask_expr(v, e, calls, &val)) return 0;
        }
        ask_skip(v);
        if (v->s[v->i] != ';') { v->err = SEM_INVALID; return 0; }
        v->i++;
        if (!ask_bind(e, id, val, ty)) { v->err = SEM_CAPACITY; return 0; }
        return 1;
    }
    v->i = save;
    if (!ask_ident(v, id)) { v->err = SEM_INVALID; return 0; }
    ask_skip(v);
    if (v->s[v->i] == '=') {
        if (ask_find(e, id) < 0) { v->err = SEM_UNKNOWN; return 0; }
        v->i++;
        if (!ask_expr(v, e, calls, &val)) return 0;
        ask_skip(v);
        if (v->s[v->i] != ';') { v->err = SEM_INVALID; return 0; }
        v->i++;
        return ask_bind(e, id, val, 0);
    }
    if (v->s[v->i] == '(') {
        i64 unused = 0;
        v->i++;
        if (!ask_call(v, e, calls, id, &unused)) return 0;
        ask_skip(v);
        if (v->s[v->i] == ';') v->i++;
        return 1;
    }
    v->err = SEM_INVALID;
    return 0;
}

static int ask_for(AskVm *v, AskEnv *e, u32 calls, i64 *ret, int *returned) {
    char id[SEM_WORD];
    u32 ty = SEM_TY_I64, save, steps, head;
    i64 val = 0, cond = 0;
    ask_skip(v);
    if (v->s[v->i] != '(') { v->err = SEM_INVALID; return 0; }
    v->i++;
    ask_skip(v);
    if (v->s[v->i] != ';') {
        save = v->i;
        if (ask_type(v, &ty) && ask_ident(v, id)) {
            if (ask_find(e, id) >= 0) { v->err = SEM_INVALID; return 0; }
            val = 0;
            ask_skip(v);
            if (v->s[v->i] == '=') {
                v->i++;
                if (!ask_expr(v, e, calls, &val)) return 0;
            }
            if (!ask_bind(e, id, val, ty)) { v->err = SEM_CAPACITY; return 0; }
        } else {
            v->i = save;
            if (!ask_ident(v, id) || ask_find(e, id) < 0) { v->err = SEM_UNKNOWN; return 0; }
            ask_skip(v);
            if (v->s[v->i] != '=') { v->err = SEM_INVALID; return 0; }
            v->i++;
            if (!ask_expr(v, e, calls, &val) || !ask_bind(e, id, val, 0)) return 0;
        }
    }
    ask_skip(v);
    if (v->s[v->i] != ';') { v->err = SEM_INVALID; return 0; }
    v->i++;
    head = v->i;
    steps = 0;
    for (;;) {
        v->i = head;
        ask_skip(v);
        if (v->s[v->i] == ';') cond = 1;
        else if (!ask_expr(v, e, calls, &cond)) return 0;
        ask_skip(v);
        if (v->s[v->i] != ';') { v->err = SEM_INVALID; return 0; }
        v->i++;
        save = v->i;
        ask_skip(v);
        while (v->s[v->i] && v->s[v->i] != ')') v->i++;
        if (v->s[v->i] != ')') { v->err = SEM_INVALID; return 0; }
        v->i++;
        if (!cond) {
            if (!ask_skip_stmt(v)) return 0;
            break;
        }
        if (steps >= ASK_LOOP_MAX) { v->err = SEM_CAPACITY; return 0; }
        if (!ask_stmt_or_block(v, e, calls, ret, returned)) return 0;
        if (*returned) {
            /* Skip remaining update/body if return happened inside body. */
            break;
        }
        v->i = save;
        ask_skip(v);
        if (v->s[v->i] != ')') {
            if (!ask_ident(v, id) || ask_find(e, id) < 0) { v->err = SEM_UNKNOWN; return 0; }
            ask_skip(v);
            if (v->s[v->i] != '=') { v->err = SEM_INVALID; return 0; }
            v->i++;
            if (!ask_expr(v, e, calls, &val) || !ask_bind(e, id, val, 0)) return 0;
        }
        ask_skip(v);
        if (v->s[v->i] != ')') { v->err = SEM_INVALID; return 0; }
        v->i++;
        steps++;
    }
    return 1;
}

static int ask_stmt(AskVm *v, AskEnv *e, u32 calls, i64 *ret, int *returned) {
    i64 cond = 0;
    u32 steps, head;
    ask_skip(v);
    if (v->s[v->i] == '{') return ask_block(v, e, calls, ret, returned);
    if (ask_kw(v, "return")) {
        if (!ask_expr(v, e, calls, ret)) return 0;
        ask_skip(v);
        if (v->s[v->i] == ';') v->i++;
        *returned = 1;
        return 1;
    }
    if (ask_kw(v, "if")) {
        ask_skip(v);
        if (v->s[v->i] != '(') { v->err = SEM_INVALID; return 0; }
        v->i++;
        if (!ask_expr(v, e, calls, &cond)) return 0;
        ask_skip(v);
        if (v->s[v->i] != ')') { v->err = SEM_INVALID; return 0; }
        v->i++;
        if (cond) {
            if (!ask_stmt_or_block(v, e, calls, ret, returned)) return 0;
            if (ask_kw(v, "else") && !ask_skip_stmt(v)) return 0;
        } else {
            if (!ask_skip_stmt(v)) return 0;
            if (ask_kw(v, "else") && !ask_stmt_or_block(v, e, calls, ret, returned)) return 0;
        }
        return 1;
    }
    if (ask_kw(v, "while")) {
        ask_skip(v);
        if (v->s[v->i] != '(') { v->err = SEM_INVALID; return 0; }
        v->i++;
        head = v->i;
        steps = 0;
        for (;;) {
            v->i = head;
            if (!ask_expr(v, e, calls, &cond)) return 0;
            ask_skip(v);
            if (v->s[v->i] != ')') { v->err = SEM_INVALID; return 0; }
            v->i++;
            if (!cond) {
                if (!ask_skip_stmt(v)) return 0;
                break;
            }
            if (steps >= ASK_LOOP_MAX) { v->err = SEM_CAPACITY; return 0; }
            if (!ask_stmt_or_block(v, e, calls, ret, returned)) return 0;
            if (*returned) break;
            steps++;
        }
        return 1;
    }
    if (ask_kw(v, "for")) return ask_for(v, e, calls, ret, returned);
    return ask_assign_or_decl(v, e, calls);
}

static int ask_block(AskVm *v, AskEnv *e, u32 calls, i64 *ret, int *returned) {
    ask_skip(v);
    if (v->s[v->i] != '{') { v->err = SEM_INVALID; return 0; }
    v->i++;
    ask_skip(v);
    if (v->s[v->i] == '}') { v->err = SEM_INVALID; return 0; }
    while (v->s[v->i] && v->s[v->i] != '}') {
        if (!*returned) {
            if (!ask_stmt(v, e, calls, ret, returned)) return 0;
        } else if (!ask_skip_stmt(v)) {
            return 0;
        }
        ask_skip(v);
    }
    if (v->s[v->i] != '}') { v->err = SEM_INVALID; return 0; }
    v->i++;
    return 1;
}

static int ask_params_sig(AskVm *v, AskFn *fn) {
    char id[SEM_WORD];
    u32 ty;
    fn->nparam = 0;
    ask_skip(v);
    if (v->s[v->i] == ')') return 1;
    if (ask_kw(v, "void")) {
        ask_skip(v);
        return v->s[v->i] == ')';
    }
    for (;;) {
        ty = SEM_TY_I64;
        ask_type(v, &ty);
        if (!ask_ident(v, id)) return 0;
        if (fn->nparam >= ASK_PARAM_MAX) { v->err = SEM_CAPACITY; return 0; }
        sem_copy(fn->pname[fn->nparam], SEM_WORD, id);
        fn->ptype[fn->nparam] = ty;
        fn->nparam++;
        ask_skip(v);
        if (v->s[v->i] == ',') { v->i++; continue; }
        return v->s[v->i] == ')';
    }
}
static int ask_try_sig(AskVm *v, AskFn *fn) {
    u32 ty = SEM_TY_I64, save, depth;
    gv_zero(fn, sizeof *fn);
    ask_skip(v);
    save = v->i;
    ask_type(v, &ty);
    if (!ask_ident(v, fn->name)) { v->i = save; return 0; }
    ask_skip(v);
    if (v->s[v->i] != '(') { v->i = save; return 0; }
    v->i++;
    if (!ask_params_sig(v, fn)) { v->i = save; return 0; }
    ask_skip(v);
    if (v->s[v->i] != ')') { v->i = save; return 0; }
    v->i++;
    ask_skip(v);
    if (v->s[v->i] != '{') { v->i = save; return 0; }
    fn->rty = ty;
    fn->body0 = v->i;
    v->i++;
    depth = 1;
    while (v->s[v->i] && depth) {
        if (v->s[v->i] == '/' && v->s[v->i + 1] == '/') {
            v->i += 2;
            while (v->s[v->i] && v->s[v->i] != '\n') v->i++;
            continue;
        }
        if (v->s[v->i] == '/' && v->s[v->i + 1] == '*') {
            v->i += 2;
            while (v->s[v->i] && !(v->s[v->i] == '*' && v->s[v->i + 1] == '/')) v->i++;
            if (v->s[v->i]) v->i += 2;
            continue;
        }
        if (v->s[v->i] == '{') depth++;
        else if (v->s[v->i] == '}') depth--;
        v->i++;
    }
    if (depth) { v->err = SEM_INVALID; return 0; }
    fn->body1 = v->i;
    return 1;
}
static int ask_load_fns(AskVm *v) {
    u32 at;
    AskFn fn;
    v->nfn = 0;
    for (at = 0; v->s[at]; at++) {
        v->i = at;
        v->err = 0;
        if (!ask_try_sig(v, &fn)) continue;
        if (v->nfn >= ASK_FN_MAX) { v->err = SEM_CAPACITY; return 0; }
        v->fn[v->nfn++] = fn;
        at = v->i ? v->i - 1 : 0;
    }
    return v->nfn != 0;
}

static int ask_exec_fn(AskVm *v, int fn, const i64 *args, u32 nargs, u32 calls, i64 *out) {
    AskEnv env;
    u32 i, save;
    i64 ret = 0;
    int returned = 0;
    if (fn < 0 || (u32)fn >= v->nfn) return SEM_UNKNOWN;
    if (nargs != v->fn[fn].nparam) return SEM_INVALID;
    if (nargs && !args) return SEM_INVALID;
    if (calls >= ASK_CALL_MAX) return SEM_CAPACITY;
    gv_zero(&env, sizeof env);
    for (i = 0; i < nargs; i++) {
        if (!ask_bind(&env, v->fn[fn].pname[i], args[i], v->fn[fn].ptype[i])) return SEM_CAPACITY;
    }
    save = v->i;
    v->i = v->fn[fn].body0;
    if (!ask_block(v, &env, calls + 1, &ret, &returned) || !returned) {
        v->i = save;
        return v->err ? v->err : SEM_UNKNOWN;
    }
    v->i = save;
    *out = ask_cast(ret, v->fn[fn].rty ? v->fn[fn].rty : SEM_TY_I64);
    return SEM_OK;
}

static int ask_call(AskVm *v, AskEnv *e, u32 calls, const char *name, i64 *out) {
    i64 args[ASK_PARAM_MAX];
    u32 nargs = 0;
    int fn, rc;
    if (!ask_args_eval(v, e, calls, args, &nargs)) { if (!v->err) v->err = SEM_INVALID; return 0; }
    ask_skip(v);
    if (v->s[v->i] != ')') { v->err = SEM_INVALID; return 0; }
    v->i++;
    fn = ask_find_fn(v, name);
    if (fn < 0) { v->err = SEM_UNKNOWN; return 0; }
    rc = ask_exec_fn(v, fn, args, nargs, calls, out);
    if (rc != SEM_OK) { v->err = rc; return 0; }
    return 1;
}

static int ask_indep_eval(const char *src, const i64 *args, u32 nargs, i64 *out) {
    AskVm vm;
    int rc;
    if (!ask_src_ok(src) || !out) return SEM_INVALID;
    gv_zero(&vm, sizeof vm);
    vm.s = src;
    if (!ask_load_fns(&vm)) return vm.err ? vm.err : SEM_UNKNOWN;
    rc = ask_exec_fn(&vm, 0, args, nargs, 0, out);
    return rc;
}

static u32 ask_graph_nparam(const SemGraph *g) {
    u32 n = 0;
    int p;
    if (!g || !g->count || g->node[0].kind != SEM_FUNCTION) return 0;
    p = g->node[0].b;
    while (p >= 0 && (u32)p < g->count && g->node[p].kind == SEM_VARIABLE && n < ASK_PARAM_MAX) {
        n++;
        p = g->node[p].c;
    }
    return n;
}

static int masm_src_eval(const char *source, const i64 *args, u32 nargs, i64 *out);

#define ASK_WRAP_MAX 4096
#define ASK_VAR_MAX 4

typedef struct {
    char name[ASK_VAR_MAX][SEM_WORD];
    i64 val[ASK_VAR_MAX];
    u32 n;
    int bound;
} AskVars;

static int ask_kw_name(const char *id) {
    return sem_eq(id, "if") || sem_eq(id, "else") || sem_eq(id, "while") || sem_eq(id, "for") ||
           sem_eq(id, "return") || sem_eq(id, "int") || sem_eq(id, "i64") || sem_eq(id, "u32") ||
           sem_eq(id, "unsigned") || sem_eq(id, "long") || sem_eq(id, "bool") || sem_eq(id, "void") ||
           sem_eq(id, "true") || sem_eq(id, "false") || sem_eq(id, "and") || sem_eq(id, "or") ||
           sem_eq(id, "not") || sem_eq(id, "let") || sem_eq(id, "where") || sem_eq(id, "with");
}
static int ask_type_name(const char *id) {
    return sem_eq(id, "i64") || sem_eq(id, "int") || sem_eq(id, "long") || sem_eq(id, "bool") ||
           sem_eq(id, "u32") || sem_eq(id, "unsigned");
}
static void ask_trim_span(const char *s, u32 *a, u32 *b) {
    while (*a < *b && ask_space(s[*a])) (*a)++;
    while (*b > *a && (ask_space(s[*b - 1]) || s[*b - 1] == '?')) (*b)--;
}
static int ask_put_ch(char *out, u32 cap, u32 *n, char c) {
    if (*n + 1 >= cap) return 0;
    out[(*n)++] = c;
    out[*n] = 0;
    return 1;
}
static int ask_put_str(char *out, u32 cap, u32 *n, const char *s) {
    if (!s) return 1;
    while (*s) {
        if (!ask_put_ch(out, cap, n, *s)) return 0;
        s++;
    }
    return 1;
}
static int ask_put_span(char *out, u32 cap, u32 *n, const char *s, u32 a, u32 b) {
    while (a < b) {
        if (!ask_put_ch(out, cap, n, s[a])) return 0;
        a++;
    }
    return 1;
}
static int ask_var_slot(AskVars *v, const char *name) {
    u32 i;
    for (i = 0; i < v->n; i++) if (sem_eq(v->name[i], name)) return (int)i;
    return -1;
}
static int ask_var_add(AskVars *v, const char *name) {
    if (ask_var_slot(v, name) >= 0) return 1;
    if (v->n >= ASK_VAR_MAX) return 0;
    sem_copy(v->name[v->n], SEM_WORD, name);
    v->val[v->n] = 0;
    v->n++;
    return 1;
}
static int ask_scan_ident(const char *s, u32 *i, char *out) {
    u32 n = 0;
    if (!ask_id0(s[*i])) return 0;
    while (ask_id(s[*i]) && n + 1 < SEM_WORD) out[n++] = s[(*i)++];
    while (ask_id(s[*i])) (*i)++;
    out[n] = 0;
    return n != 0;
}
static int ask_unsupported_expr_ch(const char *s, u32 i) {
    char c = s[i];
    if (c == '"' || c == '\'' || c == '[' || c == ']' || c == '~' || c == '^' || c == ':' ||
        c == '?' || c == '{' || c == '}' || c == '@' || c == '#')
        return 1;
    if (c == '&' && s[i + 1] != '&') return 1;
    if (c == '|' && s[i + 1] != '|') return 1;
    if (c == '<' && s[i + 1] == '<') return 1;
    if (c == '>' && s[i + 1] == '>') return 1;
    return 0;
}
static int ask_collect_expr_vars(const char *s, u32 a, u32 b, AskVars *vars) {
    char id[SEM_WORD];
    u32 i = a, j;
    vars->n = 0;
    while (i < b) {
        if (ask_space(s[i])) { i++; continue; }
        if (s[i] == '/' && i + 1 < b && (s[i + 1] == '/' || s[i + 1] == '*')) return 0;
        if ((s[i] == '&' && i + 1 < b && s[i + 1] == '&') ||
            (s[i] == '|' && i + 1 < b && s[i + 1] == '|') ||
            (s[i] == '=' && i + 1 < b && s[i + 1] == '=') ||
            (s[i] == '!' && i + 1 < b && s[i + 1] == '=') ||
            (s[i] == '<' && i + 1 < b && s[i + 1] == '=') ||
            (s[i] == '>' && i + 1 < b && s[i + 1] == '=')) {
            i += 2;
            continue;
        }
        if (ask_unsupported_expr_ch(s, i) && s[i] != '?') return 0;
        if (s[i] >= '0' && s[i] <= '9') {
            while (i < b && s[i] >= '0' && s[i] <= '9') i++;
            continue;
        }
        if (ask_id0(s[i])) {
            if (!ask_scan_ident(s, &i, id)) return 0;
            if (ask_kw_name(id)) return 0;
            j = i;
            while (j < b && ask_space(s[j])) j++;
            if (j < b && s[j] == '(') return 0;
            if (!ask_var_add(vars, id)) return 0;
            continue;
        }
        i++;
    }
    return 1;
}
static int ask_has_semi_stmt(const char *s, u32 a, u32 b) {
    u32 i;
    int depth = 0;
    for (i = a; i < b; i++) {
        if (s[i] == '{') depth++;
        else if (s[i] == '}') { if (depth) depth--; }
        else if (s[i] == ';' && depth == 0) return 1;
    }
    return 0;
}
static int ask_starts_type(const char *s, u32 a, u32 b) {
    char id[SEM_WORD];
    u32 i = a;
    while (i < b && ask_space(s[i])) i++;
    if (!ask_scan_ident(s, &i, id)) return 0;
    return ask_type_name(id);
}
static int ask_has_return_kw(const char *s, u32 a, u32 b) {
    u32 i;
    for (i = a; i < b; i++) {
        if (i > a && ask_id(s[i - 1])) continue;
        if (s[i] == 'r' && s[i + 1] == 'e' && s[i + 2] == 't' && s[i + 3] == 'u' &&
            s[i + 4] == 'r' && s[i + 5] == 'n' && (i + 6 >= b || !ask_id(s[i + 6])))
            return 1;
    }
    return 0;
}
static u32 ask_last_top_semi(const char *s, u32 a, u32 b) {
    u32 i, last = 0xffffffffu;
    int depth = 0;
    for (i = a; i < b; i++) {
        if (s[i] == '{') depth++;
        else if (s[i] == '}') { if (depth) depth--; }
        else if (s[i] == ';' && depth == 0) last = i;
    }
    return last;
}
static int ask_find_word(const char *s, u32 a, u32 b, const char *kw, u32 *at) {
    u32 i, n, k;
    for (i = a; i < b; i++) {
        if (i > a && ask_id(s[i - 1])) continue;
        n = 0;
        k = i;
        while (kw[n] && k < b) {
            char c = s[k];
            if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
            if (c != kw[n]) break;
            n++;
            k++;
        }
        if (!kw[n] && (k >= b || !ask_id(s[k]))) { *at = i; return 1; }
    }
    return 0;
}
static int ask_strip_prefix(const char *s, u32 *a, u32 b) {
    static const char *prefs[] = {
        "the value of", "value of", "what is", "what's", "calculate", "compute",
        "evaluate", "eval", 0
    };
    u32 p, n, i, save;
    for (p = 0; prefs[p]; p++) {
        i = *a;
        n = 0;
        save = i;
        while (prefs[p][n] && i < b) {
            char c = s[i];
            if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
            if (c != prefs[p][n]) break;
            n++;
            i++;
        }
        if (!prefs[p][n] && (i >= b || !ask_id(s[i]))) {
            while (i < b && ask_space(s[i])) i++;
            if (i < b && s[i] == ':') i++;
            while (i < b && ask_space(s[i])) i++;
            *a = i;
            return 1;
        }
        (void)save;
    }
    return 0;
}
static int ask_parse_bind_list(const char *s, u32 a, u32 b, AskVars *vars) {
    char id[SEM_WORD];
    u32 i = a;
    i64 v;
    vars->n = 0;
    vars->bound = 1;
    while (i < b) {
        while (i < b && (ask_space(s[i]) || s[i] == ',' || s[i] == ';')) i++;
        if (i >= b) break;
        if ((s[i] == 'a' || s[i] == 'A') && (s[i + 1] == 'n' || s[i + 1] == 'N') &&
            (s[i + 2] == 'd' || s[i + 2] == 'D') && (i + 3 >= b || !ask_id(s[i + 3]))) {
            i += 3;
            continue;
        }
        if (!ask_scan_ident(s, &i, id) || ask_kw_name(id)) return 0;
        while (i < b && ask_space(s[i])) i++;
        if (i >= b || s[i] != '=') return 0;
        i++;
        while (i < b && ask_space(s[i])) i++;
        {
            char num[SEM_WORD];
            u32 n = 0;
            if (i < b && s[i] == '-') num[n++] = s[i++];
            if (i >= b || s[i] < '0' || s[i] > '9') return 0;
            while (i < b && s[i] >= '0' && s[i] <= '9' && n + 1 < SEM_WORD) num[n++] = s[i++];
            num[n] = 0;
            if (!sem_parse_i64(num, &v)) return 0;
        }
        if (ask_var_slot(vars, id) >= 0) return 0;
        if (!ask_var_add(vars, id)) return 0;
        vars->val[vars->n - 1] = v;
    }
    return vars->n != 0;
}
static int ask_leading_binds(const char *s, u32 *a, u32 b, AskVars *vars) {
    char id[SEM_WORD];
    u32 i = *a, save, nbind = 0;
    i64 v;
    vars->n = 0;
    vars->bound = 0;
    for (;;) {
        save = i;
        while (i < b && ask_space(s[i])) i++;
        if (i >= b || !ask_scan_ident(s, &i, id) || ask_kw_name(id) || ask_type_name(id)) break;
        while (i < b && ask_space(s[i])) i++;
        if (i >= b || s[i] != '=') { i = save; break; }
        i++;
        while (i < b && ask_space(s[i])) i++;
        {
            char num[SEM_WORD];
            u32 n = 0;
            if (i < b && s[i] == '-') num[n++] = s[i++];
            if (i >= b || s[i] < '0' || s[i] > '9') { i = save; break; }
            while (i < b && s[i] >= '0' && s[i] <= '9' && n + 1 < SEM_WORD) num[n++] = s[i++];
            num[n] = 0;
            if (!sem_parse_i64(num, &v)) { i = save; break; }
        }
        while (i < b && ask_space(s[i])) i++;
        if (i < b && (s[i] == ';' || s[i] == ',')) i++;
        else if (i < b && ask_id0(s[i])) { /* allow "x=1 y=2 expr" */ }
        else if (i < b) { i = save; break; }
        if (ask_var_slot(vars, id) >= 0) return 0;
        if (!ask_var_add(vars, id)) return 0;
        vars->val[vars->n - 1] = v;
        nbind++;
        *a = i;
    }
    if (nbind) vars->bound = 1;
    return 1;
}
static int ask_code_like(const char *s, u32 a, u32 b) {
    u32 i;
    int digit = 0, op = 0, ident = 0, words = 0, inword = 0;
    if (a >= b) return 0;
    for (i = a; i < b; i++) {
        char c = s[i];
        if (c >= '0' && c <= '9') digit = 1;
        if (c == '+' || c == '-' || c == '*' || c == '/' || c == '%' || c == '(' || c == ')' ||
            c == '<' || c == '>' || c == '=' || c == '!' || c == '&' || c == '|')
            op = 1;
        if (ask_id0(c)) ident = 1;
        if (ask_id(c)) {
            if (!inword) { words++; inword = 1; }
        } else inword = 0;
    }
    if (!op && words > 1) return 0;
    if (words >= 5 && !op) return 0;
    return digit || op || ident;
}
static int ask_wrap_expr(const char *expr, u32 a, u32 b, AskVars *vars, char *wrap, u32 cap) {
    u32 n = 0, i;
    wrap[0] = 0;
    if (!ask_put_str(wrap, cap, &n, "i64 ask_wrap(")) return 0;
    for (i = 0; i < vars->n; i++) {
        if (i && !ask_put_str(wrap, cap, &n, ", ")) return 0;
        if (!ask_put_str(wrap, cap, &n, "i64 ")) return 0;
        if (!ask_put_str(wrap, cap, &n, vars->name[i])) return 0;
    }
    if (!ask_put_str(wrap, cap, &n, ") { return (")) return 0;
    if (!ask_put_span(wrap, cap, &n, expr, a, b)) return 0;
    if (!ask_put_str(wrap, cap, &n, "); }")) return 0;
    return 1;
}
static int ask_wrap_stmt(const char *s, u32 a, u32 b, char *wrap, u32 cap) {
    u32 n = 0, last, ta, tb;
    wrap[0] = 0;
    if (!ask_put_str(wrap, cap, &n, "i64 ask_wrap() { ")) return 0;
    if (ask_has_return_kw(s, a, b)) {
        if (!ask_put_span(wrap, cap, &n, s, a, b)) return 0;
        if (!ask_put_str(wrap, cap, &n, " }")) return 0;
        return 1;
    }
    last = ask_last_top_semi(s, a, b);
    if (last != 0xffffffffu) {
        ta = last + 1;
        tb = b;
        ask_trim_span(s, &ta, &tb);
        if (ta >= tb) return 0;
        if (!ask_put_span(wrap, cap, &n, s, a, last + 1)) return 0;
        if (!ask_put_str(wrap, cap, &n, " return (")) return 0;
        if (!ask_put_span(wrap, cap, &n, s, ta, tb)) return 0;
        if (!ask_put_str(wrap, cap, &n, "); }")) return 0;
        return 1;
    }
    return 0;
}
static int ask_ir_eval_src(const char *src, const i64 *args, u32 nargs, i64 *out) {
    SemGraph *g;
    int rc;
    u32 nparam;
    g = (SemGraph *)gv_alloc(sizeof(SemGraph));
    if (!g) return SEM_CAPACITY;
    rc = gv3_ast_parse(src, g);
    if (rc != SEM_OK) { gv_free(g); return rc; }
    rc = gv3_program_resolve(g);
    if (rc != SEM_OK) { gv_free(g); return rc; }
    nparam = ask_graph_nparam(g);
    if (nargs != nparam) { gv_free(g); return SEM_INVALID; }
    rc = gv3_program_eval_n(g, args, nargs, out);
    gv_free(g);
    return rc;
}
static int ask_indep_expr(const char *expr, AskVars *vars, i64 *out) {
    AskVm vm;
    AskEnv env;
    u32 i;
    gv_zero(&vm, sizeof vm);
    gv_zero(&env, sizeof env);
    vm.s = expr;
    for (i = 0; i < vars->n; i++) {
        if (!ask_bind(&env, vars->name[i], vars->val[i], SEM_TY_I64)) return SEM_CAPACITY;
    }
    if (!ask_expr(&vm, &env, 0, out)) return vm.err ? vm.err : SEM_INVALID;
    ask_skip(&vm);
    if (vm.s[vm.i] == ';') { vm.i++; ask_skip(&vm); }
    if (vm.s[vm.i]) return SEM_INVALID;
    return SEM_OK;
}
static int ask_indep_stmt(const char *src, i64 *out) {
    AskVm vm;
    AskEnv env;
    i64 ret = 0, expr = 0;
    int returned = 0;
    u32 save;
    gv_zero(&vm, sizeof vm);
    gv_zero(&env, sizeof env);
    vm.s = src;
    for (;;) {
        ask_skip(&vm);
        if (!vm.s[vm.i]) break;
        save = vm.i;
        vm.err = 0;
        if (ask_stmt(&vm, &env, 0, &ret, &returned)) {
            if (returned) { *out = ret; return SEM_OK; }
            continue;
        }
        vm.i = save;
        vm.err = 0;
        if (!ask_expr(&vm, &env, 0, &expr)) return vm.err ? vm.err : SEM_INVALID;
        ask_skip(&vm);
        if (vm.s[vm.i] == ';') { vm.i++; ask_skip(&vm); }
        if (vm.s[vm.i]) return SEM_INVALID;
        *out = expr;
        return SEM_OK;
    }
    return returned ? (*out = ret, SEM_OK) : SEM_INVALID;
}
static int ask_bind_args(AskVars *vars, const i64 *args, u32 nargs) {
    u32 i;
    if (nargs != vars->n) return 0;
    if (nargs && !args) return 0;
    for (i = 0; i < nargs; i++) vars->val[i] = args[i];
    vars->bound = 1;
    return 1;
}
static int ask_eval_open(const char *text, const i64 *args, u32 nargs, int args_given, i64 *out, int *took) {
    AskVars vars, exprvars;
    char *wrap;
    const char *s;
    u32 a = 0, b, where_at = 0, expr_a, expr_b, i;
    i64 ir = 0, indep = 0;
    int rc, stmt;
    if (took) *took = 0;
    if (!text || !out) return SEM_INVALID;
    s = text;
    b = 0;
    while (s[b]) {
        if (b >= ASK_SRC_MAX) return SEM_CAPACITY;
        b++;
    }
    ask_trim_span(s, &a, &b);
    if (a >= b) return SEM_INVALID;
    ask_strip_prefix(s, &a, b);
    ask_trim_span(s, &a, &b);
    if (a >= b) return SEM_INVALID;
    gv_zero(&vars, sizeof vars);
    gv_zero(&exprvars, sizeof exprvars);
    if (ask_find_word(s, a, b, "where", &where_at)) {
        expr_a = a;
        expr_b = where_at;
        ask_trim_span(s, &expr_a, &expr_b);
        if (!ask_parse_bind_list(s, where_at + 5, b, &vars)) return SEM_INVALID;
        a = expr_a;
        b = expr_b;
    } else if (ask_find_word(s, a, b, "with", &where_at)) {
        expr_a = a;
        expr_b = where_at;
        ask_trim_span(s, &expr_a, &expr_b);
        if (!ask_parse_bind_list(s, where_at + 4, b, &vars)) return SEM_INVALID;
        a = expr_a;
        b = expr_b;
    } else if (!ask_leading_binds(s, &a, b, &vars)) {
        return SEM_INVALID;
    }
    ask_trim_span(s, &a, &b);
    if (a >= b) return SEM_INVALID;
    if (!ask_code_like(s, a, b)) return SEM_UNKNOWN;
    if (took) *took = 1;
    stmt = ask_starts_type(s, a, b) || ask_has_return_kw(s, a, b);
    if (!stmt) {
        while (b > a && s[b - 1] == ';') {
            b--;
            ask_trim_span(s, &a, &b);
        }
        if (a >= b) return SEM_INVALID;
        stmt = ask_has_semi_stmt(s, a, b);
    }
    wrap = (char *)gv_alloc(ASK_WRAP_MAX);
    if (!wrap) return SEM_CAPACITY;
    wrap[0] = 0;
    if (!stmt) {
        char *tmp;
        if (!ask_collect_expr_vars(s, a, b, &exprvars)) { gv_free(wrap); return SEM_INVALID; }
        if (vars.bound) {
            if (exprvars.n != vars.n) { gv_free(wrap); return SEM_INVALID; }
            for (i = 0; i < exprvars.n; i++) {
                int slot = ask_var_slot(&vars, exprvars.name[i]);
                if (slot < 0) { gv_free(wrap); return SEM_UNKNOWN; }
                exprvars.val[i] = vars.val[slot];
            }
            exprvars.bound = 1;
        } else if (args_given) {
            if (!ask_bind_args(&exprvars, args, nargs)) { gv_free(wrap); return SEM_INVALID; }
        } else if (exprvars.n) {
            gv_free(wrap);
            return SEM_UNKNOWN;
        } else if (args_given && nargs) {
            gv_free(wrap);
            return SEM_INVALID;
        }
        if (!ask_wrap_expr(s, a, b, &exprvars, wrap, ASK_WRAP_MAX)) { gv_free(wrap); return SEM_CAPACITY; }
        rc = ask_ir_eval_src(wrap, exprvars.n ? exprvars.val : 0, exprvars.n, &ir);
        gv_free(wrap);
        if (rc != SEM_OK) return rc;
        tmp = (char *)gv_alloc((u64)(b - a) + 1);
        if (!tmp) return SEM_CAPACITY;
        for (i = 0; i < b - a; i++) tmp[i] = s[a + i];
        tmp[b - a] = 0;
        rc = ask_indep_expr(tmp, &exprvars, &indep);
        gv_free(tmp);
        if (rc != SEM_OK) return rc;
        if (ir != indep) return SEM_CONFLICT;
        *out = ir;
        return SEM_OK;
    }
    if (args_given && nargs) { gv_free(wrap); return SEM_INVALID; }
    if (vars.bound) { gv_free(wrap); return SEM_INVALID; }
    {
        char *body = (char *)gv_alloc((u64)(b - a) + 1);
        if (!body) { gv_free(wrap); return SEM_CAPACITY; }
        for (i = 0; i < b - a; i++) body[i] = s[a + i];
        body[b - a] = 0;
        if (!ask_wrap_stmt(body, 0, b - a, wrap, ASK_WRAP_MAX)) { gv_free(body); gv_free(wrap); return SEM_INVALID; }
        rc = ask_ir_eval_src(wrap, 0, 0, &ir);
        if (rc != SEM_OK) { gv_free(body); gv_free(wrap); return rc; }
        rc = ask_indep_stmt(body, &indep);
        gv_free(body);
        gv_free(wrap);
        if (rc != SEM_OK) return rc;
        if (ir != indep) return SEM_CONFLICT;
        *out = ir;
        return SEM_OK;
    }
}

int gv3_program_ask_n(const char *source, const i64 *args, u32 nargs, i64 *out) {
    SemGraph *g;
    i64 ir = 0, indep = 0;
    int rc, took = 0;
    u32 nparam;
    if (!source || !out) return SEM_INVALID;
    if (!source[0]) return SEM_INVALID;
    g = (SemGraph *)gv_alloc(sizeof(SemGraph));
    if (!g) return SEM_CAPACITY;
    rc = gv3_ast_parse(source, g);
    if (rc == SEM_OK) {
        rc = gv3_program_resolve(g);
        if (rc != SEM_OK) { gv_free(g); return rc; }
        nparam = ask_graph_nparam(g);
        if (nargs != nparam) { gv_free(g); return SEM_INVALID; }
        rc = gv3_program_eval_n(g, args, nargs, &ir);
        if (rc != SEM_OK) { gv_free(g); return rc; }
        if (gv3_ast_graph_lang(g) == GV3_LANG_MASM) {
            gv_free(g);
            rc = masm_src_eval(source, args, nargs, &indep);
            if (rc != SEM_OK) return rc;
            if (ir != indep) return SEM_CONFLICT;
            *out = ir;
            return SEM_OK;
        }
        gv_free(g);
        rc = ask_indep_eval(source, args, nargs, &indep);
        if (rc != SEM_OK) return rc;
        if (ir != indep) return SEM_CONFLICT;
        *out = ir;
        return SEM_OK;
    }
    gv_free(g);
    rc = ask_eval_open(source, args, nargs, 1, &indep, &took);
    if (rc == SEM_OK && took) { *out = indep; return SEM_OK; }
    if (took) return rc == SEM_OK ? SEM_INVALID : rc;
    return rc == SEM_INVALID || rc == SEM_CAPACITY ? rc : SEM_UNKNOWN;
}

static int ask_kw_at(const char *s, u32 i, const char *kw) {
    u32 n = 0;
    while (kw[n]) {
        char a = s[i + n], b = kw[n];
        if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
        if (a != b) return 0;
        n++;
    }
    return !ask_id(s[i + n]);
}
static u32 ask_find_kw(const char *s, const char *kw) {
    u32 i;
    if (!s || !kw) return 0xffffffffu;
    for (i = 0; s[i]; i++) {
        if (i && ask_id(s[i - 1])) continue;
        if (ask_kw_at(s, i, kw)) return i;
    }
    return 0xffffffffu;
}
static int ask_parse_i64_at(const char *s, u32 *i, i64 *out) {
    char buf[24];
    u32 n = 0, j = *i;
    while (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') j++;
    if (s[j] == '-' && s[j + 1] >= '0' && s[j + 1] <= '9') buf[n++] = s[j++];
    if (s[j] < '0' || s[j] > '9') return 0;
    while (s[j] >= '0' && s[j] <= '9' && n + 1 < sizeof buf) buf[n++] = s[j++];
    buf[n] = 0;
    if (!sem_parse_i64(buf, out)) return 0;
    *i = j;
    return 1;
}
static int ask_collect_nums(const char *s, u32 start, i64 *args, u32 cap, u32 *n) {
    u32 i = start;
    *n = 0;
    if (!s) return 1;
    while (s[i]) {
        i64 v;
        if (ask_parse_i64_at(s, &i, &v)) {
            if (*n >= cap) return 0;
            args[(*n)++] = v;
            continue;
        }
        i++;
    }
    return 1;
}
static int ask_last_brace(const char *s, u32 *at) {
    u32 i, last = 0xffffffffu;
    for (i = 0; s[i]; i++) if (s[i] == '}') last = i;
    if (last == 0xffffffffu) return 0;
    *at = last + 1;
    return 1;
}
static int ask_has_examples(const char *s) {
    return ask_find_kw(s, "examples") != 0xffffffffu ||
           ask_find_kw(s, "example") != 0xffffffffu ||
           ask_find_kw(s, "train") != 0xffffffffu ||
           ask_find_kw(s, "holdout") != 0xffffffffu ||
           ask_find_kw(s, "check") != 0xffffffffu ||
           ask_find_kw(s, "verify") != 0xffffffffu;
}
static u32 ask_eval_clause(const char *s) {
    u32 at;
    at = ask_find_kw(s, "evaluate");
    if (at != 0xffffffffu) return at;
    at = ask_find_kw(s, "eval");
    if (at != 0xffffffffu) return at;
    at = ask_find_kw(s, "apply");
    if (at != 0xffffffffu) return at;
    at = ask_find_kw(s, "run");
    return at;
}
static int ask_put_answer(i64 value, char *answer, u32 cap) {
    return gv3_generate_answer(value, 0, answer, cap);
}
static int ask_only_nums(const char *s, u32 i) {
    i64 v;
    u32 n = 0;
    if (!s) return 0;
    while (s[i]) {
        if (ask_parse_i64_at(s, &i, &v)) { n++; continue; }
        if (ask_space(s[i])) { i++; continue; }
        return 0;
    }
    return 1;
}
static int ask_slice_program(const char *text, char *dst, u32 cap, u32 *after) {
    u32 n;
    if (!ask_last_brace(text, after)) return 0;
    n = *after;
    if (!n || n >= cap) return 0;
    sem_copy(dst, cap, text);
    dst[n] = 0;
    return 1;
}

int gv3_program_ask(const char *text, char *answer, u32 cap) {
    SemGraph *g;
    i64 args[ASK_PARAM_MAX], value = 0;
    u32 nargs = 0, nparam = 0, after = 0, clause;
    int rc, took = 0, parse_rc;
    char prog[SEM_TEXT];
    const char *psrc;
    if (!text || !answer || cap < 8) return SEM_INVALID;
    answer[0] = 0;
    psrc = text;
    g = (SemGraph *)gv_alloc(sizeof(SemGraph));
    if (!g) return SEM_CAPACITY;
    rc = gv3_ast_parse(text, g);
    if (rc != SEM_OK && ask_looks_program(text) && ask_last_brace(text, &after) && ask_only_nums(text, after)) {
        if (ask_slice_program(text, prog, sizeof prog, &after)) {
            rc = gv3_ast_parse(prog, g);
            if (rc == SEM_OK) psrc = prog;
        }
    }
    parse_rc = rc;
    if (rc == SEM_OK) {
        nparam = ask_graph_nparam(g);
        gv_free(g);
        if (ask_last_brace(text, &after)) {
            if (!ask_collect_nums(text, after, args, ASK_PARAM_MAX, &nargs)) return SEM_CAPACITY;
        }
        if (!nargs && nparam) {
            if (sem_len(psrc) + 1 > cap) return SEM_CAPACITY;
            sem_copy(answer, cap, psrc);
            return SEM_OK;
        }
        if (nargs != nparam) return SEM_INVALID;
        rc = gv3_program_ask_n(psrc, args, nargs, &value);
        if (rc != SEM_OK) return rc;
        return ask_put_answer(value, answer, cap);
    }
    gv_free(g);
    rc = ask_eval_open(text, 0, 0, 0, &value, &took);
    if (took) {
        if (rc != SEM_OK) return rc;
        return ask_put_answer(value, answer, cap);
    }
    if (ask_looks_program(text)) return parse_rc;
    rc = gv3_synthesize(text, prog, sizeof prog);
    if (rc != SEM_OK) return rc;
    if (ask_has_examples(text)) {
        clause = ask_eval_clause(text);
        if (clause != 0xffffffffu) {
            while (text[clause] && ask_id(text[clause])) clause++;
            if (!ask_collect_nums(text, clause, args, ASK_PARAM_MAX, &nargs)) return SEM_CAPACITY;
        }
    } else if (!ask_collect_nums(text, 0, args, ASK_PARAM_MAX, &nargs)) {
        return SEM_CAPACITY;
    }
    g = (SemGraph *)gv_alloc(sizeof(SemGraph));
    if (!g) return SEM_CAPACITY;
    if (gv3_ast_parse(prog, g) != SEM_OK) {
        gv_free(g);
        if (sem_len(prog) + 1 > cap) return SEM_CAPACITY;
        sem_copy(answer, cap, prog);
        return SEM_OK;
    }
    nparam = ask_graph_nparam(g);
    gv_free(g);
    if (!nargs && nparam) {
        if (sem_len(prog) + 1 > cap) return SEM_CAPACITY;
        sem_copy(answer, cap, prog);
        return SEM_OK;
    }
    if (nargs != nparam) return SEM_INVALID;
    rc = gv3_program_ask_n(prog, args, nargs, &value);
    if (rc != SEM_OK) return rc;
    return ask_put_answer(value, answer, cap);
}

typedef struct {
    const char *s;
    u32 i;
    i64 rax, rcx, rdx, rbx, r8, r9, rsi, rdi;
    i64 cmp_l, cmp_r;
    u32 steps;
    int err;
} MasmSrc;

static int ms_space(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'; }
static void ms_skip(MasmSrc *m) {
    for (;;) {
        while (ms_space(m->s[m->i])) m->i++;
        if (m->s[m->i] == ';') { while (m->s[m->i] && m->s[m->i] != '\n') m->i++; continue; }
        break;
    }
}
static int ms_ident(MasmSrc *m, char *out) {
    u32 n = 0;
    ms_skip(m);
    if (!ask_id0(m->s[m->i]) && m->s[m->i] != '.') return 0;
    if (m->s[m->i] == '.') out[n++] = m->s[m->i++];
    while ((ask_id(m->s[m->i]) || m->s[m->i] == '.') && n + 1 < SEM_WORD) out[n++] = m->s[m->i++];
    out[n] = 0;
    return n != 0;
}
static void ms_low(char *id) {
    u32 n = 0;
    while (id[n]) { if (id[n] >= 'A' && id[n] <= 'Z') id[n] = (char)(id[n] + 32); n++; }
    if (sem_eq(id, "eax")) sem_copy(id, SEM_WORD, "rax");
    else if (sem_eq(id, "ecx")) sem_copy(id, SEM_WORD, "rcx");
    else if (sem_eq(id, "edx")) sem_copy(id, SEM_WORD, "rdx");
}
static i64 *ms_reg(MasmSrc *m, const char *id) {
    if (sem_eq(id, "rax")) return &m->rax;
    if (sem_eq(id, "rcx")) return &m->rcx;
    if (sem_eq(id, "rdx")) return &m->rdx;
    if (sem_eq(id, "rbx")) return &m->rbx;
    if (sem_eq(id, "r8")) return &m->r8;
    if (sem_eq(id, "r9")) return &m->r9;
    if (sem_eq(id, "rsi")) return &m->rsi;
    if (sem_eq(id, "rdi")) return &m->rdi;
    return 0;
}
static int ms_hex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
static int ms_imm(MasmSrc *m, i64 *out) {
    char buf[SEM_WORD];
    u32 n = 0, i;
    int neg = 0, hex = 0;
    u64 v = 0;
    ms_skip(m);
    if (m->s[m->i] == '-') { neg = 1; m->i++; }
    if (!(m->s[m->i] >= '0' && m->s[m->i] <= '9')) return 0;
    while (ms_hex(m->s[m->i]) && n + 1 < SEM_WORD) {
        if (m->s[m->i] >= 'a' || (m->s[m->i] >= 'A' && m->s[m->i] <= 'F')) hex = 1;
        buf[n++] = m->s[m->i++];
    }
    buf[n] = 0;
    if (m->s[m->i] == 'h' || m->s[m->i] == 'H') { hex = 1; m->i++; }
    if (!hex) {
        if (!sem_parse_i64(buf, out)) return 0;
        if (neg) *out = -*out;
        return 1;
    }
    for (i = 0; buf[i]; i++) {
        char c = buf[i];
        u32 d = (c >= '0' && c <= '9') ? (u32)(c - '0') : (c >= 'a' ? (u32)(c - 'a' + 10) : (u32)(c - 'A' + 10));
        v = (v << 4) | d;
    }
    *out = neg ? -(i64)v : (i64)v;
    return 1;
}
static int ms_operand(MasmSrc *m, i64 *out) {
    char id[SEM_WORD];
    i64 *r;
    u32 save;
    ms_skip(m);
    save = m->i;
    if (ms_imm(m, out)) return 1;
    m->i = save;
    if (!ms_ident(m, id)) return 0;
    ms_low(id);
    r = ms_reg(m, id);
    if (!r) return 0;
    *out = *r;
    return 1;
}
static int ms_find_label(const char *s, const char *name, u32 *at) {
    u32 i = 0;
    char id[SEM_WORD];
    MasmSrc t;
    gv_zero(&t, sizeof t);
    t.s = s;
    while (s[i]) {
        t.i = i;
        if (!ms_ident(&t, id)) { i++; continue; }
        ms_low(id);
        ms_skip(&t);
        if (t.s[t.i] == ':' && sem_eq(id, name)) { *at = t.i + 1; return 1; }
        i = t.i ? t.i : i + 1;
    }
    return 0;
}
static int masm_src_eval(const char *source, const i64 *args, u32 nargs, i64 *out) {
    MasmSrc m;
    char id[SEM_WORD], dst[SEM_WORD], lab[SEM_WORD];
    i64 right = 0, *dr;
    u32 save, nparam = 0, at;
    int found = 0, taken;
    if (!source || !out) return SEM_INVALID;
    gv_zero(&m, sizeof m);
    m.s = source;
    for (;;) {
        ms_skip(&m);
        if (!m.s[m.i]) break;
        save = m.i;
        if (!ms_ident(&m, id)) { m.i++; continue; }
        ms_low(id);
        ms_skip(&m);
        if (m.s[m.i] && (m.s[m.i] == 'P' || m.s[m.i] == 'p') &&
            (m.s[m.i + 1] == 'R' || m.s[m.i + 1] == 'r') &&
            (m.s[m.i + 2] == 'O' || m.s[m.i + 2] == 'o') &&
            (m.s[m.i + 3] == 'C' || m.s[m.i + 3] == 'c') && !ask_id(m.s[m.i + 4])) {
            m.i += 4;
            found = 1;
            break;
        }
        if (m.i == save) m.i++;
    }
    if (!found) return SEM_UNKNOWN;
    /* Count Win64 argument registers used in the body. */
    {
        const char *p = m.s + m.i;
        if (ask_find_kw(p, "r9") != 0xffffffffu) nparam = 4;
        else if (ask_find_kw(p, "r8") != 0xffffffffu) nparam = 3;
        else if (ask_find_kw(p, "rdx") != 0xffffffffu || ask_find_kw(p, "edx") != 0xffffffffu) nparam = 2;
        else if (ask_find_kw(p, "rcx") != 0xffffffffu || ask_find_kw(p, "ecx") != 0xffffffffu) nparam = 1;
    }
    if (nargs != nparam) return SEM_INVALID;
    if (nargs && !args) return SEM_INVALID;
    if (nparam > 0) m.rcx = args[0];
    if (nparam > 1) m.rdx = args[1];
    if (nparam > 2) m.r8 = args[2];
    if (nparam > 3) m.r9 = args[3];
    for (;;) {
        ms_skip(&m);
        if (!m.s[m.i]) return SEM_UNKNOWN;
        if (m.steps++ >= ASK_LOOP_MAX) return SEM_CAPACITY;
        if (!ms_ident(&m, id)) return SEM_INVALID;
        ms_low(id);
        ms_skip(&m);
        if (m.s[m.i] == ':') { m.i++; continue; }
        if (sem_eq(id, "endp")) return SEM_UNKNOWN;
        ms_skip(&m);
        if ((m.s[m.i] == 'E' || m.s[m.i] == 'e') && (m.s[m.i + 1] == 'N' || m.s[m.i + 1] == 'n') &&
            (m.s[m.i + 2] == 'D' || m.s[m.i + 2] == 'd') && (m.s[m.i + 3] == 'P' || m.s[m.i + 3] == 'p') &&
            !ask_id(m.s[m.i + 4]))
            return SEM_UNKNOWN;
        if (sem_eq(id, "ret")) { *out = m.rax; return SEM_OK; }
        if (sem_eq(id, "jmp") || sem_eq(id, "je") || sem_eq(id, "jz") || sem_eq(id, "jne") ||
            sem_eq(id, "jnz") || sem_eq(id, "jl") || sem_eq(id, "jle") || sem_eq(id, "jg") ||
            sem_eq(id, "jge") || sem_eq(id, "jns") || sem_eq(id, "js")) {
            if (!ms_ident(&m, lab)) return SEM_INVALID;
            ms_low(lab);
            taken = 0;
            if (sem_eq(id, "jmp")) taken = 1;
            else if (sem_eq(id, "je") || sem_eq(id, "jz")) taken = m.cmp_l == m.cmp_r;
            else if (sem_eq(id, "jne") || sem_eq(id, "jnz")) taken = m.cmp_l != m.cmp_r;
            else if (sem_eq(id, "jl") || sem_eq(id, "js")) taken = m.cmp_l < m.cmp_r;
            else if (sem_eq(id, "jle")) taken = m.cmp_l <= m.cmp_r;
            else if (sem_eq(id, "jg")) taken = m.cmp_l > m.cmp_r;
            else taken = m.cmp_l >= m.cmp_r;
            if (taken) {
                if (!ms_find_label(source, lab, &at)) return SEM_UNKNOWN;
                m.i = at;
            }
            continue;
        }
        if (sem_eq(id, "mov") || sem_eq(id, "add") || sem_eq(id, "sub") || sem_eq(id, "imul") ||
            sem_eq(id, "and") || sem_eq(id, "or") || sem_eq(id, "xor") || sem_eq(id, "cmp") ||
            sem_eq(id, "test")) {
            if (!ms_ident(&m, dst)) return SEM_INVALID;
            ms_low(dst);
            dr = ms_reg(&m, dst);
            if (!dr) return SEM_UNKNOWN;
            ms_skip(&m);
            if (m.s[m.i] != ',') return SEM_INVALID;
            m.i++;
            if (!ms_operand(&m, &right)) return SEM_UNKNOWN;
            if (sem_eq(id, "cmp")) { m.cmp_l = *dr; m.cmp_r = right; }
            else if (sem_eq(id, "test")) { m.cmp_l = *dr; m.cmp_r = 0; if (*dr != right) { m.cmp_l = *dr & right; m.cmp_r = 0; } }
            else if (sem_eq(id, "mov")) *dr = right;
            else if (sem_eq(id, "add")) *dr = *dr + right;
            else if (sem_eq(id, "sub")) *dr = *dr - right;
            else if (sem_eq(id, "imul")) *dr = *dr * right;
            else if (sem_eq(id, "and")) *dr = *dr & right;
            else if (sem_eq(id, "or")) *dr = *dr | right;
            else *dr = *dr ^ right;
            continue;
        }
        if (sem_eq(id, "inc") || sem_eq(id, "dec") || sem_eq(id, "neg")) {
            if (!ms_ident(&m, dst)) return SEM_INVALID;
            ms_low(dst);
            dr = ms_reg(&m, dst);
            if (!dr) return SEM_UNKNOWN;
            if (sem_eq(id, "inc")) *dr = *dr + 1;
            else if (sem_eq(id, "dec")) *dr = *dr - 1;
            else *dr = 0 - *dr;
            continue;
        }
        return SEM_UNKNOWN;
    }
}

static char ask_low(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c + 32);
    return c;
}

static int ask_has_ci(const char *s, const char *n) {
    u32 i, j;
    if (!s || !n || !n[0]) return 0;
    for (i = 0; s[i]; i++) {
        for (j = 0; n[j] && s[i + j] && ask_low(s[i + j]) == ask_low(n[j]); j++) {}
        if (!n[j]) return 1;
    }
    return 0;
}

static int ask_looks_nl_program(const char *s) {
    if (!s) return 0;
    if (ask_looks_program(s)) return 1;
    if (ask_has_ci(s, "program-ask") || ask_has_ci(s, "synthesize") ||
        ask_has_ci(s, "write a function") || ask_has_ci(s, "write a program"))
        return 1;
    if (ask_has_ci(s, "two integers") || ask_has_ci(s, "subtract b from") ||
        ask_has_ci(s, "subtract y from") || ask_has_ci(s, "reverse a string") ||
        ask_has_ci(s, "reverse the letters") || ask_has_ci(s, "max of a list") ||
        ask_has_ci(s, "min of a list") || ask_has_ci(s, "maximum of two") ||
        ask_has_ci(s, "filter odd") || ask_has_ci(s, "filter even") ||
        ask_has_ci(s, "count positive") || ask_has_ci(s, "count even") ||
        ask_has_ci(s, "count negative") || ask_has_ci(s, "largest among") ||
        ask_has_ci(s, "smallest in"))
        return 1;
    return 0;
}

static const char *ask_strip_prog_prefix(const char *s) {
    const char *p = s;
    if (!p) return s;
    while (*p == ' ' || *p == '\t') p++;
    if (ask_has_ci(p, "program-ask") && (p[0] == 'p' || p[0] == 'P')) {
        p += 11;
        while (*p == ' ' || *p == '\t') p++;
        return p;
    }
    return s;
}

int Gv3_ProgAskW(const wchar_t *query) {
    char *q, ans[SEM_TEXT];
    const char *spec;
    int rc;
    if (!query) return 0;
    q = gv_utf8(query);
    if (!q) return 0;
    if (!ask_looks_nl_program(q)) { gv_free(q); return 0; }
    spec = ask_strip_prog_prefix(q);
    rc = gv3_program_ask(spec, ans, sizeof ans);
    if (rc != SEM_OK) {
        gv_free(q);
        return 0;
    }
    gv_puts(ans);
    gv_puts("\r\n");
    gv_flush();
    gv_free(q);
    return 1;
}
