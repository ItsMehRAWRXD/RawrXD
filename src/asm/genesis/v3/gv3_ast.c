/* Bounded programming-language syntax trees for C, C++, and MASM. */
#include "gv3_ast.h"

#define GV3_DEN_C 1
#define GV3_DEN_MASM 2
#define GV3_DEN_CPP 3

#define AST_PARAM_MAX 4
#define AST_LOCAL_MAX 8
#define AST_DEPTH_MAX 32
#define AST_FN_MAX 8

typedef struct {
    const char *s;
    u32 i;
    SemGraph *g;
    char pname[AST_PARAM_MAX][SEM_WORD];
    u32 ptype[AST_PARAM_MAX];
    u32 nparam;
    char lname[AST_LOCAL_MAX][SEM_WORD];
    u32 ltype[AST_LOCAL_MAX];
    u32 nlocal;
    int err;
    u32 depth;
    int freevar;
} Ast;

static int ast_kw(Ast *a, const char *kw);

static int ast_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}
static int ast_id0(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
static int ast_id(char c) {
    return ast_id0(c) || (c >= '0' && c <= '9');
}
static int ast_kw_at(const char *s, u32 i, const char *kw) {
    u32 n = 0;
    while (kw[n]) {
        if (s[i + n] != kw[n]) return 0;
        n++;
    }
    return !ast_id(s[i + n]);
}
static int ast_ikw_at(const char *s, u32 i, const char *kw) {
    u32 n = 0;
    while (kw[n]) {
        char a = s[i + n], b = kw[n];
        if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
        if (a != b) return 0;
        n++;
    }
    return !ast_id(s[i + n]);
}
static void ast_skip(Ast *a) {
    for (;;) {
        while (ast_space(a->s[a->i])) a->i++;
        if (a->s[a->i] == '/' && a->s[a->i + 1] == '/') {
            a->i += 2;
            while (a->s[a->i] && a->s[a->i] != '\n') a->i++;
            continue;
        }
        if (a->s[a->i] == '/' && a->s[a->i + 1] == '*') {
            a->i += 2;
            while (a->s[a->i] && !(a->s[a->i] == '*' && a->s[a->i + 1] == '/')) a->i++;
            if (a->s[a->i]) a->i += 2;
            continue;
        }
        if (a->s[a->i] == '#') {
            u32 j = a->i + 1;
            while (a->s[j] == ' ' || a->s[j] == '\t') j++;
            if (ast_kw_at(a->s, j, "include") || ast_kw_at(a->s, j, "pragma")) {
                a->i = j;
                while (a->s[a->i] && a->s[a->i] != '\n') a->i++;
                continue;
            }
            a->err = SEM_UNKNOWN;
            return;
        }
        break;
    }
}
static int ast_unsupported_tok(Ast *a) {
    ast_skip(a);
    if (a->err) return 1;
    if (a->s[a->i] == '"' || a->s[a->i] == '\'') { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == ':') { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == '[') { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == '~') { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == '^') { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == '&' && a->s[a->i + 1] != '&') { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == '|' && a->s[a->i + 1] != '|') { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == '<' && a->s[a->i + 1] == '<') { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == '>' && a->s[a->i + 1] == '>') { a->err = SEM_UNKNOWN; return 1; }
    return 0;
}
static void ast_skip_qual(Ast *a) {
    for (;;) {
        ast_skip(a);
        if (ast_kw(a, "static") || ast_kw(a, "extern") || ast_kw(a, "inline") ||
            ast_kw(a, "register") || ast_kw(a, "volatile") || ast_kw(a, "constexpr") ||
            ast_kw(a, "const") || ast_kw(a, "signed"))
            continue;
        break;
    }
}
static int ast_kw(Ast *a, const char *kw) {
    u32 n = 0, i;
    ast_skip(a);
    i = a->i;
    while (kw[n]) {
        if (a->s[i + n] != kw[n]) return 0;
        n++;
    }
    if (ast_id(a->s[i + n])) return 0;
    a->i = i + n;
    return 1;
}
static int ast_ident(Ast *a, char *out) {
    u32 n = 0;
    ast_skip(a);
    if (!ast_id0(a->s[a->i])) return 0;
    while (ast_id(a->s[a->i]) && n + 1 < SEM_WORD) out[n++] = a->s[a->i++];
    while (ast_id(a->s[a->i])) a->i++;
    out[n] = 0;
    return n != 0;
}
static int ast_type(Ast *a, u32 *ty) {
    char id[SEM_WORD];
    u32 save, save2;
    ast_skip_qual(a);
    save = a->i;
    if (!ast_ident(a, id)) { a->i = save; return 0; }
    if (sem_eq(id, "i64") || sem_eq(id, "int") || sem_eq(id, "bool") || sem_eq(id, "short")) {
        *ty = SEM_TY_I64;
        ast_skip(a);
        if (a->s[a->i] == '*') { a->err = SEM_UNKNOWN; a->i = save; return 0; }
        return 1;
    }
    if (sem_eq(id, "long")) {
        *ty = SEM_TY_I64;
        save2 = a->i;
        if (ast_kw(a, "long")) { /* long long */ }
        else a->i = save2;
        ast_skip(a);
        if (a->s[a->i] == '*') { a->err = SEM_UNKNOWN; a->i = save; return 0; }
        return 1;
    }
    if (sem_eq(id, "u32") || sem_eq(id, "unsigned")) {
        *ty = SEM_TY_U32;
        save2 = a->i;
        if (ast_kw(a, "int") || ast_kw(a, "long")) { }
        else a->i = save2;
        ast_skip(a);
        if (a->s[a->i] == '*') { a->err = SEM_UNKNOWN; a->i = save; return 0; }
        return 1;
    }
    a->i = save;
    return 0;
}
static int ast_node(Ast *a, u32 kind, u32 op, i64 num, int left, int right, const char *name, u32 ty) {
    int id = sem_graph_add(a->g, kind, op, num, 1, left, right, name);
    if (id < 0) { a->err = SEM_CAPACITY; return -1; }
    a->g->node[id].unit = ty ? ty : SEM_TY_I64;
    return id;
}
static u32 ast_ty_of(Ast *a, int id) {
    if (!a || !a->g || id < 0 || (u32)id >= a->g->count) return SEM_TY_NONE;
    return a->g->node[id].unit ? a->g->node[id].unit : SEM_TY_I64;
}
static int ast_ty_ok(u32 ty) {
    return ty == SEM_TY_I64 || ty == SEM_TY_U32;
}
static u32 ast_promote(u32 left, u32 right) {
    if (left == SEM_TY_I64 || right == SEM_TY_I64) return SEM_TY_I64;
    if (left == SEM_TY_U32 && right == SEM_TY_U32) return SEM_TY_U32;
    return SEM_TY_I64;
}
static int ast_hex_digit(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
static u32 ast_hex_val(char c) {
    if (c >= '0' && c <= '9') return (u32)(c - '0');
    if (c >= 'a' && c <= 'f') return (u32)(c - 'a' + 10);
    return (u32)(c - 'A' + 10);
}
static int ast_number(Ast *a, i64 *out, u32 *ty) {
    char num[SEM_WORD];
    u32 n = 0;
    u64 v = 0;
    ast_skip(a);
    if (a->s[a->i] == '0' && (a->s[a->i + 1] == 'x' || a->s[a->i + 1] == 'X')) {
        a->i += 2;
        if (!ast_hex_digit(a->s[a->i])) { a->err = SEM_INVALID; return 0; }
        while (ast_hex_digit(a->s[a->i])) {
            if (v > 0x0fffffffffffffffull) { a->err = SEM_INVALID; return 0; }
            v = (v << 4) | ast_hex_val(a->s[a->i++]);
        }
        if (v > 9223372036854775807ull) {
            if (a->s[a->i] == 'u' || a->s[a->i] == 'U') {
                if (v > 0xffffffffull) { a->err = SEM_INVALID; return 0; }
                a->i++;
                *out = (i64)(u32)v;
                *ty = SEM_TY_U32;
                return 1;
            }
            a->err = SEM_INVALID;
            return 0;
        }
        *out = (i64)v;
        *ty = SEM_TY_I64;
        if (a->s[a->i] == 'u' || a->s[a->i] == 'U') {
            if (*out < 0 || (u64)*out > 0xffffffffull) { a->err = SEM_INVALID; return 0; }
            a->i++;
            *ty = SEM_TY_U32;
        }
        if (ast_id(a->s[a->i])) { a->err = SEM_INVALID; return 0; }
        return 1;
    }
    if (a->s[a->i] < '0' || a->s[a->i] > '9') return 0;
    while (a->s[a->i] >= '0' && a->s[a->i] <= '9' && n + 1 < SEM_WORD) num[n++] = a->s[a->i++];
    while (a->s[a->i] >= '0' && a->s[a->i] <= '9') { a->err = SEM_INVALID; return 0; }
    num[n] = 0;
    if (!sem_parse_i64(num, out)) { a->err = SEM_INVALID; return 0; }
    *ty = SEM_TY_I64;
    if (a->s[a->i] == 'u' || a->s[a->i] == 'U') {
        if (*out < 0 || (u64)*out > 0xffffffffull) { a->err = SEM_INVALID; return 0; }
        a->i++;
        *ty = SEM_TY_U32;
    }
    if (ast_id(a->s[a->i])) { a->err = SEM_INVALID; return 0; }
    return 1;
}
static int ast_find_bind(Ast *a, const char *name, u32 *ty) {
    u32 i;
    for (i = 0; i < a->nparam; i++) if (sem_eq(a->pname[i], name)) {
        if (ty) *ty = a->ptype[i] ? a->ptype[i] : SEM_TY_I64;
        return 1;
    }
    for (i = 0; i < a->nlocal; i++) if (sem_eq(a->lname[i], name)) {
        if (ty) *ty = a->ltype[i] ? a->ltype[i] : SEM_TY_I64;
        return 1;
    }
    return 0;
}
static int ast_add_local(Ast *a, const char *name, u32 ty) {
    u32 dummy;
    if (ast_find_bind(a, name, &dummy)) { a->err = SEM_INVALID; return 0; }
    if (a->nlocal >= AST_LOCAL_MAX) { a->err = SEM_CAPACITY; return 0; }
    sem_copy(a->lname[a->nlocal], SEM_WORD, name);
    a->ltype[a->nlocal] = ty;
    a->nlocal++;
    return 1;
}

static int ast_expr(Ast *a);
static int ast_stmt(Ast *a);
static int ast_block(Ast *a);

static int ast_args(Ast *a, int *first, u32 *argc) {
    int arg, prev = -1;
    *first = -1;
    *argc = 0;
    ast_skip(a);
    if (a->s[a->i] == ')') return 1;
    for (;;) {
        arg = ast_expr(a);
        if (arg < 0) return 0;
        if (*first < 0) *first = arg;
        else a->g->node[prev].c = arg;
        prev = arg;
        (*argc)++;
        if (*argc > AST_PARAM_MAX) { a->err = SEM_CAPACITY; return 0; }
        ast_skip(a);
        if (a->s[a->i] == ',') { a->i++; continue; }
        return a->s[a->i] == ')';
    }
}

static int ast_primary(Ast *a) {
    char id[SEM_WORD], num[SEM_WORD];
    u32 ty = SEM_TY_I64, argc = 0;
    i64 v = 0;
    int node, first;
    ast_skip(a);
    if (a->depth >= AST_DEPTH_MAX) { a->err = SEM_CAPACITY; return -1; }
    a->depth++;
    if (a->s[a->i] == '(') {
        a->i++;
        node = ast_expr(a);
        ast_skip(a);
        if (a->s[a->i] != ')') { a->err = SEM_INVALID; a->depth--; return -1; }
        a->i++;
        a->depth--;
        return node;
    }
    if (a->s[a->i] == '-' || (a->s[a->i] >= '0' && a->s[a->i] <= '9')) {
        int neg = 0;
        if (a->s[a->i] == '-') { neg = 1; a->i++; }
        if (!ast_number(a, &v, &ty)) { a->err = a->err ? a->err : SEM_INVALID; a->depth--; return -1; }
        if (neg) {
            if (v == (-9223372036854775807LL - 1)) { a->err = SEM_INVALID; a->depth--; return -1; }
            v = -v;
            ty = SEM_TY_I64;
        }
        sem_i64(v, num, SEM_WORD);
        node = ast_node(a, SEM_VALUE, SEM_OP_NONE, v, -1, -1, num, ty);
        a->depth--;
        return node;
    }
    if (ast_unsupported_tok(a)) { a->depth--; return -1; }
    if (!ast_ident(a, id)) { a->err = a->err ? a->err : SEM_INVALID; a->depth--; return -1; }
    if (sem_eq(id, "true") || sem_eq(id, "false")) {
        node = ast_node(a, SEM_VALUE, SEM_OP_NONE, sem_eq(id, "true") ? 1 : 0, -1, -1, id, SEM_TY_I64);
        a->depth--;
        return node;
    }
    ast_skip(a);
    if (a->s[a->i] == '(') {
        a->i++;
        if (!ast_args(a, &first, &argc)) { if (!a->err) a->err = SEM_INVALID; a->depth--; return -1; }
        ast_skip(a);
        if (a->s[a->i] != ')') { a->err = SEM_INVALID; a->depth--; return -1; }
        a->i++;
        node = ast_node(a, SEM_PROCEDURE, SEM_OP_NONE, (i64)argc, first, -1, id, SEM_TY_I64);
        a->depth--;
        return node;
    }
    if (!ast_find_bind(a, id, &ty)) {
        if (!a->freevar) { a->err = SEM_UNKNOWN; a->depth--; return -1; }
        ty = SEM_TY_I64;
    }
    node = ast_node(a, SEM_VARIABLE, SEM_OP_NONE, 0, -1, -1, id, ty);
    a->depth--;
    return node;
}
static int ast_unary(Ast *a) {
    int inner, zero, node;
    ast_skip(a);
    if (ast_unsupported_tok(a)) return -1;
    if (a->s[a->i] == '+') { a->i++; return ast_unary(a); }
    if (a->s[a->i] == '!') {
        a->i++;
        inner = ast_unary(a);
        if (inner < 0) return -1;
        return ast_node(a, SEM_EXPRESSION, SEM_OP_NOT, 0, inner, -1, 0, SEM_TY_I64);
    }
    if (a->s[a->i] == '-') {
        a->i++;
        inner = ast_unary(a);
        if (inner < 0) return -1;
        zero = ast_node(a, SEM_VALUE, SEM_OP_NONE, 0, -1, -1, "0", SEM_TY_I64);
        if (zero < 0) return -1;
        node = ast_node(a, SEM_EXPRESSION, SEM_OP_SUB, 0, zero, inner, 0, SEM_TY_I64);
        return node;
    }
    return ast_primary(a);
}
static int ast_mul(Ast *a) {
    int left = ast_unary(a), right, node;
    u32 op;
    if (left < 0) return -1;
    for (;;) {
        ast_skip(a);
        if (a->s[a->i] == '*') op = SEM_OP_MUL;
        else if (a->s[a->i] == '/') op = SEM_OP_DIV;
        else if (a->s[a->i] == '%') op = SEM_OP_MOD;
        else if (ast_unsupported_tok(a)) return -1;
        else break;
        a->i++;
        right = ast_unary(a);
        if (right < 0) return -1;
        node = ast_node(a, SEM_EXPRESSION, op, 0, left, right, 0, ast_promote(ast_ty_of(a, left), ast_ty_of(a, right)));
        if (node < 0) return -1;
        left = node;
    }
    return left;
}
static int ast_add(Ast *a) {
    int left = ast_mul(a), right, node;
    u32 op;
    if (left < 0) return -1;
    for (;;) {
        ast_skip(a);
        if (a->s[a->i] == '+') op = SEM_OP_ADD;
        else if (a->s[a->i] == '-') op = SEM_OP_SUB;
        else if (ast_unsupported_tok(a)) return -1;
        else break;
        a->i++;
        right = ast_mul(a);
        if (right < 0) return -1;
        node = ast_node(a, SEM_EXPRESSION, op, 0, left, right, 0, ast_promote(ast_ty_of(a, left), ast_ty_of(a, right)));
        if (node < 0) return -1;
        left = node;
    }
    return left;
}
static int ast_cmp(Ast *a) {
    int left = ast_add(a), right, node;
    u32 op;
    if (left < 0) return -1;
    for (;;) {
        ast_skip(a);
        if (a->s[a->i] == '=' && a->s[a->i + 1] == '=') { op = SEM_OP_EQ; a->i += 2; }
        else if (a->s[a->i] == '!' && a->s[a->i + 1] == '=') { op = SEM_OP_NE; a->i += 2; }
        else if (a->s[a->i] == '<' && a->s[a->i + 1] == '=') { op = SEM_OP_LE; a->i += 2; }
        else if (a->s[a->i] == '>' && a->s[a->i + 1] == '=') { op = SEM_OP_GE; a->i += 2; }
        else if (a->s[a->i] == '<' && a->s[a->i + 1] != '<') { op = SEM_OP_LT; a->i++; }
        else if (a->s[a->i] == '>' && a->s[a->i + 1] != '>') { op = SEM_OP_GT; a->i++; }
        else if (ast_unsupported_tok(a)) return -1;
        else break;
        right = ast_add(a);
        if (right < 0) return -1;
        if (!ast_ty_ok(ast_ty_of(a, left)) || !ast_ty_ok(ast_ty_of(a, right))) { a->err = SEM_INVALID; return -1; }
        node = ast_node(a, SEM_EXPRESSION, op, 0, left, right, 0, SEM_TY_I64);
        if (node < 0) return -1;
        left = node;
    }
    return left;
}
static int ast_and(Ast *a) {
    int left = ast_cmp(a), right, node;
    if (left < 0) return -1;
    for (;;) {
        ast_skip(a);
        if (!(a->s[a->i] == '&' && a->s[a->i + 1] == '&')) break;
        a->i += 2;
        right = ast_cmp(a);
        if (right < 0) return -1;
        node = ast_node(a, SEM_EXPRESSION, SEM_OP_AND, 0, left, right, 0, SEM_TY_I64);
        if (node < 0) return -1;
        left = node;
    }
    return left;
}
static int ast_expr(Ast *a) {
    int left = ast_and(a), right, node;
    if (left < 0) return -1;
    for (;;) {
        ast_skip(a);
        if (!(a->s[a->i] == '|' && a->s[a->i + 1] == '|')) break;
        a->i += 2;
        right = ast_and(a);
        if (right < 0) return -1;
        node = ast_node(a, SEM_EXPRESSION, SEM_OP_OR, 0, left, right, 0, SEM_TY_I64);
        if (node < 0) return -1;
        left = node;
    }
    return left;
}

static int ast_opt_semi(Ast *a) {
    ast_skip(a);
    if (a->s[a->i] == ';') { a->i++; return 1; }
    if (!a->s[a->i] || a->s[a->i] == '}') return 1;
    a->err = SEM_INVALID;
    return 0;
}
static int ast_need_semi(Ast *a) {
    ast_skip(a);
    if (a->s[a->i] != ';') { a->err = SEM_INVALID; return 0; }
    a->i++;
    return 1;
}

static int ast_stmt_or_block(Ast *a) {
    ast_skip(a);
    if (a->s[a->i] == '{') return ast_block(a);
    return ast_stmt(a);
}

static int ast_stmt(Ast *a) {
    char id[SEM_WORD];
    u32 ty = SEM_TY_I64, save, argc;
    int node, cond, thenb, elseb, body, init, upd, expr, first;
    ast_skip(a);
    if (a->err) return -1;
    if (a->s[a->i] == '{') return ast_block(a);
    if (ast_kw(a, "switch") || ast_kw(a, "goto") || ast_kw(a, "break") || ast_kw(a, "continue") ||
        ast_kw(a, "do") || ast_kw(a, "struct") || ast_kw(a, "typedef") || ast_kw(a, "enum") ||
        ast_kw(a, "union") || ast_kw(a, "sizeof") || ast_kw(a, "class") || ast_kw(a, "template") ||
        ast_kw(a, "namespace") || ast_kw(a, "new") || ast_kw(a, "delete") || ast_kw(a, "try") ||
        ast_kw(a, "throw") || ast_kw(a, "using")) {
        a->err = SEM_UNKNOWN;
        return -1;
    }
    if (ast_kw(a, "return")) {
        expr = ast_expr(a);
        if (expr < 0) return -1;
        if (!ast_opt_semi(a)) return -1;
        return ast_node(a, SEM_RESULT, SEM_OP_NONE, 0, expr, -1, 0, SEM_TY_I64);
    }
    if (ast_kw(a, "if")) {
        ast_skip(a);
        if (a->s[a->i] != '(') { a->err = SEM_INVALID; return -1; }
        a->i++;
        cond = ast_expr(a);
        ast_skip(a);
        if (cond < 0 || a->s[a->i] != ')') { if (!a->err) a->err = SEM_INVALID; return -1; }
        a->i++;
        thenb = ast_stmt_or_block(a);
        if (thenb < 0) return -1;
        elseb = -1;
        if (ast_kw(a, "else")) {
            elseb = ast_stmt_or_block(a);
            if (elseb < 0) return -1;
        }
        node = ast_node(a, SEM_CONDITION, SEM_OP_NONE, (i64)elseb, cond, thenb, 0, SEM_TY_I64);
        return node;
    }
    if (ast_kw(a, "while")) {
        ast_skip(a);
        if (a->s[a->i] != '(') { a->err = SEM_INVALID; return -1; }
        a->i++;
        cond = ast_expr(a);
        ast_skip(a);
        if (cond < 0 || a->s[a->i] != ')') { if (!a->err) a->err = SEM_INVALID; return -1; }
        a->i++;
        body = ast_stmt_or_block(a);
        if (body < 0) return -1;
        return ast_node(a, SEM_QUANTIFIER, SEM_OP_NONE, 0, cond, body, 0, SEM_TY_I64);
    }
    if (ast_kw(a, "for")) {
        ast_skip(a);
        if (a->s[a->i] != '(') { a->err = SEM_INVALID; return -1; }
        a->i++;
        init = -1;
        ast_skip(a);
        if (a->s[a->i] != ';') {
            u32 ity = SEM_TY_I64;
            save = a->i;
            if (ast_type(a, &ity) && ast_ident(a, id)) {
                if (!ast_add_local(a, id, ity)) return -1;
                ast_skip(a);
                expr = -1;
                if (a->s[a->i] == '=') { a->i++; expr = ast_expr(a); if (expr < 0) return -1; }
                init = ast_node(a, SEM_VARIABLE, SEM_OP_NONE, 1, expr, -1, id, ity);
                if (init < 0) return -1;
            } else {
                a->i = save;
                if (!ast_ident(a, id) || !ast_find_bind(a, id, &ty)) { a->err = SEM_UNKNOWN; return -1; }
                ast_skip(a);
                if (a->s[a->i] != '=') { a->err = SEM_INVALID; return -1; }
                a->i++;
                expr = ast_expr(a);
                if (expr < 0) return -1;
                init = ast_node(a, SEM_RELATION, SEM_OP_EQ, 0, -1, expr, id, ty);
                if (init < 0) return -1;
            }
        }
        if (!ast_need_semi(a)) return -1;
        cond = -1;
        ast_skip(a);
        if (a->s[a->i] != ';') {
            cond = ast_expr(a);
            if (cond < 0) return -1;
        } else {
            cond = ast_node(a, SEM_VALUE, SEM_OP_NONE, 1, -1, -1, "1", SEM_TY_I64);
            if (cond < 0) return -1;
        }
        if (!ast_need_semi(a)) return -1;
        upd = -1;
        ast_skip(a);
        if (a->s[a->i] != ')') {
            if (!ast_ident(a, id) || !ast_find_bind(a, id, &ty)) { a->err = SEM_UNKNOWN; return -1; }
            ast_skip(a);
            if (a->s[a->i] != '=') { a->err = SEM_INVALID; return -1; }
            a->i++;
            expr = ast_expr(a);
            if (expr < 0) return -1;
            upd = ast_node(a, SEM_RELATION, SEM_OP_EQ, 0, -1, expr, id, ty);
            if (upd < 0) return -1;
        }
        ast_skip(a);
        if (a->s[a->i] != ')') { a->err = SEM_INVALID; return -1; }
        a->i++;
        body = ast_stmt_or_block(a);
        if (body < 0) return -1;
        if (upd >= 0) {
            int tail = body;
            while (a->g->node[tail].c >= 0) tail = a->g->node[tail].c;
            a->g->node[tail].c = upd;
        }
        node = ast_node(a, SEM_QUANTIFIER, SEM_OP_NONE, 0, cond, body, 0, SEM_TY_I64);
        if (node < 0) return -1;
        if (init >= 0) { a->g->node[init].c = node; return init; }
        return node;
    }
    save = a->i;
    if (ast_type(a, &ty) && ast_ident(a, id)) {
        if (!ast_add_local(a, id, ty)) return -1;
        ast_skip(a);
        expr = -1;
        if (a->s[a->i] == '=') {
            a->i++;
            expr = ast_expr(a);
            if (expr < 0) return -1;
        }
        if (!ast_need_semi(a)) return -1;
        return ast_node(a, SEM_VARIABLE, SEM_OP_NONE, 1, expr, -1, id, ty);
    }
    a->i = save;
    if (ast_ident(a, id)) {
        ast_skip(a);
        if (a->s[a->i] == '=') {
            if (!ast_find_bind(a, id, &ty)) { a->err = SEM_UNKNOWN; return -1; }
            a->i++;
            expr = ast_expr(a);
            if (expr < 0) return -1;
            if (!ast_need_semi(a)) return -1;
            return ast_node(a, SEM_RELATION, SEM_OP_EQ, 0, -1, expr, id, ty);
        }
        if (a->s[a->i] == '(') {
            a->i++;
            if (!ast_args(a, &first, &argc)) { if (!a->err) a->err = SEM_INVALID; return -1; }
            ast_skip(a);
            if (a->s[a->i] != ')') { a->err = SEM_INVALID; return -1; }
            a->i++;
            if (!ast_need_semi(a)) return -1;
            return ast_node(a, SEM_PROCEDURE, SEM_OP_NONE, (i64)argc, first, -1, id, SEM_TY_I64);
        }
        a->err = SEM_INVALID;
        return -1;
    }
    a->err = SEM_INVALID;
    return -1;
}

static int ast_block(Ast *a) {
    int first = -1, prev = -1, st;
    ast_skip(a);
    if (a->s[a->i] != '{') { a->err = SEM_INVALID; return -1; }
    a->i++;
    ast_skip(a);
    if (a->s[a->i] == '}') { a->err = SEM_INVALID; return -1; }
    while (a->s[a->i] && a->s[a->i] != '}') {
        st = ast_stmt(a);
        if (st < 0) return -1;
        if (first < 0) first = st;
        else a->g->node[prev].c = st;
        prev = st;
        while (a->g->node[prev].c >= 0) prev = a->g->node[prev].c;
        ast_skip(a);
    }
    if (a->s[a->i] != '}') { a->err = SEM_INVALID; return -1; }
    a->i++;
    return first;
}

static int ast_params(Ast *a) {
    char id[SEM_WORD];
    u32 ty;
    a->nparam = 0;
    ast_skip(a);
    if (a->s[a->i] == ')') return 1;
    if (ast_kw(a, "void")) {
        ast_skip(a);
        return a->s[a->i] == ')';
    }
    for (;;) {
        ty = SEM_TY_I64;
        ast_type(a, &ty);
        if (!ast_ident(a, id)) return 0;
        if (a->err) return 0;
        ast_skip(a);
        if (a->s[a->i] == '*' || a->s[a->i] == '&' || a->s[a->i] == '[') { a->err = SEM_UNKNOWN; return 0; }
        if (a->nparam >= AST_PARAM_MAX) { a->err = SEM_CAPACITY; return 0; }
        sem_copy(a->pname[a->nparam], SEM_WORD, id);
        a->ptype[a->nparam] = ty;
        a->nparam++;
        ast_skip(a);
        if (a->s[a->i] == ',') { a->i++; continue; }
        return a->s[a->i] == ')';
    }
}
static int ast_try_sig(Ast *a, char *name, u32 *rty) {
    u32 ty = SEM_TY_I64, save;
    ast_skip_qual(a);
    if (a->err) return 0;
    save = a->i;
    ast_type(a, &ty);
    if (a->err) { a->i = save; return 0; }
    ast_skip(a);
    if (a->s[a->i] == '*') { a->err = SEM_UNKNOWN; return 0; }
    if (!ast_ident(a, name)) return 0;
    ast_skip(a);
    if (a->s[a->i] != '(') return 0;
    a->i++;
    if (!ast_params(a)) return 0;
    ast_skip(a);
    if (a->s[a->i] != ')') return 0;
    a->i++;
    ast_skip(a);
    if (a->s[a->i] != '{') return 0;
    a->i++;
    *rty = ty;
    return 1;
}
static int ast_parse_fn(Ast *a, char *name, u32 rty) {
    int fn, body, prev, pnode;
    u32 i;
    a->nlocal = 0;
    fn = ast_node(a, SEM_FUNCTION, SEM_OP_NONE, (i64)a->nparam, -1, -1, name, rty);
    if (fn < 0) return -1;
    prev = -1;
    for (i = 0; i < a->nparam; i++) {
        pnode = ast_node(a, SEM_VARIABLE, SEM_OP_NONE, (i64)i, -1, -1, a->pname[i], a->ptype[i]);
        if (pnode < 0) return -1;
        a->g->node[pnode].c = -1;
        if (prev < 0) a->g->node[fn].b = pnode;
        else a->g->node[prev].c = pnode;
        prev = pnode;
    }
    /* ast_try_sig already consumed '{'; parse remaining block statements. */
    body = -1;
    prev = -1;
    ast_skip(a);
    if (a->s[a->i] == '}') { a->err = SEM_INVALID; return -1; }
    while (a->s[a->i] && a->s[a->i] != '}') {
        int st = ast_stmt(a);
        if (st < 0) return -1;
        if (body < 0) body = st;
        else a->g->node[prev].c = st;
        prev = st;
        while (a->g->node[prev].c >= 0) prev = a->g->node[prev].c;
        ast_skip(a);
    }
    if (a->s[a->i] != '}') { a->err = a->err ? a->err : SEM_INVALID; return -1; }
    a->i++;
    a->g->node[fn].a = body;
    return fn;
}
static int ast_calls_resolved(const SemGraph *g) {
    u32 i, j;
    int found;
    for (i = 0; i < g->count; i++) {
        if (g->node[i].kind != SEM_PROCEDURE) continue;
        found = 0;
        for (j = 0; j < g->count; j++) {
            if (g->node[j].kind == SEM_FUNCTION && sem_eq(g->node[j].name, g->node[i].name)) { found = 1; break; }
        }
        if (!found) return 0;
    }
    return 1;
}
static void ast_stamp_calls(SemGraph *g) {
    u32 i, j;
    if (!g) return;
    for (i = 0; i < g->count; i++) {
        if (g->node[i].kind != SEM_PROCEDURE) continue;
        for (j = 0; j < g->count; j++) {
            if (g->node[j].kind == SEM_FUNCTION && sem_eq(g->node[j].name, g->node[i].name)) {
                g->node[i].unit = g->node[j].unit ? g->node[j].unit : SEM_TY_I64;
                break;
            }
        }
    }
}

static int ast_has_id(const char *s, const char *kw) {
    u32 i;
    if (!s || !kw) return 0;
    for (i = 0; s[i]; i++) {
        if (i && ast_id(s[i - 1])) continue;
        if (ast_ikw_at(s, i, kw)) return 1;
    }
    return 0;
}
static int ast_has_coloncolon(const char *s) {
    u32 i;
    if (!s) return 0;
    for (i = 0; s[i]; i++) if (s[i] == ':' && s[i + 1] == ':') return 1;
    return 0;
}
static int ast_cpp_blocked(const char *s) {
    return ast_has_id(s, "class") || ast_has_id(s, "template") || ast_has_id(s, "namespace") ||
           ast_has_id(s, "typename") || ast_has_id(s, "operator") || ast_has_id(s, "public") ||
           ast_has_id(s, "private") || ast_has_id(s, "protected") || ast_has_id(s, "virtual") ||
           ast_has_id(s, "this") || ast_has_coloncolon(s);
}
u32 gv3_ast_detect(const char *source) {
    if (!source || !source[0]) return GV3_LANG_NONE;
    if (ast_has_id(source, "PROC") || ast_has_id(source, "ENDP") || ast_has_id(source, "proc") ||
        ast_has_id(source, "endp"))
        return GV3_LANG_MASM;
    if (source[0] == '.' || ast_has_id(source, "PROTO")) return GV3_LANG_MASM;
    if (ast_cpp_blocked(source) || ast_has_id(source, "bool") || ast_has_id(source, "constexpr") ||
        ast_has_id(source, "nullptr"))
        return GV3_LANG_CPP;
    return GV3_LANG_C;
}

static int masm_parse(const char *source, SemGraph *g);

static int ast_parse_c(const char *source, SemGraph *g, u32 lang) {
    Ast a;
    char name[SEM_WORD];
    u32 rty = SEM_TY_I64, at, nfn = 0, endi = 0;
    int fn, prevfn = -1, found = 0;
    if (lang == GV3_LANG_CPP && ast_cpp_blocked(source)) return SEM_UNKNOWN;
    gv_zero(&a, sizeof a);
    a.s = source;
    a.g = g;
    ast_skip(&a);
    if (a.err) return a.err;
    for (at = 0; source[at]; at++) {
        a.i = at;
        a.err = 0;
        a.nparam = 0;
        a.nlocal = 0;
        a.depth = 0;
        if (ast_try_sig(&a, name, &rty)) { found = 1; break; }
    }
    if (!found) {
        ast_skip(&a);
        return a.err ? a.err : SEM_UNKNOWN;
    }
    fn = ast_parse_fn(&a, name, rty);
    if (fn < 0) return a.err ? a.err : SEM_INVALID;
    g->node[fn].den = lang == GV3_LANG_CPP ? GV3_DEN_CPP : GV3_DEN_C;
    prevfn = fn;
    nfn = 1;
    endi = a.i;
    for (;;) {
        found = 0;
        for (at = endi; source[at]; at++) {
            a.i = at;
            a.err = 0;
            a.nparam = 0;
            a.nlocal = 0;
            a.depth = 0;
            if (ast_try_sig(&a, name, &rty)) { found = 1; break; }
        }
        if (!found) break;
        if (nfn >= AST_FN_MAX) return SEM_CAPACITY;
        fn = ast_parse_fn(&a, name, rty);
        if (fn < 0) return a.err ? a.err : SEM_INVALID;
        g->node[fn].den = lang == GV3_LANG_CPP ? GV3_DEN_CPP : GV3_DEN_C;
        g->node[prevfn].c = fn;
        prevfn = fn;
        nfn++;
        endi = a.i;
    }
    if (!ast_calls_resolved(g)) return SEM_UNKNOWN;
    ast_stamp_calls(g);
    a.i = endi;
    a.err = 0;
    ast_skip(&a);
    if (a.err) return a.err;
    if (a.s[a.i]) return SEM_INVALID;
    return SEM_OK;
}

int gv3_ast_parse(const char *source, SemGraph *g) {
    u32 lang;
    if (!source || !g) return SEM_INVALID;
    sem_graph_init(g);
    lang = gv3_ast_detect(source);
    if (lang == GV3_LANG_MASM) return masm_parse(source, g);
    return ast_parse_c(source, g, lang);
}

enum {
    MASM_MOV = 1, MASM_ADD, MASM_SUB, MASM_IMUL, MASM_AND, MASM_OR, MASM_XOR,
    MASM_CMP, MASM_INC, MASM_DEC, MASM_NEG, MASM_RET, MASM_JMP,
    MASM_JE, MASM_JNE, MASM_JL, MASM_JLE, MASM_JG, MASM_JGE
};

typedef struct {
    const char *s;
    u32 i;
    SemGraph *g;
    int err;
    int first, prev;
} Masm;

static int masm_space(char c) { return ast_space(c); }
static void masm_skip(Masm *m) {
    for (;;) {
        while (masm_space(m->s[m->i])) m->i++;
        if (m->s[m->i] == ';') {
            while (m->s[m->i] && m->s[m->i] != '\n') m->i++;
            continue;
        }
        break;
    }
}
static int masm_ident(Masm *m, char *out) {
    u32 n = 0;
    masm_skip(m);
    if (!ast_id0(m->s[m->i]) && m->s[m->i] != '.') return 0;
    if (m->s[m->i] == '.') out[n++] = m->s[m->i++];
    if (!ast_id0(m->s[m->i]) && !(m->s[m->i] >= '0' && m->s[m->i] <= '9')) {
        if (n) { out[n] = 0; return 1; }
        return 0;
    }
    while ((ast_id(m->s[m->i]) || m->s[m->i] == '.') && n + 1 < SEM_WORD) out[n++] = m->s[m->i++];
    while (ast_id(m->s[m->i]) || m->s[m->i] == '.') m->i++;
    out[n] = 0;
    return n != 0;
}
static void masm_canon_reg(char *id) {
    u32 n = 0;
    while (id[n]) {
        if (id[n] >= 'A' && id[n] <= 'Z') id[n] = (char)(id[n] + 32);
        n++;
    }
    if (sem_eq(id, "eax")) sem_copy(id, SEM_WORD, "rax");
    else if (sem_eq(id, "ecx")) sem_copy(id, SEM_WORD, "rcx");
    else if (sem_eq(id, "edx")) sem_copy(id, SEM_WORD, "rdx");
    else if (sem_eq(id, "ebx")) sem_copy(id, SEM_WORD, "rbx");
    else if (sem_eq(id, "r8d")) sem_copy(id, SEM_WORD, "r8");
    else if (sem_eq(id, "r9d")) sem_copy(id, SEM_WORD, "r9");
}
static int masm_is_reg(const char *id) {
    return sem_eq(id, "rax") || sem_eq(id, "rcx") || sem_eq(id, "rdx") || sem_eq(id, "rbx") ||
           sem_eq(id, "r8") || sem_eq(id, "r9") || sem_eq(id, "rsi") || sem_eq(id, "rdi");
}
static int masm_hex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
static int masm_imm(Masm *m, i64 *out) {
    char buf[SEM_WORD];
    u32 n = 0, i;
    int neg = 0, hex = 0;
    u64 v = 0;
    masm_skip(m);
    if (m->s[m->i] == '-') { neg = 1; m->i++; masm_skip(m); }
    if (!(m->s[m->i] >= '0' && m->s[m->i] <= '9')) return 0;
    while (masm_hex(m->s[m->i]) && n + 1 < SEM_WORD) {
        if ((m->s[m->i] >= 'a' && m->s[m->i] <= 'f') || (m->s[m->i] >= 'A' && m->s[m->i] <= 'F')) hex = 1;
        buf[n++] = m->s[m->i++];
    }
    buf[n] = 0;
    if (m->s[m->i] == 'h' || m->s[m->i] == 'H') { hex = 1; m->i++; }
    if (!hex) {
        if (!sem_parse_i64(neg ? buf : buf, out)) {
            /* parse with optional sign below */
        }
        if (!neg) return sem_parse_i64(buf, out);
        if (!sem_parse_i64(buf, out)) return 0;
        *out = -*out;
        return 1;
    }
    for (i = 0; buf[i]; i++) {
        char c = buf[i];
        u32 d;
        if (c >= '0' && c <= '9') d = (u32)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (u32)(c - 'a' + 10);
        else d = (u32)(c - 'A' + 10);
        if (v > 0x0fffffffffffffffull) return 0;
        v = (v << 4) | d;
    }
    *out = neg ? -(i64)v : (i64)v;
    return 1;
}
static int masm_node(Masm *m, u32 kind, u32 op, i64 num, int left, int right, const char *name) {
    int id = sem_graph_add(m->g, kind, op, num, GV3_DEN_MASM, left, right, name);
    if (id < 0) { m->err = SEM_CAPACITY; return -1; }
    m->g->node[id].unit = SEM_TY_I64;
    m->g->node[id].den = GV3_DEN_MASM;
    return id;
}
static void masm_link(Masm *m, int id) {
    if (id < 0) return;
    if (m->first < 0) m->first = id;
    else m->g->node[m->prev].c = id;
    m->prev = id;
}
static int masm_operand(Masm *m) {
    char id[SEM_WORD];
    i64 v = 0;
    u32 save;
    masm_skip(m);
    save = m->i;
    if (masm_imm(m, &v)) return masm_node(m, SEM_VALUE, SEM_OP_NONE, v, -1, -1, 0);
    m->i = save;
    if (!masm_ident(m, id)) { m->err = SEM_INVALID; return -1; }
    masm_canon_reg(id);
    if (!masm_is_reg(id)) { m->err = SEM_UNKNOWN; return -1; }
    masm_skip(m);
    if (m->s[m->i] == '[') { m->err = SEM_UNKNOWN; return -1; }
    return masm_node(m, SEM_VARIABLE, SEM_OP_NONE, 0, -1, -1, id);
}
static int masm_need_comma(Masm *m) {
    masm_skip(m);
    if (m->s[m->i] != ',') { m->err = SEM_INVALID; return 0; }
    m->i++;
    return 1;
}
static u32 masm_jcc(const char *id) {
    if (sem_ieq(id, "je") || sem_ieq(id, "jz")) return MASM_JE;
    if (sem_ieq(id, "jne") || sem_ieq(id, "jnz")) return MASM_JNE;
    if (sem_ieq(id, "jl") || sem_ieq(id, "jnge")) return MASM_JL;
    if (sem_ieq(id, "jle") || sem_ieq(id, "jng")) return MASM_JLE;
    if (sem_ieq(id, "jg") || sem_ieq(id, "jnle")) return MASM_JG;
    if (sem_ieq(id, "jge") || sem_ieq(id, "jnl")) return MASM_JGE;
    if (sem_ieq(id, "jns")) return MASM_JGE;
    if (sem_ieq(id, "js")) return MASM_JL;
    return 0;
}
static int masm_dir_skip(Masm *m, const char *id) {
    if (id[0] == '.') {
        while (m->s[m->i] && m->s[m->i] != '\n') m->i++;
        return 1;
    }
    if (sem_ieq(id, "option") || sem_ieq(id, "PUBLIC") || sem_ieq(id, "EXTERN") ||
        sem_ieq(id, "EXTERNDEF") || sem_ieq(id, "ALIGN") || sem_ieq(id, "INCLUDE") ||
        sem_ieq(id, "includelib")) {
        while (m->s[m->i] && m->s[m->i] != '\n') m->i++;
        return 1;
    }
    return 0;
}
static int masm_one_proc(Masm *m, const char *want, int *fn_out) {
    char id[SEM_WORD], name[SEM_WORD], endn[SEM_WORD];
    u32 save, jc;
    int fn = -1, left, right, ins, found = 0;
    m->first = -1;
    m->prev = -1;
    name[0] = 0;
    for (;;) {
        masm_skip(m);
        if (!m->s[m->i]) break;
        save = m->i;
        if (!masm_ident(m, id)) { m->err = SEM_INVALID; return 0; }
        masm_skip(m);
        if (m->s[m->i] == ':' && !sem_ieq(id, "PROC")) {
            m->i++;
            if (found) {
                ins = masm_node(m, SEM_ENTITY, SEM_OP_NONE, 0, -1, -1, id);
                if (ins < 0) return 0;
                masm_link(m, ins);
            }
            continue;
        }
        if (masm_dir_skip(m, id)) continue;
        if (!found) {
            if (m->s[m->i] && ast_ikw_at(m->s, m->i, "PROC")) {
                m->i += 4;
                if (want && !sem_ieq(id, want)) {
                    while (m->s[m->i]) {
                        u32 at = m->i;
                        masm_skip(m);
                        if (!masm_ident(m, endn)) { m->i++; continue; }
                        masm_skip(m);
                        if (ast_ikw_at(m->s, m->i, "ENDP") || sem_ieq(endn, "ENDP")) {
                            if (sem_ieq(endn, "ENDP")) { m->i += 4; break; }
                            m->i += 4;
                            break;
                        }
                        if (m->i == at) m->i++;
                    }
                    continue;
                }
                sem_copy(name, SEM_WORD, id);
                fn = masm_node(m, SEM_FUNCTION, SEM_OP_NONE, 0, -1, -1, name);
                if (fn < 0) return 0;
                found = 1;
                continue;
            }
            m->i = save;
            /* Skip data/code preamble lines until a PROC header. */
            if (m->s[m->i] == '.') {
                while (m->s[m->i] && m->s[m->i] != '\n') m->i++;
                continue;
            }
            while (m->s[m->i] && m->s[m->i] != '\n') m->i++;
            continue;
        }
        if (sem_ieq(id, "ENDP") || ast_ikw_at(m->s, save, "ENDP")) {
            break;
        }
        if (sem_ieq(id, name) ) {
            masm_skip(m);
            if (ast_ikw_at(m->s, m->i, "ENDP")) { m->i += 4; break; }
        }
        if (sem_ieq(id, "ret")) {
            ins = masm_node(m, SEM_RESULT, SEM_OP_NONE, MASM_RET, -1, -1, "rax");
            if (ins < 0) return 0;
            masm_link(m, ins);
            continue;
        }
        if (sem_ieq(id, "jmp")) {
            if (!masm_ident(m, endn)) { m->err = SEM_INVALID; return 0; }
            ins = masm_node(m, SEM_CONDITION, SEM_OP_NONE, MASM_JMP, -1, -1, endn);
            if (ins < 0) return 0;
            masm_link(m, ins);
            continue;
        }
        jc = masm_jcc(id);
        if (jc) {
            if (!masm_ident(m, endn)) { m->err = SEM_INVALID; return 0; }
            ins = masm_node(m, SEM_CONDITION, SEM_OP_NONE, (i64)jc, -1, -1, endn);
            if (ins < 0) return 0;
            masm_link(m, ins);
            continue;
        }
        if (sem_ieq(id, "nop")) continue;
        left = -1;
        right = -1;
        if (sem_ieq(id, "mov") || sem_ieq(id, "add") || sem_ieq(id, "sub") || sem_ieq(id, "imul") ||
            sem_ieq(id, "and") || sem_ieq(id, "or") || sem_ieq(id, "xor") || sem_ieq(id, "cmp") ||
            sem_ieq(id, "test")) {
            left = masm_operand(m);
            if (left < 0 || !masm_need_comma(m)) return 0;
            right = masm_operand(m);
            if (right < 0) return 0;
            if (m->g->node[left].kind != SEM_VARIABLE) { m->err = SEM_UNKNOWN; return 0; }
            if (sem_ieq(id, "test")) {
                /* test x,x lowers to cmp x,0 when both operands are the same register. */
                if (m->g->node[right].kind == SEM_VARIABLE &&
                    sem_eq(m->g->node[left].name, m->g->node[right].name)) {
                    right = masm_node(m, SEM_VALUE, SEM_OP_NONE, 0, -1, -1, 0);
                    if (right < 0) return 0;
                    ins = masm_node(m, SEM_CONSTRAINT, SEM_OP_EQ, MASM_CMP, left, right, m->g->node[left].name);
                } else { m->err = SEM_UNKNOWN; return 0; }
            } else if (sem_ieq(id, "cmp")) {
                ins = masm_node(m, SEM_CONSTRAINT, SEM_OP_EQ, MASM_CMP, left, right, m->g->node[left].name);
            } else {
                u32 mn = MASM_MOV;
                if (sem_ieq(id, "add")) mn = MASM_ADD;
                else if (sem_ieq(id, "sub")) mn = MASM_SUB;
                else if (sem_ieq(id, "imul")) mn = MASM_IMUL;
                else if (sem_ieq(id, "and")) mn = MASM_AND;
                else if (sem_ieq(id, "or")) mn = MASM_OR;
                else if (sem_ieq(id, "xor")) mn = MASM_XOR;
                ins = masm_node(m, SEM_RELATION, SEM_OP_NONE, (i64)mn, left, right, m->g->node[left].name);
            }
            if (ins < 0) return 0;
            masm_link(m, ins);
            continue;
        }
        if (sem_ieq(id, "inc") || sem_ieq(id, "dec") || sem_ieq(id, "neg")) {
            left = masm_operand(m);
            if (left < 0) return 0;
            if (m->g->node[left].kind != SEM_VARIABLE) { m->err = SEM_UNKNOWN; return 0; }
            ins = masm_node(m, SEM_RELATION, SEM_OP_NONE,
                            sem_ieq(id, "inc") ? MASM_INC : (sem_ieq(id, "dec") ? MASM_DEC : MASM_NEG),
                            left, -1, m->g->node[left].name);
            if (ins < 0) return 0;
            masm_link(m, ins);
            continue;
        }
        m->err = SEM_UNKNOWN;
        return 0;
    }
    if (!found || !name[0] || m->first < 0 || fn < 0) { m->err = m->err ? m->err : SEM_UNKNOWN; return 0; }
    m->g->node[fn].a = m->first;
    *fn_out = fn;
    return 1;
}
static int masm_uses(const SemGraph *g, int body, const char *reg) {
    u32 i;
    int id = body;
    while (id >= 0 && (u32)id < g->count) {
        if (g->node[id].kind == SEM_VARIABLE && sem_eq(g->node[id].name, reg)) return 1;
        if ((g->node[id].kind == SEM_RELATION || g->node[id].kind == SEM_CONSTRAINT ||
             g->node[id].kind == SEM_RESULT) && sem_eq(g->node[id].name, reg))
            return 1;
        if (g->node[id].a >= 0 && (u32)g->node[id].a < g->count &&
            g->node[g->node[id].a].kind == SEM_VARIABLE && sem_eq(g->node[g->node[id].a].name, reg))
            return 1;
        if (g->node[id].b >= 0 && (u32)g->node[id].b < g->count &&
            g->node[g->node[id].b].kind == SEM_VARIABLE && sem_eq(g->node[g->node[id].b].name, reg))
            return 1;
        id = g->node[id].c;
    }
    for (i = 0; i < g->count; i++) {
        if (g->node[i].kind == SEM_VARIABLE && sem_eq(g->node[i].name, reg)) return 1;
    }
    return 0;
}
static int masm_bind_params(SemGraph *g, int fn) {
    static const char *regs[4] = { "rcx", "rdx", "r8", "r9" };
    u32 n = 0, i;
    int prev = -1, p;
    if (masm_uses(g, g->node[fn].a, "r9")) n = 4;
    else if (masm_uses(g, g->node[fn].a, "r8")) n = 3;
    else if (masm_uses(g, g->node[fn].a, "rdx")) n = 2;
    else if (masm_uses(g, g->node[fn].a, "rcx")) n = 1;
    g->node[fn].num = (i64)n;
    for (i = 0; i < n; i++) {
        p = sem_graph_add(g, SEM_VARIABLE, SEM_OP_NONE, (i64)i, GV3_DEN_MASM, -1, -1, regs[i]);
        if (p < 0) return 0;
        g->node[p].unit = SEM_TY_I64;
        g->node[p].den = GV3_DEN_MASM;
        if (prev < 0) g->node[fn].b = p;
        else g->node[prev].c = p;
        prev = p;
    }
    return 1;
}
static int masm_parse(const char *source, SemGraph *g) {
    Masm m;
    int fn = -1, prev = -1, nfn = 0;
    gv_zero(&m, sizeof m);
    m.s = source;
    m.g = g;
    for (;;) {
        if (!masm_one_proc(&m, 0, &fn)) {
            if (nfn) break;
            return m.err ? m.err : SEM_UNKNOWN;
        }
        if (!masm_bind_params(g, fn)) return SEM_CAPACITY;
        if (prev >= 0) g->node[prev].c = fn;
        prev = fn;
        nfn++;
        if (nfn >= AST_FN_MAX) return SEM_CAPACITY;
        masm_skip(&m);
        if (!m.s[m.i]) break;
    }
    return nfn ? SEM_OK : SEM_UNKNOWN;
}

static int ast_fn_at(const SemGraph *g, u32 index) {
    u32 n = 0;
    int fn;
    if (!g || !g->count || g->node[0].kind != SEM_FUNCTION) return -1;
    fn = 0;
    while (fn >= 0 && (u32)fn < g->count && g->node[fn].kind == SEM_FUNCTION) {
        if (n == index) return fn;
        n++;
        fn = g->node[fn].c;
    }
    return -1;
}
u32 gv3_ast_graph_lang(const SemGraph *g) {
    if (!g || !g->count) return GV3_LANG_NONE;
    if (g->node[0].den == GV3_DEN_MASM) return GV3_LANG_MASM;
    if (g->node[0].den == GV3_DEN_CPP) return GV3_LANG_CPP;
    return GV3_LANG_C;
}
u32 gv3_ast_fn_count(const SemGraph *g) {
    u32 n = 0;
    int fn = ast_fn_at(g, 0);
    while (fn >= 0) {
        n++;
        fn = g->node[fn].c;
        if (fn >= 0 && ((u32)fn >= g->count || g->node[fn].kind != SEM_FUNCTION)) break;
    }
    return n;
}
int gv3_ast_fn_name(const SemGraph *g, u32 index, char *name, u32 cap) {
    int fn = ast_fn_at(g, index);
    if (fn < 0 || !name || cap < 2) return SEM_INVALID;
    sem_copy(name, cap, g->node[fn].name);
    return SEM_OK;
}
int gv3_ast_fn_nparam(const SemGraph *g, u32 index, u32 *nparam) {
    int fn = ast_fn_at(g, index), p;
    u32 n = 0;
    if (fn < 0 || !nparam) return SEM_INVALID;
    p = g->node[fn].b;
    while (p >= 0 && (u32)p < g->count && g->node[p].kind == SEM_VARIABLE && n < 4) {
        n++;
        p = g->node[p].c;
    }
    *nparam = n;
    return SEM_OK;
}
int gv3_ast_fn_rtype(const SemGraph *g, u32 index, u32 *ty) {
    int fn = ast_fn_at(g, index);
    if (fn < 0 || !ty) return SEM_INVALID;
    *ty = g->node[fn].unit ? g->node[fn].unit : SEM_TY_I64;
    return SEM_OK;
}
int gv3_ast_fn_param(const SemGraph *g, u32 index, u32 pidx, char *name, u32 cap, u32 *ty) {
    int fn = ast_fn_at(g, index), p;
    u32 n = 0;
    if (fn < 0) return SEM_INVALID;
    p = g->node[fn].b;
    while (p >= 0 && (u32)p < g->count && g->node[p].kind == SEM_VARIABLE) {
        if (n == pidx) {
            if (name && cap) sem_copy(name, cap, g->node[p].name);
            if (ty) *ty = g->node[p].unit ? g->node[p].unit : SEM_TY_I64;
            return SEM_OK;
        }
        n++;
        p = g->node[p].c;
    }
    return SEM_UNKNOWN;
}
int gv3_ast_find_sym(const SemGraph *g, const char *name, u32 *kind, u32 *ty, int *node) {
    u32 i;
    if (!g || !name) return SEM_INVALID;
    for (i = 0; i < g->count; i++) {
        if ((g->node[i].kind == SEM_FUNCTION || g->node[i].kind == SEM_VARIABLE) &&
            sem_eq(g->node[i].name, name)) {
            if (kind) *kind = g->node[i].kind;
            if (ty) *ty = g->node[i].unit ? g->node[i].unit : SEM_TY_I64;
            if (node) *node = (int)i;
            return SEM_OK;
        }
    }
    return SEM_UNKNOWN;
}

static int ast_copy_span(const char *s, u32 a, u32 b, char *out, u32 cap) {
    u32 n = 0;
    if (!out || cap < 2 || b < a) return SEM_INVALID;
    while (a < b && n + 1 < cap) out[n++] = s[a++];
    out[n] = 0;
    return a == b ? SEM_OK : SEM_CAPACITY;
}
static int ast_match_pair(const char *s, u32 *i, char open, char close) {
    u32 depth = 0;
    if (s[*i] != open) return 0;
    for (; s[*i]; (*i)++) {
        if (s[*i] == open) depth++;
        else if (s[*i] == close) {
            depth--;
            if (!depth) { (*i)++; return 1; }
        }
    }
    return 0;
}
int gv3_ast_extract_named(const char *source, const char *name, char *out, u32 cap) {
    u32 i, start, save;
    char id[SEM_WORD];
    Ast a;
    Masm m;
    if (!source || !name || !out || cap < 2) return SEM_INVALID;
    out[0] = 0;
    if (gv3_ast_detect(source) == GV3_LANG_MASM) {
        gv_zero(&m, sizeof m);
        m.s = source;
        for (;;) {
            masm_skip(&m);
            if (!m.s[m.i]) return SEM_UNKNOWN;
            start = m.i;
            if (!masm_ident(&m, id)) { m.i++; continue; }
            masm_skip(&m);
            if (sem_ieq(id, name) && ast_ikw_at(m.s, m.i, "PROC")) {
                m.i += 4;
                for (;;) {
                    masm_skip(&m);
                    if (!m.s[m.i]) return SEM_INVALID;
                    save = m.i;
                    if (!masm_ident(&m, id)) { m.i++; continue; }
                    if (sem_ieq(id, name)) {
                        masm_skip(&m);
                        if (ast_ikw_at(m.s, m.i, "ENDP")) {
                            m.i += 4;
                            return ast_copy_span(source, start, m.i, out, cap);
                        }
                    }
                    if (sem_ieq(id, "ENDP")) return ast_copy_span(source, start, m.i, out, cap);
                    if (m.i == save) m.i++;
                }
            }
        }
    }
    gv_zero(&a, sizeof a);
    a.s = source;
    for (i = 0; source[i]; i++) {
        if (i && ast_id(source[i - 1])) continue;
        if (!ast_id0(source[i])) continue;
        a.i = i;
        if (!ast_ident(&a, id) || !sem_eq(id, name)) continue;
        ast_skip(&a);
        if (a.s[a.i] != '(') continue;
        save = a.i;
        if (!ast_match_pair(a.s, &a.i, '(', ')')) continue;
        ast_skip(&a);
        if (a.s[a.i] != '{') continue;
        if (!ast_match_pair(a.s, &a.i, '{', '}')) return SEM_INVALID;
        start = i;
        while (start && source[start - 1] != '\n' && source[start - 1] != ';' && source[start - 1] != '}')
            start--;
        while (source[start] == ' ' || source[start] == '\t') start++;
        (void)save;
        return ast_copy_span(source, start, a.i, out, cap);
    }
    return SEM_UNKNOWN;
}

int gv3_ast_is_expr_graph(const SemGraph *g) {
    u32 k;
    if (!g || !g->count) return 0;
    k = g->node[0].kind;
    return k == SEM_VALUE || k == SEM_VARIABLE || k == SEM_EXPRESSION || k == SEM_PROCEDURE;
}
int gv3_ast_node_type(const SemGraph *g, int id, u32 *ty) {
    if (!g || !ty || id < 0 || (u32)id >= g->count) return SEM_INVALID;
    *ty = g->node[id].unit ? g->node[id].unit : SEM_TY_I64;
    if (*ty != SEM_TY_I64 && *ty != SEM_TY_U32) return SEM_UNKNOWN;
    return SEM_OK;
}
int gv3_ast_root_type(const SemGraph *g, u32 *ty) {
    if (!g || !g->count || !ty) return SEM_INVALID;
    return gv3_ast_node_type(g, 0, ty);
}
static int ast_parse_expr_run(const char *source, const char *const *names, const u32 *types, u32 nbind, SemGraph *g) {
    Ast a;
    int root;
    u32 i;
    if (!source || !g) return SEM_INVALID;
    if (!source[0]) return SEM_INVALID;
    sem_graph_init(g);
    gv_zero(&a, sizeof a);
    a.s = source;
    a.g = g;
    a.freevar = names ? 0 : 1;
    if (nbind && (!names || !types)) return SEM_INVALID;
    if (nbind > AST_LOCAL_MAX) return SEM_CAPACITY;
    for (i = 0; i < nbind; i++) {
        if (!names[i] || !names[i][0]) return SEM_INVALID;
        if (types[i] != SEM_TY_I64 && types[i] != SEM_TY_U32) return SEM_INVALID;
        if (!ast_add_local(&a, names[i], types[i])) return a.err ? a.err : SEM_INVALID;
    }
    ast_skip(&a);
    if (a.err) return a.err;
    root = ast_expr(&a);
    if (root < 0) return a.err ? a.err : SEM_INVALID;
    ast_skip(&a);
    if (a.err) return a.err;
    if (a.s[a.i]) return SEM_INVALID;
    if (root != 0) {
        /* Keep the parsed root reachable as node[0] by swapping if needed. */
        SemNode tmp = g->node[0];
        g->node[0] = g->node[root];
        g->node[root] = tmp;
        for (i = 0; i < g->count; i++) {
            if (g->node[i].a == 0) g->node[i].a = root;
            else if (g->node[i].a == root) g->node[i].a = 0;
            if (g->node[i].b == 0) g->node[i].b = root;
            else if (g->node[i].b == root) g->node[i].b = 0;
            if (g->node[i].c == 0) g->node[i].c = root;
            else if (g->node[i].c == root) g->node[i].c = 0;
        }
    }
    return SEM_OK;
}
int gv3_ast_parse_expr(const char *source, SemGraph *g) {
    return ast_parse_expr_run(source, 0, 0, 0, g);
}
int gv3_ast_parse_expr_bind(const char *source, const char *const *names, const u32 *types, u32 nbind, SemGraph *g) {
    if (!nbind) return ast_parse_expr_run(source, names, types, 0, g);
    return ast_parse_expr_run(source, names, types, nbind, g);
}
