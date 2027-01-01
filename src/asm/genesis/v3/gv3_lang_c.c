/* Bounded C frontend and C emitter. Kernel32 only, no CRT. */
#include "gv3_lang_c.h"
#include "gv3_ast.h"

#define C_DEPTH 32
#define C_DEN_C 1
#define C_BIND_MAX 16
#define C_LOOP_MAX 4096
#define C_CALL_MAX 16

typedef struct {
    const char *s;
    u32 i;
    SemGraph *g;
    char pname[GV3_C_PARAM_MAX][SEM_WORD];
    u32 ptype[GV3_C_PARAM_MAX];
    u32 pconst[GV3_C_PARAM_MAX];
    u32 nparam;
    char lname[GV3_C_LOCAL_MAX][SEM_WORD];
    u32 ltype[GV3_C_LOCAL_MAX];
    u32 nlocal;
    int err;
    u32 depth;
} CAst;

typedef struct {
    char *out;
    u32 cap, n;
} CEmit;

typedef struct {
    char name[C_BIND_MAX][SEM_WORD];
    i64 val[C_BIND_MAX];
    u32 ty[C_BIND_MAX];
    const i64 *ptr[C_BIND_MAX];
    u32 n;
    u32 arr_n;
} CEnv;

static void cz(void *d, u32 n) {
    u8 *p = (u8 *)d;
    while (n--) *p++ = 0;
}
static u32 clen(const char *s) {
    u32 n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}
static int ceq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}
static int cspace(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}
static int cid0(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
static int cid(char c) { return cid0(c) || (c >= '0' && c <= '9'); }
static int cty_scalar(u32 ty) { return ty == SEM_TY_I64 || ty == SEM_TY_U32; }
static int cty_ptr(u32 ty) { return ty == GV3_C_TY_PTR_I64 || ty == GV3_C_TY_PTR_U32; }
static u32 cty_elem(u32 ty) {
    if (ty == GV3_C_TY_PTR_U32) return SEM_TY_U32;
    if (ty == GV3_C_TY_PTR_I64) return SEM_TY_I64;
    return ty;
}
static u32 cty_ptr_of(u32 elem) {
    return elem == SEM_TY_U32 ? GV3_C_TY_PTR_U32 : GV3_C_TY_PTR_I64;
}
static i64 ccast(i64 v, u32 ty) {
    if (ty == SEM_TY_U32) return (i64)(u32)v;
    return v;
}

static int ckw_at(const char *s, u32 i, const char *kw) {
    u32 n = 0;
    while (kw[n]) {
        if (s[i + n] != kw[n]) return 0;
        n++;
    }
    return !cid(s[i + n]);
}

static void cskip(CAst *a) {
    for (;;) {
        while (cspace(a->s[a->i])) a->i++;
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
            if (ckw_at(a->s, j, "include") || ckw_at(a->s, j, "pragma")) {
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

static int ckw(CAst *a, const char *kw) {
    u32 n = 0, i;
    cskip(a);
    i = a->i;
    while (kw[n]) {
        if (a->s[i + n] != kw[n]) return 0;
        n++;
    }
    if (cid(a->s[i + n])) return 0;
    a->i = i + n;
    return 1;
}

static int cident(CAst *a, char *out) {
    u32 n = 0;
    cskip(a);
    if (!cid0(a->s[a->i])) return 0;
    while (cid(a->s[a->i]) && n + 1 < SEM_WORD) out[n++] = a->s[a->i++];
    while (cid(a->s[a->i])) a->i++;
    out[n] = 0;
    return n != 0;
}

static int cskip_qual_const(CAst *a, u32 *is_const) {
    if (is_const) *is_const = 0;
    for (;;) {
        cskip(a);
        if (ckw(a, "const")) {
            if (is_const) *is_const = 1;
            continue;
        }
        if (ckw(a, "static") || ckw(a, "extern") || ckw(a, "inline") ||
            ckw(a, "register") || ckw(a, "volatile") || ckw(a, "signed"))
            continue;
        break;
    }
    return a->err ? 0 : 1;
}

static int ctype_elem(CAst *a, u32 *ty) {
    char id[SEM_WORD];
    u32 save, save2;
    cskip(a);
    save = a->i;
    if (!cident(a, id)) { a->i = save; return 0; }
    if (ceq(id, "i64") || ceq(id, "int") || ceq(id, "bool") || ceq(id, "short")) {
        *ty = SEM_TY_I64;
        return 1;
    }
    if (ceq(id, "long")) {
        *ty = SEM_TY_I64;
        save2 = a->i;
        if (ckw(a, "long")) { /* long long */ }
        else a->i = save2;
        return 1;
    }
    if (ceq(id, "u32") || ceq(id, "unsigned")) {
        *ty = SEM_TY_U32;
        save2 = a->i;
        if (ckw(a, "int") || ckw(a, "long")) { }
        else a->i = save2;
        return 1;
    }
    a->i = save;
    return 0;
}

static int cnode(CAst *a, u32 kind, u32 op, i64 num, int left, int right, const char *name, u32 ty) {
    int id = sem_graph_add(a->g, kind, op, num, 1, left, right, name);
    if (id < 0) { a->err = SEM_CAPACITY; return -1; }
    a->g->node[id].unit = ty ? ty : SEM_TY_I64;
    return id;
}

static int chex_digit(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
static u32 chex_val(char c) {
    if (c >= '0' && c <= '9') return (u32)(c - '0');
    if (c >= 'a' && c <= 'f') return (u32)(c - 'a' + 10);
    return (u32)(c - 'A' + 10);
}

static int cnumber(CAst *a, i64 *out, u32 *ty) {
    char num[SEM_WORD];
    u32 n = 0;
    u64 v = 0;
    cskip(a);
    if (a->s[a->i] == '0' && (a->s[a->i + 1] == 'x' || a->s[a->i + 1] == 'X')) {
        a->i += 2;
        if (!chex_digit(a->s[a->i])) { a->err = SEM_INVALID; return 0; }
        while (chex_digit(a->s[a->i])) {
            if (v > 0x0fffffffffffffffull) { a->err = SEM_INVALID; return 0; }
            v = (v << 4) | chex_val(a->s[a->i++]);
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
        if (cid(a->s[a->i])) { a->err = SEM_INVALID; return 0; }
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
    if (cid(a->s[a->i])) { a->err = SEM_INVALID; return 0; }
    return 1;
}

static int cfind_bind(CAst *a, const char *name, u32 *ty, u32 *is_const) {
    u32 i;
    for (i = 0; i < a->nparam; i++) if (ceq(a->pname[i], name)) {
        if (ty) *ty = a->ptype[i];
        if (is_const) *is_const = a->pconst[i];
        return 1;
    }
    for (i = 0; i < a->nlocal; i++) if (ceq(a->lname[i], name)) {
        if (ty) *ty = a->ltype[i];
        if (is_const) *is_const = 0;
        return 1;
    }
    return 0;
}

static int cadd_local(CAst *a, const char *name, u32 ty) {
    u32 dummy = 0;
    if (cfind_bind(a, name, &dummy, 0)) { a->err = SEM_INVALID; return 0; }
    if (a->nlocal >= GV3_C_LOCAL_MAX) { a->err = SEM_CAPACITY; return 0; }
    sem_copy(a->lname[a->nlocal], SEM_WORD, name);
    a->ltype[a->nlocal] = ty;
    a->nlocal++;
    return 1;
}

static int cexpr(CAst *a);
static int cstmt(CAst *a);
static int cblock(CAst *a);

static int cunsup_tok(CAst *a) {
    cskip(a);
    if (a->err) return 1;
    if (a->s[a->i] == '"' || a->s[a->i] == '\'') { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == ':') { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == '~') { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == '^') { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == '?' ) { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == '&' && a->s[a->i + 1] != '&') { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == '|' && a->s[a->i + 1] != '|') { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == '<' && a->s[a->i + 1] == '<') { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == '>' && a->s[a->i + 1] == '>') { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == '+' && a->s[a->i + 1] == '+') { a->err = SEM_UNKNOWN; return 1; }
    if (a->s[a->i] == '-' && a->s[a->i + 1] == '-') { a->err = SEM_UNKNOWN; return 1; }
    return 0;
}

static int cargs(CAst *a, int *first, u32 *argc) {
    int arg, prev = -1;
    *first = -1;
    *argc = 0;
    cskip(a);
    if (a->s[a->i] == ')') return 1;
    for (;;) {
        u32 ty = 0;
        arg = cexpr(a);
        if (arg < 0) return 0;
        ty = a->g->node[arg].unit;
        if (cty_ptr(ty) || (a->g->node[arg].kind == SEM_VARIABLE &&
                            cfind_bind(a, a->g->node[arg].name, &ty, 0) && cty_ptr(ty))) {
            a->err = SEM_UNKNOWN;
            return 0;
        }
        if (*first < 0) *first = arg;
        else a->g->node[prev].c = arg;
        prev = arg;
        (*argc)++;
        if (*argc > GV3_C_PARAM_MAX) { a->err = SEM_CAPACITY; return 0; }
        cskip(a);
        if (a->s[a->i] == ',') { a->i++; continue; }
        return a->s[a->i] == ')';
    }
}

static int cprimary(CAst *a) {
    char id[SEM_WORD], num[SEM_WORD];
    u32 ty = SEM_TY_I64, argc = 0, is_const = 0;
    i64 v = 0;
    int node, first, idx;
    cskip(a);
    if (a->depth >= C_DEPTH) { a->err = SEM_CAPACITY; return -1; }
    a->depth++;
    if (a->s[a->i] == '(') {
        a->i++;
        node = cexpr(a);
        cskip(a);
        if (a->s[a->i] != ')') { a->err = SEM_INVALID; a->depth--; return -1; }
        a->i++;
        a->depth--;
        return node;
    }
    if (a->s[a->i] == '-' || (a->s[a->i] >= '0' && a->s[a->i] <= '9')) {
        int neg = 0;
        if (a->s[a->i] == '-') { neg = 1; a->i++; }
        if (!cnumber(a, &v, &ty)) { a->err = a->err ? a->err : SEM_INVALID; a->depth--; return -1; }
        if (neg) {
            if (v == (-9223372036854775807LL - 1)) { a->err = SEM_INVALID; a->depth--; return -1; }
            v = -v;
            ty = SEM_TY_I64;
        }
        sem_i64(v, num, SEM_WORD);
        node = cnode(a, SEM_VALUE, SEM_OP_NONE, v, -1, -1, num, ty);
        a->depth--;
        return node;
    }
    if (cunsup_tok(a)) { a->depth--; return -1; }
    if (!cident(a, id)) { a->err = a->err ? a->err : SEM_INVALID; a->depth--; return -1; }
    if (ceq(id, "true") || ceq(id, "false")) {
        node = cnode(a, SEM_VALUE, SEM_OP_NONE, ceq(id, "true") ? 1 : 0, -1, -1, id, SEM_TY_I64);
        a->depth--;
        return node;
    }
    cskip(a);
    if (a->s[a->i] == '(') {
        a->i++;
        if (!cargs(a, &first, &argc)) { if (!a->err) a->err = SEM_INVALID; a->depth--; return -1; }
        cskip(a);
        if (a->s[a->i] != ')') { a->err = SEM_INVALID; a->depth--; return -1; }
        a->i++;
        node = cnode(a, SEM_PROCEDURE, SEM_OP_NONE, (i64)argc, first, -1, id, SEM_TY_I64);
        a->depth--;
        return node;
    }
    if (!cfind_bind(a, id, &ty, &is_const)) { a->err = SEM_UNKNOWN; a->depth--; return -1; }
    cskip(a);
    if (a->s[a->i] == '[') {
        if (!cty_ptr(ty)) { a->err = SEM_INVALID; a->depth--; return -1; }
        a->i++;
        idx = cexpr(a);
        cskip(a);
        if (idx < 0 || a->s[a->i] != ']') { if (!a->err) a->err = SEM_INVALID; a->depth--; return -1; }
        a->i++;
        cskip(a);
        if (a->s[a->i] == '[') { a->err = SEM_UNKNOWN; a->depth--; return -1; }
        node = cnode(a, SEM_EXPRESSION, GV3_C_OP_INDEX, 0, idx, -1, id, cty_elem(ty));
        a->depth--;
        return node;
    }
    if (cty_ptr(ty)) { a->err = SEM_UNKNOWN; a->depth--; return -1; }
    node = cnode(a, SEM_VARIABLE, SEM_OP_NONE, 0, -1, -1, id, ty);
    a->depth--;
    return node;
}

static int cunary(CAst *a) {
    int inner, zero, node;
    cskip(a);
    if (cunsup_tok(a)) return -1;
    if (a->s[a->i] == '*') { a->err = SEM_UNKNOWN; return -1; }
    if (a->s[a->i] == '+') { a->i++; return cunary(a); }
    if (a->s[a->i] == '!') {
        a->i++;
        inner = cunary(a);
        if (inner < 0) return -1;
        return cnode(a, SEM_EXPRESSION, SEM_OP_NOT, 0, inner, -1, 0, SEM_TY_I64);
    }
    if (a->s[a->i] == '-') {
        a->i++;
        inner = cunary(a);
        if (inner < 0) return -1;
        zero = cnode(a, SEM_VALUE, SEM_OP_NONE, 0, -1, -1, "0", SEM_TY_I64);
        if (zero < 0) return -1;
        node = cnode(a, SEM_EXPRESSION, SEM_OP_SUB, 0, zero, inner, 0, SEM_TY_I64);
        return node;
    }
    return cprimary(a);
}

static int cmul(CAst *a) {
    int left, right, node;
    u32 op;
    left = cunary(a);
    if (left < 0) return -1;
    for (;;) {
        cskip(a);
        if (a->s[a->i] == '*') op = SEM_OP_MUL;
        else if (a->s[a->i] == '/') op = SEM_OP_DIV;
        else if (a->s[a->i] == '%') op = SEM_OP_MOD;
        else if (cunsup_tok(a)) return -1;
        else return left;
        a->i++;
        right = cunary(a);
        if (right < 0) return -1;
        node = cnode(a, SEM_EXPRESSION, op, 0, left, right, 0, SEM_TY_I64);
        if (node < 0) return -1;
        left = node;
    }
}

static int cadd(CAst *a) {
    int left, right, node;
    u32 op;
    left = cmul(a);
    if (left < 0) return -1;
    for (;;) {
        cskip(a);
        if (a->s[a->i] == '+') op = SEM_OP_ADD;
        else if (a->s[a->i] == '-') op = SEM_OP_SUB;
        else if (cunsup_tok(a)) return -1;
        else return left;
        a->i++;
        right = cmul(a);
        if (right < 0) return -1;
        node = cnode(a, SEM_EXPRESSION, op, 0, left, right, 0, SEM_TY_I64);
        if (node < 0) return -1;
        left = node;
    }
}

static int ccmp(CAst *a) {
    int left, right, node;
    u32 op;
    left = cadd(a);
    if (left < 0) return -1;
    for (;;) {
        cskip(a);
        op = SEM_OP_NONE;
        if (a->s[a->i] == '=' && a->s[a->i + 1] == '=') { op = SEM_OP_EQ; a->i += 2; }
        else if (a->s[a->i] == '!' && a->s[a->i + 1] == '=') { op = SEM_OP_NE; a->i += 2; }
        else if (a->s[a->i] == '<' && a->s[a->i + 1] == '=') { op = SEM_OP_LE; a->i += 2; }
        else if (a->s[a->i] == '>' && a->s[a->i + 1] == '=') { op = SEM_OP_GE; a->i += 2; }
        else if (a->s[a->i] == '<' && a->s[a->i + 1] != '<') { op = SEM_OP_LT; a->i++; }
        else if (a->s[a->i] == '>' && a->s[a->i + 1] != '>') { op = SEM_OP_GT; a->i++; }
        else if (cunsup_tok(a)) return -1;
        else return left;
        right = cadd(a);
        if (right < 0) return -1;
        node = cnode(a, SEM_EXPRESSION, op, 0, left, right, 0, SEM_TY_I64);
        if (node < 0) return -1;
        left = node;
    }
}

static int cand(CAst *a) {
    int left, right, node;
    left = ccmp(a);
    if (left < 0) return -1;
    for (;;) {
        cskip(a);
        if (!(a->s[a->i] == '&' && a->s[a->i + 1] == '&')) break;
        a->i += 2;
        right = ccmp(a);
        if (right < 0) return -1;
        node = cnode(a, SEM_EXPRESSION, SEM_OP_AND, 0, left, right, 0, SEM_TY_I64);
        if (node < 0) return -1;
        left = node;
    }
    return left;
}

static int cexpr(CAst *a) {
    int left, right, node;
    left = cand(a);
    if (left < 0) return -1;
    for (;;) {
        cskip(a);
        if (!(a->s[a->i] == '|' && a->s[a->i + 1] == '|')) break;
        a->i += 2;
        right = cand(a);
        if (right < 0) return -1;
        node = cnode(a, SEM_EXPRESSION, SEM_OP_OR, 0, left, right, 0, SEM_TY_I64);
        if (node < 0) return -1;
        left = node;
    }
    return left;
}

static int cneed_semi(CAst *a) {
    cskip(a);
    if (a->s[a->i] != ';') { a->err = SEM_INVALID; return 0; }
    a->i++;
    return 1;
}

static int cstmt_or_block(CAst *a) {
    cskip(a);
    if (a->s[a->i] == '{') return cblock(a);
    return cstmt(a);
}

static int cstmt(CAst *a) {
    char id[SEM_WORD];
    u32 ty = SEM_TY_I64, is_const = 0, argc = 0, save, ity;
    int node, cond, thenb, elseb, body, init, upd, expr, first, idx;
    cskip(a);
    if (a->err) return -1;
    if (a->s[a->i] == '{') return cblock(a);
    if (ckw(a, "switch") || ckw(a, "goto") || ckw(a, "break") || ckw(a, "continue") ||
        ckw(a, "do") || ckw(a, "struct") || ckw(a, "typedef") || ckw(a, "enum") ||
        ckw(a, "union") || ckw(a, "sizeof") || ckw(a, "class") || ckw(a, "template") ||
        ckw(a, "namespace") || ckw(a, "new") || ckw(a, "delete") || ckw(a, "try") ||
        ckw(a, "throw") || ckw(a, "using") || ckw(a, "float") || ckw(a, "double") ||
        ckw(a, "char")) {
        a->err = SEM_UNKNOWN;
        return -1;
    }
    if (ckw(a, "return")) {
        expr = cexpr(a);
        if (expr < 0) return -1;
        if (!cneed_semi(a)) return -1;
        return cnode(a, SEM_RESULT, SEM_OP_NONE, 0, expr, -1, 0, SEM_TY_I64);
    }
    if (ckw(a, "if")) {
        cskip(a);
        if (a->s[a->i] != '(') { a->err = SEM_INVALID; return -1; }
        a->i++;
        cond = cexpr(a);
        cskip(a);
        if (cond < 0 || a->s[a->i] != ')') { if (!a->err) a->err = SEM_INVALID; return -1; }
        a->i++;
        thenb = cstmt_or_block(a);
        if (thenb < 0) return -1;
        elseb = -1;
        if (ckw(a, "else")) {
            elseb = cstmt_or_block(a);
            if (elseb < 0) return -1;
        }
        return cnode(a, SEM_CONDITION, SEM_OP_NONE, (i64)elseb, cond, thenb, 0, SEM_TY_I64);
    }
    if (ckw(a, "while")) {
        cskip(a);
        if (a->s[a->i] != '(') { a->err = SEM_INVALID; return -1; }
        a->i++;
        cond = cexpr(a);
        cskip(a);
        if (cond < 0 || a->s[a->i] != ')') { if (!a->err) a->err = SEM_INVALID; return -1; }
        a->i++;
        body = cstmt_or_block(a);
        if (body < 0) return -1;
        return cnode(a, SEM_QUANTIFIER, SEM_OP_NONE, 0, cond, body, 0, SEM_TY_I64);
    }
    if (ckw(a, "for")) {
        cskip(a);
        if (a->s[a->i] != '(') { a->err = SEM_INVALID; return -1; }
        a->i++;
        init = -1;
        cskip(a);
        if (a->s[a->i] != ';') {
            ity = SEM_TY_I64;
            save = a->i;
            if (!cskip_qual_const(a, &is_const)) return -1;
            (void)is_const;
            if (ctype_elem(a, &ity) && cident(a, id)) {
                if (!cadd_local(a, id, ity)) return -1;
                cskip(a);
                expr = -1;
                if (a->s[a->i] == '=') { a->i++; expr = cexpr(a); if (expr < 0) return -1; }
                init = cnode(a, SEM_VARIABLE, SEM_OP_NONE, 1, expr, -1, id, ity);
                if (init < 0) return -1;
            } else {
                a->i = save;
                if (!cident(a, id) || !cfind_bind(a, id, &ty, &is_const)) { a->err = SEM_UNKNOWN; return -1; }
                if (cty_ptr(ty)) { a->err = SEM_UNKNOWN; return -1; }
                cskip(a);
                if (a->s[a->i] != '=') { a->err = SEM_INVALID; return -1; }
                a->i++;
                expr = cexpr(a);
                if (expr < 0) return -1;
                init = cnode(a, SEM_RELATION, SEM_OP_EQ, 0, -1, expr, id, ty);
                if (init < 0) return -1;
            }
        }
        if (!cneed_semi(a)) return -1;
        cond = -1;
        cskip(a);
        if (a->s[a->i] != ';') {
            cond = cexpr(a);
            if (cond < 0) return -1;
        } else {
            cond = cnode(a, SEM_VALUE, SEM_OP_NONE, 1, -1, -1, "1", SEM_TY_I64);
            if (cond < 0) return -1;
        }
        if (!cneed_semi(a)) return -1;
        upd = -1;
        cskip(a);
        if (a->s[a->i] != ')') {
            if (!cident(a, id) || !cfind_bind(a, id, &ty, &is_const)) { a->err = SEM_UNKNOWN; return -1; }
            if (cty_ptr(ty)) { a->err = SEM_UNKNOWN; return -1; }
            cskip(a);
            if (a->s[a->i] != '=') { a->err = SEM_INVALID; return -1; }
            a->i++;
            expr = cexpr(a);
            if (expr < 0) return -1;
            upd = cnode(a, SEM_RELATION, SEM_OP_EQ, 0, -1, expr, id, ty);
            if (upd < 0) return -1;
        }
        cskip(a);
        if (a->s[a->i] != ')') { a->err = SEM_INVALID; return -1; }
        a->i++;
        body = cstmt_or_block(a);
        if (body < 0) return -1;
        if (upd >= 0) {
            int tail = body;
            while (a->g->node[tail].c >= 0) tail = a->g->node[tail].c;
            a->g->node[tail].c = upd;
        }
        node = cnode(a, SEM_QUANTIFIER, SEM_OP_NONE, 0, cond, body, 0, SEM_TY_I64);
        if (node < 0) return -1;
        if (init >= 0) { a->g->node[init].c = node; return init; }
        return node;
    }
    save = a->i;
    if (!cskip_qual_const(a, &is_const)) return -1;
    if (ctype_elem(a, &ty) && cident(a, id)) {
        cskip(a);
        if (a->s[a->i] == '*' || a->s[a->i] == '[') { a->err = SEM_UNKNOWN; return -1; }
        if (!cadd_local(a, id, ty)) return -1;
        expr = -1;
        if (a->s[a->i] == '=') {
            a->i++;
            expr = cexpr(a);
            if (expr < 0) return -1;
        }
        if (!cneed_semi(a)) return -1;
        return cnode(a, SEM_VARIABLE, SEM_OP_NONE, 1, expr, -1, id, ty);
    }
    a->i = save;
    if (cident(a, id)) {
        if (!cfind_bind(a, id, &ty, &is_const)) { a->err = SEM_UNKNOWN; return -1; }
        cskip(a);
        if (a->s[a->i] == '[') {
            if (!cty_ptr(ty) || is_const) { a->err = SEM_UNKNOWN; return -1; }
            a->i++;
            idx = cexpr(a);
            cskip(a);
            if (idx < 0 || a->s[a->i] != ']') { if (!a->err) a->err = SEM_INVALID; return -1; }
            a->i++;
            cskip(a);
            if (a->s[a->i] != '=') { a->err = SEM_INVALID; return -1; }
            a->i++;
            expr = cexpr(a);
            if (expr < 0) return -1;
            if (!cneed_semi(a)) return -1;
            return cnode(a, SEM_RELATION, GV3_C_OP_INDEX, 0, idx, expr, id, cty_elem(ty));
        }
        if (a->s[a->i] == '=') {
            if (cty_ptr(ty)) { a->err = SEM_UNKNOWN; return -1; }
            a->i++;
            expr = cexpr(a);
            if (expr < 0) return -1;
            if (!cneed_semi(a)) return -1;
            return cnode(a, SEM_RELATION, SEM_OP_EQ, 0, -1, expr, id, ty);
        }
        if (a->s[a->i] == '(') {
            a->i++;
            if (!cargs(a, &first, &argc)) { if (!a->err) a->err = SEM_INVALID; return -1; }
            cskip(a);
            if (a->s[a->i] != ')') { a->err = SEM_INVALID; return -1; }
            a->i++;
            if (!cneed_semi(a)) return -1;
            return cnode(a, SEM_PROCEDURE, SEM_OP_NONE, (i64)argc, first, -1, id, SEM_TY_I64);
        }
        a->err = SEM_INVALID;
        return -1;
    }
    a->err = SEM_INVALID;
    return -1;
}

static int cblock(CAst *a) {
    int first = -1, prev = -1, st;
    cskip(a);
    if (a->s[a->i] != '{') { a->err = SEM_INVALID; return -1; }
    a->i++;
    cskip(a);
    if (a->s[a->i] == '}') { a->err = SEM_INVALID; return -1; }
    while (a->s[a->i] && a->s[a->i] != '}') {
        st = cstmt(a);
        if (st < 0) return -1;
        if (first < 0) first = st;
        else a->g->node[prev].c = st;
        prev = st;
        while (a->g->node[prev].c >= 0) prev = a->g->node[prev].c;
        cskip(a);
    }
    if (a->s[a->i] != '}') { a->err = SEM_INVALID; return -1; }
    a->i++;
    return first;
}

static int cparams(CAst *a) {
    char id[SEM_WORD];
    u32 ty, is_const, elem;
    a->nparam = 0;
    cskip(a);
    if (a->s[a->i] == ')') return 1;
    if (ckw(a, "void")) {
        cskip(a);
        return a->s[a->i] == ')';
    }
    for (;;) {
        ty = SEM_TY_I64;
        is_const = 0;
        elem = SEM_TY_I64;
        if (!cskip_qual_const(a, &is_const)) return 0;
        if (!ctype_elem(a, &elem)) return 0;
        ty = elem;
        cskip(a);
        if (a->s[a->i] == '*') {
            a->i++;
            ty = cty_ptr_of(elem);
        }
        if (!cident(a, id)) return 0;
        if (a->err) return 0;
        cskip(a);
        if (a->s[a->i] == '[') {
            a->i++;
            cskip(a);
            if (a->s[a->i] != ']') { a->err = SEM_UNKNOWN; return 0; }
            a->i++;
            ty = cty_ptr_of(elem);
        }
        if (a->s[a->i] == '*' || a->s[a->i] == '&' || a->s[a->i] == '[') { a->err = SEM_UNKNOWN; return 0; }
        if (a->nparam >= GV3_C_PARAM_MAX) { a->err = SEM_CAPACITY; return 0; }
        sem_copy(a->pname[a->nparam], SEM_WORD, id);
        a->ptype[a->nparam] = ty;
        a->pconst[a->nparam] = (cty_ptr(ty) && is_const) ? 1 : 0;
        a->nparam++;
        cskip(a);
        if (a->s[a->i] == ',') { a->i++; continue; }
        return a->s[a->i] == ')';
    }
}

static int ctry_sig(CAst *a, char *name, u32 *rty) {
    u32 ty = SEM_TY_I64, save, is_const = 0;
    if (!cskip_qual_const(a, &is_const)) return 0;
    (void)is_const;
    save = a->i;
    if (!ctype_elem(a, &ty)) { a->i = save; return 0; }
    cskip(a);
    if (a->s[a->i] == '*') { a->err = SEM_UNKNOWN; return 0; }
    if (!cident(a, name)) return 0;
    cskip(a);
    if (a->s[a->i] != '(') return 0;
    a->i++;
    if (!cparams(a)) return 0;
    cskip(a);
    if (a->s[a->i] != ')') return 0;
    a->i++;
    cskip(a);
    if (a->s[a->i] != '{') return 0;
    a->i++;
    *rty = ty;
    return 1;
}

static int cparse_fn(CAst *a, char *name, u32 rty) {
    int fn, body, prev, pnode;
    u32 i;
    a->nlocal = 0;
    fn = cnode(a, SEM_FUNCTION, SEM_OP_NONE, (i64)a->nparam, -1, -1, name, rty);
    if (fn < 0) return -1;
    prev = -1;
    for (i = 0; i < a->nparam; i++) {
        pnode = cnode(a, SEM_VARIABLE, SEM_OP_NONE, (i64)i, -1, -1, a->pname[i], a->ptype[i]);
        if (pnode < 0) return -1;
        if (a->pconst[i]) a->g->node[pnode].den = GV3_C_DEN_CONST;
        a->g->node[pnode].c = -1;
        if (prev < 0) a->g->node[fn].b = pnode;
        else a->g->node[prev].c = pnode;
        prev = pnode;
    }
    body = -1;
    prev = -1;
    cskip(a);
    if (a->s[a->i] == '}') { a->err = SEM_INVALID; return -1; }
    while (a->s[a->i] && a->s[a->i] != '}') {
        int st = cstmt(a);
        if (st < 0) return -1;
        if (body < 0) body = st;
        else a->g->node[prev].c = st;
        prev = st;
        while (a->g->node[prev].c >= 0) prev = a->g->node[prev].c;
        cskip(a);
    }
    if (a->s[a->i] != '}') { a->err = a->err ? a->err : SEM_INVALID; return -1; }
    a->i++;
    a->g->node[fn].a = body;
    return fn;
}

static int ccalls_resolved(const SemGraph *g) {
    u32 i, j;
    int found;
    for (i = 0; i < g->count; i++) {
        if (g->node[i].kind != SEM_PROCEDURE) continue;
        found = 0;
        for (j = 0; j < g->count; j++) {
            if (g->node[j].kind == SEM_FUNCTION && ceq(g->node[j].name, g->node[i].name)) {
                found = 1;
                break;
            }
        }
        if (!found) return 0;
    }
    return 1;
}

static int cparse_owned(const char *source, SemGraph *g) {
    CAst a;
    char name[SEM_WORD];
    u32 rty = SEM_TY_I64, at, nfn = 0, endi = 0;
    int fn, prevfn = -1, found = 0;
    cz(&a, sizeof a);
    a.s = source;
    a.g = g;
    cskip(&a);
    if (a.err) return a.err;
    for (at = 0; source[at]; at++) {
        a.i = at;
        a.err = 0;
        a.nparam = 0;
        a.nlocal = 0;
        a.depth = 0;
        if (ctry_sig(&a, name, &rty)) { found = 1; break; }
        (void)a.err;
    }
    if (!found) {
        cskip(&a);
        return a.err ? a.err : SEM_UNKNOWN;
    }
    fn = cparse_fn(&a, name, rty);
    if (fn < 0) return a.err ? a.err : SEM_INVALID;
    g->node[fn].den = C_DEN_C;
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
            if (ctry_sig(&a, name, &rty)) { found = 1; break; }
        }
        if (!found) break;
        if (nfn >= GV3_C_FN_MAX) return SEM_CAPACITY;
        fn = cparse_fn(&a, name, rty);
        if (fn < 0) return a.err ? a.err : SEM_INVALID;
        g->node[fn].den = C_DEN_C;
        g->node[prevfn].c = fn;
        prevfn = fn;
        nfn++;
        endi = a.i;
    }
    if (!ccalls_resolved(g)) return SEM_UNKNOWN;
    a.i = endi;
    a.err = 0;
    cskip(&a);
    if (a.err) return a.err;
    if (a.s[a.i]) return SEM_INVALID;
    return SEM_OK;
}

static int ctype_word_at(const char *s, u32 i) {
    return ckw_at(s, i, "int") || ckw_at(s, i, "long") || ckw_at(s, i, "i64") ||
           ckw_at(s, i, "short") || ckw_at(s, i, "bool") || ckw_at(s, i, "unsigned") ||
           ckw_at(s, i, "u32") || ckw_at(s, i, "const");
}

static int csrc_maybe_array(const char *s) {
    u32 i = 0, j;
    if (!s) return 0;
    while (s[i]) {
        if (s[i] == '[' || s[i] == ']') return 1;
        if ((i == 0 || !cid(s[i - 1])) && ctype_word_at(s, i)) {
            j = i;
            while (cid(s[j])) j++;
            while (cspace(s[j])) j++;
            while (ckw_at(s, j, "long") || ckw_at(s, j, "int") || ckw_at(s, j, "const")) {
                while (cid(s[j])) j++;
                while (cspace(s[j])) j++;
            }
            if (s[j] == '*') return 1;
        }
        i++;
    }
    return 0;
}

static int csrc_banned(const char *s) {
    u32 i = 0;
    static const char *const w[] = {
        "float", "double", "struct", "union", "enum", "typedef", "sizeof",
        "switch", "goto", "break", "continue", "do", "class", "template",
        "namespace", "char", "new", "delete", "try", "throw", "using", 0
    };
    if (!s) return 1;
    while (s[i]) {
        u32 k;
        if (s[i] == '/' && s[i + 1] == '/') {
            i += 2;
            while (s[i] && s[i] != '\n') i++;
            continue;
        }
        if (s[i] == '/' && s[i + 1] == '*') {
            i += 2;
            while (s[i] && !(s[i] == '*' && s[i + 1] == '/')) i++;
            if (s[i]) i += 2;
            continue;
        }
        if ((i == 0 || !cid(s[i - 1]))) {
            for (k = 0; w[k]; k++) if (ckw_at(s, i, w[k])) return 1;
        }
        i++;
    }
    return 0;
}

static int cgraph_is_c_fn(const SemGraph *g) {
    if (!g || !g->count || g->node[0].kind != SEM_FUNCTION) return 0;
    if (g->node[0].den == 2 || g->node[0].den == 3) return 0;
    return 1;
}

int gv3_lang_c_has_array(const SemGraph *g) {
    u32 i;
    if (!g) return 0;
    for (i = 0; i < g->count; i++) {
        if (cty_ptr(g->node[i].unit)) return 1;
        if (g->node[i].op == GV3_C_OP_INDEX) return 1;
    }
    return 0;
}

int gv3_lang_c_parse(const char *src, SemGraph *g) {
    int rc;
    u32 lang;
    if (!src || !g) return SEM_INVALID;
    if (clen(src) >= GV3_C_SRC_MAX) return SEM_CAPACITY;
    sem_graph_init(g);
    if (csrc_banned(src)) return SEM_UNKNOWN;
    lang = gv3_ast_detect(src);
    if (lang == GV3_LANG_MASM || lang == GV3_LANG_CPP) return SEM_UNKNOWN;
    if (!csrc_maybe_array(src)) {
        rc = gv3_ast_parse(src, g);
        if (rc != SEM_OK) {
            sem_graph_init(g);
            return rc;
        }
        if (!cgraph_is_c_fn(g) || gv3_ast_graph_lang(g) != GV3_LANG_C) {
            sem_graph_init(g);
            return SEM_UNKNOWN;
        }
        return SEM_OK;
    }
    rc = cparse_owned(src, g);
    if (rc != SEM_OK) sem_graph_init(g);
    return rc;
}

static int eput(CEmit *e, const char *s) {
    if (!e || !e->out || !s) return 0;
    while (*s) {
        if (e->n + 1 >= e->cap) return 0;
        e->out[e->n++] = *s++;
    }
    e->out[e->n] = 0;
    return 1;
}

static int ei64(CEmit *e, i64 v) {
    char t[24];
    sem_i64(v, t, sizeof t);
    return eput(e, t);
}

static const char *ecty(u32 ty) {
    if (ty == SEM_TY_U32) return "unsigned";
    if (ty == GV3_C_TY_PTR_I64) return "long long *";
    if (ty == GV3_C_TY_PTR_U32) return "unsigned *";
    return "long long";
}

static int eexpr(const SemGraph *g, int id, CEmit *e, u32 depth);
static int estmt_list(const SemGraph *g, int id, CEmit *e, u32 depth);

static int eargs(const SemGraph *g, int id, CEmit *e, u32 depth) {
    int first = 1;
    while (id >= 0 && (u32)id < g->count) {
        if (!first && !eput(e, ", ")) return 0;
        if (!eexpr(g, id, e, depth + 1)) return 0;
        first = 0;
        id = g->node[id].c;
    }
    return 1;
}

static const char *eop(u32 op) {
    if (op == SEM_OP_ADD) return " + ";
    if (op == SEM_OP_SUB) return " - ";
    if (op == SEM_OP_MUL) return " * ";
    if (op == SEM_OP_DIV) return " / ";
    if (op == SEM_OP_MOD) return " % ";
    if (op == SEM_OP_EQ) return " == ";
    if (op == SEM_OP_NE) return " != ";
    if (op == SEM_OP_LT) return " < ";
    if (op == SEM_OP_LE) return " <= ";
    if (op == SEM_OP_GT) return " > ";
    if (op == SEM_OP_GE) return " >= ";
    if (op == SEM_OP_AND) return " && ";
    if (op == SEM_OP_OR) return " || ";
    return 0;
}

static int eexpr(const SemGraph *g, int id, CEmit *e, u32 depth) {
    const char *op;
    if (!g || id < 0 || (u32)id >= g->count || depth > C_DEPTH) return 0;
    if (g->node[id].kind == SEM_VALUE) return ei64(e, g->node[id].num);
    if (g->node[id].kind == SEM_VARIABLE) {
        if (cty_ptr(g->node[id].unit)) return 0;
        return eput(e, g->node[id].name);
    }
    if (g->node[id].kind == SEM_PROCEDURE) {
        if (!eput(e, g->node[id].name) || !eput(e, "(")) return 0;
        if (g->node[id].a >= 0 && !eargs(g, g->node[id].a, e, depth)) return 0;
        return eput(e, ")");
    }
    if (g->node[id].kind != SEM_EXPRESSION) return 0;
    if (g->node[id].op == GV3_C_OP_INDEX) {
        if (!g->node[id].name[0] || !eput(e, g->node[id].name) || !eput(e, "[")) return 0;
        if (!eexpr(g, g->node[id].a, e, depth + 1) || !eput(e, "]")) return 0;
        return 1;
    }
    if (g->node[id].op == SEM_OP_NOT) {
        if (!eput(e, "(!") || !eexpr(g, g->node[id].a, e, depth + 1) || !eput(e, ")")) return 0;
        return 1;
    }
    op = eop(g->node[id].op);
    if (!op) return 0;
    if (!eput(e, "(") || !eexpr(g, g->node[id].a, e, depth + 1) || !eput(e, op) ||
        !eexpr(g, g->node[id].b, e, depth + 1) || !eput(e, ")"))
        return 0;
    return 1;
}

static int estmt(const SemGraph *g, int id, CEmit *e, u32 depth) {
    if (!g || id < 0 || (u32)id >= g->count || depth > C_DEPTH) return 0;
    if (g->node[id].kind == SEM_RESULT) {
        if (!eput(e, "    return ") || !eexpr(g, g->node[id].a, e, 0) || !eput(e, ";\r\n")) return 0;
        return 1;
    }
    if (g->node[id].kind == SEM_VARIABLE && g->node[id].num == 1) {
        if (cty_ptr(g->node[id].unit)) return 0;
        if (!eput(e, "    ") || !eput(e, ecty(g->node[id].unit)) || !eput(e, " ") ||
            !eput(e, g->node[id].name))
            return 0;
        if (g->node[id].a >= 0) {
            if (!eput(e, " = ") || !eexpr(g, g->node[id].a, e, 0)) return 0;
        }
        return eput(e, ";\r\n");
    }
    if (g->node[id].kind == SEM_RELATION && g->node[id].op == GV3_C_OP_INDEX) {
        if (!eput(e, "    ") || !eput(e, g->node[id].name) || !eput(e, "[")) return 0;
        if (!eexpr(g, g->node[id].a, e, 0) || !eput(e, "] = ") ||
            !eexpr(g, g->node[id].b, e, 0) || !eput(e, ";\r\n"))
            return 0;
        return 1;
    }
    if (g->node[id].kind == SEM_RELATION) {
        if (!eput(e, "    ") || !eput(e, g->node[id].name) || !eput(e, " = ") ||
            !eexpr(g, g->node[id].b, e, 0) || !eput(e, ";\r\n"))
            return 0;
        return 1;
    }
    if (g->node[id].kind == SEM_CONDITION) {
        if (!eput(e, "    if (") || !eexpr(g, g->node[id].a, e, 0) || !eput(e, ") {\r\n") ||
            !estmt_list(g, g->node[id].b, e, depth + 1) || !eput(e, "    }\r\n"))
            return 0;
        if (g->node[id].num >= 0) {
            if (!eput(e, "    else {\r\n") ||
                !estmt_list(g, (int)g->node[id].num, e, depth + 1) ||
                !eput(e, "    }\r\n"))
                return 0;
        }
        return 1;
    }
    if (g->node[id].kind == SEM_QUANTIFIER) {
        if (!eput(e, "    while (") || !eexpr(g, g->node[id].a, e, 0) || !eput(e, ") {\r\n") ||
            !estmt_list(g, g->node[id].b, e, depth + 1) || !eput(e, "    }\r\n"))
            return 0;
        return 1;
    }
    if (g->node[id].kind == SEM_PROCEDURE) {
        if (!eput(e, "    ") || !eexpr(g, id, e, 0) || !eput(e, ";\r\n")) return 0;
        return 1;
    }
    return 0;
}

static int estmt_list(const SemGraph *g, int id, CEmit *e, u32 depth) {
    while (id >= 0 && (u32)id < g->count) {
        u32 kind = g->node[id].kind;
        if (!estmt(g, id, e, depth)) return 0;
        if (kind == SEM_PROCEDURE || kind == SEM_RESULT || kind == SEM_VARIABLE ||
            kind == SEM_RELATION || kind == SEM_CONDITION || kind == SEM_QUANTIFIER)
            id = g->node[id].c;
        else break;
    }
    return 1;
}

static int efn_sig(const SemGraph *g, int fn, CEmit *e) {
    int p, first = 1;
    u32 ty;
    if (fn < 0 || (u32)fn >= g->count || g->node[fn].kind != SEM_FUNCTION) return 0;
    ty = g->node[fn].unit ? g->node[fn].unit : SEM_TY_I64;
    if (cty_ptr(ty) || !cty_scalar(ty == SEM_TY_NONE ? SEM_TY_I64 : ty)) return 0;
    if (!eput(e, ecty(ty)) || !eput(e, " ") || !eput(e, g->node[fn].name) || !eput(e, "("))
        return 0;
    p = g->node[fn].b;
    if (p < 0 && !eput(e, "void")) return 0;
    while (p >= 0 && (u32)p < g->count && g->node[p].kind == SEM_VARIABLE) {
        u32 pty = g->node[p].unit ? g->node[p].unit : SEM_TY_I64;
        if (!first && !eput(e, ", ")) return 0;
        if (cty_ptr(pty)) {
            if (g->node[p].den == GV3_C_DEN_CONST && !eput(e, "const ")) return 0;
            if (!eput(e, pty == GV3_C_TY_PTR_U32 ? "unsigned " : "long long ")) return 0;
            if (!eput(e, "*") || !eput(e, g->node[p].name)) return 0;
        } else {
            if (!cty_scalar(pty) && pty != SEM_TY_NONE) return 0;
            if (!eput(e, ecty(pty == SEM_TY_NONE ? SEM_TY_I64 : pty)) || !eput(e, " ") ||
                !eput(e, g->node[p].name))
                return 0;
        }
        first = 0;
        p = g->node[p].c;
    }
    return eput(e, ")");
}

static int efn(const SemGraph *g, int fn, CEmit *e) {
    if (!efn_sig(g, fn, e)) return 0;
    if (!eput(e, "\r\n{\r\n") || !estmt_list(g, g->node[fn].a, e, 0) || !eput(e, "}\r\n"))
        return 0;
    return 1;
}

int gv3_lang_c_emit(const SemGraph *g, char *out, u32 cap) {
    CEmit e;
    int fn;
    if (!out || cap < 8) return SEM_INVALID;
    out[0] = 0;
    if (!g || !g->count || g->node[0].kind != SEM_FUNCTION) return SEM_UNKNOWN;
    cz(&e, sizeof e);
    e.out = out;
    e.cap = cap;
    fn = 0;
    while (fn >= 0 && (u32)fn < g->count && g->node[fn].kind == SEM_FUNCTION) {
        if (!efn_sig(g, fn, &e) || !eput(&e, ";\r\n")) { out[0] = 0; return SEM_UNKNOWN; }
        fn = g->node[fn].c;
    }
    if (!eput(&e, "\r\n")) { out[0] = 0; return SEM_CAPACITY; }
    fn = 0;
    while (fn >= 0 && (u32)fn < g->count && g->node[fn].kind == SEM_FUNCTION) {
        if (e.n && !eput(&e, "\r\n")) { out[0] = 0; return SEM_CAPACITY; }
        if (!efn(g, fn, &e)) { out[0] = 0; return SEM_UNKNOWN; }
        fn = g->node[fn].c;
    }
    return SEM_OK;
}

int gv3_lang_c_reemit(const char *src, char *out, u32 cap) {
    static SemGraph g;
    int rc;
    if (out && cap) out[0] = 0;
    rc = gv3_lang_c_parse(src, &g);
    if (rc != SEM_OK) return rc;
    return gv3_lang_c_emit(&g, out, cap);
}

static int cenv_find(CEnv *e, const char *name) {
    u32 i;
    for (i = 0; i < e->n; i++) if (ceq(e->name[i], name)) return (int)i;
    return -1;
}

static int cenv_bind_s(CEnv *e, const char *name, i64 v, u32 ty) {
    int id = cenv_find(e, name);
    if (id >= 0) {
        e->val[id] = ccast(v, ty ? ty : e->ty[id]);
        e->ptr[id] = 0;
        return 1;
    }
    if (e->n >= C_BIND_MAX) return 0;
    sem_copy(e->name[e->n], SEM_WORD, name);
    e->ty[e->n] = ty;
    e->val[e->n] = ccast(v, ty);
    e->ptr[e->n] = 0;
    e->n++;
    return 1;
}

static int cenv_bind_p(CEnv *e, const char *name, const i64 *p, u32 ty) {
    if (e->n >= C_BIND_MAX) return 0;
    if (cenv_find(e, name) >= 0) return 0;
    sem_copy(e->name[e->n], SEM_WORD, name);
    e->ty[e->n] = ty;
    e->val[e->n] = 0;
    e->ptr[e->n] = p;
    e->n++;
    return 1;
}

static int ceval_expr(const SemGraph *g, int id, CEnv *env, u32 depth, u32 calls, i64 *out);
static int ceval_stmt_list(const SemGraph *g, int id, CEnv *env, u32 depth, u32 calls, i64 *ret, int *returned);

static int cfind_fn(const SemGraph *g, const char *name) {
    u32 i;
    for (i = 0; i < g->count; i++)
        if (g->node[i].kind == SEM_FUNCTION && ceq(g->node[i].name, name)) return (int)i;
    return -1;
}

static int ceval_call(const SemGraph *g, int id, CEnv *env, u32 depth, u32 calls, i64 *out) {
    CEnv local;
    i64 args[4];
    u32 nargs = 0, nparam = 0, pty;
    int fn, p, arg, rc;
    if (calls >= C_CALL_MAX) return SEM_CAPACITY;
    fn = cfind_fn(g, g->node[id].name);
    if (fn < 0) return SEM_UNKNOWN;
    arg = g->node[id].a;
    while (arg >= 0 && (u32)arg < g->count && nargs < 4) {
        rc = ceval_expr(g, arg, env, depth + 1, calls, &args[nargs]);
        if (rc != SEM_OK) return rc;
        nargs++;
        arg = g->node[arg].c;
    }
    cz(&local, sizeof local);
    local.arr_n = env->arr_n;
    p = g->node[fn].b;
    while (p >= 0 && (u32)p < g->count && nparam < 4) {
        if (g->node[p].kind != SEM_VARIABLE) break;
        pty = g->node[p].unit;
        if (cty_ptr(pty)) return SEM_UNKNOWN;
        if (!cenv_bind_s(&local, g->node[p].name, nparam < nargs ? args[nparam] : 0, pty))
            return SEM_CAPACITY;
        nparam++;
        p = g->node[p].c;
    }
    if (nparam && nargs != nparam) return SEM_INVALID;
    {
        i64 ret = 0;
        int returned = 0;
        rc = ceval_stmt_list(g, g->node[fn].a, &local, depth + 1, calls + 1, &ret, &returned);
        if (rc != SEM_OK) return rc;
        if (!returned) return SEM_UNKNOWN;
        *out = ccast(ret, g->node[fn].unit ? g->node[fn].unit : SEM_TY_I64);
    }
    return SEM_OK;
}

static int ceval_expr(const SemGraph *g, int id, CEnv *env, u32 depth, u32 calls, i64 *out) {
    i64 left = 0, right = 0;
    int rc, slot;
    u32 ty;
    if (!g || !out || !env || id < 0 || (u32)id >= g->count || depth >= C_DEPTH) return SEM_INVALID;
    ty = g->node[id].unit;
    if (g->node[id].kind == SEM_VALUE) {
        *out = ccast(g->node[id].num, ty);
        return SEM_OK;
    }
    if (g->node[id].kind == SEM_VARIABLE) {
        slot = cenv_find(env, g->node[id].name);
        if (slot < 0) return SEM_UNKNOWN;
        if (cty_ptr(env->ty[slot])) return SEM_UNKNOWN;
        *out = ccast(env->val[slot], ty);
        return SEM_OK;
    }
    if (g->node[id].kind == SEM_PROCEDURE)
        return ceval_call(g, id, env, depth, calls, out);
    if (g->node[id].kind != SEM_EXPRESSION) return SEM_UNKNOWN;
    if (g->node[id].op == GV3_C_OP_INDEX) {
        slot = cenv_find(env, g->node[id].name);
        if (slot < 0 || !env->ptr[slot]) return SEM_UNKNOWN;
        rc = ceval_expr(g, g->node[id].a, env, depth + 1, calls, &left);
        if (rc != SEM_OK) return rc;
        if (left < 0 || (u64)left >= env->arr_n) return SEM_INVALID;
        *out = ccast(env->ptr[slot][left], ty);
        return SEM_OK;
    }
    if (g->node[id].op == SEM_OP_NOT) {
        rc = ceval_expr(g, g->node[id].a, env, depth + 1, calls, &left);
        if (rc != SEM_OK) return rc;
        *out = left ? 0 : 1;
        return SEM_OK;
    }
    rc = ceval_expr(g, g->node[id].a, env, depth + 1, calls, &left);
    if (rc != SEM_OK) return rc;
    if (g->node[id].op == SEM_OP_AND) {
        if (!left) { *out = 0; return SEM_OK; }
        rc = ceval_expr(g, g->node[id].b, env, depth + 1, calls, &right);
        if (rc != SEM_OK) return rc;
        *out = right ? 1 : 0;
        return SEM_OK;
    }
    if (g->node[id].op == SEM_OP_OR) {
        if (left) { *out = 1; return SEM_OK; }
        rc = ceval_expr(g, g->node[id].b, env, depth + 1, calls, &right);
        if (rc != SEM_OK) return rc;
        *out = right ? 1 : 0;
        return SEM_OK;
    }
    rc = ceval_expr(g, g->node[id].b, env, depth + 1, calls, &right);
    if (rc != SEM_OK) return rc;
    if (g->node[id].op == SEM_OP_ADD) *out = left + right;
    else if (g->node[id].op == SEM_OP_SUB) *out = left - right;
    else if (g->node[id].op == SEM_OP_MUL) *out = left * right;
    else if (g->node[id].op == SEM_OP_DIV) {
        if (!right) return SEM_INVALID;
        *out = left / right;
    } else if (g->node[id].op == SEM_OP_MOD) {
        if (!right) return SEM_INVALID;
        *out = left % right;
    } else if (g->node[id].op == SEM_OP_EQ) *out = left == right;
    else if (g->node[id].op == SEM_OP_NE) *out = left != right;
    else if (g->node[id].op == SEM_OP_LT) *out = left < right;
    else if (g->node[id].op == SEM_OP_LE) *out = left <= right;
    else if (g->node[id].op == SEM_OP_GT) *out = left > right;
    else if (g->node[id].op == SEM_OP_GE) *out = left >= right;
    else return SEM_UNKNOWN;
    *out = ccast(*out, ty ? ty : SEM_TY_I64);
    return SEM_OK;
}

static int ceval_exec(const SemGraph *g, int id, CEnv *env, u32 depth, u32 calls, i64 *ret, int *returned) {
    i64 v = 0, cond = 0, idx = 0;
    int rc, slot;
    u32 steps;
    if (!g || !env || !ret || !returned) return SEM_INVALID;
    if (id < 0) return SEM_OK;
    if ((u32)id >= g->count || depth >= C_DEPTH) return SEM_INVALID;
    if (g->node[id].kind == SEM_RESULT) {
        rc = ceval_expr(g, g->node[id].a, env, depth + 1, calls, &v);
        if (rc != SEM_OK) return rc;
        *ret = v;
        *returned = 1;
        return SEM_OK;
    }
    if (g->node[id].kind == SEM_VARIABLE && g->node[id].num == 1) {
        v = 0;
        if (g->node[id].a >= 0) {
            rc = ceval_expr(g, g->node[id].a, env, depth + 1, calls, &v);
            if (rc != SEM_OK) return rc;
        }
        if (!cenv_bind_s(env, g->node[id].name, v, g->node[id].unit)) return SEM_CAPACITY;
        return SEM_OK;
    }
    if (g->node[id].kind == SEM_RELATION && g->node[id].op == GV3_C_OP_INDEX) {
        i64 *mut;
        slot = cenv_find(env, g->node[id].name);
        if (slot < 0 || !env->ptr[slot]) return SEM_UNKNOWN;
        rc = ceval_expr(g, g->node[id].a, env, depth + 1, calls, &idx);
        if (rc != SEM_OK) return rc;
        rc = ceval_expr(g, g->node[id].b, env, depth + 1, calls, &v);
        if (rc != SEM_OK) return rc;
        if (idx < 0 || (u64)idx >= env->arr_n) return SEM_INVALID;
        mut = (i64 *)env->ptr[slot];
        mut[idx] = ccast(v, g->node[id].unit);
        return SEM_OK;
    }
    if (g->node[id].kind == SEM_RELATION) {
        rc = ceval_expr(g, g->node[id].b, env, depth + 1, calls, &v);
        if (rc != SEM_OK) return rc;
        if (cenv_find(env, g->node[id].name) < 0) return SEM_UNKNOWN;
        if (!cenv_bind_s(env, g->node[id].name, v, g->node[id].unit)) return SEM_CAPACITY;
        return SEM_OK;
    }
    if (g->node[id].kind == SEM_CONDITION) {
        rc = ceval_expr(g, g->node[id].a, env, depth + 1, calls, &cond);
        if (rc != SEM_OK) return rc;
        if (cond) return ceval_stmt_list(g, g->node[id].b, env, depth + 1, calls, ret, returned);
        if (g->node[id].num >= 0) return ceval_stmt_list(g, (int)g->node[id].num, env, depth + 1, calls, ret, returned);
        return SEM_OK;
    }
    if (g->node[id].kind == SEM_QUANTIFIER) {
        steps = 0;
        for (;;) {
            rc = ceval_expr(g, g->node[id].a, env, depth + 1, calls, &cond);
            if (rc != SEM_OK) return rc;
            if (!cond) break;
            if (steps >= C_LOOP_MAX) return SEM_CAPACITY;
            rc = ceval_stmt_list(g, g->node[id].b, env, depth + 1, calls, ret, returned);
            if (rc != SEM_OK) return rc;
            if (*returned) return SEM_OK;
            steps++;
        }
        return SEM_OK;
    }
    if (g->node[id].kind == SEM_PROCEDURE) {
        rc = ceval_call(g, id, env, depth, calls, &v);
        return rc;
    }
    return SEM_UNKNOWN;
}

static int ceval_stmt_list(const SemGraph *g, int id, CEnv *env, u32 depth, u32 calls, i64 *ret, int *returned) {
    int rc;
    while (id >= 0 && (u32)id < g->count && !*returned) {
        rc = ceval_exec(g, id, env, depth, calls, ret, returned);
        if (rc != SEM_OK) return rc;
        if (*returned) return SEM_OK;
        if (g->node[id].kind == SEM_PROCEDURE || g->node[id].kind == SEM_RESULT ||
            g->node[id].kind == SEM_VARIABLE || g->node[id].kind == SEM_RELATION ||
            g->node[id].kind == SEM_CONDITION || g->node[id].kind == SEM_QUANTIFIER)
            id = g->node[id].c;
        else break;
    }
    return SEM_OK;
}

int gv3_lang_c_eval_arr(const SemGraph *g, const i64 *arr, u32 arr_n,
                        const i64 *scalars, u32 nscalar, i64 *out) {
    CEnv env;
    u32 nparam = 0, nptr = 0, si = 0, pty;
    int p, rc, returned = 0;
    i64 ret = 0;
    if (!g || !out || !g->count || g->node[0].kind != SEM_FUNCTION) return SEM_INVALID;
    if (arr_n && !arr) return SEM_INVALID;
    if (arr_n > GV3_C_ARR_MAX) return SEM_CAPACITY;
    if (nscalar && !scalars) return SEM_INVALID;
    cz(&env, sizeof env);
    env.arr_n = arr_n;
    p = g->node[0].b;
    while (p >= 0 && (u32)p < g->count && g->node[p].kind == SEM_VARIABLE && nparam < 4) {
        pty = g->node[p].unit;
        if (cty_ptr(pty)) {
            if (nptr) return SEM_UNKNOWN;
            if (!cenv_bind_p(&env, g->node[p].name, arr, pty)) return SEM_CAPACITY;
            nptr++;
        } else {
            if (si >= nscalar) return SEM_INVALID;
            if (!cenv_bind_s(&env, g->node[p].name, scalars[si], pty)) return SEM_CAPACITY;
            si++;
        }
        nparam++;
        p = g->node[p].c;
    }
    if (!nptr || si != nscalar) return SEM_INVALID;
    rc = ceval_stmt_list(g, g->node[0].a, &env, 0, 0, &ret, &returned);
    if (rc != SEM_OK) return rc;
    if (!returned) return SEM_UNKNOWN;
    *out = ccast(ret, g->node[0].unit ? g->node[0].unit : SEM_TY_I64);
    return SEM_OK;
}

int gv3_lang_c_eval(const SemGraph *g, const i64 *args, u32 nargs, i64 *out) {
    CEnv env;
    u32 nparam = 0, n = 0, pty;
    int p, rc, returned = 0;
    i64 ret = 0;
    if (!g || !out || !g->count || g->node[0].kind != SEM_FUNCTION) return SEM_INVALID;
    if (gv3_lang_c_has_array(g)) return SEM_UNKNOWN;
    if (nargs && !args) return SEM_INVALID;
    cz(&env, sizeof env);
    p = g->node[0].b;
    while (p >= 0 && (u32)p < g->count && g->node[p].kind == SEM_VARIABLE && nparam < 4) {
        pty = g->node[p].unit ? g->node[p].unit : SEM_TY_I64;
        if (cty_ptr(pty)) return SEM_UNKNOWN;
        if (n >= nargs) return SEM_INVALID;
        if (!cenv_bind_s(&env, g->node[p].name, args[n], pty)) return SEM_CAPACITY;
        n++;
        nparam++;
        p = g->node[p].c;
    }
    if (n != nargs) return SEM_INVALID;
    rc = ceval_stmt_list(g, g->node[0].a, &env, 0, 0, &ret, &returned);
    if (rc != SEM_OK) return rc;
    if (!returned) return SEM_UNKNOWN;
    *out = ccast(ret, g->node[0].unit ? g->node[0].unit : SEM_TY_I64);
    return SEM_OK;
}

int gv3_lang_c_subset(char *out, u32 cap) {
    static const char *txt =
        "C subset: functions; int/long/long long/unsigned; if/while/for; "
        "index load/store on integer pointer or [] params; fail closed otherwise";
    u32 i;
    if (!out || cap < 8) return SEM_INVALID;
    for (i = 0; txt[i] && i + 1 < cap; i++) out[i] = txt[i];
    out[i] = 0;
    return txt[i] ? SEM_CAPACITY : SEM_OK;
}
