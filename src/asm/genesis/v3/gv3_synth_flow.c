/* Specification-driven C synthesis for branching, iteration, and recursion.
   Kernel32 only, no CRT. Generated names, predicates, bounds, and bodies
   are taken from the parsed spec. */
#include "gv3_synth_flow.h"

#define FLOW_TOK_MAX 320
#define FLOW_SPEC_MAX 4096
#define FLOW_PARAM_MAX 4
#define FLOW_LOCAL_MAX 8
#define FLOW_STMT_MAX 64
#define FLOW_EXPR_MAX 128
#define FLOW_DEPTH 24
#define FLOW_OUT_MIN 32

enum {
    EX_NONE = 0, EX_NUM, EX_NAME, EX_ADD, EX_SUB, EX_MUL, EX_DIV, EX_MOD, EX_NEG,
    EX_EQ, EX_NE, EX_LT, EX_GT, EX_LE, EX_GE, EX_AND, EX_OR, EX_NOT, EX_CALL
};
enum {
    ST_NONE = 0, ST_SET, ST_ADD, ST_SUB, ST_MUL, ST_INC, ST_DEC, ST_RET,
    ST_IF, ST_WHILE, ST_FOR, ST_BLOCK
};

typedef struct {
    char text[GV3_FLOW_WORD];
    i64 num;
    u32 is_num;
} FlowTok;

typedef struct {
    u32 kind;
    i64 num;
    char name[GV3_FLOW_WORD];
    int a, b;
    int carg[FLOW_PARAM_MAX];
    u32 ncarg;
} FlowExpr;

typedef struct {
    u32 kind;
    char name[GV3_FLOW_WORD];
    int e0, e1, e2;
    int body_s, body_n;
    int else_s, else_n;
    int next;
} FlowStmt;

typedef struct {
    char name[GV3_FLOW_WORD];
    u32 ty, init_set;
    i64 init;
    u32 is_for;
} FlowLocal;

typedef struct {
    u32 lang, rty, nparam, nlocal, nstmt, nexpr, recursive, saw_if, saw_loop, saw_call;
    int top;
    char name[GV3_FLOW_WORD];
    char pname[FLOW_PARAM_MAX][GV3_FLOW_WORD];
    u32 ptype[FLOW_PARAM_MAX];
    FlowLocal local[FLOW_LOCAL_MAX];
    FlowStmt stmt[FLOW_STMT_MAX];
    FlowExpr expr[FLOW_EXPR_MAX];
} FlowProg;

typedef struct {
    const char *spec;
    FlowTok tok[FLOW_TOK_MAX];
    u32 ntok;
    u32 i;
    u32 depth;
} FlowParse;

static void flow_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 flow_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static char flow_low(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static int flow_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b && *a == *b) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int flow_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b && flow_low(*a) == flow_low(*b)) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static void flow_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1u < cap) {
        d[i] = s[i];
        i++;
    }
    d[i] = 0;
}

static int flow_id0(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static int flow_id(char c)
{
    return flow_id0(c) || (c >= '0' && c <= '9');
}

static int flow_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f';
}

static int flow_parse_i64(const char *s, i64 *out)
{
    u32 i = 0;
    u64 v = 0, d;
    int neg = 0;
    if (!s || !s[0] || !out)
        return 0;
    if (s[0] == '-') {
        neg = 1;
        i = 1;
        if (!s[1])
            return 0;
    }
    while (s[i]) {
        if (s[i] < '0' || s[i] > '9')
            return 0;
        d = (u64)(s[i] - '0');
        if (v > 922337203685477580ULL)
            return 0;
        v = v * 10ULL + d;
        if (!neg && v > 9223372036854775807ULL)
            return 0;
        if (neg && v > 9223372036854775808ULL)
            return 0;
        i++;
    }
    if (neg) {
        if (v == 9223372036854775808ULL)
            *out = (i64)(-9223372036854775807LL - 1LL);
        else
            *out = -(i64)v;
    } else {
        *out = (i64)v;
    }
    return 1;
}

static int flow_tok_add(FlowParse *p, const char *t, i64 num, u32 is_num)
{
    if (p->ntok >= FLOW_TOK_MAX)
        return 0;
    flow_copy(p->tok[p->ntok].text, GV3_FLOW_WORD, t);
    p->tok[p->ntok].num = num;
    p->tok[p->ntok].is_num = is_num;
    p->ntok++;
    return 1;
}

static int flow_tokenize(FlowParse *p, const char *spec)
{
    u32 i = 0, k;
    char buf[GV3_FLOW_WORD];
    i64 v;
    p->ntok = 0;
    p->i = 0;
    p->depth = 0;
    p->spec = spec;
    if (flow_len(spec) >= FLOW_SPEC_MAX)
        return 0;
    while (spec[i]) {
        while (spec[i] && flow_space(spec[i]))
            i++;
        if (!spec[i])
            break;
        if (spec[i] == '-' && spec[i + 1] >= '0' && spec[i + 1] <= '9') {
            k = 0;
            buf[k++] = spec[i++];
            while (spec[i] >= '0' && spec[i] <= '9' && k + 1u < GV3_FLOW_WORD)
                buf[k++] = spec[i++];
            buf[k] = 0;
            if (!flow_parse_i64(buf, &v) || !flow_tok_add(p, buf, v, 1))
                return 0;
            continue;
        }
        if (spec[i] >= '0' && spec[i] <= '9') {
            k = 0;
            while (spec[i] >= '0' && spec[i] <= '9' && k + 1u < GV3_FLOW_WORD)
                buf[k++] = spec[i++];
            buf[k] = 0;
            if (!flow_parse_i64(buf, &v) || !flow_tok_add(p, buf, v, 1))
                return 0;
            continue;
        }
        if (flow_id0(spec[i])) {
            k = 0;
            while (spec[i] && flow_id(spec[i]) && k + 1u < GV3_FLOW_WORD)
                buf[k++] = spec[i++];
            buf[k] = 0;
            if (!flow_tok_add(p, buf, 0, 0))
                return 0;
            continue;
        }
        buf[0] = spec[i++];
        buf[1] = 0;
        if (!flow_tok_add(p, buf, 0, 0))
            return 0;
    }
    return p->ntok > 0;
}

static const FlowTok *flow_cur(const FlowParse *p)
{
    if (p->i >= p->ntok)
        return 0;
    return &p->tok[p->i];
}

static const FlowTok *flow_peek(const FlowParse *p, u32 ahead)
{
    if (p->i + ahead >= p->ntok)
        return 0;
    return &p->tok[p->i + ahead];
}

static int flow_is(const FlowParse *p, const char *w)
{
    const FlowTok *t = flow_cur(p);
    return t && !t->is_num && flow_ieq(t->text, w);
}

static int flow_is_sym(const FlowParse *p, char c)
{
    const FlowTok *t = flow_cur(p);
    return t && !t->is_num && t->text[0] == c && t->text[1] == 0;
}

static int flow_take(FlowParse *p, const char *w)
{
    if (!flow_is(p, w))
        return 0;
    p->i++;
    return 1;
}

static int flow_take_sym(FlowParse *p, char c)
{
    if (!flow_is_sym(p, c))
        return 0;
    p->i++;
    return 1;
}

static int flow_type_word(const char *w, u32 *ty)
{
    if (flow_ieq(w, "int") || flow_ieq(w, "integer")) {
        *ty = GV3_FLOW_TY_INT;
        return 1;
    }
    if (flow_ieq(w, "i64")) {
        *ty = GV3_FLOW_TY_I64;
        return 1;
    }
    if (flow_ieq(w, "u32") || flow_ieq(w, "unsigned")) {
        *ty = GV3_FLOW_TY_U32;
        return 1;
    }
    if (flow_ieq(w, "long")) {
        *ty = GV3_FLOW_TY_LONG;
        return 1;
    }
    return 0;
}

static int flow_reserved(const char *w)
{
    return flow_ieq(w, "auto") || flow_ieq(w, "break") || flow_ieq(w, "case") ||
           flow_ieq(w, "char") || flow_ieq(w, "const") || flow_ieq(w, "continue") ||
           flow_ieq(w, "default") || flow_ieq(w, "do") || flow_ieq(w, "double") ||
           flow_ieq(w, "else") || flow_ieq(w, "enum") || flow_ieq(w, "extern") ||
           flow_ieq(w, "float") || flow_ieq(w, "for") || flow_ieq(w, "goto") ||
           flow_ieq(w, "if") || flow_ieq(w, "inline") || flow_ieq(w, "int") ||
           flow_ieq(w, "long") || flow_ieq(w, "register") || flow_ieq(w, "restrict") ||
           flow_ieq(w, "return") || flow_ieq(w, "short") || flow_ieq(w, "signed") ||
           flow_ieq(w, "sizeof") || flow_ieq(w, "static") || flow_ieq(w, "struct") ||
           flow_ieq(w, "switch") || flow_ieq(w, "typedef") || flow_ieq(w, "union") ||
           flow_ieq(w, "unsigned") || flow_ieq(w, "void") || flow_ieq(w, "volatile") ||
           flow_ieq(w, "while") || flow_ieq(w, "class") || flow_ieq(w, "i64") ||
           flow_ieq(w, "u32") || flow_ieq(w, "integer") ||
           flow_ieq(w, "function") || flow_ieq(w, "fn") || flow_ieq(w, "takes") ||
           flow_ieq(w, "returns") || flow_ieq(w, "recursive") || flow_ieq(w, "locals") ||
           flow_ieq(w, "then") || flow_ieq(w, "from") || flow_ieq(w, "to") ||
           flow_ieq(w, "step") || flow_ieq(w, "call") || flow_ieq(w, "init") ||
           flow_ieq(w, "lang") || flow_ieq(w, "eq") || flow_ieq(w, "ne") ||
           flow_ieq(w, "lt") || flow_ieq(w, "gt") || flow_ieq(w, "le") ||
           flow_ieq(w, "ge") || flow_ieq(w, "and") || flow_ieq(w, "or") ||
           flow_ieq(w, "not") || flow_ieq(w, "add") || flow_ieq(w, "sub") ||
           flow_ieq(w, "mul") || flow_ieq(w, "div") || flow_ieq(w, "mod") ||
           flow_ieq(w, "neg") || flow_ieq(w, "set") || flow_ieq(w, "inc") ||
           flow_ieq(w, "dec") || flow_ieq(w, "cpp") ||
           flow_ieq(w, "masm");
}

static int flow_ident_ok(const char *w)
{
    u32 i, n;
    if (!w || !w[0] || !flow_id0(w[0]))
        return 0;
    n = flow_len(w);
    if (n >= GV3_FLOW_WORD)
        return 0;
    for (i = 1; i < n; i++) {
        if (!flow_id(w[i]))
            return 0;
    }
    return !flow_reserved(w);
}

static int flow_banned_lang(const char *w)
{
    return flow_ieq(w, "python") || flow_ieq(w, "python3") || flow_ieq(w, "javascript") ||
           flow_ieq(w, "js") || flow_ieq(w, "java") || flow_ieq(w, "rust") ||
           flow_ieq(w, "ruby") || flow_ieq(w, "php") || flow_ieq(w, "typescript") ||
           flow_ieq(w, "csharp") || flow_ieq(w, "golang") || flow_ieq(w, "kotlin") ||
           flow_ieq(w, "swift") || flow_ieq(w, "lua") || flow_ieq(w, "haskell") ||
           flow_ieq(w, "cpp") || flow_ieq(w, "cplusplus") || flow_ieq(w, "masm") ||
           flow_ieq(w, "assembly") || flow_ieq(w, "asm");
}

static int flow_banned_feat(const char *w)
{
    return flow_ieq(w, "class") || flow_ieq(w, "classes") || flow_ieq(w, "struct") ||
           flow_ieq(w, "structs") || flow_ieq(w, "float") || flow_ieq(w, "double") ||
           flow_ieq(w, "string") || flow_ieq(w, "pointer") || flow_ieq(w, "malloc") ||
           flow_ieq(w, "template") || flow_ieq(w, "array");
}

static int flow_scan_unsupported(const FlowParse *p)
{
    u32 i;
    for (i = 0; i < p->ntok; i++) {
        if (p->tok[i].is_num)
            continue;
        if (flow_banned_lang(p->tok[i].text) || flow_banned_feat(p->tok[i].text))
            return 1;
        if (flow_ieq(p->tok[i].text, "c") && i + 1u < p->ntok &&
            flow_eq(p->tok[i + 1u].text, "#"))
            return 1;
    }
    return 0;
}

static int flow_expr_new(FlowProg *g, u32 kind, i64 num, const char *name, int a, int b)
{
    FlowExpr *e;
    u32 i;
    if (g->nexpr >= FLOW_EXPR_MAX)
        return -1;
    e = &g->expr[g->nexpr];
    flow_zero(e, sizeof *e);
    e->kind = kind;
    e->num = num;
    e->a = a;
    e->b = b;
    if (name)
        flow_copy(e->name, GV3_FLOW_WORD, name);
    for (i = 0; i < FLOW_PARAM_MAX; i++)
        e->carg[i] = -1;
    return (int)g->nexpr++;
}

static int flow_stmt_new(FlowProg *g)
{
    FlowStmt *s;
    if (g->nstmt >= FLOW_STMT_MAX)
        return -1;
    s = &g->stmt[g->nstmt];
    flow_zero(s, sizeof *s);
    s->e0 = -1;
    s->e1 = -1;
    s->e2 = -1;
    s->body_s = -1;
    s->else_s = -1;
    s->next = -1;
    return (int)g->nstmt++;
}

static int flow_local_index(const FlowProg *g, const char *name)
{
    u32 i;
    for (i = 0; i < g->nlocal; i++) {
        if (flow_eq(g->local[i].name, name))
            return (int)i;
    }
    return -1;
}

static int flow_param_index(const FlowProg *g, const char *name)
{
    u32 i;
    for (i = 0; i < g->nparam; i++) {
        if (flow_eq(g->pname[i], name))
            return (int)i;
    }
    return -1;
}

static int flow_name_known(const FlowProg *g, const char *name)
{
    return flow_param_index(g, name) >= 0 || flow_local_index(g, name) >= 0;
}

static int flow_add_param(FlowProg *g, const char *name, u32 ty)
{
    if (!flow_ident_ok(name) || g->nparam >= FLOW_PARAM_MAX)
        return 0;
    if (flow_param_index(g, name) >= 0)
        return 0;
    flow_copy(g->pname[g->nparam], GV3_FLOW_WORD, name);
    g->ptype[g->nparam] = ty;
    g->nparam++;
    return 1;
}

static int flow_add_local(FlowProg *g, const char *name, u32 ty, int init_set, i64 init, u32 is_for)
{
    if (!flow_ident_ok(name) || g->nlocal >= FLOW_LOCAL_MAX)
        return 0;
    if (flow_name_known(g, name) || flow_eq(g->name, name))
        return 0;
    flow_copy(g->local[g->nlocal].name, GV3_FLOW_WORD, name);
    g->local[g->nlocal].ty = ty;
    g->local[g->nlocal].init_set = init_set ? 1u : 0u;
    g->local[g->nlocal].init = init;
    g->local[g->nlocal].is_for = is_for;
    g->nlocal++;
    return 1;
}

static int flow_parse_expr(FlowParse *p, FlowProg *g);
static int flow_parse_cond(FlowParse *p, FlowProg *g);
static int flow_parse_stmt(FlowParse *p, FlowProg *g);
static int flow_parse_seq(FlowParse *p, FlowProg *g, int stop_brace);
static int flow_parse_block_or_stmt(FlowParse *p, FlowProg *g, int *s, u32 *n);

static int flow_parse_expr(FlowParse *p, FlowProg *g)
{
    const FlowTok *t;
    int a, b, id;
    u32 k, narg;
    if (p->depth >= FLOW_DEPTH)
        return -1;
    p->depth++;
    t = flow_cur(p);
    if (!t) {
        p->depth--;
        return -1;
    }
    if (t->is_num) {
        id = flow_expr_new(g, EX_NUM, t->num, 0, -1, -1);
        p->i++;
        p->depth--;
        return id;
    }
    if (flow_is(p, "neg")) {
        p->i++;
        a = flow_parse_expr(p, g);
        p->depth--;
        if (a < 0)
            return -1;
        return flow_expr_new(g, EX_NEG, 0, 0, a, -1);
    }
    if (flow_is(p, "add") || flow_is(p, "sub") || flow_is(p, "mul") ||
        flow_is(p, "div") || flow_is(p, "mod")) {
        u32 kind = EX_ADD;
        if (flow_is(p, "sub"))
            kind = EX_SUB;
        else if (flow_is(p, "mul"))
            kind = EX_MUL;
        else if (flow_is(p, "div"))
            kind = EX_DIV;
        else if (flow_is(p, "mod"))
            kind = EX_MOD;
        p->i++;
        a = flow_parse_expr(p, g);
        b = flow_parse_expr(p, g);
        p->depth--;
        if (a < 0 || b < 0)
            return -1;
        return flow_expr_new(g, kind, 0, 0, a, b);
    }
    if (flow_is(p, "call")) {
        const FlowTok *nm;
        p->i++;
        nm = flow_cur(p);
        if (!nm || nm->is_num || !flow_ident_ok(nm->text)) {
            p->depth--;
            return -1;
        }
        if (!flow_eq(nm->text, g->name)) {
            p->depth--;
            return -1;
        }
        id = flow_expr_new(g, EX_CALL, 0, nm->text, -1, -1);
        p->i++;
        if (id < 0) {
            p->depth--;
            return -1;
        }
        narg = g->nparam;
        g->expr[id].ncarg = narg;
        for (k = 0; k < narg; k++) {
            a = flow_parse_expr(p, g);
            if (a < 0) {
                p->depth--;
                return -1;
            }
            g->expr[id].carg[k] = a;
        }
        g->saw_call = 1;
        p->depth--;
        return id;
    }
    if (!t->is_num && flow_ident_ok(t->text)) {
        id = flow_expr_new(g, EX_NAME, 0, t->text, -1, -1);
        p->i++;
        p->depth--;
        return id;
    }
    p->depth--;
    return -1;
}

static int flow_parse_primary_cond(FlowParse *p, FlowProg *g)
{
    int a, b;
    u32 kind;
    if (flow_is(p, "not")) {
        p->i++;
        a = flow_parse_primary_cond(p, g);
        if (a < 0)
            return -1;
        return flow_expr_new(g, EX_NOT, 0, 0, a, -1);
    }
    if (flow_is(p, "eq") || flow_is(p, "ne") || flow_is(p, "lt") ||
        flow_is(p, "gt") || flow_is(p, "le") || flow_is(p, "ge")) {
        kind = EX_EQ;
        if (flow_is(p, "ne"))
            kind = EX_NE;
        else if (flow_is(p, "lt"))
            kind = EX_LT;
        else if (flow_is(p, "gt"))
            kind = EX_GT;
        else if (flow_is(p, "le"))
            kind = EX_LE;
        else if (flow_is(p, "ge"))
            kind = EX_GE;
        p->i++;
        a = flow_parse_expr(p, g);
        b = flow_parse_expr(p, g);
        if (a < 0 || b < 0)
            return -1;
        return flow_expr_new(g, kind, 0, 0, a, b);
    }
    return flow_parse_expr(p, g);
}

static int flow_parse_and(FlowParse *p, FlowProg *g)
{
    int a, b;
    a = flow_parse_primary_cond(p, g);
    if (a < 0)
        return -1;
    while (flow_is(p, "and")) {
        p->i++;
        b = flow_parse_primary_cond(p, g);
        if (b < 0)
            return -1;
        a = flow_expr_new(g, EX_AND, 0, 0, a, b);
        if (a < 0)
            return -1;
    }
    return a;
}

static int flow_parse_cond(FlowParse *p, FlowProg *g)
{
    int a, b;
    if (p->depth >= FLOW_DEPTH)
        return -1;
    p->depth++;
    a = flow_parse_and(p, g);
    if (a < 0) {
        p->depth--;
        return -1;
    }
    while (flow_is(p, "or")) {
        p->i++;
        b = flow_parse_and(p, g);
        if (b < 0) {
            p->depth--;
            return -1;
        }
        a = flow_expr_new(g, EX_OR, 0, 0, a, b);
        if (a < 0) {
            p->depth--;
            return -1;
        }
    }
    p->depth--;
    return a;
}

static int flow_stmt_start(const FlowParse *p)
{
    return flow_is(p, "set") || flow_is(p, "add") || flow_is(p, "sub") ||
           flow_is(p, "mul") || flow_is(p, "inc") || flow_is(p, "dec") ||
           flow_is(p, "return") || flow_is(p, "if") || flow_is(p, "while") ||
           flow_is(p, "for") || flow_is_sym(p, '{');
}

static int flow_parse_nested(FlowParse *p, FlowProg *g, int id, int is_else)
{
    int s = -1;
    u32 n = 0;
    if (!flow_parse_block_or_stmt(p, g, &s, &n) || n == 0)
        return 0;
    if (is_else) {
        g->stmt[id].else_s = s;
        g->stmt[id].else_n = (int)n;
    } else {
        g->stmt[id].body_s = s;
        g->stmt[id].body_n = (int)n;
    }
    return 1;
}

static int flow_parse_stmt(FlowParse *p, FlowProg *g)
{
    const FlowTok *t;
    int id, e0, e1, e2;
    if (p->depth >= FLOW_DEPTH)
        return -1;
    p->depth++;
    if (flow_is_sym(p, '{')) {
        int first;
        p->i++;
        id = flow_stmt_new(g);
        if (id < 0) {
            p->depth--;
            return -1;
        }
        g->stmt[id].kind = ST_BLOCK;
        first = flow_parse_seq(p, g, 1);
        if (first < 0 || !flow_take_sym(p, '}')) {
            p->depth--;
            return -1;
        }
        g->stmt[id].body_s = first;
        g->stmt[id].body_n = 1;
        p->depth--;
        return id;
    }
    if (flow_is(p, "if")) {
        p->i++;
        e0 = flow_parse_cond(p, g);
        if (e0 < 0 || !flow_take(p, "then")) {
            p->depth--;
            return -1;
        }
        id = flow_stmt_new(g);
        if (id < 0) {
            p->depth--;
            return -1;
        }
        g->stmt[id].kind = ST_IF;
        g->stmt[id].e0 = e0;
        if (!flow_parse_nested(p, g, id, 0)) {
            p->depth--;
            return -1;
        }
        if (flow_take(p, "else")) {
            if (!flow_parse_nested(p, g, id, 1)) {
                p->depth--;
                return -1;
            }
        }
        g->saw_if = 1;
        p->depth--;
        return id;
    }
    if (flow_is(p, "while")) {
        p->i++;
        e0 = flow_parse_cond(p, g);
        if (e0 < 0 || !flow_take(p, "do")) {
            p->depth--;
            return -1;
        }
        id = flow_stmt_new(g);
        if (id < 0) {
            p->depth--;
            return -1;
        }
        g->stmt[id].kind = ST_WHILE;
        g->stmt[id].e0 = e0;
        if (!flow_parse_nested(p, g, id, 0)) {
            p->depth--;
            return -1;
        }
        g->saw_loop = 1;
        p->depth--;
        return id;
    }
    if (flow_is(p, "for")) {
        u32 ty = g->rty;
        p->i++;
        t = flow_cur(p);
        if (!t || t->is_num || !flow_ident_ok(t->text)) {
            p->depth--;
            return -1;
        }
        if (!flow_add_local(g, t->text, ty, 0, 0, 1)) {
            p->depth--;
            return -1;
        }
        id = flow_stmt_new(g);
        if (id < 0) {
            p->depth--;
            return -1;
        }
        g->stmt[id].kind = ST_FOR;
        flow_copy(g->stmt[id].name, GV3_FLOW_WORD, t->text);
        p->i++;
        if (!flow_take(p, "from")) {
            p->depth--;
            return -1;
        }
        e0 = flow_parse_expr(p, g);
        if (e0 < 0 || !flow_take(p, "to")) {
            p->depth--;
            return -1;
        }
        e1 = flow_parse_expr(p, g);
        e2 = -1;
        if (flow_take(p, "step")) {
            e2 = flow_parse_expr(p, g);
            if (e2 < 0) {
                p->depth--;
                return -1;
            }
        } else {
            e2 = flow_expr_new(g, EX_NUM, 1, 0, -1, -1);
            if (e2 < 0) {
                p->depth--;
                return -1;
            }
        }
        if (e1 < 0 || !flow_take(p, "do")) {
            p->depth--;
            return -1;
        }
        g->stmt[id].e0 = e0;
        g->stmt[id].e1 = e1;
        g->stmt[id].e2 = e2;
        if (!flow_parse_nested(p, g, id, 0)) {
            p->depth--;
            return -1;
        }
        g->saw_loop = 1;
        p->depth--;
        return id;
    }
    if (flow_is(p, "return")) {
        p->i++;
        e0 = flow_parse_expr(p, g);
        if (e0 < 0) {
            p->depth--;
            return -1;
        }
        id = flow_stmt_new(g);
        if (id < 0) {
            p->depth--;
            return -1;
        }
        g->stmt[id].kind = ST_RET;
        g->stmt[id].e0 = e0;
        p->depth--;
        return id;
    }
    if (flow_is(p, "set") || flow_is(p, "add") || flow_is(p, "sub") || flow_is(p, "mul")) {
        u32 kind = ST_SET;
        if (flow_is(p, "add"))
            kind = ST_ADD;
        else if (flow_is(p, "sub"))
            kind = ST_SUB;
        else if (flow_is(p, "mul"))
            kind = ST_MUL;
        p->i++;
        t = flow_cur(p);
        if (!t || t->is_num || !flow_ident_ok(t->text)) {
            p->depth--;
            return -1;
        }
        id = flow_stmt_new(g);
        if (id < 0) {
            p->depth--;
            return -1;
        }
        g->stmt[id].kind = kind;
        flow_copy(g->stmt[id].name, GV3_FLOW_WORD, t->text);
        p->i++;
        e0 = flow_parse_expr(p, g);
        if (e0 < 0) {
            p->depth--;
            return -1;
        }
        g->stmt[id].e0 = e0;
        p->depth--;
        return id;
    }
    if (flow_is(p, "inc") || flow_is(p, "dec")) {
        u32 kind = flow_is(p, "inc") ? ST_INC : ST_DEC;
        p->i++;
        t = flow_cur(p);
        if (!t || t->is_num || !flow_ident_ok(t->text)) {
            p->depth--;
            return -1;
        }
        id = flow_stmt_new(g);
        if (id < 0) {
            p->depth--;
            return -1;
        }
        g->stmt[id].kind = kind;
        flow_copy(g->stmt[id].name, GV3_FLOW_WORD, t->text);
        p->i++;
        p->depth--;
        return id;
    }
    p->depth--;
    return -1;
}

static int flow_parse_seq(FlowParse *p, FlowProg *g, int stop_brace)
{
    int first = -1, prev = -1, id;
    while (flow_cur(p) && !(stop_brace && flow_is_sym(p, '}'))) {
        id = flow_parse_stmt(p, g);
        if (id < 0)
            return -1;
        if (first < 0)
            first = id;
        if (prev >= 0)
            g->stmt[prev].next = id;
        prev = id;
    }
    return first;
}

static int flow_parse_block_or_stmt(FlowParse *p, FlowProg *g, int *s, u32 *n)
{
    int id;
    id = flow_parse_stmt(p, g);
    if (id < 0)
        return 0;
    *s = id;
    *n = 1;
    return 1;
}

static int flow_parse_locals(FlowParse *p, FlowProg *g)
{
    const FlowTok *nm;
    const FlowTok *tyt;
    const FlowTok *nx;
    u32 ty;
    i64 init;
    if (!flow_take(p, "locals"))
        return 1;
    for (;;) {
        nm = flow_cur(p);
        tyt = flow_peek(p, 1);
        if (!nm || nm->is_num || !flow_ident_ok(nm->text) || !tyt || tyt->is_num ||
            !flow_type_word(tyt->text, &ty))
            return 0;
        p->i += 2;
        init = 0;
        if (flow_take(p, "init")) {
            nx = flow_cur(p);
            if (!nx || !nx->is_num)
                return 0;
            init = nx->num;
            p->i++;
            if (!flow_add_local(g, nm->text, ty, 1, init, 0))
                return 0;
        } else {
            if (!flow_add_local(g, nm->text, ty, 1, 0, 0))
                return 0;
        }
        nm = flow_cur(p);
        tyt = flow_peek(p, 1);
        if (!nm || nm->is_num || !flow_ident_ok(nm->text) || !tyt || tyt->is_num ||
            !flow_type_word(tyt->text, &ty))
            break;
    }
    return 1;
}

static int flow_parse_header(FlowParse *p, FlowProg *g)
{
    const FlowTok *t;
    u32 ty;
    flow_take(p, "lang");
    flow_take(p, "c");
    t = flow_cur(p);
    if (t && !t->is_num && flow_type_word(t->text, &ty)) {
        g->rty = ty;
        p->i++;
        t = flow_cur(p);
        if (!t || t->is_num || !flow_ident_ok(t->text))
            return 0;
        flow_copy(g->name, GV3_FLOW_WORD, t->text);
        p->i++;
        if (!flow_take_sym(p, '('))
            return 0;
        if (!flow_is_sym(p, ')')) {
            for (;;) {
                t = flow_cur(p);
                if (!t || t->is_num || !flow_type_word(t->text, &ty))
                    return 0;
                p->i++;
                t = flow_cur(p);
                if (!t || t->is_num || !flow_add_param(g, t->text, ty))
                    return 0;
                p->i++;
                if (flow_take_sym(p, ','))
                    continue;
                break;
            }
        }
        if (!flow_take_sym(p, ')'))
            return 0;
        return g->name[0] != 0;
    }
    if (!flow_take(p, "function") && !flow_take(p, "fn")) {
        t = flow_cur(p);
        if (!t || t->is_num || !flow_ident_ok(t->text))
            return 0;
    }
    t = flow_cur(p);
    if (!t || t->is_num || !flow_ident_ok(t->text))
        return 0;
    flow_copy(g->name, GV3_FLOW_WORD, t->text);
    p->i++;
    if (flow_take(p, "takes")) {
        for (;;) {
            t = flow_cur(p);
            if (!t || t->is_num || !flow_ident_ok(t->text))
                break;
            {
                char pname[GV3_FLOW_WORD];
                flow_copy(pname, GV3_FLOW_WORD, t->text);
                p->i++;
                ty = GV3_FLOW_TY_INT;
                t = flow_cur(p);
                if (t && !t->is_num && flow_type_word(t->text, &ty))
                    p->i++;
                if (!flow_add_param(g, pname, ty))
                    return 0;
            }
            t = flow_cur(p);
            if (t && !t->is_num && flow_ident_ok(t->text))
                continue;
            break;
        }
    }
    g->rty = GV3_FLOW_TY_INT;
    if (flow_take(p, "returns")) {
        t = flow_cur(p);
        if (!t || t->is_num || !flow_type_word(t->text, &g->rty))
            return 0;
        p->i++;
    }
    if (flow_take(p, "recursive"))
        g->recursive = 1;
    return g->name[0] != 0;
}

static int flow_check_expr(const FlowProg *g, int id, u32 depth)
{
    const FlowExpr *e;
    u32 k;
    if (id < 0 || (u32)id >= g->nexpr || depth >= FLOW_DEPTH)
        return 0;
    e = &g->expr[id];
    if (e->kind == EX_NUM)
        return 1;
    if (e->kind == EX_NAME)
        return flow_name_known(g, e->name);
    if (e->kind == EX_NEG || e->kind == EX_NOT)
        return flow_check_expr(g, e->a, depth + 1u);
    if (e->kind == EX_CALL) {
        if (!g->recursive || !flow_eq(e->name, g->name) || e->ncarg != g->nparam)
            return 0;
        for (k = 0; k < e->ncarg; k++) {
            if (!flow_check_expr(g, e->carg[k], depth + 1u))
                return 0;
        }
        return 1;
    }
    return flow_check_expr(g, e->a, depth + 1u) && flow_check_expr(g, e->b, depth + 1u);
}

static int flow_mut_ok(const FlowProg *g, const char *name)
{
    int li = flow_local_index(g, name);
    if (li < 0)
        return 0;
    return 1;
}

static int flow_check_chain(const FlowProg *g, int s, int *def_ret);

static int flow_check_one_stmt(const FlowProg *g, int id, int *def_ret)
{
    const FlowStmt *s;
    if (!def_ret || id < 0 || (u32)id >= g->nstmt)
        return 0;
    *def_ret = 0;
    s = &g->stmt[id];
    if (s->kind == ST_BLOCK)
        return flow_check_chain(g, s->body_s, def_ret);
    if (s->kind == ST_RET) {
        *def_ret = 1;
        return flow_check_expr(g, s->e0, 0);
    }
    if (s->kind == ST_SET || s->kind == ST_ADD || s->kind == ST_SUB || s->kind == ST_MUL)
        return flow_mut_ok(g, s->name) && flow_check_expr(g, s->e0, 0);
    if (s->kind == ST_INC || s->kind == ST_DEC)
        return flow_mut_ok(g, s->name);
    if (s->kind == ST_IF) {
        int tr = 0, er = 0;
        if (!flow_check_expr(g, s->e0, 0))
            return 0;
        if (!flow_check_one_stmt(g, s->body_s, &tr))
            return 0;
        if (s->else_n > 0) {
            if (!flow_check_one_stmt(g, s->else_s, &er))
                return 0;
            if (tr && er)
                *def_ret = 1;
        }
        return 1;
    }
    if (s->kind == ST_WHILE) {
        int body_ret = 0;
        if (!flow_check_expr(g, s->e0, 0))
            return 0;
        if (!flow_check_one_stmt(g, s->body_s, &body_ret))
            return 0;
        (void)body_ret;
        return 1;
    }
    if (s->kind == ST_FOR) {
        int body_ret = 0;
        if (flow_local_index(g, s->name) < 0)
            return 0;
        if (!flow_check_expr(g, s->e0, 0) || !flow_check_expr(g, s->e1, 0) ||
            !flow_check_expr(g, s->e2, 0))
            return 0;
        if (g->expr[s->e2].kind == EX_NUM && g->expr[s->e2].num == 0)
            return 0;
        if (!flow_check_one_stmt(g, s->body_s, &body_ret))
            return 0;
        (void)body_ret;
        return 1;
    }
    return 0;
}

static int flow_check_chain(const FlowProg *g, int s, int *def_ret)
{
    int id, guard = 0, returned = 0, stmt_ret;
    if (s < 0)
        return 0;
    id = s;
    while (id >= 0) {
        if (returned)
            return 0;
        stmt_ret = 0;
        if (!flow_check_one_stmt(g, id, &stmt_ret))
            return 0;
        if (stmt_ret)
            returned = 1;
        id = g->stmt[id].next;
        if (++guard > FLOW_STMT_MAX)
            return 0;
    }
    if (def_ret)
        *def_ret = returned;
    return 1;
}

static int flow_parse_prog(FlowParse *p, FlowProg *g)
{
    int saw_ret = 0;
    flow_zero(g, sizeof *g);
    g->lang = 0;
    g->rty = GV3_FLOW_TY_INT;
    g->top = -1;
    if (flow_scan_unsupported(p))
        return SEM_UNKNOWN;
    if (!flow_parse_header(p, g))
        return SEM_UNKNOWN;
    if (!flow_take(p, "do"))
        return SEM_UNKNOWN;
    if (!flow_parse_locals(p, g))
        return SEM_UNKNOWN;
    if (!flow_stmt_start(p))
        return SEM_UNKNOWN;
    g->top = flow_parse_seq(p, g, 0);
    if (g->top < 0)
        return SEM_INVALID;
    if (!g->nstmt)
        return SEM_UNKNOWN;
    if (!flow_check_chain(g, g->top, &saw_ret))
        return SEM_UNKNOWN;
    if (!saw_ret)
        return SEM_UNKNOWN;
    if (!g->saw_if && !g->saw_loop && !g->saw_call)
        return SEM_UNKNOWN;
    if (g->recursive && !g->saw_call)
        return SEM_UNKNOWN;
    if (g->saw_call && !g->recursive)
        return SEM_UNKNOWN;
    return SEM_OK;
}

static const char *flow_ty_c(u32 ty)
{
    if (ty == GV3_FLOW_TY_I64)
        return "long long";
    if (ty == GV3_FLOW_TY_U32)
        return "unsigned int";
    if (ty == GV3_FLOW_TY_LONG)
        return "long";
    return "int";
}

static int flow_put(char *out, u32 cap, u32 *n, const char *s)
{
    u32 i = 0;
    if (!out || !n || !s)
        return 0;
    while (s[i]) {
        if (*n + 1u >= cap)
            return 0;
        out[(*n)++] = s[i++];
    }
    out[*n] = 0;
    return 1;
}

static int flow_i64_text(i64 v, char *out, u32 cap)
{
    char tmp[24];
    u32 n = 0, i;
    u64 u;
    int neg = 0;
    if (!out || cap < 2)
        return 0;
    if (v < 0) {
        neg = 1;
        if (v == (i64)(-9223372036854775807LL - 1LL)) {
            flow_copy(out, cap, "-9223372036854775808");
            return 1;
        }
        u = (u64)(-v);
    } else {
        u = (u64)v;
    }
    if (!u) {
        tmp[n++] = '0';
    } else {
        while (u) {
            tmp[n++] = (char)('0' + (u % 10ULL));
            u /= 10ULL;
        }
    }
    i = 0;
    if (neg) {
        if (i + 1u >= cap)
            return 0;
        out[i++] = '-';
    }
    while (n) {
        if (i + 1u >= cap)
            return 0;
        out[i++] = tmp[--n];
    }
    out[i] = 0;
    return 1;
}

static int flow_put_i64(char *out, u32 cap, u32 *n, i64 v)
{
    char b[24];
    if (!flow_i64_text(v, b, sizeof b))
        return 0;
    return flow_put(out, cap, n, b);
}

static int flow_emit_expr(char *out, u32 cap, u32 *n, const FlowProg *g, int id);
static int flow_emit_stmt(char *out, u32 cap, u32 *n, const FlowProg *g, int id, u32 indent);

static int flow_emit_indent(char *out, u32 cap, u32 *n, u32 indent)
{
    u32 i;
    for (i = 0; i < indent; i++) {
        if (!flow_put(out, cap, n, "    "))
            return 0;
    }
    return 1;
}

static int flow_emit_expr(char *out, u32 cap, u32 *n, const FlowProg *g, int id)
{
    const FlowExpr *e;
    u32 k;
    const char *op = 0;
    if (id < 0 || (u32)id >= g->nexpr)
        return 0;
    e = &g->expr[id];
    if (e->kind == EX_NUM)
        return flow_put_i64(out, cap, n, e->num);
    if (e->kind == EX_NAME)
        return flow_put(out, cap, n, e->name);
    if (e->kind == EX_CALL) {
        if (!flow_put(out, cap, n, e->name) || !flow_put(out, cap, n, "("))
            return 0;
        for (k = 0; k < e->ncarg; k++) {
            if (k && !flow_put(out, cap, n, ", "))
                return 0;
            if (!flow_emit_expr(out, cap, n, g, e->carg[k]))
                return 0;
        }
        return flow_put(out, cap, n, ")");
    }
    if (e->kind == EX_NEG)
        op = "-";
    if (e->kind == EX_NOT)
        op = "!";
    if (op) {
        if (!flow_put(out, cap, n, "(") || !flow_put(out, cap, n, op) ||
            !flow_emit_expr(out, cap, n, g, e->a) || !flow_put(out, cap, n, ")"))
            return 0;
        return 1;
    }
    if (e->kind == EX_ADD)
        op = " + ";
    else if (e->kind == EX_SUB)
        op = " - ";
    else if (e->kind == EX_MUL)
        op = " * ";
    else if (e->kind == EX_DIV)
        op = " / ";
    else if (e->kind == EX_MOD)
        op = " % ";
    else if (e->kind == EX_EQ)
        op = " == ";
    else if (e->kind == EX_NE)
        op = " != ";
    else if (e->kind == EX_LT)
        op = " < ";
    else if (e->kind == EX_GT)
        op = " > ";
    else if (e->kind == EX_LE)
        op = " <= ";
    else if (e->kind == EX_GE)
        op = " >= ";
    else if (e->kind == EX_AND)
        op = " && ";
    else if (e->kind == EX_OR)
        op = " || ";
    else
        return 0;
    return flow_put(out, cap, n, "(") &&
           flow_emit_expr(out, cap, n, g, e->a) &&
           flow_put(out, cap, n, op) &&
           flow_emit_expr(out, cap, n, g, e->b) &&
           flow_put(out, cap, n, ")");
}

static int flow_emit_stmt(char *out, u32 cap, u32 *n, const FlowProg *g, int id, u32 indent)
{
    const FlowStmt *s;
    if (id < 0 || (u32)id >= g->nstmt)
        return 0;
    s = &g->stmt[id];
    if (s->kind == ST_BLOCK) {
        int cid = s->body_s, guard = 0;
        while (cid >= 0) {
            if (!flow_emit_stmt(out, cap, n, g, cid, indent))
                return 0;
            cid = g->stmt[cid].next;
            if (++guard > FLOW_STMT_MAX)
                return 0;
        }
        return 1;
    }
    if (!flow_emit_indent(out, cap, n, indent))
        return 0;
    if (s->kind == ST_RET) {
        return flow_put(out, cap, n, "return ") &&
               flow_emit_expr(out, cap, n, g, s->e0) &&
               flow_put(out, cap, n, ";\n");
    }
    if (s->kind == ST_SET) {
        return flow_put(out, cap, n, s->name) &&
               flow_put(out, cap, n, " = ") &&
               flow_emit_expr(out, cap, n, g, s->e0) &&
               flow_put(out, cap, n, ";\n");
    }
    if (s->kind == ST_ADD || s->kind == ST_SUB || s->kind == ST_MUL) {
        const char *op = " + ";
        if (s->kind == ST_SUB)
            op = " - ";
        else if (s->kind == ST_MUL)
            op = " * ";
        return flow_put(out, cap, n, s->name) &&
               flow_put(out, cap, n, " = ") &&
               flow_put(out, cap, n, s->name) &&
               flow_put(out, cap, n, op) &&
               flow_put(out, cap, n, "(") &&
               flow_emit_expr(out, cap, n, g, s->e0) &&
               flow_put(out, cap, n, ");\n");
    }
    if (s->kind == ST_INC)
        return flow_put(out, cap, n, s->name) && flow_put(out, cap, n, " = ") &&
               flow_put(out, cap, n, s->name) && flow_put(out, cap, n, " + 1;\n");
    if (s->kind == ST_DEC)
        return flow_put(out, cap, n, s->name) && flow_put(out, cap, n, " = ") &&
               flow_put(out, cap, n, s->name) && flow_put(out, cap, n, " - 1;\n");
    if (s->kind == ST_IF) {
        if (!flow_put(out, cap, n, "if (") ||
            !flow_emit_expr(out, cap, n, g, s->e0) ||
            !flow_put(out, cap, n, ") {\n"))
            return 0;
        if (!flow_emit_stmt(out, cap, n, g, s->body_s, indent + 1u))
            return 0;
        if (!flow_emit_indent(out, cap, n, indent) || !flow_put(out, cap, n, "}"))
            return 0;
        if (s->else_n > 0) {
            if (!flow_put(out, cap, n, " else {\n"))
                return 0;
            if (!flow_emit_stmt(out, cap, n, g, s->else_s, indent + 1u))
                return 0;
            if (!flow_emit_indent(out, cap, n, indent) || !flow_put(out, cap, n, "}"))
                return 0;
        }
        return flow_put(out, cap, n, "\n");
    }
    if (s->kind == ST_WHILE) {
        if (!flow_put(out, cap, n, "while (") ||
            !flow_emit_expr(out, cap, n, g, s->e0) ||
            !flow_put(out, cap, n, ") {\n"))
            return 0;
        if (!flow_emit_stmt(out, cap, n, g, s->body_s, indent + 1u))
            return 0;
        if (!flow_emit_indent(out, cap, n, indent) || !flow_put(out, cap, n, "}\n"))
            return 0;
        return 1;
    }
    if (s->kind == ST_FOR) {
        if (!flow_put(out, cap, n, s->name) ||
            !flow_put(out, cap, n, " = ") ||
            !flow_emit_expr(out, cap, n, g, s->e0) ||
            !flow_put(out, cap, n, ";\n"))
            return 0;
        if (!flow_emit_indent(out, cap, n, indent) ||
            !flow_put(out, cap, n, "while ((") ||
            !flow_emit_expr(out, cap, n, g, s->e2) ||
            !flow_put(out, cap, n, " > 0 && ") ||
            !flow_put(out, cap, n, s->name) ||
            !flow_put(out, cap, n, " <= ") ||
            !flow_emit_expr(out, cap, n, g, s->e1) ||
            !flow_put(out, cap, n, ") || (") ||
            !flow_emit_expr(out, cap, n, g, s->e2) ||
            !flow_put(out, cap, n, " < 0 && ") ||
            !flow_put(out, cap, n, s->name) ||
            !flow_put(out, cap, n, " >= ") ||
            !flow_emit_expr(out, cap, n, g, s->e1) ||
            !flow_put(out, cap, n, ")) {\n"))
            return 0;
        if (!flow_emit_stmt(out, cap, n, g, s->body_s, indent + 1u))
            return 0;
        if (!flow_emit_indent(out, cap, n, indent + 1u) ||
            !flow_put(out, cap, n, s->name) ||
            !flow_put(out, cap, n, " = ") ||
            !flow_put(out, cap, n, s->name) ||
            !flow_put(out, cap, n, " + ") ||
            !flow_emit_expr(out, cap, n, g, s->e2) ||
            !flow_put(out, cap, n, ";\n"))
            return 0;
        if (!flow_emit_indent(out, cap, n, indent) || !flow_put(out, cap, n, "}\n"))
            return 0;
        return 1;
    }
    return 0;
}

static int flow_emit_c(const FlowProg *g, char *out, u32 cap)
{
    u32 n = 0, i;
    if (!flow_put(out, cap, &n, "/* synthesized from specification */\n") ||
        !flow_put(out, cap, &n, flow_ty_c(g->rty)) ||
        !flow_put(out, cap, &n, " ") ||
        !flow_put(out, cap, &n, g->name) ||
        !flow_put(out, cap, &n, "("))
        return 0;
    if (!g->nparam) {
        if (!flow_put(out, cap, &n, "void"))
            return 0;
    } else {
        for (i = 0; i < g->nparam; i++) {
            if (i && !flow_put(out, cap, &n, ", "))
                return 0;
            if (!flow_put(out, cap, &n, flow_ty_c(g->ptype[i])) ||
                !flow_put(out, cap, &n, " ") ||
                !flow_put(out, cap, &n, g->pname[i]))
                return 0;
        }
    }
    if (!flow_put(out, cap, &n, ")\n{\n"))
        return 0;
    for (i = 0; i < g->nlocal; i++) {
        if (!flow_put(out, cap, &n, "    ") ||
            !flow_put(out, cap, &n, flow_ty_c(g->local[i].ty)) ||
            !flow_put(out, cap, &n, " ") ||
            !flow_put(out, cap, &n, g->local[i].name) ||
            !flow_put(out, cap, &n, " = ") ||
            !flow_put_i64(out, cap, &n, g->local[i].init_set ? g->local[i].init : 0) ||
            !flow_put(out, cap, &n, ";\n"))
            return 0;
    }
    for (i = 0; i < g->nparam; i++) {
        if (!flow_put(out, cap, &n, "    (void)") ||
            !flow_put(out, cap, &n, g->pname[i]) ||
            !flow_put(out, cap, &n, ";\n"))
            return 0;
    }
    {
        int cid = g->top, guard = 0;
        while (cid >= 0) {
            if (!flow_emit_stmt(out, cap, &n, g, cid, 1))
                return 0;
            cid = g->stmt[cid].next;
            if (++guard > FLOW_STMT_MAX)
                return 0;
        }
    }
    return flow_put(out, cap, &n, "}\n");
}

int gv3_synth_flow(const char *spec, char *out, u32 cap)
{
    static FlowParse p;
    static FlowProg g;
    int rc;
    if (!spec || !out || cap < FLOW_OUT_MIN)
        return SEM_INVALID;
    out[0] = 0;
    flow_zero(&p, sizeof p);
    if (!flow_tokenize(&p, spec))
        return SEM_INVALID;
    rc = flow_parse_prog(&p, &g);
    if (rc != SEM_OK)
        return rc;
    if (!flow_emit_c(&g, out, cap)) {
        out[0] = 0;
        return SEM_CAPACITY;
    }
    return SEM_OK;
}
