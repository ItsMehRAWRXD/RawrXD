/* Specification-driven multi-function, multi-file C module synthesis. Kernel32 only, no CRT. */
#include "gv3_synth_mod.h"

#define MOD_TOK_MAX 320
#define MOD_SPEC_MAX 4096
#define MOD_STMT_MAX 16
#define MOD_EXPR_MAX 48

enum {
    EX_NONE = 0, EX_NUM, EX_NAME, EX_ADD, EX_SUB, EX_MUL, EX_MIN, EX_MAX, EX_CALL
};
enum {
    ST_NONE = 0, ST_SET, ST_ADD, ST_SUB, ST_MUL, ST_RET, ST_IF
};
enum {
    CMP_EQ = 1, CMP_NE, CMP_LT, CMP_GT, CMP_LE, CMP_GE
};

typedef struct {
    char text[GV3_MOD_WORD];
    i64 num;
    u32 is_num;
} ModTok;

typedef struct {
    u32 kind;
    i64 num;
    char name[GV3_MOD_WORD];
    int a, b;
    int arg[GV3_MOD_PARAM_MAX];
    u32 nargs;
} ModExpr;

typedef struct {
    u32 kind, cmp, then_n, else_n;
    char target[GV3_MOD_WORD];
    int e0, e1, then_s, else_s;
} ModStmt;

typedef struct {
    char name[GV3_MOD_WORD];
    u32 ty, init_set;
    i64 init;
} ModState;

typedef struct {
    char name[GV3_MOD_WORD];
    u32 rty, nparam, nstmt, nexpr;
    char pname[GV3_MOD_PARAM_MAX][GV3_MOD_WORD];
    u32 ptype[GV3_MOD_PARAM_MAX];
    ModStmt stmt[MOD_STMT_MAX];
    ModExpr expr[MOD_EXPR_MAX];
} ModFn;

typedef struct {
    char fn[GV3_MOD_WORD];
    i64 arg[GV3_MOD_PARAM_MAX];
    u32 nargs;
    i64 expect;
} ModEx;

typedef struct {
    u32 nstate, nfn, nex, want_driver;
    char name[GV3_MOD_WORD];
    char lname[GV3_MOD_WORD];
    ModState state[GV3_MOD_STATE_MAX];
    ModFn fn[GV3_MOD_FN_MAX];
    ModEx ex[GV3_MOD_EX_MAX];
} ModProg;

typedef struct {
    const char *spec;
    ModTok tok[MOD_TOK_MAX];
    u32 ntok;
    u32 i;
} ModParse;

static int mod_stmt_nested(const ModFn *f, int idx);

static void mod_zero(void *d, u64 n)
{
    u8 *p = (u8 *)d;
    while (n--)
        *p++ = 0;
}

static u32 mod_len(const char *s)
{
    u32 n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static char mod_low(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static char mod_up(char c)
{
    return (c >= 'a' && c <= 'z') ? (char)(c - 32) : c;
}

static int mod_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b && *a == *b) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int mod_ieq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b && mod_low(*a) == mod_low(*b)) {
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static void mod_copy(char *d, u32 cap, const char *s)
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

static void mod_lower_copy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap)
        return;
    if (!s) {
        d[0] = 0;
        return;
    }
    while (s[i] && i + 1u < cap) {
        d[i] = mod_low(s[i]);
        i++;
    }
    d[i] = 0;
}

static int mod_id0(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static int mod_id(char c)
{
    return mod_id0(c) || (c >= '0' && c <= '9');
}

static int mod_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
           c == ',' || c == ';' || c == ':' || c == '(' || c == ')' ||
           c == '{' || c == '}' || c == '[' || c == ']' || c == '.';
}

static int mod_has_raw(const char *s, const char *needle)
{
    u32 i, j, n, m;
    if (!s || !needle)
        return 0;
    n = mod_len(s);
    m = mod_len(needle);
    if (!m || m > n)
        return 0;
    for (i = 0; i + m <= n; i++) {
        for (j = 0; j < m; j++) {
            if (mod_low(s[i + j]) != mod_low(needle[j]))
                break;
        }
        if (j == m)
            return 1;
    }
    return 0;
}

static int mod_i64_text(i64 v, char *out, u32 cap)
{
    char tmp[24];
    u32 n = 0, i;
    u64 u;
    int neg = 0;
    if (!out || cap < 2)
        return 0;
    if (v < 0) {
        neg = 1;
        if (v == (i64)(-9223372036854775807LL - 1LL))
            u = 9223372036854775808ULL;
        else
            u = (u64)(-v);
    } else {
        u = (u64)v;
    }
    do {
        tmp[n++] = (char)('0' + (u % 10ULL));
        u /= 10ULL;
    } while (u);
    if (neg)
        tmp[n++] = '-';
    if (n + 1u > cap)
        return 0;
    for (i = 0; i < n; i++)
        out[i] = tmp[n - 1u - i];
    out[n] = 0;
    return 1;
}

static int mod_parse_i64(const char *s, i64 *out)
{
    u32 i = 0;
    int neg = 0;
    u64 v = 0, d;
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

static int mod_tok_add(ModParse *p, const char *t, i64 num, u32 is_num)
{
    if (p->ntok >= MOD_TOK_MAX)
        return 0;
    mod_copy(p->tok[p->ntok].text, GV3_MOD_WORD, t);
    p->tok[p->ntok].num = num;
    p->tok[p->ntok].is_num = is_num;
    p->ntok++;
    return 1;
}

static int mod_tokenize(ModParse *p, const char *spec)
{
    u32 i = 0, k;
    char buf[GV3_MOD_WORD];
    i64 v;
    p->ntok = 0;
    p->i = 0;
    p->spec = spec;
    if (mod_len(spec) >= MOD_SPEC_MAX)
        return 0;
    while (spec[i]) {
        while (spec[i] && mod_space(spec[i]))
            i++;
        if (!spec[i])
            break;
        if (spec[i] == '-' && spec[i + 1] >= '0' && spec[i + 1] <= '9') {
            k = 0;
            buf[k++] = spec[i++];
            while (spec[i] >= '0' && spec[i] <= '9' && k + 1u < GV3_MOD_WORD)
                buf[k++] = spec[i++];
            buf[k] = 0;
            if (!mod_parse_i64(buf, &v) || !mod_tok_add(p, buf, v, 1))
                return 0;
            continue;
        }
        if (spec[i] >= '0' && spec[i] <= '9') {
            k = 0;
            while (spec[i] >= '0' && spec[i] <= '9' && k + 1u < GV3_MOD_WORD)
                buf[k++] = spec[i++];
            buf[k] = 0;
            if (!mod_parse_i64(buf, &v) || !mod_tok_add(p, buf, v, 1))
                return 0;
            continue;
        }
        if (mod_id0(spec[i])) {
            k = 0;
            while (spec[i] && mod_id(spec[i]) && k + 1u < GV3_MOD_WORD)
                buf[k++] = spec[i++];
            buf[k] = 0;
            if (!mod_tok_add(p, buf, 0, 0))
                return 0;
            continue;
        }
        if ((spec[i] == '-' && spec[i + 1] == '>') ||
            (spec[i] == '=' && spec[i + 1] == '>')) {
            buf[0] = spec[i];
            buf[1] = spec[i + 1];
            buf[2] = 0;
            if (!mod_tok_add(p, buf, 0, 0))
                return 0;
            i += 2;
            continue;
        }
        buf[0] = spec[i++];
        buf[1] = 0;
        if (!mod_tok_add(p, buf, 0, 0))
            return 0;
    }
    return p->ntok > 0;
}

static int mod_reserved(const char *w)
{
    return mod_ieq(w, "auto") || mod_ieq(w, "break") || mod_ieq(w, "case") ||
           mod_ieq(w, "char") || mod_ieq(w, "const") || mod_ieq(w, "continue") ||
           mod_ieq(w, "default") || mod_ieq(w, "do") || mod_ieq(w, "double") ||
           mod_ieq(w, "else") || mod_ieq(w, "enum") || mod_ieq(w, "extern") ||
           mod_ieq(w, "float") || mod_ieq(w, "for") || mod_ieq(w, "goto") ||
           mod_ieq(w, "if") || mod_ieq(w, "inline") || mod_ieq(w, "int") ||
           mod_ieq(w, "long") || mod_ieq(w, "register") || mod_ieq(w, "restrict") ||
           mod_ieq(w, "return") || mod_ieq(w, "short") || mod_ieq(w, "signed") ||
           mod_ieq(w, "sizeof") || mod_ieq(w, "static") || mod_ieq(w, "struct") ||
           mod_ieq(w, "switch") || mod_ieq(w, "typedef") || mod_ieq(w, "union") ||
           mod_ieq(w, "unsigned") || mod_ieq(w, "void") || mod_ieq(w, "volatile") ||
           mod_ieq(w, "while") || mod_ieq(w, "i64") || mod_ieq(w, "u32") ||
           mod_ieq(w, "module") || mod_ieq(w, "function") || mod_ieq(w, "fn") ||
           mod_ieq(w, "header") || mod_ieq(w, "implementation") ||
           mod_ieq(w, "driver") || mod_ieq(w, "files") || mod_ieq(w, "state") ||
           mod_ieq(w, "example") || mod_ieq(w, "examples") || mod_ieq(w, "call");
}

static int mod_ident_ok(const char *w)
{
    u32 i, n;
    if (!w || !w[0] || !mod_id0(w[0]))
        return 0;
    n = mod_len(w);
    if (!n || n >= GV3_MOD_WORD)
        return 0;
    for (i = 1; i < n; i++) {
        if (!mod_id(w[i]))
            return 0;
    }
    return !mod_reserved(w);
}

static int mod_type_word(const char *w, u32 *ty)
{
    if (mod_ieq(w, "int") || mod_ieq(w, "integer") || mod_ieq(w, "ints") ||
        mod_ieq(w, "integers")) {
        *ty = GV3_MOD_TY_INT;
        return 1;
    }
    if (mod_ieq(w, "i64")) {
        *ty = GV3_MOD_TY_I64;
        return 1;
    }
    if (mod_ieq(w, "u32") || mod_ieq(w, "unsigned")) {
        *ty = GV3_MOD_TY_U32;
        return 1;
    }
    if (mod_ieq(w, "long")) {
        *ty = GV3_MOD_TY_LONG;
        return 1;
    }
    return 0;
}

static int mod_banned_lang(const char *w)
{
    return mod_ieq(w, "python") || mod_ieq(w, "python3") || mod_ieq(w, "javascript") ||
           mod_ieq(w, "js") || mod_ieq(w, "java") || mod_ieq(w, "rust") ||
           mod_ieq(w, "ruby") || mod_ieq(w, "php") || mod_ieq(w, "typescript") ||
           mod_ieq(w, "ts") || mod_ieq(w, "csharp") || mod_ieq(w, "golang") ||
           mod_ieq(w, "go") || mod_ieq(w, "kotlin") || mod_ieq(w, "swift") ||
           mod_ieq(w, "lua") || mod_ieq(w, "haskell") || mod_ieq(w, "masm") ||
           mod_ieq(w, "asm") || mod_ieq(w, "assembly") || mod_ieq(w, "cpp") ||
           mod_ieq(w, "cxx") || mod_ieq(w, "cplusplus");
}

static int mod_banned_feat(const char *w)
{
    return mod_ieq(w, "float") || mod_ieq(w, "double") || mod_ieq(w, "string") ||
           mod_ieq(w, "strings") || mod_ieq(w, "pointer") || mod_ieq(w, "pointers") ||
           mod_ieq(w, "array") || mod_ieq(w, "arrays") || mod_ieq(w, "malloc") ||
           mod_ieq(w, "class") || mod_ieq(w, "struct") || mod_ieq(w, "template") ||
           mod_ieq(w, "thread") || mod_ieq(w, "socket") || mod_ieq(w, "fileio") ||
           mod_ieq(w, "shader") || mod_ieq(w, "window") || mod_ieq(w, "gui") ||
           mod_ieq(w, "repository") || mod_ieq(w, "repo");
}

static int mod_noise(const char *w)
{
    return mod_ieq(w, "the") || mod_ieq(w, "a") || mod_ieq(w, "an") ||
           mod_ieq(w, "with") || mod_ieq(w, "please") || mod_ieq(w, "write") ||
           mod_ieq(w, "implement") || mod_ieq(w, "create") || mod_ieq(w, "make") ||
           mod_ieq(w, "generate") || mod_ieq(w, "emit") || mod_ieq(w, "of") ||
           mod_ieq(w, "and") || mod_ieq(w, "that") || mod_ieq(w, "which") ||
           mod_ieq(w, "named") || mod_ieq(w, "called") || mod_ieq(w, "name") ||
           mod_ieq(w, "lang") || mod_ieq(w, "language") || mod_ieq(w, "original") ||
           mod_ieq(w, "compilable") || mod_ieq(w, "source") || mod_ieq(w, "code") ||
           mod_ieq(w, "plus") || mod_ieq(w, "containing") || mod_ieq(w, "contains") ||
           mod_ieq(w, "including") || mod_ieq(w, "c");
}

static const char *mod_cur(const ModParse *p)
{
    if (p->i >= p->ntok)
        return "";
    return p->tok[p->i].text;
}

static int mod_cur_num(const ModParse *p, i64 *out)
{
    if (p->i >= p->ntok || !p->tok[p->i].is_num)
        return 0;
    *out = p->tok[p->i].num;
    return 1;
}

static int mod_eat(ModParse *p, const char *w)
{
    if (p->i < p->ntok && mod_ieq(p->tok[p->i].text, w)) {
        p->i++;
        return 1;
    }
    return 0;
}

static int mod_peek(const ModParse *p, const char *w)
{
    return p->i < p->ntok && mod_ieq(p->tok[p->i].text, w);
}

static void mod_skip_noise(ModParse *p)
{
    while (p->i < p->ntok && !p->tok[p->i].is_num && mod_noise(p->tok[p->i].text))
        p->i++;
}

static int mod_state_index(const ModProg *g, const char *name)
{
    u32 i;
    for (i = 0; i < g->nstate; i++) {
        if (mod_eq(g->state[i].name, name) || mod_ieq(g->state[i].name, name))
            return (int)i;
    }
    return -1;
}

static int mod_fn_index(const ModProg *g, const char *name)
{
    u32 i;
    for (i = 0; i < g->nfn; i++) {
        if (mod_eq(g->fn[i].name, name) || mod_ieq(g->fn[i].name, name))
            return (int)i;
    }
    return -1;
}

static int mod_param_index(const ModFn *f, const char *name)
{
    u32 i;
    for (i = 0; i < f->nparam; i++) {
        if (mod_eq(f->pname[i], name) || mod_ieq(f->pname[i], name))
            return (int)i;
    }
    return -1;
}

static int mod_cmp_word(const char *w, u32 *cmp)
{
    if (mod_ieq(w, "eq") || mod_eq(w, "==")) {
        *cmp = CMP_EQ;
        return 1;
    }
    if (mod_ieq(w, "ne") || mod_eq(w, "!=")) {
        *cmp = CMP_NE;
        return 1;
    }
    if (mod_ieq(w, "lt") || mod_eq(w, "<")) {
        *cmp = CMP_LT;
        return 1;
    }
    if (mod_ieq(w, "gt") || mod_eq(w, ">")) {
        *cmp = CMP_GT;
        return 1;
    }
    if (mod_ieq(w, "le") || mod_eq(w, "<=")) {
        *cmp = CMP_LE;
        return 1;
    }
    if (mod_ieq(w, "ge") || mod_eq(w, ">=")) {
        *cmp = CMP_GE;
        return 1;
    }
    return 0;
}

static int mod_expr_stop(const char *w)
{
    u32 cmp;
    if (!w || !w[0])
        return 1;
    if (mod_cmp_word(w, &cmp))
        return 1;
    return mod_ieq(w, "then") || mod_ieq(w, "else") || mod_ieq(w, "do") ||
           mod_ieq(w, "function") || mod_ieq(w, "fn") || mod_ieq(w, "example") ||
           mod_ieq(w, "examples") || mod_ieq(w, "state") || mod_ieq(w, "return") ||
           mod_ieq(w, "set") || mod_ieq(w, "if") || mod_ieq(w, "takes") ||
           mod_ieq(w, "returns") || mod_ieq(w, "->") || mod_ieq(w, "=>");
}

static int mod_stmt_start(const char *w)
{
    return mod_ieq(w, "set") || mod_ieq(w, "add") || mod_ieq(w, "sub") ||
           mod_ieq(w, "mul") || mod_ieq(w, "return") || mod_ieq(w, "if");
}

static int mod_add_expr(ModFn *f, u32 kind, i64 num, const char *name, int a, int b)
{
    ModExpr *e;
    if (f->nexpr >= MOD_EXPR_MAX)
        return -1;
    e = &f->expr[f->nexpr];
    mod_zero(e, sizeof *e);
    e->kind = kind;
    e->num = num;
    e->a = a;
    e->b = b;
    if (name)
        mod_copy(e->name, GV3_MOD_WORD, name);
    return (int)f->nexpr++;
}

static int mod_parse_expr(ModParse *p, const ModProg *g, ModFn *f, u32 depth);

static int mod_parse_call(ModParse *p, const ModProg *g, ModFn *f, u32 depth, const char *name)
{
    int id, fi, a;
    u32 n = 0;
    int args[GV3_MOD_PARAM_MAX];
    fi = mod_fn_index(g, name);
    if (fi < 0)
        return -1;
    while (n < g->fn[fi].nparam) {
        if (p->i >= p->ntok || mod_expr_stop(mod_cur(p)) || mod_stmt_start(mod_cur(p)))
            return -1;
        a = mod_parse_expr(p, g, f, depth + 1);
        if (a < 0)
            return -1;
        args[n++] = a;
    }
    if (n != g->fn[fi].nparam)
        return -1;
    id = mod_add_expr(f, EX_CALL, 0, g->fn[fi].name, -1, -1);
    if (id < 0)
        return -1;
    f->expr[id].nargs = n;
    for (a = 0; a < (int)n; a++)
        f->expr[id].arg[a] = args[a];
    return id;
}

static int mod_parse_expr(ModParse *p, const ModProg *g, ModFn *f, u32 depth)
{
    i64 num;
    int a, b, id;
    const char *w;
    u32 kind;
    if (!p || !g || !f || depth > 16)
        return -1;
    if (p->i >= p->ntok)
        return -1;
    if (mod_cur_num(p, &num)) {
        p->i++;
        return mod_add_expr(f, EX_NUM, num, 0, -1, -1);
    }
    w = mod_cur(p);
    if (mod_ieq(w, "add") || mod_ieq(w, "sub") || mod_ieq(w, "mul") ||
        mod_ieq(w, "min") || mod_ieq(w, "max")) {
        if (mod_ieq(w, "add"))
            kind = EX_ADD;
        else if (mod_ieq(w, "sub"))
            kind = EX_SUB;
        else if (mod_ieq(w, "mul"))
            kind = EX_MUL;
        else if (mod_ieq(w, "min"))
            kind = EX_MIN;
        else
            kind = EX_MAX;
        p->i++;
        a = mod_parse_expr(p, g, f, depth + 1);
        b = mod_parse_expr(p, g, f, depth + 1);
        if (a < 0 || b < 0)
            return -1;
        return mod_add_expr(f, kind, 0, 0, a, b);
    }
    if (mod_ieq(w, "call")) {
        p->i++;
        if (p->i >= p->ntok || p->tok[p->i].is_num)
            return -1;
        w = mod_cur(p);
        p->i++;
        return mod_parse_call(p, g, f, depth, w);
    }
    if (!mod_ident_ok(w) && mod_fn_index(g, w) < 0 &&
        mod_param_index(f, w) < 0 && mod_state_index(g, w) < 0)
        return -1;
    if (mod_fn_index(g, w) >= 0 &&
        mod_param_index(f, w) < 0 && mod_state_index(g, w) < 0) {
        p->i++;
        return mod_parse_call(p, g, f, depth, w);
    }
    if (mod_param_index(f, w) < 0 && mod_state_index(g, w) < 0)
        return -1;
    id = mod_add_expr(f, EX_NAME, 0, w, -1, -1);
    p->i++;
    return id;
}

static int mod_add_stmt(ModFn *f, u32 kind)
{
    ModStmt *s;
    if (f->nstmt >= MOD_STMT_MAX)
        return -1;
    s = &f->stmt[f->nstmt];
    mod_zero(s, sizeof *s);
    s->kind = kind;
    s->e0 = -1;
    s->e1 = -1;
    s->then_s = -1;
    s->else_s = -1;
    return (int)f->nstmt++;
}

static int mod_parse_stmt(ModParse *p, const ModProg *g, ModFn *f, u32 depth);

static int mod_parse_block(ModParse *p, const ModProg *g, ModFn *f, u32 depth, int *start, u32 *n)
{
    int s;
    u32 count = 0;
    *start = (int)f->nstmt;
    while (p->i < p->ntok && !mod_peek(p, "else") && !mod_peek(p, "function") &&
           !mod_peek(p, "fn") && !mod_peek(p, "example") && !mod_peek(p, "examples") &&
           !mod_peek(p, "state")) {
        if (!mod_stmt_start(mod_cur(p)))
            break;
        s = mod_parse_stmt(p, g, f, depth);
        if (s < 0)
            return 0;
        count++;
        if (count > MOD_STMT_MAX)
            return 0;
    }
    *n = count;
    return count > 0;
}

static int mod_parse_stmt(ModParse *p, const ModProg *g, ModFn *f, u32 depth)
{
    int id, e0, e1;
    u32 cmp;
    const char *w;
    if (depth > 8)
        return -1;
    w = mod_cur(p);
    if (mod_ieq(w, "return")) {
        p->i++;
        e0 = mod_parse_expr(p, g, f, 0);
        if (e0 < 0)
            return -1;
        id = mod_add_stmt(f, ST_RET);
        if (id < 0)
            return -1;
        f->stmt[id].e0 = e0;
        return id;
    }
    if (mod_ieq(w, "set") || mod_ieq(w, "add") || mod_ieq(w, "sub") || mod_ieq(w, "mul")) {
        u32 kind = ST_SET;
        if (mod_ieq(w, "add"))
            kind = ST_ADD;
        else if (mod_ieq(w, "sub"))
            kind = ST_SUB;
        else if (mod_ieq(w, "mul"))
            kind = ST_MUL;
        p->i++;
        if (p->i >= p->ntok || p->tok[p->i].is_num)
            return -1;
        w = mod_cur(p);
        if (mod_state_index(g, w) < 0)
            return -1;
        p->i++;
        e0 = mod_parse_expr(p, g, f, 0);
        if (e0 < 0)
            return -1;
        id = mod_add_stmt(f, kind);
        if (id < 0)
            return -1;
        mod_copy(f->stmt[id].target, GV3_MOD_WORD, w);
        f->stmt[id].e0 = e0;
        return id;
    }
    if (mod_ieq(w, "if")) {
        int then_s, else_s = -1;
        u32 then_n = 0, else_n = 0;
        p->i++;
        e0 = mod_parse_expr(p, g, f, 0);
        if (e0 < 0 || !mod_cmp_word(mod_cur(p), &cmp))
            return -1;
        p->i++;
        e1 = mod_parse_expr(p, g, f, 0);
        if (e1 < 0)
            return -1;
        if (!mod_eat(p, "then"))
            return -1;
        id = mod_add_stmt(f, ST_IF);
        if (id < 0)
            return -1;
        if (!mod_parse_block(p, g, f, depth + 1, &then_s, &then_n))
            return -1;
        if (mod_eat(p, "else")) {
            if (!mod_parse_block(p, g, f, depth + 1, &else_s, &else_n))
                return -1;
        }
        f->stmt[id].cmp = cmp;
        f->stmt[id].e0 = e0;
        f->stmt[id].e1 = e1;
        f->stmt[id].then_s = then_s;
        f->stmt[id].then_n = then_n;
        f->stmt[id].else_s = else_s;
        f->stmt[id].else_n = else_n;
        return id;
    }
    return -1;
}

static int mod_block_returns(const ModFn *f, int start, u32 n)
{
    int last;
    u32 k;
    if (!n || start < 0)
        return 0;
    last = start + (int)n - 1;
    if ((u32)last >= f->nstmt)
        return 0;
    if (f->stmt[last].kind == ST_RET)
        return 1;
    if (f->stmt[last].kind == ST_IF)
        return mod_block_returns(f, f->stmt[last].then_s, f->stmt[last].then_n) &&
               mod_block_returns(f, f->stmt[last].else_s, f->stmt[last].else_n);
    for (k = 0; k < n; k++) {
        if (f->stmt[start + (int)k].kind == ST_RET)
            return 1;
    }
    return 0;
}

static int mod_fn_has_ret(const ModFn *f)
{
    u32 i;
    for (i = 0; i < f->nstmt; i++) {
        if (mod_stmt_nested(f, (int)i))
            continue;
        if (f->stmt[i].kind == ST_RET)
            return 1;
        if (f->stmt[i].kind == ST_IF &&
            mod_block_returns(f, f->stmt[i].then_s, f->stmt[i].then_n) &&
            mod_block_returns(f, f->stmt[i].else_s, f->stmt[i].else_n))
            return 1;
    }
    return 0;
}

static int mod_parse_fn_sig(ModParse *p, ModProg *g)
{
    ModFn *f;
    u32 ty;
    if (g->nfn >= GV3_MOD_FN_MAX)
        return SEM_CAPACITY;
    if (!mod_eat(p, "function") && !mod_eat(p, "fn"))
        return SEM_INVALID;
    f = &g->fn[g->nfn];
    mod_zero(f, sizeof *f);
    if (p->i >= p->ntok || p->tok[p->i].is_num || !mod_ident_ok(mod_cur(p)))
        return SEM_INVALID;
    if (mod_fn_index(g, mod_cur(p)) >= 0 || mod_state_index(g, mod_cur(p)) >= 0)
        return SEM_CONFLICT;
    mod_copy(f->name, GV3_MOD_WORD, mod_cur(p));
    p->i++;
    if (mod_eat(p, "takes") || mod_eat(p, "take") || mod_eat(p, "params")) {
        while (p->i < p->ntok && !mod_peek(p, "returns") && !mod_peek(p, "return") &&
               !mod_peek(p, "do")) {
            if (f->nparam >= GV3_MOD_PARAM_MAX)
                return SEM_CAPACITY;
            if (p->tok[p->i].is_num || !mod_ident_ok(mod_cur(p)))
                return SEM_INVALID;
            if (mod_param_index(f, mod_cur(p)) >= 0 ||
                mod_state_index(g, mod_cur(p)) >= 0 ||
                mod_fn_index(g, mod_cur(p)) >= 0)
                return SEM_CONFLICT;
            mod_copy(f->pname[f->nparam], GV3_MOD_WORD, mod_cur(p));
            p->i++;
            if (!mod_type_word(mod_cur(p), &ty))
                return SEM_UNKNOWN;
            f->ptype[f->nparam] = ty;
            f->nparam++;
            p->i++;
        }
    }
    if (!mod_eat(p, "returns") && !mod_eat(p, "return"))
        return SEM_INVALID;
    if (!mod_type_word(mod_cur(p), &ty))
        return SEM_UNKNOWN;
    f->rty = ty;
    p->i++;
    if (!mod_eat(p, "do"))
        return SEM_INVALID;
    g->nfn++;
    return SEM_OK;
}

static int mod_parse_fn_body(ModParse *p, ModProg *g)
{
    ModFn *f;
    u32 k;
    int st, fi;
    u32 dummy_n = 0;
    if (!mod_eat(p, "function") && !mod_eat(p, "fn"))
        return SEM_INVALID;
    if (p->i >= p->ntok || p->tok[p->i].is_num)
        return SEM_INVALID;
    fi = mod_fn_index(g, mod_cur(p));
    if (fi < 0)
        return SEM_INVALID;
    f = &g->fn[fi];
    p->i++;
    while (p->i < p->ntok && !mod_peek(p, "do"))
        p->i++;
    if (!mod_eat(p, "do"))
        return SEM_INVALID;
    f->nstmt = 0;
    f->nexpr = 0;
    if (!mod_parse_block(p, g, f, 0, &st, &dummy_n))
        return SEM_INVALID;
    if (!mod_fn_has_ret(f))
        return SEM_INVALID;
    for (k = 0; k < f->nexpr; k++) {
        if (f->expr[k].kind == EX_NAME) {
            if (mod_param_index(f, f->expr[k].name) < 0 &&
                mod_state_index(g, f->expr[k].name) < 0)
                return SEM_INVALID;
        }
        if (f->expr[k].kind == EX_CALL &&
            (mod_fn_index(g, f->expr[k].name) < 0 ||
             f->expr[k].nargs != g->fn[mod_fn_index(g, f->expr[k].name)].nparam))
            return SEM_INVALID;
    }
    return SEM_OK;
}

static int mod_unsup_scan(const ModParse *p)
{
    u32 i;
    for (i = 0; i < p->ntok; i++) {
        if (p->tok[i].is_num)
            continue;
        if (mod_banned_lang(p->tok[i].text) || mod_banned_feat(p->tok[i].text))
            return 1;
        if (mod_ieq(p->tok[i].text, "c") && i + 1u < p->ntok &&
            mod_eq(p->tok[i + 1u].text, "#"))
            return 1;
    }
    if (p->spec && (mod_has_raw(p->spec, "c++") || mod_has_raw(p->spec, "python") ||
                    mod_has_raw(p->spec, "masm")))
        return 1;
    return 0;
}

static int mod_single_mismatch(const ModParse *p)
{
    u32 i;
    int saw_header = 0, saw_impl = 0, saw_single = 0, saw_h_only = 0, saw_i_only = 0;
    for (i = 0; i < p->ntok; i++) {
        if (p->tok[i].is_num)
            continue;
        if (mod_ieq(p->tok[i].text, "header"))
            saw_header = 1;
        if (mod_ieq(p->tok[i].text, "implementation") ||
            mod_ieq(p->tok[i].text, "impl"))
            saw_impl = 1;
        if ((mod_ieq(p->tok[i].text, "single") || mod_ieq(p->tok[i].text, "one")) &&
            i + 1u < p->ntok &&
            (mod_ieq(p->tok[i + 1u].text, "file") ||
             mod_ieq(p->tok[i + 1u].text, "unit") ||
             mod_ieq(p->tok[i + 1u].text, "source")))
            saw_single = 1;
        if (mod_ieq(p->tok[i].text, "header") && i + 1u < p->ntok &&
            mod_ieq(p->tok[i + 1u].text, "only"))
            saw_h_only = 1;
        if ((mod_ieq(p->tok[i].text, "implementation") ||
             mod_ieq(p->tok[i].text, "impl") ||
             mod_ieq(p->tok[i].text, "source")) &&
            i + 1u < p->ntok && mod_ieq(p->tok[i + 1u].text, "only"))
            saw_i_only = 1;
    }
    if (p->spec) {
        if (mod_has_raw(p->spec, ".h") && !mod_has_raw(p->spec, ".c"))
            saw_h_only = 1;
        if (mod_has_raw(p->spec, ".c") && !mod_has_raw(p->spec, ".h") &&
            !saw_header)
            saw_i_only = 1;
        if (mod_has_raw(p->spec, ".h"))
            saw_header = 1;
        if (mod_has_raw(p->spec, ".c"))
            saw_impl = 1;
    }
    if (saw_single || saw_h_only || saw_i_only)
        return 1;
    if (!saw_header || !saw_impl)
        return 1;
    return 0;
}

static int mod_find_module_name(ModParse *p, char *out)
{
    u32 i;
    for (i = 0; i < p->ntok; i++) {
        if (mod_ieq(p->tok[i].text, "module") || mod_ieq(p->tok[i].text, "unit") ||
            mod_ieq(p->tok[i].text, "library")) {
            u32 j = i + 1u;
            while (j < p->ntok && !p->tok[j].is_num &&
                   (mod_noise(p->tok[j].text) || mod_ieq(p->tok[j].text, "named") ||
                    mod_ieq(p->tok[j].text, "called")))
                j++;
            if (j >= p->ntok || p->tok[j].is_num || !mod_ident_ok(p->tok[j].text))
                return 0;
            if (mod_ieq(p->tok[j].text, "files") || mod_ieq(p->tok[j].text, "header") ||
                mod_ieq(p->tok[j].text, "function") || mod_ieq(p->tok[j].text, "fn") ||
                mod_ieq(p->tok[j].text, "implementation"))
                return 0;
            mod_copy(out, GV3_MOD_WORD, p->tok[j].text);
            return 1;
        }
    }
    return 0;
}

static int mod_parse_prog(ModParse *p, ModProg *g)
{
    u32 i, k, ty;
    int rc;
    i64 num;
    mod_zero(g, sizeof *g);
    if (mod_unsup_scan(p))
        return SEM_UNKNOWN;
    if (mod_single_mismatch(p))
        return SEM_CONFLICT;
    if (!mod_find_module_name(p, g->name))
        return SEM_INVALID;
    if (mod_len(g->name) > 20)
        return SEM_INVALID;
    mod_lower_copy(g->lname, GV3_MOD_WORD, g->name);
    for (i = 0; i < p->ntok; i++) {
        if (mod_ieq(p->tok[i].text, "driver") || mod_ieq(p->tok[i].text, "contract"))
            g->want_driver = 1;
    }
    p->i = 0;
    mod_skip_noise(p);
    while (p->i < p->ntok) {
        if (mod_peek(p, "state")) {
            p->i++;
            if (g->nstate >= GV3_MOD_STATE_MAX)
                return SEM_CAPACITY;
            if (p->i >= p->ntok || p->tok[p->i].is_num || !mod_ident_ok(mod_cur(p)))
                return SEM_INVALID;
            if (mod_state_index(g, mod_cur(p)) >= 0)
                return SEM_CONFLICT;
            mod_copy(g->state[g->nstate].name, GV3_MOD_WORD, mod_cur(p));
            p->i++;
            if (!mod_type_word(mod_cur(p), &ty))
                return SEM_UNKNOWN;
            g->state[g->nstate].ty = ty;
            p->i++;
            g->state[g->nstate].init = 0;
            g->state[g->nstate].init_set = 1;
            if (mod_eat(p, "init")) {
                if (!mod_cur_num(p, &num) && !mod_parse_i64(mod_cur(p), &num))
                    return SEM_INVALID;
                g->state[g->nstate].init = num;
                p->i++;
            }
            g->nstate++;
            continue;
        }
        if (mod_peek(p, "function") || mod_peek(p, "fn")) {
            rc = mod_parse_fn_sig(p, g);
            if (rc != SEM_OK)
                return rc;
            while (p->i < p->ntok && !mod_peek(p, "function") && !mod_peek(p, "fn") &&
                   !mod_peek(p, "example") && !mod_peek(p, "examples") &&
                   !mod_peek(p, "state"))
                p->i++;
            continue;
        }
        if (mod_peek(p, "example") || mod_peek(p, "examples")) {
            p->i++;
            if (mod_peek(p, "examples") || mod_peek(p, "example"))
                p->i++;
            while (p->i < p->ntok && !mod_peek(p, "function") && !mod_peek(p, "fn") &&
                   !mod_peek(p, "state") && !mod_peek(p, "module") &&
                   !mod_peek(p, "example") && !mod_peek(p, "examples")) {
                ModEx *ex;
                int fi;
                if (g->nex >= GV3_MOD_EX_MAX)
                    return SEM_CAPACITY;
                if (p->tok[p->i].is_num)
                    return SEM_INVALID;
                fi = mod_fn_index(g, mod_cur(p));
                if (fi < 0)
                    return SEM_INVALID;
                ex = &g->ex[g->nex];
                mod_zero(ex, sizeof *ex);
                mod_copy(ex->fn, GV3_MOD_WORD, g->fn[fi].name);
                p->i++;
                ex->nargs = 0;
                while (ex->nargs < g->fn[fi].nparam) {
                    if (!mod_cur_num(p, &num) && !mod_parse_i64(mod_cur(p), &num))
                        return SEM_INVALID;
                    ex->arg[ex->nargs++] = num;
                    p->i++;
                }
                if (ex->nargs != g->fn[fi].nparam)
                    return SEM_INVALID;
                if (!mod_eat(p, "->") && !mod_eat(p, "=>") && !mod_eat(p, "returns") &&
                    !mod_eat(p, "expect"))
                    return SEM_INVALID;
                if (!mod_cur_num(p, &num) && !mod_parse_i64(mod_cur(p), &num))
                    return SEM_INVALID;
                ex->expect = num;
                p->i++;
                g->nex++;
            }
            continue;
        }
        p->i++;
    }
    if (g->nfn < 2)
        return SEM_INVALID;
    p->i = 0;
    while (p->i < p->ntok) {
        if (mod_peek(p, "function") || mod_peek(p, "fn")) {
            rc = mod_parse_fn_body(p, g);
            if (rc != SEM_OK)
                return rc;
            continue;
        }
        p->i++;
    }
    for (i = 0; i < g->nfn; i++) {
        if (!g->fn[i].nstmt || !mod_fn_has_ret(&g->fn[i]))
            return SEM_INVALID;
        for (k = 0; k < g->fn[i].nexpr; k++) {
            if (g->fn[i].expr[k].kind == EX_CALL &&
                mod_fn_index(g, g->fn[i].expr[k].name) < 0)
                return SEM_INVALID;
            if (g->fn[i].expr[k].kind == EX_CALL &&
                g->fn[i].expr[k].nargs !=
                    g->fn[mod_fn_index(g, g->fn[i].expr[k].name)].nparam)
                return SEM_INVALID;
        }
    }
    return SEM_OK;
}

static int mod_put(char *out, u32 cap, u32 *n, const char *s)
{
    if (!out || !n || !s)
        return 0;
    while (*s) {
        if (*n + 1u >= cap)
            return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}

static int mod_put_i64(char *out, u32 cap, u32 *n, i64 v)
{
    char t[24];
    if (!mod_i64_text(v, t, sizeof t))
        return 0;
    return mod_put(out, cap, n, t);
}

static const char *mod_ty_c(u32 ty)
{
    if (ty == GV3_MOD_TY_U32)
        return "unsigned int";
    if (ty == GV3_MOD_TY_I64)
        return "long long";
    if (ty == GV3_MOD_TY_LONG)
        return "long";
    return "int";
}

static int mod_emit_sym(char *out, u32 cap, u32 *n, const ModProg *g, const char *fn)
{
    return mod_put(out, cap, n, g->lname) &&
           mod_put(out, cap, n, "_") &&
           mod_put(out, cap, n, fn);
}

static int mod_emit_proto(char *out, u32 cap, u32 *n, const ModProg *g, const ModFn *f, int semi)
{
    u32 k;
    if (!mod_put(out, cap, n, mod_ty_c(f->rty)) ||
        !mod_put(out, cap, n, " ") ||
        !mod_emit_sym(out, cap, n, g, f->name) ||
        !mod_put(out, cap, n, "("))
        return 0;
    if (!f->nparam) {
        if (!mod_put(out, cap, n, "void"))
            return 0;
    } else {
        for (k = 0; k < f->nparam; k++) {
            if (k && !mod_put(out, cap, n, ", "))
                return 0;
            if (!mod_put(out, cap, n, mod_ty_c(f->ptype[k])) ||
                !mod_put(out, cap, n, " ") ||
                !mod_put(out, cap, n, f->pname[k]))
                return 0;
        }
    }
    if (!mod_put(out, cap, n, ")"))
        return 0;
    if (semi && !mod_put(out, cap, n, ";"))
        return 0;
    return 1;
}

static int mod_emit_expr(char *out, u32 cap, u32 *n, const ModProg *g, const ModFn *f, int id, u32 depth)
{
    const ModExpr *e;
    u32 k;
    if (!f || id < 0 || (u32)id >= f->nexpr || depth > 24)
        return 0;
    e = &f->expr[id];
    if (e->kind == EX_NUM)
        return mod_put_i64(out, cap, n, e->num);
    if (e->kind == EX_NAME)
        return mod_put(out, cap, n, e->name);
    if (e->kind == EX_CALL) {
        if (!mod_emit_sym(out, cap, n, g, e->name) || !mod_put(out, cap, n, "("))
            return 0;
        for (k = 0; k < e->nargs; k++) {
            if (k && !mod_put(out, cap, n, ", "))
                return 0;
            if (!mod_emit_expr(out, cap, n, g, f, e->arg[k], depth + 1))
                return 0;
        }
        return mod_put(out, cap, n, ")");
    }
    if (e->kind == EX_MIN || e->kind == EX_MAX) {
        if (!mod_put(out, cap, n, "((") ||
            !mod_emit_expr(out, cap, n, g, f, e->a, depth + 1) ||
            !mod_put(out, cap, n, e->kind == EX_MIN ? ") < (" : ") > (") ||
            !mod_emit_expr(out, cap, n, g, f, e->b, depth + 1) ||
            !mod_put(out, cap, n, ") ? (") ||
            !mod_emit_expr(out, cap, n, g, f, e->a, depth + 1) ||
            !mod_put(out, cap, n, ") : (") ||
            !mod_emit_expr(out, cap, n, g, f, e->b, depth + 1) ||
            !mod_put(out, cap, n, "))"))
            return 0;
        return 1;
    }
    if (!mod_put(out, cap, n, "(") ||
        !mod_emit_expr(out, cap, n, g, f, e->a, depth + 1))
        return 0;
    if (e->kind == EX_ADD && !mod_put(out, cap, n, " + "))
        return 0;
    if (e->kind == EX_SUB && !mod_put(out, cap, n, " - "))
        return 0;
    if (e->kind == EX_MUL && !mod_put(out, cap, n, " * "))
        return 0;
    if (e->kind != EX_ADD && e->kind != EX_SUB && e->kind != EX_MUL)
        return 0;
    if (!mod_emit_expr(out, cap, n, g, f, e->b, depth + 1) ||
        !mod_put(out, cap, n, ")"))
        return 0;
    return 1;
}

static const char *mod_cmp_c(u32 cmp)
{
    if (cmp == CMP_EQ)
        return " == ";
    if (cmp == CMP_NE)
        return " != ";
    if (cmp == CMP_LT)
        return " < ";
    if (cmp == CMP_GT)
        return " > ";
    if (cmp == CMP_LE)
        return " <= ";
    if (cmp == CMP_GE)
        return " >= ";
    return 0;
}

static int mod_stmt_nested(const ModFn *f, int idx)
{
    u32 i, k;
    for (i = 0; i < f->nstmt; i++) {
        if (f->stmt[i].kind != ST_IF)
            continue;
        for (k = 0; k < f->stmt[i].then_n; k++) {
            if (f->stmt[i].then_s + (int)k == idx)
                return 1;
        }
        for (k = 0; k < f->stmt[i].else_n; k++) {
            if (f->stmt[i].else_s + (int)k == idx)
                return 1;
        }
    }
    return 0;
}

static int mod_emit_stmt(char *out, u32 cap, u32 *n, const ModProg *g, const ModFn *f, int idx, const char *ind)
{
    const ModStmt *s;
    const char *op;
    u32 k;
    if (idx < 0 || (u32)idx >= f->nstmt)
        return 0;
    s = &f->stmt[idx];
    if (!mod_put(out, cap, n, ind))
        return 0;
    if (s->kind == ST_RET) {
        if (!mod_put(out, cap, n, "return ") ||
            !mod_emit_expr(out, cap, n, g, f, s->e0, 0) ||
            !mod_put(out, cap, n, ";\n"))
            return 0;
        return 1;
    }
    if (s->kind == ST_SET || s->kind == ST_ADD || s->kind == ST_SUB || s->kind == ST_MUL) {
        if (!mod_put(out, cap, n, s->target) || !mod_put(out, cap, n, " = "))
            return 0;
        if (s->kind == ST_SET) {
            if (!mod_emit_expr(out, cap, n, g, f, s->e0, 0))
                return 0;
        } else {
            if (!mod_put(out, cap, n, s->target) ||
                !mod_put(out, cap, n, s->kind == ST_ADD ? " + (" :
                         s->kind == ST_SUB ? " - (" : " * (") ||
                !mod_emit_expr(out, cap, n, g, f, s->e0, 0) ||
                !mod_put(out, cap, n, ")"))
                return 0;
        }
        return mod_put(out, cap, n, ";\n");
    }
    if (s->kind == ST_IF) {
        op = mod_cmp_c(s->cmp);
        if (!op || !mod_put(out, cap, n, "if (") ||
            !mod_emit_expr(out, cap, n, g, f, s->e0, 0) ||
            !mod_put(out, cap, n, op) ||
            !mod_emit_expr(out, cap, n, g, f, s->e1, 0) ||
            !mod_put(out, cap, n, ") {\n"))
            return 0;
        for (k = 0; k < s->then_n; k++) {
            char nested[40];
            u32 t = 0;
            nested[0] = 0;
            if (!mod_put(nested, sizeof nested, &t, ind) ||
                !mod_put(nested, sizeof nested, &t, "    "))
                return 0;
            if (!mod_emit_stmt(out, cap, n, g, f, s->then_s + (int)k, nested))
                return 0;
        }
        if (!mod_put(out, cap, n, ind) || !mod_put(out, cap, n, "}"))
            return 0;
        if (s->else_n) {
            if (!mod_put(out, cap, n, " else {\n"))
                return 0;
            for (k = 0; k < s->else_n; k++) {
                char nested[40];
                u32 t = 0;
                nested[0] = 0;
                if (!mod_put(nested, sizeof nested, &t, ind) ||
                    !mod_put(nested, sizeof nested, &t, "    "))
                    return 0;
                if (!mod_emit_stmt(out, cap, n, g, f, s->else_s + (int)k, nested))
                    return 0;
            }
            if (!mod_put(out, cap, n, ind) || !mod_put(out, cap, n, "}"))
                return 0;
        }
        return mod_put(out, cap, n, "\n");
    }
    return 0;
}

static int mod_name_used_fn(const ModFn *f, const char *name)
{
    u32 i;
    for (i = 0; i < f->nexpr; i++) {
        if (f->expr[i].kind == EX_NAME &&
            (mod_eq(f->expr[i].name, name) || mod_ieq(f->expr[i].name, name)))
            return 1;
    }
    return 0;
}

static int mod_emit_header(const ModProg *g, char *out, u32 cap, u32 *len)
{
    u32 n = 0, i, k;
    char guard[GV3_MOD_WORD + 4];
    if (!out || cap < 32)
        return 0;
    out[0] = 0;
    for (k = 0; g->lname[k] && k + 3u < sizeof guard; k++)
        guard[k] = mod_up(g->lname[k]);
    guard[k++] = '_';
    guard[k++] = 'H';
    guard[k] = 0;
    if (!mod_put(out, cap, &n, "/* generated module ") ||
        !mod_put(out, cap, &n, g->name) ||
        !mod_put(out, cap, &n, " */\n#ifndef ") ||
        !mod_put(out, cap, &n, guard) ||
        !mod_put(out, cap, &n, "\n#define ") ||
        !mod_put(out, cap, &n, guard) ||
        !mod_put(out, cap, &n, "\n"))
        return 0;
    for (i = 0; i < g->nfn; i++) {
        if (!mod_emit_proto(out, cap, &n, g, &g->fn[i], 1) ||
            !mod_put(out, cap, &n, "\n"))
            return 0;
    }
    if (!mod_put(out, cap, &n, "#endif\n"))
        return 0;
    *len = n;
    return 1;
}

static int mod_emit_impl(const ModProg *g, char *out, u32 cap, u32 *len)
{
    u32 n = 0, i, k, s;
    if (!out || cap < 32)
        return 0;
    out[0] = 0;
    if (!mod_put(out, cap, &n, "/* generated module ") ||
        !mod_put(out, cap, &n, g->name) ||
        !mod_put(out, cap, &n, " */\n#include \"") ||
        !mod_put(out, cap, &n, g->lname) ||
        !mod_put(out, cap, &n, ".h\"\n"))
        return 0;
    for (i = 0; i < g->nstate; i++) {
        if (!mod_put(out, cap, &n, "static ") ||
            !mod_put(out, cap, &n, mod_ty_c(g->state[i].ty)) ||
            !mod_put(out, cap, &n, " ") ||
            !mod_put(out, cap, &n, g->state[i].name) ||
            !mod_put(out, cap, &n, " = ") ||
            !mod_put_i64(out, cap, &n, g->state[i].init) ||
            !mod_put(out, cap, &n, ";\n"))
            return 0;
    }
    for (i = 0; i < g->nfn; i++) {
        const ModFn *f = &g->fn[i];
        int saw_ret = 0;
        if (!mod_emit_proto(out, cap, &n, g, f, 0) ||
            !mod_put(out, cap, &n, " {\n"))
            return 0;
        for (k = 0; k < f->nparam; k++) {
            if (!mod_name_used_fn(f, f->pname[k])) {
                if (!mod_put(out, cap, &n, "    (void)") ||
                    !mod_put(out, cap, &n, f->pname[k]) ||
                    !mod_put(out, cap, &n, ";\n"))
                    return 0;
            }
        }
        for (s = 0; s < f->nstmt; s++) {
            if (mod_stmt_nested(f, (int)s))
                continue;
            if (!mod_emit_stmt(out, cap, &n, g, f, (int)s, "    "))
                return 0;
            if (f->stmt[s].kind == ST_RET)
                saw_ret = 1;
            if (f->stmt[s].kind == ST_IF &&
                mod_block_returns(f, f->stmt[s].then_s, f->stmt[s].then_n) &&
                mod_block_returns(f, f->stmt[s].else_s, f->stmt[s].else_n))
                saw_ret = 1;
        }
        if (!saw_ret) {
            if (!mod_put(out, cap, &n, "    return 0;\n"))
                return 0;
        }
        if (!mod_put(out, cap, &n, "}\n"))
            return 0;
    }
    *len = n;
    return 1;
}

static int mod_emit_driver(const ModProg *g, char *out, u32 cap, u32 *len)
{
    u32 n = 0, i, k;
    int fi;
    if (!out || cap < 32)
        return 0;
    out[0] = 0;
    if (!mod_put(out, cap, &n, "/* generated driver contract for module ") ||
        !mod_put(out, cap, &n, g->name) ||
        !mod_put(out, cap, &n, " */\n#include \"") ||
        !mod_put(out, cap, &n, g->lname) ||
        !mod_put(out, cap, &n, ".h\"\n"))
        return 0;
    if (!mod_put(out, cap, &n, "int ") ||
        !mod_put(out, cap, &n, g->lname) ||
        !mod_put(out, cap, &n, "_contract(void) {\n"))
        return 0;
    if (!g->nex) {
        if (!mod_put(out, cap, &n, "    return 0;\n}\n"))
            return 0;
        *len = n;
        return 1;
    }
    for (i = 0; i < g->nex; i++) {
        fi = mod_fn_index(g, g->ex[i].fn);
        if (fi < 0)
            return 0;
        if (!mod_put(out, cap, &n, "    if (") ||
            !mod_emit_sym(out, cap, &n, g, g->fn[fi].name) ||
            !mod_put(out, cap, &n, "("))
            return 0;
        for (k = 0; k < g->ex[i].nargs; k++) {
            if (k && !mod_put(out, cap, &n, ", "))
                return 0;
            if (!mod_put_i64(out, cap, &n, g->ex[i].arg[k]))
                return 0;
        }
        if (!mod_put(out, cap, &n, ") != ") ||
            !mod_put_i64(out, cap, &n, g->ex[i].expect) ||
            !mod_put(out, cap, &n, ") return ") ||
            !mod_put_i64(out, cap, &n, (i64)(i + 1u)) ||
            !mod_put(out, cap, &n, ";\n"))
            return 0;
    }
    if (!mod_put(out, cap, &n, "    return 0;\n}\n"))
        return 0;
    *len = n;
    return 1;
}

static void mod_clear_out(char *hsrc, char *csrc, char *dsrc, Gv3ModInfo *info)
{
    if (hsrc)
        hsrc[0] = 0;
    if (csrc)
        csrc[0] = 0;
    if (dsrc)
        dsrc[0] = 0;
    if (info)
        mod_zero(info, sizeof *info);
}

static void mod_fill_names(const ModProg *g, Gv3ModInfo *info)
{
    u32 n;
    if (!info)
        return;
    mod_copy(info->module, GV3_MOD_WORD, g->name);
    mod_copy(info->hname, GV3_MOD_WORD, g->lname);
    n = mod_len(info->hname);
    if (n + 2u < GV3_MOD_WORD) {
        info->hname[n] = '.';
        info->hname[n + 1u] = 'h';
        info->hname[n + 2u] = 0;
    }
    mod_copy(info->cname, GV3_MOD_WORD, g->lname);
    n = mod_len(info->cname);
    if (n + 2u < GV3_MOD_WORD) {
        info->cname[n] = '.';
        info->cname[n + 1u] = 'c';
        info->cname[n + 2u] = 0;
    }
    mod_copy(info->dname, GV3_MOD_WORD, g->lname);
    n = mod_len(info->dname);
    if (n + 11u < GV3_MOD_WORD) {
        info->dname[n++] = '_';
        info->dname[n++] = 'c';
        info->dname[n++] = 'o';
        info->dname[n++] = 'n';
        info->dname[n++] = 't';
        info->dname[n++] = 'r';
        info->dname[n++] = 'a';
        info->dname[n++] = 'c';
        info->dname[n++] = 't';
        info->dname[n++] = '.';
        info->dname[n++] = 'c';
        info->dname[n] = 0;
    }
    info->nfn = g->nfn;
    info->nstate = g->nstate;
    info->nex = g->nex;
}

int gv3_synth_mod(const char *spec,
                  char *hsrc, u32 hcap,
                  char *csrc, u32 ccap,
                  char *dsrc, u32 dcap,
                  Gv3ModInfo *info)
{
    ModParse p;
    ModProg g;
    int rc;
    u32 hlen = 0, clen = 0, dlen = 0;
    if (!spec || !hsrc || !csrc || hcap < 32 || ccap < 32)
        return SEM_INVALID;
    mod_clear_out(hsrc, csrc, dsrc, info);
    if (!spec[0])
        return SEM_INVALID;
    mod_zero(&p, sizeof p);
    if (!mod_tokenize(&p, spec))
        return SEM_INVALID;
    rc = mod_parse_prog(&p, &g);
    if (rc != SEM_OK) {
        mod_clear_out(hsrc, csrc, dsrc, info);
        return rc;
    }
    if (g.want_driver && (!dsrc || dcap < 32)) {
        mod_clear_out(hsrc, csrc, dsrc, info);
        return SEM_INVALID;
    }
    if (!mod_emit_header(&g, hsrc, hcap, &hlen) ||
        !mod_emit_impl(&g, csrc, ccap, &clen)) {
        mod_clear_out(hsrc, csrc, dsrc, info);
        return SEM_CAPACITY;
    }
    if (dsrc && dcap >= 32) {
        if (!mod_emit_driver(&g, dsrc, dcap, &dlen)) {
            mod_clear_out(hsrc, csrc, dsrc, info);
            return SEM_CAPACITY;
        }
    }
    if (info) {
        mod_fill_names(&g, info);
        info->has_driver = (dsrc && dcap >= 32) ? 1u : 0u;
        info->hlen = hlen;
        info->clen = clen;
        info->dlen = dlen;
    }
    return SEM_OK;
}
