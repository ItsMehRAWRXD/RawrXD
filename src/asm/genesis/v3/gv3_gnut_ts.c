/* Native TypeScript type checker and JavaScript lowering. Kernel32 only. */
#include "gv3_gnut_ts.h"

typedef gnut_u64 u64;
typedef gnut_i64 i64;
typedef gnut_u32 u32;
typedef gnut_u8 u8;

enum {
    TK_EOF = 0, TK_ID, TK_NUM,
    TK_FUNCTION, TK_RETURN, TK_IF, TK_ELSE, TK_WHILE, TK_LET,
    TK_NUMBER, TK_BOOLEAN, TK_TRUE, TK_FALSE, TK_LENGTH,
    TK_LP, TK_RP, TK_LB, TK_RB, TK_LS, TK_RS,
    TK_COMMA, TK_SEMI, TK_COLON, TK_DOT, TK_ASSIGN,
    TK_PLUS, TK_MINUS, TK_STAR, TK_SLASH, TK_PCT, TK_BANG,
    TK_EQ, TK_NE, TK_LT, TK_LE, TK_GT, TK_GE, TK_AND, TK_OR
};

enum {
    TN_NUM = 1, TN_BOOL, TN_VAR, TN_BIN, TN_UN, TN_CMP, TN_LOGIC,
    TN_RET, TN_DECL, TN_ASSIGN, TN_IF, TN_WHILE, TN_SEQ,
    TN_IDX, TN_LEN, TN_CALL, TN_ARG
};

enum {
    TO_ADD = 1, TO_SUB, TO_MUL, TO_DIV, TO_MOD,
    TO_EQ, TO_NE, TO_LT, TO_LE, TO_GT, TO_GE,
    TO_AND, TO_OR, TO_NOT, TO_NEG
};

enum { TY_NUM = 1, TY_BOOL = 2, TY_ARR = 3 };

enum {
    TOK_MAX = 2048, NODE_MAX = 192, DEPTH = 32,
    FN_MAX = 6, PARAM_MAX = 4, LOCAL_MAX = 10, STEP_MAX = 100000
};

typedef struct { u32 kind; gnut_i64 num; char text[GV3_GNUT_TS_NAME]; } Tok;
typedef struct {
    u32 kind, op, ty;
    gnut_i64 num;
    int a, b, c;
    char name[GV3_GNUT_TS_NAME];
} Node;
typedef struct {
    char name[GV3_GNUT_TS_NAME];
    u32 nparam, nlocal, count, rty;
    char pname[PARAM_MAX][GV3_GNUT_TS_NAME];
    u32 pty[PARAM_MAX];
    char lname[LOCAL_MAX][GV3_GNUT_TS_NAME];
    u32 lty[LOCAL_MAX];
    Node node[NODE_MAX];
    int body;
} Fn;
typedef struct { Fn fn[FN_MAX]; u32 nfn; } Mod;

static Tok s_tok[TOK_MAX];
static u32 s_ntok, s_ti;
static int s_err;
static Mod s_mod;
static char s_reason[64];

static void rz(void *d, u32 n) { unsigned char *p = (unsigned char *)d; while (n--) *p++ = 0; }
static u32 zlen(const char *s) { u32 n = 0; if (!s) return 0; while (s[n]) n++; return n; }
static void zcopy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int zeq(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}
static int id0(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$'; }
static int idc(char c) { return id0(c) || (c >= '0' && c <= '9'); }
static int digit(char c) { return c >= '0' && c <= '9'; }
static int space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v'; }
static void fail(int c, const char *why)
{
    if (!s_err) {
        s_err = c;
        zcopy(s_reason, sizeof s_reason, why ? why : "reject");
    }
}
static void empty(char *out, u32 cap) { if (out && cap) out[0] = 0; }
static int put(char *d, u32 cap, u32 *n, const char *s)
{
    if (!d || !n || !s) return 0;
    while (*s) {
        if (*n + 1 >= cap) return 0;
        d[(*n)++] = *s++;
    }
    d[*n] = 0;
    return 1;
}

static int unsup_word(const char *s)
{
    static const char *const w[] = {
        "class", "interface", "enum", "namespace", "module", "import", "export",
        "type", "implements", "extends", "public", "private", "protected",
        "readonly", "abstract", "declare", "async", "await", "yield", "from",
        "as", "satisfies", "keyof", "infer", "never", "unknown", "any",
        "string", "bigint", "symbol", "object", "undefined", "null", "void",
        "const", "var", "new", "this", "super", "typeof", "instanceof", "in",
        "of", "try", "catch", "throw", "finally", "for", "switch", "case",
        "default", "break", "continue", "do", "with", "debugger", "package",
        "require", "constructor", "static", "get", "set", "delete",
        0
    };
    u32 i;
    if (!s) return 0;
    for (i = 0; w[i]; i++) if (zeq(s, w[i])) return 1;
    return 0;
}

static int kw(const char *s, u32 *k)
{
    if (zeq(s, "function")) { *k = TK_FUNCTION; return 1; }
    if (zeq(s, "return")) { *k = TK_RETURN; return 1; }
    if (zeq(s, "if")) { *k = TK_IF; return 1; }
    if (zeq(s, "else")) { *k = TK_ELSE; return 1; }
    if (zeq(s, "while")) { *k = TK_WHILE; return 1; }
    if (zeq(s, "let")) { *k = TK_LET; return 1; }
    if (zeq(s, "number")) { *k = TK_NUMBER; return 1; }
    if (zeq(s, "boolean")) { *k = TK_BOOLEAN; return 1; }
    if (zeq(s, "true")) { *k = TK_TRUE; return 1; }
    if (zeq(s, "false")) { *k = TK_FALSE; return 1; }
    if (zeq(s, "length")) { *k = TK_LENGTH; return 1; }
    return 0;
}

static int lex(const char *src)
{
    const char *s = src;
    s_ntok = 0;
    s_ti = 0;
    s_err = 0;
    s_reason[0] = 0;
    rz(s_tok, sizeof s_tok);
    if (!src) { fail(GV3_GNUT_TS_ARGS, "args"); return 0; }
    if (zlen(src) >= GV3_GNUT_TS_SRC_MAX) { fail(GV3_GNUT_TS_CAPACITY, "capacity"); return 0; }
    while (*s) {
        Tok *t;
        if (s_ntok + 1 >= TOK_MAX) { fail(GV3_GNUT_TS_CAPACITY, "capacity"); return 0; }
        if (space(*s)) { s++; continue; }
        if (s[0] == '/' && s[1] == '/') { s += 2; while (*s && *s != '\n') s++; continue; }
        if (s[0] == '/' && s[1] == '*') {
            s += 2;
            while (*s && !(s[0] == '*' && s[1] == '/')) s++;
            if (!*s) { fail(GV3_GNUT_TS_PARSE, "comment"); return 0; }
            s += 2;
            continue;
        }
        t = &s_tok[s_ntok];
        rz(t, sizeof *t);
        if (id0(*s)) {
            u32 n = 0, k = 0;
            while (idc(*s) && n + 1 < GV3_GNUT_TS_NAME) t->text[n++] = *s++;
            t->text[n] = 0;
            if (idc(*s)) { fail(GV3_GNUT_TS_CAPACITY, "ident"); return 0; }
            if (unsup_word(t->text)) { fail(GV3_GNUT_TS_UNSUPPORTED, t->text); return 0; }
            if (kw(t->text, &k)) t->kind = k;
            else t->kind = TK_ID;
            s_ntok++;
            continue;
        }
        if (digit(*s)) {
            gnut_i64 v = 0;
            while (digit(*s)) {
                v = v * 10 + (*s - '0');
                s++;
            }
            if (*s == '.') { fail(GV3_GNUT_TS_UNSUPPORTED, "float"); return 0; }
            t->kind = TK_NUM;
            t->num = v;
            s_ntok++;
            continue;
        }
        if (s[0] == '=' && s[1] == '=') {
            t->kind = TK_EQ;
            s += 2;
            if (*s == '=') s++;
            s_ntok++;
            continue;
        }
        if (s[0] == '!' && s[1] == '=') {
            t->kind = TK_NE;
            s += 2;
            if (*s == '=') s++;
            s_ntok++;
            continue;
        }
        if (s[0] == '<' && s[1] == '=') { t->kind = TK_LE; s += 2; s_ntok++; continue; }
        if (s[0] == '>' && s[1] == '=') { t->kind = TK_GE; s += 2; s_ntok++; continue; }
        if (s[0] == '&' && s[1] == '&') { t->kind = TK_AND; s += 2; s_ntok++; continue; }
        if (s[0] == '|' && s[1] == '|') { t->kind = TK_OR; s += 2; s_ntok++; continue; }
        if (*s == '"' || *s == '\'' || *s == '`' || *s == '{' && 0) {
            fail(GV3_GNUT_TS_UNSUPPORTED, "literal");
            return 0;
        }
        switch (*s) {
        case '(': t->kind = TK_LP; break;
        case ')': t->kind = TK_RP; break;
        case '{': t->kind = TK_LB; break;
        case '}': t->kind = TK_RB; break;
        case '[': t->kind = TK_LS; break;
        case ']': t->kind = TK_RS; break;
        case ',': t->kind = TK_COMMA; break;
        case ';': t->kind = TK_SEMI; break;
        case ':': t->kind = TK_COLON; break;
        case '.': t->kind = TK_DOT; break;
        case '=': t->kind = TK_ASSIGN; break;
        case '+': t->kind = TK_PLUS; break;
        case '-': t->kind = TK_MINUS; break;
        case '*': t->kind = TK_STAR; break;
        case '/': t->kind = TK_SLASH; break;
        case '%': t->kind = TK_PCT; break;
        case '!': t->kind = TK_BANG; break;
        case '<': t->kind = TK_LT; break;
        case '>': t->kind = TK_GT; break;
        default: fail(GV3_GNUT_TS_UNSUPPORTED, "token"); return 0;
        }
        s++;
        s_ntok++;
    }
    s_tok[s_ntok].kind = TK_EOF;
    s_ntok++;
    return 1;
}

static Tok *peek(void) { return &s_tok[s_ti < s_ntok ? s_ti : (s_ntok ? s_ntok - 1 : 0)]; }
static void adv(void) { if (peek()->kind != TK_EOF) s_ti++; }
static int accept(u32 k) { if (peek()->kind == k) { adv(); return 1; } return 0; }
static int want(u32 k) { if (accept(k)) return 1; fail(GV3_GNUT_TS_PARSE, "syntax"); return 0; }

static int find_fn(const char *name)
{
    u32 i;
    for (i = 0; i < s_mod.nfn; i++) if (zeq(s_mod.fn[i].name, name)) return (int)i;
    return -1;
}
static int find_param(const Fn *f, const char *name)
{
    u32 i;
    for (i = 0; i < f->nparam; i++) if (zeq(f->pname[i], name)) return (int)i;
    return -1;
}
static int find_local(const Fn *f, const char *name)
{
    u32 i;
    for (i = 0; i < f->nlocal; i++) if (zeq(f->lname[i], name)) return (int)i;
    return -1;
}

static int newn(Fn *f, u32 kind, u32 op, gnut_i64 num, int a, int b, int c, const char *name)
{
    Node *n;
    if (f->count >= NODE_MAX) { fail(GV3_GNUT_TS_CAPACITY, "capacity"); return -1; }
    n = &f->node[f->count];
    rz(n, sizeof *n);
    n->kind = kind;
    n->op = op;
    n->num = num;
    n->a = a;
    n->b = b;
    n->c = c;
    if (name) zcopy(n->name, GV3_GNUT_TS_NAME, name);
    return (int)f->count++;
}

static int parse_expr(Fn *f, u32 depth);
static int parse_stmt(Fn *f, u32 depth);

static int parse_type(u32 *ty)
{
    if (accept(TK_NUMBER)) {
        if (accept(TK_LS)) {
            if (!want(TK_RS)) return 0;
            *ty = TY_ARR;
            return 1;
        }
        *ty = TY_NUM;
        return 1;
    }
    if (accept(TK_BOOLEAN)) {
        *ty = TY_BOOL;
        return 1;
    }
    fail(peek()->kind == TK_ID ? GV3_GNUT_TS_UNSUPPORTED : GV3_GNUT_TS_TYPE, "type");
    return 0;
}

static int parse_primary(Fn *f, u32 depth)
{
    Tok *t = peek();
    if (depth > DEPTH) { fail(GV3_GNUT_TS_CAPACITY, "depth"); return -1; }
    if (t->kind == TK_NUM) { gnut_i64 v = t->num; adv(); return newn(f, TN_NUM, 0, v, -1, -1, -1, 0); }
    if (t->kind == TK_TRUE) { adv(); return newn(f, TN_BOOL, 0, 1, -1, -1, -1, 0); }
    if (t->kind == TK_FALSE) { adv(); return newn(f, TN_BOOL, 0, 0, -1, -1, -1, 0); }
    if (t->kind == TK_LP) {
        int e;
        adv();
        e = parse_expr(f, depth + 1);
        if (e < 0 || !want(TK_RP)) return -1;
        return e;
    }
    if (t->kind == TK_ID) {
        char name[GV3_GNUT_TS_NAME];
        int args = -1, last = -1, arg, idx;
        zcopy(name, GV3_GNUT_TS_NAME, t->text);
        adv();
        if (accept(TK_LP)) {
            if (peek()->kind != TK_RP) {
                for (;;) {
                    arg = parse_expr(f, depth + 1);
                    if (arg < 0) return -1;
                    idx = newn(f, TN_ARG, 0, 0, arg, -1, -1, 0);
                    if (idx < 0) return -1;
                    if (last < 0) args = idx;
                    else f->node[last].c = idx;
                    last = idx;
                    if (!accept(TK_COMMA)) break;
                }
            }
            if (!want(TK_RP)) return -1;
            return newn(f, TN_CALL, 0, 0, args, -1, -1, name);
        }
        if (accept(TK_LS)) {
            idx = parse_expr(f, depth + 1);
            if (idx < 0 || !want(TK_RS)) return -1;
            return newn(f, TN_IDX, 0, 0, idx, -1, -1, name);
        }
        if (accept(TK_DOT)) {
            if (!want(TK_LENGTH)) return -1;
            return newn(f, TN_LEN, 0, 0, -1, -1, -1, name);
        }
        return newn(f, TN_VAR, 0, 0, -1, -1, -1, name);
    }
    fail(GV3_GNUT_TS_PARSE, "expr");
    return -1;
}

static int parse_unary(Fn *f, u32 depth)
{
    if (accept(TK_MINUS)) {
        int a = parse_unary(f, depth + 1);
        if (a < 0) return -1;
        return newn(f, TN_UN, TO_NEG, 0, a, -1, -1, 0);
    }
    if (accept(TK_BANG)) {
        int a = parse_unary(f, depth + 1);
        if (a < 0) return -1;
        return newn(f, TN_UN, TO_NOT, 0, a, -1, -1, 0);
    }
    return parse_primary(f, depth);
}

static int parse_mul(Fn *f, u32 depth)
{
    int a = parse_unary(f, depth), b;
    u32 op;
    if (a < 0) return -1;
    for (;;) {
        op = 0;
        if (accept(TK_STAR)) op = TO_MUL;
        else if (accept(TK_SLASH)) op = TO_DIV;
        else if (accept(TK_PCT)) op = TO_MOD;
        else break;
        b = parse_unary(f, depth + 1);
        if (b < 0) return -1;
        a = newn(f, TN_BIN, op, 0, a, b, -1, 0);
        if (a < 0) return -1;
    }
    return a;
}
static int parse_add(Fn *f, u32 depth)
{
    int a = parse_mul(f, depth), b;
    u32 op;
    if (a < 0) return -1;
    for (;;) {
        op = 0;
        if (accept(TK_PLUS)) op = TO_ADD;
        else if (accept(TK_MINUS)) op = TO_SUB;
        else break;
        b = parse_mul(f, depth + 1);
        if (b < 0) return -1;
        a = newn(f, TN_BIN, op, 0, a, b, -1, 0);
        if (a < 0) return -1;
    }
    return a;
}
static int parse_cmp(Fn *f, u32 depth)
{
    int a = parse_add(f, depth), b;
    u32 op = 0;
    if (a < 0) return -1;
    if (accept(TK_EQ)) op = TO_EQ;
    else if (accept(TK_NE)) op = TO_NE;
    else if (accept(TK_LT)) op = TO_LT;
    else if (accept(TK_LE)) op = TO_LE;
    else if (accept(TK_GT)) op = TO_GT;
    else if (accept(TK_GE)) op = TO_GE;
    else return a;
    b = parse_add(f, depth + 1);
    if (b < 0) return -1;
    return newn(f, TN_CMP, op, 0, a, b, -1, 0);
}
static int parse_and(Fn *f, u32 depth)
{
    int a = parse_cmp(f, depth), b;
    if (a < 0) return -1;
    while (accept(TK_AND)) {
        b = parse_cmp(f, depth + 1);
        if (b < 0) return -1;
        a = newn(f, TN_LOGIC, TO_AND, 0, a, b, -1, 0);
        if (a < 0) return -1;
    }
    return a;
}
static int parse_expr(Fn *f, u32 depth)
{
    int a = parse_and(f, depth), b;
    if (a < 0) return -1;
    while (accept(TK_OR)) {
        b = parse_and(f, depth + 1);
        if (b < 0) return -1;
        a = newn(f, TN_LOGIC, TO_OR, 0, a, b, -1, 0);
        if (a < 0) return -1;
    }
    return a;
}

static int parse_block(Fn *f, u32 depth)
{
    int head = -1;
    if (!want(TK_LB)) return -1;
    while (peek()->kind != TK_RB && peek()->kind != TK_EOF) {
        int st = parse_stmt(f, depth + 1);
        if (st < 0) return -1;
        if (head < 0) head = st;
        else {
            int seq = newn(f, TN_SEQ, 0, 0, head, st, -1, 0);
            if (seq < 0) return -1;
            head = seq;
        }
    }
    if (!want(TK_RB)) return -1;
    if (head < 0) { fail(GV3_GNUT_TS_PARSE, "empty"); return -1; }
    return head;
}

static int parse_stmt(Fn *f, u32 depth)
{
    if (accept(TK_LET)) {
        char name[GV3_GNUT_TS_NAME];
        u32 ty = 0;
        int init, id;
        if (peek()->kind != TK_ID) { fail(GV3_GNUT_TS_PARSE, "let"); return -1; }
        zcopy(name, GV3_GNUT_TS_NAME, peek()->text);
        adv();
        if (f->nlocal >= LOCAL_MAX) { fail(GV3_GNUT_TS_CAPACITY, "locals"); return -1; }
        if (accept(TK_COLON)) {
            if (!parse_type(&ty)) return -1;
        }
        if (!want(TK_ASSIGN)) return -1;
        init = parse_expr(f, depth + 1);
        if (init < 0 || !want(TK_SEMI)) return -1;
        zcopy(f->lname[f->nlocal], GV3_GNUT_TS_NAME, name);
        f->lty[f->nlocal] = ty;
        f->nlocal++;
        id = newn(f, TN_DECL, ty, 0, init, -1, -1, name);
        return id;
    }
    if (accept(TK_RETURN)) {
        int e = parse_expr(f, depth + 1);
        if (e < 0 || !want(TK_SEMI)) return -1;
        return newn(f, TN_RET, 0, 0, e, -1, -1, 0);
    }
    if (accept(TK_IF)) {
        int c, t, e = -1;
        if (!want(TK_LP)) return -1;
        c = parse_expr(f, depth + 1);
        if (c < 0 || !want(TK_RP)) return -1;
        t = parse_stmt(f, depth + 1);
        if (t < 0) return -1;
        if (accept(TK_ELSE)) {
            e = parse_stmt(f, depth + 1);
            if (e < 0) return -1;
        }
        return newn(f, TN_IF, 0, 0, c, t, e, 0);
    }
    if (accept(TK_WHILE)) {
        int c, b;
        if (!want(TK_LP)) return -1;
        c = parse_expr(f, depth + 1);
        if (c < 0 || !want(TK_RP)) return -1;
        b = parse_stmt(f, depth + 1);
        if (b < 0) return -1;
        return newn(f, TN_WHILE, 0, 0, c, b, -1, 0);
    }
    if (peek()->kind == TK_LB) return parse_block(f, depth);
    if (peek()->kind == TK_ID && s_ti + 1 < s_ntok && s_tok[s_ti + 1].kind == TK_ASSIGN) {
        char name[GV3_GNUT_TS_NAME];
        int e;
        zcopy(name, GV3_GNUT_TS_NAME, peek()->text);
        adv();
        adv();
        e = parse_expr(f, depth + 1);
        if (e < 0 || !want(TK_SEMI)) return -1;
        return newn(f, TN_ASSIGN, 0, 0, e, -1, -1, name);
    }
    fail(GV3_GNUT_TS_PARSE, "stmt");
    return -1;
}

static int parse_fn(void)
{
    Fn *f;
    u32 ty;
    if (s_mod.nfn >= FN_MAX) { fail(GV3_GNUT_TS_CAPACITY, "fns"); return 0; }
    if (!want(TK_FUNCTION)) return 0;
    if (peek()->kind != TK_ID) { fail(GV3_GNUT_TS_PARSE, "fn"); return 0; }
    f = &s_mod.fn[s_mod.nfn];
    rz(f, sizeof *f);
    zcopy(f->name, GV3_GNUT_TS_NAME, peek()->text);
    adv();
    if (!want(TK_LP)) return 0;
    if (peek()->kind != TK_RP) {
        for (;;) {
            if (f->nparam >= PARAM_MAX) { fail(GV3_GNUT_TS_CAPACITY, "params"); return 0; }
            if (peek()->kind != TK_ID) { fail(GV3_GNUT_TS_TYPE, "param"); return 0; }
            zcopy(f->pname[f->nparam], GV3_GNUT_TS_NAME, peek()->text);
            adv();
            if (peek()->kind != TK_COLON) { fail(GV3_GNUT_TS_TYPE, "missing-annotation"); return 0; }
            adv();
            if (!parse_type(&ty)) return 0;
            f->pty[f->nparam] = ty;
            f->nparam++;
            if (!accept(TK_COMMA)) break;
        }
    }
    if (!want(TK_RP)) return 0;
    if (peek()->kind != TK_COLON) { fail(GV3_GNUT_TS_TYPE, "missing-return-type"); return 0; }
    adv();
    if (!parse_type(&f->rty)) return 0;
    if (f->rty == TY_ARR) { fail(GV3_GNUT_TS_UNSUPPORTED, "array-return"); return 0; }
    f->body = parse_block(f, 0);
    if (f->body < 0) return 0;
    s_mod.nfn++;
    return 1;
}

static int parse_mod(const char *src)
{
    rz(&s_mod, sizeof s_mod);
    if (!lex(src)) return 0;
    if (peek()->kind == TK_EOF) { fail(GV3_GNUT_TS_PARSE, "empty"); return 0; }
    while (peek()->kind != TK_EOF && !s_err) {
        if (!parse_fn()) return 0;
    }
    if (s_err) return 0;
    if (!s_mod.nfn) { fail(GV3_GNUT_TS_PARSE, "empty"); return 0; }
    return 1;
}

static int node_ok(const Fn *f, int id) { return f && id >= 0 && (u32)id < f->count; }

static u32 lookup_ty(const Fn *f, const char *name)
{
    int i = find_param(f, name);
    if (i >= 0) return f->pty[i];
    i = find_local(f, name);
    if (i >= 0) return f->lty[i];
    return 0;
}

static int type_expr(Fn *f, int id, u32 *ty, u32 depth)
{
    Node *n;
    u32 ta = 0, tb = 0;
    if (!node_ok(f, id) || depth > DEPTH) { fail(GV3_GNUT_TS_PARSE, "node"); return 0; }
    n = &f->node[id];
    if (n->kind == TN_NUM) { n->ty = TY_NUM; if (ty) *ty = TY_NUM; return 1; }
    if (n->kind == TN_BOOL) { n->ty = TY_BOOL; if (ty) *ty = TY_BOOL; return 1; }
    if (n->kind == TN_VAR) {
        ta = lookup_ty(f, n->name);
        if (!ta) { fail(GV3_GNUT_TS_TYPE, "unknown-name"); return 0; }
        n->ty = ta;
        if (ty) *ty = ta;
        return 1;
    }
    if (n->kind == TN_UN) {
        if (!type_expr(f, n->a, &ta, depth + 1)) return 0;
        if (n->op == TO_NOT) {
            if (ta != TY_BOOL) { fail(GV3_GNUT_TS_TYPE, "not-boolean"); return 0; }
            n->ty = TY_BOOL;
        } else {
            if (ta != TY_NUM) { fail(GV3_GNUT_TS_TYPE, "neg-number"); return 0; }
            n->ty = TY_NUM;
        }
        if (ty) *ty = n->ty;
        return 1;
    }
    if (n->kind == TN_BIN || n->kind == TN_CMP || n->kind == TN_LOGIC) {
        if (!type_expr(f, n->a, &ta, depth + 1) || !type_expr(f, n->b, &tb, depth + 1)) return 0;
        if (n->kind == TN_LOGIC) {
            if (ta != TY_BOOL || tb != TY_BOOL) { fail(GV3_GNUT_TS_TYPE, "logic-boolean"); return 0; }
            n->ty = TY_BOOL;
        } else if (n->kind == TN_CMP) {
            if (ta != TY_NUM || tb != TY_NUM) { fail(GV3_GNUT_TS_TYPE, "cmp-number"); return 0; }
            n->ty = TY_BOOL;
        } else {
            if (ta != TY_NUM || tb != TY_NUM) { fail(GV3_GNUT_TS_TYPE, "arith-number"); return 0; }
            n->ty = TY_NUM;
        }
        if (ty) *ty = n->ty;
        return 1;
    }
    if (n->kind == TN_IDX) {
        ta = lookup_ty(f, n->name);
        if (ta != TY_ARR) { fail(GV3_GNUT_TS_TYPE, "index-array"); return 0; }
        if (!type_expr(f, n->a, &tb, depth + 1) || tb != TY_NUM) { fail(GV3_GNUT_TS_TYPE, "index-number"); return 0; }
        n->ty = TY_NUM;
        if (ty) *ty = TY_NUM;
        return 1;
    }
    if (n->kind == TN_LEN) {
        ta = lookup_ty(f, n->name);
        if (ta != TY_ARR) { fail(GV3_GNUT_TS_TYPE, "length-array"); return 0; }
        n->ty = TY_NUM;
        if (ty) *ty = TY_NUM;
        return 1;
    }
    if (n->kind == TN_CALL) {
        int fi = find_fn(n->name);
        int arg = n->a;
        u32 np = 0;
        if (fi < 0) { fail(GV3_GNUT_TS_TYPE, "unknown-call"); return 0; }
        while (node_ok(f, arg)) {
            if (np >= s_mod.fn[fi].nparam) { fail(GV3_GNUT_TS_TYPE, "arity"); return 0; }
            if (!type_expr(f, f->node[arg].a, &ta, depth + 1)) return 0;
            if (ta != s_mod.fn[fi].pty[np]) { fail(GV3_GNUT_TS_TYPE, "arg-type"); return 0; }
            np++;
            arg = f->node[arg].c;
        }
        if (np != s_mod.fn[fi].nparam) { fail(GV3_GNUT_TS_TYPE, "arity"); return 0; }
        n->ty = s_mod.fn[fi].rty;
        if (ty) *ty = n->ty;
        return 1;
    }
    fail(GV3_GNUT_TS_PARSE, "expr-kind");
    return 0;
}

static int type_stmt(Fn *f, int id, u32 depth)
{
    Node *n;
    u32 ta = 0;
    int li;
    if (!node_ok(f, id) || depth > DEPTH) { fail(GV3_GNUT_TS_PARSE, "stmt"); return 0; }
    n = &f->node[id];
    if (n->kind == TN_SEQ) {
        if (!type_stmt(f, n->a, depth + 1)) return 0;
        return type_stmt(f, n->b, depth + 1);
    }
    if (n->kind == TN_DECL) {
        if (!type_expr(f, n->a, &ta, 0)) return 0;
        li = find_local(f, n->name);
        if (li < 0) { fail(GV3_GNUT_TS_PARSE, "local"); return 0; }
        if (!f->lty[li]) f->lty[li] = ta;
        else if (f->lty[li] != ta) { fail(GV3_GNUT_TS_TYPE, "let-type"); return 0; }
        n->ty = f->lty[li];
        return 1;
    }
    if (n->kind == TN_ASSIGN) {
        u32 want = lookup_ty(f, n->name);
        if (!want) { fail(GV3_GNUT_TS_TYPE, "unknown-assign"); return 0; }
        if (want == TY_ARR) { fail(GV3_GNUT_TS_TYPE, "assign-array"); return 0; }
        if (!type_expr(f, n->a, &ta, 0)) return 0;
        if (ta != want) { fail(GV3_GNUT_TS_TYPE, "assign-type"); return 0; }
        return 1;
    }
    if (n->kind == TN_RET) {
        if (!type_expr(f, n->a, &ta, 0)) return 0;
        if (ta != f->rty) { fail(GV3_GNUT_TS_TYPE, "return-type"); return 0; }
        return 1;
    }
    if (n->kind == TN_IF) {
        if (!type_expr(f, n->a, &ta, 0) || ta != TY_BOOL) { fail(GV3_GNUT_TS_TYPE, "if-boolean"); return 0; }
        if (!type_stmt(f, n->b, depth + 1)) return 0;
        if (n->c >= 0 && !type_stmt(f, n->c, depth + 1)) return 0;
        return 1;
    }
    if (n->kind == TN_WHILE) {
        if (!type_expr(f, n->a, &ta, 0) || ta != TY_BOOL) { fail(GV3_GNUT_TS_TYPE, "while-boolean"); return 0; }
        return type_stmt(f, n->b, depth + 1);
    }
    fail(GV3_GNUT_TS_PARSE, "stmt-kind");
    return 0;
}

static int type_mod(void)
{
    u32 i;
    for (i = 0; i < s_mod.nfn; i++) {
        if (!type_stmt(&s_mod.fn[i], s_mod.fn[i].body, 0)) return 0;
    }
    return 1;
}

static int write_report(char *report, u32 cap, int ok, int code)
{
    u32 n = 0;
    if (!report || cap < 8) return GV3_GNUT_TS_ARGS;
    report[0] = 0;
    if (!put(report, cap, &n, "INTERP=GNUT_INTERP\n")) return GV3_GNUT_TS_CAPACITY;
    if (ok) {
        if (!put(report, cap, &n, "TS_TYPECHECK=OK\n")) return GV3_GNUT_TS_CAPACITY;
        return GV3_GNUT_TS_OK;
    }
    if (!put(report, cap, &n, "TS_TYPECHECK=REJECT\nREASON=")) return GV3_GNUT_TS_CAPACITY;
    if (!put(report, cap, &n, s_reason[0] ? s_reason : "reject")) return GV3_GNUT_TS_CAPACITY;
    if (!put(report, cap, &n, "\n")) return GV3_GNUT_TS_CAPACITY;
    return code;
}

int gv3_gnut_ts_typecheck(const char *src, char *report, gnut_u32 cap)
{
    empty(report, cap);
    if (!src) return GV3_GNUT_TS_ARGS;
    if (!parse_mod(src)) return write_report(report, cap, 0, s_err ? s_err : GV3_GNUT_TS_PARSE);
    if (!type_mod()) return write_report(report, cap, 0, s_err ? s_err : GV3_GNUT_TS_TYPE);
    return write_report(report, cap, 1, GV3_GNUT_TS_OK);
}

static int eput(char *out, u32 cap, u32 *n, const char *s) { return put(out, cap, n, s); }

static int emit_expr(const Fn *f, int id, char *out, u32 cap, u32 *n, u32 depth);
static int emit_stmt(const Fn *f, int id, char *out, u32 cap, u32 *n, u32 depth);

static int emit_i64(char *out, u32 cap, u32 *n, gnut_i64 v)
{
    char t[24], u[24];
    u32 i = 24, k = 0;
    gnut_u64 x;
    int neg = 0;
    if (v < 0) {
        neg = 1;
        x = (v == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (gnut_u64)(-v);
    } else x = (gnut_u64)v;
    if (!x) t[--i] = '0';
    else while (x) { t[--i] = (char)('0' + (x % 10)); x /= 10; }
    if (neg) t[--i] = '-';
    while (i < 24) u[k++] = t[i++];
    u[k] = 0;
    return eput(out, cap, n, u);
}

static int emit_expr(const Fn *f, int id, char *out, u32 cap, u32 *n, u32 depth)
{
    const Node *nd;
    if (!node_ok(f, id) || depth > DEPTH) return 0;
    nd = &f->node[id];
    if (nd->kind == TN_NUM) return emit_i64(out, cap, n, nd->num);
    if (nd->kind == TN_BOOL) return eput(out, cap, n, nd->num ? "true" : "false");
    if (nd->kind == TN_VAR) return eput(out, cap, n, nd->name);
    if (nd->kind == TN_UN) {
        if (!eput(out, cap, n, nd->op == TO_NOT ? "!" : "-")) return 0;
        return emit_expr(f, nd->a, out, cap, n, depth + 1);
    }
    if (nd->kind == TN_BIN || nd->kind == TN_CMP || nd->kind == TN_LOGIC) {
        const char *op = "+";
        if (nd->kind == TN_BIN && nd->op == TO_DIV) {
            if (!eput(out, cap, n, "Math.trunc(") || !emit_expr(f, nd->a, out, cap, n, depth + 1) ||
                !eput(out, cap, n, " / ") || !emit_expr(f, nd->b, out, cap, n, depth + 1) ||
                !eput(out, cap, n, ")"))
                return 0;
            return 1;
        }
        if (!eput(out, cap, n, "(") || !emit_expr(f, nd->a, out, cap, n, depth + 1)) return 0;
        if (nd->kind == TN_BIN) {
            if (nd->op == TO_ADD) op = " + ";
            else if (nd->op == TO_SUB) op = " - ";
            else if (nd->op == TO_MUL) op = " * ";
            else op = " % ";
        } else if (nd->kind == TN_CMP) {
            if (nd->op == TO_EQ) op = " === ";
            else if (nd->op == TO_NE) op = " !== ";
            else if (nd->op == TO_LT) op = " < ";
            else if (nd->op == TO_LE) op = " <= ";
            else if (nd->op == TO_GT) op = " > ";
            else op = " >= ";
        } else op = (nd->op == TO_AND) ? " && " : " || ";
        if (!eput(out, cap, n, op) || !emit_expr(f, nd->b, out, cap, n, depth + 1) || !eput(out, cap, n, ")"))
            return 0;
        return 1;
    }
    if (nd->kind == TN_IDX) {
        if (!eput(out, cap, n, nd->name) || !eput(out, cap, n, "[") ||
            !emit_expr(f, nd->a, out, cap, n, depth + 1) || !eput(out, cap, n, "]"))
            return 0;
        return 1;
    }
    if (nd->kind == TN_LEN) {
        if (!eput(out, cap, n, nd->name) || !eput(out, cap, n, ".length")) return 0;
        return 1;
    }
    if (nd->kind == TN_CALL) {
        int arg = nd->a;
        int first = 1;
        if (!eput(out, cap, n, nd->name) || !eput(out, cap, n, "(")) return 0;
        while (node_ok(f, arg)) {
            if (!first && !eput(out, cap, n, ", ")) return 0;
            if (!emit_expr(f, f->node[arg].a, out, cap, n, depth + 1)) return 0;
            first = 0;
            arg = f->node[arg].c;
        }
        return eput(out, cap, n, ")");
    }
    return 0;
}

static int emit_stmt(const Fn *f, int id, char *out, u32 cap, u32 *n, u32 depth)
{
    const Node *nd;
    if (!node_ok(f, id) || depth > DEPTH) return 0;
    nd = &f->node[id];
    if (nd->kind == TN_SEQ) {
        if (!emit_stmt(f, nd->a, out, cap, n, depth + 1)) return 0;
        return emit_stmt(f, nd->b, out, cap, n, depth + 1);
    }
    if (nd->kind == TN_DECL) {
        if (!eput(out, cap, n, "  let ") || !eput(out, cap, n, nd->name) || !eput(out, cap, n, " = ") ||
            !emit_expr(f, nd->a, out, cap, n, depth + 1) || !eput(out, cap, n, ";\n"))
            return 0;
        return 1;
    }
    if (nd->kind == TN_ASSIGN) {
        if (!eput(out, cap, n, "  ") || !eput(out, cap, n, nd->name) || !eput(out, cap, n, " = ") ||
            !emit_expr(f, nd->a, out, cap, n, depth + 1) || !eput(out, cap, n, ";\n"))
            return 0;
        return 1;
    }
    if (nd->kind == TN_RET) {
        if (!eput(out, cap, n, "  return ") || !emit_expr(f, nd->a, out, cap, n, depth + 1) ||
            !eput(out, cap, n, ";\n"))
            return 0;
        return 1;
    }
    if (nd->kind == TN_IF) {
        if (!eput(out, cap, n, "  if (") || !emit_expr(f, nd->a, out, cap, n, depth + 1) ||
            !eput(out, cap, n, ") {\n"))
            return 0;
        if (!emit_stmt(f, nd->b, out, cap, n, depth + 1) || !eput(out, cap, n, "  }\n")) return 0;
        if (nd->c >= 0) {
            if (!eput(out, cap, n, "  else {\n") || !emit_stmt(f, nd->c, out, cap, n, depth + 1) ||
                !eput(out, cap, n, "  }\n"))
                return 0;
        }
        return 1;
    }
    if (nd->kind == TN_WHILE) {
        if (!eput(out, cap, n, "  while (") || !emit_expr(f, nd->a, out, cap, n, depth + 1) ||
            !eput(out, cap, n, ") {\n"))
            return 0;
        if (!emit_stmt(f, nd->b, out, cap, n, depth + 1) || !eput(out, cap, n, "  }\n")) return 0;
        return 1;
    }
    return 0;
}

int gv3_gnut_ts_lower_js(const char *src, char *out, gnut_u32 cap)
{
    char report[128];
    u32 i, n = 0, p;
    int rc;
    empty(out, cap);
    rc = gv3_gnut_ts_typecheck(src, report, sizeof report);
    if (rc != GV3_GNUT_TS_OK) return rc;
    if (!out || cap < 8) return GV3_GNUT_TS_ARGS;
    for (i = 0; i < s_mod.nfn; i++) {
        Fn *f = &s_mod.fn[i];
        if (i && !eput(out, cap, &n, "\n")) { empty(out, cap); return GV3_GNUT_TS_CAPACITY; }
        if (!eput(out, cap, &n, "function ") || !eput(out, cap, &n, f->name) || !eput(out, cap, &n, "(")) {
            empty(out, cap);
            return GV3_GNUT_TS_CAPACITY;
        }
        for (p = 0; p < f->nparam; p++) {
            if (p && !eput(out, cap, &n, ", ")) { empty(out, cap); return GV3_GNUT_TS_CAPACITY; }
            if (!eput(out, cap, &n, f->pname[p])) { empty(out, cap); return GV3_GNUT_TS_CAPACITY; }
        }
        if (!eput(out, cap, &n, ") {\n") || !emit_stmt(f, f->body, out, cap, &n, 0) ||
            !eput(out, cap, &n, "}\n")) {
            empty(out, cap);
            return GV3_GNUT_TS_CAPACITY;
        }
    }
    return GV3_GNUT_TS_OK;
}

typedef struct {
    gnut_i64 slot[PARAM_MAX + LOCAL_MAX];
    const gnut_i64 *arr;
    u32 narr;
    int arr_slot;
    u32 steps;
    gnut_i64 ret;
    int did;
} Frame;

static int ev_expr(const Fn *f, Frame *fr, int id, gnut_i64 *out, u32 depth);
static int ev_stmt(const Fn *f, Frame *fr, int id, u32 depth);

static int slot_of(const Fn *f, const char *name)
{
    int i = find_param(f, name);
    if (i >= 0) return i;
    i = find_local(f, name);
    if (i >= 0) return (int)f->nparam + i;
    return -1;
}

static int ev_expr(const Fn *f, Frame *fr, int id, gnut_i64 *out, u32 depth)
{
    const Node *n;
    gnut_i64 a = 0, b = 0;
    if (!node_ok(f, id) || depth > DEPTH || !out) return 0;
    if (++fr->steps > STEP_MAX) return 0;
    n = &f->node[id];
    if (n->kind == TN_NUM || n->kind == TN_BOOL) { *out = n->num; return 1; }
    if (n->kind == TN_VAR) {
        int s = slot_of(f, n->name);
        if (s < 0) return 0;
        *out = fr->slot[s];
        return 1;
    }
    if (n->kind == TN_UN) {
        if (!ev_expr(f, fr, n->a, &a, depth + 1)) return 0;
        *out = n->op == TO_NOT ? !a : -a;
        return 1;
    }
    if (n->kind == TN_BIN || n->kind == TN_CMP || n->kind == TN_LOGIC) {
        if (!ev_expr(f, fr, n->a, &a, depth + 1) || !ev_expr(f, fr, n->b, &b, depth + 1)) return 0;
        if (n->kind == TN_LOGIC) { *out = n->op == TO_AND ? (a && b) : (a || b); return 1; }
        if (n->kind == TN_CMP) {
            if (n->op == TO_EQ) *out = a == b;
            else if (n->op == TO_NE) *out = a != b;
            else if (n->op == TO_LT) *out = a < b;
            else if (n->op == TO_LE) *out = a <= b;
            else if (n->op == TO_GT) *out = a > b;
            else *out = a >= b;
            return 1;
        }
        if (n->op == TO_ADD) *out = a + b;
        else if (n->op == TO_SUB) *out = a - b;
        else if (n->op == TO_MUL) *out = a * b;
        else if (n->op == TO_DIV) { if (!b) return 0; *out = a / b; }
        else { if (!b) return 0; *out = a % b; }
        return 1;
    }
    if (n->kind == TN_IDX) {
        int s = slot_of(f, n->name);
        if (s != fr->arr_slot || !fr->arr) return 0;
        if (!ev_expr(f, fr, n->a, &a, depth + 1)) return 0;
        if (a < 0 || (u32)a >= fr->narr) return 0;
        *out = fr->arr[a];
        return 1;
    }
    if (n->kind == TN_LEN) {
        *out = (gnut_i64)fr->narr;
        return 1;
    }
    if (n->kind == TN_CALL) {
        int fi = find_fn(n->name);
        Frame sub;
        gnut_i64 args[PARAM_MAX];
        u32 na = 0, i;
        int arg = n->a;
        if (fi < 0) return 0;
        while (node_ok(f, arg) && na < PARAM_MAX) {
            if (!ev_expr(f, fr, f->node[arg].a, &args[na], depth + 1)) return 0;
            na++;
            arg = f->node[arg].c;
        }
        rz(&sub, sizeof sub);
        sub.arr_slot = -1;
        for (i = 0; i < na; i++) sub.slot[i] = args[i];
        if (!ev_stmt(&s_mod.fn[fi], &sub, s_mod.fn[fi].body, 0) || !sub.did) return 0;
        *out = sub.ret;
        return 1;
    }
    return 0;
}

static int ev_stmt(const Fn *f, Frame *fr, int id, u32 depth)
{
    const Node *n;
    gnut_i64 v = 0;
    int s;
    if (!node_ok(f, id) || depth > DEPTH) return 0;
    n = &f->node[id];
    if (n->kind == TN_SEQ) {
        if (!ev_stmt(f, fr, n->a, depth + 1)) return 0;
        if (fr->did) return 1;
        return ev_stmt(f, fr, n->b, depth + 1);
    }
    if (n->kind == TN_DECL) {
        s = slot_of(f, n->name);
        if (s < 0 || !ev_expr(f, fr, n->a, &v, depth + 1)) return 0;
        fr->slot[s] = v;
        return 1;
    }
    if (n->kind == TN_ASSIGN) {
        s = slot_of(f, n->name);
        if (s < 0 || !ev_expr(f, fr, n->a, &v, depth + 1)) return 0;
        fr->slot[s] = v;
        return 1;
    }
    if (n->kind == TN_RET) {
        if (!ev_expr(f, fr, n->a, &v, depth + 1)) return 0;
        fr->ret = v;
        fr->did = 1;
        return 1;
    }
    if (n->kind == TN_IF) {
        if (!ev_expr(f, fr, n->a, &v, depth + 1)) return 0;
        if (v) return ev_stmt(f, fr, n->b, depth + 1);
        if (n->c >= 0) return ev_stmt(f, fr, n->c, depth + 1);
        return 1;
    }
    if (n->kind == TN_WHILE) {
        u32 g = 0;
        for (;;) {
            if (++g > 4096) return 0;
            if (!ev_expr(f, fr, n->a, &v, depth + 1)) return 0;
            if (!v) return 1;
            if (!ev_stmt(f, fr, n->b, depth + 1)) return 0;
            if (fr->did) return 1;
        }
    }
    return 0;
}

int gv3_gnut_ts_eval(const char *src, const gnut_i64 *args, gnut_u32 nargs, gnut_i64 *out)
{
    char report[128];
    Frame fr;
    u32 i;
    int rc = gv3_gnut_ts_typecheck(src, report, sizeof report);
    if (rc != GV3_GNUT_TS_OK) return rc;
    if (!out || s_mod.nfn != 1 || s_mod.fn[0].nparam != nargs) return GV3_GNUT_TS_ARGS;
    if (s_mod.fn[0].nparam && s_mod.fn[0].pty[0] == TY_ARR) return GV3_GNUT_TS_ARGS;
    rz(&fr, sizeof fr);
    fr.arr_slot = -1;
    for (i = 0; i < nargs; i++) fr.slot[i] = args ? args[i] : 0;
    if (!ev_stmt(&s_mod.fn[0], &fr, s_mod.fn[0].body, 0) || !fr.did) return GV3_GNUT_TS_EVAL;
    *out = fr.ret;
    return GV3_GNUT_TS_OK;
}

int gv3_gnut_ts_eval_arr(const char *src, const gnut_i64 *vals, gnut_u32 n,
                         const gnut_i64 *extra, gnut_u32 nextra, gnut_i64 *out)
{
    char report[128];
    Frame fr;
    u32 i;
    int rc = gv3_gnut_ts_typecheck(src, report, sizeof report);
    if (rc != GV3_GNUT_TS_OK) return rc;
    if (!out || s_mod.nfn != 1 || !s_mod.fn[0].nparam || s_mod.fn[0].pty[0] != TY_ARR)
        return GV3_GNUT_TS_ARGS;
    if (s_mod.fn[0].nparam != nextra + 1) return GV3_GNUT_TS_ARGS;
    rz(&fr, sizeof fr);
    fr.arr = vals;
    fr.narr = n;
    fr.arr_slot = 0;
    for (i = 0; i < nextra; i++) fr.slot[i + 1] = extra ? extra[i] : 0;
    if (!ev_stmt(&s_mod.fn[0], &fr, s_mod.fn[0].body, 0) || !fr.did) return GV3_GNUT_TS_EVAL;
    *out = fr.ret;
    return GV3_GNUT_TS_OK;
}

const char *gv3_gnut_ts_subset(void)
{
    return "ts-gnut:number,boolean,number[],if,while,typecheck,js-lower";
}
