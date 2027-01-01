/* Native Rust ownership, borrow, and lifetime checker. Kernel32 only. */
#include "gv3_gnut_rust.h"

typedef gnut_u64 u64;
typedef gnut_i64 i64;
typedef gnut_u32 u32;
typedef gnut_u8 u8;
typedef gnut_i32 i32;

enum {
    RK_EOF = 0, RK_ID, RK_NUM, RK_LIFE,
    RK_LP, RK_RP, RK_LB, RK_RB, RK_LS, RK_RS,
    RK_COMMA, RK_SEMI, RK_COLON, RK_ARROW, RK_DOT, RK_AMP, RK_STAR,
    RK_ASSIGN, RK_PLUS, RK_MINUS, RK_SLASH, RK_PCT, RK_BANG,
    RK_EQ, RK_NE, RK_LT, RK_LE, RK_GT, RK_GE, RK_AND, RK_OR,
    RK_FN, RK_LET, RK_MUT, RK_IF, RK_ELSE, RK_WHILE, RK_RETURN,
    RK_I32, RK_I64, RK_U32, RK_USIZE, RK_BOOL, RK_TRUE, RK_FALSE, RK_STRUCT,
    RK_BAD
};

enum {
    RN_NUM = 1, RN_BOOL, RN_VAR, RN_UN, RN_BIN, RN_CMP, RN_LOGIC,
    RN_CALL, RN_INDEX, RN_LEN, RN_FIELD, RN_REF, RN_DEREF, RN_STRUCT,
    RN_RET, RN_LET, RN_ASSIGN, RN_IF, RN_WHILE, RN_SEQ, RN_EXPR, RN_SFLD
};

enum {
    RO_ADD = 1, RO_SUB, RO_MUL, RO_DIV, RO_MOD,
    RO_EQ, RO_NE, RO_LT, RO_LE, RO_GT, RO_GE,
    RO_AND, RO_OR, RO_NOT, RO_NEG
};

enum {
    TY_NONE = 0, TY_INT, TY_BOOL, TY_REC, TY_REF, TY_SLICE
};

enum {
    INT_I32 = 1, INT_I64, INT_U32, INT_USIZE
};

enum {
    OR_NONE = 0, OR_LOCAL, OR_PARAM, OR_TEMP
};

enum {
    TOK_MAX = 2048, NODE_MAX = 256, DEPTH = 32,
    FN_MAX = 8, PARAM_MAX = 4, LOCAL_MAX = 12,
    STRUCT_MAX = 4, FIELD_MAX = 4, BIND_MAX = 16,
    LOAN_MAX = 32, LIFE_MAX = 4, SLICE_MAX = 64,
    STEP_MAX = 100000
};

typedef struct { u32 kind; gnut_i64 num; char text[GV3_GNUT_RS_NAME]; } Tok;
typedef struct {
    u32 kind;
    u32 intk;
    u32 rec;
    u32 mutb;
    u32 elem;
    char life[GV3_GNUT_RS_NAME];
} Ty;
typedef struct {
    u32 kind, op;
    gnut_i64 num;
    int a, b, c;
    char name[GV3_GNUT_RS_NAME];
    Ty ty;
} Node;
typedef struct {
    char name[GV3_GNUT_RS_NAME];
    Ty ty;
} Field;
typedef struct {
    char name[GV3_GNUT_RS_NAME];
    Field f[FIELD_MAX];
    u32 nf;
} Rec;
typedef struct {
    char name[GV3_GNUT_RS_NAME];
    char life[LIFE_MAX][GV3_GNUT_RS_NAME];
    u32 nlife, nparam, nlocal, count;
    char pname[PARAM_MAX][GV3_GNUT_RS_NAME];
    Ty pty[PARAM_MAX];
    u32 pmut[PARAM_MAX];
    char lname[LOCAL_MAX][GV3_GNUT_RS_NAME];
    Ty lty[LOCAL_MAX];
    u32 lmut[LOCAL_MAX];
    Node node[NODE_MAX];
    int body;
    Ty rty;
} Fn;
typedef struct {
    Rec rec[STRUCT_MAX];
    u32 nrec;
    Fn fn[FN_MAX];
    u32 nfn;
} Mod;

typedef struct {
    char name[GV3_GNUT_RS_NAME];
    Ty ty;
    u32 mutb, moved, init, last, is_param;
    int points; /* bind index this ref currently names, or -1 */
    u32 origin; /* OR_* */
    char olife[GV3_GNUT_RS_NAME];
    gnut_i64 val;
    gnut_i64 fld[FIELD_MAX];
    int pref;
} Bind;

typedef struct {
    int place;
    u32 mutb;
    int holder;
    u32 live;
} Loan;

typedef struct {
    Fn *fn;
    Bind b[BIND_MAX];
    u32 nb;
    Loan loan[LOAN_MAX];
    u32 nloan;
    u32 tick;
    const gnut_i64 *slice;
    u32 nslice;
    int slice_bind;
    u32 steps;
    gnut_i64 ret;
    int did_ret;
} Cx;

static Tok s_tok[TOK_MAX];
static u32 s_ntok, s_ti;
static int s_err;
static Mod s_mod;
static int s_have;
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
static int id0(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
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

static int is_int(const Ty *t) { return t && t->kind == TY_INT; }
static int is_copy(const Ty *t)
{
    if (!t) return 0;
    if (t->kind == TY_INT || t->kind == TY_BOOL) return 1;
    if (t->kind == TY_REF && !t->mutb) return 1;
    if (t->kind == TY_SLICE && !t->mutb) return 1;
    return 0;
}
static int ty_eq(const Ty *a, const Ty *b)
{
    if (!a || !b) return 0;
    if (a->kind != b->kind) return 0;
    if (a->kind == TY_INT) return a->intk == b->intk;
    if (a->kind == TY_BOOL) return 1;
    if (a->kind == TY_REC) return a->rec == b->rec;
    if (a->kind == TY_SLICE) return a->elem == b->elem && a->mutb == b->mutb;
    if (a->kind == TY_REF) return a->mutb == b->mutb && a->intk == b->intk && a->rec == b->rec;
    return 0;
}
static void ty_int(Ty *t, u32 k) { rz(t, sizeof *t); t->kind = TY_INT; t->intk = k; }
static void ty_bool(Ty *t) { rz(t, sizeof *t); t->kind = TY_BOOL; }

static int rkw(const char *s, u32 *kind)
{
    if (zeq(s, "fn")) { *kind = RK_FN; return 1; }
    if (zeq(s, "let")) { *kind = RK_LET; return 1; }
    if (zeq(s, "mut")) { *kind = RK_MUT; return 1; }
    if (zeq(s, "if")) { *kind = RK_IF; return 1; }
    if (zeq(s, "else")) { *kind = RK_ELSE; return 1; }
    if (zeq(s, "while")) { *kind = RK_WHILE; return 1; }
    if (zeq(s, "return")) { *kind = RK_RETURN; return 1; }
    if (zeq(s, "i32")) { *kind = RK_I32; return 1; }
    if (zeq(s, "i64")) { *kind = RK_I64; return 1; }
    if (zeq(s, "u32")) { *kind = RK_U32; return 1; }
    if (zeq(s, "usize")) { *kind = RK_USIZE; return 1; }
    if (zeq(s, "bool")) { *kind = RK_BOOL; return 1; }
    if (zeq(s, "true")) { *kind = RK_TRUE; return 1; }
    if (zeq(s, "false")) { *kind = RK_FALSE; return 1; }
    if (zeq(s, "struct")) { *kind = RK_STRUCT; return 1; }
    return 0;
}

static int unsup_word(const char *s)
{
    static const char *const w[] = {
        "enum","impl","trait","match","loop","break","continue",
        "unsafe","async","await","move","ref","box","crate","mod","use","pub",
        "self","Self","super","where","type","const","static","extern","dyn",
        "char","str","String","Vec","Box","Option","Result","Some","None",
        "Ok","Err","i8","i16","i128","u8","u16","u64","u128","isize","f32","f64",
        "macro_rules","union","try","yield","as","for","in",
        0
    };
    u32 i;
    if (!s) return 0;
    for (i = 0; w[i]; i++) if (zeq(s, w[i])) return 1;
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
    if (!src) { fail(GV3_GNUT_RS_ARGS, "args"); return 0; }
    if (zlen(src) >= GV3_GNUT_RS_SRC_MAX) { fail(GV3_GNUT_RS_CAPACITY, "capacity"); return 0; }
    while (*s) {
        Tok *t;
        if (s_ntok + 1 >= TOK_MAX) { fail(GV3_GNUT_RS_CAPACITY, "capacity"); return 0; }
        if (space(*s)) { s++; continue; }
        if (s[0] == '/' && s[1] == '/') { s += 2; while (*s && *s != '\n') s++; continue; }
        if (s[0] == '/' && s[1] == '*') {
            s += 2;
            while (*s && !(s[0] == '*' && s[1] == '/')) s++;
            if (!*s) { fail(GV3_GNUT_RS_PARSE, "comment"); return 0; }
            s += 2;
            continue;
        }
        t = &s_tok[s_ntok];
        rz(t, sizeof *t);
        if (*s == '\'') {
            u32 n = 0;
            s++;
            if (!id0(*s)) { fail(GV3_GNUT_RS_UNSUPPORTED, "char-literal"); return 0; }
            while (idc(*s) && n + 1 < GV3_GNUT_RS_NAME) { t->text[n++] = *s++; }
            t->text[n] = 0;
            if (*s == '\'') { fail(GV3_GNUT_RS_UNSUPPORTED, "char-literal"); return 0; }
            t->kind = RK_LIFE;
            s_ntok++;
            continue;
        }
        if (id0(*s)) {
            u32 n = 0, k = 0;
            while (idc(*s) && n + 1 < GV3_GNUT_RS_NAME) { t->text[n++] = *s++; }
            t->text[n] = 0;
            if (idc(*s)) { fail(GV3_GNUT_RS_CAPACITY, "ident"); return 0; }
            if (unsup_word(t->text)) { fail(GV3_GNUT_RS_UNSUPPORTED, t->text); return 0; }
            if (rkw(t->text, &k)) t->kind = k;
            else t->kind = RK_ID;
            s_ntok++;
            continue;
        }
        if (digit(*s)) {
            gnut_u64 v = 0;
            while (digit(*s) || *s == '_') {
                if (*s == '_') { s++; continue; }
                if (v > 922337203685477580ull) { fail(GV3_GNUT_RS_PARSE, "int"); return 0; }
                v = v * 10 + (gnut_u64)(*s - '0');
                s++;
            }
            if (*s == 'i' || *s == 'u' || *s == 'f' || *s == '.') {
                fail(GV3_GNUT_RS_UNSUPPORTED, "literal-suffix");
                return 0;
            }
            t->kind = RK_NUM;
            t->num = (gnut_i64)v;
            s_ntok++;
            continue;
        }
        if (s[0] == '-' && s[1] == '>') { t->kind = RK_ARROW; s += 2; s_ntok++; continue; }
        if (s[0] == '=' && s[1] == '=') { t->kind = RK_EQ; s += 2; s_ntok++; continue; }
        if (s[0] == '!' && s[1] == '=') { t->kind = RK_NE; s += 2; s_ntok++; continue; }
        if (s[0] == '<' && s[1] == '=') { t->kind = RK_LE; s += 2; s_ntok++; continue; }
        if (s[0] == '>' && s[1] == '=') { t->kind = RK_GE; s += 2; s_ntok++; continue; }
        if (s[0] == '&' && s[1] == '&') { t->kind = RK_AND; s += 2; s_ntok++; continue; }
        if (s[0] == '|' && s[1] == '|') { t->kind = RK_OR; s += 2; s_ntok++; continue; }
        if (s[0] == ':' && s[1] == ':') { fail(GV3_GNUT_RS_UNSUPPORTED, "path"); return 0; }
        if (s[0] == '=' && s[1] == '>') { fail(GV3_GNUT_RS_UNSUPPORTED, "closure"); return 0; }
        if (*s == '"' || *s == '#' || *s == '|') { fail(GV3_GNUT_RS_UNSUPPORTED, "token"); return 0; }
        switch (*s) {
        case '(': t->kind = RK_LP; break;
        case ')': t->kind = RK_RP; break;
        case '{': t->kind = RK_LB; break;
        case '}': t->kind = RK_RB; break;
        case '[': t->kind = RK_LS; break;
        case ']': t->kind = RK_RS; break;
        case ',': t->kind = RK_COMMA; break;
        case ';': t->kind = RK_SEMI; break;
        case ':': t->kind = RK_COLON; break;
        case '.': t->kind = RK_DOT; break;
        case '&': t->kind = RK_AMP; break;
        case '*': t->kind = RK_STAR; break;
        case '=': t->kind = RK_ASSIGN; break;
        case '+': t->kind = RK_PLUS; break;
        case '-': t->kind = RK_MINUS; break;
        case '/': t->kind = RK_SLASH; break;
        case '%': t->kind = RK_PCT; break;
        case '!': t->kind = RK_BANG; break;
        case '<': t->kind = RK_LT; break;
        case '>': t->kind = RK_GT; break;
        default: fail(GV3_GNUT_RS_UNSUPPORTED, "token"); return 0;
        }
        s++;
        s_ntok++;
    }
    if (s_ntok + 1 >= TOK_MAX) { fail(GV3_GNUT_RS_CAPACITY, "capacity"); return 0; }
    s_tok[s_ntok].kind = RK_EOF;
    s_ntok++;
    return 1;
}

static Tok *peek(void) { return &s_tok[s_ti < s_ntok ? s_ti : (s_ntok ? s_ntok - 1 : 0)]; }
static Tok *take(void) { Tok *t = peek(); if (t->kind != RK_EOF) s_ti++; return t; }
static int accept(u32 k) { if (peek()->kind == k) { take(); return 1; } return 0; }
static int expect(u32 k) { if (accept(k)) return 1; fail(GV3_GNUT_RS_PARSE, "syntax"); return 0; }

static int find_rec(const char *name)
{
    u32 i;
    for (i = 0; i < s_mod.nrec; i++) if (zeq(s_mod.rec[i].name, name)) return (int)i;
    return -1;
}
static int find_fn(const char *name)
{
    u32 i;
    for (i = 0; i < s_mod.nfn; i++) if (zeq(s_mod.fn[i].name, name)) return (int)i;
    return -1;
}
static int find_life(const Fn *f, const char *name)
{
    u32 i;
    for (i = 0; i < f->nlife; i++) if (zeq(f->life[i], name)) return (int)i;
    return -1;
}
static int find_field(const Rec *r, const char *name)
{
    u32 i;
    for (i = 0; i < r->nf; i++) if (zeq(r->f[i].name, name)) return (int)i;
    return -1;
}

static int newn(Fn *f, u32 kind, u32 op, gnut_i64 num, int a, int b, const char *name)
{
    Node *n;
    if (f->count >= NODE_MAX) { fail(GV3_GNUT_RS_CAPACITY, "capacity"); return -1; }
    n = &f->node[f->count];
    rz(n, sizeof *n);
    n->kind = kind;
    n->op = op;
    n->num = num;
    n->a = a;
    n->b = b;
    n->c = -1;
    if (name) zcopy(n->name, GV3_GNUT_RS_NAME, name);
    return (int)f->count++;
}

static int parse_expr(Fn *f, u32 depth);
static int parse_block(Fn *f, u32 depth);
static int parse_stmt(Fn *f, u32 depth);

static int parse_ty(Fn *f, Ty *ty)
{
    rz(ty, sizeof *ty);
    if (accept(RK_AMP)) {
        if (peek()->kind == RK_LIFE) {
            zcopy(ty->life, GV3_GNUT_RS_NAME, peek()->text);
            take();
            if (f && find_life(f, ty->life) < 0 && f->nlife) {
                fail(GV3_GNUT_RS_LIFE, "unknown-lifetime");
                return 0;
            }
        }
        if (accept(RK_MUT)) ty->mutb = 1;
        if (accept(RK_LS)) {
            u32 k = peek()->kind;
            if (k != RK_I32 && k != RK_I64 && k != RK_U32 && k != RK_USIZE) {
                fail(GV3_GNUT_RS_UNSUPPORTED, "slice-elem");
                return 0;
            }
            take();
            if (!expect(RK_RS)) return 0;
            ty->kind = TY_SLICE;
            ty->elem = (k == RK_I32) ? INT_I32 : (k == RK_I64) ? INT_I64 : (k == RK_U32) ? INT_U32 : INT_USIZE;
            return 1;
        }
        {
            Ty inner;
            if (!parse_ty(f, &inner)) return 0;
            if (inner.kind != TY_INT && inner.kind != TY_BOOL && inner.kind != TY_REC) {
                fail(GV3_GNUT_RS_UNSUPPORTED, "nested-ref");
                return 0;
            }
            ty->kind = TY_REF;
            ty->intk = inner.intk;
            ty->rec = inner.rec;
            if (inner.kind == TY_BOOL) ty->intk = 0;
            if (inner.kind == TY_REC) ty->intk = 0;
            ty->elem = inner.kind; /* pointee kind */
            return 1;
        }
    }
    if (peek()->kind == RK_I32) { take(); ty_int(ty, INT_I32); return 1; }
    if (peek()->kind == RK_I64) { take(); ty_int(ty, INT_I64); return 1; }
    if (peek()->kind == RK_U32) { take(); ty_int(ty, INT_U32); return 1; }
    if (peek()->kind == RK_USIZE) { take(); ty_int(ty, INT_USIZE); return 1; }
    if (peek()->kind == RK_BOOL) { take(); ty_bool(ty); return 1; }
    if (peek()->kind == RK_ID) {
        int ri = find_rec(peek()->text);
        if (ri < 0) { fail(GV3_GNUT_RS_UNSUPPORTED, peek()->text); return 0; }
        ty->kind = TY_REC;
        ty->rec = (u32)ri;
        take();
        return 1;
    }
    fail(GV3_GNUT_RS_UNSUPPORTED, "type");
    return 0;
}

static int parse_primary(Fn *f, u32 depth)
{
    Tok *t;
    int id;
    if (depth > DEPTH) { fail(GV3_GNUT_RS_CAPACITY, "depth"); return -1; }
    t = peek();
    if (t->kind == RK_NUM) { take(); return newn(f, RN_NUM, 0, t->num, -1, -1, 0); }
    if (t->kind == RK_TRUE) { take(); return newn(f, RN_BOOL, 0, 1, -1, -1, 0); }
    if (t->kind == RK_FALSE) { take(); return newn(f, RN_BOOL, 0, 0, -1, -1, 0); }
    if (t->kind == RK_LP) {
        int e;
        take();
        e = parse_expr(f, depth + 1);
        if (e < 0 || !expect(RK_RP)) return -1;
        return e;
    }
    if (t->kind == RK_ID) {
        char name[GV3_GNUT_RS_NAME];
        zcopy(name, GV3_GNUT_RS_NAME, t->text);
        take();
        if (peek()->kind == RK_LB && find_rec(name) >= 0) {
            int fields = -1, last = -1;
            int ri = find_rec(name);
            take();
            if (ri < 0) { fail(GV3_GNUT_RS_PARSE, "struct"); return -1; }
            while (peek()->kind != RK_RB && peek()->kind != RK_EOF) {
                int v, fld;
                if (peek()->kind != RK_ID) { fail(GV3_GNUT_RS_PARSE, "field"); return -1; }
                fld = newn(f, RN_SFLD, 0, 0, -1, -1, peek()->text);
                take();
                if (fld < 0 || !expect(RK_COLON)) return -1;
                v = parse_expr(f, depth + 1);
                if (v < 0) return -1;
                f->node[fld].a = v;
                if (last < 0) fields = fld;
                else f->node[last].c = fld;
                last = fld;
                if (!accept(RK_COMMA)) break;
            }
            if (!expect(RK_RB)) return -1;
            id = newn(f, RN_STRUCT, 0, ri, fields, -1, name);
            return id;
        }
        if (accept(RK_LP)) {
            int args = -1, last = -1, narg = 0;
            if (peek()->kind != RK_RP) {
                for (;;) {
                    int e = parse_expr(f, depth + 1);
                    if (e < 0) return -1;
                    if (args < 0) args = e;
                    else f->node[last].c = e;
                    last = e;
                    narg++;
                    if (narg > PARAM_MAX) { fail(GV3_GNUT_RS_CAPACITY, "args"); return -1; }
                    if (!accept(RK_COMMA)) break;
                }
            }
            if (!expect(RK_RP)) return -1;
            return newn(f, RN_CALL, 0, narg, args, -1, name);
        }
        id = newn(f, RN_VAR, 0, 0, -1, -1, name);
        for (;;) {
            if (accept(RK_LS)) {
                int ix = parse_expr(f, depth + 1);
                if (ix < 0 || !expect(RK_RS) || id < 0) return -1;
                id = newn(f, RN_INDEX, 0, 0, id, ix, 0);
                continue;
            }
            if (accept(RK_DOT)) {
                if (peek()->kind != RK_ID) { fail(GV3_GNUT_RS_PARSE, "field"); return -1; }
                if (zeq(peek()->text, "len")) {
                    take();
                    if (!expect(RK_LP) || !expect(RK_RP) || id < 0) return -1;
                    id = newn(f, RN_LEN, 0, 0, id, -1, 0);
                    continue;
                }
                {
                    char fnm[GV3_GNUT_RS_NAME];
                    zcopy(fnm, GV3_GNUT_RS_NAME, peek()->text);
                    take();
                    if (id < 0) return -1;
                    id = newn(f, RN_FIELD, 0, 0, id, -1, fnm);
                    continue;
                }
            }
            break;
        }
        return id;
    }
    fail(GV3_GNUT_RS_PARSE, "expr");
    return -1;
}

static int parse_unary(Fn *f, u32 depth)
{
    if (accept(RK_BANG)) {
        int a = parse_unary(f, depth + 1);
        if (a < 0) return -1;
        return newn(f, RN_UN, RO_NOT, 0, a, -1, 0);
    }
    if (accept(RK_MINUS)) {
        int a = parse_unary(f, depth + 1);
        if (a < 0) return -1;
        return newn(f, RN_UN, RO_NEG, 0, a, -1, 0);
    }
    if (accept(RK_STAR)) {
        int a = parse_unary(f, depth + 1);
        if (a < 0) return -1;
        return newn(f, RN_DEREF, 0, 0, a, -1, 0);
    }
    if (accept(RK_AMP)) {
        u32 mutb = 0;
        int a;
        if (accept(RK_MUT)) mutb = 1;
        a = parse_unary(f, depth + 1);
        if (a < 0) return -1;
        return newn(f, RN_REF, mutb, 0, a, -1, 0);
    }
    return parse_primary(f, depth);
}

static int parse_mul(Fn *f, u32 depth)
{
    int a = parse_unary(f, depth);
    if (a < 0) return -1;
    for (;;) {
        u32 op = 0;
        int b;
        if (accept(RK_STAR)) op = RO_MUL;
        else if (accept(RK_SLASH)) op = RO_DIV;
        else if (accept(RK_PCT)) op = RO_MOD;
        else break;
        b = parse_unary(f, depth + 1);
        if (b < 0) return -1;
        a = newn(f, RN_BIN, op, 0, a, b, 0);
        if (a < 0) return -1;
    }
    return a;
}
static int parse_add(Fn *f, u32 depth)
{
    int a = parse_mul(f, depth);
    if (a < 0) return -1;
    for (;;) {
        u32 op = 0;
        int b;
        if (accept(RK_PLUS)) op = RO_ADD;
        else if (accept(RK_MINUS)) op = RO_SUB;
        else break;
        b = parse_mul(f, depth + 1);
        if (b < 0) return -1;
        a = newn(f, RN_BIN, op, 0, a, b, 0);
        if (a < 0) return -1;
    }
    return a;
}
static int parse_cmp(Fn *f, u32 depth)
{
    int a = parse_add(f, depth);
    u32 op = 0;
    int b;
    if (a < 0) return -1;
    if (accept(RK_EQ)) op = RO_EQ;
    else if (accept(RK_NE)) op = RO_NE;
    else if (accept(RK_LT)) op = RO_LT;
    else if (accept(RK_LE)) op = RO_LE;
    else if (accept(RK_GT)) op = RO_GT;
    else if (accept(RK_GE)) op = RO_GE;
    else return a;
    b = parse_add(f, depth + 1);
    if (b < 0) return -1;
    return newn(f, RN_CMP, op, 0, a, b, 0);
}
static int parse_and(Fn *f, u32 depth)
{
    int a = parse_cmp(f, depth);
    if (a < 0) return -1;
    while (accept(RK_AND)) {
        int b = parse_cmp(f, depth + 1);
        if (b < 0) return -1;
        a = newn(f, RN_LOGIC, RO_AND, 0, a, b, 0);
        if (a < 0) return -1;
    }
    return a;
}
static int parse_expr(Fn *f, u32 depth)
{
    int a = parse_and(f, depth);
    if (a < 0) return -1;
    while (accept(RK_OR)) {
        int b = parse_and(f, depth + 1);
        if (b < 0) return -1;
        a = newn(f, RN_LOGIC, RO_OR, 0, a, b, 0);
        if (a < 0) return -1;
    }
    return a;
}

static int parse_let(Fn *f, u32 depth)
{
    char name[GV3_GNUT_RS_NAME];
    u32 mutb = 0;
    Ty ty;
    int init = -1, id;
    rz(&ty, sizeof ty);
    if (!expect(RK_LET)) return -1;
    if (accept(RK_MUT)) mutb = 1;
    if (peek()->kind != RK_ID) { fail(GV3_GNUT_RS_PARSE, "let"); return -1; }
    zcopy(name, GV3_GNUT_RS_NAME, peek()->text);
    take();
    if (f->nlocal >= LOCAL_MAX) { fail(GV3_GNUT_RS_CAPACITY, "locals"); return -1; }
    if (accept(RK_COLON)) {
        if (!parse_ty(f, &ty)) return -1;
    }
    if (accept(RK_ASSIGN)) {
        init = parse_expr(f, depth + 1);
        if (init < 0) return -1;
    }
    if (!ty.kind && init < 0) { fail(GV3_GNUT_RS_TYPE, "let-type"); return -1; }
    if (!expect(RK_SEMI)) return -1;
    zcopy(f->lname[f->nlocal], GV3_GNUT_RS_NAME, name);
    f->lty[f->nlocal] = ty;
    f->lmut[f->nlocal] = mutb;
    f->nlocal++;
    id = newn(f, RN_LET, mutb, 0, init, -1, name);
    if (id >= 0) f->node[id].ty = ty;
    return id;
}

static int parse_block(Fn *f, u32 depth)
{
    int head = -1;
    if (depth > DEPTH) { fail(GV3_GNUT_RS_CAPACITY, "depth"); return -1; }
    if (!expect(RK_LB)) return -1;
    while (peek()->kind != RK_RB && peek()->kind != RK_EOF) {
        int st = parse_stmt(f, depth + 1);
        if (st < 0) return -1;
        if (head < 0) head = st;
        else {
            int seq = newn(f, RN_SEQ, 0, 0, head, -1, 0);
            if (seq < 0) return -1;
            f->node[seq].c = st;
            head = seq;
        }
        if (f->node[st].kind == RN_EXPR && peek()->kind != RK_RB) {
            fail(GV3_GNUT_RS_PARSE, "expr-stmt");
            return -1;
        }
    }
    if (!expect(RK_RB)) return -1;
    if (head < 0) { fail(GV3_GNUT_RS_PARSE, "empty-block"); return -1; }
    return head;
}

static int is_place_kind(u32 k)
{
    return k == RN_VAR || k == RN_DEREF || k == RN_FIELD || k == RN_INDEX;
}

static int parse_stmt(Fn *f, u32 depth)
{
    u32 k = peek()->kind;
    if (k == RK_LET) return parse_let(f, depth);
    if (k == RK_RETURN) {
        int e = -1;
        take();
        if (peek()->kind != RK_SEMI) {
            e = parse_expr(f, depth + 1);
            if (e < 0) return -1;
        }
        if (!expect(RK_SEMI)) return -1;
        return newn(f, RN_RET, 0, 0, e, -1, 0);
    }
    if (k == RK_IF) {
        int cond, thenb, elseb = -1, id;
        take();
        cond = parse_expr(f, depth + 1);
        if (cond < 0) return -1;
        thenb = parse_block(f, depth + 1);
        if (thenb < 0) return -1;
        if (accept(RK_ELSE)) {
            if (peek()->kind == RK_IF) elseb = parse_stmt(f, depth + 1);
            else elseb = parse_block(f, depth + 1);
            if (elseb < 0) return -1;
        }
        id = newn(f, RN_IF, 0, elseb, cond, thenb, 0);
        if (peek()->kind == RK_SEMI) take();
        return id;
    }
    if (k == RK_WHILE) {
        int cond, body;
        take();
        cond = parse_expr(f, depth + 1);
        if (cond < 0) return -1;
        body = parse_block(f, depth + 1);
        if (body < 0) return -1;
        return newn(f, RN_WHILE, 0, 0, cond, body, 0);
    }
    {
        int e = parse_expr(f, depth + 1);
        if (e < 0) return -1;
        if (accept(RK_ASSIGN)) {
            int rhs;
            if (!is_place_kind(f->node[e].kind)) { fail(GV3_GNUT_RS_PARSE, "place"); return -1; }
            rhs = parse_expr(f, depth + 1);
            if (rhs < 0 || !expect(RK_SEMI)) return -1;
            return newn(f, RN_ASSIGN, 0, 0, e, rhs, 0);
        }
        if (accept(RK_SEMI)) return newn(f, RN_EXPR, 0, 0, e, -1, 0);
        return newn(f, RN_EXPR, 0, 1, e, -1, 0);
    }
}

static int parse_struct(void)
{
    Rec *r;
    if (s_mod.nrec >= STRUCT_MAX) { fail(GV3_GNUT_RS_CAPACITY, "structs"); return 0; }
    if (!expect(RK_STRUCT)) return 0;
    if (peek()->kind != RK_ID) { fail(GV3_GNUT_RS_PARSE, "struct"); return 0; }
    r = &s_mod.rec[s_mod.nrec];
    rz(r, sizeof *r);
    zcopy(r->name, GV3_GNUT_RS_NAME, peek()->text);
    take();
    if (!expect(RK_LB)) return 0;
    while (peek()->kind != RK_RB && peek()->kind != RK_EOF) {
        if (r->nf >= FIELD_MAX) { fail(GV3_GNUT_RS_CAPACITY, "fields"); return 0; }
        if (peek()->kind != RK_ID) { fail(GV3_GNUT_RS_PARSE, "field"); return 0; }
        zcopy(r->f[r->nf].name, GV3_GNUT_RS_NAME, peek()->text);
        take();
        if (!expect(RK_COLON)) return 0;
        if (!parse_ty(0, &r->f[r->nf].ty)) return 0;
        if (r->f[r->nf].ty.kind != TY_INT && r->f[r->nf].ty.kind != TY_BOOL) {
            fail(GV3_GNUT_RS_UNSUPPORTED, "field-type");
            return 0;
        }
        r->nf++;
        if (!accept(RK_COMMA)) break;
    }
    if (!expect(RK_RB)) return 0;
    if (!r->nf) { fail(GV3_GNUT_RS_PARSE, "empty-struct"); return 0; }
    s_mod.nrec++;
    return 1;
}

static int parse_fn(Fn *f)
{
    rz(f, sizeof *f);
    f->body = -1;
    if (!expect(RK_FN)) return 0;
    if (peek()->kind != RK_ID) { fail(GV3_GNUT_RS_PARSE, "fn"); return 0; }
    zcopy(f->name, GV3_GNUT_RS_NAME, peek()->text);
    take();
    if (accept(RK_LT)) {
        for (;;) {
            if (peek()->kind != RK_LIFE) { fail(GV3_GNUT_RS_PARSE, "lifetime"); return 0; }
            if (f->nlife >= LIFE_MAX) { fail(GV3_GNUT_RS_CAPACITY, "lifetimes"); return 0; }
            zcopy(f->life[f->nlife], GV3_GNUT_RS_NAME, peek()->text);
            f->nlife++;
            take();
            if (!accept(RK_COMMA)) break;
        }
        if (!expect(RK_GT)) return 0;
    }
    if (!expect(RK_LP)) return 0;
    if (peek()->kind != RK_RP) {
        for (;;) {
            if (f->nparam >= PARAM_MAX) { fail(GV3_GNUT_RS_CAPACITY, "params"); return 0; }
            if (accept(RK_MUT)) f->pmut[f->nparam] = 1;
            if (peek()->kind != RK_ID) { fail(GV3_GNUT_RS_PARSE, "param"); return 0; }
            zcopy(f->pname[f->nparam], GV3_GNUT_RS_NAME, peek()->text);
            take();
            if (!expect(RK_COLON)) return 0;
            if (!parse_ty(f, &f->pty[f->nparam])) return 0;
            f->nparam++;
            if (!accept(RK_COMMA)) break;
        }
    }
    if (!expect(RK_RP)) return 0;
    if (accept(RK_ARROW)) {
        if (!parse_ty(f, &f->rty)) return 0;
    } else {
        rz(&f->rty, sizeof f->rty);
        f->rty.kind = TY_NONE;
    }
    f->body = parse_block(f, 0);
    return f->body >= 0;
}

static int parse_mod(const char *src)
{
    s_have = 0;
    rz(&s_mod, sizeof s_mod);
    if (!lex(src)) return 0;
    while (peek()->kind == RK_STRUCT) {
        if (!parse_struct()) return 0;
    }
    while (peek()->kind != RK_EOF) {
        if (s_mod.nfn >= FN_MAX) { fail(GV3_GNUT_RS_CAPACITY, "fns"); return 0; }
        if (peek()->kind != RK_FN) { fail(GV3_GNUT_RS_UNSUPPORTED, "item"); return 0; }
        if (!parse_fn(&s_mod.fn[s_mod.nfn])) return 0;
        if (find_fn(s_mod.fn[s_mod.nfn].name) >= 0 &&
            find_fn(s_mod.fn[s_mod.nfn].name) != (int)s_mod.nfn) {
            fail(GV3_GNUT_RS_OWN, "duplicate-fn");
            return 0;
        }
        s_mod.nfn++;
    }
    if (!s_mod.nfn) { fail(GV3_GNUT_RS_PARSE, "empty"); return 0; }
    s_have = 1;
    return 1;
}

/* ---- checking ---- */

static int node_ok(const Fn *f, int id) { return f && id >= 0 && (u32)id < f->count; }

static int find_bind(Cx *cx, const char *name)
{
    u32 i;
    if (!cx || !name) return -1;
    for (i = cx->nb; i; i--) if (zeq(cx->b[i - 1].name, name)) return (int)(i - 1);
    return -1;
}

static int mentions(Fn *f, int id, const char *name)
{
    Node *n;
    int ch;
    if (!node_ok(f, id) || !name) return 0;
    n = &f->node[id];
    if (n->kind == RN_VAR && zeq(n->name, name)) return 1;
    if (n->kind == RN_LET) return n->a >= 0 ? mentions(f, n->a, name) : 0;
    if (n->a >= 0 && mentions(f, n->a, name)) return 1;
    if (n->b >= 0 && mentions(f, n->b, name)) return 1;
    if (n->c >= 0 && mentions(f, n->c, name)) return 1;
    if (n->kind == RN_IF && n->num >= 0 && mentions(f, (int)n->num, name)) return 1;
    if (n->kind == RN_CALL) {
        ch = n->a;
        while (node_ok(f, ch)) {
            if (mentions(f, ch, name)) return 1;
            ch = f->node[ch].c;
        }
    }
    if (n->kind == RN_STRUCT) {
        ch = n->a;
        while (node_ok(f, ch)) {
            if (f->node[ch].a >= 0 && mentions(f, f->node[ch].a, name)) return 1;
            ch = f->node[ch].c;
        }
    }
    return 0;
}

static void expire_dead(Cx *cx, Fn *f, int cur, int rest)
{
    u32 i;
    for (i = 0; i < cx->nloan; i++) {
        const char *hn;
        if (!cx->loan[i].live || cx->loan[i].holder < 0) continue;
        hn = cx->b[cx->loan[i].holder].name;
        if (!mentions(f, cur, hn) && (rest < 0 || !mentions(f, rest, hn)))
            cx->loan[i].live = 0;
    }
}

static int live_loans(Cx *cx, int place, int want_mut, int any)
{
    u32 i;
    for (i = 0; i < cx->nloan; i++) {
        if (!cx->loan[i].live) continue;
        if (cx->loan[i].place != place) continue;
        if (any) return 1;
        if (want_mut) return 1;
        if (cx->loan[i].mutb) return 1;
    }
    return 0;
}

static int add_loan(Cx *cx, int place, u32 mutb, int holder)
{
    if (place < 0) { fail(GV3_GNUT_RS_BORROW, "place"); return 0; }
    if (cx->b[place].moved) { fail(GV3_GNUT_RS_OWN, "borrow-moved"); return 0; }
    if (mutb) {
        if (!cx->b[place].mutb && !(cx->b[place].ty.kind == TY_REF && cx->b[place].ty.mutb)) {
            fail(GV3_GNUT_RS_BORROW, "mut-borrow-immut");
            return 0;
        }
        if (live_loans(cx, place, 1, 1)) { fail(GV3_GNUT_RS_BORROW, "exclusive"); return 0; }
    } else {
        if (live_loans(cx, place, 0, 0)) { fail(GV3_GNUT_RS_BORROW, "shared-mut-conflict"); return 0; }
    }
    if (cx->nloan >= LOAN_MAX) { fail(GV3_GNUT_RS_CAPACITY, "loans"); return 0; }
    cx->loan[cx->nloan].place = place;
    cx->loan[cx->nloan].mutb = mutb;
    cx->loan[cx->nloan].holder = holder;
    cx->loan[cx->nloan].live = 1;
    cx->nloan++;
    return 1;
}

static int resolve_place(Cx *cx, Fn *f, int id, int *place, int writing);

static int type_expr(Cx *cx, Fn *f, int id, Ty *out, u32 depth);
static int check_stmt(Cx *cx, Fn *f, int id, int rest, u32 depth);
static int mentions(Fn *f, int id, const char *name);

static int coerce_int(const Ty *have, const Ty *want)
{
    if (!want || !want->kind) return 1;
    if (!have || !have->kind) return is_int(want);
    return ty_eq(have, want);
}

static int type_expr(Cx *cx, Fn *f, int id, Ty *out, u32 depth)
{
    Node *n;
    Ty ta, tb;
    if (!node_ok(f, id) || depth > DEPTH) { fail(GV3_GNUT_RS_PARSE, "node"); return 0; }
    n = &f->node[id];
    rz(&ta, sizeof ta);
    rz(&tb, sizeof tb);
    if (n->kind == RN_NUM) { ty_int(&n->ty, INT_I64); if (out) *out = n->ty; return 1; }
    if (n->kind == RN_BOOL) { ty_bool(&n->ty); if (out) *out = n->ty; return 1; }
    if (n->kind == RN_VAR) {
        int bi = find_bind(cx, n->name);
        if (bi < 0) { fail(GV3_GNUT_RS_OWN, "unknown-name"); return 0; }
        if (cx->b[bi].moved) { fail(GV3_GNUT_RS_OWN, "use-after-move"); return 0; }
        if (!cx->b[bi].init) { fail(GV3_GNUT_RS_OWN, "uninit"); return 0; }
        n->ty = cx->b[bi].ty;
        if (out) *out = n->ty;
        return 1;
    }
    if (n->kind == RN_UN) {
        if (!type_expr(cx, f, n->a, &ta, depth + 1)) return 0;
        if (n->op == RO_NOT) {
            if (ta.kind != TY_BOOL && ta.kind != TY_INT) { fail(GV3_GNUT_RS_TYPE, "not"); return 0; }
            ty_bool(&n->ty);
        } else {
            if (!is_int(&ta) && ta.kind) { fail(GV3_GNUT_RS_TYPE, "neg"); return 0; }
            n->ty = ta.kind ? ta : (ty_int(&n->ty, INT_I64), n->ty);
        }
        if (out) *out = n->ty;
        return 1;
    }
    if (n->kind == RN_BIN || n->kind == RN_CMP || n->kind == RN_LOGIC) {
        if (!type_expr(cx, f, n->a, &ta, depth + 1) || !type_expr(cx, f, n->b, &tb, depth + 1)) return 0;
        if (n->kind == RN_LOGIC) {
            if (ta.kind != TY_BOOL || tb.kind != TY_BOOL) { fail(GV3_GNUT_RS_TYPE, "logic"); return 0; }
            ty_bool(&n->ty);
        } else if (n->kind == RN_CMP) {
            if (!is_int(&ta) && ta.kind) { fail(GV3_GNUT_RS_TYPE, "cmp"); return 0; }
            if (!is_int(&tb) && tb.kind) { fail(GV3_GNUT_RS_TYPE, "cmp"); return 0; }
            ty_bool(&n->ty);
        } else {
            if (!is_int(&ta) && ta.kind) { fail(GV3_GNUT_RS_TYPE, "arith"); return 0; }
            if (!is_int(&tb) && tb.kind) { fail(GV3_GNUT_RS_TYPE, "arith"); return 0; }
            if (ta.kind && tb.kind && ta.intk != tb.intk) { fail(GV3_GNUT_RS_TYPE, "int-mismatch"); return 0; }
            n->ty = ta.kind ? ta : tb;
            if (!n->ty.kind) ty_int(&n->ty, INT_I64);
        }
        if (out) *out = n->ty;
        return 1;
    }
    if (n->kind == RN_DEREF) {
        if (!type_expr(cx, f, n->a, &ta, depth + 1)) return 0;
        if (ta.kind != TY_REF) { fail(GV3_GNUT_RS_TYPE, "deref"); return 0; }
        if (ta.elem == TY_REC) { n->ty.kind = TY_REC; n->ty.rec = ta.rec; }
        else if (ta.elem == TY_BOOL) ty_bool(&n->ty);
        else ty_int(&n->ty, ta.intk ? ta.intk : INT_I64);
        if (out) *out = n->ty;
        return 1;
    }
    if (n->kind == RN_REF) {
        int place = -1;
        if (!resolve_place(cx, f, n->a, &place, n->op ? 1 : 0)) return 0;
        if (!type_expr(cx, f, n->a, &ta, depth + 1)) return 0;
        n->ty.kind = TY_REF;
        n->ty.mutb = n->op;
        n->ty.elem = ta.kind;
        n->ty.intk = ta.intk;
        n->ty.rec = ta.rec;
        if (place >= 0) zcopy(n->ty.life, GV3_GNUT_RS_NAME, cx->b[place].olife);
        if (out) *out = n->ty;
        return 1;
    }
    if (n->kind == RN_FIELD) {
        int ri, fi;
        if (!type_expr(cx, f, n->a, &ta, depth + 1)) return 0;
        if (ta.kind == TY_REF && ta.elem == TY_REC) { ri = (int)ta.rec; }
        else if (ta.kind == TY_REC) ri = (int)ta.rec;
        else { fail(GV3_GNUT_RS_TYPE, "field"); return 0; }
        fi = find_field(&s_mod.rec[ri], n->name);
        if (fi < 0) { fail(GV3_GNUT_RS_TYPE, "no-field"); return 0; }
        n->ty = s_mod.rec[ri].f[fi].ty;
        if (out) *out = n->ty;
        return 1;
    }
    if (n->kind == RN_LEN) {
        if (!type_expr(cx, f, n->a, &ta, depth + 1) || ta.kind != TY_SLICE) {
            fail(GV3_GNUT_RS_TYPE, "len");
            return 0;
        }
        ty_int(&n->ty, INT_USIZE);
        if (out) *out = n->ty;
        return 1;
    }
    if (n->kind == RN_INDEX) {
        if (!type_expr(cx, f, n->a, &ta, depth + 1) || ta.kind != TY_SLICE) {
            fail(GV3_GNUT_RS_TYPE, "index");
            return 0;
        }
        if (!type_expr(cx, f, n->b, &tb, depth + 1)) return 0;
        ty_int(&n->ty, ta.elem);
        if (out) *out = n->ty;
        return 1;
    }
    if (n->kind == RN_STRUCT) {
        Rec *r;
        int ch = n->a;
        u32 seen = 0;
        if (n->num < 0 || (u32)n->num >= s_mod.nrec) { fail(GV3_GNUT_RS_PARSE, "struct"); return 0; }
        r = &s_mod.rec[n->num];
        while (node_ok(f, ch)) {
            int fi = find_field(r, f->node[ch].name);
            if (fi < 0) { fail(GV3_GNUT_RS_TYPE, "struct-field"); return 0; }
            if (!type_expr(cx, f, f->node[ch].a, &ta, depth + 1)) return 0;
            if (!coerce_int(&ta, &r->f[fi].ty) && ta.kind && !ty_eq(&ta, &r->f[fi].ty)) {
                fail(GV3_GNUT_RS_TYPE, "field-ty");
                return 0;
            }
            seen++;
            ch = f->node[ch].c;
        }
        if (seen != r->nf) { fail(GV3_GNUT_RS_TYPE, "struct-fields"); return 0; }
        n->ty.kind = TY_REC;
        n->ty.rec = (u32)n->num;
        if (out) *out = n->ty;
        return 1;
    }
    if (n->kind == RN_CALL) {
        int fi = find_fn(n->name);
        int arg = n->a;
        u32 np = 0;
        if (fi < 0) { fail(GV3_GNUT_RS_UNSUPPORTED, "unknown-call"); return 0; }
        while (node_ok(f, arg)) {
            if (np >= s_mod.fn[fi].nparam) { fail(GV3_GNUT_RS_TYPE, "arity"); return 0; }
            if (!type_expr(cx, f, arg, &ta, depth + 1)) return 0;
            if (ta.kind && !ty_eq(&ta, &s_mod.fn[fi].pty[np]) &&
                !(is_int(&ta) && is_int(&s_mod.fn[fi].pty[np]) && (!ta.intk || ta.intk == s_mod.fn[fi].pty[np].intk))) {
                /* allow untyped int literal into int param */
                if (!(is_int(&s_mod.fn[fi].pty[np]) && ta.kind == TY_INT)) {
                    fail(GV3_GNUT_RS_TYPE, "arg-ty");
                    return 0;
                }
            }
            np++;
            arg = f->node[arg].c;
        }
        if (np != s_mod.fn[fi].nparam) { fail(GV3_GNUT_RS_TYPE, "arity"); return 0; }
        n->ty = s_mod.fn[fi].rty;
        if (out) *out = n->ty;
        return 1;
    }
    fail(GV3_GNUT_RS_PARSE, "expr-kind");
    return 0;
}

static int resolve_place(Cx *cx, Fn *f, int id, int *place, int writing)
{
    Node *n;
    Ty t;
    if (!node_ok(f, id)) { fail(GV3_GNUT_RS_PARSE, "place"); return 0; }
    n = &f->node[id];
    if (n->kind == RN_VAR) {
        int bi = find_bind(cx, n->name);
        if (bi < 0) { fail(GV3_GNUT_RS_OWN, "unknown-place"); return 0; }
        if (cx->b[bi].moved) { fail(GV3_GNUT_RS_OWN, "use-after-move"); return 0; }
        if (writing) {
            if (!cx->b[bi].mutb && !(cx->b[bi].ty.kind == TY_REF && cx->b[bi].ty.mutb)) {
                fail(GV3_GNUT_RS_OWN, "assign-immut");
                return 0;
            }
            if (live_loans(cx, bi, 1, 1) && writing) {
                /* writing a local while it is borrowed */
                fail(GV3_GNUT_RS_BORROW, "write-borrowed");
                return 0;
            }
        } else {
            if (live_loans(cx, bi, 0, 0)) { fail(GV3_GNUT_RS_BORROW, "read-mut-borrowed"); return 0; }
        }
        if (place) *place = bi;
        return 1;
    }
    if (n->kind == RN_DEREF) {
        int bi;
        if (!type_expr(cx, f, n->a, &t, 0)) return 0;
        if (t.kind != TY_REF) { fail(GV3_GNUT_RS_TYPE, "deref-place"); return 0; }
        if (writing && !t.mutb) { fail(GV3_GNUT_RS_BORROW, "write-shared-ref"); return 0; }
        if (f->node[n->a].kind == RN_VAR) {
            bi = find_bind(cx, f->node[n->a].name);
            if (bi < 0) { fail(GV3_GNUT_RS_OWN, "ref"); return 0; }
            if (cx->b[bi].points < 0) { fail(GV3_GNUT_RS_BORROW, "dangling"); return 0; }
            if (place) *place = cx->b[bi].points;
            if (writing && cx->b[bi].points >= 0 && live_loans(cx, cx->b[bi].points, 1, 0) && !t.mutb) {
                fail(GV3_GNUT_RS_BORROW, "write-shared-ref");
                return 0;
            }
            return 1;
        }
        fail(GV3_GNUT_RS_UNSUPPORTED, "complex-deref");
        return 0;
    }
    if (n->kind == RN_FIELD || n->kind == RN_INDEX) {
        return resolve_place(cx, f, n->a, place, writing);
    }
    fail(GV3_GNUT_RS_PARSE, "place");
    return 0;
}

static int consume(Cx *cx, Fn *f, int id)
{
    Node *n;
    if (!node_ok(f, id)) return 1;
    n = &f->node[id];
    if (n->kind == RN_VAR) {
        int bi = find_bind(cx, n->name);
        if (bi < 0) return 0;
        if (!is_copy(&cx->b[bi].ty)) cx->b[bi].moved = 1;
        return 1;
    }
    return 1;
}

static int bind_let(Cx *cx, Fn *f, Node *n)
{
    Bind *b;
    Ty inferred;
    if (cx->nb >= BIND_MAX) { fail(GV3_GNUT_RS_CAPACITY, "binds"); return 0; }
    b = &cx->b[cx->nb];
    rz(b, sizeof *b);
    zcopy(b->name, GV3_GNUT_RS_NAME, n->name);
    b->mutb = n->op;
    b->points = -1;
    b->origin = OR_LOCAL;
    inferred = n->ty;
    if (n->a >= 0) {
        if (!type_expr(cx, f, n->a, &inferred, 0)) return 0;
        if (n->ty.kind && inferred.kind && !ty_eq(&inferred, &n->ty) &&
            !(is_int(&inferred) && is_int(&n->ty))) {
            fail(GV3_GNUT_RS_TYPE, "let-ty");
            return 0;
        }
        if (n->ty.kind) inferred = n->ty;
        else if (!inferred.kind) ty_int(&inferred, INT_I64);
        b->ty = inferred;
        b->init = 1;
        if (f->node[n->a].kind == RN_REF) {
            int place = -1;
            if (!resolve_place(cx, f, f->node[n->a].a, &place, f->node[n->a].op ? 1 : 0)) return 0;
            if (!add_loan(cx, place, f->node[n->a].op, (int)cx->nb)) return 0;
            b->points = place;
            b->origin = cx->b[place].is_param ? OR_PARAM : OR_LOCAL;
            zcopy(b->olife, GV3_GNUT_RS_NAME, cx->b[place].olife);
            if (cx->b[place].ty.kind == TY_REF || cx->b[place].ty.kind == TY_SLICE)
                zcopy(b->olife, GV3_GNUT_RS_NAME, cx->b[place].ty.life);
        } else if (f->node[n->a].kind == RN_VAR) {
            int src = find_bind(cx, f->node[n->a].name);
            if (src >= 0 && (cx->b[src].ty.kind == TY_REF || cx->b[src].ty.kind == TY_SLICE)) {
                b->points = cx->b[src].points;
                b->origin = cx->b[src].origin;
                zcopy(b->olife, GV3_GNUT_RS_NAME, cx->b[src].olife);
                if (!is_copy(&cx->b[src].ty)) {
                    /* moving a mut ref: transfer loans */
                    u32 i;
                    for (i = 0; i < cx->nloan; i++)
                        if (cx->loan[i].live && cx->loan[i].holder == src)
                            cx->loan[i].holder = (int)cx->nb;
                }
            }
            consume(cx, f, n->a);
        } else {
            consume(cx, f, n->a);
        }
    } else {
        b->ty = n->ty;
        b->init = 0;
    }
    /* update local type table */
    {
        u32 i;
        for (i = 0; i < f->nlocal; i++) if (zeq(f->lname[i], n->name) && !f->lty[i].kind) f->lty[i] = b->ty;
    }
    cx->nb++;
    return 1;
}

static int check_ret_ty(Cx *cx, Fn *f, int eid)
{
    Ty t;
    Node *n;
    if (eid < 0) {
        if (f->rty.kind && f->rty.kind != TY_NONE) { fail(GV3_GNUT_RS_TYPE, "missing-return"); return 0; }
        return 1;
    }
    if (!type_expr(cx, f, eid, &t, 0)) return 0;
    if (f->rty.kind && f->rty.kind != TY_NONE && t.kind && !ty_eq(&t, &f->rty) &&
        !(is_int(&t) && is_int(&f->rty))) {
        fail(GV3_GNUT_RS_TYPE, "return-ty");
        return 0;
    }
    if (f->rty.kind == TY_REF || f->rty.kind == TY_SLICE) {
        n = &f->node[eid];
        if (n->kind == RN_VAR) {
            int bi = find_bind(cx, n->name);
            if (bi < 0) return 0;
            if (cx->b[bi].origin == OR_LOCAL) { fail(GV3_GNUT_RS_LIFE, "return-local-ref"); return 0; }
            if (f->rty.life[0] && cx->b[bi].olife[0] && !zeq(f->rty.life, cx->b[bi].olife) &&
                !zeq(f->rty.life, cx->b[bi].ty.life)) {
                fail(GV3_GNUT_RS_LIFE, "lifetime-mismatch");
                return 0;
            }
        } else if (n->kind == RN_REF) {
            int place = -1;
            if (!resolve_place(cx, f, n->a, &place, 0)) return 0;
            if (place >= 0 && !cx->b[place].is_param) { fail(GV3_GNUT_RS_LIFE, "return-local-ref"); return 0; }
        } else {
            fail(GV3_GNUT_RS_LIFE, "return-ref");
            return 0;
        }
    }
    consume(cx, f, eid);
    return 1;
}

static int check_stmt(Cx *cx, Fn *f, int id, int rest, u32 depth)
{
    Node *n;
    Ty t;
    if (!node_ok(f, id) || depth > DEPTH) { fail(GV3_GNUT_RS_PARSE, "stmt"); return 0; }
    n = &f->node[id];
    if (n->kind != RN_SEQ) expire_dead(cx, f, id, rest);
    if (n->kind == RN_SEQ) {
        int nxt = n->c >= 0 ? n->c : rest;
        if (!check_stmt(cx, f, n->a, nxt, depth + 1)) return 0;
        if (n->c >= 0 && !check_stmt(cx, f, n->c, rest, depth + 1)) return 0;
        return 1;
    }
    if (n->kind == RN_LET) return bind_let(cx, f, n);
    if (n->kind == RN_ASSIGN) {
        int place = -1;
        if (!resolve_place(cx, f, n->a, &place, 1)) return 0;
        if (!type_expr(cx, f, n->b, &t, 0)) return 0;
        consume(cx, f, n->b);
        if (place >= 0) cx->b[place].init = 1;
        return 1;
    }
    if (n->kind == RN_RET) return check_ret_ty(cx, f, n->a);
    if (n->kind == RN_EXPR) {
        if (n->num) return check_ret_ty(cx, f, n->a);
        if (!type_expr(cx, f, n->a, &t, 0)) return 0;
        consume(cx, f, n->a);
        return 1;
    }
    if (n->kind == RN_IF) {
        if (!type_expr(cx, f, n->a, &t, 0)) return 0;
        if (t.kind && t.kind != TY_BOOL) { fail(GV3_GNUT_RS_TYPE, "if-cond"); return 0; }
        if (!check_stmt(cx, f, n->b, rest, depth + 1)) return 0;
        if (n->num >= 0 && !check_stmt(cx, f, (int)n->num, rest, depth + 1)) return 0;
        return 1;
    }
    if (n->kind == RN_WHILE) {
        if (!type_expr(cx, f, n->a, &t, 0)) return 0;
        if (t.kind && t.kind != TY_BOOL) { fail(GV3_GNUT_RS_TYPE, "while-cond"); return 0; }
        return check_stmt(cx, f, n->b, id, depth + 1);
    }
    fail(GV3_GNUT_RS_PARSE, "stmt-kind");
    return 0;
}

static int check_fn(Fn *f)
{
    Cx cx;
    u32 i, nref = 0;
    rz(&cx, sizeof cx);
    cx.fn = f;
    for (i = 0; i < f->nparam; i++) {
        Bind *b = &cx.b[cx.nb++];
        zcopy(b->name, GV3_GNUT_RS_NAME, f->pname[i]);
        b->ty = f->pty[i];
        b->mutb = f->pmut[i] || (f->pty[i].kind == TY_REF && f->pty[i].mutb) ||
                  (f->pty[i].kind == TY_SLICE && f->pty[i].mutb);
        b->init = 1;
        b->is_param = 1;
        b->points = -1;
        b->origin = OR_PARAM;
        zcopy(b->olife, GV3_GNUT_RS_NAME, f->pty[i].life);
        if (f->pty[i].kind == TY_REF || f->pty[i].kind == TY_SLICE) {
            nref++;
            b->points = (int)i; /* self as place stand-in for param refs */
        }
        if (f->pty[i].life[0] && find_life(f, f->pty[i].life) < 0) {
            fail(GV3_GNUT_RS_LIFE, "unknown-lifetime");
            return 0;
        }
    }
    if ((f->rty.kind == TY_REF || f->rty.kind == TY_SLICE) && !f->rty.life[0] && nref != 1) {
        fail(GV3_GNUT_RS_LIFE, "elision");
        return 0;
    }
    if (f->rty.life[0] && find_life(f, f->rty.life) < 0) {
        fail(GV3_GNUT_RS_LIFE, "unknown-lifetime");
        return 0;
    }
    if (!check_stmt(&cx, f, f->body, -1, 0)) return 0;
    return 1;
}

static int check_mod(void)
{
    u32 i;
    for (i = 0; i < s_mod.nfn; i++) if (!check_fn(&s_mod.fn[i])) return 0;
    return 1;
}

/* ---- eval ---- */

static gnut_i64 fit_int(gnut_i64 v, const Ty *t)
{
    if (!t || t->kind != TY_INT) return v;
    if (t->intk == INT_I32) return (gnut_i64)(gnut_i32)v;
    if (t->intk == INT_U32 || t->intk == INT_USIZE) return (gnut_i64)(u32)v;
    return v;
}

static int eval_expr(Cx *cx, Fn *f, int id, gnut_i64 *out, u32 depth);
static int eval_stmt(Cx *cx, Fn *f, int id, u32 depth);

static int eval_place_get(Cx *cx, Fn *f, int id, gnut_i64 *out, u32 depth)
{
    Node *n = &f->node[id];
    if (n->kind == RN_VAR) {
        int bi = find_bind(cx, n->name);
        if (bi < 0) return 0;
        if (cx->b[bi].ty.kind == TY_SLICE) return 0;
        *out = cx->b[bi].val;
        return 1;
    }
    if (n->kind == RN_DEREF) {
        int bi;
        if (f->node[n->a].kind != RN_VAR) return 0;
        bi = find_bind(cx, f->node[n->a].name);
        if (bi < 0 || cx->b[bi].points < 0) return 0;
        *out = cx->b[cx->b[bi].points].val;
        return 1;
    }
    if (n->kind == RN_FIELD) {
        int bi, fi, ri;
        Node *b = &f->node[n->a];
        if (b->kind == RN_DEREF) return eval_place_get(cx, f, n->a, out, depth); /* simplified */
        if (b->kind != RN_VAR) return 0;
        bi = find_bind(cx, b->name);
        if (bi < 0) return 0;
        ri = (int)cx->b[bi].ty.rec;
        fi = find_field(&s_mod.rec[ri], n->name);
        if (fi < 0) return 0;
        *out = cx->b[bi].fld[fi];
        return 1;
    }
    if (n->kind == RN_INDEX) {
        gnut_i64 ix = 0;
        int bi;
        Node *b = &f->node[n->a];
        if (b->kind != RN_VAR) return 0;
        bi = find_bind(cx, b->name);
        if (bi < 0 || bi != cx->slice_bind) return 0;
        if (!eval_expr(cx, f, n->b, &ix, depth + 1)) return 0;
        if (ix < 0 || (u32)ix >= cx->nslice) return 0;
        *out = cx->slice[ix];
        return 1;
    }
    return 0;
}

static int eval_place_set(Cx *cx, Fn *f, int id, gnut_i64 v, u32 depth)
{
    Node *n = &f->node[id];
    (void)depth;
    if (n->kind == RN_VAR) {
        int bi = find_bind(cx, n->name);
        if (bi < 0) return 0;
        cx->b[bi].val = fit_int(v, &cx->b[bi].ty);
        cx->b[bi].init = 1;
        cx->b[bi].moved = 0;
        return 1;
    }
    if (n->kind == RN_DEREF) {
        int bi;
        if (f->node[n->a].kind != RN_VAR) return 0;
        bi = find_bind(cx, f->node[n->a].name);
        if (bi < 0 || cx->b[bi].points < 0) return 0;
        cx->b[cx->b[bi].points].val = v;
        return 1;
    }
    if (n->kind == RN_FIELD) {
        int bi, fi, ri;
        if (f->node[n->a].kind != RN_VAR) return 0;
        bi = find_bind(cx, f->node[n->a].name);
        if (bi < 0) return 0;
        ri = (int)cx->b[bi].ty.rec;
        fi = find_field(&s_mod.rec[ri], n->name);
        if (fi < 0) return 0;
        cx->b[bi].fld[fi] = v;
        return 1;
    }
    return 0;
}

static int eval_expr(Cx *cx, Fn *f, int id, gnut_i64 *out, u32 depth)
{
    Node *n;
    gnut_i64 a = 0, b = 0;
    if (!node_ok(f, id) || depth > DEPTH || !out) return 0;
    if (++cx->steps > STEP_MAX) return 0;
    n = &f->node[id];
    if (n->kind == RN_NUM) { *out = n->num; return 1; }
    if (n->kind == RN_BOOL) { *out = n->num ? 1 : 0; return 1; }
    if (n->kind == RN_VAR || n->kind == RN_DEREF || n->kind == RN_FIELD || n->kind == RN_INDEX)
        return eval_place_get(cx, f, id, out, depth);
    if (n->kind == RN_UN) {
        if (!eval_expr(cx, f, n->a, &a, depth + 1)) return 0;
        *out = (n->op == RO_NOT) ? !a : -a;
        return 1;
    }
    if (n->kind == RN_BIN || n->kind == RN_CMP || n->kind == RN_LOGIC) {
        if (!eval_expr(cx, f, n->a, &a, depth + 1) || !eval_expr(cx, f, n->b, &b, depth + 1)) return 0;
        if (n->kind == RN_LOGIC) {
            *out = (n->op == RO_AND) ? (a && b) : (a || b);
            return 1;
        }
        if (n->kind == RN_CMP) {
            if (n->op == RO_EQ) *out = a == b;
            else if (n->op == RO_NE) *out = a != b;
            else if (n->op == RO_LT) *out = a < b;
            else if (n->op == RO_LE) *out = a <= b;
            else if (n->op == RO_GT) *out = a > b;
            else *out = a >= b;
            return 1;
        }
        if (n->op == RO_ADD) *out = a + b;
        else if (n->op == RO_SUB) *out = a - b;
        else if (n->op == RO_MUL) *out = a * b;
        else if (n->op == RO_DIV) { if (!b) return 0; *out = a / b; }
        else { if (!b) return 0; *out = a % b; }
        return 1;
    }
    if (n->kind == RN_LEN) {
        if (cx->slice_bind < 0) return 0;
        *out = (gnut_i64)cx->nslice;
        return 1;
    }
    if (n->kind == RN_REF) {
        *out = 0;
        return 1;
    }
    if (n->kind == RN_STRUCT) {
        *out = 0;
        return 1;
    }
    if (n->kind == RN_CALL) {
        /* integer calls only for this bounded evaluator */
        int fi = find_fn(n->name);
        gnut_i64 args[PARAM_MAX];
        u32 nargs = 0;
        int arg = n->a;
        Cx sub;
        Fn *cf;
        u32 i;
        if (fi < 0) return 0;
        cf = &s_mod.fn[fi];
        while (node_ok(f, arg) && nargs < PARAM_MAX) {
            if (!eval_expr(cx, f, arg, &args[nargs], depth + 1)) return 0;
            nargs++;
            arg = f->node[arg].c;
        }
        if (nargs != cf->nparam) return 0;
        rz(&sub, sizeof sub);
        sub.fn = cf;
        sub.slice_bind = -1;
        for (i = 0; i < cf->nparam; i++) {
            Bind *bd = &sub.b[sub.nb++];
            zcopy(bd->name, GV3_GNUT_RS_NAME, cf->pname[i]);
            bd->ty = cf->pty[i];
            bd->mutb = 1;
            bd->init = 1;
            bd->val = args[i];
            bd->points = -1;
        }
        if (!eval_stmt(&sub, cf, cf->body, 0) || !sub.did_ret) return 0;
        *out = sub.ret;
        return 1;
    }
    return 0;
}

static int eval_stmt(Cx *cx, Fn *f, int id, u32 depth)
{
    Node *n;
    gnut_i64 v = 0;
    if (!node_ok(f, id) || depth > DEPTH) return 0;
    if (++cx->steps > STEP_MAX) return 0;
    n = &f->node[id];
    if (n->kind == RN_SEQ) {
        if (!eval_stmt(cx, f, n->a, depth + 1)) return 0;
        if (cx->did_ret) return 1;
        if (n->c >= 0) return eval_stmt(cx, f, n->c, depth + 1);
        return 1;
    }
    if (n->kind == RN_LET) {
        Bind *b;
        if (cx->nb >= BIND_MAX) return 0;
        b = &cx->b[cx->nb];
        rz(b, sizeof *b);
        zcopy(b->name, GV3_GNUT_RS_NAME, n->name);
        b->mutb = n->op;
        b->ty = n->ty.kind ? n->ty : f->lty[0];
        {
            u32 i;
            for (i = 0; i < f->nlocal; i++) if (zeq(f->lname[i], n->name)) b->ty = f->lty[i].kind ? f->lty[i] : b->ty;
        }
        b->points = -1;
        b->init = 0;
        if (n->a >= 0) {
            Node *ie = &f->node[n->a];
            if (ie->kind == RN_REF) {
                int place = -1;
                Node *p = &f->node[ie->a];
                if (p->kind == RN_VAR) place = find_bind(cx, p->name);
                else if (p->kind == RN_DEREF && f->node[p->a].kind == RN_VAR) {
                    int rb = find_bind(cx, f->node[p->a].name);
                    if (rb >= 0) place = cx->b[rb].points;
                }
                b->points = place;
                b->ty.kind = TY_REF;
                b->ty.mutb = ie->op;
                b->init = 1;
            } else if (ie->kind == RN_STRUCT) {
                int ch = ie->a;
                Rec *r = &s_mod.rec[ie->num];
                b->ty.kind = TY_REC;
                b->ty.rec = (u32)ie->num;
                while (node_ok(f, ch)) {
                    int fi = find_field(r, f->node[ch].name);
                    gnut_i64 fv = 0;
                    if (fi < 0 || !eval_expr(cx, f, f->node[ch].a, &fv, depth + 1)) return 0;
                    b->fld[fi] = fv;
                    ch = f->node[ch].c;
                }
                b->init = 1;
                if (ie->kind == RN_STRUCT) {
                    /* move sources already values */
                }
            } else if (ie->kind == RN_VAR) {
                int src = find_bind(cx, ie->name);
                if (src < 0) return 0;
                *b = cx->b[src];
                zcopy(b->name, GV3_GNUT_RS_NAME, n->name);
                b->mutb = n->op;
                if (!is_copy(&cx->b[src].ty)) cx->b[src].moved = 1;
                b->init = 1;
            } else {
                if (!eval_expr(cx, f, n->a, &v, depth + 1)) return 0;
                b->val = v;
                b->init = 1;
            }
        }
        cx->nb++;
        return 1;
    }
    if (n->kind == RN_ASSIGN) {
        if (!eval_expr(cx, f, n->b, &v, depth + 1)) return 0;
        return eval_place_set(cx, f, n->a, v, depth);
    }
    if (n->kind == RN_RET) {
        if (n->a >= 0 && !eval_expr(cx, f, n->a, &v, depth + 1)) return 0;
        cx->ret = v;
        cx->did_ret = 1;
        return 1;
    }
    if (n->kind == RN_EXPR) {
        if (!eval_expr(cx, f, n->a, &v, depth + 1)) return 0;
        if (n->num) { cx->ret = v; cx->did_ret = 1; }
        return 1;
    }
    if (n->kind == RN_IF) {
        if (!eval_expr(cx, f, n->a, &v, depth + 1)) return 0;
        if (v) return eval_stmt(cx, f, n->b, depth + 1);
        if (n->num >= 0) return eval_stmt(cx, f, (int)n->num, depth + 1);
        return 1;
    }
    if (n->kind == RN_WHILE) {
        u32 guard = 0;
        for (;;) {
            if (++guard > 4096) return 0;
            if (!eval_expr(cx, f, n->a, &v, depth + 1)) return 0;
            if (!v) return 1;
            if (!eval_stmt(cx, f, n->b, depth + 1)) return 0;
            if (cx->did_ret) return 1;
        }
    }
    return 0;
}

static int write_report(char *report, u32 cap, int ok, int code)
{
    u32 n = 0;
    if (!report || cap < 8) return GV3_GNUT_RS_ARGS;
    report[0] = 0;
    if (!put(report, cap, &n, "INTERP=GNUT_INTERP\n")) return GV3_GNUT_RS_CAPACITY;
    if (ok) {
        if (!put(report, cap, &n, "RUST_CHECK=OK\n")) return GV3_GNUT_RS_CAPACITY;
        return GV3_GNUT_RS_OK;
    }
    if (!put(report, cap, &n, "RUST_CHECK=REJECT\nREASON=")) return GV3_GNUT_RS_CAPACITY;
    if (!put(report, cap, &n, s_reason[0] ? s_reason : "reject")) return GV3_GNUT_RS_CAPACITY;
    if (!put(report, cap, &n, "\n")) return GV3_GNUT_RS_CAPACITY;
    return code;
}

int gv3_gnut_rust_check(const char *src, char *report, gnut_u32 cap)
{
    empty(report, cap);
    if (!src) return GV3_GNUT_RS_ARGS;
    if (!parse_mod(src)) return write_report(report, cap, 0, s_err ? s_err : GV3_GNUT_RS_PARSE);
    if (!check_mod()) return write_report(report, cap, 0, s_err ? s_err : GV3_GNUT_RS_OWN);
    s_have = 1;
    return write_report(report, cap, 1, GV3_GNUT_RS_OK);
}

static int eval_first(const gnut_i64 *args, gnut_u32 nargs, const gnut_i64 *slice, gnut_u32 nslice, gnut_i64 *out)
{
    Cx cx;
    Fn *f;
    u32 i, ni = 0, ns = 0;
    if (!s_have || !out || s_mod.nfn < 1) return GV3_GNUT_RS_ARGS;
    f = &s_mod.fn[0];
    rz(&cx, sizeof cx);
    cx.fn = f;
    cx.slice = slice;
    cx.nslice = nslice;
    cx.slice_bind = -1;
    for (i = 0; i < f->nparam; i++) {
        Bind *b = &cx.b[cx.nb++];
        zcopy(b->name, GV3_GNUT_RS_NAME, f->pname[i]);
        b->ty = f->pty[i];
        b->mutb = 1;
        b->init = 1;
        b->points = -1;
        if (f->pty[i].kind == TY_SLICE) {
            if (ns) return GV3_GNUT_RS_ARGS;
            ns++;
            cx.slice_bind = (int)i;
        } else if (f->pty[i].kind == TY_REF) {
            if (!args || ni >= nargs) return GV3_GNUT_RS_ARGS;
            b->val = args[ni++];
            b->points = (int)i;
        } else {
            if (!args || ni >= nargs) return GV3_GNUT_RS_ARGS;
            b->val = args[ni++];
        }
    }
    if (ni != nargs) return GV3_GNUT_RS_ARGS;
    if (ns && (!slice && nslice)) return GV3_GNUT_RS_ARGS;
    if (nslice > SLICE_MAX) return GV3_GNUT_RS_CAPACITY;
    if (!eval_stmt(&cx, f, f->body, 0) || !cx.did_ret) return GV3_GNUT_RS_EVAL;
    *out = fit_int(cx.ret, &f->rty);
    return GV3_GNUT_RS_OK;
}

int gv3_gnut_rust_eval(const char *src, const gnut_i64 *args, gnut_u32 nargs, gnut_i64 *out)
{
    char report[128];
    int rc = gv3_gnut_rust_check(src, report, sizeof report);
    if (rc != GV3_GNUT_RS_OK) return rc;
    return eval_first(args, nargs, 0, 0, out);
}

int gv3_gnut_rust_eval_slice(const char *src, const gnut_i64 *args, gnut_u32 nargs,
                             const gnut_i64 *slice, gnut_u32 nslice, gnut_i64 *out)
{
    char report[128];
    int rc = gv3_gnut_rust_check(src, report, sizeof report);
    if (rc != GV3_GNUT_RS_OK) return rc;
    return eval_first(args, nargs, slice, nslice, out);
}

const char *gv3_gnut_rust_subset(void)
{
    return "rust-gnut:copy-int,bool,struct-move,&T,&mut T,lifetimes,slice,if,while";
}
