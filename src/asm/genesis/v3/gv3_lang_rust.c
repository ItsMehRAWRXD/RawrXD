/* Bounded Rust frontend and emitter. Kernel32 only, no CRT. */
#include "gv3_lang_rust.h"

enum {
    RK_EOF = 0, RK_ID, RK_NUM,
    RK_LP, RK_RP, RK_LB, RK_RB, RK_LS, RK_RS,
    RK_COMMA, RK_SEMI, RK_COLON, RK_ARROW, RK_DOT, RK_AMP,
    RK_ASSIGN, RK_PLUS, RK_MINUS, RK_STAR, RK_SLASH, RK_PCT, RK_BANG,
    RK_EQ, RK_NE, RK_LT, RK_LE, RK_GT, RK_GE, RK_AND, RK_OR,
    RK_FN, RK_LET, RK_MUT, RK_IF, RK_ELSE, RK_WHILE, RK_FOR, RK_IN, RK_RETURN,
    RK_I32, RK_I64, RK_U32, RK_USIZE,
    RK_BAD
};

enum {
    RN_NUM = 1, RN_VAR, RN_BIN, RN_UN, RN_CMP, RN_LOGIC,
    RN_CALL, RN_INDEX, RN_LEN,
    RN_RET, RN_LET, RN_ASSIGN, RN_IF, RN_WHILE, RN_FOR, RN_SEQ, RN_EXPR
};

enum {
    RO_ADD = 1, RO_SUB, RO_MUL, RO_DIV, RO_MOD,
    RO_EQ, RO_NE, RO_LT, RO_LE, RO_GT, RO_GE,
    RO_AND, RO_OR, RO_NOT, RO_NEG
};

enum { RTOK_MAX = 2048, RNODE_MAX = 256, RDEPTH = 32, RLOG_MAX = 16384 };

typedef struct { u32 kind; i64 num; char text[GV3_RS_NAME]; } RTok;
typedef struct {
    u32 kind, op, ty;
    i64 num;
    int a, b, c;
    char name[GV3_RS_NAME];
} RNode;
typedef struct {
    char fname[GV3_RS_NAME];
    u32 rty, nparam, nlocal, count;
    char pname[GV3_RS_PARAM_MAX][GV3_RS_NAME];
    u32 ptype[GV3_RS_PARAM_MAX];
    char lname[GV3_RS_LOCAL_MAX][GV3_RS_NAME];
    u32 ltype[GV3_RS_LOCAL_MAX];
    u32 lmut[GV3_RS_LOCAL_MAX];
    RNode node[RNODE_MAX];
    int body;
} RFn;
typedef struct { RFn fn[GV3_RS_FN_MAX]; u32 nfn; } RMod;

typedef struct {
    char *out;
    u32 cap, n;
    int over;
} RBuf;

typedef struct {
    const RFn *fn;
    const RMod *mod;
    i64 loc[GV3_RS_PARAM_MAX + GV3_RS_LOCAL_MAX];
    u32 lty[GV3_RS_PARAM_MAX + GV3_RS_LOCAL_MAX];
    u32 nbind;
    const i64 *slice;
    u32 nslice;
    int slice_slot;
    u32 steps;
} REval;

static RTok s_tok[RTOK_MAX];
static u32 s_ntok, s_ti;
static int s_err;
static RMod s_mod;
static int s_have;

static void rz(void *d, u32 n) { u8 *p = (u8 *)d; while (n--) *p++ = 0; }
static u32 rlen(const char *s) { u32 n = 0; if (!s) return 0; while (s[n]) n++; return n; }
static void rcopy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int reqs(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}
static int rid0(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
static int rid(char c) { return rid0(c) || (c >= '0' && c <= '9'); }
static int rdigit(char c) { return c >= '0' && c <= '9'; }
static int rspace(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v'; }
static int ridok(const char *s)
{
    u32 i;
    if (!s || !s[0] || !rid0(s[0])) return 0;
    for (i = 1; s[i]; i++) {
        if (i + 1 >= GV3_RS_NAME) return 0;
        if (!rid(s[i])) return 0;
    }
    return i < GV3_RS_NAME;
}
static void rfail(int c) { if (!s_err) s_err = c; }
static void rempty(char *out, u32 cap) { if (out && cap) out[0] = 0; }

static int rint_ty(u32 ty)
{
    return ty == GV3_RS_TY_I32 || ty == GV3_RS_TY_I64 || ty == GV3_RS_TY_U32 || ty == GV3_RS_TY_USIZE;
}
static int rslice_ty(u32 ty)
{
    return ty == GV3_RS_TY_SLICE_I32 || ty == GV3_RS_TY_SLICE_I64;
}
static u32 rslice_elem(u32 ty)
{
    if (ty == GV3_RS_TY_SLICE_I32) return GV3_RS_TY_I32;
    if (ty == GV3_RS_TY_SLICE_I64) return GV3_RS_TY_I64;
    return 0;
}
static const char *rty_name(u32 ty)
{
    if (ty == GV3_RS_TY_I32) return "i32";
    if (ty == GV3_RS_TY_I64) return "i64";
    if (ty == GV3_RS_TY_U32) return "u32";
    if (ty == GV3_RS_TY_USIZE) return "usize";
    if (ty == GV3_RS_TY_SLICE_I32) return "&[i32]";
    if (ty == GV3_RS_TY_SLICE_I64) return "&[i64]";
    return 0;
}

static int rkw(const char *s, u32 *kind)
{
    if (reqs(s, "fn")) { *kind = RK_FN; return 1; }
    if (reqs(s, "let")) { *kind = RK_LET; return 1; }
    if (reqs(s, "mut")) { *kind = RK_MUT; return 1; }
    if (reqs(s, "if")) { *kind = RK_IF; return 1; }
    if (reqs(s, "else")) { *kind = RK_ELSE; return 1; }
    if (reqs(s, "while")) { *kind = RK_WHILE; return 1; }
    if (reqs(s, "for")) { *kind = RK_FOR; return 1; }
    if (reqs(s, "in")) { *kind = RK_IN; return 1; }
    if (reqs(s, "return")) { *kind = RK_RETURN; return 1; }
    if (reqs(s, "i32")) { *kind = RK_I32; return 1; }
    if (reqs(s, "i64")) { *kind = RK_I64; return 1; }
    if (reqs(s, "u32")) { *kind = RK_U32; return 1; }
    if (reqs(s, "usize")) { *kind = RK_USIZE; return 1; }
    return 0;
}

static int runsup_word(const char *s)
{
    static const char *const w[] = {
        "struct","enum","impl","trait","match","loop","break","continue",
        "unsafe","async","await","move","ref","box","crate","mod","use","pub",
        "self","Self","super","where","type","const","static","extern","dyn",
        "true","false","as","bool","char","str","String","Vec","Box","Option",
        "Result","Some","None","Ok","Err","i8","i16","i128","u8","u16","u64",
        "u128","isize","f32","f64","macro_rules","union","try","yield",
        "default","abstract","become","do","final","override","priv","typeof",
        "unsized","virtual","gen","async","await",
        0
    };
    u32 i;
    if (!s) return 0;
    for (i = 0; w[i]; i++) if (reqs(s, w[i])) return 1;
    return 0;
}

static int rlex(const char *src)
{
    const char *s = src;
    s_ntok = 0;
    s_ti = 0;
    s_err = 0;
    rz(s_tok, sizeof s_tok);
    if (!src) { rfail(GV3_RS_ARGS); return 0; }
    if (rlen(src) >= GV3_RS_SRC_MAX) { rfail(GV3_RS_CAPACITY); return 0; }
    while (*s) {
        RTok *t;
        if (s_ntok + 1 >= RTOK_MAX) { rfail(GV3_RS_CAPACITY); return 0; }
        if (rspace(*s)) { s++; continue; }
        if (s[0] == '/' && s[1] == '/') {
            s += 2;
            while (*s && *s != '\n') s++;
            continue;
        }
        if (s[0] == '/' && s[1] == '*') {
            s += 2;
            while (*s && !(s[0] == '*' && s[1] == '/')) s++;
            if (!*s) { rfail(GV3_RS_PARSE); return 0; }
            s += 2;
            continue;
        }
        t = &s_tok[s_ntok];
        rz(t, sizeof *t);
        if (rid0(*s)) {
            u32 n = 0, k = 0;
            while (rid(s[n]) && n + 1 < GV3_RS_NAME) { t->text[n] = s[n]; n++; }
            if (rid(s[n])) { rfail(GV3_RS_CAPACITY); return 0; }
            t->text[n] = 0;
            s += n;
            if (runsup_word(t->text)) { rfail(GV3_RS_UNSUPPORTED); return 0; }
            if (rkw(t->text, &k)) t->kind = k;
            else t->kind = RK_ID;
            s_ntok++;
            continue;
        }
        if (rdigit(*s)) {
            u64 v = 0;
            int hex = 0;
            if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
                hex = 1;
                s += 2;
                if (!((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'f') || (*s >= 'A' && *s <= 'F'))) {
                    rfail(GV3_RS_PARSE); return 0;
                }
                while ((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'f') || (*s >= 'A' && *s <= 'F') || *s == '_') {
                    u32 d;
                    if (*s == '_') { s++; continue; }
                    if (v > 0x0fffffffffffffffull) { rfail(GV3_RS_PARSE); return 0; }
                    if (*s >= '0' && *s <= '9') d = (u32)(*s - '0');
                    else if (*s >= 'a' && *s <= 'f') d = (u32)(*s - 'a' + 10);
                    else d = (u32)(*s - 'A' + 10);
                    v = (v << 4) | d;
                    s++;
                }
            } else {
                while (rdigit(*s) || *s == '_') {
                    if (*s == '_') { s++; continue; }
                    if (v > 922337203685477580ull) { rfail(GV3_RS_PARSE); return 0; }
                    v = v * 10 + (u64)(*s - '0');
                    s++;
                }
            }
            if (*s == 'i' || *s == 'u' || *s == 'f') { rfail(GV3_RS_UNSUPPORTED); return 0; }
            if (*s == '.') { rfail(GV3_RS_UNSUPPORTED); return 0; }
            t->kind = RK_NUM;
            t->num = (i64)v;
            if (!hex && v > 9223372036854775807ull) { rfail(GV3_RS_PARSE); return 0; }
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
        if (s[0] == ':' && s[1] == ':') { rfail(GV3_RS_UNSUPPORTED); return 0; }
        if (s[0] == '=' && s[1] == '>') { rfail(GV3_RS_UNSUPPORTED); return 0; }
        if (s[0] == '#' ) { rfail(GV3_RS_UNSUPPORTED); return 0; }
        if (s[0] == '\'' ) { rfail(GV3_RS_UNSUPPORTED); return 0; }
        if (s[0] == '"' ) { rfail(GV3_RS_UNSUPPORTED); return 0; }
        if (s[0] == '|' ) { rfail(GV3_RS_UNSUPPORTED); return 0; }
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
        case '=': t->kind = RK_ASSIGN; break;
        case '+': t->kind = RK_PLUS; break;
        case '-': t->kind = RK_MINUS; break;
        case '*': t->kind = RK_STAR; break;
        case '/': t->kind = RK_SLASH; break;
        case '%': t->kind = RK_PCT; break;
        case '!': t->kind = RK_BANG; break;
        case '<': t->kind = RK_LT; break;
        case '>': t->kind = RK_GT; break;
        default:
            rfail(GV3_RS_UNSUPPORTED);
            return 0;
        }
        s++;
        s_ntok++;
    }
    if (s_ntok + 1 >= RTOK_MAX) { rfail(GV3_RS_CAPACITY); return 0; }
    s_tok[s_ntok].kind = RK_EOF;
    s_ntok++;
    return 1;
}

static RTok *rpeek(void) { return &s_tok[s_ti < s_ntok ? s_ti : (s_ntok ? s_ntok - 1 : 0)]; }
static RTok *rtake(void)
{
    RTok *t = rpeek();
    if (t->kind != RK_EOF) s_ti++;
    return t;
}
static int raccept(u32 k)
{
    if (rpeek()->kind == k) { rtake(); return 1; }
    return 0;
}
static int rexpect(u32 k)
{
    if (raccept(k)) return 1;
    rfail(GV3_RS_PARSE);
    return 0;
}

static int rnew(RFn *f, u32 kind, u32 op, i64 num, int a, int b, const char *name, u32 ty)
{
    RNode *n;
    if (f->count >= RNODE_MAX) { rfail(GV3_RS_CAPACITY); return -1; }
    n = &f->node[f->count];
    rz(n, sizeof *n);
    n->kind = kind;
    n->op = op;
    n->num = num;
    n->a = a;
    n->b = b;
    n->c = -1;
    n->ty = ty;
    if (name) rcopy(n->name, GV3_RS_NAME, name);
    return (int)f->count++;
}

static int rparse_expr(RFn *f, u32 depth);
static int rparse_block(RFn *f, u32 depth);
static int rparse_stmt(RFn *f, u32 depth);

static u32 rty_from_tok(u32 k)
{
    if (k == RK_I32) return GV3_RS_TY_I32;
    if (k == RK_I64) return GV3_RS_TY_I64;
    if (k == RK_U32) return GV3_RS_TY_U32;
    if (k == RK_USIZE) return GV3_RS_TY_USIZE;
    return 0;
}

static int rparse_ty(u32 *ty, int allow_slice)
{
    u32 t;
    if (raccept(RK_AMP)) {
        if (!allow_slice) { rfail(GV3_RS_UNSUPPORTED); return 0; }
        if (rpeek()->kind == RK_MUT) { rfail(GV3_RS_UNSUPPORTED); return 0; }
        if (!rexpect(RK_LS)) return 0;
        t = rty_from_tok(rpeek()->kind);
        if (t != GV3_RS_TY_I32 && t != GV3_RS_TY_I64) { rfail(GV3_RS_UNSUPPORTED); return 0; }
        rtake();
        if (rpeek()->kind == RK_SEMI) { rfail(GV3_RS_UNSUPPORTED); return 0; }
        if (!rexpect(RK_RS)) return 0;
        *ty = (t == GV3_RS_TY_I32) ? GV3_RS_TY_SLICE_I32 : GV3_RS_TY_SLICE_I64;
        return 1;
    }
    t = rty_from_tok(rpeek()->kind);
    if (!t) { rfail(GV3_RS_UNSUPPORTED); return 0; }
    rtake();
    *ty = t;
    return 1;
}

static int rparse_primary(RFn *f, u32 depth)
{
    RTok *t;
    int id, args, last, narg;
    if (depth > RDEPTH) { rfail(GV3_RS_CAPACITY); return -1; }
    t = rpeek();
    if (t->kind == RK_NUM) {
        rtake();
        return rnew(f, RN_NUM, 0, t->num, -1, -1, 0, 0);
    }
    if (t->kind == RK_LP) {
        int e;
        rtake();
        e = rparse_expr(f, depth + 1);
        if (e < 0 || !rexpect(RK_RP)) return -1;
        return e;
    }
    if (t->kind == RK_ID) {
        char name[GV3_RS_NAME];
        rcopy(name, GV3_RS_NAME, t->text);
        rtake();
        if (raccept(RK_LP)) {
            args = -1;
            last = -1;
            narg = 0;
            if (rpeek()->kind != RK_RP) {
                for (;;) {
                    int e = rparse_expr(f, depth + 1);
                    if (e < 0) return -1;
                    if (args < 0) args = e;
                    else f->node[last].c = e;
                    last = e;
                    narg++;
                    if (narg > GV3_RS_PARAM_MAX) { rfail(GV3_RS_CAPACITY); return -1; }
                    if (!raccept(RK_COMMA)) break;
                    if (rpeek()->kind == RK_RP) break;
                }
            }
            if (!rexpect(RK_RP)) return -1;
            id = rnew(f, RN_CALL, 0, narg, args, -1, name, 0);
            return id;
        }
        id = rnew(f, RN_VAR, 0, 0, -1, -1, name, 0);
        for (;;) {
            if (raccept(RK_LS)) {
                int ix = rparse_expr(f, depth + 1);
                if (ix < 0 || !rexpect(RK_RS)) return -1;
                id = rnew(f, RN_INDEX, 0, 0, id, ix, 0, 0);
                continue;
            }
            if (raccept(RK_DOT)) {
                if (rpeek()->kind != RK_ID || !reqs(rpeek()->text, "len")) {
                    rfail(GV3_RS_UNSUPPORTED);
                    return -1;
                }
                rtake();
                if (!rexpect(RK_LP) || !rexpect(RK_RP)) return -1;
                id = rnew(f, RN_LEN, 0, 0, id, -1, 0, 0);
                continue;
            }
            break;
        }
        return id;
    }
    rfail(GV3_RS_PARSE);
    return -1;
}

static int rparse_unary(RFn *f, u32 depth)
{
    if (raccept(RK_BANG)) {
        int a = rparse_unary(f, depth + 1);
        if (a < 0) return -1;
        return rnew(f, RN_UN, RO_NOT, 0, a, -1, 0, 0);
    }
    if (raccept(RK_MINUS)) {
        int a = rparse_unary(f, depth + 1);
        if (a < 0) return -1;
        return rnew(f, RN_UN, RO_NEG, 0, a, -1, 0, 0);
    }
    if (rpeek()->kind == RK_AMP || rpeek()->kind == RK_STAR) {
        rfail(GV3_RS_UNSUPPORTED);
        return -1;
    }
    return rparse_primary(f, depth);
}

static int rparse_mul(RFn *f, u32 depth)
{
    int a = rparse_unary(f, depth);
    if (a < 0) return -1;
    for (;;) {
        u32 op = 0;
        int b;
        if (raccept(RK_STAR)) op = RO_MUL;
        else if (raccept(RK_SLASH)) op = RO_DIV;
        else if (raccept(RK_PCT)) op = RO_MOD;
        else break;
        b = rparse_unary(f, depth);
        if (b < 0) return -1;
        a = rnew(f, RN_BIN, op, 0, a, b, 0, 0);
        if (a < 0) return -1;
    }
    return a;
}

static int rparse_add(RFn *f, u32 depth)
{
    int a = rparse_mul(f, depth);
    if (a < 0) return -1;
    for (;;) {
        u32 op = 0;
        int b;
        if (raccept(RK_PLUS)) op = RO_ADD;
        else if (raccept(RK_MINUS)) op = RO_SUB;
        else break;
        b = rparse_mul(f, depth);
        if (b < 0) return -1;
        a = rnew(f, RN_BIN, op, 0, a, b, 0, 0);
        if (a < 0) return -1;
    }
    return a;
}

static int rparse_cmp(RFn *f, u32 depth)
{
    int a = rparse_add(f, depth);
    if (a < 0) return -1;
    for (;;) {
        u32 op = 0;
        int b;
        if (raccept(RK_EQ)) op = RO_EQ;
        else if (raccept(RK_NE)) op = RO_NE;
        else if (raccept(RK_LT)) op = RO_LT;
        else if (raccept(RK_LE)) op = RO_LE;
        else if (raccept(RK_GT)) op = RO_GT;
        else if (raccept(RK_GE)) op = RO_GE;
        else break;
        b = rparse_add(f, depth);
        if (b < 0) return -1;
        a = rnew(f, RN_CMP, op, 0, a, b, 0, 0);
        if (a < 0) return -1;
        break;
    }
    return a;
}

static int rparse_and(RFn *f, u32 depth)
{
    int a = rparse_cmp(f, depth);
    if (a < 0) return -1;
    while (raccept(RK_AND)) {
        int b = rparse_cmp(f, depth);
        if (b < 0) return -1;
        a = rnew(f, RN_LOGIC, RO_AND, 0, a, b, 0, 0);
        if (a < 0) return -1;
    }
    return a;
}

static int rparse_expr(RFn *f, u32 depth)
{
    int a = rparse_and(f, depth);
    if (a < 0) return -1;
    while (raccept(RK_OR)) {
        int b = rparse_and(f, depth);
        if (b < 0) return -1;
        a = rnew(f, RN_LOGIC, RO_OR, 0, a, b, 0, 0);
        if (a < 0) return -1;
    }
    return a;
}

static int rfind_local(const RFn *f, const char *name)
{
    u32 i;
    for (i = 0; i < f->nlocal; i++) if (reqs(f->lname[i], name)) return (int)i;
    return -1;
}
static int rfind_param(const RFn *f, const char *name)
{
    u32 i;
    for (i = 0; i < f->nparam; i++) if (reqs(f->pname[i], name)) return (int)i;
    return -1;
}

static int rparse_let(RFn *f, u32 depth)
{
    char name[GV3_RS_NAME];
    u32 mut = 0, ty = 0;
    int init = -1, id;
    if (!rexpect(RK_LET)) return -1;
    if (raccept(RK_MUT)) mut = 1;
    if (rpeek()->kind != RK_ID) { rfail(GV3_RS_PARSE); return -1; }
    rcopy(name, GV3_RS_NAME, rpeek()->text);
    rtake();
    if (rfind_param(f, name) >= 0 || rfind_local(f, name) >= 0) { rfail(GV3_RS_OWN); return -1; }
    if (f->nlocal >= GV3_RS_LOCAL_MAX) { rfail(GV3_RS_CAPACITY); return -1; }
    if (raccept(RK_COLON)) {
        if (!rparse_ty(&ty, 0)) return -1;
    }
    if (raccept(RK_ASSIGN)) {
        init = rparse_expr(f, depth + 1);
        if (init < 0) return -1;
    }
    if (!ty && init < 0) { rfail(GV3_RS_TYPE); return -1; }
    if (!rexpect(RK_SEMI)) return -1;
    rcopy(f->lname[f->nlocal], GV3_RS_NAME, name);
    f->ltype[f->nlocal] = ty;
    f->lmut[f->nlocal] = mut;
    f->nlocal++;
    id = rnew(f, RN_LET, mut, 0, init, -1, name, ty);
    return id;
}

static int rparse_block(RFn *f, u32 depth)
{
    int head = -1;
    if (depth > RDEPTH) { rfail(GV3_RS_CAPACITY); return -1; }
    if (!rexpect(RK_LB)) return -1;
    while (rpeek()->kind != RK_RB && rpeek()->kind != RK_EOF) {
        int st = rparse_stmt(f, depth + 1);
        if (st < 0) return -1;
        if (head < 0) head = st;
        else {
            int seq = rnew(f, RN_SEQ, 0, 0, head, -1, 0, 0);
            if (seq < 0) return -1;
            f->node[seq].c = st;
            head = seq;
        }
        if (f->node[st].kind == RN_EXPR && rpeek()->kind != RK_RB) {
            rfail(GV3_RS_PARSE);
            return -1;
        }
    }
    if (!rexpect(RK_RB)) return -1;
    if (head < 0) { rfail(GV3_RS_PARSE); return -1; }
    return head;
}

static int rparse_stmt(RFn *f, u32 depth)
{
    u32 k = rpeek()->kind;
    if (k == RK_LET) return rparse_let(f, depth);
    if (k == RK_RETURN) {
        int e;
        rtake();
        if (rpeek()->kind == RK_SEMI) { rfail(GV3_RS_TYPE); return -1; }
        e = rparse_expr(f, depth + 1);
        if (e < 0) return -1;
        if (!rexpect(RK_SEMI)) return -1;
        return rnew(f, RN_RET, 0, 0, e, -1, 0, 0);
    }
    if (k == RK_IF) {
        int cond, thenb, elseb = -1, id;
        rtake();
        cond = rparse_expr(f, depth + 1);
        if (cond < 0) return -1;
        thenb = rparse_block(f, depth + 1);
        if (thenb < 0) return -1;
        if (raccept(RK_ELSE)) {
            if (rpeek()->kind == RK_IF) elseb = rparse_stmt(f, depth + 1);
            else elseb = rparse_block(f, depth + 1);
            if (elseb < 0) return -1;
        }
        id = rnew(f, RN_IF, 0, elseb, cond, thenb, 0, 0);
        if (rpeek()->kind == RK_SEMI) rtake();
        return id;
    }
    if (k == RK_WHILE) {
        int cond, body;
        rtake();
        cond = rparse_expr(f, depth + 1);
        if (cond < 0) return -1;
        body = rparse_block(f, depth + 1);
        if (body < 0) return -1;
        return rnew(f, RN_WHILE, 0, 0, cond, body, 0, 0);
    }
    if (k == RK_FOR) {
        char name[GV3_RS_NAME];
        int body, id;
        rtake();
        if (rpeek()->kind != RK_ID) { rfail(GV3_RS_PARSE); return -1; }
        rcopy(name, GV3_RS_NAME, rpeek()->text);
        rtake();
        if (!rexpect(RK_IN)) return -1;
        if (rpeek()->kind != RK_ID) { rfail(GV3_RS_UNSUPPORTED); return -1; }
        if (rfind_param(f, name) >= 0 || rfind_local(f, name) >= 0) { rfail(GV3_RS_OWN); return -1; }
        if (f->nlocal >= GV3_RS_LOCAL_MAX) { rfail(GV3_RS_CAPACITY); return -1; }
        rcopy(f->lname[f->nlocal], GV3_RS_NAME, name);
        f->ltype[f->nlocal] = 0;
        f->lmut[f->nlocal] = 0;
        f->nlocal++;
        id = rnew(f, RN_FOR, 0, 0, -1, -1, name, 0);
        rcopy(f->node[id].name, GV3_RS_NAME, name);
        /* stash slice name in node via a VAR child */
        {
            int sl = rnew(f, RN_VAR, 0, 0, -1, -1, rpeek()->text, 0);
            if (sl < 0) return -1;
            f->node[id].a = sl;
        }
        rtake();
        body = rparse_block(f, depth + 1);
        if (body < 0) return -1;
        f->node[id].b = body;
        return id;
    }
    if (k == RK_ID && s_ti + 1 < s_ntok && s_tok[s_ti + 1].kind == RK_ASSIGN) {
        char name[GV3_RS_NAME];
        int e, li, pi;
        rcopy(name, GV3_RS_NAME, rpeek()->text);
        rtake();
        rtake();
        e = rparse_expr(f, depth + 1);
        if (e < 0) return -1;
        if (!rexpect(RK_SEMI)) return -1;
        li = rfind_local(f, name);
        pi = rfind_param(f, name);
        if (li < 0 && pi < 0) { rfail(GV3_RS_OWN); return -1; }
        if (pi >= 0) { rfail(GV3_RS_OWN); return -1; }
        if (li >= 0 && !f->lmut[li]) { rfail(GV3_RS_OWN); return -1; }
        return rnew(f, RN_ASSIGN, 0, 0, e, -1, name, 0);
    }
    {
        int e = rparse_expr(f, depth + 1);
        if (e < 0) return -1;
        if (raccept(RK_SEMI)) return rnew(f, RN_EXPR, 0, 0, e, -1, 0, 0);
        return rnew(f, RN_EXPR, 0, 1, e, -1, 0, 0);
    }
}

static int rparse_fn(RFn *f)
{
    u32 ns = 0;
    rz(f, sizeof *f);
    f->body = -1;
    if (!rexpect(RK_FN)) return 0;
    if (rpeek()->kind != RK_ID) { rfail(GV3_RS_PARSE); return 0; }
    rcopy(f->fname, GV3_RS_NAME, rpeek()->text);
    rtake();
    if (!rexpect(RK_LP)) return 0;
    if (rpeek()->kind != RK_RP) {
        for (;;) {
            u32 ty = 0;
            if (f->nparam >= GV3_RS_PARAM_MAX) { rfail(GV3_RS_CAPACITY); return 0; }
            if (rpeek()->kind == RK_MUT) { rfail(GV3_RS_UNSUPPORTED); return 0; }
            if (rpeek()->kind != RK_ID) { rfail(GV3_RS_PARSE); return 0; }
            if (rfind_param(f, rpeek()->text) >= 0) { rfail(GV3_RS_OWN); return 0; }
            rcopy(f->pname[f->nparam], GV3_RS_NAME, rpeek()->text);
            rtake();
            if (!rexpect(RK_COLON)) return 0;
            if (!rparse_ty(&ty, 1)) return 0;
            if (rslice_ty(ty)) {
                ns++;
                if (ns > 1) { rfail(GV3_RS_UNSUPPORTED); return 0; }
            }
            f->ptype[f->nparam] = ty;
            f->nparam++;
            if (!raccept(RK_COMMA)) break;
            if (rpeek()->kind == RK_RP) break;
        }
    }
    if (!rexpect(RK_RP)) return 0;
    if (!rexpect(RK_ARROW)) return 0;
    if (!rparse_ty(&f->rty, 0) || !rint_ty(f->rty)) { rfail(GV3_RS_UNSUPPORTED); return 0; }
    f->body = rparse_block(f, 0);
    if (f->body < 0) return 0;
    return 1;
}

static int rnode_ok(const RFn *f, int id)
{
    return f && id >= 0 && (u32)id < f->count;
}

static int rfind_fn(const RMod *m, const char *name)
{
    u32 i;
    for (i = 0; i < m->nfn; i++) if (reqs(m->fn[i].fname, name)) return (int)i;
    return -1;
}

static int rlookup_ty(const RFn *f, const char *name, u32 *ty, int *is_mut)
{
    int i = rfind_param(f, name);
    if (i >= 0) {
        if (ty) *ty = f->ptype[i];
        if (is_mut) *is_mut = 0;
        return 1;
    }
    i = rfind_local(f, name);
    if (i >= 0) {
        if (ty) *ty = f->ltype[i];
        if (is_mut) *is_mut = (int)f->lmut[i];
        return 1;
    }
    return 0;
}

static int rcheck_expr(RFn *f, int id, u32 depth, u32 *ty);
static int rcheck_stmt(RFn *f, int id, u32 depth, int *saw_ret);

static int rcheck_expr(RFn *f, int id, u32 depth, u32 *ty)
{
    RNode *n;
    u32 ta = 0, tb = 0;
    if (!rnode_ok(f, id) || depth > RDEPTH) { rfail(GV3_RS_PARSE); return 0; }
    n = &f->node[id];
    if (n->kind == RN_NUM) {
        n->ty = 0;
        if (ty) *ty = 0;
        return 1;
    }
    if (n->kind == RN_VAR) {
        if (!rlookup_ty(f, n->name, &ta, 0)) { rfail(GV3_RS_OWN); return 0; }
        n->ty = ta;
        if (ty) *ty = ta;
        return 1;
    }
    if (n->kind == RN_UN) {
        if (!rcheck_expr(f, n->a, depth + 1, &ta)) return 0;
        if (n->op == RO_NOT) {
            n->ty = GV3_RS_TY_I32;
            if (ty) *ty = n->ty;
            return 1;
        }
        if (n->op == RO_NEG) {
            if (ta && rslice_ty(ta)) { rfail(GV3_RS_TYPE); return 0; }
            n->ty = ta;
            if (ty) *ty = ta;
            return 1;
        }
        rfail(GV3_RS_UNSUPPORTED);
        return 0;
    }
    if (n->kind == RN_BIN || n->kind == RN_CMP || n->kind == RN_LOGIC) {
        if (!rcheck_expr(f, n->a, depth + 1, &ta) || !rcheck_expr(f, n->b, depth + 1, &tb)) return 0;
        if ((ta && rslice_ty(ta)) || (tb && rslice_ty(tb))) { rfail(GV3_RS_TYPE); return 0; }
        if (ta && tb && ta != tb) { rfail(GV3_RS_TYPE); return 0; }
        n->ty = (n->kind == RN_BIN) ? (ta ? ta : tb) : GV3_RS_TY_I32;
        if (ty) *ty = n->ty;
        return 1;
    }
    if (n->kind == RN_LEN) {
        if (!rcheck_expr(f, n->a, depth + 1, &ta) || !rslice_ty(ta)) { rfail(GV3_RS_TYPE); return 0; }
        n->ty = GV3_RS_TY_USIZE;
        if (ty) *ty = n->ty;
        return 1;
    }
    if (n->kind == RN_INDEX) {
        if (!rcheck_expr(f, n->a, depth + 1, &ta) || !rslice_ty(ta)) { rfail(GV3_RS_TYPE); return 0; }
        if (!rcheck_expr(f, n->b, depth + 1, &tb)) return 0;
        if (tb && tb != GV3_RS_TY_USIZE && tb != GV3_RS_TY_I32 && tb != GV3_RS_TY_I64 && tb != 0) {
            rfail(GV3_RS_TYPE);
            return 0;
        }
        n->ty = rslice_elem(ta);
        if (ty) *ty = n->ty;
        return 1;
    }
    if (n->kind == RN_CALL) {
        int fi = rfind_fn(&s_mod, n->name);
        int arg = n->a;
        u32 np = 0;
        if (fi < 0) { rfail(GV3_RS_UNSUPPORTED); return 0; }
        while (rnode_ok(f, arg)) {
            if (np >= s_mod.fn[fi].nparam) { rfail(GV3_RS_TYPE); return 0; }
            if (!rcheck_expr(f, arg, depth + 1, &ta)) return 0;
            if (ta && ta != s_mod.fn[fi].ptype[np] && !(ta == 0 && rint_ty(s_mod.fn[fi].ptype[np]))) {
                rfail(GV3_RS_TYPE);
                return 0;
            }
            if (rslice_ty(s_mod.fn[fi].ptype[np]) && ta && ta != s_mod.fn[fi].ptype[np]) {
                rfail(GV3_RS_TYPE);
                return 0;
            }
            np++;
            arg = f->node[arg].c;
        }
        if (np != s_mod.fn[fi].nparam) { rfail(GV3_RS_TYPE); return 0; }
        n->ty = s_mod.fn[fi].rty;
        if (ty) *ty = n->ty;
        return 1;
    }
    rfail(GV3_RS_PARSE);
    return 0;
}

static int rcoerce(u32 have, u32 want)
{
    if (!want) return 1;
    if (!have) return rint_ty(want);
    return have == want;
}

static int rhas_ret(const RFn *f, int id, u32 depth)
{
    if (!rnode_ok(f, id) || depth > RDEPTH) return 0;
    if (f->node[id].kind == RN_RET) return 1;
    if (f->node[id].kind == RN_EXPR && f->node[id].num) return 1;
    if (f->node[id].kind == RN_SEQ)
        return rhas_ret(f, f->node[id].a, depth + 1) || rhas_ret(f, f->node[id].c, depth + 1);
    if (f->node[id].kind == RN_IF) {
        int t = rhas_ret(f, f->node[id].b, depth + 1);
        int e = f->node[id].num >= 0 ? rhas_ret(f, (int)f->node[id].num, depth + 1) : 0;
        return t && e;
    }
    return 0;
}

static int rcheck_stmt(RFn *f, int id, u32 depth, int *saw_ret)
{
    RNode *n;
    u32 ta = 0, want = 0;
    int li;
    if (!rnode_ok(f, id) || depth > RDEPTH) { rfail(GV3_RS_PARSE); return 0; }
    n = &f->node[id];
    if (n->kind == RN_SEQ) {
        if (!rcheck_stmt(f, n->a, depth + 1, saw_ret)) return 0;
        if (n->c >= 0 && !rcheck_stmt(f, n->c, depth + 1, saw_ret)) return 0;
        return 1;
    }
    if (n->kind == RN_LET) {
        li = rfind_local(f, n->name);
        if (li < 0) { rfail(GV3_RS_OWN); return 0; }
        want = f->ltype[li];
        if (n->a >= 0) {
            if (!rcheck_expr(f, n->a, depth + 1, &ta)) return 0;
            if (!want) {
                if (!ta) ta = f->rty;
                if (!rint_ty(ta) && !rslice_ty(ta)) { rfail(GV3_RS_TYPE); return 0; }
                f->ltype[li] = ta;
                n->ty = ta;
            } else if (!rcoerce(ta, want)) {
                rfail(GV3_RS_TYPE);
                return 0;
            } else n->ty = want;
        } else {
            if (!want || !rint_ty(want)) { rfail(GV3_RS_TYPE); return 0; }
            n->ty = want;
        }
        if (rslice_ty(f->ltype[li]) && f->lmut[li]) { rfail(GV3_RS_UNSUPPORTED); return 0; }
        return 1;
    }
    if (n->kind == RN_ASSIGN) {
        if (!rlookup_ty(f, n->name, &want, 0)) { rfail(GV3_RS_OWN); return 0; }
        if (!rint_ty(want)) { rfail(GV3_RS_OWN); return 0; }
        if (!rcheck_expr(f, n->a, depth + 1, &ta)) return 0;
        if (!rcoerce(ta, want)) { rfail(GV3_RS_TYPE); return 0; }
        n->ty = want;
        return 1;
    }
    if (n->kind == RN_RET) {
        if (!rcheck_expr(f, n->a, depth + 1, &ta)) return 0;
        if (!rcoerce(ta, f->rty)) { rfail(GV3_RS_TYPE); return 0; }
        if (saw_ret) *saw_ret = 1;
        n->ty = f->rty;
        return 1;
    }
    if (n->kind == RN_EXPR) {
        if (!rcheck_expr(f, n->a, depth + 1, &ta)) return 0;
        if (n->num) {
            if (!rcoerce(ta, f->rty)) { rfail(GV3_RS_TYPE); return 0; }
            if (saw_ret) *saw_ret = 1;
        }
        return 1;
    }
    if (n->kind == RN_IF) {
        if (!rcheck_expr(f, n->a, depth + 1, &ta)) return 0;
        if (!rcheck_stmt(f, n->b, depth + 1, saw_ret)) return 0;
        if (n->num >= 0 && !rcheck_stmt(f, (int)n->num, depth + 1, saw_ret)) return 0;
        return 1;
    }
    if (n->kind == RN_WHILE) {
        if (!rcheck_expr(f, n->a, depth + 1, &ta)) return 0;
        return rcheck_stmt(f, n->b, depth + 1, saw_ret);
    }
    if (n->kind == RN_FOR) {
        li = rfind_local(f, n->name);
        if (li < 0) { rfail(GV3_RS_OWN); return 0; }
        if (!rcheck_expr(f, n->a, depth + 1, &ta) || !rslice_ty(ta)) { rfail(GV3_RS_TYPE); return 0; }
        f->ltype[li] = rslice_elem(ta);
        n->ty = f->ltype[li];
        return rcheck_stmt(f, n->b, depth + 1, saw_ret);
    }
    rfail(GV3_RS_PARSE);
    return 0;
}

static int rcheck_fn(RFn *f)
{
    u32 i;
    int saw = 0;
    if (!ridok(f->fname) || !rint_ty(f->rty) || f->body < 0) { rfail(GV3_RS_PARSE); return 0; }
    for (i = 0; i < f->nparam; i++) {
        if (!ridok(f->pname[i])) { rfail(GV3_RS_PARSE); return 0; }
        if (!rint_ty(f->ptype[i]) && !rslice_ty(f->ptype[i])) { rfail(GV3_RS_TYPE); return 0; }
    }
    if (!rcheck_stmt(f, f->body, 0, &saw)) return 0;
    if (!saw && !rhas_ret(f, f->body, 0)) { rfail(GV3_RS_TYPE); return 0; }
    return 1;
}

static int rparse_mod(const char *src)
{
    s_have = 0;
    rz(&s_mod, sizeof s_mod);
    if (!rlex(src)) return 0;
    while (rpeek()->kind != RK_EOF) {
        if (s_mod.nfn >= GV3_RS_FN_MAX) { rfail(GV3_RS_CAPACITY); return 0; }
        if (rpeek()->kind != RK_FN) { rfail(GV3_RS_UNSUPPORTED); return 0; }
        if (!rparse_fn(&s_mod.fn[s_mod.nfn])) return 0;
        if (rfind_fn(&s_mod, s_mod.fn[s_mod.nfn].fname) >= 0 &&
            rfind_fn(&s_mod, s_mod.fn[s_mod.nfn].fname) != (int)s_mod.nfn) {
            rfail(GV3_RS_OWN);
            return 0;
        }
        {
            u32 i;
            for (i = 0; i < s_mod.nfn; i++) {
                if (reqs(s_mod.fn[i].fname, s_mod.fn[s_mod.nfn].fname)) {
                    rfail(GV3_RS_OWN);
                    return 0;
                }
            }
        }
        s_mod.nfn++;
    }
    if (!s_mod.nfn) { rfail(GV3_RS_PARSE); return 0; }
    {
        u32 i;
        for (i = 0; i < s_mod.nfn; i++) if (!rcheck_fn(&s_mod.fn[i])) return 0;
    }
    s_have = 1;
    return 1;
}

static void rb_init(RBuf *b, char *out, u32 cap)
{
    b->out = out;
    b->cap = cap;
    b->n = 0;
    b->over = 0;
    if (out && cap) out[0] = 0;
}
static int rb_put(RBuf *b, const char *s)
{
    if (!b || !s) return 0;
    while (*s) {
        if (!b->out || b->n + 1 >= b->cap) { b->over = 1; return 0; }
        b->out[b->n++] = *s++;
    }
    if (b->out && b->cap) b->out[b->n] = 0;
    return 1;
}
static int rb_i64(RBuf *b, i64 v)
{
    char t[24], u[24];
    u32 i = 24, k = 0;
    u64 x;
    int neg = 0;
    if (v < 0) {
        neg = 1;
        x = (v == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (u64)(-v);
    } else x = (u64)v;
    if (!x) t[--i] = '0';
    else while (x) { t[--i] = (char)('0' + (x % 10)); x /= 10; }
    if (neg) t[--i] = '-';
    while (i < 24) u[k++] = t[i++];
    u[k] = 0;
    return rb_put(b, u);
}

static int rem_expr(RBuf *b, const RFn *f, int id, u32 depth);
static int rem_stmt(RBuf *b, const RFn *f, int id, u32 depth, u32 indent);

static int rem_indent(RBuf *b, u32 n)
{
    while (n--) if (!rb_put(b, "    ")) return 0;
    return 1;
}

static int rem_expr(RBuf *b, const RFn *f, int id, u32 depth)
{
    const RNode *n;
    const char *op = 0;
    int arg, first;
    if (!rnode_ok(f, id) || depth > RDEPTH) return 0;
    n = &f->node[id];
    if (n->kind == RN_NUM) return rb_i64(b, n->num);
    if (n->kind == RN_VAR) return rb_put(b, n->name);
    if (n->kind == RN_UN) {
        if (n->op == RO_NOT) {
            if (!rb_put(b, "(!") || !rem_expr(b, f, n->a, depth + 1) || !rb_put(b, ")")) return 0;
            return 1;
        }
        if (n->op == RO_NEG) {
            if (!rb_put(b, "(-") || !rem_expr(b, f, n->a, depth + 1) || !rb_put(b, ")")) return 0;
            return 1;
        }
        return 0;
    }
    if (n->kind == RN_BIN || n->kind == RN_CMP || n->kind == RN_LOGIC) {
        if (n->op == RO_ADD) op = " + ";
        else if (n->op == RO_SUB) op = " - ";
        else if (n->op == RO_MUL) op = " * ";
        else if (n->op == RO_DIV) op = " / ";
        else if (n->op == RO_MOD) op = " % ";
        else if (n->op == RO_EQ) op = " == ";
        else if (n->op == RO_NE) op = " != ";
        else if (n->op == RO_LT) op = " < ";
        else if (n->op == RO_LE) op = " <= ";
        else if (n->op == RO_GT) op = " > ";
        else if (n->op == RO_GE) op = " >= ";
        else if (n->op == RO_AND) op = " && ";
        else if (n->op == RO_OR) op = " || ";
        else return 0;
        if (!rb_put(b, "(") || !rem_expr(b, f, n->a, depth + 1) || !rb_put(b, op) ||
            !rem_expr(b, f, n->b, depth + 1) || !rb_put(b, ")")) return 0;
        return 1;
    }
    if (n->kind == RN_LEN)
        return rem_expr(b, f, n->a, depth + 1) && rb_put(b, ".len()");
    if (n->kind == RN_INDEX) {
        if (!rem_expr(b, f, n->a, depth + 1) || !rb_put(b, "[") ||
            !rem_expr(b, f, n->b, depth + 1) || !rb_put(b, "]")) return 0;
        return 1;
    }
    if (n->kind == RN_CALL) {
        if (!rb_put(b, n->name) || !rb_put(b, "(")) return 0;
        arg = n->a;
        first = 1;
        while (rnode_ok(f, arg)) {
            if (!first && !rb_put(b, ", ")) return 0;
            if (!rem_expr(b, f, arg, depth + 1)) return 0;
            first = 0;
            arg = f->node[arg].c;
        }
        return rb_put(b, ")");
    }
    return 0;
}

static int rem_stmt(RBuf *b, const RFn *f, int id, u32 depth, u32 indent)
{
    const RNode *n;
    int li;
    if (!rnode_ok(f, id) || depth > RDEPTH) return 0;
    n = &f->node[id];
    if (n->kind == RN_SEQ) {
        if (!rem_stmt(b, f, n->a, depth + 1, indent)) return 0;
        if (n->c >= 0 && !rem_stmt(b, f, n->c, depth + 1, indent)) return 0;
        return 1;
    }
    if (!rem_indent(b, indent)) return 0;
    if (n->kind == RN_LET) {
        li = rfind_local(f, n->name);
        if (!rb_put(b, "let ")) return 0;
        if (n->op) { if (!rb_put(b, "mut ")) return 0; }
        if (!rb_put(b, n->name)) return 0;
        if (li >= 0 && f->ltype[li]) {
            if (!rb_put(b, ": ") || !rb_put(b, rty_name(f->ltype[li]))) return 0;
        }
        if (n->a >= 0) {
            if (!rb_put(b, " = ") || !rem_expr(b, f, n->a, depth + 1)) return 0;
        }
        return rb_put(b, ";\n");
    }
    if (n->kind == RN_ASSIGN) {
        if (!rb_put(b, n->name) || !rb_put(b, " = ") || !rem_expr(b, f, n->a, depth + 1)) return 0;
        return rb_put(b, ";\n");
    }
    if (n->kind == RN_RET) {
        if (!rb_put(b, "return ") || !rem_expr(b, f, n->a, depth + 1)) return 0;
        return rb_put(b, ";\n");
    }
    if (n->kind == RN_EXPR) {
        if (!rem_expr(b, f, n->a, depth + 1)) return 0;
        if (n->num) return rb_put(b, "\n");
        return rb_put(b, ";\n");
    }
    if (n->kind == RN_IF) {
        if (!rb_put(b, "if ") || !rem_expr(b, f, n->a, depth + 1) || !rb_put(b, " {\n")) return 0;
        if (!rem_stmt(b, f, n->b, depth + 1, indent + 1)) return 0;
        if (!rem_indent(b, indent) || !rb_put(b, "}")) return 0;
        if (n->num >= 0) {
            if (rnode_ok(f, (int)n->num) && f->node[(int)n->num].kind == RN_IF) {
                if (!rb_put(b, " else ")) return 0;
                /* else-if: emit without extra indent on the if keyword line */
                {
                    const RNode *e = &f->node[(int)n->num];
                    if (!rb_put(b, "if ") || !rem_expr(b, f, e->a, depth + 1) || !rb_put(b, " {\n")) return 0;
                    if (!rem_stmt(b, f, e->b, depth + 1, indent + 1)) return 0;
                    if (!rem_indent(b, indent) || !rb_put(b, "}")) return 0;
                    if (e->num >= 0) {
                        if (!rb_put(b, " else {\n")) return 0;
                        if (!rem_stmt(b, f, (int)e->num, depth + 1, indent + 1)) return 0;
                        if (!rem_indent(b, indent) || !rb_put(b, "}")) return 0;
                    }
                    return rb_put(b, "\n");
                }
            }
            if (!rb_put(b, " else {\n")) return 0;
            if (!rem_stmt(b, f, (int)n->num, depth + 1, indent + 1)) return 0;
            if (!rem_indent(b, indent) || !rb_put(b, "}")) return 0;
        }
        return rb_put(b, "\n");
    }
    if (n->kind == RN_WHILE) {
        if (!rb_put(b, "while ") || !rem_expr(b, f, n->a, depth + 1) || !rb_put(b, " {\n")) return 0;
        if (!rem_stmt(b, f, n->b, depth + 1, indent + 1)) return 0;
        if (!rem_indent(b, indent) || !rb_put(b, "}\n")) return 0;
        return 1;
    }
    if (n->kind == RN_FOR) {
        if (!rb_put(b, "for ") || !rb_put(b, n->name) || !rb_put(b, " in ") ||
            !rem_expr(b, f, n->a, depth + 1) || !rb_put(b, " {\n")) return 0;
        if (!rem_stmt(b, f, n->b, depth + 1, indent + 1)) return 0;
        if (!rem_indent(b, indent) || !rb_put(b, "}\n")) return 0;
        return 1;
    }
    return 0;
}

static int rem_fn(RBuf *b, const RFn *f)
{
    u32 i;
    if (!rb_put(b, "fn ") || !rb_put(b, f->fname) || !rb_put(b, "(")) return 0;
    for (i = 0; i < f->nparam; i++) {
        if (i && !rb_put(b, ", ")) return 0;
        if (!rb_put(b, f->pname[i]) || !rb_put(b, ": ") || !rb_put(b, rty_name(f->ptype[i]))) return 0;
    }
    if (!rb_put(b, ") -> ") || !rb_put(b, rty_name(f->rty)) || !rb_put(b, " {\n")) return 0;
    if (!rem_stmt(b, f, f->body, 0, 1)) return 0;
    return rb_put(b, "}\n");
}

static int rem_mod(RBuf *b)
{
    u32 i;
    for (i = 0; i < s_mod.nfn; i++) {
        if (i && !rb_put(b, "\n")) return 0;
        if (!rem_fn(b, &s_mod.fn[i])) return 0;
    }
    return !b->over;
}

static i64 ri32(i64 v)
{
    u32 u = (u32)v;
    if (u & 0x80000000u) return (i64)u - 4294967296LL;
    return (i64)u;
}

static i64 rfit(i64 v, u32 ty)
{
    if (ty == GV3_RS_TY_I32) return ri32(v);
    if (ty == GV3_RS_TY_U32 || ty == GV3_RS_TY_USIZE) return (i64)(u32)v;
    return v;
}

static int reval_expr(REval *e, int id, u32 depth, i64 *out, u32 *ty);
static int reval_stmt(REval *e, int id, u32 depth, i64 *out, int *did_ret);

static int rbind_find(const REval *e, const char *name)
{
    u32 i;
    for (i = 0; i < e->fn->nparam; i++) if (reqs(e->fn->pname[i], name)) return (int)i;
    for (i = 0; i < e->fn->nlocal; i++) if (reqs(e->fn->lname[i], name)) return (int)(e->fn->nparam + i);
    return -1;
}

static int reval_expr(REval *e, int id, u32 depth, i64 *out, u32 *ty)
{
    const RFn *f = e->fn;
    const RNode *n;
    i64 va = 0, vb = 0;
    u32 ta = 0, tb = 0;
    if (!rnode_ok(f, id) || depth > RDEPTH || e->steps++ > 1000000u) return 0;
    n = &f->node[id];
    if (n->kind == RN_NUM) { *out = n->num; if (ty) *ty = n->ty; return 1; }
    if (n->kind == RN_VAR) {
        int sl = rbind_find(e, n->name);
        if (sl < 0) return 0;
        if (rslice_ty(e->lty[sl])) { *out = 0; if (ty) *ty = e->lty[sl]; return 1; }
        *out = e->loc[sl];
        if (ty) *ty = e->lty[sl];
        return 1;
    }
    if (n->kind == RN_UN) {
        if (!reval_expr(e, n->a, depth + 1, &va, &ta)) return 0;
        if (n->op == RO_NOT) { *out = !va; if (ty) *ty = GV3_RS_TY_I32; return 1; }
        if (n->op == RO_NEG) { *out = rfit(-va, ta ? ta : n->ty); if (ty) *ty = ta; return 1; }
        return 0;
    }
    if (n->kind == RN_BIN || n->kind == RN_CMP || n->kind == RN_LOGIC) {
        if (!reval_expr(e, n->a, depth + 1, &va, &ta) || !reval_expr(e, n->b, depth + 1, &vb, &tb)) return 0;
        if (n->kind == RN_LOGIC) {
            if (n->op == RO_AND) { *out = (va && vb); if (ty) *ty = GV3_RS_TY_I32; return 1; }
            if (n->op == RO_OR) { *out = (va || vb); if (ty) *ty = GV3_RS_TY_I32; return 1; }
            return 0;
        }
        if (n->kind == RN_CMP) {
            if (n->op == RO_EQ) *out = va == vb;
            else if (n->op == RO_NE) *out = va != vb;
            else if (n->op == RO_LT) *out = va < vb;
            else if (n->op == RO_LE) *out = va <= vb;
            else if (n->op == RO_GT) *out = va > vb;
            else if (n->op == RO_GE) *out = va >= vb;
            else return 0;
            if (ty) *ty = GV3_RS_TY_I32;
            return 1;
        }
        if (n->op == RO_ADD) *out = va + vb;
        else if (n->op == RO_SUB) *out = va - vb;
        else if (n->op == RO_MUL) *out = va * vb;
        else if (n->op == RO_DIV) { if (!vb) return 0; *out = va / vb; }
        else if (n->op == RO_MOD) { if (!vb) return 0; *out = va % vb; }
        else return 0;
        *out = rfit(*out, ta ? ta : tb);
        if (ty) *ty = ta ? ta : tb;
        return 1;
    }
    if (n->kind == RN_LEN) {
        if (!e->slice) return 0;
        *out = (i64)e->nslice;
        if (ty) *ty = GV3_RS_TY_USIZE;
        return 1;
    }
    if (n->kind == RN_INDEX) {
        i64 ix = 0;
        if (!reval_expr(e, n->b, depth + 1, &ix, &tb)) return 0;
        if (ix < 0 || (u32)ix >= e->nslice || !e->slice) return 0;
        *out = e->slice[ix];
        if (ty) *ty = n->ty;
        return 1;
    }
    if (n->kind == RN_CALL) {
        int fi = rfind_fn(e->mod, n->name);
        REval sub;
        int arg;
        u32 pi = 0, ni = 0;
        i64 iv[GV3_RS_PARAM_MAX];
        const i64 *sl = 0;
        u32 ns = 0;
        i64 result = 0;
        int did = 0;
        if (fi < 0) return 0;
        rz(&sub, sizeof sub);
        arg = n->a;
        while (rnode_ok(f, arg)) {
            u32 pt = e->mod->fn[fi].ptype[pi];
            if (rslice_ty(pt)) {
                /* only support passing the current slice binding through */
                if (!e->slice) return 0;
                sl = e->slice;
                ns = e->nslice;
            } else {
                if (!reval_expr(e, arg, depth + 1, &iv[ni], &ta)) return 0;
                iv[ni] = rfit(iv[ni], pt);
                ni++;
            }
            pi++;
            arg = f->node[arg].c;
        }
        sub.fn = &e->mod->fn[fi];
        sub.mod = e->mod;
        sub.slice = sl;
        sub.nslice = ns;
        sub.slice_slot = -1;
        ni = 0;
        for (pi = 0; pi < sub.fn->nparam; pi++) {
            sub.lty[pi] = sub.fn->ptype[pi];
            if (rslice_ty(sub.fn->ptype[pi])) {
                sub.loc[pi] = 0;
                sub.slice_slot = (int)pi;
            } else sub.loc[pi] = iv[ni++];
        }
        for (pi = 0; pi < sub.fn->nlocal; pi++) {
            sub.lty[sub.fn->nparam + pi] = sub.fn->ltype[pi];
            sub.loc[sub.fn->nparam + pi] = 0;
        }
        sub.nbind = sub.fn->nparam + sub.fn->nlocal;
        if (!reval_stmt(&sub, sub.fn->body, 0, &result, &did) || !did) return 0;
        *out = rfit(result, sub.fn->rty);
        if (ty) *ty = sub.fn->rty;
        return 1;
    }
    return 0;
}

static int reval_stmt(REval *e, int id, u32 depth, i64 *out, int *did_ret)
{
    const RFn *f = e->fn;
    const RNode *n;
    i64 v = 0;
    u32 ta = 0;
    int sl;
    if (!rnode_ok(f, id) || depth > RDEPTH || e->steps++ > 1000000u) return 0;
    n = &f->node[id];
    if (n->kind == RN_SEQ) {
        if (!reval_stmt(e, n->a, depth + 1, out, did_ret)) return 0;
        if (*did_ret) return 1;
        if (n->c >= 0) return reval_stmt(e, n->c, depth + 1, out, did_ret);
        return 1;
    }
    if (n->kind == RN_LET) {
        sl = rbind_find(e, n->name);
        if (sl < 0) return 0;
        if (n->a >= 0) {
            if (!reval_expr(e, n->a, depth + 1, &v, &ta)) return 0;
            if (rslice_ty(e->lty[sl] ? e->lty[sl] : ta)) {
                e->lty[sl] = ta ? ta : e->lty[sl];
                e->loc[sl] = 0;
            } else {
                if (!e->lty[sl]) e->lty[sl] = ta ? ta : f->rty;
                e->loc[sl] = rfit(v, e->lty[sl]);
            }
        } else e->loc[sl] = 0;
        return 1;
    }
    if (n->kind == RN_ASSIGN) {
        sl = rbind_find(e, n->name);
        if (sl < 0) return 0;
        if (!reval_expr(e, n->a, depth + 1, &v, &ta)) return 0;
        e->loc[sl] = rfit(v, e->lty[sl]);
        return 1;
    }
    if (n->kind == RN_RET) {
        if (!reval_expr(e, n->a, depth + 1, &v, &ta)) return 0;
        *out = rfit(v, f->rty);
        *did_ret = 1;
        return 1;
    }
    if (n->kind == RN_EXPR) {
        if (!reval_expr(e, n->a, depth + 1, &v, &ta)) return 0;
        if (n->num) { *out = rfit(v, f->rty); *did_ret = 1; }
        return 1;
    }
    if (n->kind == RN_IF) {
        if (!reval_expr(e, n->a, depth + 1, &v, &ta)) return 0;
        if (v) return reval_stmt(e, n->b, depth + 1, out, did_ret);
        if (n->num >= 0) return reval_stmt(e, (int)n->num, depth + 1, out, did_ret);
        return 1;
    }
    if (n->kind == RN_WHILE) {
        u32 guard = 0;
        for (;;) {
            if (guard++ > 1000000u) return 0;
            if (!reval_expr(e, n->a, depth + 1, &v, &ta)) return 0;
            if (!v) return 1;
            if (!reval_stmt(e, n->b, depth + 1, out, did_ret)) return 0;
            if (*did_ret) return 1;
        }
    }
    if (n->kind == RN_FOR) {
        u32 i;
        sl = rbind_find(e, n->name);
        if (sl < 0 || !e->slice) return 0;
        for (i = 0; i < e->nslice; i++) {
            e->loc[sl] = e->slice[i];
            e->lty[sl] = n->ty ? n->ty : GV3_RS_TY_I64;
            if (!reval_stmt(e, n->b, depth + 1, out, did_ret)) return 0;
            if (*did_ret) return 1;
        }
        return 1;
    }
    return 0;
}

static int reval_fn(u32 fi, const i64 *args, u32 nargs, const i64 *slice, u32 nslice, i64 *out)
{
    REval e;
    u32 pi, ni = 0, ns = 0;
    int did = 0;
    i64 result = 0;
    if (fi >= s_mod.nfn || !out) return 0;
    rz(&e, sizeof e);
    e.fn = &s_mod.fn[fi];
    e.mod = &s_mod;
    e.slice_slot = -1;
    for (pi = 0; pi < e.fn->nparam; pi++) {
        e.lty[pi] = e.fn->ptype[pi];
        if (rslice_ty(e.fn->ptype[pi])) {
            ns++;
            if (!slice) return 0;
            e.slice = slice;
            e.nslice = nslice;
            e.slice_slot = (int)pi;
            e.loc[pi] = 0;
        } else {
            if (!args || ni >= nargs) return 0;
            e.loc[pi] = rfit(args[ni++], e.fn->ptype[pi]);
        }
    }
    if (ni != nargs) return 0;
    if (ns == 0 && (slice || nslice)) {
        /* integer-only eval with unused slice is ok if caller passed null */
    }
    if (ns && nslice > GV3_RS_SLICE_MAX) return 0;
    for (pi = 0; pi < e.fn->nlocal; pi++) {
        e.lty[e.fn->nparam + pi] = e.fn->ltype[pi];
        e.loc[e.fn->nparam + pi] = 0;
    }
    e.nbind = e.fn->nparam + e.fn->nlocal;
    if (!reval_stmt(&e, e.fn->body, 0, &result, &did) || !did) return 0;
    *out = rfit(result, e.fn->rty);
    return 1;
}

static int rown_put_fn(RBuf *b, const RFn *f)
{
    u32 i;
    if (!rb_put(b, "fn ") || !rb_put(b, f->fname) || !rb_put(b, "\n")) return 0;
    for (i = 0; i < f->nparam; i++) {
        if (!rb_put(b, "  param ") || !rb_put(b, f->pname[i]) || !rb_put(b, ": ") ||
            !rb_put(b, rty_name(f->ptype[i]))) return 0;
        if (rslice_ty(f->ptype[i])) {
            if (!rb_put(b, "  borrow shared slice; does not take ownership\n")) return 0;
        } else {
            if (!rb_put(b, "  Copy integer; owned by value in this frame\n")) return 0;
        }
    }
    for (i = 0; i < f->nlocal; i++) {
        if (!rb_put(b, "  local ") || !rb_put(b, f->lname[i])) return 0;
        if (f->ltype[i]) {
            if (!rb_put(b, ": ") || !rb_put(b, rty_name(f->ltype[i]))) return 0;
        }
        if (rslice_ty(f->ltype[i])) {
            if (!rb_put(b, "  rebound borrow of a slice; original owner unchanged\n")) return 0;
        } else {
            if (!rb_put(b, f->lmut[i] ? "  Copy integer; mutable local\n" : "  Copy integer; immutable local\n"))
                return 0;
        }
    }
    if (!rb_put(b, "  return ") || !rb_put(b, rty_name(f->rty)) ||
        !rb_put(b, "  Copy; integer result moves to the caller by value\n")) return 0;
    return 1;
}

static int rfile_exists(const char *path)
{
    DWORD a;
    if (!path || !path[0]) return 0;
    a = GetFileAttributesA(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static int rjoin(char *out, u32 cap, const char *a, const char *b)
{
    u32 n, i;
    if (!out || !cap || !a || !b) return 0;
    n = rlen(a);
    if (n + 1 >= cap) return 0;
    for (i = 0; i < n; i++) out[i] = a[i];
    if (n && out[n - 1] != '\\' && out[n - 1] != '/') {
        if (n + 1 >= cap) return 0;
        out[n++] = '\\';
    }
    i = 0;
    while (b[i] && n + 1 < cap) out[n++] = b[i++];
    out[n] = 0;
    return b[i] == 0;
}

static int rtry_path(char *path, u32 cap, const char *cand)
{
    if (!rfile_exists(cand)) return 0;
    rcopy(path, cap, cand);
    return 1;
}

int gv3_lang_rust_parse(const char *src)
{
    if (!src) return GV3_RS_ARGS;
    if (!rparse_mod(src)) return s_err ? s_err : GV3_RS_PARSE;
    return GV3_RS_OK;
}

int gv3_lang_rust_emit(const char *src, char *out, u32 cap)
{
    RBuf b;
    int rc;
    rempty(out, cap);
    if (!out || !cap) return GV3_RS_ARGS;
    rc = gv3_lang_rust_parse(src);
    if (rc != GV3_RS_OK) { rempty(out, cap); return rc; }
    rb_init(&b, out, cap);
    if (!rem_mod(&b) || b.over) { rempty(out, cap); return GV3_RS_CAPACITY; }
    return GV3_RS_OK;
}

int gv3_lang_rust_eval(const char *src, const i64 *args, u32 nargs, i64 *out)
{
    u32 i, ns = 0;
    int rc = gv3_lang_rust_parse(src);
    if (rc != GV3_RS_OK) return rc;
    if (!out || s_mod.nfn != 1) return GV3_RS_ARGS;
    for (i = 0; i < s_mod.fn[0].nparam; i++) if (rslice_ty(s_mod.fn[0].ptype[i])) ns++;
    if (ns) return GV3_RS_ARGS;
    if (s_mod.fn[0].nparam != nargs) return GV3_RS_ARGS;
    if (!reval_fn(0, args, nargs, 0, 0, out)) return GV3_RS_EVAL;
    return GV3_RS_OK;
}

int gv3_lang_rust_eval_slice(const char *src, const i64 *args, u32 nargs,
                             const i64 *slice, u32 nslice, i64 *out)
{
    u32 i, ns = 0, ni = 0;
    int rc = gv3_lang_rust_parse(src);
    if (rc != GV3_RS_OK) return rc;
    if (!out || s_mod.nfn != 1) return GV3_RS_ARGS;
    if (nslice && !slice) return GV3_RS_ARGS;
    if (nslice > GV3_RS_SLICE_MAX) return GV3_RS_CAPACITY;
    for (i = 0; i < s_mod.fn[0].nparam; i++) {
        if (rslice_ty(s_mod.fn[0].ptype[i])) ns++;
        else ni++;
    }
    if (ns != 1 || ni != nargs) return GV3_RS_ARGS;
    if (!reval_fn(0, args, nargs, slice, nslice, out)) return GV3_RS_EVAL;
    return GV3_RS_OK;
}

int gv3_lang_rust_own(const char *src, char *notes, u32 cap)
{
    RBuf b;
    u32 i;
    int rc;
    rempty(notes, cap);
    if (!notes || !cap) return GV3_RS_ARGS;
    rc = gv3_lang_rust_parse(src);
    if (rc != GV3_RS_OK) return rc;
    rb_init(&b, notes, cap);
    for (i = 0; i < s_mod.nfn; i++) {
        if (i && !rb_put(&b, "\n")) break;
        if (!rown_put_fn(&b, &s_mod.fn[i])) break;
    }
    if (b.over) { rempty(notes, cap); return GV3_RS_CAPACITY; }
    return GV3_RS_OK;
}

int gv3_lang_rust_find_rustc(char *path, u32 cap)
{
    char buf[GV3_RS_PATH];
    char home[GV3_RS_PATH];
    char cargo[GV3_RS_PATH];
    char glob[GV3_RS_PATH];
    char hit[GV3_RS_PATH];
    DWORD n;
    WIN32_FIND_DATAA fd;
    HANDLE h;
    rempty(path, cap);
    if (!path || cap < 8) return GV3_RS_ARGS;
    n = SearchPathA(0, "rustc.exe", 0, GV3_RS_PATH, buf, 0);
    if (n && n < GV3_RS_PATH && rtry_path(path, cap, buf)) return GV3_RS_OK;
    n = GetEnvironmentVariableA("CARGO_HOME", cargo, GV3_RS_PATH);
    if (n && n < GV3_RS_PATH) {
        if (rjoin(buf, GV3_RS_PATH, cargo, "bin\\rustc.exe") && rtry_path(path, cap, buf))
            return GV3_RS_OK;
    }
    n = GetEnvironmentVariableA("USERPROFILE", home, GV3_RS_PATH);
    if (n && n < GV3_RS_PATH) {
        if (rjoin(buf, GV3_RS_PATH, home, ".cargo\\bin\\rustc.exe") && rtry_path(path, cap, buf))
            return GV3_RS_OK;
        if (rjoin(glob, GV3_RS_PATH, home, ".rustup\\toolchains\\*")) {
            h = FindFirstFileA(glob, &fd);
            if (h != INVALID_HANDLE_VALUE) {
                do {
                    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && fd.cFileName[0] != '.') {
                        if (rjoin(buf, GV3_RS_PATH, home, ".rustup\\toolchains\\") &&
                            rjoin(hit, GV3_RS_PATH, buf, fd.cFileName) &&
                            rjoin(buf, GV3_RS_PATH, hit, "bin\\rustc.exe") &&
                            rtry_path(path, cap, buf)) {
                            FindClose(h);
                            return GV3_RS_OK;
                        }
                    }
                } while (FindNextFileA(h, &fd));
                FindClose(h);
            }
        }
    }
    if (rtry_path(path, cap, "C:\\Program Files\\Rust\\bin\\rustc.exe")) return GV3_RS_OK;
    if (rtry_path(path, cap, "C:\\Program Files\\rustc\\bin\\rustc.exe")) return GV3_RS_OK;
    if (rtry_path(path, cap, "C:\\Program Files (x86)\\Rust\\bin\\rustc.exe")) return GV3_RS_OK;
    if (rtry_path(path, cap, "C:\\Program Files\\Rust stable MSVC 1.0\\bin\\rustc.exe")) return GV3_RS_OK;
    rempty(path, cap);
    return GV3_RS_MISSING;
}

u32 gv3_lang_rust_nfn(void) { return s_have ? s_mod.nfn : 0; }

u32 gv3_lang_rust_fn_nparam(u32 fi)
{
    if (!s_have || fi >= s_mod.nfn) return 0;
    return s_mod.fn[fi].nparam;
}

u32 gv3_lang_rust_fn_pty(u32 fi, u32 pi)
{
    if (!s_have || fi >= s_mod.nfn || pi >= s_mod.fn[fi].nparam) return 0;
    return s_mod.fn[fi].ptype[pi];
}

u32 gv3_lang_rust_fn_rty(u32 fi)
{
    if (!s_have || fi >= s_mod.nfn) return 0;
    return s_mod.fn[fi].rty;
}

int gv3_lang_rust_fn_name(u32 fi, char *out, u32 cap)
{
    rempty(out, cap);
    if (!out || !cap || !s_have || fi >= s_mod.nfn) return GV3_RS_ARGS;
    rcopy(out, cap, s_mod.fn[fi].fname);
    return GV3_RS_OK;
}
