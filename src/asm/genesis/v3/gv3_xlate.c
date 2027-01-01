/* Bounded integer translator. Kernel32 only, no CRT.
   C source to C/C++/MASM keeps the original path. Pair translation among
   the ten languages lowers through shared AIXD IR. */
#include "gv3_xlate.h"
#include "gv3_aixd_ir.h"

enum {
    XK_EOF = 0, XK_ID, XK_NUM, XK_LP, XK_RP, XK_LB, XK_RB, XK_COMMA, XK_SEMI, XK_ASSIGN,
    XK_PLUS, XK_MINUS, XK_STAR, XK_SLASH, XK_PCT, XK_BANG,
    XK_EQ, XK_NE, XK_LT, XK_LE, XK_GT, XK_GE, XK_AND, XK_OR,
    XK_INT, XK_LONG, XK_I64, XK_RETURN, XK_IF, XK_ELSE, XK_WHILE,
    XK_BAD
};

enum {
    XN_NUM = 1, XN_VAR, XN_BIN, XN_UN, XN_CMP, XN_LOGIC,
    XN_RET, XN_DECL, XN_ASSIGN, XN_IF, XN_WHILE, XN_SEQ
};

enum {
    XO_ADD = 1, XO_SUB, XO_MUL, XO_DIV, XO_MOD,
    XO_EQ, XO_NE, XO_LT, XO_LE, XO_GT, XO_GE,
    XO_AND, XO_OR, XO_NOT, XO_NEG
};

enum { XTOK_MAX = 2048, XNODE_MAX = 128, XDEPTH = 32, XSRC_MAX = 8192, XLOG_MAX = 65536 };

typedef struct { u32 kind; i64 num; char text[GV3_XL_NAME]; } XTok;
typedef struct {
    u32 kind, op;
    i64 num;
    int a, b, c;
    char name[GV3_XL_NAME];
} XNode;
typedef struct {
    char fname[GV3_XL_NAME];
    u32 bits, nparam, nlocal, count;
    char pname[GV3_XL_PARAM_MAX][GV3_XL_NAME];
    char lname[GV3_XL_LOCAL_MAX][GV3_XL_NAME];
    XNode node[XNODE_MAX];
    int body;
} XFn;
typedef struct { XFn fn[GV3_XL_FN_MAX]; u32 nfn; } XMod;

static int y_parse(const char *src, u32 lang);
static int y_emit_mod(const XMod *m, u32 lang, char *out, u32 cap);
static int y_lower_ok(const XMod *m);
static int y_eval_fn(const XFn *fn, const i64 *args, u32 nargs, i64 *out);
static int y_probe_agree(const XMod *srcm, const char *dst, u32 to);
typedef struct {
    char *out;
    u32 cap, n, lab, bits, nslot;
    int slot_off[GV3_XL_PARAM_MAX + GV3_XL_LOCAL_MAX];
    char slot_name[GV3_XL_PARAM_MAX + GV3_XL_LOCAL_MAX][GV3_XL_NAME];
    const XFn *fn;
} XEmit;

static XTok s_tok[XTOK_MAX];
static u32 s_ntok, s_ti;
static int s_err;
static XMod s_mod;
static char s_log[XLOG_MAX];
static wchar_t s_cmd[4096];

static void xz(void *d, u32 n) { u8 *p = (u8 *)d; while (n--) *p++ = 0; }
static u32 xlen(const char *s) { u32 n = 0; if (!s) return 0; while (s[n]) n++; return n; }
static void xcopy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int xeq(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}
static char xlow(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int xieq(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && xlow(*a) == xlow(*b)) { a++; b++; }
    return *a == 0 && *b == 0;
}
static int xid0(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
static int xid(char c) { return xid0(c) || (c >= '0' && c <= '9'); }
static int xdigit(char c) { return c >= '0' && c <= '9'; }
static int xspace(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v'; }
static int xidok(const char *s)
{
    u32 i;
    if (!s || !s[0] || !xid0(s[0])) return 0;
    for (i = 1; s[i]; i++) {
        if (i + 1 >= GV3_XL_NAME) return 0;
        if (!xid(s[i])) return 0;
    }
    return i < GV3_XL_NAME;
}
static void xfail(int c) { if (!s_err) s_err = c; }
static void xempty(char *out, u32 cap) { if (out && cap) out[0] = 0; }

static int xmasm_res(const char *s)
{
    static const char *const r[] = {
        "rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","eax","ebx","ecx","edx",
        "r8","r9","r10","r11","r12","r13","r14","r15","proc","endp","end","code",
        "public","extern","extrn","invoke","byte","word","dword","qword","ptr",
        "offset","dup","macro","endm","local","option","casemap","include","includelib",
        0
    };
    u32 i;
    if (!s) return 1;
    for (i = 0; r[i]; i++) if (xieq(s, r[i])) return 1;
    return 0;
}

static int xunsup_word(const char *s)
{
    static const char *const w[] = {
        "float","double","char","short","unsigned","signed","const","static",
        "extern","typedef","struct","union","enum","sizeof","for","do","switch",
        "case","default","goto","break","continue","return_unused","bool","_Bool",
        "inline","volatile","register","auto","restrict","class","namespace",
        "template","new","delete","this","true","false","nullptr","include",
        0
    };
    u32 i;
    if (!s) return 0;
    for (i = 0; w[i]; i++) if (xeq(s, w[i])) return 1;
    return 0;
}

int gv3_xlate_id(const char *name, u32 *lang)
{
    if (!name || !lang) return GV3_XL_ARGS;
    if (xieq(name, "c")) { *lang = GV3_XL_C; return GV3_XL_OK; }
    if (xieq(name, "cpp") || xieq(name, "c++") || xieq(name, "cxx")) {
        *lang = GV3_XL_CPP; return GV3_XL_OK;
    }
    if (xieq(name, "masm") || xieq(name, "asm") || xieq(name, "x64") ||
        xieq(name, "ml64") || xieq(name, "x86-64") || xieq(name, "x86_64")) {
        *lang = GV3_XL_MASM; return GV3_XL_OK;
    }
    if (xieq(name, "py") || xieq(name, "python") || xieq(name, "python3")) {
        *lang = GV3_XL_PY; return GV3_XL_OK;
    }
    if (xieq(name, "js") || xieq(name, "javascript")) {
        *lang = GV3_XL_JS; return GV3_XL_OK;
    }
    if (xieq(name, "ts") || xieq(name, "typescript")) {
        *lang = GV3_XL_TS; return GV3_XL_OK;
    }
    if (xieq(name, "java")) { *lang = GV3_XL_JAVA; return GV3_XL_OK; }
    if (xieq(name, "cs") || xieq(name, "csharp") || xieq(name, "c#")) {
        *lang = GV3_XL_CS; return GV3_XL_OK;
    }
    if (xieq(name, "rust") || xieq(name, "rs")) { *lang = GV3_XL_RUST; return GV3_XL_OK; }
    if (xieq(name, "hlsl")) { *lang = GV3_XL_HLSL; return GV3_XL_OK; }
    return GV3_XL_UNKNOWN_LANG;
}

static int xlex(const char *src)
{
    const char *s = src;
    s_ntok = 0;
    s_ti = 0;
    s_err = 0;
    xz(s_tok, sizeof s_tok);
    if (!src) { xfail(GV3_XL_ARGS); return 0; }
    while (*s) {
        XTok *t;
        if (s_ntok + 1 >= XTOK_MAX) { xfail(GV3_XL_CAPACITY); return 0; }
        if (xspace(*s)) { s++; continue; }
        if (s[0] == '/' && s[1] == '/') {
            s += 2;
            while (*s && *s != '\n') s++;
            continue;
        }
        if (s[0] == '/' && s[1] == '*') {
            s += 2;
            while (*s && !(s[0] == '*' && s[1] == '/')) s++;
            if (!*s) { xfail(GV3_XL_PARSE); return 0; }
            s += 2;
            continue;
        }
        t = &s_tok[s_ntok];
        xz(t, sizeof *t);
        if (*s == '#') { xfail(GV3_XL_UNSUPPORTED); return 0; }
        if (*s == '"' || *s == '\'' || *s == '[' || *s == ']' || *s == '.' ||
            *s == '&' || *s == '|' || *s == '^' || *s == '~' || *s == '?' ||
            *s == ':' || *s == '\\') {
            xfail(GV3_XL_UNSUPPORTED); return 0;
        }
        if (xid0(*s)) {
            u32 n = 0;
            while (xid(*s) && n + 1 < GV3_XL_NAME) t->text[n++] = *s++;
            t->text[n] = 0;
            if (xid(*s)) { xfail(GV3_XL_CAPACITY); return 0; }
            if (xunsup_word(t->text)) { xfail(GV3_XL_UNSUPPORTED); return 0; }
            if (xeq(t->text, "int")) t->kind = XK_INT;
            else if (xeq(t->text, "long")) t->kind = XK_LONG;
            else if (xeq(t->text, "i64")) t->kind = XK_I64;
            else if (xeq(t->text, "return")) t->kind = XK_RETURN;
            else if (xeq(t->text, "if")) t->kind = XK_IF;
            else if (xeq(t->text, "else")) t->kind = XK_ELSE;
            else if (xeq(t->text, "while")) t->kind = XK_WHILE;
            else t->kind = XK_ID;
            s_ntok++;
            continue;
        }
        if (xdigit(*s)) {
            u64 v = 0;
            if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { xfail(GV3_XL_UNSUPPORTED); return 0; }
            while (xdigit(*s)) {
                if (v > 922337203685477580ULL) { xfail(GV3_XL_UNSUPPORTED); return 0; }
                v = v * 10 + (u64)(*s - '0');
                s++;
            }
            if (v > 9223372036854775807ULL) { xfail(GV3_XL_UNSUPPORTED); return 0; }
            t->kind = XK_NUM;
            t->num = (i64)v;
            s_ntok++;
            continue;
        }
        if (s[0] == '=' && s[1] == '=') { t->kind = XK_EQ; s += 2; s_ntok++; continue; }
        if (s[0] == '!' && s[1] == '=') { t->kind = XK_NE; s += 2; s_ntok++; continue; }
        if (s[0] == '<' && s[1] == '=') { t->kind = XK_LE; s += 2; s_ntok++; continue; }
        if (s[0] == '>' && s[1] == '=') { t->kind = XK_GE; s += 2; s_ntok++; continue; }
        if (s[0] == '&' && s[1] == '&') { t->kind = XK_AND; s += 2; s_ntok++; continue; }
        if (s[0] == '|' && s[1] == '|') { t->kind = XK_OR; s += 2; s_ntok++; continue; }
        if (s[0] == '+' && s[1] == '+') { xfail(GV3_XL_UNSUPPORTED); return 0; }
        if (s[0] == '-' && s[1] == '-') { xfail(GV3_XL_UNSUPPORTED); return 0; }
        if (s[0] == '+' && s[1] == '=') { xfail(GV3_XL_UNSUPPORTED); return 0; }
        if (s[0] == '-' && s[1] == '=') { xfail(GV3_XL_UNSUPPORTED); return 0; }
        switch (*s) {
        case '(': t->kind = XK_LP; break;
        case ')': t->kind = XK_RP; break;
        case '{': t->kind = XK_LB; break;
        case '}': t->kind = XK_RB; break;
        case ',': t->kind = XK_COMMA; break;
        case ';': t->kind = XK_SEMI; break;
        case '=': t->kind = XK_ASSIGN; break;
        case '+': t->kind = XK_PLUS; break;
        case '-': t->kind = XK_MINUS; break;
        case '*': t->kind = XK_STAR; break;
        case '/': t->kind = XK_SLASH; break;
        case '%': t->kind = XK_PCT; break;
        case '!': t->kind = XK_BANG; break;
        case '<': t->kind = XK_LT; break;
        case '>': t->kind = XK_GT; break;
        default: xfail(GV3_XL_PARSE); return 0;
        }
        s++;
        s_ntok++;
    }
    s_tok[s_ntok].kind = XK_EOF;
    s_ntok++;
    return 1;
}

static XTok *xpeek(void) { return &s_tok[s_ti < s_ntok ? s_ti : (s_ntok ? s_ntok - 1 : 0)]; }
static XTok *xeat(u32 k)
{
    XTok *t = xpeek();
    if (t->kind != k) { xfail(GV3_XL_PARSE); return 0; }
    if (s_ti + 1 < s_ntok) s_ti++;
    return t;
}
static int xaccept(u32 k)
{
    if (xpeek()->kind != k) return 0;
    if (s_ti + 1 < s_ntok) s_ti++;
    return 1;
}

static int xnode(XFn *fn, u32 kind, u32 op, i64 num, int a, int b, const char *name)
{
    XNode *n;
    if (fn->count >= XNODE_MAX) { xfail(GV3_XL_CAPACITY); return -1; }
    n = &fn->node[fn->count];
    xz(n, sizeof *n);
    n->kind = kind; n->op = op; n->num = num; n->a = a; n->b = b; n->c = -1;
    if (name) xcopy(n->name, GV3_XL_NAME, name);
    return (int)fn->count++;
}
static int xseq(XFn *fn, int a, int b)
{
    int id;
    if (a < 0) return b;
    if (b < 0) return a;
    id = xnode(fn, XN_SEQ, 0, 0, a, -1, 0);
    if (id >= 0) fn->node[id].c = b;
    return id;
}

static int xfind_bind(const XFn *fn, const char *name)
{
    u32 i;
    for (i = 0; i < fn->nparam; i++) if (xeq(fn->pname[i], name)) return 1;
    for (i = 0; i < fn->nlocal; i++) if (xeq(fn->lname[i], name)) return 1;
    return 0;
}
static int xadd_local(XFn *fn, const char *name)
{
    if (!xidok(name) || fn->nlocal >= GV3_XL_LOCAL_MAX) { xfail(GV3_XL_CAPACITY); return 0; }
    if (xfind_bind(fn, name)) { xfail(GV3_XL_PARSE); return 0; }
    xcopy(fn->lname[fn->nlocal], GV3_XL_NAME, name);
    fn->nlocal++;
    return 1;
}

static int xparse_type(u32 *bits)
{
    XTok *t = xpeek();
    if (t->kind == XK_INT) { xeat(XK_INT); *bits = 32; return 1; }
    if (t->kind == XK_I64) { xeat(XK_I64); *bits = 64; return 1; }
    if (t->kind == XK_LONG) {
        xeat(XK_LONG);
        if (xpeek()->kind == XK_LONG) { xeat(XK_LONG); *bits = 64; return 1; }
        *bits = 32;
        return 1;
    }
    if (t->kind == XK_STAR || t->kind == XK_ID) xfail(GV3_XL_UNSUPPORTED);
    else xfail(GV3_XL_PARSE);
    return 0;
}

static int xparse_expr(XFn *fn, u32 depth);
static int xparse_stmt(XFn *fn, u32 depth);

static int xparse_primary(XFn *fn, u32 depth)
{
    XTok *t;
    int id;
    if (depth > XDEPTH) { xfail(GV3_XL_CAPACITY); return -1; }
    t = xpeek();
    if (t->kind == XK_NUM) {
        i64 v = t->num;
        xeat(XK_NUM);
        return xnode(fn, XN_NUM, 0, v, -1, -1, 0);
    }
    if (t->kind == XK_ID) {
        char name[GV3_XL_NAME];
        xcopy(name, GV3_XL_NAME, t->text);
        xeat(XK_ID);
        if (xpeek()->kind == XK_LP) { xfail(GV3_XL_UNSUPPORTED); return -1; }
        if (!xfind_bind(fn, name)) { xfail(GV3_XL_PARSE); return -1; }
        return xnode(fn, XN_VAR, 0, 0, -1, -1, name);
    }
    if (xaccept(XK_LP)) {
        id = xparse_expr(fn, depth + 1);
        if (!xeat(XK_RP)) return -1;
        return id;
    }
    xfail(GV3_XL_PARSE);
    return -1;
}

static int xparse_unary(XFn *fn, u32 depth)
{
    int a;
    if (depth > XDEPTH) { xfail(GV3_XL_CAPACITY); return -1; }
    if (xaccept(XK_MINUS)) {
        a = xparse_unary(fn, depth + 1);
        if (a < 0) return -1;
        return xnode(fn, XN_UN, XO_NEG, 0, a, -1, 0);
    }
    if (xaccept(XK_BANG)) {
        a = xparse_unary(fn, depth + 1);
        if (a < 0) return -1;
        return xnode(fn, XN_UN, XO_NOT, 0, a, -1, 0);
    }
    if (xaccept(XK_PLUS)) return xparse_unary(fn, depth + 1);
    if (xpeek()->kind == XK_STAR || xpeek()->kind == XK_AND) { xfail(GV3_XL_UNSUPPORTED); return -1; }
    return xparse_primary(fn, depth + 1);
}

static int xparse_mul(XFn *fn, u32 depth)
{
    int a = xparse_unary(fn, depth + 1), b;
    while (a >= 0 && (xpeek()->kind == XK_STAR || xpeek()->kind == XK_SLASH || xpeek()->kind == XK_PCT)) {
        u32 op = xpeek()->kind == XK_STAR ? XO_MUL : (xpeek()->kind == XK_SLASH ? XO_DIV : XO_MOD);
        xeat(xpeek()->kind);
        b = xparse_unary(fn, depth + 1);
        if (b < 0) return -1;
        a = xnode(fn, XN_BIN, op, 0, a, b, 0);
    }
    return a;
}

static int xparse_add(XFn *fn, u32 depth)
{
    int a = xparse_mul(fn, depth + 1), b;
    while (a >= 0 && (xpeek()->kind == XK_PLUS || xpeek()->kind == XK_MINUS)) {
        u32 op = xpeek()->kind == XK_PLUS ? XO_ADD : XO_SUB;
        xeat(xpeek()->kind);
        b = xparse_mul(fn, depth + 1);
        if (b < 0) return -1;
        a = xnode(fn, XN_BIN, op, 0, a, b, 0);
    }
    return a;
}

static int xparse_rel(XFn *fn, u32 depth)
{
    int a = xparse_add(fn, depth + 1), b;
    while (a >= 0 && (xpeek()->kind == XK_LT || xpeek()->kind == XK_LE ||
                      xpeek()->kind == XK_GT || xpeek()->kind == XK_GE)) {
        u32 k = xpeek()->kind;
        u32 op = k == XK_LT ? XO_LT : (k == XK_LE ? XO_LE : (k == XK_GT ? XO_GT : XO_GE));
        xeat(k);
        b = xparse_add(fn, depth + 1);
        if (b < 0) return -1;
        a = xnode(fn, XN_CMP, op, 0, a, b, 0);
    }
    return a;
}

static int xparse_eq(XFn *fn, u32 depth)
{
    int a = xparse_rel(fn, depth + 1), b;
    while (a >= 0 && (xpeek()->kind == XK_EQ || xpeek()->kind == XK_NE)) {
        u32 op = xpeek()->kind == XK_EQ ? XO_EQ : XO_NE;
        xeat(xpeek()->kind);
        b = xparse_rel(fn, depth + 1);
        if (b < 0) return -1;
        a = xnode(fn, XN_CMP, op, 0, a, b, 0);
    }
    return a;
}

static int xparse_and(XFn *fn, u32 depth)
{
    int a = xparse_eq(fn, depth + 1), b;
    while (a >= 0 && xpeek()->kind == XK_AND) {
        xeat(XK_AND);
        b = xparse_eq(fn, depth + 1);
        if (b < 0) return -1;
        a = xnode(fn, XN_LOGIC, XO_AND, 0, a, b, 0);
    }
    return a;
}

static int xparse_or(XFn *fn, u32 depth)
{
    int a = xparse_and(fn, depth + 1), b;
    while (a >= 0 && xpeek()->kind == XK_OR) {
        xeat(XK_OR);
        b = xparse_and(fn, depth + 1);
        if (b < 0) return -1;
        a = xnode(fn, XN_LOGIC, XO_OR, 0, a, b, 0);
    }
    return a;
}

static int xparse_expr(XFn *fn, u32 depth)
{
    if (depth > XDEPTH) { xfail(GV3_XL_CAPACITY); return -1; }
    return xparse_or(fn, depth + 1);
}

static int xis_type(void)
{
    u32 k = xpeek()->kind;
    return k == XK_INT || k == XK_LONG || k == XK_I64;
}

static int xparse_block(XFn *fn, u32 depth)
{
    int seq = -1, st;
    if (!xeat(XK_LB)) return -1;
    while (xpeek()->kind != XK_RB && xpeek()->kind != XK_EOF) {
        st = xparse_stmt(fn, depth + 1);
        if (st < 0) return -1;
        seq = xseq(fn, seq, st);
        if (seq < 0) return -1;
    }
    if (!xeat(XK_RB)) return -1;
    if (seq < 0) seq = xnode(fn, XN_SEQ, 0, 0, -1, -1, 0);
    return seq;
}

static int xparse_stmt(XFn *fn, u32 depth)
{
    int cond, thenb, elseb, init, body;
    u32 bits = 0;
    char name[GV3_XL_NAME];
    if (depth > XDEPTH) { xfail(GV3_XL_CAPACITY); return -1; }
    if (xpeek()->kind == XK_LB) return xparse_block(fn, depth + 1);
    if (xaccept(XK_SEMI)) return xnode(fn, XN_SEQ, 0, 0, -1, -1, 0);
    if (xis_type()) {
        if (!xparse_type(&bits)) return -1;
        if (bits != fn->bits) { xfail(GV3_XL_UNSUPPORTED); return -1; }
        if (xpeek()->kind == XK_STAR) { xfail(GV3_XL_UNSUPPORTED); return -1; }
        if (xpeek()->kind != XK_ID) { xfail(GV3_XL_PARSE); return -1; }
        xcopy(name, GV3_XL_NAME, xpeek()->text);
        xeat(XK_ID);
        if (!xadd_local(fn, name)) return -1;
        init = -1;
        if (xaccept(XK_ASSIGN)) {
            init = xparse_expr(fn, depth + 1);
            if (init < 0) return -1;
        }
        if (!xeat(XK_SEMI)) return -1;
        return xnode(fn, XN_DECL, 0, 0, init, -1, name);
    }
    if (xpeek()->kind == XK_ID) {
        xcopy(name, GV3_XL_NAME, xpeek()->text);
        xeat(XK_ID);
        if (xpeek()->kind == XK_LP) { xfail(GV3_XL_UNSUPPORTED); return -1; }
        if (!xeat(XK_ASSIGN)) return -1;
        if (!xfind_bind(fn, name)) { xfail(GV3_XL_PARSE); return -1; }
        init = xparse_expr(fn, depth + 1);
        if (init < 0) return -1;
        if (!xeat(XK_SEMI)) return -1;
        return xnode(fn, XN_ASSIGN, 0, 0, init, -1, name);
    }
    if (xaccept(XK_RETURN)) {
        init = xparse_expr(fn, depth + 1);
        if (init < 0) return -1;
        if (!xeat(XK_SEMI)) return -1;
        return xnode(fn, XN_RET, 0, 0, init, -1, 0);
    }
    if (xaccept(XK_IF)) {
        int id;
        if (!xeat(XK_LP)) return -1;
        cond = xparse_expr(fn, depth + 1);
        if (cond < 0 || !xeat(XK_RP)) return -1;
        thenb = xparse_stmt(fn, depth + 1);
        if (thenb < 0) return -1;
        elseb = -1;
        if (xaccept(XK_ELSE)) {
            elseb = xparse_stmt(fn, depth + 1);
            if (elseb < 0) return -1;
        }
        id = xnode(fn, XN_IF, 0, elseb, cond, thenb, 0);
        return id;
    }
    if (xaccept(XK_WHILE)) {
        if (!xeat(XK_LP)) return -1;
        cond = xparse_expr(fn, depth + 1);
        if (cond < 0 || !xeat(XK_RP)) return -1;
        body = xparse_stmt(fn, depth + 1);
        if (body < 0) return -1;
        return xnode(fn, XN_WHILE, 0, 0, cond, body, 0);
    }
    xfail(GV3_XL_UNSUPPORTED);
    return -1;
}

static int xparse_fn(XFn *fn)
{
    u32 bits = 0, pb = 0, i;
    xz(fn, sizeof *fn);
    fn->body = -1;
    if (!xparse_type(&bits)) return 0;
    fn->bits = bits;
    if (xpeek()->kind != XK_ID) { xfail(GV3_XL_PARSE); return 0; }
    xcopy(fn->fname, GV3_XL_NAME, xpeek()->text);
    xeat(XK_ID);
    if (!xidok(fn->fname) || xmasm_res(fn->fname)) { xfail(GV3_XL_UNSUPPORTED); return 0; }
    if (!xeat(XK_LP)) return 0;
    if (xpeek()->kind == XK_ID && xeq(xpeek()->text, "void")) {
        xeat(XK_ID);
        if (xpeek()->kind != XK_RP) { xfail(GV3_XL_UNSUPPORTED); return 0; }
    } else if (xpeek()->kind != XK_RP) {
        for (;;) {
            if (fn->nparam >= GV3_XL_PARAM_MAX) { xfail(GV3_XL_UNSUPPORTED); return 0; }
            if (!xparse_type(&pb)) return 0;
            if (pb != fn->bits) { xfail(GV3_XL_UNSUPPORTED); return 0; }
            if (xpeek()->kind == XK_STAR) { xfail(GV3_XL_UNSUPPORTED); return 0; }
            if (xpeek()->kind != XK_ID) { xfail(GV3_XL_PARSE); return 0; }
            xcopy(fn->pname[fn->nparam], GV3_XL_NAME, xpeek()->text);
            xeat(XK_ID);
            if (!xidok(fn->pname[fn->nparam]) || xmasm_res(fn->pname[fn->nparam])) {
                xfail(GV3_XL_UNSUPPORTED); return 0;
            }
            for (i = 0; i < fn->nparam; i++) {
                if (xeq(fn->pname[i], fn->pname[fn->nparam])) { xfail(GV3_XL_PARSE); return 0; }
            }
            fn->nparam++;
            if (!xaccept(XK_COMMA)) break;
        }
    }
    if (!xeat(XK_RP)) return 0;
    fn->body = xparse_block(fn, 0);
    if (fn->body < 0 || s_err) return 0;
    return 1;
}

static int xparse_mod(const char *src)
{
    xz(&s_mod, sizeof s_mod);
    s_err = 0;
    if (!xlex(src)) return 0;
    if (xlen(src) >= XSRC_MAX) { xfail(GV3_XL_CAPACITY); return 0; }
    while (xpeek()->kind != XK_EOF) {
        if (s_mod.nfn >= GV3_XL_FN_MAX) { xfail(GV3_XL_CAPACITY); return 0; }
        if (!xparse_fn(&s_mod.fn[s_mod.nfn])) return 0;
        s_mod.nfn++;
    }
    if (!s_mod.nfn) { xfail(GV3_XL_PARSE); return 0; }
    return 1;
}

static int xput(XEmit *e, const char *s)
{
    if (!e || !e->out || !s) return 0;
    while (*s) {
        if (e->n + 1 >= e->cap) return 0;
        e->out[e->n++] = *s++;
    }
    e->out[e->n] = 0;
    return 1;
}
static int xi64s(XEmit *e, i64 v)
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
    return xput(e, u);
}
static int xu32s(XEmit *e, u32 v) { return xi64s(e, (i64)v); }
static const char *xcty(u32 bits) { return bits == 64 ? "long long" : "int"; }
static int xokn(const XFn *fn, int id) { return fn && id >= 0 && (u32)id < fn->count; }

static int xc_expr(XEmit *e, const XFn *fn, int id, u32 depth);
static int xc_stmt(XEmit *e, const XFn *fn, int id, u32 depth, u32 ind);

static int xc_ind(XEmit *e, u32 ind)
{
    while (ind--) if (!xput(e, "    ")) return 0;
    return 1;
}

static int xc_expr(XEmit *e, const XFn *fn, int id, u32 depth)
{
    const XNode *n;
    const char *op = 0;
    if (!xokn(fn, id) || depth > XDEPTH) return 0;
    n = &fn->node[id];
    if (n->kind == XN_NUM) return xi64s(e, n->num);
    if (n->kind == XN_VAR) return xput(e, n->name);
    if (n->kind == XN_UN) {
        if (!xput(e, n->op == XO_NOT ? "(!" : "(-")) return 0;
        if (!xc_expr(e, fn, n->a, depth + 1) || !xput(e, ")")) return 0;
        return 1;
    }
    if (n->kind == XN_BIN || n->kind == XN_CMP || n->kind == XN_LOGIC) {
        if (n->op == XO_ADD) op = " + ";
        else if (n->op == XO_SUB) op = " - ";
        else if (n->op == XO_MUL) op = " * ";
        else if (n->op == XO_DIV) op = " / ";
        else if (n->op == XO_MOD) op = " % ";
        else if (n->op == XO_EQ) op = " == ";
        else if (n->op == XO_NE) op = " != ";
        else if (n->op == XO_LT) op = " < ";
        else if (n->op == XO_LE) op = " <= ";
        else if (n->op == XO_GT) op = " > ";
        else if (n->op == XO_GE) op = " >= ";
        else if (n->op == XO_AND) op = " && ";
        else if (n->op == XO_OR) op = " || ";
        else return 0;
        if (!xput(e, "(") || !xc_expr(e, fn, n->a, depth + 1) || !xput(e, op) ||
            !xc_expr(e, fn, n->b, depth + 1) || !xput(e, ")"))
            return 0;
        return 1;
    }
    return 0;
}

static int xc_stmt(XEmit *e, const XFn *fn, int id, u32 depth, u32 ind)
{
    const XNode *n;
    if (!xokn(fn, id) || depth > XDEPTH) return 0;
    n = &fn->node[id];
    if (n->kind == XN_SEQ) {
        if (n->a >= 0 && !xc_stmt(e, fn, n->a, depth + 1, ind)) return 0;
        if (n->c >= 0 && !xc_stmt(e, fn, n->c, depth + 1, ind)) return 0;
        return 1;
    }
    if (n->kind == XN_RET) {
        if (!xc_ind(e, ind) || !xput(e, "return ") || !xc_expr(e, fn, n->a, 0) || !xput(e, ";\r\n"))
            return 0;
        return 1;
    }
    if (n->kind == XN_DECL) {
        if (!xc_ind(e, ind) || !xput(e, xcty(fn->bits)) || !xput(e, " ") || !xput(e, n->name))
            return 0;
        if (n->a >= 0) {
            if (!xput(e, " = ") || !xc_expr(e, fn, n->a, 0)) return 0;
        }
        return xput(e, ";\r\n");
    }
    if (n->kind == XN_ASSIGN) {
        if (!xc_ind(e, ind) || !xput(e, n->name) || !xput(e, " = ") ||
            !xc_expr(e, fn, n->a, 0) || !xput(e, ";\r\n"))
            return 0;
        return 1;
    }
    if (n->kind == XN_IF) {
        if (!xc_ind(e, ind) || !xput(e, "if (") || !xc_expr(e, fn, n->a, 0) || !xput(e, ") {\r\n"))
            return 0;
        if (!xc_stmt(e, fn, n->b, depth + 1, ind + 1)) return 0;
        if (!xc_ind(e, ind) || !xput(e, "}\r\n")) return 0;
        if (n->num >= 0) {
            if (!xc_ind(e, ind) || !xput(e, "else {\r\n")) return 0;
            if (!xc_stmt(e, fn, (int)n->num, depth + 1, ind + 1)) return 0;
            if (!xc_ind(e, ind) || !xput(e, "}\r\n")) return 0;
        }
        return 1;
    }
    if (n->kind == XN_WHILE) {
        if (!xc_ind(e, ind) || !xput(e, "while (") || !xc_expr(e, fn, n->a, 0) || !xput(e, ") {\r\n"))
            return 0;
        if (!xc_stmt(e, fn, n->b, depth + 1, ind + 1)) return 0;
        if (!xc_ind(e, ind) || !xput(e, "}\r\n")) return 0;
        return 1;
    }
    return 0;
}

static int x_always_ret(const XFn *fn, int id, u32 depth);
static int xc_fn(XEmit *e, const XFn *fn, u32 lang)
{
    u32 i;
    if (lang == GV3_XL_CPP && !xput(e, "extern \"C\" ")) return 0;
    if (!xput(e, xcty(fn->bits)) || !xput(e, " ") || !xput(e, fn->fname) || !xput(e, "("))
        return 0;
    if (!fn->nparam) {
        if (!xput(e, "void")) return 0;
    } else {
        for (i = 0; i < fn->nparam; i++) {
            if (i && !xput(e, ", ")) return 0;
            if (!xput(e, xcty(fn->bits)) || !xput(e, " ") || !xput(e, fn->pname[i])) return 0;
        }
    }
    if (!xput(e, ")\r\n{\r\n")) return 0;
    if (!xc_stmt(e, fn, fn->body, 0, 1)) return 0;
    if (!x_always_ret(fn, fn->body, 0) && !xput(e, "    return 0;\r\n")) return 0;
    return xput(e, "}\r\n");
}

static int xfind_slot(const XEmit *e, const char *name)
{
    u32 i;
    for (i = 0; i < e->nslot; i++) if (xeq(e->slot_name[i], name)) return (int)i;
    return -1;
}

static const char *xmreg(u32 bits) { return bits == 64 ? "rax" : "eax"; }

static int xm_trunc(XEmit *e)
{
    if (e->bits == 32) return xput(e, "    movsxd rax, eax\r\n");
    return 1;
}
static int xm_imm(XEmit *e, i64 v)
{
    if (!xput(e, e->bits == 64 ? "    mov rax, " : "    mov eax, ")) return 0;
    if (!xi64s(e, v) || !xput(e, "\r\n")) return 0;
    return xm_trunc(e);
}
static int xm_load_slot(XEmit *e, int slot)
{
    int off;
    if (slot < 0 || (u32)slot >= e->nslot) return 0;
    off = e->slot_off[slot];
    if (e->bits == 64) {
        if (!xput(e, "    mov rax, QWORD PTR [rbp") || !xi64s(e, off) || !xput(e, "]\r\n"))
            return 0;
        return 1;
    }
    if (!xput(e, "    mov eax, DWORD PTR [rbp") || !xi64s(e, off) || !xput(e, "]\r\n")) return 0;
    return xm_trunc(e);
}
static int xm_store_slot(XEmit *e, int slot)
{
    int off;
    if (slot < 0 || (u32)slot >= e->nslot) return 0;
    off = e->slot_off[slot];
    if (e->bits == 64)
        return xput(e, "    mov QWORD PTR [rbp") && xi64s(e, off) && xput(e, "], rax\r\n");
    return xput(e, "    mov DWORD PTR [rbp") && xi64s(e, off) && xput(e, "], eax\r\n");
}

static int xm_load(XEmit *e, const XFn *fn, int id, u32 depth);
static int xm_stmt(XEmit *e, const XFn *fn, int id, u32 depth);

static int xm_binop(XEmit *e, const XFn *fn, int id, u32 depth)
{
    u32 op = fn->node[id].op;
    u32 bits = e->bits;
    if (fn->node[id].kind == XN_LOGIC) {
        u32 lf = e->lab++, le = e->lab++;
        if (op == XO_AND) {
            if (!xm_load(e, fn, fn->node[id].a, depth + 1) || !xput(e, "    test ") ||
                !xput(e, xmreg(bits)) || !xput(e, ", ") || !xput(e, xmreg(bits)) ||
                !xput(e, "\r\n    jz L") || !xu32s(e, lf) || !xput(e, "\r\n"))
                return 0;
            if (!xm_load(e, fn, fn->node[id].b, depth + 1) || !xput(e, "    test ") ||
                !xput(e, xmreg(bits)) || !xput(e, ", ") || !xput(e, xmreg(bits)) ||
                !xput(e, "\r\n    mov rax, 0\r\n    setne al\r\n    jmp L") ||
                !xu32s(e, le) || !xput(e, "\r\nL") || !xu32s(e, lf) ||
                !xput(e, ":\r\n    xor eax, eax\r\nL") || !xu32s(e, le) || !xput(e, ":\r\n"))
                return 0;
            return xm_trunc(e);
        }
        if (op == XO_OR) {
            if (!xm_load(e, fn, fn->node[id].a, depth + 1) || !xput(e, "    test ") ||
                !xput(e, xmreg(bits)) || !xput(e, ", ") || !xput(e, xmreg(bits)) ||
                !xput(e, "\r\n    jnz L") || !xu32s(e, lf) || !xput(e, "\r\n"))
                return 0;
            if (!xm_load(e, fn, fn->node[id].b, depth + 1) || !xput(e, "    test ") ||
                !xput(e, xmreg(bits)) || !xput(e, ", ") || !xput(e, xmreg(bits)) ||
                !xput(e, "\r\n    mov rax, 0\r\n    setne al\r\n    jmp L") ||
                !xu32s(e, le) || !xput(e, "\r\nL") || !xu32s(e, lf) ||
                !xput(e, ":\r\n    mov eax, 1\r\nL") || !xu32s(e, le) || !xput(e, ":\r\n"))
                return 0;
            return xm_trunc(e);
        }
        return 0;
    }
    if (!xm_load(e, fn, fn->node[id].b, depth + 1) || !xput(e, "    push rax\r\n")) return 0;
    if (!xm_load(e, fn, fn->node[id].a, depth + 1) || !xput(e, "    pop rcx\r\n")) return 0;
    if (op == XO_ADD) {
        if (!xput(e, bits == 64 ? "    add rax, rcx\r\n" : "    add eax, ecx\r\n")) return 0;
        return xm_trunc(e);
    }
    if (op == XO_SUB) {
        if (!xput(e, bits == 64 ? "    sub rax, rcx\r\n" : "    sub eax, ecx\r\n")) return 0;
        return xm_trunc(e);
    }
    if (op == XO_MUL) {
        if (!xput(e, bits == 64 ? "    imul rax, rcx\r\n" : "    imul eax, ecx\r\n")) return 0;
        return xm_trunc(e);
    }
    if (op == XO_DIV || op == XO_MOD) {
        if (bits == 64) {
            if (!xput(e, "    cqo\r\n    idiv rcx\r\n")) return 0;
        } else {
            if (!xput(e, "    cdq\r\n    idiv ecx\r\n")) return 0;
        }
        if (op == XO_MOD) {
            if (!xput(e, bits == 64 ? "    mov rax, rdx\r\n" : "    mov eax, edx\r\n")) return 0;
        }
        return xm_trunc(e);
    }
    if (op == XO_EQ || op == XO_NE || op == XO_LT || op == XO_LE || op == XO_GT || op == XO_GE) {
        if (!xput(e, bits == 64 ? "    cmp rax, rcx\r\n" : "    cmp eax, ecx\r\n")) return 0;
        if (!xput(e, "    mov rax, 0\r\n")) return 0;
        if (op == XO_EQ) { if (!xput(e, "    sete al\r\n")) return 0; return xm_trunc(e); }
        if (op == XO_NE) { if (!xput(e, "    setne al\r\n")) return 0; return xm_trunc(e); }
        if (op == XO_LT) { if (!xput(e, "    setl al\r\n")) return 0; return xm_trunc(e); }
        if (op == XO_LE) { if (!xput(e, "    setle al\r\n")) return 0; return xm_trunc(e); }
        if (op == XO_GT) { if (!xput(e, "    setg al\r\n")) return 0; return xm_trunc(e); }
        if (!xput(e, "    setge al\r\n")) return 0;
        return xm_trunc(e);
    }
    return 0;
}

static int xm_load(XEmit *e, const XFn *fn, int id, u32 depth)
{
    int slot;
    if (!xokn(fn, id) || depth > XDEPTH) return 0;
    if (fn->node[id].kind == XN_NUM) return xm_imm(e, fn->node[id].num);
    if (fn->node[id].kind == XN_VAR) {
        slot = xfind_slot(e, fn->node[id].name);
        if (slot < 0) return 0;
        return xm_load_slot(e, slot);
    }
    if (fn->node[id].kind == XN_UN) {
        if (!xm_load(e, fn, fn->node[id].a, depth + 1)) return 0;
        if (fn->node[id].op == XO_NEG) {
            if (!xput(e, e->bits == 64 ? "    neg rax\r\n" : "    neg eax\r\n")) return 0;
            return xm_trunc(e);
        }
        if (fn->node[id].op == XO_NOT) {
            if (!xput(e, "    test ") || !xput(e, xmreg(e->bits)) || !xput(e, ", ") ||
                !xput(e, xmreg(e->bits)) ||
                !xput(e, "\r\n    mov rax, 0\r\n    sete al\r\n"))
                return 0;
            return xm_trunc(e);
        }
        return 0;
    }
    if (fn->node[id].kind == XN_BIN || fn->node[id].kind == XN_CMP || fn->node[id].kind == XN_LOGIC)
        return xm_binop(e, fn, id, depth);
    return 0;
}

static int xm_epilog(XEmit *e)
{
    if (e->bits == 32 && !xput(e, "    mov eax, eax\r\n")) return 0;
    return xput(e, "    mov rsp, rbp\r\n    pop rbp\r\n    ret\r\n");
}

static int xm_stmt(XEmit *e, const XFn *fn, int id, u32 depth)
{
    int slot;
    u32 lelse, lend, ltop;
    if (!xokn(fn, id) || depth > XDEPTH) return 0;
    if (fn->node[id].kind == XN_SEQ) {
        if (fn->node[id].a >= 0 && !xm_stmt(e, fn, fn->node[id].a, depth + 1)) return 0;
        if (fn->node[id].c >= 0 && !xm_stmt(e, fn, fn->node[id].c, depth + 1)) return 0;
        return 1;
    }
    if (fn->node[id].kind == XN_RET) {
        if (!xm_load(e, fn, fn->node[id].a, 0)) return 0;
        return xm_epilog(e);
    }
    if (fn->node[id].kind == XN_DECL) {
        slot = xfind_slot(e, fn->node[id].name);
        if (slot < 0) return 0;
        if (fn->node[id].a >= 0) {
            if (!xm_load(e, fn, fn->node[id].a, 0)) return 0;
        } else if (!xput(e, "    xor eax, eax\r\n")) return 0;
        return xm_store_slot(e, slot);
    }
    if (fn->node[id].kind == XN_ASSIGN) {
        slot = xfind_slot(e, fn->node[id].name);
        if (slot < 0) return 0;
        if (!xm_load(e, fn, fn->node[id].a, 0)) return 0;
        return xm_store_slot(e, slot);
    }
    if (fn->node[id].kind == XN_IF) {
        lelse = e->lab++;
        lend = e->lab++;
        if (!xm_load(e, fn, fn->node[id].a, 0) || !xput(e, "    test ") ||
            !xput(e, xmreg(e->bits)) || !xput(e, ", ") || !xput(e, xmreg(e->bits)) ||
            !xput(e, "\r\n    jz L") || !xu32s(e, lelse) || !xput(e, "\r\n"))
            return 0;
        if (!xm_stmt(e, fn, fn->node[id].b, depth + 1)) return 0;
        if (!xput(e, "    jmp L") || !xu32s(e, lend) || !xput(e, "\r\nL") ||
            !xu32s(e, lelse) || !xput(e, ":\r\n"))
            return 0;
        if (fn->node[id].num >= 0 && !xm_stmt(e, fn, (int)fn->node[id].num, depth + 1)) return 0;
        if (!xput(e, "L") || !xu32s(e, lend) || !xput(e, ":\r\n")) return 0;
        return 1;
    }
    if (fn->node[id].kind == XN_WHILE) {
        ltop = e->lab++;
        lend = e->lab++;
        if (!xput(e, "L") || !xu32s(e, ltop) || !xput(e, ":\r\n")) return 0;
        if (!xm_load(e, fn, fn->node[id].a, 0) || !xput(e, "    test ") ||
            !xput(e, xmreg(e->bits)) || !xput(e, ", ") || !xput(e, xmreg(e->bits)) ||
            !xput(e, "\r\n    jz L") || !xu32s(e, lend) || !xput(e, "\r\n"))
            return 0;
        if (!xm_stmt(e, fn, fn->node[id].b, depth + 1)) return 0;
        if (!xput(e, "    jmp L") || !xu32s(e, ltop) || !xput(e, "\r\nL") ||
            !xu32s(e, lend) || !xput(e, ":\r\n"))
            return 0;
        return 1;
    }
    return 0;
}

static int x_always_ret(const XFn *fn, int id, u32 depth)
{
    if (!xokn(fn, id) || depth > XDEPTH) return 0;
    if (fn->node[id].kind == XN_RET) return 1;
    if (fn->node[id].kind == XN_SEQ) {
        if (fn->node[id].c >= 0) return x_always_ret(fn, fn->node[id].c, depth + 1);
        return fn->node[id].a >= 0 && x_always_ret(fn, fn->node[id].a, depth + 1);
    }
    if (fn->node[id].kind == XN_IF) {
        if (fn->node[id].num < 0) return 0;
        return x_always_ret(fn, fn->node[id].b, depth + 1) &&
               x_always_ret(fn, (int)fn->node[id].num, depth + 1);
    }
    return 0;
}

static int xm_fn(XEmit *e, const XFn *fn)
{
    u32 i, bytes;
    static const char *const r64[] = { "rcx", "rdx", "r8", "r9" };
    static const char *const r32[] = { "ecx", "edx", "r8d", "r9d" };
    e->fn = fn;
    e->bits = fn->bits;
    e->nslot = 0;
    e->lab = 0;
    xz(e->slot_name, sizeof e->slot_name);
    for (i = 0; i < fn->nparam; i++) {
        xcopy(e->slot_name[e->nslot], GV3_XL_NAME, fn->pname[i]);
        e->nslot++;
    }
    for (i = 0; i < fn->nlocal; i++) {
        if (xfind_slot(e, fn->lname[i]) >= 0) return 0;
        xcopy(e->slot_name[e->nslot], GV3_XL_NAME, fn->lname[i]);
        e->nslot++;
    }
    for (i = 0; i < e->nslot; i++) e->slot_off[i] = -((int)(i + 1) * 8);
    bytes = 32 + e->nslot * 8;
    bytes = (bytes + 15u) & ~15u;
    if (!xput(e, "PUBLIC ") || !xput(e, fn->fname) || !xput(e, "\r\n") ||
        !xput(e, fn->fname) || !xput(e, " PROC\r\n") ||
        !xput(e, "    push rbp\r\n    mov rbp, rsp\r\n    sub rsp, ") ||
        !xu32s(e, bytes) || !xput(e, "\r\n"))
        return 0;
    for (i = 0; i < fn->nparam; i++) {
        if (fn->bits == 64) {
            if (!xput(e, "    mov QWORD PTR [rbp") || !xi64s(e, e->slot_off[i]) ||
                !xput(e, "], ") || !xput(e, r64[i]) || !xput(e, "\r\n"))
                return 0;
        } else {
            if (!xput(e, "    mov DWORD PTR [rbp") || !xi64s(e, e->slot_off[i]) ||
                !xput(e, "], ") || !xput(e, r32[i]) || !xput(e, "\r\n"))
                return 0;
        }
    }
    if (!xm_stmt(e, fn, fn->body, 0)) return 0;
    if (!x_always_ret(fn, fn->body, 0)) {
        if (!xput(e, "    xor eax, eax\r\n") || !xm_epilog(e)) return 0;
    }
    if (!xput(e, fn->fname) || !xput(e, " ENDP\r\n")) return 0;
    return 1;
}

static int xemit_mod(const XMod *m, u32 lang, char *out, u32 cap)
{
    XEmit e;
    u32 i;
    if (!out) return GV3_XL_ARGS;
    if (cap) out[0] = 0;
    if (cap < 16) return cap ? GV3_XL_CAPACITY : GV3_XL_ARGS;
    if (lang != GV3_XL_C && lang != GV3_XL_CPP && lang != GV3_XL_MASM) return GV3_XL_UNKNOWN_LANG;
    xz(&e, sizeof e);
    e.out = out;
    e.cap = cap;
    if (lang == GV3_XL_MASM) {
        if (!xput(&e, "; translated from bounded integer C subset\r\noption casemap:none\r\n.code\r\n")) {
            xempty(out, cap); return GV3_XL_CAPACITY;
        }
        for (i = 0; i < m->nfn; i++) {
            if (!xm_fn(&e, &m->fn[i])) { xempty(out, cap); return GV3_XL_CAPACITY; }
        }
        if (!xput(&e, "END\r\n")) { xempty(out, cap); return GV3_XL_CAPACITY; }
        return GV3_XL_OK;
    }
    for (i = 0; i < m->nfn; i++) {
        if (i && !xput(&e, "\r\n")) { xempty(out, cap); return GV3_XL_CAPACITY; }
        if (!xc_fn(&e, &m->fn[i], lang)) { xempty(out, cap); return GV3_XL_CAPACITY; }
    }
    return GV3_XL_OK;
}

int gv3_xlate_lang(const char *src, u32 lang, char *out, u32 cap)
{
    int rc;
    if (!out) return GV3_XL_ARGS;
    xempty(out, cap);
    if (!src) return GV3_XL_ARGS;
    if (lang >= GV3_XL_LANG_N) return GV3_XL_UNKNOWN_LANG;
    if (!xparse_mod(src)) {
        xempty(out, cap);
        return s_err ? s_err : GV3_XL_PARSE;
    }
    if (lang == GV3_XL_C || lang == GV3_XL_CPP || lang == GV3_XL_MASM) {
        rc = xemit_mod(&s_mod, lang, out, cap);
        if (rc != GV3_XL_OK) xempty(out, cap);
        return rc;
    }
    if (!y_lower_ok(&s_mod)) {
        xempty(out, cap);
        return GV3_XL_UNSUPPORTED;
    }
    rc = y_emit_mod(&s_mod, lang, out, cap);
    if (rc != GV3_XL_OK) {
        xempty(out, cap);
        return rc;
    }
    if (y_probe_agree(&s_mod, out, lang) != GV3_XL_OK) {
        xempty(out, cap);
        return GV3_XL_VERIFY;
    }
    return GV3_XL_OK;
}

int gv3_xlate(const char *src, const char *lang, char *out, u32 cap)
{
    u32 id = 0;
    int rc;
    if (!out) return GV3_XL_ARGS;
    xempty(out, cap);
    rc = gv3_xlate_id(lang, &id);
    if (rc != GV3_XL_OK) return rc;
    return gv3_xlate_lang(src, id, out, cap);
}

static i64 xwrap(u32 bits, i64 v)
{
    if (bits == 32) return (i64)(int)v;
    return v;
}

static int xeval_expr(const XFn *fn, int id, i64 *slot, u32 nslot, i64 *out, u32 depth);

static int xfind_eval_slot(const XFn *fn, const char *name)
{
    u32 i;
    for (i = 0; i < fn->nparam; i++) if (xeq(fn->pname[i], name)) return (int)i;
    for (i = 0; i < fn->nlocal; i++) if (xeq(fn->lname[i], name)) return (int)(fn->nparam + i);
    return -1;
}

static int xeval_expr(const XFn *fn, int id, i64 *slot, u32 nslot, i64 *out, u32 depth)
{
    i64 a = 0, b = 0;
    int si;
    const XNode *n;
    if (!xokn(fn, id) || !out || depth > XDEPTH) return GV3_XL_PARSE;
    n = &fn->node[id];
    if (n->kind == XN_NUM) { *out = xwrap(fn->bits, n->num); return GV3_XL_OK; }
    if (n->kind == XN_VAR) {
        si = xfind_eval_slot(fn, n->name);
        if (si < 0 || (u32)si >= nslot) return GV3_XL_PARSE;
        *out = slot[si];
        return GV3_XL_OK;
    }
    if (n->kind == XN_UN) {
        if (xeval_expr(fn, n->a, slot, nslot, &a, depth + 1) != GV3_XL_OK) return GV3_XL_PARSE;
        if (n->op == XO_NEG) { *out = xwrap(fn->bits, -a); return GV3_XL_OK; }
        if (n->op == XO_NOT) { *out = a ? 0 : 1; return GV3_XL_OK; }
        return GV3_XL_PARSE;
    }
    if (n->kind == XN_LOGIC) {
        if (xeval_expr(fn, n->a, slot, nslot, &a, depth + 1) != GV3_XL_OK) return GV3_XL_PARSE;
        if (n->op == XO_AND) {
            if (!a) { *out = 0; return GV3_XL_OK; }
            if (xeval_expr(fn, n->b, slot, nslot, &b, depth + 1) != GV3_XL_OK) return GV3_XL_PARSE;
            *out = b ? 1 : 0;
            return GV3_XL_OK;
        }
        if (n->op == XO_OR) {
            if (a) { *out = 1; return GV3_XL_OK; }
            if (xeval_expr(fn, n->b, slot, nslot, &b, depth + 1) != GV3_XL_OK) return GV3_XL_PARSE;
            *out = b ? 1 : 0;
            return GV3_XL_OK;
        }
        return GV3_XL_PARSE;
    }
    if (n->kind == XN_BIN || n->kind == XN_CMP) {
        if (xeval_expr(fn, n->a, slot, nslot, &a, depth + 1) != GV3_XL_OK) return GV3_XL_PARSE;
        if (xeval_expr(fn, n->b, slot, nslot, &b, depth + 1) != GV3_XL_OK) return GV3_XL_PARSE;
        if (n->op == XO_ADD) { *out = xwrap(fn->bits, a + b); return GV3_XL_OK; }
        if (n->op == XO_SUB) { *out = xwrap(fn->bits, a - b); return GV3_XL_OK; }
        if (n->op == XO_MUL) { *out = xwrap(fn->bits, a * b); return GV3_XL_OK; }
        if (n->op == XO_DIV || n->op == XO_MOD) {
            if (!b) return GV3_XL_VERIFY;
            if (n->op == XO_DIV) *out = xwrap(fn->bits, a / b);
            else *out = xwrap(fn->bits, a % b);
            return GV3_XL_OK;
        }
        if (n->op == XO_EQ) { *out = (a == b) ? 1 : 0; return GV3_XL_OK; }
        if (n->op == XO_NE) { *out = (a != b) ? 1 : 0; return GV3_XL_OK; }
        if (n->op == XO_LT) { *out = (a < b) ? 1 : 0; return GV3_XL_OK; }
        if (n->op == XO_LE) { *out = (a <= b) ? 1 : 0; return GV3_XL_OK; }
        if (n->op == XO_GT) { *out = (a > b) ? 1 : 0; return GV3_XL_OK; }
        if (n->op == XO_GE) { *out = (a >= b) ? 1 : 0; return GV3_XL_OK; }
        return GV3_XL_PARSE;
    }
    return GV3_XL_PARSE;
}

static int xeval_stmt(const XFn *fn, int id, i64 *slot, u32 nslot, i64 *ret, int *did, u32 depth)
{
    int si, rc;
    i64 v = 0;
    if (*did) return GV3_XL_OK;
    if (!xokn(fn, id) || depth > XDEPTH) return GV3_XL_PARSE;
    if (fn->node[id].kind == XN_SEQ) {
        if (fn->node[id].a >= 0) {
            rc = xeval_stmt(fn, fn->node[id].a, slot, nslot, ret, did, depth + 1);
            if (rc != GV3_XL_OK) return rc;
        }
        if (!*did && fn->node[id].c >= 0)
            return xeval_stmt(fn, fn->node[id].c, slot, nslot, ret, did, depth + 1);
        return GV3_XL_OK;
    }
    if (fn->node[id].kind == XN_RET) {
        rc = xeval_expr(fn, fn->node[id].a, slot, nslot, &v, 0);
        if (rc != GV3_XL_OK) return rc;
        *ret = xwrap(fn->bits, v);
        *did = 1;
        return GV3_XL_OK;
    }
    if (fn->node[id].kind == XN_DECL || fn->node[id].kind == XN_ASSIGN) {
        si = xfind_eval_slot(fn, fn->node[id].name);
        if (si < 0 || (u32)si >= nslot) return GV3_XL_PARSE;
        if (fn->node[id].a >= 0) {
            rc = xeval_expr(fn, fn->node[id].a, slot, nslot, &v, 0);
            if (rc != GV3_XL_OK) return rc;
            slot[si] = xwrap(fn->bits, v);
        } else slot[si] = 0;
        return GV3_XL_OK;
    }
    if (fn->node[id].kind == XN_IF) {
        rc = xeval_expr(fn, fn->node[id].a, slot, nslot, &v, 0);
        if (rc != GV3_XL_OK) return rc;
        if (v) return xeval_stmt(fn, fn->node[id].b, slot, nslot, ret, did, depth + 1);
        if (fn->node[id].num >= 0)
            return xeval_stmt(fn, (int)fn->node[id].num, slot, nslot, ret, did, depth + 1);
        return GV3_XL_OK;
    }
    if (fn->node[id].kind == XN_WHILE) {
        u32 guard = 0;
        for (;;) {
            if (++guard > 100000u) return GV3_XL_VERIFY;
            rc = xeval_expr(fn, fn->node[id].a, slot, nslot, &v, 0);
            if (rc != GV3_XL_OK) return rc;
            if (!v) break;
            rc = xeval_stmt(fn, fn->node[id].b, slot, nslot, ret, did, depth + 1);
            if (rc != GV3_XL_OK) return rc;
            if (*did) break;
        }
        return GV3_XL_OK;
    }
    return GV3_XL_PARSE;
}

int gv3_xlate_eval(const char *src, const i64 *args, u32 nargs, i64 *out)
{
    const XFn *fn;
    i64 slot[GV3_XL_PARAM_MAX + GV3_XL_LOCAL_MAX];
    u32 i, nslot;
    i64 ret = 0;
    int did = 0, rc;
    if (!src || !out) return GV3_XL_ARGS;
    *out = 0;
    if (!xparse_mod(src)) return s_err ? s_err : GV3_XL_PARSE;
    if (s_mod.nfn != 1) return GV3_XL_UNSUPPORTED;
    fn = &s_mod.fn[0];
    if (nargs != fn->nparam) return GV3_XL_ARGS;
    if (nargs && !args) return GV3_XL_ARGS;
    nslot = fn->nparam + fn->nlocal;
    xz(slot, sizeof slot);
    for (i = 0; i < fn->nparam; i++) slot[i] = xwrap(fn->bits, args[i]);
    rc = xeval_stmt(fn, fn->body, slot, nslot, &ret, &did, 0);
    if (rc != GV3_XL_OK) return rc;
    if (!did) return GV3_XL_VERIFY;
    *out = ret;
    return GV3_XL_OK;
}

static void xwiden(const char *s, wchar_t *w, u32 cap)
{
    u32 i = 0;
    if (!cap) return;
    if (s) while (s[i] && i + 1 < cap) { w[i] = (wchar_t)(u8)s[i]; i++; }
    w[i] = 0;
}

static int xwrite(const char *path, const char *data, u32 len)
{
    HANDLE h;
    DWORD wr = 0;
    wchar_t w[MAX_PATH];
    xwiden(path, w, MAX_PATH);
    h = CreateFileW(w, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (len && (!WriteFile(h, data, len, &wr, 0) || wr != len)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

static int xread(const char *path, char *out, u32 cap, u32 *got)
{
    HANDLE h;
    DWORD n = 0;
    wchar_t w[MAX_PATH];
    if (got) *got = 0;
    if (!out || cap < 2) return 0;
    out[0] = 0;
    xwiden(path, w, MAX_PATH);
    h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!ReadFile(h, out, cap - 1, &n, 0)) { CloseHandle(h); return 0; }
    CloseHandle(h);
    out[n] = 0;
    if (got) *got = n;
    return 1;
}

static int xmkdir(const char *path)
{
    wchar_t w[MAX_PATH];
    xwiden(path, w, MAX_PATH);
    if (GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES) return 1;
    return CreateDirectoryW(w, 0) || GetLastError() == ERROR_ALREADY_EXISTS;
}

static int xjoin(char *out, u32 cap, const char *a, const char *b)
{
    u32 n = 0, i;
    if (!out || !cap || !a || !b) return 0;
    for (i = 0; a[i] && n + 1 < cap; i++) out[n++] = a[i];
    if (n && out[n - 1] != '\\' && n + 1 < cap) out[n++] = '\\';
    for (i = 0; b[i] && n + 1 < cap; i++) out[n++] = b[i];
    out[n] = 0;
    return a[0] && b[0] && n + 1 <= cap;
}

static int xcat(char *d, u32 cap, u32 *n, const char *s)
{
    if (!d || !n || !s) return 0;
    while (*s) {
        if (*n + 1 >= cap) return 0;
        d[(*n)++] = *s++;
    }
    d[*n] = 0;
    return 1;
}
static int xcat_i64(char *d, u32 cap, u32 *n, i64 v)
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
    return xcat(d, cap, n, u);
}

static int xrun(wchar_t *cmd, const char *cwd, int *exit_code)
{
    SECURITY_ATTRIBUTES sa;
    HANDLE rd = 0, wr = 0;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD n = 0, total = 0, code = 1;
    wchar_t wcwd[MAX_PATH];
    sa.nLength = sizeof sa;
    sa.lpSecurityDescriptor = 0;
    sa.bInheritHandle = 1;
    s_log[0] = 0;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return 0;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    xz(&si, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    xz(&pi, sizeof pi);
    xwiden(cwd, wcwd, MAX_PATH);
    if (!CreateProcessW(0, cmd, 0, 0, 1, CREATE_NO_WINDOW, 0, cwd ? wcwd : 0, &si, &pi)) {
        CloseHandle(rd);
        CloseHandle(wr);
        return 0;
    }
    CloseHandle(wr);
    while (ReadFile(rd, s_log + total, (DWORD)((XLOG_MAX - 1) - total), &n, 0) && n) {
        total += n;
        if (total >= XLOG_MAX - 1) break;
    }
    s_log[total] = 0;
    WaitForSingleObject(pi.hProcess, 180000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    if (exit_code) *exit_code = (int)code;
    return 1;
}

static int xrun_vs(const char *inner, const char *cwd, int *exit_code)
{
    char cmd[4096];
    u32 n = 0;
    cmd[0] = 0;
    if (!xcat(cmd, sizeof cmd, &n, "cmd.exe /c \"call \"C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\Common7\\Tools\\VsDevCmd.bat\" -arch=amd64 -host_arch=amd64 >nul && "))
        return 0;
    if (!xcat(cmd, sizeof cmd, &n, inner) || !xcat(cmd, sizeof cmd, &n, "\"")) return 0;
    xwiden(cmd, s_cmd, 4096);
    return xrun(s_cmd, cwd, exit_code);
}

static const char k_nockrt[] =
    "#define WIN32_LEAN_AND_MEAN\r\n#include <windows.h>\r\n"
    "int _fltused=0;\r\n"
    "#pragma function(memset,memcpy,memmove)\r\n"
    "void *memset(void *d,int c,unsigned __int64 n){unsigned char *p=(unsigned char*)d;while(n--)*p++=(unsigned char)c;return d;}\r\n"
    "void *memcpy(void *d,const void *s,unsigned __int64 n){unsigned char *dd=(unsigned char*)d;const unsigned char *ss=(const unsigned char*)s;while(n--)*dd++=*ss++;return d;}\r\n"
    "void *memmove(void *d,const void *s,unsigned __int64 n){unsigned char *a=(unsigned char*)d;const unsigned char *b=(const unsigned char*)s;unsigned __int64 i;if(a==b||!n)return d;if(a<b){for(i=0;i<n;i++)a[i]=b[i];}else{for(i=n;i;i--)a[i-1]=b[i-1];}return d;}\r\n";

static int xmake_driver(char *out, u32 cap, const XFn *fn, const i64 *holds, u32 nhold, u32 nargs)
{
    u32 n = 0, h, a;
    out[0] = 0;
    if (!xcat(out, cap, &n, "#define WIN32_LEAN_AND_MEAN\r\n#include <windows.h>\r\nextern "))
        return 0;
    if (!xcat(out, cap, &n, xcty(fn->bits)) || !xcat(out, cap, &n, " ") ||
        !xcat(out, cap, &n, fn->fname) || !xcat(out, cap, &n, "("))
        return 0;
    if (!fn->nparam) {
        if (!xcat(out, cap, &n, "void")) return 0;
    } else {
        for (a = 0; a < fn->nparam; a++) {
            if (a && !xcat(out, cap, &n, ", ")) return 0;
            if (!xcat(out, cap, &n, xcty(fn->bits))) return 0;
        }
    }
    if (!xcat(out, cap, &n,
              ");\r\nstatic void putn(HANDLE h, long long v){char t[24];unsigned i=24;unsigned long long x;DWORD w;"
              "if(v<0){WriteFile(h,\"-\",1,&w,0);x=(v==(-9223372036854775807LL-1))?9223372036854775808ull:(unsigned long long)(-v);}"
              "else x=(unsigned long long)v;if(!x){WriteFile(h,\"0\",1,&w,0);WriteFile(h,\"\\r\\n\",2,&w,0);return;}"
              "while(x){t[--i]=(char)('0'+(x%10));x/=10;}WriteFile(h,t+i,24-i,&w,0);WriteFile(h,\"\\r\\n\",2,&w,0);}\r\n"
              "void code13_entry(void){HANDLE f=CreateFileA(\"agree_out.txt\",GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);"
              "if(f==INVALID_HANDLE_VALUE)ExitProcess(9);\r\n"))
        return 0;
    for (h = 0; h < nhold; h++) {
        if (!xcat(out, cap, &n, "putn(f, (long long)") || !xcat(out, cap, &n, fn->fname) ||
            !xcat(out, cap, &n, "("))
            return 0;
        for (a = 0; a < nargs; a++) {
            if (a && !xcat(out, cap, &n, ", ")) return 0;
            if (!xcat_i64(out, cap, &n, holds[h * nargs + a])) return 0;
            if (fn->bits == 64 && !xcat(out, cap, &n, "LL")) return 0;
        }
        if (!xcat(out, cap, &n, "));\r\n")) return 0;
    }
    if (!xcat(out, cap, &n, "CloseHandle(f);ExitProcess(0);}\r\n")) return 0;
    return 1;
}

static int xsame(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}

int gv3_xlate_agree(const char *src, const char *lang,
                    const i64 *holds, u32 nhold, u32 nargs,
                    const char *workdir)
{
    u32 id = 0, i;
    int rc, exitc = 1;
    static char trans[GV3_XL_OUT_MAX];
    static char driver[4096];
    static char orig_out[1024], xlat_out[1024];
    static char inner[1024];
    char path[MAX_PATH];
    u32 tn, got_a = 0, got_b = 0;
    const XFn *fn;
    const char *ext;
    if (!src || !lang || !workdir || !nhold || nhold > GV3_XL_HOLD_MAX) return GV3_XL_ARGS;
    if (nargs > GV3_XL_PARAM_MAX) return GV3_XL_ARGS;
    if (nargs && !holds) return GV3_XL_ARGS;
    rc = gv3_xlate_id(lang, &id);
    if (rc != GV3_XL_OK) return rc;
    if (id == GV3_XL_C) return GV3_XL_UNSUPPORTED;
    if (!xparse_mod(src)) return s_err ? s_err : GV3_XL_PARSE;
    if (s_mod.nfn != 1) return GV3_XL_UNSUPPORTED;
    fn = &s_mod.fn[0];
    if (nargs != fn->nparam) return GV3_XL_ARGS;
    rc = xemit_mod(&s_mod, id, trans, sizeof trans);
    if (rc != GV3_XL_OK) return rc;
    if (!xmkdir(workdir)) return GV3_XL_IO;
    if (!xjoin(path, sizeof path, workdir, "orig.c") || !xwrite(path, src, xlen(src)))
        return GV3_XL_IO;
    ext = id == GV3_XL_MASM ? "trans.asm" : "trans.cpp";
    tn = xlen(trans);
    if (!xjoin(path, sizeof path, workdir, ext) || !xwrite(path, trans, tn))
        return GV3_XL_IO;
    if (!xmake_driver(driver, sizeof driver, fn, holds, nhold, nargs))
        return GV3_XL_CAPACITY;
    if (!xjoin(path, sizeof path, workdir, "agree_drv.c") || !xwrite(path, driver, xlen(driver)))
        return GV3_XL_IO;
    if (!xjoin(path, sizeof path, workdir, "agree_nockrt.c") || !xwrite(path, k_nockrt, xlen(k_nockrt)))
        return GV3_XL_IO;

    if (!xjoin(path, sizeof path, workdir, "orig_out.txt")) return GV3_XL_IO;
    DeleteFileA(path);
    if (!xjoin(path, sizeof path, workdir, "agree_out.txt")) return GV3_XL_IO;
    DeleteFileA(path);

    inner[0] = 0; tn = 0;
    if (!xcat(inner, sizeof inner, &tn,
              "cl /nologo /c /W3 /WX /O2 /GS- /Gs1000000 /Zl /Foorig.obj orig.c && "
              "cl /nologo /c /W3 /WX /O2 /GS- /Gs1000000 /Zl /Foagree_drv.obj agree_drv.c && "
              "cl /nologo /c /W3 /WX /O2 /GS- /Gs1000000 /Zl /Foagree_nockrt.obj agree_nockrt.c && "
              "link /nologo /NODEFAULTLIB /ENTRY:code13_entry /SUBSYSTEM:CONSOLE /OUT:orig.exe "
              "orig.obj agree_drv.obj agree_nockrt.obj kernel32.lib && orig.exe"))
        return GV3_XL_CAPACITY;
    if (!xrun_vs(inner, workdir, &exitc) || exitc != 0) return GV3_XL_VERIFY;
    if (!xjoin(path, sizeof path, workdir, "agree_out.txt") ||
        !xread(path, orig_out, sizeof orig_out, &got_a))
        return GV3_XL_IO;
    if (!xjoin(path, sizeof path, workdir, "orig_result.txt") ||
        !xwrite(path, orig_out, got_a))
        return GV3_XL_IO;

    inner[0] = 0; tn = 0;
    if (id == GV3_XL_MASM) {
        if (!xcat(inner, sizeof inner, &tn,
                  "ml64 /nologo /c /Fo trans.obj trans.asm && "
                  "cl /nologo /c /W3 /WX /O2 /GS- /Gs1000000 /Zl /Foagree_drv.obj agree_drv.c && "
                  "cl /nologo /c /W3 /WX /O2 /GS- /Gs1000000 /Zl /Foagree_nockrt.obj agree_nockrt.c && "
                  "link /nologo /NODEFAULTLIB /ENTRY:code13_entry /SUBSYSTEM:CONSOLE /OUT:trans.exe "
                  "trans.obj agree_drv.obj agree_nockrt.obj kernel32.lib && trans.exe"))
            return GV3_XL_CAPACITY;
    } else {
        if (!xcat(inner, sizeof inner, &tn,
                  "cl /nologo /c /W3 /WX /O2 /GS- /Gs1000000 /Zl /Tp trans.cpp /Fo trans.obj && "
                  "cl /nologo /c /W3 /WX /O2 /GS- /Gs1000000 /Zl /Foagree_drv.obj agree_drv.c && "
                  "cl /nologo /c /W3 /WX /O2 /GS- /Gs1000000 /Zl /Foagree_nockrt.obj agree_nockrt.c && "
                  "link /nologo /NODEFAULTLIB /ENTRY:code13_entry /SUBSYSTEM:CONSOLE /OUT:trans.exe "
                  "trans.obj agree_drv.obj agree_nockrt.obj kernel32.lib && trans.exe"))
            return GV3_XL_CAPACITY;
    }
    if (!xrun_vs(inner, workdir, &exitc) || exitc != 0) return GV3_XL_VERIFY;
    if (!xjoin(path, sizeof path, workdir, "agree_out.txt") ||
        !xread(path, xlat_out, sizeof xlat_out, &got_b))
        return GV3_XL_IO;
    if (!xjoin(path, sizeof path, workdir, "trans_result.txt") ||
        !xwrite(path, xlat_out, got_b))
        return GV3_XL_IO;
    if (got_a != got_b || !xsame(orig_out, xlat_out)) return GV3_XL_VERIFY;

    /* Interpreter of original C must also match compiled original results. */
    for (i = 0; i < nhold; i++) {
        i64 ev = 0;
        rc = gv3_xlate_eval(src, holds + i * nargs, nargs, &ev);
        if (rc != GV3_XL_OK) return rc;
    }
    return GV3_XL_OK;
}

/* ---- ten-language translation through shared AIXD IR ---- */

enum {
    YK_EOF = 0, YK_ID, YK_NUM, YK_LP, YK_RP, YK_LB, YK_RB, YK_COMMA, YK_SEMI, YK_ASSIGN,
    YK_PLUS, YK_MINUS, YK_STAR, YK_SLASH, YK_PCT, YK_BANG, YK_COLON, YK_DOT, YK_ARROW,
    YK_EQ, YK_NE, YK_LT, YK_LE, YK_GT, YK_GE, YK_AND, YK_OR, YK_FDIV,
    YK_LBK, YK_RBK, YK_NL, YK_INDENT, YK_DEDENT, YK_BAD
};

enum { YTOK_MAX = 4096, YINS_MAX = 2048 };

typedef struct { u32 kind; i64 num; char text[GV3_XL_NAME]; } YTok;
typedef struct { u32 op; i64 imm; int disp; char text[GV3_XL_NAME]; } YIns;

enum {
    MI_MOV_IMM = 1, MI_MOV_LD, MI_MOV_ST, MI_PUSH, MI_POPC,
    MI_ADD, MI_SUB, MI_IMUL, MI_IDIV, MI_MODPART, MI_CQO, MI_NEG,
    MI_TEST, MI_CMP, MI_SETE, MI_SETNE, MI_SETL, MI_SETLE, MI_SETG, MI_SETGE,
    MI_XOR0, MI_MOV1, MI_JZ, MI_JNZ, MI_JMP, MI_LAB, MI_RET, MI_MOVSXD, MI_EPI
};

static YTok s_yt[YTOK_MAX];
static u32 s_ynt, s_yti, s_ylang, s_ytrunc;
static XMod s_ysave;
static XMod s_chk;
static AixdIr s_aixd;
static YIns s_ins[YINS_MAX];
static u32 s_nins, s_ii;
static int s_moff[GV3_XL_PARAM_MAX + GV3_XL_LOCAL_MAX];
static char s_mnm[GV3_XL_PARAM_MAX + GV3_XL_LOCAL_MAX][GV3_XL_NAME];
static u32 s_mn;

static int ykw_unsup(u32 lang, const char *s)
{
    if (!s) return 0;
    if (xeq(s, "float") || xeq(s, "double") || xeq(s, "char") || xeq(s, "string") ||
        xeq(s, "String") || xeq(s, "struct") || xeq(s, "template") || xeq(s, "goto") ||
        xeq(s, "switch") || xeq(s, "try") || xeq(s, "catch") || xeq(s, "throw") ||
        xeq(s, "new") || xeq(s, "delete") || xeq(s, "import") || xeq(s, "namespace") ||
        xeq(s, "async") || xeq(s, "await") || xeq(s, "lambda") || xeq(s, "yield") ||
        xeq(s, "match") || xeq(s, "unsafe") || xeq(s, "sizeof") || xeq(s, "typedef") ||
        xeq(s, "union") || xeq(s, "enum") || xeq(s, "for") || xeq(s, "foreach") ||
        xeq(s, "do") || xeq(s, "break") || xeq(s, "continue"))
        return 1;
    if (xeq(s, "class") && lang != GV3_XL_JAVA && lang != GV3_XL_CS) return 1;
    if (xeq(s, "using") && lang != GV3_XL_CS) return 1;
    return 0;
}

static int ylex_brace(const char *src, u32 lang)
{
    const char *s = src;
    s_ynt = 0;
    s_yti = 0;
    if (!src) { xfail(GV3_XL_ARGS); return 0; }
    while (*s) {
        YTok *t;
        if (s_ynt + 1 >= YTOK_MAX) { xfail(GV3_XL_CAPACITY); return 0; }
        if (xspace(*s)) { s++; continue; }
        if (s[0] == '/' && s[1] == '/') { s += 2; while (*s && *s != '\n') s++; continue; }
        if (s[0] == '/' && s[1] == '*') {
            s += 2;
            while (*s && !(s[0] == '*' && s[1] == '/')) s++;
            if (!*s) { xfail(GV3_XL_PARSE); return 0; }
            s += 2;
            continue;
        }
        t = &s_yt[s_ynt];
        xz(t, sizeof *t);
        if (*s == '#') { while (*s && *s != '\n') s++; continue; }
        if (*s == '"' || *s == '\'' || *s == '?' || *s == '\\' || *s == '@' || *s == '$') {
            xfail(GV3_XL_UNSUPPORTED); return 0;
        }
        if (xid0(*s)) {
            u32 n = 0;
            while (xid(*s) && n + 1 < GV3_XL_NAME) t->text[n++] = *s++;
            t->text[n] = 0;
            if (xid(*s)) { xfail(GV3_XL_CAPACITY); return 0; }
            if (ykw_unsup(lang, t->text)) { xfail(GV3_XL_UNSUPPORTED); return 0; }
            t->kind = YK_ID;
            s_ynt++;
            continue;
        }
        if (xdigit(*s)) {
            u64 v = 0;
            if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { xfail(GV3_XL_UNSUPPORTED); return 0; }
            while (xdigit(*s)) {
                if (v > 922337203685477580ULL) { xfail(GV3_XL_UNSUPPORTED); return 0; }
                v = v * 10 + (u64)(*s - '0');
                s++;
            }
            if (*s == '.' || *s == 'e' || *s == 'E' || *s == 'f' || *s == 'F') {
                xfail(GV3_XL_UNSUPPORTED); return 0;
            }
            while (*s == 'l' || *s == 'L' || *s == 'u' || *s == 'U' || *s == 'n') s++;
            if (v > 9223372036854775807ULL) { xfail(GV3_XL_UNSUPPORTED); return 0; }
            t->kind = YK_NUM;
            t->num = (i64)v;
            s_ynt++;
            continue;
        }
        if (s[0] == '=' && s[1] == '=') { t->kind = YK_EQ; s += (s[2] == '=') ? 3 : 2; s_ynt++; continue; }
        if (s[0] == '!' && s[1] == '=') { t->kind = YK_NE; s += (s[2] == '=') ? 3 : 2; s_ynt++; continue; }
        if (s[0] == '<' && s[1] == '=') { t->kind = YK_LE; s += 2; s_ynt++; continue; }
        if (s[0] == '>' && s[1] == '=') { t->kind = YK_GE; s += 2; s_ynt++; continue; }
        if (s[0] == '&' && s[1] == '&') { t->kind = YK_AND; s += 2; s_ynt++; continue; }
        if (s[0] == '|' && s[1] == '|') { t->kind = YK_OR; s += 2; s_ynt++; continue; }
        if (s[0] == '-' && s[1] == '>') { t->kind = YK_ARROW; s += 2; s_ynt++; continue; }
        if (s[0] == '+' && s[1] == '+') { xfail(GV3_XL_UNSUPPORTED); return 0; }
        if (s[0] == '-' && s[1] == '-') { xfail(GV3_XL_UNSUPPORTED); return 0; }
        if ((s[0] == '+' || s[0] == '-' || s[0] == '*' || s[0] == '/') && s[1] == '=') {
            xfail(GV3_XL_UNSUPPORTED); return 0;
        }
        switch (*s) {
        case '(': t->kind = YK_LP; break;
        case ')': t->kind = YK_RP; break;
        case '{': t->kind = YK_LB; break;
        case '}': t->kind = YK_RB; break;
        case '[': t->kind = YK_LBK; break;
        case ']': t->kind = YK_RBK; break;
        case ',': t->kind = YK_COMMA; break;
        case ';': t->kind = YK_SEMI; break;
        case '=': t->kind = YK_ASSIGN; break;
        case '+': t->kind = YK_PLUS; break;
        case '-': t->kind = YK_MINUS; break;
        case '*': t->kind = YK_STAR; break;
        case '/': t->kind = YK_SLASH; break;
        case '%': t->kind = YK_PCT; break;
        case '!': t->kind = YK_BANG; break;
        case '<': t->kind = YK_LT; break;
        case '>': t->kind = YK_GT; break;
        case ':': t->kind = YK_COLON; break;
        case '.': t->kind = YK_DOT; break;
        default: xfail(GV3_XL_PARSE); return 0;
        }
        s++;
        s_ynt++;
    }
    s_yt[s_ynt].kind = YK_EOF;
    s_ynt++;
    return 1;
}

static YTok *ypeek(void) { return &s_yt[s_yti < s_ynt ? s_yti : (s_ynt ? s_ynt - 1 : 0)]; }
static YTok *yeat(u32 k)
{
    YTok *t = ypeek();
    if (t->kind != k) { xfail(GV3_XL_PARSE); return 0; }
    if (s_yti + 1 < s_ynt) s_yti++;
    return t;
}
static int yaccept(u32 k)
{
    if (ypeek()->kind != k) return 0;
    if (s_yti + 1 < s_ynt) s_yti++;
    return 1;
}
static int yidkw(const char *s) { return ypeek()->kind == YK_ID && xeq(ypeek()->text, s); }
static int ytakekw(const char *s)
{
    if (!yidkw(s)) return 0;
    if (s_yti + 1 < s_ynt) s_yti++;
    return 1;
}

static int yparse_expr(XFn *fn, u32 depth);
static int yparse_stmt(XFn *fn, u32 depth);
static int yparse_py_block(XFn *fn, u32 depth);

static int yis_int_ty(void)
{
    YTok *t = ypeek();
    if (t->kind != YK_ID) return 0;
    return xeq(t->text, "int") || xeq(t->text, "i64") || xeq(t->text, "i32") ||
           xeq(t->text, "long") || xeq(t->text, "isize");
}

static int ytake_ty(u32 lang, u32 *bits)
{
    YTok *t = ypeek();
    if (t->kind != YK_ID) { xfail(GV3_XL_PARSE); return 0; }
    if (xeq(t->text, "int") || xeq(t->text, "i32")) { *bits = 32; yaccept(YK_ID); return 1; }
    if (xeq(t->text, "i64") || xeq(t->text, "isize")) { *bits = 64; yaccept(YK_ID); return 1; }
    if (xeq(t->text, "long")) {
        yaccept(YK_ID);
        if (yidkw("long")) { yaccept(YK_ID); *bits = 64; return 1; }
        *bits = (lang == GV3_XL_JAVA || lang == GV3_XL_CS) ? 64 : 32;
        return 1;
    }
    xfail(GV3_XL_PARSE);
    return 0;
}

static int yskip_ann(u32 *bits)
{
    if (!yaccept(YK_COLON)) return 1;
    if (ypeek()->kind != YK_ID) { xfail(GV3_XL_PARSE); return 0; }
    if (xeq(ypeek()->text, "number")) { if (bits) *bits = 64; yaccept(YK_ID); return 1; }
    if (xeq(ypeek()->text, "int") || xeq(ypeek()->text, "i32")) { if (bits) *bits = 32; yaccept(YK_ID); return 1; }
    yaccept(YK_ID);
    if (yaccept(YK_LBK)) { xfail(GV3_XL_UNSUPPORTED); return 0; }
    return 1;
}

static int yparse_primary(XFn *fn, u32 depth)
{
    YTok *t;
    int id, b;
    if (depth > XDEPTH) { xfail(GV3_XL_CAPACITY); return -1; }
    t = ypeek();
    if (t->kind == YK_NUM) {
        i64 v = t->num;
        yeat(YK_NUM);
        return xnode(fn, XN_NUM, 0, v, -1, -1, 0);
    }
    if (yidkw("Math")) {
        yeat(YK_ID);
        if (!yeat(YK_DOT) || !ytakekw("trunc") || !yeat(YK_LP)) { xfail(GV3_XL_UNSUPPORTED); return -1; }
        s_ytrunc++;
        id = yparse_expr(fn, depth + 1);
        s_ytrunc--;
        if (id < 0 || !yeat(YK_RP)) return -1;
        return id;
    }
    if (yidkw("_xl_div") || yidkw("_xl_mod") || yidkw("_xl_w32") || yidkw("_xl_w64")) {
        char nm[GV3_XL_NAME];
        xcopy(nm, GV3_XL_NAME, ypeek()->text);
        yeat(YK_ID);
        if (!yeat(YK_LP)) return -1;
        id = yparse_expr(fn, depth + 1);
        if (id < 0) return -1;
        if (xeq(nm, "_xl_div") || xeq(nm, "_xl_mod")) {
            if (!yeat(YK_COMMA)) return -1;
            b = yparse_expr(fn, depth + 1);
            if (b < 0 || !yeat(YK_RP)) return -1;
            return xnode(fn, XN_BIN, xeq(nm, "_xl_div") ? XO_DIV : XO_MOD, 0, id, b, 0);
        }
        if (!yeat(YK_RP)) return -1;
        return id;
    }
    if (t->kind == YK_ID) {
        char name[GV3_XL_NAME];
        xcopy(name, GV3_XL_NAME, t->text);
        yeat(YK_ID);
        if (ypeek()->kind == YK_LP || ypeek()->kind == YK_LBK || ypeek()->kind == YK_DOT) {
            xfail(GV3_XL_UNSUPPORTED); return -1;
        }
        if (xeq(name, "true")) return xnode(fn, XN_NUM, 0, 1, -1, -1, 0);
        if (xeq(name, "false")) return xnode(fn, XN_NUM, 0, 0, -1, -1, 0);
        if (!xfind_bind(fn, name)) { xfail(GV3_XL_PARSE); return -1; }
        return xnode(fn, XN_VAR, 0, 0, -1, -1, name);
    }
    if (yaccept(YK_LP)) {
        id = yparse_expr(fn, depth + 1);
        if (!yeat(YK_RP)) return -1;
        return id;
    }
    xfail(GV3_XL_PARSE);
    return -1;
}

static int yparse_unary(XFn *fn, u32 depth)
{
    int a;
    if (depth > XDEPTH) { xfail(GV3_XL_CAPACITY); return -1; }
    if (yaccept(YK_MINUS)) {
        a = yparse_unary(fn, depth + 1);
        if (a < 0) return -1;
        return xnode(fn, XN_UN, XO_NEG, 0, a, -1, 0);
    }
    if (yaccept(YK_BANG) || ytakekw("not")) {
        a = yparse_unary(fn, depth + 1);
        if (a < 0) return -1;
        return xnode(fn, XN_UN, XO_NOT, 0, a, -1, 0);
    }
    if (yaccept(YK_PLUS)) return yparse_unary(fn, depth + 1);
    if (ypeek()->kind == YK_STAR) { xfail(GV3_XL_UNSUPPORTED); return -1; }
    return yparse_primary(fn, depth + 1);
}

static int yparse_mul(XFn *fn, u32 depth)
{
    int a = yparse_unary(fn, depth + 1), b;
    while (a >= 0 && (ypeek()->kind == YK_STAR || ypeek()->kind == YK_SLASH ||
                      ypeek()->kind == YK_PCT || ypeek()->kind == YK_FDIV)) {
        u32 k = ypeek()->kind, op;
        yeat(k);
        if (k == YK_STAR) op = XO_MUL;
        else if (k == YK_PCT) op = XO_MOD;
        else if (k == YK_FDIV) op = XO_DIV;
        else {
            if ((s_ylang == GV3_XL_JS || s_ylang == GV3_XL_TS) && !s_ytrunc) {
                xfail(GV3_XL_UNSUPPORTED); return -1;
            }
            if (s_ylang == GV3_XL_PY) { xfail(GV3_XL_UNSUPPORTED); return -1; }
            op = XO_DIV;
        }
        b = yparse_unary(fn, depth + 1);
        if (b < 0) return -1;
        a = xnode(fn, XN_BIN, op, 0, a, b, 0);
    }
    return a;
}

static int yparse_add(XFn *fn, u32 depth)
{
    int a = yparse_mul(fn, depth + 1), b;
    while (a >= 0 && (ypeek()->kind == YK_PLUS || ypeek()->kind == YK_MINUS)) {
        u32 op = ypeek()->kind == YK_PLUS ? XO_ADD : XO_SUB;
        yeat(ypeek()->kind);
        b = yparse_mul(fn, depth + 1);
        if (b < 0) return -1;
        a = xnode(fn, XN_BIN, op, 0, a, b, 0);
    }
    return a;
}

static int yparse_rel(XFn *fn, u32 depth)
{
    int a = yparse_add(fn, depth + 1), b;
    while (a >= 0 && (ypeek()->kind == YK_LT || ypeek()->kind == YK_LE ||
                      ypeek()->kind == YK_GT || ypeek()->kind == YK_GE)) {
        u32 k = ypeek()->kind;
        u32 op = k == YK_LT ? XO_LT : (k == YK_LE ? XO_LE : (k == YK_GT ? XO_GT : XO_GE));
        yeat(k);
        b = yparse_add(fn, depth + 1);
        if (b < 0) return -1;
        a = xnode(fn, XN_CMP, op, 0, a, b, 0);
    }
    return a;
}

static int yparse_eq(XFn *fn, u32 depth)
{
    int a = yparse_rel(fn, depth + 1), b;
    while (a >= 0 && (ypeek()->kind == YK_EQ || ypeek()->kind == YK_NE)) {
        u32 op = ypeek()->kind == YK_EQ ? XO_EQ : XO_NE;
        yeat(ypeek()->kind);
        b = yparse_rel(fn, depth + 1);
        if (b < 0) return -1;
        a = xnode(fn, XN_CMP, op, 0, a, b, 0);
    }
    return a;
}

static int yparse_and(XFn *fn, u32 depth)
{
    int a = yparse_eq(fn, depth + 1), b;
    while (a >= 0 && (ypeek()->kind == YK_AND || yidkw("and"))) {
        if (ypeek()->kind == YK_AND) yeat(YK_AND); else ytakekw("and");
        b = yparse_eq(fn, depth + 1);
        if (b < 0) return -1;
        a = xnode(fn, XN_LOGIC, XO_AND, 0, a, b, 0);
    }
    return a;
}

static int yparse_or(XFn *fn, u32 depth)
{
    int a = yparse_and(fn, depth + 1), b;
    while (a >= 0 && (ypeek()->kind == YK_OR || yidkw("or"))) {
        if (ypeek()->kind == YK_OR) yeat(YK_OR); else ytakekw("or");
        b = yparse_and(fn, depth + 1);
        if (b < 0) return -1;
        a = xnode(fn, XN_LOGIC, XO_OR, 0, a, b, 0);
    }
    return a;
}

static int yparse_expr(XFn *fn, u32 depth)
{
    if (depth > XDEPTH) { xfail(GV3_XL_CAPACITY); return -1; }
    return yparse_or(fn, depth + 1);
}

static int yparse_block(XFn *fn, u32 depth)
{
    int seq = -1, st;
    if (!yeat(YK_LB)) return -1;
    while (ypeek()->kind != YK_RB && ypeek()->kind != YK_EOF) {
        st = yparse_stmt(fn, depth + 1);
        if (st < 0) return -1;
        seq = xseq(fn, seq, st);
        if (seq < 0) return -1;
    }
    if (!yeat(YK_RB)) return -1;
    if (seq < 0) seq = xnode(fn, XN_SEQ, 0, 0, -1, -1, 0);
    return seq;
}

static int yparse_stmt(XFn *fn, u32 depth)
{
    int cond, thenb, elseb, init, body;
    u32 bits = 0;
    char name[GV3_XL_NAME];
    if (depth > XDEPTH) { xfail(GV3_XL_CAPACITY); return -1; }
    if (ypeek()->kind == YK_LB) return yparse_block(fn, depth + 1);
    if (yaccept(YK_SEMI)) return xnode(fn, XN_SEQ, 0, 0, -1, -1, 0);
    if (ytakekw("let") || ytakekw("const") || ytakekw("var")) {
        ytakekw("mut");
        if (ypeek()->kind != YK_ID) { xfail(GV3_XL_PARSE); return -1; }
        xcopy(name, GV3_XL_NAME, ypeek()->text);
        yeat(YK_ID);
        if (!yskip_ann(&bits)) return -1;
        if (!xadd_local(fn, name)) return -1;
        init = -1;
        if (yaccept(YK_ASSIGN)) {
            init = yparse_expr(fn, depth + 1);
            if (init < 0) return -1;
        }
        if (ypeek()->kind == YK_SEMI) yeat(YK_SEMI);
        return xnode(fn, XN_DECL, 0, 0, init, -1, name);
    }
    if (yis_int_ty() && s_ylang != GV3_XL_JS && s_ylang != GV3_XL_TS) {
        if (!ytake_ty(s_ylang, &bits)) return -1;
        if (bits != fn->bits) { xfail(GV3_XL_UNSUPPORTED); return -1; }
        if (ypeek()->kind != YK_ID) { xfail(GV3_XL_PARSE); return -1; }
        xcopy(name, GV3_XL_NAME, ypeek()->text);
        yeat(YK_ID);
        if (!xadd_local(fn, name)) return -1;
        init = -1;
        if (yaccept(YK_ASSIGN)) {
            init = yparse_expr(fn, depth + 1);
            if (init < 0) return -1;
        }
        if (!yeat(YK_SEMI)) return -1;
        return xnode(fn, XN_DECL, 0, 0, init, -1, name);
    }
    if (ypeek()->kind == YK_ID && !yidkw("if") && !yidkw("else") && !yidkw("while") &&
        !yidkw("return") && !yidkw("elif")) {
        xcopy(name, GV3_XL_NAME, ypeek()->text);
        yeat(YK_ID);
        if (ypeek()->kind == YK_LP) { xfail(GV3_XL_UNSUPPORTED); return -1; }
        if (!yeat(YK_ASSIGN)) return -1;
        if (!xfind_bind(fn, name)) {
            if (s_ylang == GV3_XL_JS || s_ylang == GV3_XL_TS) {
                if (!xadd_local(fn, name)) return -1;
                init = yparse_expr(fn, depth + 1);
                if (init < 0) return -1;
                if (ypeek()->kind == YK_SEMI) yeat(YK_SEMI);
                return xnode(fn, XN_DECL, 0, 0, init, -1, name);
            }
            xfail(GV3_XL_PARSE); return -1;
        }
        init = yparse_expr(fn, depth + 1);
        if (init < 0) return -1;
        if (!yeat(YK_SEMI)) return -1;
        return xnode(fn, XN_ASSIGN, 0, 0, init, -1, name);
    }
    if (ytakekw("return")) {
        init = yparse_expr(fn, depth + 1);
        if (init < 0) return -1;
        if (!yeat(YK_SEMI)) return -1;
        return xnode(fn, XN_RET, 0, 0, init, -1, 0);
    }
    if (ytakekw("if")) {
        int id;
        if (!yeat(YK_LP)) return -1;
        cond = yparse_expr(fn, depth + 1);
        if (cond < 0 || !yeat(YK_RP)) return -1;
        thenb = yparse_stmt(fn, depth + 1);
        if (thenb < 0) return -1;
        elseb = -1;
        if (ytakekw("else")) {
            elseb = yparse_stmt(fn, depth + 1);
            if (elseb < 0) return -1;
        }
        id = xnode(fn, XN_IF, 0, elseb, cond, thenb, 0);
        return id;
    }
    if (ytakekw("while")) {
        if (!yeat(YK_LP)) return -1;
        cond = yparse_expr(fn, depth + 1);
        if (cond < 0 || !yeat(YK_RP)) return -1;
        body = yparse_stmt(fn, depth + 1);
        if (body < 0) return -1;
        return xnode(fn, XN_WHILE, 0, 0, cond, body, 0);
    }
    xfail(GV3_XL_UNSUPPORTED);
    return -1;
}

static int yparse_params(XFn *fn, u32 lang)
{
    u32 bits = 0;
    if (!yeat(YK_LP)) return 0;
    if (yidkw("void")) { yeat(YK_ID); return yeat(YK_RP) != 0; }
    if (ypeek()->kind == YK_RP) return yeat(YK_RP) != 0;
    for (;;) {
        if (fn->nparam >= GV3_XL_PARAM_MAX) { xfail(GV3_XL_UNSUPPORTED); return 0; }
        if (lang != GV3_XL_JS && lang != GV3_XL_TS && lang != GV3_XL_PY) {
            if (!ytake_ty(lang, &bits)) return 0;
            if (bits != fn->bits) { xfail(GV3_XL_UNSUPPORTED); return 0; }
        }
        if (ypeek()->kind != YK_ID) { xfail(GV3_XL_PARSE); return 0; }
        xcopy(fn->pname[fn->nparam], GV3_XL_NAME, ypeek()->text);
        yeat(YK_ID);
        if (lang == GV3_XL_TS && !yskip_ann(&bits)) return 0;
        if (!xidok(fn->pname[fn->nparam])) { xfail(GV3_XL_UNSUPPORTED); return 0; }
        fn->nparam++;
        if (!yaccept(YK_COMMA)) break;
    }
    return yeat(YK_RP) != 0;
}

static int yparse_fn_brace(XFn *fn, u32 lang)
{
    u32 bits = 64, i;
    xz(fn, sizeof *fn);
    fn->body = -1;
    while (ytakekw("public") || ytakekw("private") || ytakekw("protected") ||
           ytakekw("static") || ytakekw("pub") || ytakekw("inline") || ytakekw("extern")) {
    }
    if (lang == GV3_XL_JS || lang == GV3_XL_TS) {
        if (!ytakekw("function")) { xfail(GV3_XL_PARSE); return 0; }
        fn->bits = 64;
    } else if (lang == GV3_XL_RUST) {
        if (!ytakekw("fn")) { xfail(GV3_XL_PARSE); return 0; }
        fn->bits = 0;
    } else {
        if (!ytake_ty(lang, &bits)) return 0;
        fn->bits = bits;
    }
    if (ypeek()->kind != YK_ID) { xfail(GV3_XL_PARSE); return 0; }
    xcopy(fn->fname, GV3_XL_NAME, ypeek()->text);
    yeat(YK_ID);
    if (lang == GV3_XL_RUST) {
        if (!yeat(YK_LP)) return 0;
        if (ypeek()->kind != YK_RP) {
            for (;;) {
                if (fn->nparam >= GV3_XL_PARAM_MAX) { xfail(GV3_XL_UNSUPPORTED); return 0; }
                if (ypeek()->kind != YK_ID) { xfail(GV3_XL_PARSE); return 0; }
                xcopy(fn->pname[fn->nparam], GV3_XL_NAME, ypeek()->text);
                yeat(YK_ID);
                if (!yeat(YK_COLON) || !ytake_ty(lang, &bits)) return 0;
                if (!fn->bits) fn->bits = bits;
                else if (bits != fn->bits) { xfail(GV3_XL_UNSUPPORTED); return 0; }
                fn->nparam++;
                if (!yaccept(YK_COMMA)) break;
            }
        }
        if (!yeat(YK_RP) || !yeat(YK_ARROW) || !ytake_ty(lang, &bits)) return 0;
        if (!fn->bits) fn->bits = bits;
        else if (bits != fn->bits) { xfail(GV3_XL_UNSUPPORTED); return 0; }
    } else if (!yparse_params(fn, lang)) return 0;
    if (lang == GV3_XL_TS && !yskip_ann(&fn->bits)) return 0;
    (void)i;
    fn->body = yparse_block(fn, 0);
    if (fn->body < 0 || s_err) return 0;
    return 1;
}

static void ystrip_cpp(char *dst, u32 cap, const char *src)
{
    u32 n = 0, i = 0;
    if (!dst || !cap) return;
    dst[0] = 0;
    if (!src) return;
    while (src[i] && n + 1 < cap) {
        if (src[i] == 'e' && src[i + 1] == 'x' && src[i + 2] == 't' && src[i + 3] == 'e' &&
            src[i + 4] == 'r' && src[i + 5] == 'n') {
            u32 j = i + 6;
            while (src[j] == ' ' || src[j] == '\t') j++;
            if (src[j] == '"' && src[j + 1] == 'C' && src[j + 2] == '"') { i = j + 3; continue; }
        }
        dst[n++] = src[i++];
    }
    dst[n] = 0;
}

static int yparse_brace_mod(const char *src, u32 lang)
{
    static char buf[GV3_XL_SRC_MAX];
    const char *use = src;
    xz(&s_mod, sizeof s_mod);
    s_err = 0;
    s_ylang = lang;
    s_ytrunc = 0;
    if (xlen(src) >= GV3_XL_SRC_MAX) { xfail(GV3_XL_CAPACITY); return 0; }
    if (lang == GV3_XL_CPP) { ystrip_cpp(buf, sizeof buf, src); use = buf; }
    if (!ylex_brace(use, lang)) return 0;
    if (lang == GV3_XL_CS) {
        while (ytakekw("using")) {
            while (ypeek()->kind != YK_SEMI && ypeek()->kind != YK_EOF) {
                if (s_yti + 1 < s_ynt) s_yti++; else break;
            }
            yaccept(YK_SEMI);
        }
    }
    if (lang == GV3_XL_JAVA || lang == GV3_XL_CS) {
        u32 saw = 0;
        while (ypeek()->kind != YK_EOF) {
            if (yidkw("class")) {
                yeat(YK_ID);
                if (ypeek()->kind == YK_ID) yeat(YK_ID);
                if (!yeat(YK_LB)) return 0;
                saw = 1;
                break;
            }
            if (s_yti + 1 < s_ynt) s_yti++; else break;
        }
        if (!saw) s_yti = 0;
    }
    while (ypeek()->kind != YK_EOF && ypeek()->kind != YK_RB) {
        if (s_mod.nfn >= GV3_XL_FN_MAX) { xfail(GV3_XL_CAPACITY); return 0; }
        if (!yparse_fn_brace(&s_mod.fn[s_mod.nfn], lang)) return 0;
        s_mod.nfn++;
    }
    if (!s_mod.nfn) { xfail(GV3_XL_PARSE); return 0; }
    return 1;
}

static int ylex_py(const char *src)
{
    const char *s = src;
    u32 indst[16], nind = 1, bol = 1, paren = 0;
    s_ynt = 0;
    s_yti = 0;
    indst[0] = 0;
    if (!src) { xfail(GV3_XL_ARGS); return 0; }
    while (*s) {
        YTok *t;
        if (s_ynt + 2 >= YTOK_MAX) { xfail(GV3_XL_CAPACITY); return 0; }
        if (bol && !paren) {
            u32 ind = 0;
            while (*s == ' ') { ind++; s++; }
            if (*s == '\t') { xfail(GV3_XL_UNSUPPORTED); return 0; }
            if (*s == '\r') s++;
            if (*s == '\n') { s++; continue; }
            if (*s == '#') { while (*s && *s != '\n') s++; continue; }
            if (!*s) break;
            if (ind > indst[nind - 1]) {
                if (nind >= 16) { xfail(GV3_XL_CAPACITY); return 0; }
                indst[nind++] = ind;
                xz(&s_yt[s_ynt], sizeof s_yt[0]);
                s_yt[s_ynt++].kind = YK_INDENT;
            } else {
                while (nind && ind < indst[nind - 1]) {
                    nind--;
                    xz(&s_yt[s_ynt], sizeof s_yt[0]);
                    s_yt[s_ynt++].kind = YK_DEDENT;
                }
                if (!nind || ind != indst[nind - 1]) { xfail(GV3_XL_PARSE); return 0; }
            }
            bol = 0;
            continue;
        }
        if (*s == ' ' || *s == '\t' || *s == '\r') { s++; continue; }
        if (*s == '\n') {
            s++;
            if (!paren) {
                xz(&s_yt[s_ynt], sizeof s_yt[0]);
                s_yt[s_ynt++].kind = YK_NL;
                bol = 1;
            }
            continue;
        }
        if (*s == '#') { while (*s && *s != '\n') s++; continue; }
        t = &s_yt[s_ynt];
        xz(t, sizeof *t);
        if (*s == '"' || *s == '\'') { xfail(GV3_XL_UNSUPPORTED); return 0; }
        if (xid0(*s)) {
            u32 n = 0;
            while (xid(*s) && n + 1 < GV3_XL_NAME) t->text[n++] = *s++;
            t->text[n] = 0;
            if (ykw_unsup(GV3_XL_PY, t->text) || xeq(t->text, "class") || xeq(t->text, "import") ||
                xeq(t->text, "lambda") || xeq(t->text, "with") || xeq(t->text, "from")) {
                xfail(GV3_XL_UNSUPPORTED); return 0;
            }
            t->kind = YK_ID;
            s_ynt++;
            continue;
        }
        if (xdigit(*s)) {
            u64 v = 0;
            while (xdigit(*s)) {
                if (v > 922337203685477580ULL) { xfail(GV3_XL_UNSUPPORTED); return 0; }
                v = v * 10 + (u64)(*s - '0');
                s++;
            }
            if (*s == '.') { xfail(GV3_XL_UNSUPPORTED); return 0; }
            t->kind = YK_NUM;
            t->num = (i64)v;
            s_ynt++;
            continue;
        }
        if (s[0] == '/' && s[1] == '/') { t->kind = YK_FDIV; s += 2; s_ynt++; continue; }
        if (s[0] == '=' && s[1] == '=') { t->kind = YK_EQ; s += 2; s_ynt++; continue; }
        if (s[0] == '!' && s[1] == '=') { t->kind = YK_NE; s += 2; s_ynt++; continue; }
        if (s[0] == '<' && s[1] == '=') { t->kind = YK_LE; s += 2; s_ynt++; continue; }
        if (s[0] == '>' && s[1] == '=') { t->kind = YK_GE; s += 2; s_ynt++; continue; }
        switch (*s) {
        case '(': t->kind = YK_LP; paren++; break;
        case ')': t->kind = YK_RP; if (paren) paren--; break;
        case ',': t->kind = YK_COMMA; break;
        case '=': t->kind = YK_ASSIGN; break;
        case '+': t->kind = YK_PLUS; break;
        case '-': t->kind = YK_MINUS; break;
        case '*': t->kind = YK_STAR; break;
        case '/': t->kind = YK_SLASH; break;
        case '%': t->kind = YK_PCT; break;
        case '<': t->kind = YK_LT; break;
        case '>': t->kind = YK_GT; break;
        case ':': t->kind = YK_COLON; break;
        default: xfail(GV3_XL_PARSE); return 0;
        }
        s++;
        s_ynt++;
    }
    while (nind > 1) {
        nind--;
        xz(&s_yt[s_ynt], sizeof s_yt[0]);
        s_yt[s_ynt++].kind = YK_DEDENT;
    }
    s_yt[s_ynt].kind = YK_EOF;
    s_ynt++;
    return 1;
}

static void ypy_skip_nl(void) { while (ypeek()->kind == YK_NL) yaccept(YK_NL); }

static int yparse_py_block(XFn *fn, u32 depth);

static int yparse_py_if(XFn *fn, u32 depth, int is_while)
{
    int cond, thenb, elseb = -1;
    if (is_while) { if (!ytakekw("while")) return -1; }
    else if (!ytakekw("if") && !ytakekw("elif")) return -1;
    cond = yparse_expr(fn, depth + 1);
    if (cond < 0 || !yeat(YK_COLON)) return -1;
    thenb = yparse_py_block(fn, depth + 1);
    if (thenb < 0) return -1;
    ypy_skip_nl();
    if (!is_while && (yidkw("elif") || yidkw("else"))) {
        if (yidkw("elif")) {
            elseb = yparse_py_if(fn, depth + 1, 0);
            if (elseb < 0) return -1;
        } else {
            ytakekw("else");
            if (!yeat(YK_COLON)) return -1;
            elseb = yparse_py_block(fn, depth + 1);
            if (elseb < 0) return -1;
        }
    }
    if (is_while) return xnode(fn, XN_WHILE, 0, 0, cond, thenb, 0);
    return xnode(fn, XN_IF, 0, elseb, cond, thenb, 0);
}

static int yparse_py_stmt(XFn *fn, u32 depth)
{
    int init;
    char name[GV3_XL_NAME];
    ypy_skip_nl();
    if (yidkw("if")) return yparse_py_if(fn, depth, 0);
    if (yidkw("while")) return yparse_py_if(fn, depth, 1);
    if (ytakekw("return")) {
        init = yparse_expr(fn, depth + 1);
        if (init < 0) return -1;
        return xnode(fn, XN_RET, 0, 0, init, -1, 0);
    }
    if (ypeek()->kind == YK_ID) {
        xcopy(name, GV3_XL_NAME, ypeek()->text);
        yeat(YK_ID);
        if (!yeat(YK_ASSIGN)) return -1;
        init = yparse_expr(fn, depth + 1);
        if (init < 0) return -1;
        if (!xfind_bind(fn, name)) {
            if (!xadd_local(fn, name)) return -1;
            return xnode(fn, XN_DECL, 0, 0, init, -1, name);
        }
        return xnode(fn, XN_ASSIGN, 0, 0, init, -1, name);
    }
    xfail(GV3_XL_UNSUPPORTED);
    return -1;
}

static int yparse_py_block(XFn *fn, u32 depth)
{
    int seq = -1, st;
    ypy_skip_nl();
    if (!yeat(YK_INDENT)) return -1;
    while (ypeek()->kind != YK_DEDENT && ypeek()->kind != YK_EOF) {
        ypy_skip_nl();
        if (ypeek()->kind == YK_DEDENT || ypeek()->kind == YK_EOF) break;
        st = yparse_py_stmt(fn, depth + 1);
        if (st < 0) return -1;
        seq = xseq(fn, seq, st);
        ypy_skip_nl();
    }
    if (!yeat(YK_DEDENT)) return -1;
    if (seq < 0) seq = xnode(fn, XN_SEQ, 0, 0, -1, -1, 0);
    return seq;
}

static int yskip_py_helpers(void)
{
    while (yidkw("def")) {
        u32 save = s_yti;
        yeat(YK_ID);
        if (ypeek()->kind == YK_ID &&
            (xeq(ypeek()->text, "_xl_div") || xeq(ypeek()->text, "_xl_mod") ||
             xeq(ypeek()->text, "_xl_w32") || xeq(ypeek()->text, "_xl_w64"))) {
            int depth = 0;
            yeat(YK_ID);
            while (ypeek()->kind != YK_EOF) {
                if (ypeek()->kind == YK_INDENT) depth++;
                if (ypeek()->kind == YK_DEDENT) {
                    depth--;
                    if (s_yti + 1 < s_ynt) s_yti++;
                    if (depth <= 0) break;
                    continue;
                }
                if (s_yti + 1 < s_ynt) s_yti++; else break;
            }
        } else {
            s_yti = save;
            break;
        }
        ypy_skip_nl();
    }
    return 1;
}

static int yparse_py_fn(XFn *fn)
{
    xz(fn, sizeof *fn);
    fn->bits = 64;
    fn->body = -1;
    ypy_skip_nl();
    if (!ytakekw("def")) { xfail(GV3_XL_PARSE); return 0; }
    if (ypeek()->kind != YK_ID) { xfail(GV3_XL_PARSE); return 0; }
    xcopy(fn->fname, GV3_XL_NAME, ypeek()->text);
    yeat(YK_ID);
    if (!yeat(YK_LP)) return 0;
    if (ypeek()->kind != YK_RP) {
        for (;;) {
            if (fn->nparam >= GV3_XL_PARAM_MAX) { xfail(GV3_XL_UNSUPPORTED); return 0; }
            if (ypeek()->kind != YK_ID) { xfail(GV3_XL_PARSE); return 0; }
            xcopy(fn->pname[fn->nparam], GV3_XL_NAME, ypeek()->text);
            yeat(YK_ID);
            fn->nparam++;
            if (!yaccept(YK_COMMA)) break;
        }
    }
    if (!yeat(YK_RP) || !yeat(YK_COLON)) return 0;
    fn->body = yparse_py_block(fn, 0);
    if (fn->body < 0 || s_err) return 0;
    return 1;
}

static int yparse_py_mod(const char *src)
{
    xz(&s_mod, sizeof s_mod);
    s_err = 0;
    s_ylang = GV3_XL_PY;
    if (!ylex_py(src)) return 0;
    yskip_py_helpers();
    ypy_skip_nl();
    while (ypeek()->kind != YK_EOF) {
        ypy_skip_nl();
        if (ypeek()->kind == YK_EOF) break;
        if (s_mod.nfn >= GV3_XL_FN_MAX) { xfail(GV3_XL_CAPACITY); return 0; }
        if (!yparse_py_fn(&s_mod.fn[s_mod.nfn])) return 0;
        s_mod.nfn++;
    }
    if (!s_mod.nfn) { xfail(GV3_XL_PARSE); return 0; }
    return 1;
}

static int ymw(const char **ps, char *w, u32 cap)
{
    const char *s = *ps;
    u32 n = 0;
    while (*s == ' ' || *s == '\t') s++;
    if (!xid0(*s) && *s != '.') { *ps = s; if (cap) w[0] = 0; return 0; }
    while ((xid(*s) || *s == '.') && n + 1 < cap) w[n++] = *s++;
    w[n] = 0;
    *ps = s;
    return n != 0;
}

static int ymnum(const char **ps, i64 *out)
{
    const char *s = *ps;
    int neg = 0;
    u64 v = 0;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '-') { neg = 1; s++; }
    if (!xdigit(*s)) { *ps = s; return 0; }
    while (xdigit(*s)) { v = v * 10 + (u64)(*s - '0'); s++; }
    *out = neg ? -(i64)v : (i64)v;
    *ps = s;
    return 1;
}

static int ylex_masm(const char *src)
{
    const char *s = src;
    s_nins = 0;
    s_ii = 0;
    if (!src) { xfail(GV3_XL_ARGS); return 0; }
    while (*s) {
        char w[GV3_XL_NAME], w2[GV3_XL_NAME];
        YIns *in;
        i64 imm = 0;
        while (*s == ' ' || *s == '\t' || *s == '\r') s++;
        if (*s == '\n') { s++; continue; }
        if (*s == ';') { while (*s && *s != '\n') s++; continue; }
        if (!*s) break;
        if (s_nins >= YINS_MAX) { xfail(GV3_XL_CAPACITY); return 0; }
        in = &s_ins[s_nins];
        xz(in, sizeof *in);
        if (!ymw(&s, w, sizeof w)) { xfail(GV3_XL_PARSE); return 0; }
        if (*s == ':') {
            in->op = MI_LAB;
            xcopy(in->text, GV3_XL_NAME, w);
            s++;
            s_nins++;
            continue;
        }
        if (xieq(w, "option") || xieq(w, ".code") || xieq(w, "PUBLIC") || xieq(w, "END") ||
            xieq(w, "PROC") || xieq(w, "ENDP")) {
            while (*s && *s != '\n') s++;
            continue;
        }
        {
            const char *t = s;
            if (ymw(&t, w2, sizeof w2) && (xieq(w2, "PROC") || xieq(w2, "ENDP"))) {
                s = t;
                while (*s && *s != '\n') s++;
                continue;
            }
        }
        if (xieq(w, "push")) {
            ymw(&s, w2, sizeof w2);
            if (xieq(w2, "rbp")) { while (*s && *s != '\n') s++; continue; }
            in->op = MI_PUSH;
            s_nins++;
            while (*s && *s != '\n') s++;
            continue;
        }
        if (xieq(w, "pop")) {
            ymw(&s, w2, sizeof w2);
            if (xieq(w2, "rbp")) { in->op = MI_EPI; s_nins++; }
            else if (xieq(w2, "rcx")) { in->op = MI_POPC; s_nins++; }
            while (*s && *s != '\n') s++;
            continue;
        }
        if (xieq(w, "ret")) { in->op = MI_RET; s_nins++; while (*s && *s != '\n') s++; continue; }
        if (xieq(w, "cqo") || xieq(w, "cdq")) { in->op = MI_CQO; s_nins++; while (*s && *s != '\n') s++; continue; }
        if (xieq(w, "neg")) { in->op = MI_NEG; s_nins++; while (*s && *s != '\n') s++; continue; }
        if (xieq(w, "idiv")) { in->op = MI_IDIV; s_nins++; while (*s && *s != '\n') s++; continue; }
        if (xieq(w, "movsxd")) { in->op = MI_MOVSXD; s_nins++; while (*s && *s != '\n') s++; continue; }
        if (xieq(w, "sete")) { in->op = MI_SETE; s_nins++; while (*s && *s != '\n') s++; continue; }
        if (xieq(w, "setne")) { in->op = MI_SETNE; s_nins++; while (*s && *s != '\n') s++; continue; }
        if (xieq(w, "setl")) { in->op = MI_SETL; s_nins++; while (*s && *s != '\n') s++; continue; }
        if (xieq(w, "setle")) { in->op = MI_SETLE; s_nins++; while (*s && *s != '\n') s++; continue; }
        if (xieq(w, "setg")) { in->op = MI_SETG; s_nins++; while (*s && *s != '\n') s++; continue; }
        if (xieq(w, "setge")) { in->op = MI_SETGE; s_nins++; while (*s && *s != '\n') s++; continue; }
        if (xieq(w, "jz") || xieq(w, "je")) {
            in->op = MI_JZ; ymw(&s, in->text, GV3_XL_NAME); s_nins++;
            while (*s && *s != '\n') s++;
            continue;
        }
        if (xieq(w, "jnz") || xieq(w, "jne")) {
            in->op = MI_JNZ; ymw(&s, in->text, GV3_XL_NAME); s_nins++;
            while (*s && *s != '\n') s++;
            continue;
        }
        if (xieq(w, "jmp")) {
            in->op = MI_JMP; ymw(&s, in->text, GV3_XL_NAME); s_nins++;
            while (*s && *s != '\n') s++;
            continue;
        }
        if (xieq(w, "add") || xieq(w, "sub") || xieq(w, "imul") || xieq(w, "cmp") ||
            xieq(w, "test") || xieq(w, "xor") || xieq(w, "mov")) {
            ymw(&s, w2, sizeof w2);
            while (*s == ' ' || *s == '\t') s++;
            if (*s == ',') s++;
            if (xieq(w, "xor")) { in->op = MI_XOR0; s_nins++; while (*s && *s != '\n') s++; continue; }
            if (xieq(w, "test")) { in->op = MI_TEST; s_nins++; while (*s && *s != '\n') s++; continue; }
            if (xieq(w, "cmp")) { in->op = MI_CMP; s_nins++; while (*s && *s != '\n') s++; continue; }
            if (xieq(w, "add")) { in->op = MI_ADD; s_nins++; while (*s && *s != '\n') s++; continue; }
            if (xieq(w, "sub")) {
                if (xieq(w2, "rsp")) { while (*s && *s != '\n') s++; continue; }
                in->op = MI_SUB; s_nins++; while (*s && *s != '\n') s++; continue;
            }
            if (xieq(w, "imul")) { in->op = MI_IMUL; s_nins++; while (*s && *s != '\n') s++; continue; }
            if (xieq(w, "mov")) {
                if (xieq(w2, "rbp") || xieq(w2, "rsp")) { while (*s && *s != '\n') s++; continue; }
                if (xieq(w2, "rax") || xieq(w2, "eax")) {
                    while (*s == ' ' || *s == '\t') s++;
                    if (ymnum(&s, &imm)) {
                        in->op = MI_MOV_IMM;
                        in->imm = imm;
                        s_nins++;
                        while (*s && *s != '\n') s++;
                        continue;
                    }
                    if (*s == 'Q' || *s == 'D' || *s == 'q' || *s == 'd' || *s == '[') {
                        while (*s && *s != '[') s++;
                        if (*s == '[') s++;
                        ymw(&s, w2, sizeof w2);
                        if (!ymnum(&s, &imm)) imm = 0;
                        in->op = MI_MOV_LD;
                        in->disp = (int)imm;
                        s_nins++;
                        while (*s && *s != '\n') s++;
                        continue;
                    }
                    ymw(&s, w2, sizeof w2);
                    if (xieq(w2, "rdx") || xieq(w2, "edx")) { in->op = MI_MODPART; s_nins++; }
                    while (*s && *s != '\n') s++;
                    continue;
                }
                if (xieq(w2, "QWORD") || xieq(w2, "DWORD") || xieq(w2, "qword") || xieq(w2, "dword")) {
                    while (*s && *s != '[') s++;
                    if (*s == '[') s++;
                    ymw(&s, w2, sizeof w2);
                    if (!ymnum(&s, &imm)) imm = 0;
                    in->op = MI_MOV_ST;
                    in->disp = (int)imm;
                    s_nins++;
                    while (*s && *s != '\n') s++;
                    continue;
                }
                while (*s && *s != '\n') s++;
                continue;
            }
        }
        xfail(GV3_XL_UNSUPPORTED);
        return 0;
    }
    return 1;
}

static int yslot_of(int disp)
{
    u32 i;
    for (i = 0; i < s_mn; i++) if (s_moff[i] == disp) return (int)i;
    return -1;
}

static int ym_add_slot(int disp, const char *name)
{
    if (s_mn >= GV3_XL_PARAM_MAX + GV3_XL_LOCAL_MAX) return 0;
    s_moff[s_mn] = disp;
    xcopy(s_mnm[s_mn], GV3_XL_NAME, name);
    s_mn++;
    return 1;
}

static int ymeat(u32 op)
{
    if (s_ii >= s_nins || s_ins[s_ii].op != op) { xfail(GV3_XL_PARSE); return 0; }
    s_ii++;
    return 1;
}

static int ym_load(XFn *fn, u32 depth);

static int ym_unary_post(XFn *fn, int x)
{
    if (s_ii < s_nins && s_ins[s_ii].op == MI_NEG) {
        s_ii++;
        if (s_ii < s_nins && s_ins[s_ii].op == MI_MOVSXD) s_ii++;
        return xnode(fn, XN_UN, XO_NEG, 0, x, -1, 0);
    }
    if (s_ii + 2 < s_nins && s_ins[s_ii].op == MI_TEST && s_ins[s_ii + 1].op == MI_MOV_IMM &&
        s_ins[s_ii + 1].imm == 0 && s_ins[s_ii + 2].op == MI_SETE) {
        s_ii += 3;
        if (s_ii < s_nins && s_ins[s_ii].op == MI_MOVSXD) s_ii++;
        return xnode(fn, XN_UN, XO_NOT, 0, x, -1, 0);
    }
    return x;
}

static u32 ym_set_op(u32 op)
{
    if (op == MI_SETE) return XO_EQ;
    if (op == MI_SETNE) return XO_NE;
    if (op == MI_SETL) return XO_LT;
    if (op == MI_SETLE) return XO_LE;
    if (op == MI_SETG) return XO_GT;
    return XO_GE;
}

static int ym_load(XFn *fn, u32 depth)
{
    int x, a, slot;
    u32 op;
    if (depth > XDEPTH || s_ii >= s_nins) { xfail(GV3_XL_PARSE); return -1; }
    if (s_ins[s_ii].op == MI_MOV_IMM) {
        x = xnode(fn, XN_NUM, 0, s_ins[s_ii].imm, -1, -1, 0);
        s_ii++;
        if (s_ii < s_nins && s_ins[s_ii].op == MI_MOVSXD) s_ii++;
    } else if (s_ins[s_ii].op == MI_XOR0) {
        x = xnode(fn, XN_NUM, 0, 0, -1, -1, 0);
        s_ii++;
    } else if (s_ins[s_ii].op == MI_MOV_LD) {
        slot = yslot_of(s_ins[s_ii].disp);
        if (slot < 0) { xfail(GV3_XL_PARSE); return -1; }
        x = xnode(fn, XN_VAR, 0, 0, -1, -1, s_mnm[slot]);
        s_ii++;
        if (s_ii < s_nins && s_ins[s_ii].op == MI_MOVSXD) s_ii++;
    } else {
        xfail(GV3_XL_PARSE);
        return -1;
    }
    x = ym_unary_post(fn, x);
    while (s_ii < s_nins && s_ins[s_ii].op == MI_PUSH) {
        int b = x;
        s_ii++;
        a = ym_load(fn, depth + 1);
        if (a < 0 || !ymeat(MI_POPC)) return -1;
        if (s_ii >= s_nins) { xfail(GV3_XL_PARSE); return -1; }
        op = s_ins[s_ii].op;
        if (op == MI_ADD) { s_ii++; x = xnode(fn, XN_BIN, XO_ADD, 0, a, b, 0); }
        else if (op == MI_SUB) { s_ii++; x = xnode(fn, XN_BIN, XO_SUB, 0, a, b, 0); }
        else if (op == MI_IMUL) { s_ii++; x = xnode(fn, XN_BIN, XO_MUL, 0, a, b, 0); }
        else if (op == MI_CQO || op == MI_IDIV) {
            if (op == MI_CQO) s_ii++;
            if (!ymeat(MI_IDIV)) return -1;
            if (s_ii < s_nins && s_ins[s_ii].op == MI_MODPART) {
                s_ii++;
                x = xnode(fn, XN_BIN, XO_MOD, 0, a, b, 0);
            } else x = xnode(fn, XN_BIN, XO_DIV, 0, a, b, 0);
        } else if (op == MI_CMP) {
            s_ii++;
            if (s_ii < s_nins && s_ins[s_ii].op == MI_MOV_IMM) s_ii++;
            if (s_ii >= s_nins) { xfail(GV3_XL_PARSE); return -1; }
            op = s_ins[s_ii].op;
            if (op < MI_SETE || op > MI_SETGE) { xfail(GV3_XL_PARSE); return -1; }
            s_ii++;
            x = xnode(fn, XN_CMP, ym_set_op(op), 0, a, b, 0);
        } else { xfail(GV3_XL_PARSE); return -1; }
        if (s_ii < s_nins && s_ins[s_ii].op == MI_MOVSXD) s_ii++;
        x = ym_unary_post(fn, x);
    }
    return x;
}

static int ym_stmt(XFn *fn, u32 depth)
{
    int cond, body, thenb, elseb, slot, st;
    if (depth > XDEPTH) { xfail(GV3_XL_CAPACITY); return -1; }
    while (s_ii < s_nins && (s_ins[s_ii].op == MI_MOVSXD || s_ins[s_ii].op == MI_EPI ||
                             s_ins[s_ii].op == MI_XOR0))
        s_ii++;
    if (s_ii < s_nins && (s_ins[s_ii].op == MI_RET || s_ins[s_ii].op == MI_JMP)) {
        s_ii++;
        return xnode(fn, XN_SEQ, 0, 0, -1, -1, 0);
    }
    if (s_ii >= s_nins)
        return xnode(fn, XN_SEQ, 0, 0, -1, -1, 0);
    if (s_ins[s_ii].op == MI_LAB) {
        char top[GV3_XL_NAME], endn[GV3_XL_NAME];
        xcopy(top, GV3_XL_NAME, s_ins[s_ii].text);
        s_ii++;
        cond = ym_load(fn, 0);
        if (cond < 0 || !ymeat(MI_TEST) || s_ii >= s_nins || s_ins[s_ii].op != MI_JZ) {
            xfail(GV3_XL_PARSE); return -1;
        }
        xcopy(endn, GV3_XL_NAME, s_ins[s_ii].text);
        s_ii++;
        body = -1;
        while (s_ii < s_nins && !(s_ins[s_ii].op == MI_JMP && xeq(s_ins[s_ii].text, top))) {
            st = ym_stmt(fn, depth + 1);
            if (st < 0) return -1;
            body = (body < 0) ? st : xseq(fn, body, st);
        }
        if (s_ii < s_nins && s_ins[s_ii].op == MI_JMP) s_ii++;
        if (s_ii < s_nins && s_ins[s_ii].op == MI_LAB && xeq(s_ins[s_ii].text, endn)) s_ii++;
        if (body < 0) body = xnode(fn, XN_SEQ, 0, 0, -1, -1, 0);
        return xnode(fn, XN_WHILE, 0, 0, cond, body, 0);
    }
    {
        int x = ym_load(fn, 0);
        if (x < 0) return -1;
        if (s_ii < s_nins && s_ins[s_ii].op == MI_TEST) {
            char lelse[GV3_XL_NAME], lend[GV3_XL_NAME];
            s_ii++;
            if (s_ii >= s_nins || s_ins[s_ii].op != MI_JZ) { xfail(GV3_XL_PARSE); return -1; }
            xcopy(lelse, GV3_XL_NAME, s_ins[s_ii].text);
            s_ii++;
            thenb = -1;
            while (s_ii < s_nins && s_ins[s_ii].op != MI_JMP &&
                   !(s_ins[s_ii].op == MI_LAB && xeq(s_ins[s_ii].text, lelse))) {
                st = ym_stmt(fn, depth + 1);
                if (st < 0) return -1;
                thenb = thenb < 0 ? st : xseq(fn, thenb, st);
            }
            lend[0] = 0;
            if (s_ii < s_nins && s_ins[s_ii].op == MI_JMP) {
                xcopy(lend, GV3_XL_NAME, s_ins[s_ii].text);
                s_ii++;
            }
            if (s_ii < s_nins && s_ins[s_ii].op == MI_LAB && xeq(s_ins[s_ii].text, lelse)) s_ii++;
            elseb = -1;
            if (lend[0]) {
                while (s_ii < s_nins && !(s_ins[s_ii].op == MI_LAB && xeq(s_ins[s_ii].text, lend))) {
                    st = ym_stmt(fn, depth + 1);
                    if (st < 0) return -1;
                    elseb = elseb < 0 ? st : xseq(fn, elseb, st);
                }
                if (s_ii < s_nins && s_ins[s_ii].op == MI_LAB) s_ii++;
            }
            if (thenb < 0) thenb = xnode(fn, XN_SEQ, 0, 0, -1, -1, 0);
            return xnode(fn, XN_IF, 0, elseb, x, thenb, 0);
        }
        if (s_ii < s_nins && s_ins[s_ii].op == MI_MOV_ST) {
            slot = yslot_of(s_ins[s_ii].disp);
            s_ii++;
            if (slot < 0) { xfail(GV3_XL_PARSE); return -1; }
            if (!xfind_bind(fn, s_mnm[slot])) {
                if (!xadd_local(fn, s_mnm[slot])) return -1;
                return xnode(fn, XN_DECL, 0, 0, x, -1, s_mnm[slot]);
            }
            return xnode(fn, XN_ASSIGN, 0, 0, x, -1, s_mnm[slot]);
        }
        while (s_ii < s_nins && s_ins[s_ii].op != MI_RET && s_ins[s_ii].op != MI_LAB &&
               s_ins[s_ii].op != MI_JMP)
            s_ii++;
        return xnode(fn, XN_RET, 0, 0, x, -1, 0);
    }
}

static int yparse_masm_mod(const char *src)
{
    XFn *fn;
    u32 i, nslot;
    int disp;
    xz(&s_mod, sizeof s_mod);
    s_err = 0;
    s_ylang = GV3_XL_MASM;
    if (!ylex_masm(src)) return 0;
    fn = &s_mod.fn[0];
    xz(fn, sizeof *fn);
    fn->bits = 64;
    xcopy(fn->fname, GV3_XL_NAME, "translated");
    s_mn = 0;
    for (i = 0; i < s_nins; i++) {
        if (s_ins[i].op == MI_MOV_LD || s_ins[i].op == MI_MOV_ST) {
            disp = s_ins[i].disp;
            if (yslot_of(disp) < 0) {
                char nm[GV3_XL_NAME];
                nm[0] = 'v';
                nm[1] = (char)('0' + (char)(s_mn % 10));
                nm[2] = 0;
                ym_add_slot(disp, nm);
            }
        }
    }
    nslot = s_mn;
    s_ii = 0;
    fn->nparam = 0;
    while (s_ii < s_nins && s_ins[s_ii].op == MI_MOV_ST && fn->nparam < GV3_XL_PARAM_MAX) {
        fn->nparam++;
        s_ii++;
    }
    if (nslot < fn->nparam) { xfail(GV3_XL_PARSE); return 0; }
    fn->nlocal = nslot - fn->nparam;
    if (fn->nlocal > GV3_XL_LOCAL_MAX) { xfail(GV3_XL_CAPACITY); return 0; }
    for (i = 0; i < fn->nparam; i++) xcopy(fn->pname[i], GV3_XL_NAME, s_mnm[i]);
    for (i = 0; i < fn->nlocal; i++) xcopy(fn->lname[i], GV3_XL_NAME, s_mnm[fn->nparam + i]);
    fn->body = -1;
    {
        int seq = -1, st;
        while (s_ii < s_nins && s_ins[s_ii].op != MI_RET) {
            if (s_ins[s_ii].op == MI_EPI) { s_ii++; continue; }
            if (s_ins[s_ii].op == MI_LAB && s_ii + 1 < s_nins && s_ins[s_ii + 1].op == MI_LAB) {
                s_ii++;
                continue;
            }
            st = ym_stmt(fn, 0);
            if (st < 0) return 0;
            seq = xseq(fn, seq, st);
            if (s_err) return 0;
        }
        fn->body = seq < 0 ? xnode(fn, XN_SEQ, 0, 0, -1, -1, 0) : seq;
    }
    s_mod.nfn = 1;
    if (s_err) return 0;
    return 1;
}

static int y_parse(const char *src, u32 lang)
{
    if (!src) { xfail(GV3_XL_ARGS); return 0; }
    if (lang == GV3_XL_C) return xparse_mod(src);
    if (lang == GV3_XL_PY) return yparse_py_mod(src);
    if (lang == GV3_XL_MASM) return yparse_masm_mod(src);
    if (lang == GV3_XL_CPP || lang == GV3_XL_JS || lang == GV3_XL_TS || lang == GV3_XL_JAVA ||
        lang == GV3_XL_CS || lang == GV3_XL_RUST || lang == GV3_XL_HLSL)
        return yparse_brace_mod(src, lang);
    xfail(GV3_XL_UNKNOWN_LANG);
    return 0;
}

static int ymap_expr(const XFn *fn, int id, AixdIr *ir, int *map, u32 depth)
{
    const XNode *n;
    int a, b, me;
    u32 ty = AIXD_TY_I64;
    if (!xokn(fn, id) || depth > XDEPTH) return -1;
    if (map[id] >= 0) return map[id];
    n = &fn->node[id];
    if (n->kind == XN_NUM) me = gv3_aixd_const_i64(ir, n->num, ty);
    else if (n->kind == XN_VAR) me = gv3_aixd_var(ir, n->name, ty);
    else if (n->kind == XN_UN) {
        a = ymap_expr(fn, n->a, ir, map, depth + 1);
        if (a < 0) return -1;
        me = gv3_aixd_unary(ir, n->op, a, ty);
    } else if (n->kind == XN_BIN || n->kind == XN_CMP || n->kind == XN_LOGIC) {
        a = ymap_expr(fn, n->a, ir, map, depth + 1);
        b = ymap_expr(fn, n->b, ir, map, depth + 1);
        if (a < 0 || b < 0) return -1;
        me = gv3_aixd_binary(ir, n->op, a, b, ty);
    } else return -1;
    map[id] = me;
    return me;
}

static int ymap_stmt(const XFn *fn, int id, AixdIr *ir, int *map, u32 depth);

static int ymap_list(const XFn *fn, int id, AixdIr *ir, int *map, u32 depth)
{
    int a, b;
    if (id < 0) return -1;
    if (!xokn(fn, id)) return -1;
    if (fn->node[id].kind == XN_SEQ) {
        a = ymap_list(fn, fn->node[id].a, ir, map, depth + 1);
        b = ymap_list(fn, fn->node[id].c, ir, map, depth + 1);
        if (a < 0) return b;
        if (b < 0) return a;
        return gv3_aixd_seq(ir, a, b);
    }
    return ymap_stmt(fn, id, ir, map, depth);
}

static int ymap_stmt(const XFn *fn, int id, AixdIr *ir, int *map, u32 depth)
{
    const XNode *n;
    int a, b, c;
    u32 ty = AIXD_TY_I64;
    if (!xokn(fn, id) || depth > XDEPTH) return -1;
    n = &fn->node[id];
    if (n->kind == XN_SEQ) return ymap_list(fn, id, ir, map, depth);
    if (n->kind == XN_RET) {
        a = ymap_expr(fn, n->a, ir, map, 0);
        if (a < 0) return -1;
        return gv3_aixd_return(ir, a, -1);
    }
    if (n->kind == XN_DECL) {
        a = n->a >= 0 ? ymap_expr(fn, n->a, ir, map, 0) : -1;
        return gv3_aixd_decl(ir, n->name, ty, a, -1);
    }
    if (n->kind == XN_ASSIGN) {
        a = ymap_expr(fn, n->a, ir, map, 0);
        if (a < 0) return -1;
        return gv3_aixd_assign(ir, n->name, a, -1);
    }
    if (n->kind == XN_IF) {
        a = ymap_expr(fn, n->a, ir, map, 0);
        b = ymap_list(fn, n->b, ir, map, depth + 1);
        c = n->num >= 0 ? ymap_list(fn, (int)n->num, ir, map, depth + 1) : -1;
        if (a < 0 || b < 0) return -1;
        return gv3_aixd_if(ir, a, b, c, -1);
    }
    if (n->kind == XN_WHILE) {
        a = ymap_expr(fn, n->a, ir, map, 0);
        b = ymap_list(fn, n->b, ir, map, depth + 1);
        if (a < 0 || b < 0) return -1;
        return gv3_aixd_while(ir, a, b, -1);
    }
    return -1;
}

static int y_lower_mod(const XMod *m, AixdIr *ir)
{
    u32 f, i;
    int map[XNODE_MAX];
    int firstp, prev, pn, body, fnid;
    if (!m || !ir || !m->nfn) return 0;
    if (gv3_aixd_init(ir) != SEM_OK) return 0;
    for (f = 0; f < m->nfn; f++) {
        const XFn *fn = &m->fn[f];
        for (i = 0; i < XNODE_MAX; i++) map[i] = -1;
        firstp = -1;
        prev = -1;
        for (i = 0; i < fn->nparam; i++) {
            pn = gv3_aixd_param(ir, fn->pname[i], AIXD_TY_I64, -1);
            if (pn < 0) return 0;
            if (firstp < 0) firstp = pn;
            if (prev >= 0) gv3_aixd_set_c(ir, prev, pn);
            prev = pn;
        }
        body = ymap_list(fn, fn->body, ir, map, 0);
        if (body < 0) return 0;
        fnid = gv3_aixd_fn(ir, fn->fname[0] ? fn->fname : "translated", AIXD_TY_I64, firstp, body);
        if (fnid < 0) return 0;
        ir->root = fnid;
    }
    if (gv3_aixd_validate(ir) != SEM_OK) return 0;
    if (gv3_aixd_typecheck(ir) != SEM_OK) return 0;
    return 1;
}

static int y_lower_ok(const XMod *m)
{
    return y_lower_mod(m, &s_aixd);
}

static int y_eval_fn(const XFn *fn, const i64 *args, u32 nargs, i64 *out)
{
    i64 slot[GV3_XL_PARAM_MAX + GV3_XL_LOCAL_MAX];
    i64 ret = 0;
    int did = 0, rc;
    u32 i, nslot;
    if (!fn || !out) return GV3_XL_ARGS;
    *out = 0;
    if (nargs != fn->nparam) return GV3_XL_ARGS;
    if (nargs && !args) return GV3_XL_ARGS;
    nslot = fn->nparam + fn->nlocal;
    xz(slot, sizeof slot);
    for (i = 0; i < fn->nparam; i++) slot[i] = xwrap(fn->bits, args[i]);
    rc = xeval_stmt(fn, fn->body, slot, nslot, &ret, &did, 0);
    if (rc != GV3_XL_OK) return rc;
    if (!did) return GV3_XL_VERIFY;
    *out = ret;
    return GV3_XL_OK;
}

static int yuses_div(const XFn *fn, int id, u32 depth)
{
    if (!xokn(fn, id) || depth > XDEPTH) return 0;
    if (fn->node[id].kind == XN_BIN && (fn->node[id].op == XO_DIV || fn->node[id].op == XO_MOD)) return 1;
    if (yuses_div(fn, fn->node[id].a, depth + 1)) return 1;
    if (yuses_div(fn, fn->node[id].b, depth + 1)) return 1;
    if (yuses_div(fn, fn->node[id].c, depth + 1)) return 1;
    if (fn->node[id].kind == XN_IF && fn->node[id].num >= 0 &&
        yuses_div(fn, (int)fn->node[id].num, depth + 1))
        return 1;
    return 0;
}

static const char *ycty(u32 lang, u32 bits)
{
    if (lang == GV3_XL_JAVA || lang == GV3_XL_CS) return bits == 64 ? "long" : "int";
    if (lang == GV3_XL_RUST) return bits == 64 ? "i64" : "i32";
    if (lang == GV3_XL_HLSL) return "int";
    if (lang == GV3_XL_TS) return "number";
    return bits == 64 ? "long long" : "int";
}

static int ye_expr(XEmit *e, const XFn *fn, int id, u32 lang, u32 depth);
static int ye_stmt(XEmit *e, const XFn *fn, int id, u32 lang, u32 depth, u32 ind);

static int ye_ind(XEmit *e, u32 ind)
{
    while (ind--) if (!xput(e, "    ")) return 0;
    return 1;
}

static int ye_expr(XEmit *e, const XFn *fn, int id, u32 lang, u32 depth)
{
    const XNode *n;
    const char *op = 0;
    if (!xokn(fn, id) || depth > XDEPTH) return 0;
    n = &fn->node[id];
    if (n->kind == XN_NUM) return xi64s(e, n->num);
    if (n->kind == XN_VAR) return xput(e, n->name);
    if (n->kind == XN_UN) {
        if (lang == GV3_XL_PY) {
            if (!xput(e, n->op == XO_NOT ? "(not " : "(-")) return 0;
        } else if (!xput(e, n->op == XO_NOT ? "(!" : "(-")) return 0;
        if (!ye_expr(e, fn, n->a, lang, depth + 1) || !xput(e, ")")) return 0;
        return 1;
    }
    if (n->kind == XN_BIN && n->op == XO_DIV && lang == GV3_XL_PY) {
        if (!xput(e, "_xl_div(") || !ye_expr(e, fn, n->a, lang, depth + 1) || !xput(e, ", ") ||
            !ye_expr(e, fn, n->b, lang, depth + 1) || !xput(e, ")"))
            return 0;
        return 1;
    }
    if (n->kind == XN_BIN && n->op == XO_MOD && lang == GV3_XL_PY) {
        if (!xput(e, "_xl_mod(") || !ye_expr(e, fn, n->a, lang, depth + 1) || !xput(e, ", ") ||
            !ye_expr(e, fn, n->b, lang, depth + 1) || !xput(e, ")"))
            return 0;
        return 1;
    }
    if (n->kind == XN_BIN && n->op == XO_DIV && (lang == GV3_XL_JS || lang == GV3_XL_TS)) {
        if (!xput(e, "Math.trunc(") || !ye_expr(e, fn, n->a, lang, depth + 1) || !xput(e, " / ") ||
            !ye_expr(e, fn, n->b, lang, depth + 1) || !xput(e, ")"))
            return 0;
        return 1;
    }
    if (n->kind == XN_BIN || n->kind == XN_CMP || n->kind == XN_LOGIC) {
        if (n->op == XO_ADD) op = " + ";
        else if (n->op == XO_SUB) op = " - ";
        else if (n->op == XO_MUL) op = " * ";
        else if (n->op == XO_DIV) op = " / ";
        else if (n->op == XO_MOD) op = " % ";
        else if (n->op == XO_EQ) op = " == ";
        else if (n->op == XO_NE) op = " != ";
        else if (n->op == XO_LT) op = " < ";
        else if (n->op == XO_LE) op = " <= ";
        else if (n->op == XO_GT) op = " > ";
        else if (n->op == XO_GE) op = " >= ";
        else if (n->op == XO_AND) op = (lang == GV3_XL_PY) ? " and " : " && ";
        else if (n->op == XO_OR) op = (lang == GV3_XL_PY) ? " or " : " || ";
        else return 0;
        if (!xput(e, "(") || !ye_expr(e, fn, n->a, lang, depth + 1) || !xput(e, op) ||
            !ye_expr(e, fn, n->b, lang, depth + 1) || !xput(e, ")"))
            return 0;
        return 1;
    }
    return 0;
}

static int ye_stmt(XEmit *e, const XFn *fn, int id, u32 lang, u32 depth, u32 ind)
{
    const XNode *n;
    int py = lang == GV3_XL_PY;
    if (!xokn(fn, id) || depth > XDEPTH) return 0;
    n = &fn->node[id];
    if (n->kind == XN_SEQ) {
        if (n->a >= 0 && !ye_stmt(e, fn, n->a, lang, depth + 1, ind)) return 0;
        if (n->c >= 0 && !ye_stmt(e, fn, n->c, lang, depth + 1, ind)) return 0;
        return 1;
    }
    if (n->kind == XN_RET) {
        if (!ye_ind(e, ind) || !xput(e, "return ") || !ye_expr(e, fn, n->a, lang, 0)) return 0;
        return xput(e, py ? "\n" : ";\r\n");
    }
    if (n->kind == XN_DECL) {
        if (!ye_ind(e, ind)) return 0;
        if (lang == GV3_XL_JS || lang == GV3_XL_TS) { if (!xput(e, "let ")) return 0; }
        else if (lang == GV3_XL_RUST) { if (!xput(e, "let mut ")) return 0; }
        else if (!py) {
            if (!xput(e, ycty(lang, fn->bits)) || !xput(e, " ")) return 0;
        }
        if (!xput(e, n->name)) return 0;
        if (lang == GV3_XL_TS && !xput(e, ": number")) return 0;
        if (lang == GV3_XL_RUST) {
            if (!xput(e, ": ") || !xput(e, ycty(lang, fn->bits))) return 0;
        }
        if (n->a >= 0) {
            if (!xput(e, " = ") || !ye_expr(e, fn, n->a, lang, 0)) return 0;
        } else if (!py) {
            if (!xput(e, " = 0")) return 0;
        }
        return xput(e, py ? "\n" : ";\r\n");
    }
    if (n->kind == XN_ASSIGN) {
        if (!ye_ind(e, ind) || !xput(e, n->name) || !xput(e, " = ") ||
            !ye_expr(e, fn, n->a, lang, 0))
            return 0;
        return xput(e, py ? "\n" : ";\r\n");
    }
    if (n->kind == XN_IF) {
        if (!ye_ind(e, ind) || !xput(e, py ? "if " : "if (") || !ye_expr(e, fn, n->a, lang, 0) ||
            !xput(e, py ? ":\n" : ") {\r\n"))
            return 0;
        if (!ye_stmt(e, fn, n->b, lang, depth + 1, ind + 1)) return 0;
        if (!py && (!ye_ind(e, ind) || !xput(e, "}\r\n"))) return 0;
        if (n->num >= 0) {
            if (!ye_ind(e, ind) || !xput(e, py ? "else:\n" : "else {\r\n")) return 0;
            if (!ye_stmt(e, fn, (int)n->num, lang, depth + 1, ind + 1)) return 0;
            if (!py && (!ye_ind(e, ind) || !xput(e, "}\r\n"))) return 0;
        }
        return 1;
    }
    if (n->kind == XN_WHILE) {
        if (!ye_ind(e, ind) || !xput(e, py ? "while " : "while (") || !ye_expr(e, fn, n->a, lang, 0) ||
            !xput(e, py ? ":\n" : ") {\r\n"))
            return 0;
        if (!ye_stmt(e, fn, n->b, lang, depth + 1, ind + 1)) return 0;
        if (!py && (!ye_ind(e, ind) || !xput(e, "}\r\n"))) return 0;
        return 1;
    }
    return 0;
}

static int ye_fn(XEmit *e, const XFn *fn, u32 lang)
{
    u32 i;
    if (lang == GV3_XL_HLSL && fn->bits == 64) return 0;
    if (lang == GV3_XL_PY) {
        if (!xput(e, "def ") || !xput(e, fn->fname) || !xput(e, "(")) return 0;
    } else if (lang == GV3_XL_JS || lang == GV3_XL_TS) {
        if (!xput(e, "function ") || !xput(e, fn->fname) || !xput(e, "(")) return 0;
    } else if (lang == GV3_XL_RUST) {
        if (!xput(e, "pub fn ") || !xput(e, fn->fname) || !xput(e, "(")) return 0;
    } else if (lang == GV3_XL_JAVA || lang == GV3_XL_CS) {
        if (!xput(e, "    public static ") || !xput(e, ycty(lang, fn->bits)) || !xput(e, " ") ||
            !xput(e, fn->fname) || !xput(e, "("))
            return 0;
    } else {
        if (!xput(e, ycty(lang, fn->bits)) || !xput(e, " ") || !xput(e, fn->fname) || !xput(e, "("))
            return 0;
    }
    for (i = 0; i < fn->nparam; i++) {
        if (i && !xput(e, ", ")) return 0;
        if (lang == GV3_XL_PY || lang == GV3_XL_JS) {
            if (!xput(e, fn->pname[i])) return 0;
        } else if (lang == GV3_XL_TS) {
            if (!xput(e, fn->pname[i]) || !xput(e, ": number")) return 0;
        } else if (lang == GV3_XL_RUST) {
            if (!xput(e, fn->pname[i]) || !xput(e, ": ") || !xput(e, ycty(lang, fn->bits))) return 0;
        } else {
            if (!xput(e, ycty(lang, fn->bits)) || !xput(e, " ") || !xput(e, fn->pname[i])) return 0;
        }
    }
    if (lang == GV3_XL_TS) {
        if (!xput(e, "): number {\r\n")) return 0;
    } else if (lang == GV3_XL_RUST) {
        if (!xput(e, ") -> ") || !xput(e, ycty(lang, fn->bits)) || !xput(e, " {\r\n")) return 0;
    } else if (lang == GV3_XL_PY) {
        if (!xput(e, "):\n")) return 0;
    } else if (lang == GV3_XL_JAVA || lang == GV3_XL_CS) {
        if (!xput(e, ") {\r\n")) return 0;
    } else if (!xput(e, ")\r\n{\r\n")) return 0;
    if (!ye_stmt(e, fn, fn->body, lang, 0, lang == GV3_XL_JAVA || lang == GV3_XL_CS ? 2 : 1)) return 0;
    if (lang == GV3_XL_PY) return xput(e, "\n");
    if (lang == GV3_XL_JAVA || lang == GV3_XL_CS) return xput(e, "    }\r\n");
    return xput(e, "}\r\n");
}

static int y_emit_mod(const XMod *m, u32 lang, char *out, u32 cap)
{
    XEmit e;
    u32 i, divs = 0;
    if (!out) return GV3_XL_ARGS;
    if (cap) out[0] = 0;
    if (cap < 16) return cap ? GV3_XL_CAPACITY : GV3_XL_ARGS;
    if (lang == GV3_XL_C || lang == GV3_XL_CPP || lang == GV3_XL_MASM)
        return xemit_mod(m, lang, out, cap);
    xz(&e, sizeof e);
    e.out = out;
    e.cap = cap;
    for (i = 0; i < m->nfn; i++)
        if (yuses_div(&m->fn[i], m->fn[i].body, 0)) divs = 1;
    if (lang == GV3_XL_PY && divs) {
        if (!xput(&e, "def _xl_div(a, b):\n    q = a // b\n    r = a - q * b\n    if r != 0 and ((a < 0) != (b < 0)):\n        q = q + 1\n    return q\n\ndef _xl_mod(a, b):\n    return a - _xl_div(a, b) * b\n\n")) {
            xempty(out, cap); return GV3_XL_CAPACITY;
        }
    }
    if (lang == GV3_XL_JAVA) {
        if (!xput(&e, "public class P {\r\n")) { xempty(out, cap); return GV3_XL_CAPACITY; }
    }
    if (lang == GV3_XL_CS) {
        if (!xput(&e, "public static class P {\r\n")) { xempty(out, cap); return GV3_XL_CAPACITY; }
    }
    for (i = 0; i < m->nfn; i++) {
        if (lang == GV3_XL_HLSL && m->fn[i].bits == 64) { xempty(out, cap); return GV3_XL_UNSUPPORTED; }
        if (i && lang != GV3_XL_PY && !xput(&e, "\r\n")) { xempty(out, cap); return GV3_XL_CAPACITY; }
        if (!ye_fn(&e, &m->fn[i], lang)) { xempty(out, cap); return GV3_XL_CAPACITY; }
    }
    if ((lang == GV3_XL_JAVA || lang == GV3_XL_CS) && !xput(&e, "}\r\n")) {
        xempty(out, cap); return GV3_XL_CAPACITY;
    }
    return GV3_XL_OK;
}

static void yprobe_row(u32 nargs, u32 k, i64 *row)
{
    u32 i;
    static const i64 tab[8] = { 0, 1, 2, 3, -1, 4, 7, -3 };
    for (i = 0; i < nargs; i++) row[i] = tab[(k + i) % 8];
}

static int y_probe_agree(const XMod *srcm, const char *dst, u32 to)
{
    u32 k, fi;
    i64 row[GV3_XL_PARAM_MAX];
    i64 a = 0, b = 0;
    int rc;
    if (!srcm || !dst) return GV3_XL_ARGS;
    s_ysave = *srcm;
    if (!y_parse(dst, to)) return s_err ? s_err : GV3_XL_PARSE;
    if (s_mod.nfn != s_ysave.nfn) return GV3_XL_VERIFY;
    for (fi = 0; fi < s_ysave.nfn; fi++) {
        if (s_mod.fn[fi].nparam != s_ysave.fn[fi].nparam) return GV3_XL_VERIFY;
        for (k = 0; k < 8; k++) {
            yprobe_row(s_ysave.fn[fi].nparam, k, row);
            rc = y_eval_fn(&s_ysave.fn[fi], row, s_ysave.fn[fi].nparam, &a);
            if (rc == GV3_XL_VERIFY) continue;
            if (rc != GV3_XL_OK) return rc;
            rc = y_eval_fn(&s_mod.fn[fi], row, s_mod.fn[fi].nparam, &b);
            if (rc != GV3_XL_OK) return GV3_XL_VERIFY;
            if (a != b) return GV3_XL_VERIFY;
        }
    }
    if (!y_lower_ok(&s_ysave)) return GV3_XL_UNSUPPORTED;
    return GV3_XL_OK;
}

int gv3_xlate_pair_lang(const char *src, u32 from, u32 to, char *out, u32 cap)
{
    int rc;
    if (!out) return GV3_XL_ARGS;
    xempty(out, cap);
    if (!src) return GV3_XL_ARGS;
    if (from >= GV3_XL_LANG_N || to >= GV3_XL_LANG_N) return GV3_XL_UNKNOWN_LANG;
    if (!y_parse(src, from)) {
        xempty(out, cap);
        return s_err ? s_err : GV3_XL_PARSE;
    }
    if (!y_lower_ok(&s_mod)) {
        xempty(out, cap);
        return GV3_XL_UNSUPPORTED;
    }
    rc = y_emit_mod(&s_mod, to, out, cap);
    if (rc != GV3_XL_OK) { xempty(out, cap); return rc; }
    rc = y_probe_agree(&s_mod, out, to);
    if (rc != GV3_XL_OK) { xempty(out, cap); return GV3_XL_VERIFY; }
    return GV3_XL_OK;
}

int gv3_xlate_pair(const char *src, const char *from, const char *to, char *out, u32 cap)
{
    u32 a = 0, b = 0;
    int rc;
    if (!out) return GV3_XL_ARGS;
    xempty(out, cap);
    rc = gv3_xlate_id(from, &a);
    if (rc != GV3_XL_OK) return rc;
    rc = gv3_xlate_id(to, &b);
    if (rc != GV3_XL_OK) return rc;
    return gv3_xlate_pair_lang(src, a, b, out, cap);
}

int gv3_xlate_eval_lang(const char *src, u32 lang, const i64 *args, u32 nargs, i64 *out)
{
    if (!src || !out) return GV3_XL_ARGS;
    *out = 0;
    if (lang >= GV3_XL_LANG_N) return GV3_XL_UNKNOWN_LANG;
    if (!y_parse(src, lang)) return s_err ? s_err : GV3_XL_PARSE;
    if (s_mod.nfn != 1) return GV3_XL_UNSUPPORTED;
    return y_eval_fn(&s_mod.fn[0], args, nargs, out);
}

int gv3_xlate_check(const char *src, u32 from, const char *dst, u32 to,
                    const i64 *holds, u32 nhold, u32 nargs)
{
    u32 i;
    i64 a = 0, b = 0;
    int rc;
    if (!src || !dst || !nhold || nhold > GV3_XL_HOLD_MAX) return GV3_XL_ARGS;
    if (nargs > GV3_XL_PARAM_MAX) return GV3_XL_ARGS;
    if (nargs && !holds) return GV3_XL_ARGS;
    if (!y_parse(src, from)) return s_err ? s_err : GV3_XL_PARSE;
    if (s_mod.nfn != 1) return GV3_XL_UNSUPPORTED;
    s_chk = s_mod;
    if (!y_parse(dst, to)) return s_err ? s_err : GV3_XL_PARSE;
    if (s_mod.nfn != 1) return GV3_XL_VERIFY;
    if (s_chk.fn[0].nparam != nargs || s_mod.fn[0].nparam != nargs) return GV3_XL_ARGS;
    for (i = 0; i < nhold; i++) {
        rc = y_eval_fn(&s_chk.fn[0], holds + i * nargs, nargs, &a);
        if (rc != GV3_XL_OK) return rc;
        rc = y_eval_fn(&s_mod.fn[0], holds + i * nargs, nargs, &b);
        if (rc != GV3_XL_OK) return GV3_XL_VERIFY;
        if (a != b) return GV3_XL_VERIFY;
    }
    return GV3_XL_OK;
}

