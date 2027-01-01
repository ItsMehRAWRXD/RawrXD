/* Bounded C# frontend and emitter. Kernel32 only, no CRT. */
#include "gv3_lang_cs.h"

void *memcpy(void *d, const void *s, unsigned long long n);
void *memset(void *d, int c, unsigned long long n);

enum {
    CK_EOF = 0, CK_ID, CK_NUM,
    CK_LP, CK_RP, CK_LB, CK_RB, CK_LS, CK_RS,
    CK_COMMA, CK_SEMI, CK_DOT, CK_ASSIGN,
    CK_PLUS, CK_MINUS, CK_STAR, CK_SLASH, CK_PCT, CK_BANG,
    CK_EQ, CK_NE, CK_LT, CK_LE, CK_GT, CK_GE, CK_AND, CK_OR,
    CK_PLUSEQ, CK_MINUSEQ, CK_INC, CK_DEC,
    CK_USING, CK_NAMESPACE, CK_CLASS, CK_PUBLIC, CK_PRIVATE, CK_INTERNAL,
    CK_STATIC, CK_INT, CK_LONG, CK_VOID, CK_RETURN, CK_IF, CK_ELSE,
    CK_WHILE, CK_FOR, CK_FOREACH, CK_IN,
    CK_BAD
};

enum {
    CN_NUM = 1, CN_VAR, CN_BIN, CN_UN, CN_CMP, CN_LOGIC,
    CN_RET, CN_DECL, CN_ASSIGN, CN_IF, CN_WHILE, CN_SEQ,
    CN_INDEX, CN_LEN, CN_INC, CN_FOREACH, CN_FOR
};

enum {
    CO_ADD = 1, CO_SUB, CO_MUL, CO_DIV, CO_MOD,
    CO_EQ, CO_NE, CO_LT, CO_LE, CO_GT, CO_GE,
    CO_AND, CO_OR, CO_NOT, CO_NEG
};

enum {
    CTOK_MAX = 2048, CNODE_MAX = 160, CDEPTH = 32,
    CSRC_MAX = 8192, CSTEP_MAX = 100000
};

typedef struct { u32 kind; i64 num; char text[GV3_CS_NAME]; } CTok;
typedef struct {
    u32 kind, op;
    i64 num;
    int a, b, c;
    char name[GV3_CS_NAME];
} CNode;
typedef struct {
    char fname[GV3_CS_NAME];
    u32 rty, nparam, nlocal, count;
    char pname[GV3_CS_PARAM_MAX][GV3_CS_NAME];
    u32 pkind[GV3_CS_PARAM_MAX];
    u32 pty[GV3_CS_PARAM_MAX];
    char lname[GV3_CS_LOCAL_MAX][GV3_CS_NAME];
    u32 lty[GV3_CS_LOCAL_MAX];
    CNode node[CNODE_MAX];
    int body;
} CFn;
typedef struct {
    char cname[GV3_CS_NAME];
    CFn fn[GV3_CS_FN_MAX];
    u32 nfn;
} CMod;
typedef struct {
    char *out;
    u32 cap, n;
} CEmit;
typedef struct {
    i64 v[GV3_CS_PARAM_MAX + GV3_CS_LOCAL_MAX];
    const i64 *arr[GV3_CS_PARAM_MAX + GV3_CS_LOCAL_MAX];
    u32 narr[GV3_CS_PARAM_MAX + GV3_CS_LOCAL_MAX];
    u32 isarr[GV3_CS_PARAM_MAX + GV3_CS_LOCAL_MAX];
    u32 nslot;
    u32 steps;
    int ret;
    i64 rval;
} CEnv;

static CTok s_tok[CTOK_MAX];
static u32 s_ntok, s_ti;
static int s_err;
static CMod s_mod;

static void cz(void *d, u32 n) { u8 *p = (u8 *)d; while (n--) *p++ = 0; }
static u32 clen(const char *s) { u32 n = 0; if (!s) return 0; while (s[n]) n++; return n; }
static void ccopy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int ceq(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}
static int cid0(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
static int cid(char c) { return cid0(c) || (c >= '0' && c <= '9'); }
static int cdigit(char c) { return c >= '0' && c <= '9'; }
static int cspace(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v'; }
static int cidok(const char *s)
{
    u32 i;
    if (!s || !s[0] || !cid0(s[0])) return 0;
    for (i = 1; s[i]; i++) {
        if (i + 1 >= GV3_CS_NAME) return 0;
        if (!cid(s[i])) return 0;
    }
    return i < GV3_CS_NAME;
}
static void cfail(int c) { if (!s_err) s_err = c; }
static void cempty(char *out, u32 cap) { if (out && cap) out[0] = 0; }
static i64 cwrap(i64 v, u32 ty)
{
    if (ty == GV3_CS_TY_LONG) return v;
    return (i64)(int)v;
}

static int creserved(const char *s)
{
    static const char *const r[] = {
        "abstract","as","base","bool","break","byte","case","catch","char","checked",
        "const","continue","decimal","default","delegate","do","double","enum","event",
        "explicit","extern","false","finally","fixed","float","goto","implicit","interface",
        "is","lock","new","null","object","operator","out","override","params","readonly",
        "ref","sbyte","sealed","short","sizeof","stackalloc","string","struct","switch",
        "this","throw","true","try","typeof","uint","ulong","unchecked","unsafe","ushort",
        "using","virtual","volatile","async","await","dynamic","nameof","var","when",
        "yield","get","set","add","remove","value","partial","where","select","from",
        0
    };
    u32 i;
    if (!s) return 1;
    for (i = 0; r[i]; i++) if (ceq(s, r[i])) return 1;
    return 0;
}

static int clex(const char *src)
{
    const char *s = src;
    s_ntok = 0;
    s_ti = 0;
    s_err = 0;
    cz(s_tok, sizeof s_tok);
    if (!src) { cfail(GV3_CS_ARGS); return 0; }
    if (clen(src) >= CSRC_MAX) { cfail(GV3_CS_CAPACITY); return 0; }
    if ((u8)s[0] == 0xEF && (u8)s[1] == 0xBB && (u8)s[2] == 0xBF) s += 3;
    while (*s) {
        CTok *t;
        if (s_ntok + 1 >= CTOK_MAX) { cfail(GV3_CS_CAPACITY); return 0; }
        if (cspace(*s)) { s++; continue; }
        if (s[0] == '/' && s[1] == '/') {
            s += 2;
            while (*s && *s != '\n') s++;
            continue;
        }
        if (s[0] == '/' && s[1] == '*') {
            s += 2;
            while (*s && !(s[0] == '*' && s[1] == '/')) s++;
            if (!*s) { cfail(GV3_CS_PARSE); return 0; }
            s += 2;
            continue;
        }
        t = &s_tok[s_ntok];
        cz(t, sizeof *t);
        if (*s == '#') { cfail(GV3_CS_UNSUPPORTED); return 0; }
        if (*s == '"' || *s == '\'' || *s == '?' || *s == ':' || *s == '\\' ||
            *s == '@' || *s == '$' || *s == '~' || *s == '^') {
            cfail(GV3_CS_UNSUPPORTED); return 0;
        }
        if (cid0(*s)) {
            u32 n = 0;
            while (cid(*s) && n + 1 < GV3_CS_NAME) t->text[n++] = *s++;
            t->text[n] = 0;
            if (cid(*s)) { cfail(GV3_CS_CAPACITY); return 0; }
            if (ceq(t->text, "using")) t->kind = CK_USING;
            else if (ceq(t->text, "namespace")) t->kind = CK_NAMESPACE;
            else if (ceq(t->text, "class")) t->kind = CK_CLASS;
            else if (ceq(t->text, "public")) t->kind = CK_PUBLIC;
            else if (ceq(t->text, "private")) t->kind = CK_PRIVATE;
            else if (ceq(t->text, "internal")) t->kind = CK_INTERNAL;
            else if (ceq(t->text, "static")) t->kind = CK_STATIC;
            else if (ceq(t->text, "int")) t->kind = CK_INT;
            else if (ceq(t->text, "long")) t->kind = CK_LONG;
            else if (ceq(t->text, "void")) t->kind = CK_VOID;
            else if (ceq(t->text, "return")) t->kind = CK_RETURN;
            else if (ceq(t->text, "if")) t->kind = CK_IF;
            else if (ceq(t->text, "else")) t->kind = CK_ELSE;
            else if (ceq(t->text, "while")) t->kind = CK_WHILE;
            else if (ceq(t->text, "for")) t->kind = CK_FOR;
            else if (ceq(t->text, "foreach")) t->kind = CK_FOREACH;
            else if (ceq(t->text, "in")) t->kind = CK_IN;
            else if (creserved(t->text)) { cfail(GV3_CS_UNSUPPORTED); return 0; }
            else t->kind = CK_ID;
            s_ntok++;
            continue;
        }
        if (cdigit(*s)) {
            u64 v = 0;
            if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { cfail(GV3_CS_UNSUPPORTED); return 0; }
            while (cdigit(*s)) {
                if (v > 922337203685477580ULL) { cfail(GV3_CS_UNSUPPORTED); return 0; }
                v = v * 10 + (u64)(*s - '0');
                s++;
            }
            if (*s == 'L' || *s == 'l' || *s == 'u' || *s == 'U' || *s == 'f' ||
                *s == 'F' || *s == 'd' || *s == 'D' || *s == 'm' || *s == 'M' || *s == '.') {
                cfail(GV3_CS_UNSUPPORTED); return 0;
            }
            if (v > 9223372036854775807ULL) { cfail(GV3_CS_UNSUPPORTED); return 0; }
            t->kind = CK_NUM;
            t->num = (i64)v;
            s_ntok++;
            continue;
        }
        if (s[0] == '=' && s[1] == '=') { t->kind = CK_EQ; s += 2; s_ntok++; continue; }
        if (s[0] == '!' && s[1] == '=') { t->kind = CK_NE; s += 2; s_ntok++; continue; }
        if (s[0] == '<' && s[1] == '=') { t->kind = CK_LE; s += 2; s_ntok++; continue; }
        if (s[0] == '>' && s[1] == '=') { t->kind = CK_GE; s += 2; s_ntok++; continue; }
        if (s[0] == '&' && s[1] == '&') { t->kind = CK_AND; s += 2; s_ntok++; continue; }
        if (s[0] == '|' && s[1] == '|') { t->kind = CK_OR; s += 2; s_ntok++; continue; }
        if (s[0] == '+' && s[1] == '=') { t->kind = CK_PLUSEQ; s += 2; s_ntok++; continue; }
        if (s[0] == '-' && s[1] == '=') { t->kind = CK_MINUSEQ; s += 2; s_ntok++; continue; }
        if (s[0] == '+' && s[1] == '+') { t->kind = CK_INC; s += 2; s_ntok++; continue; }
        if (s[0] == '-' && s[1] == '-') { t->kind = CK_DEC; s += 2; s_ntok++; continue; }
        if (s[0] == '*' && s[1] == '=') { cfail(GV3_CS_UNSUPPORTED); return 0; }
        if (s[0] == '/' && s[1] == '=') { cfail(GV3_CS_UNSUPPORTED); return 0; }
        if (s[0] == '%' && s[1] == '=') { cfail(GV3_CS_UNSUPPORTED); return 0; }
        switch (*s) {
        case '(': t->kind = CK_LP; break;
        case ')': t->kind = CK_RP; break;
        case '{': t->kind = CK_LB; break;
        case '}': t->kind = CK_RB; break;
        case '[': t->kind = CK_LS; break;
        case ']': t->kind = CK_RS; break;
        case ',': t->kind = CK_COMMA; break;
        case ';': t->kind = CK_SEMI; break;
        case '.': t->kind = CK_DOT; break;
        case '=': t->kind = CK_ASSIGN; break;
        case '+': t->kind = CK_PLUS; break;
        case '-': t->kind = CK_MINUS; break;
        case '*': t->kind = CK_STAR; break;
        case '/': t->kind = CK_SLASH; break;
        case '%': t->kind = CK_PCT; break;
        case '!': t->kind = CK_BANG; break;
        case '<': t->kind = CK_LT; break;
        case '>': t->kind = CK_GT; break;
        case '&': t->kind = CK_AND; cfail(GV3_CS_UNSUPPORTED); return 0;
        case '|': t->kind = CK_OR; cfail(GV3_CS_UNSUPPORTED); return 0;
        default: cfail(GV3_CS_PARSE); return 0;
        }
        s++;
        s_ntok++;
    }
    s_tok[s_ntok].kind = CK_EOF;
    s_ntok++;
    return 1;
}

static CTok *cpeek(void) { return &s_tok[s_ti < s_ntok ? s_ti : (s_ntok ? s_ntok - 1 : 0)]; }
static CTok *ceat(u32 k)
{
    CTok *t = cpeek();
    if (t->kind != k) { cfail(GV3_CS_PARSE); return 0; }
    if (s_ti + 1 < s_ntok) s_ti++;
    return t;
}
static int caccept(u32 k)
{
    if (cpeek()->kind != k) return 0;
    if (s_ti + 1 < s_ntok) s_ti++;
    return 1;
}

static int cnode(CFn *fn, u32 kind, u32 op, i64 num, int a, int b, const char *name)
{
    CNode *n;
    if (fn->count >= CNODE_MAX) { cfail(GV3_CS_CAPACITY); return -1; }
    n = &fn->node[fn->count];
    cz(n, sizeof *n);
    n->kind = kind; n->op = op; n->num = num; n->a = a; n->b = b; n->c = -1;
    if (name) ccopy(n->name, GV3_CS_NAME, name);
    return (int)fn->count++;
}
static int cseq(CFn *fn, int a, int b)
{
    int id;
    if (a < 0) return b;
    if (b < 0) return a;
    id = cnode(fn, CN_SEQ, 0, 0, a, -1, 0);
    if (id >= 0) fn->node[id].c = b;
    return id;
}

static int cbind_kind(const CFn *fn, const char *name, u32 *isarr, u32 *ty)
{
    u32 i;
    for (i = 0; i < fn->nparam; i++) {
        if (ceq(fn->pname[i], name)) {
            if (isarr) *isarr = fn->pkind[i] == GV3_CS_PK_ARRAY;
            if (ty) *ty = fn->pty[i];
            return 1;
        }
    }
    for (i = 0; i < fn->nlocal; i++) {
        if (ceq(fn->lname[i], name)) {
            if (isarr) *isarr = 0;
            if (ty) *ty = fn->lty[i];
            return 1;
        }
    }
    return 0;
}
static int cfind_bind(const CFn *fn, const char *name) { return cbind_kind(fn, name, 0, 0); }
static int cadd_local(CFn *fn, const char *name, u32 ty)
{
    if (!cidok(name) || fn->nlocal >= GV3_CS_LOCAL_MAX) { cfail(GV3_CS_CAPACITY); return 0; }
    if (cfind_bind(fn, name)) { cfail(GV3_CS_PARSE); return 0; }
    ccopy(fn->lname[fn->nlocal], GV3_CS_NAME, name);
    fn->lty[fn->nlocal] = ty;
    fn->nlocal++;
    return 1;
}

static int cparse_scalar_ty(u32 *ty)
{
    if (caccept(CK_INT)) { *ty = GV3_CS_TY_INT; return 1; }
    if (caccept(CK_LONG)) { *ty = GV3_CS_TY_LONG; return 1; }
    if (cpeek()->kind == CK_VOID) { cfail(GV3_CS_UNSUPPORTED); return 0; }
    cfail(GV3_CS_PARSE);
    return 0;
}

static int cparse_expr(CFn *fn, u32 depth);
static int cparse_stmt(CFn *fn, u32 depth);
static int cparse_block(CFn *fn, u32 depth);

static int cparse_primary(CFn *fn, u32 depth)
{
    CTok *t;
    int id, idx;
    u32 isarr = 0;
    if (depth > CDEPTH) { cfail(GV3_CS_CAPACITY); return -1; }
    t = cpeek();
    if (t->kind == CK_NUM) {
        i64 v = t->num;
        ceat(CK_NUM);
        return cnode(fn, CN_NUM, 0, v, -1, -1, 0);
    }
    if (t->kind == CK_ID) {
        char name[GV3_CS_NAME];
        ccopy(name, GV3_CS_NAME, t->text);
        ceat(CK_ID);
        if (cpeek()->kind == CK_LP) { cfail(GV3_CS_UNSUPPORTED); return -1; }
        if (caccept(CK_DOT)) {
            if (cpeek()->kind != CK_ID || !ceq(cpeek()->text, "Length")) {
                cfail(GV3_CS_UNSUPPORTED); return -1;
            }
            ceat(CK_ID);
            if (!cbind_kind(fn, name, &isarr, 0) || !isarr) { cfail(GV3_CS_PARSE); return -1; }
            return cnode(fn, CN_LEN, 0, 0, -1, -1, name);
        }
        if (caccept(CK_LS)) {
            if (!cbind_kind(fn, name, &isarr, 0) || !isarr) { cfail(GV3_CS_PARSE); return -1; }
            idx = cparse_expr(fn, depth + 1);
            if (idx < 0 || !ceat(CK_RS)) return -1;
            return cnode(fn, CN_INDEX, 0, 0, idx, -1, name);
        }
        if (!cfind_bind(fn, name)) { cfail(GV3_CS_PARSE); return -1; }
        if (cbind_kind(fn, name, &isarr, 0) && isarr) { cfail(GV3_CS_UNSUPPORTED); return -1; }
        return cnode(fn, CN_VAR, 0, 0, -1, -1, name);
    }
    if (caccept(CK_LP)) {
        id = cparse_expr(fn, depth + 1);
        if (!ceat(CK_RP)) return -1;
        return id;
    }
    cfail(GV3_CS_PARSE);
    return -1;
}

static int cparse_unary(CFn *fn, u32 depth)
{
    int a;
    if (depth > CDEPTH) { cfail(GV3_CS_CAPACITY); return -1; }
    if (caccept(CK_MINUS)) {
        a = cparse_unary(fn, depth + 1);
        if (a < 0) return -1;
        return cnode(fn, CN_UN, CO_NEG, 0, a, -1, 0);
    }
    if (caccept(CK_BANG)) {
        a = cparse_unary(fn, depth + 1);
        if (a < 0) return -1;
        return cnode(fn, CN_UN, CO_NOT, 0, a, -1, 0);
    }
    if (caccept(CK_PLUS)) return cparse_unary(fn, depth + 1);
    if (cpeek()->kind == CK_INC || cpeek()->kind == CK_DEC || cpeek()->kind == CK_STAR) {
        cfail(GV3_CS_UNSUPPORTED); return -1;
    }
    return cparse_primary(fn, depth + 1);
}

static int cparse_mul(CFn *fn, u32 depth)
{
    int a = cparse_unary(fn, depth + 1), b;
    while (a >= 0 && (cpeek()->kind == CK_STAR || cpeek()->kind == CK_SLASH || cpeek()->kind == CK_PCT)) {
        u32 op = cpeek()->kind == CK_STAR ? CO_MUL : (cpeek()->kind == CK_SLASH ? CO_DIV : CO_MOD);
        ceat(cpeek()->kind);
        b = cparse_unary(fn, depth + 1);
        if (b < 0) return -1;
        a = cnode(fn, CN_BIN, op, 0, a, b, 0);
    }
    return a;
}

static int cparse_add(CFn *fn, u32 depth)
{
    int a = cparse_mul(fn, depth + 1), b;
    while (a >= 0 && (cpeek()->kind == CK_PLUS || cpeek()->kind == CK_MINUS)) {
        u32 op = cpeek()->kind == CK_PLUS ? CO_ADD : CO_SUB;
        ceat(cpeek()->kind);
        b = cparse_mul(fn, depth + 1);
        if (b < 0) return -1;
        a = cnode(fn, CN_BIN, op, 0, a, b, 0);
    }
    return a;
}

static int cparse_rel(CFn *fn, u32 depth)
{
    int a = cparse_add(fn, depth + 1), b;
    while (a >= 0 && (cpeek()->kind == CK_LT || cpeek()->kind == CK_LE ||
                      cpeek()->kind == CK_GT || cpeek()->kind == CK_GE)) {
        u32 k = cpeek()->kind;
        u32 op = k == CK_LT ? CO_LT : (k == CK_LE ? CO_LE : (k == CK_GT ? CO_GT : CO_GE));
        ceat(k);
        b = cparse_add(fn, depth + 1);
        if (b < 0) return -1;
        a = cnode(fn, CN_CMP, op, 0, a, b, 0);
    }
    return a;
}

static int cparse_eq(CFn *fn, u32 depth)
{
    int a = cparse_rel(fn, depth + 1), b;
    while (a >= 0 && (cpeek()->kind == CK_EQ || cpeek()->kind == CK_NE)) {
        u32 op = cpeek()->kind == CK_EQ ? CO_EQ : CO_NE;
        ceat(cpeek()->kind);
        b = cparse_rel(fn, depth + 1);
        if (b < 0) return -1;
        a = cnode(fn, CN_CMP, op, 0, a, b, 0);
    }
    return a;
}

static int cparse_and(CFn *fn, u32 depth)
{
    int a = cparse_eq(fn, depth + 1), b;
    while (a >= 0 && cpeek()->kind == CK_AND) {
        ceat(CK_AND);
        b = cparse_eq(fn, depth + 1);
        if (b < 0) return -1;
        a = cnode(fn, CN_LOGIC, CO_AND, 0, a, b, 0);
    }
    return a;
}

static int cparse_or(CFn *fn, u32 depth)
{
    int a = cparse_and(fn, depth + 1), b;
    while (a >= 0 && cpeek()->kind == CK_OR) {
        ceat(CK_OR);
        b = cparse_and(fn, depth + 1);
        if (b < 0) return -1;
        a = cnode(fn, CN_LOGIC, CO_OR, 0, a, b, 0);
    }
    return a;
}

static int cparse_expr(CFn *fn, u32 depth)
{
    if (depth > CDEPTH) { cfail(GV3_CS_CAPACITY); return -1; }
    return cparse_or(fn, depth + 1);
}

static int cparse_incdec(CFn *fn, const char *name)
{
    u32 isarr = 0;
    if (!cbind_kind(fn, name, &isarr, 0) || isarr) { cfail(GV3_CS_PARSE); return -1; }
    if (caccept(CK_INC)) return cnode(fn, CN_INC, CO_ADD, 1, -1, -1, name);
    if (caccept(CK_DEC)) return cnode(fn, CN_INC, CO_SUB, 1, -1, -1, name);
    cfail(GV3_CS_PARSE);
    return -1;
}

static int cparse_for_clause_stmt(CFn *fn, u32 depth)
{
    char name[GV3_CS_NAME];
    int rhs;
    u32 ty = 0;
    if (cpeek()->kind == CK_INT || cpeek()->kind == CK_LONG) {
        if (!cparse_scalar_ty(&ty)) return -1;
        if (cpeek()->kind != CK_ID) { cfail(GV3_CS_PARSE); return -1; }
        ccopy(name, GV3_CS_NAME, cpeek()->text);
        ceat(CK_ID);
        if (!cadd_local(fn, name, ty)) return -1;
        rhs = -1;
        if (caccept(CK_ASSIGN)) {
            rhs = cparse_expr(fn, depth + 1);
            if (rhs < 0) return -1;
        }
        return cnode(fn, CN_DECL, 0, 0, rhs, -1, name);
    }
    if (cpeek()->kind == CK_ID) {
        ccopy(name, GV3_CS_NAME, cpeek()->text);
        ceat(CK_ID);
        if (cpeek()->kind == CK_INC || cpeek()->kind == CK_DEC) return cparse_incdec(fn, name);
        if (caccept(CK_PLUSEQ) || cpeek()->kind == CK_MINUSEQ) {
            u32 op = s_tok[s_ti - 1].kind == CK_PLUSEQ ? CO_ADD : CO_SUB;
            if (s_tok[s_ti - 1].kind == CK_MINUSEQ) ceat(CK_MINUSEQ);
            rhs = cparse_expr(fn, depth + 1);
            if (rhs < 0) return -1;
            return cnode(fn, CN_ASSIGN, op, 1, rhs, -1, name);
        }
        if (!caccept(CK_ASSIGN)) { cfail(GV3_CS_PARSE); return -1; }
        rhs = cparse_expr(fn, depth + 1);
        if (rhs < 0) return -1;
        return cnode(fn, CN_ASSIGN, 0, 0, rhs, -1, name);
    }
    if (caccept(CK_INC) || cpeek()->kind == CK_DEC) {
        u32 op = s_tok[s_ti - 1].kind == CK_INC ? CO_ADD : CO_SUB;
        if (s_tok[s_ti - 1].kind == CK_DEC) ceat(CK_DEC);
        if (cpeek()->kind != CK_ID) { cfail(GV3_CS_PARSE); return -1; }
        ccopy(name, GV3_CS_NAME, cpeek()->text);
        ceat(CK_ID);
        return cnode(fn, CN_INC, op, 1, -1, -1, name);
    }
    cfail(GV3_CS_PARSE);
    return -1;
}

static int cparse_stmt(CFn *fn, u32 depth)
{
    int cond, thenb, elseb, init, body, step, id;
    u32 ty = 0, isarr = 0;
    char name[GV3_CS_NAME];
    if (depth > CDEPTH) { cfail(GV3_CS_CAPACITY); return -1; }
    if (cpeek()->kind == CK_LB) return cparse_block(fn, depth + 1);
    if (caccept(CK_SEMI)) return cnode(fn, CN_SEQ, 0, 0, -1, -1, 0);
    if (cpeek()->kind == CK_INT || cpeek()->kind == CK_LONG) {
        if (!cparse_scalar_ty(&ty)) return -1;
        if (cpeek()->kind == CK_LS) { cfail(GV3_CS_UNSUPPORTED); return -1; }
        if (cpeek()->kind != CK_ID) { cfail(GV3_CS_PARSE); return -1; }
        ccopy(name, GV3_CS_NAME, cpeek()->text);
        ceat(CK_ID);
        if (!cadd_local(fn, name, ty)) return -1;
        init = -1;
        if (caccept(CK_ASSIGN)) {
            init = cparse_expr(fn, depth + 1);
            if (init < 0) return -1;
        }
        if (!ceat(CK_SEMI)) return -1;
        return cnode(fn, CN_DECL, 0, 0, init, -1, name);
    }
    if (cpeek()->kind == CK_ID) {
        ccopy(name, GV3_CS_NAME, cpeek()->text);
        ceat(CK_ID);
        if (cpeek()->kind == CK_INC || cpeek()->kind == CK_DEC) {
            id = cparse_incdec(fn, name);
            if (id < 0 || !ceat(CK_SEMI)) return -1;
            return id;
        }
        if (cpeek()->kind == CK_PLUSEQ || cpeek()->kind == CK_MINUSEQ) {
            u32 op = cpeek()->kind == CK_PLUSEQ ? CO_ADD : CO_SUB;
            ceat(cpeek()->kind);
            if (!cbind_kind(fn, name, &isarr, 0) || isarr) { cfail(GV3_CS_PARSE); return -1; }
            init = cparse_expr(fn, depth + 1);
            if (init < 0 || !ceat(CK_SEMI)) return -1;
            return cnode(fn, CN_ASSIGN, op, 1, init, -1, name);
        }
        if (cpeek()->kind == CK_LS) { cfail(GV3_CS_UNSUPPORTED); return -1; }
        if (cpeek()->kind == CK_LP) { cfail(GV3_CS_UNSUPPORTED); return -1; }
        if (!caccept(CK_ASSIGN)) { cfail(GV3_CS_PARSE); return -1; }
        if (!cbind_kind(fn, name, &isarr, 0) || isarr) { cfail(GV3_CS_PARSE); return -1; }
        init = cparse_expr(fn, depth + 1);
        if (init < 0 || !ceat(CK_SEMI)) return -1;
        return cnode(fn, CN_ASSIGN, 0, 0, init, -1, name);
    }
    if (caccept(CK_INC) || cpeek()->kind == CK_DEC) {
        u32 op = s_tok[s_ti - 1].kind == CK_INC ? CO_ADD : CO_SUB;
        if (s_tok[s_ti - 1].kind == CK_DEC) ceat(CK_DEC);
        if (cpeek()->kind != CK_ID) { cfail(GV3_CS_PARSE); return -1; }
        ccopy(name, GV3_CS_NAME, cpeek()->text);
        ceat(CK_ID);
        if (!ceat(CK_SEMI)) return -1;
        return cnode(fn, CN_INC, op, 1, -1, -1, name);
    }
    if (caccept(CK_RETURN)) {
        init = cparse_expr(fn, depth + 1);
        if (init < 0 || !ceat(CK_SEMI)) return -1;
        return cnode(fn, CN_RET, 0, 0, init, -1, 0);
    }
    if (caccept(CK_IF)) {
        if (!ceat(CK_LP)) return -1;
        cond = cparse_expr(fn, depth + 1);
        if (cond < 0 || !ceat(CK_RP)) return -1;
        thenb = cparse_stmt(fn, depth + 1);
        if (thenb < 0) return -1;
        elseb = -1;
        if (caccept(CK_ELSE)) {
            elseb = cparse_stmt(fn, depth + 1);
            if (elseb < 0) return -1;
        }
        id = cnode(fn, CN_IF, 0, elseb, cond, thenb, 0);
        return id;
    }
    if (caccept(CK_WHILE)) {
        if (!ceat(CK_LP)) return -1;
        cond = cparse_expr(fn, depth + 1);
        if (cond < 0 || !ceat(CK_RP)) return -1;
        body = cparse_stmt(fn, depth + 1);
        if (body < 0) return -1;
        return cnode(fn, CN_WHILE, 0, 0, cond, body, 0);
    }
    if (caccept(CK_FOR)) {
        if (!ceat(CK_LP)) return -1;
        init = -1;
        if (cpeek()->kind != CK_SEMI) {
            init = cparse_for_clause_stmt(fn, depth + 1);
            if (init < 0) return -1;
        }
        if (!ceat(CK_SEMI)) return -1;
        cond = -1;
        if (cpeek()->kind != CK_SEMI) {
            cond = cparse_expr(fn, depth + 1);
            if (cond < 0) return -1;
        }
        if (!ceat(CK_SEMI)) return -1;
        step = -1;
        if (cpeek()->kind != CK_RP) {
            step = cparse_for_clause_stmt(fn, depth + 1);
            if (step < 0) return -1;
        }
        if (!ceat(CK_RP)) return -1;
        body = cparse_stmt(fn, depth + 1);
        if (body < 0) return -1;
        id = cnode(fn, CN_FOR, 0, 0, init, cond, 0);
        if (id >= 0) {
            fn->node[id].c = body;
            /* store step in num as node index + 1, 0 means none */
            fn->node[id].num = step < 0 ? 0 : (i64)(step + 1);
        }
        return id;
    }
    if (caccept(CK_FOREACH)) {
        if (!ceat(CK_LP)) return -1;
        if (!cparse_scalar_ty(&ty)) return -1;
        if (cpeek()->kind != CK_ID) { cfail(GV3_CS_PARSE); return -1; }
        ccopy(name, GV3_CS_NAME, cpeek()->text);
        ceat(CK_ID);
        if (!cadd_local(fn, name, ty)) return -1;
        if (!ceat(CK_IN)) return -1;
        if (cpeek()->kind != CK_ID) { cfail(GV3_CS_PARSE); return -1; }
        if (!cbind_kind(fn, cpeek()->text, &isarr, 0) || !isarr) { cfail(GV3_CS_PARSE); return -1; }
        id = cnode(fn, CN_FOREACH, 0, 0, -1, -1, name);
        if (id >= 0) ccopy(fn->node[id].name, GV3_CS_NAME, name);
        {
            char arrn[GV3_CS_NAME];
            ccopy(arrn, GV3_CS_NAME, cpeek()->text);
            ceat(CK_ID);
            if (!ceat(CK_RP)) return -1;
            body = cparse_stmt(fn, depth + 1);
            if (body < 0) return -1;
            if (id >= 0) {
                fn->node[id].b = body;
                /* array name stored after a sentinel in unused a? keep array in a dummy VAR node */
                fn->node[id].a = cnode(fn, CN_VAR, 0, 0, -1, -1, arrn);
            }
        }
        return id;
    }
    cfail(GV3_CS_UNSUPPORTED);
    return -1;
}

static int cparse_block(CFn *fn, u32 depth)
{
    int seq = -1, st;
    if (!ceat(CK_LB)) return -1;
    while (cpeek()->kind != CK_RB && cpeek()->kind != CK_EOF) {
        st = cparse_stmt(fn, depth + 1);
        if (st < 0) return -1;
        seq = cseq(fn, seq, st);
        if (seq < 0) return -1;
    }
    if (!ceat(CK_RB)) return -1;
    if (seq < 0) seq = cnode(fn, CN_SEQ, 0, 0, -1, -1, 0);
    return seq;
}

static int cskip_using(void)
{
    if (!caccept(CK_USING)) return 1;
    if (cpeek()->kind != CK_ID) { cfail(GV3_CS_PARSE); return 0; }
    if (!ceq(cpeek()->text, "System")) { cfail(GV3_CS_UNSUPPORTED); return 0; }
    ceat(CK_ID);
    if (caccept(CK_DOT)) {
        if (cpeek()->kind != CK_ID) { cfail(GV3_CS_PARSE); return 0; }
        ceat(CK_ID);
    }
    if (!ceat(CK_SEMI)) return 0;
    return 1;
}

static int cparse_mods(int *is_static)
{
    *is_static = 0;
    for (;;) {
        if (caccept(CK_PUBLIC) || caccept(CK_PRIVATE) || caccept(CK_INTERNAL)) continue;
        if (caccept(CK_STATIC)) { *is_static = 1; continue; }
        break;
    }
    return 1;
}

static int cparse_fn(CFn *fn)
{
    u32 ty = 0, i;
    int is_static = 0;
    cz(fn, sizeof *fn);
    fn->body = -1;
    if (!cparse_mods(&is_static)) return 0;
    if (!is_static) { cfail(GV3_CS_UNSUPPORTED); return 0; }
    if (!cparse_scalar_ty(&ty)) return 0;
    fn->rty = ty;
    if (cpeek()->kind != CK_ID) { cfail(GV3_CS_PARSE); return 0; }
    ccopy(fn->fname, GV3_CS_NAME, cpeek()->text);
    ceat(CK_ID);
    if (!cidok(fn->fname)) { cfail(GV3_CS_UNSUPPORTED); return 0; }
    if (!ceat(CK_LP)) return 0;
    if (cpeek()->kind != CK_RP) {
        for (;;) {
            u32 pk = GV3_CS_PK_SCALAR, pt = 0;
            if (fn->nparam >= GV3_CS_PARAM_MAX) { cfail(GV3_CS_UNSUPPORTED); return 0; }
            if (!cparse_scalar_ty(&pt)) return 0;
            if (caccept(CK_LS)) {
                if (!ceat(CK_RS)) return 0;
                pk = GV3_CS_PK_ARRAY;
            }
            if (cpeek()->kind != CK_ID) { cfail(GV3_CS_PARSE); return 0; }
            ccopy(fn->pname[fn->nparam], GV3_CS_NAME, cpeek()->text);
            ceat(CK_ID);
            if (!cidok(fn->pname[fn->nparam])) { cfail(GV3_CS_UNSUPPORTED); return 0; }
            for (i = 0; i < fn->nparam; i++) {
                if (ceq(fn->pname[i], fn->pname[fn->nparam])) { cfail(GV3_CS_PARSE); return 0; }
            }
            fn->pkind[fn->nparam] = pk;
            fn->pty[fn->nparam] = pt;
            fn->nparam++;
            if (!caccept(CK_COMMA)) break;
        }
    }
    if (!ceat(CK_RP)) return 0;
    fn->body = cparse_block(fn, 0);
    if (fn->body < 0 || s_err) return 0;
    return 1;
}

static int cparse_mod(const char *src)
{
    int wrapped = 0, ns = 0;
    cz(&s_mod, sizeof s_mod);
    s_err = 0;
    ccopy(s_mod.cname, GV3_CS_NAME, "Gv3Cs");
    if (!clex(src)) return 0;
    while (cpeek()->kind == CK_USING) {
        if (!cskip_using()) return 0;
    }
    if (caccept(CK_NAMESPACE)) {
        ns = 1;
        if (cpeek()->kind != CK_ID) { cfail(GV3_CS_PARSE); return 0; }
        ceat(CK_ID);
        while (caccept(CK_DOT)) {
            if (cpeek()->kind != CK_ID) { cfail(GV3_CS_PARSE); return 0; }
            ceat(CK_ID);
        }
        if (!ceat(CK_LB)) return 0;
        while (cpeek()->kind == CK_USING) {
            if (!cskip_using()) return 0;
        }
    }
    if (cpeek()->kind == CK_PUBLIC || cpeek()->kind == CK_PRIVATE ||
        cpeek()->kind == CK_INTERNAL || cpeek()->kind == CK_CLASS ||
        cpeek()->kind == CK_STATIC) {
        int saw_class = 0;
        u32 save = s_ti;
        int dummy = 0;
        cparse_mods(&dummy);
        if (cpeek()->kind == CK_CLASS) saw_class = 1;
        s_ti = save;
        if (saw_class) {
            int cls_static = 0;
            wrapped = 1;
            cparse_mods(&cls_static);
            (void)cls_static;
            if (!ceat(CK_CLASS)) return 0;
            if (cpeek()->kind != CK_ID) { cfail(GV3_CS_PARSE); return 0; }
            ccopy(s_mod.cname, GV3_CS_NAME, cpeek()->text);
            ceat(CK_ID);
            if (!cidok(s_mod.cname)) { cfail(GV3_CS_UNSUPPORTED); return 0; }
            if (!ceat(CK_LB)) return 0;
        }
    }
    while (cpeek()->kind != CK_EOF && !(wrapped && cpeek()->kind == CK_RB) &&
           !(ns && !wrapped && cpeek()->kind == CK_RB)) {
        if (s_mod.nfn >= GV3_CS_FN_MAX) { cfail(GV3_CS_CAPACITY); return 0; }
        if (!cparse_fn(&s_mod.fn[s_mod.nfn])) return 0;
        s_mod.nfn++;
    }
    if (wrapped) {
        if (!ceat(CK_RB)) return 0;
    }
    if (ns) {
        if (!ceat(CK_RB)) return 0;
    }
    if (cpeek()->kind != CK_EOF) { cfail(GV3_CS_PARSE); return 0; }
    if (!s_mod.nfn) { cfail(GV3_CS_PARSE); return 0; }
    return 1;
}

static int cput(CEmit *e, const char *s)
{
    if (!e || !e->out || !s) return 0;
    while (*s) {
        if (e->n + 1 >= e->cap) return 0;
        e->out[e->n++] = *s++;
    }
    e->out[e->n] = 0;
    return 1;
}
static int ci64s(CEmit *e, i64 v)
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
    return cput(e, u);
}

static const char *ctyname(u32 ty) { return ty == GV3_CS_TY_LONG ? "long" : "int"; }

static int cemit_expr(CEmit *e, const CFn *fn, int id, u32 depth);
static int cemit_stmt(CEmit *e, const CFn *fn, int id, u32 depth, u32 indent);

static int cindent(CEmit *e, u32 n)
{
    while (n--) if (!cput(e, "    ")) return 0;
    return 1;
}

static int cemit_expr(CEmit *e, const CFn *fn, int id, u32 depth)
{
    const CNode *n;
    if (!fn || id < 0 || (u32)id >= fn->count || depth > CDEPTH) return 0;
    n = &fn->node[id];
    if (n->kind == CN_NUM) return ci64s(e, n->num);
    if (n->kind == CN_VAR) return cput(e, n->name);
    if (n->kind == CN_LEN) return cput(e, n->name) && cput(e, ".Length");
    if (n->kind == CN_INDEX) {
        return cput(e, n->name) && cput(e, "[") && cemit_expr(e, fn, n->a, depth + 1) && cput(e, "]");
    }
    if (n->kind == CN_UN) {
        if (!cput(e, n->op == CO_NOT ? "!" : "-")) return 0;
        if (!cput(e, "(") || !cemit_expr(e, fn, n->a, depth + 1) || !cput(e, ")")) return 0;
        return 1;
    }
    if (n->kind == CN_BIN || n->kind == CN_CMP || n->kind == CN_LOGIC) {
        const char *op = 0;
        if (n->op == CO_ADD) op = " + ";
        else if (n->op == CO_SUB) op = " - ";
        else if (n->op == CO_MUL) op = " * ";
        else if (n->op == CO_DIV) op = " / ";
        else if (n->op == CO_MOD) op = " % ";
        else if (n->op == CO_EQ) op = " == ";
        else if (n->op == CO_NE) op = " != ";
        else if (n->op == CO_LT) op = " < ";
        else if (n->op == CO_LE) op = " <= ";
        else if (n->op == CO_GT) op = " > ";
        else if (n->op == CO_GE) op = " >= ";
        else if (n->op == CO_AND) op = " && ";
        else if (n->op == CO_OR) op = " || ";
        if (!op) return 0;
        return cput(e, "(") && cemit_expr(e, fn, n->a, depth + 1) && cput(e, op) &&
               cemit_expr(e, fn, n->b, depth + 1) && cput(e, ")");
    }
    return 0;
}

static int cemit_stmt(CEmit *e, const CFn *fn, int id, u32 depth, u32 indent)
{
    const CNode *n;
    u32 i;
    if (id < 0) return 1;
    if (!fn || (u32)id >= fn->count || depth > CDEPTH) return 0;
    n = &fn->node[id];
    if (n->kind == CN_SEQ) {
        if (n->a >= 0 && !cemit_stmt(e, fn, n->a, depth + 1, indent)) return 0;
        if (n->c >= 0 && !cemit_stmt(e, fn, n->c, depth + 1, indent)) return 0;
        return 1;
    }
    if (!cindent(e, indent)) return 0;
    if (n->kind == CN_RET) {
        return cput(e, "return ") && cemit_expr(e, fn, n->a, 0) && cput(e, ";\r\n");
    }
    if (n->kind == CN_DECL) {
        u32 ty = GV3_CS_TY_INT;
        for (i = 0; i < fn->nlocal; i++) if (ceq(fn->lname[i], n->name)) ty = fn->lty[i];
        if (!cput(e, ctyname(ty)) || !cput(e, " ") || !cput(e, n->name)) return 0;
        if (n->a >= 0) {
            if (!cput(e, " = ") || !cemit_expr(e, fn, n->a, 0)) return 0;
        }
        return cput(e, ";\r\n");
    }
    if (n->kind == CN_ASSIGN) {
        if (!cput(e, n->name)) return 0;
        if (n->num) {
            if (!cput(e, n->op == CO_SUB ? " -= " : " += ")) return 0;
        } else if (!cput(e, " = ")) return 0;
        return cemit_expr(e, fn, n->a, 0) && cput(e, ";\r\n");
    }
    if (n->kind == CN_INC) {
        if (!cput(e, n->name)) return 0;
        return cput(e, n->op == CO_SUB ? "--;\r\n" : "++;\r\n");
    }
    if (n->kind == CN_IF) {
        if (!cput(e, "if (") || !cemit_expr(e, fn, n->a, 0) || !cput(e, ")\r\n")) return 0;
        if (!cindent(e, indent) || !cput(e, "{\r\n")) return 0;
        if (!cemit_stmt(e, fn, n->b, depth + 1, indent + 1)) return 0;
        if (!cindent(e, indent) || !cput(e, "}\r\n")) return 0;
        if ((int)n->num >= 0) {
            if (!cindent(e, indent) || !cput(e, "else\r\n")) return 0;
            if (!cindent(e, indent) || !cput(e, "{\r\n")) return 0;
            if (!cemit_stmt(e, fn, (int)n->num, depth + 1, indent + 1)) return 0;
            if (!cindent(e, indent) || !cput(e, "}\r\n")) return 0;
        }
        return 1;
    }
    if (n->kind == CN_WHILE) {
        if (!cput(e, "while (") || !cemit_expr(e, fn, n->a, 0) || !cput(e, ")\r\n")) return 0;
        if (!cindent(e, indent) || !cput(e, "{\r\n")) return 0;
        if (!cemit_stmt(e, fn, n->b, depth + 1, indent + 1)) return 0;
        return cindent(e, indent) && cput(e, "}\r\n");
    }
    if (n->kind == CN_FOR) {
        int step = n->num > 0 ? (int)n->num - 1 : -1;
        if (!cput(e, "for (")) return 0;
        if (n->a >= 0) {
            /* emit init without indent/newline */
            const CNode *in = &fn->node[n->a];
            if (in->kind == CN_DECL) {
                u32 ty = GV3_CS_TY_INT;
                for (i = 0; i < fn->nlocal; i++) if (ceq(fn->lname[i], in->name)) ty = fn->lty[i];
                if (!cput(e, ctyname(ty)) || !cput(e, " ") || !cput(e, in->name)) return 0;
                if (in->a >= 0 && (!cput(e, " = ") || !cemit_expr(e, fn, in->a, 0))) return 0;
            } else if (in->kind == CN_ASSIGN) {
                if (!cput(e, in->name) || !cput(e, in->num ? (in->op == CO_SUB ? " -= " : " += ") : " = ") ||
                    !cemit_expr(e, fn, in->a, 0)) return 0;
            } else if (in->kind == CN_INC) {
                if (!cput(e, in->name) || !cput(e, in->op == CO_SUB ? "--" : "++")) return 0;
            } else return 0;
        }
        if (!cput(e, "; ")) return 0;
        if (n->b >= 0 && !cemit_expr(e, fn, n->b, 0)) return 0;
        if (!cput(e, "; ")) return 0;
        if (step >= 0) {
            const CNode *st = &fn->node[step];
            if (st->kind == CN_INC) {
                if (!cput(e, st->name) || !cput(e, st->op == CO_SUB ? "--" : "++")) return 0;
            } else if (st->kind == CN_ASSIGN) {
                if (!cput(e, st->name) || !cput(e, st->num ? (st->op == CO_SUB ? " -= " : " += ") : " = ") ||
                    !cemit_expr(e, fn, st->a, 0)) return 0;
            } else return 0;
        }
        if (!cput(e, ")\r\n") || !cindent(e, indent) || !cput(e, "{\r\n")) return 0;
        if (!cemit_stmt(e, fn, n->c, depth + 1, indent + 1)) return 0;
        return cindent(e, indent) && cput(e, "}\r\n");
    }
    if (n->kind == CN_FOREACH) {
        const char *arrn = "";
        u32 ty = GV3_CS_TY_INT;
        if (n->a >= 0 && (u32)n->a < fn->count) arrn = fn->node[n->a].name;
        for (i = 0; i < fn->nlocal; i++) if (ceq(fn->lname[i], n->name)) ty = fn->lty[i];
        if (!cput(e, "foreach (") || !cput(e, ctyname(ty)) || !cput(e, " ") || !cput(e, n->name) ||
            !cput(e, " in ") || !cput(e, arrn) || !cput(e, ")\r\n")) return 0;
        if (!cindent(e, indent) || !cput(e, "{\r\n")) return 0;
        if (!cemit_stmt(e, fn, n->b, depth + 1, indent + 1)) return 0;
        return cindent(e, indent) && cput(e, "}\r\n");
    }
    return 0;
}

static int cemit_mod(const CMod *m, char *out, u32 cap)
{
    CEmit e;
    u32 i, j;
    cz(&e, sizeof e);
    e.out = out;
    e.cap = cap;
    if (!out || cap < 8) return GV3_CS_ARGS;
    out[0] = 0;
    if (!cput(&e, "using System;\r\npublic static class ") || !cput(&e, m->cname) || !cput(&e, "\r\n{\r\n"))
        return GV3_CS_CAPACITY;
    for (i = 0; i < m->nfn; i++) {
        const CFn *fn = &m->fn[i];
        if (!cput(&e, "    public static ") || !cput(&e, ctyname(fn->rty)) || !cput(&e, " ") ||
            !cput(&e, fn->fname) || !cput(&e, "("))
            return GV3_CS_CAPACITY;
        for (j = 0; j < fn->nparam; j++) {
            if (j && !cput(&e, ", ")) return GV3_CS_CAPACITY;
            if (!cput(&e, ctyname(fn->pty[j]))) return GV3_CS_CAPACITY;
            if (fn->pkind[j] == GV3_CS_PK_ARRAY && !cput(&e, "[]")) return GV3_CS_CAPACITY;
            if (!cput(&e, " ") || !cput(&e, fn->pname[j])) return GV3_CS_CAPACITY;
        }
        if (!cput(&e, ")\r\n    {\r\n")) return GV3_CS_CAPACITY;
        if (!cemit_stmt(&e, fn, fn->body, 0, 2)) return GV3_CS_CAPACITY;
        if (!cput(&e, "    }\r\n")) return GV3_CS_CAPACITY;
    }
    if (!cput(&e, "}\r\n")) return GV3_CS_CAPACITY;
    return GV3_CS_OK;
}

static int cslot(const CFn *fn, const char *name)
{
    u32 i;
    for (i = 0; i < fn->nparam; i++) if (ceq(fn->pname[i], name)) return (int)i;
    for (i = 0; i < fn->nlocal; i++) if (ceq(fn->lname[i], name)) return (int)(fn->nparam + i);
    return -1;
}

static int ceval_expr(const CFn *fn, CEnv *env, int id, u32 depth, i64 *out);

static int ctruth(i64 v) { return v != 0; }

static int ceval_stmt(const CFn *fn, CEnv *env, int id, u32 depth)
{
    const CNode *n;
    i64 v = 0;
    int sl;
    if (env->ret) return 1;
    if (id < 0) return 1;
    if (!fn || (u32)id >= fn->count || depth > CDEPTH) return 0;
    if (++env->steps > CSTEP_MAX) return 0;
    n = &fn->node[id];
    if (n->kind == CN_SEQ) {
        if (!ceval_stmt(fn, env, n->a, depth + 1)) return 0;
        if (env->ret) return 1;
        return ceval_stmt(fn, env, n->c, depth + 1);
    }
    if (n->kind == CN_RET) {
        if (!ceval_expr(fn, env, n->a, 0, &v)) return 0;
        env->rval = cwrap(v, fn->rty);
        env->ret = 1;
        return 1;
    }
    if (n->kind == CN_DECL) {
        sl = cslot(fn, n->name);
        if (sl < 0) return 0;
        v = 0;
        if (n->a >= 0 && !ceval_expr(fn, env, n->a, 0, &v)) return 0;
        env->v[sl] = cwrap(v, fn->lty[sl - (int)fn->nparam]);
        env->isarr[sl] = 0;
        return 1;
    }
    if (n->kind == CN_ASSIGN) {
        sl = cslot(fn, n->name);
        if (sl < 0 || env->isarr[sl]) return 0;
        if (!ceval_expr(fn, env, n->a, 0, &v)) return 0;
        if (n->num) {
            if (n->op == CO_ADD) v = env->v[sl] + v;
            else if (n->op == CO_SUB) v = env->v[sl] - v;
            else return 0;
        }
        {
            u32 ty = sl < (int)fn->nparam ? fn->pty[sl] : fn->lty[sl - (int)fn->nparam];
            env->v[sl] = cwrap(v, ty);
        }
        return 1;
    }
    if (n->kind == CN_INC) {
        sl = cslot(fn, n->name);
        if (sl < 0 || env->isarr[sl]) return 0;
        v = env->v[sl] + (n->op == CO_SUB ? -1 : 1);
        {
            u32 ty = sl < (int)fn->nparam ? fn->pty[sl] : fn->lty[sl - (int)fn->nparam];
            env->v[sl] = cwrap(v, ty);
        }
        return 1;
    }
    if (n->kind == CN_IF) {
        if (!ceval_expr(fn, env, n->a, 0, &v)) return 0;
        if (ctruth(v)) return ceval_stmt(fn, env, n->b, depth + 1);
        if ((int)n->num >= 0) return ceval_stmt(fn, env, (int)n->num, depth + 1);
        return 1;
    }
    if (n->kind == CN_WHILE) {
        while (!env->ret) {
            if (++env->steps > CSTEP_MAX) return 0;
            if (!ceval_expr(fn, env, n->a, 0, &v)) return 0;
            if (!ctruth(v)) break;
            if (!ceval_stmt(fn, env, n->b, depth + 1)) return 0;
        }
        return 1;
    }
    if (n->kind == CN_FOR) {
        int step = n->num > 0 ? (int)n->num - 1 : -1;
        if (n->a >= 0 && !ceval_stmt(fn, env, n->a, depth + 1)) return 0;
        while (!env->ret) {
            if (++env->steps > CSTEP_MAX) return 0;
            if (n->b >= 0) {
                if (!ceval_expr(fn, env, n->b, 0, &v)) return 0;
                if (!ctruth(v)) break;
            }
            if (!ceval_stmt(fn, env, n->c, depth + 1)) return 0;
            if (env->ret) break;
            if (step >= 0 && !ceval_stmt(fn, env, step, depth + 1)) return 0;
        }
        return 1;
    }
    if (n->kind == CN_FOREACH) {
        const char *arrn = 0;
        u32 i, na;
        int as, vs;
        if (n->a < 0 || (u32)n->a >= fn->count) return 0;
        arrn = fn->node[n->a].name;
        as = cslot(fn, arrn);
        vs = cslot(fn, n->name);
        if (as < 0 || vs < 0 || !env->isarr[as] || !env->arr[as]) return 0;
        na = env->narr[as];
        for (i = 0; i < na && !env->ret; i++) {
            if (++env->steps > CSTEP_MAX) return 0;
            env->v[vs] = env->arr[as][i];
            if (!ceval_stmt(fn, env, n->b, depth + 1)) return 0;
        }
        return 1;
    }
    return 0;
}

static int ceval_expr(const CFn *fn, CEnv *env, int id, u32 depth, i64 *out)
{
    const CNode *n;
    i64 a = 0, b = 0;
    int sl;
    if (!fn || !env || !out || id < 0 || (u32)id >= fn->count || depth > CDEPTH) return 0;
    if (++env->steps > CSTEP_MAX) return 0;
    n = &fn->node[id];
    if (n->kind == CN_NUM) { *out = n->num; return 1; }
    if (n->kind == CN_VAR) {
        sl = cslot(fn, n->name);
        if (sl < 0 || env->isarr[sl]) return 0;
        *out = env->v[sl];
        return 1;
    }
    if (n->kind == CN_LEN) {
        sl = cslot(fn, n->name);
        if (sl < 0 || !env->isarr[sl]) return 0;
        *out = (i64)env->narr[sl];
        return 1;
    }
    if (n->kind == CN_INDEX) {
        sl = cslot(fn, n->name);
        if (sl < 0 || !env->isarr[sl] || !env->arr[sl]) return 0;
        if (!ceval_expr(fn, env, n->a, depth + 1, &a)) return 0;
        if (a < 0 || (u64)a >= env->narr[sl]) return 0;
        *out = env->arr[sl][(u32)a];
        return 1;
    }
    if (n->kind == CN_UN) {
        if (!ceval_expr(fn, env, n->a, depth + 1, &a)) return 0;
        if (n->op == CO_NEG) { *out = -a; return 1; }
        if (n->op == CO_NOT) { *out = ctruth(a) ? 0 : 1; return 1; }
        return 0;
    }
    if (n->kind == CN_BIN || n->kind == CN_CMP || n->kind == CN_LOGIC) {
        if (!ceval_expr(fn, env, n->a, depth + 1, &a)) return 0;
        if (n->kind == CN_LOGIC && n->op == CO_AND && !ctruth(a)) { *out = 0; return 1; }
        if (n->kind == CN_LOGIC && n->op == CO_OR && ctruth(a)) { *out = 1; return 1; }
        if (!ceval_expr(fn, env, n->b, depth + 1, &b)) return 0;
        if (n->op == CO_ADD) { *out = a + b; return 1; }
        if (n->op == CO_SUB) { *out = a - b; return 1; }
        if (n->op == CO_MUL) { *out = a * b; return 1; }
        if (n->op == CO_DIV) { if (!b) return 0; *out = a / b; return 1; }
        if (n->op == CO_MOD) { if (!b) return 0; *out = a % b; return 1; }
        if (n->op == CO_EQ) { *out = a == b; return 1; }
        if (n->op == CO_NE) { *out = a != b; return 1; }
        if (n->op == CO_LT) { *out = a < b; return 1; }
        if (n->op == CO_LE) { *out = a <= b; return 1; }
        if (n->op == CO_GT) { *out = a > b; return 1; }
        if (n->op == CO_GE) { *out = a >= b; return 1; }
        if (n->op == CO_AND) { *out = ctruth(b) ? 1 : 0; return 1; }
        if (n->op == CO_OR) { *out = ctruth(b) ? 1 : 0; return 1; }
        return 0;
    }
    return 0;
}

static const CFn *cfind_fn(const char *method)
{
    u32 i;
    if (!method) return 0;
    for (i = 0; i < s_mod.nfn; i++) if (ceq(s_mod.fn[i].fname, method)) return &s_mod.fn[i];
    return 0;
}

int gv3_lang_cs_last_error(void) { return s_err ? s_err : GV3_CS_OK; }

int gv3_lang_cs_parse(const char *src)
{
    if (!src) { s_err = GV3_CS_ARGS; return GV3_CS_ARGS; }
    if (!cparse_mod(src)) return s_err ? s_err : GV3_CS_PARSE;
    return GV3_CS_OK;
}

int gv3_lang_cs_emit(const char *src, char *out, u32 cap)
{
    int rc;
    cempty(out, cap);
    rc = gv3_lang_cs_parse(src);
    if (rc != GV3_CS_OK) return rc;
    rc = cemit_mod(&s_mod, out, cap);
    if (rc != GV3_CS_OK) cempty(out, cap);
    return rc;
}

int gv3_lang_cs_eval(const char *src, const char *method,
                     const Gv3CsArg *args, u32 nargs, i64 *out)
{
    const CFn *fn;
    CEnv env;
    u32 i;
    int rc;
    if (!src || !method || !out) { s_err = GV3_CS_ARGS; return GV3_CS_ARGS; }
    if (nargs && !args) { s_err = GV3_CS_ARGS; return GV3_CS_ARGS; }
    rc = gv3_lang_cs_parse(src);
    if (rc != GV3_CS_OK) return rc;
    fn = cfind_fn(method);
    if (!fn) { s_err = GV3_CS_UNKNOWN_METHOD; return GV3_CS_UNKNOWN_METHOD; }
    if (nargs != fn->nparam) { s_err = GV3_CS_ARGS; return GV3_CS_ARGS; }
    cz(&env, sizeof env);
    env.nslot = fn->nparam + fn->nlocal;
    for (i = 0; i < nargs; i++) {
        if (fn->pkind[i] == GV3_CS_PK_ARRAY) {
            if (args[i].kind != GV3_CS_PK_ARRAY || (args[i].narr && !args[i].arr) ||
                args[i].narr > GV3_CS_ARR_MAX) {
                s_err = GV3_CS_ARGS; return GV3_CS_ARGS;
            }
            env.isarr[i] = 1;
            env.arr[i] = args[i].arr;
            env.narr[i] = args[i].narr;
        } else {
            if (args[i].kind != GV3_CS_PK_SCALAR) { s_err = GV3_CS_ARGS; return GV3_CS_ARGS; }
            env.v[i] = cwrap(args[i].scalar, fn->pty[i]);
        }
    }
    if (!ceval_stmt(fn, &env, fn->body, 0) || !env.ret) {
        s_err = GV3_CS_EVAL;
        return GV3_CS_EVAL;
    }
    *out = env.rval;
    return GV3_CS_OK;
}

int gv3_lang_cs_method_info(const char *src, const char *method,
                            u32 *nparam, u32 *rty, u32 *pkinds)
{
    const CFn *fn;
    u32 i;
    int rc = gv3_lang_cs_parse(src);
    if (rc != GV3_CS_OK) return rc;
    fn = cfind_fn(method);
    if (!fn) { s_err = GV3_CS_UNKNOWN_METHOD; return GV3_CS_UNKNOWN_METHOD; }
    if (nparam) *nparam = fn->nparam;
    if (rty) *rty = fn->rty;
    if (pkinds) for (i = 0; i < fn->nparam; i++) pkinds[i] = fn->pkind[i];
    return GV3_CS_OK;
}

static int cfile_ok(const char *p)
{
    DWORD a;
    if (!p || !p[0]) return 0;
    a = GetFileAttributesA(p);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static int ccopy_if_file(char *path, u32 cap, const char *cand)
{
    if (!cfile_ok(cand)) return 0;
    if (clen(cand) + 1 > cap) return 0;
    ccopy(path, cap, cand);
    return 1;
}

static int cjoin2(char *d, u32 cap, const char *a, const char *b)
{
    u32 n = 0, i;
    if (!d || !cap || !a || !b) return 0;
    for (i = 0; a[i]; i++) {
        if (n + 1 >= cap) return 0;
        d[n++] = a[i];
    }
    if (n && d[n - 1] != '\\' && d[n - 1] != '/') {
        if (n + 1 >= cap) return 0;
        d[n++] = '\\';
    }
    for (i = 0; b[i]; i++) {
        if (n + 1 >= cap) return 0;
        d[n++] = b[i];
    }
    d[n] = 0;
    return 1;
}

static int cscan_roslyn(const char *vsroot, char *path, u32 cap)
{
    WIN32_FIND_DATAA y, e;
    HANDLE hy, he;
    char pat[GV3_CS_PATH], yearp[GV3_CS_PATH], edpat[GV3_CS_PATH], cand[GV3_CS_PATH];
    if (!cjoin2(pat, sizeof pat, vsroot, "*")) return 0;
    hy = FindFirstFileA(pat, &y);
    if (hy == INVALID_HANDLE_VALUE) return 0;
    do {
        if (!(y.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (y.cFileName[0] == '.') continue;
        if (!cjoin2(yearp, sizeof yearp, vsroot, y.cFileName)) continue;
        if (!cjoin2(edpat, sizeof edpat, yearp, "*")) continue;
        he = FindFirstFileA(edpat, &e);
        if (he == INVALID_HANDLE_VALUE) continue;
        do {
            if (!(e.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            if (e.cFileName[0] == '.') continue;
            if (!cjoin2(cand, sizeof cand, yearp, e.cFileName)) continue;
            if (!cjoin2(cand, sizeof cand, cand, "MSBuild\\Current\\Bin\\Roslyn\\csc.exe")) continue;
            if (ccopy_if_file(path, cap, cand)) {
                FindClose(he);
                FindClose(hy);
                return 1;
            }
        } while (FindNextFileA(he, &e));
        FindClose(he);
    } while (FindNextFileA(hy, &y));
    FindClose(hy);
    return 0;
}

int gv3_lang_cs_find_csc(char *path, u32 cap)
{
    static const char *const known[] = {
        "C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\MSBuild\\Current\\Bin\\Roslyn\\csc.exe",
        "C:\\Program Files\\Microsoft Visual Studio\\2022\\BuildTools\\MSBuild\\Current\\Bin\\Roslyn\\csc.exe",
        "C:\\Program Files\\Microsoft Visual Studio\\2022\\Community\\MSBuild\\Current\\Bin\\Roslyn\\csc.exe",
        "C:\\Program Files\\Microsoft Visual Studio\\2022\\Professional\\MSBuild\\Current\\Bin\\Roslyn\\csc.exe",
        "C:\\Program Files\\Microsoft Visual Studio\\2022\\Enterprise\\MSBuild\\Current\\Bin\\Roslyn\\csc.exe",
        "C:\\Program Files (x86)\\Microsoft Visual Studio\\2019\\BuildTools\\MSBuild\\Current\\Bin\\Roslyn\\csc.exe",
        "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe",
        "C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\csc.exe",
        "C:\\Program Files\\dotnet\\sdk\\Roslyn\\bincore\\csc.exe",
        0
    };
    u32 i;
    if (!path || cap < 8) { s_err = GV3_CS_ARGS; return GV3_CS_ARGS; }
    path[0] = 0;
    for (i = 0; known[i]; i++) {
        if (ccopy_if_file(path, cap, known[i])) return GV3_CS_OK;
    }
    if (cscan_roslyn("C:\\Program Files (x86)\\Microsoft Visual Studio", path, cap)) return GV3_CS_OK;
    if (cscan_roslyn("C:\\Program Files\\Microsoft Visual Studio", path, cap)) return GV3_CS_OK;
    s_err = GV3_CS_CSC_MISSING;
    return GV3_CS_CSC_MISSING;
}

int gv3_lang_cs_find_dotnet(char *path, u32 cap)
{
    static const char *const known[] = {
        "C:\\Program Files\\dotnet\\dotnet.exe",
        "C:\\Program Files (x86)\\dotnet\\dotnet.exe",
        0
    };
    char local[GV3_CS_PATH];
    DWORD n;
    u32 i;
    if (!path || cap < 8) { s_err = GV3_CS_ARGS; return GV3_CS_ARGS; }
    path[0] = 0;
    for (i = 0; known[i]; i++) {
        if (ccopy_if_file(path, cap, known[i])) return GV3_CS_OK;
    }
    n = GetEnvironmentVariableA("LOCALAPPDATA", local, sizeof local);
    if (n && n < sizeof local) {
        char cand[GV3_CS_PATH];
        if (cjoin2(cand, sizeof cand, local, "Microsoft\\dotnet\\dotnet.exe") &&
            ccopy_if_file(path, cap, cand))
            return GV3_CS_OK;
    }
    n = GetEnvironmentVariableA("DOTNET_ROOT", local, sizeof local);
    if (n && n < sizeof local) {
        char cand[GV3_CS_PATH];
        if (cjoin2(cand, sizeof cand, local, "dotnet.exe") &&
            ccopy_if_file(path, cap, cand))
            return GV3_CS_OK;
    }
    s_err = GV3_CS_CSC_MISSING;
    return GV3_CS_CSC_MISSING;
}
