/* Bounded C++ frontend and emitter. Kernel32 only, no CRT. */
#include "gv3_lang_cpp.h"
#include "gv3_xlate.h"
#include "gv3_emit_lang.h"
#include "gv3_synth_oo.h"
#include "gv3_ast.h"
#include "gv3_program_ir.h"

enum {
    CK_EOF = 0, CK_ID, CK_NUM, CK_STR,
    CK_LP, CK_RP, CK_LB, CK_RB, CK_COMMA, CK_SEMI, CK_COLON, CK_COLONCOLON,
    CK_ASSIGN, CK_PLUS, CK_MINUS, CK_STAR, CK_SLASH, CK_PCT, CK_BANG,
    CK_EQ, CK_NE, CK_LT, CK_LE, CK_GT, CK_GE, CK_AND, CK_OR,
    CK_PLUSEQ, CK_MINUSEQ, CK_PLUSPLUS, CK_MINUSMINUS, CK_ARROW, CK_DOT,
    CK_BAD
};

enum {
    CE_NUM = 1, CE_NAME, CE_ADD, CE_SUB, CE_MUL
};

enum {
    CS_RET = 1, CS_SET, CS_ADD, CS_SUB, CS_MUL, CS_INC, CS_DEC, CS_IF
};

enum {
    CCMP_EQ = 1, CCMP_NE, CCMP_LT, CCMP_GT, CCMP_LE, CCMP_GE
};

enum {
    CTOK_MAX = 2048,
    CEXPR_MAX = 48,
    CSTMT_MAX = 16,
    CDEPTH = 16
};

typedef struct {
    u32 kind;
    i64 num;
    char text[GV3_CPP_NAME];
} CTok;

typedef struct {
    u32 kind;
    i64 num;
    char name[GV3_CPP_NAME];
    int a, b;
} CExpr;

typedef struct {
    u32 kind, cmp, then_n, else_n;
    char field[GV3_CPP_NAME];
    int e0, e1, then_s, else_s;
} CStmt;

typedef struct {
    char name[GV3_CPP_NAME];
    u32 ty, nparam, nstmt, nexpr, mutates, is_const;
    char pname[GV3_CPP_PARAM_MAX][GV3_CPP_NAME];
    u32 ptype[GV3_CPP_PARAM_MAX];
    CStmt stmt[CSTMT_MAX];
    CExpr expr[CEXPR_MAX];
} CMethod;

typedef struct {
    char name[GV3_CPP_NAME];
    u32 ty, init_set;
    i64 init;
} CField;

typedef struct {
    u32 kind, nfn, nfield, nmethod;
    char fname[GV3_CPP_FN_MAX][GV3_CPP_NAME];
    u32 nparam[GV3_CPP_FN_MAX];
    char cname[GV3_CPP_NAME];
    CField field[GV3_CPP_FIELD_MAX];
    CMethod method[GV3_CPP_METHOD_MAX];
} CUnit;

typedef struct {
    const char *s;
    u32 i;
    CTok tok[CTOK_MAX];
    u32 ntok, ti;
    int err;
} CLex;

static CLex s_lex;
static CUnit s_unit;
static char s_c[GV3_CPP_SRC_MAX];
static char s_spec[4096];
static char s_xl[GV3_CPP_OUT_MAX];
static SemGraph s_graph;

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
static char clow(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int cieq(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && clow(*a) == clow(*b)) { a++; b++; }
    return *a == 0 && *b == 0;
}
static int cid0(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
static int cid(char c) { return cid0(c) || (c >= '0' && c <= '9'); }
static int cdigit(char c) { return c >= '0' && c <= '9'; }
static int cspace(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

static void cfail(int code)
{
    if (!s_lex.err) s_lex.err = code;
}

static int cmap_xl(int rc)
{
    if (rc == GV3_XL_OK) return GV3_CPP_OK;
    if (rc == GV3_XL_ARGS) return GV3_CPP_ARGS;
    if (rc == GV3_XL_PARSE) return GV3_CPP_PARSE;
    if (rc == GV3_XL_CAPACITY) return GV3_CPP_CAPACITY;
    if (rc == GV3_XL_VERIFY) return GV3_CPP_VERIFY;
    return GV3_CPP_UNSUPPORTED;
}

static int cmap_sem(int rc)
{
    if (rc == SEM_OK) return GV3_CPP_OK;
    if (rc == SEM_INVALID) return GV3_CPP_PARSE;
    if (rc == SEM_CAPACITY) return GV3_CPP_CAPACITY;
    return GV3_CPP_UNSUPPORTED;
}

static int cty_word(const char *w, u32 *ty)
{
    if (ceq(w, "int")) { *ty = 0; return 1; }
    if (ceq(w, "long")) { *ty = 3; return 1; }
    if (ceq(w, "i64")) { *ty = 1; return 1; }
    return 0;
}

static int cunsup_id(const char *w)
{
    static const char *const bad[] = {
        "float", "double", "bool", "char", "short", "auto", "void",
        "template", "typename", "namespace", "using", "virtual", "override",
        "new", "delete", "try", "throw", "catch", "operator", "friend",
        "public", "private", "protected", "this", "nullptr", "true", "false",
        "constexpr", "inline", "mutable", "explicit", "static", "const",
        "unsigned", "signed", "volatile", "register", "restrict",
        "struct", "union", "enum", "typedef", "sizeof", "for", "do",
        "switch", "case", "default", "goto", "break", "continue",
        "include", 0
    };
    u32 i;
    if (!w) return 1;
    for (i = 0; bad[i]; i++) if (ceq(w, bad[i])) return 1;
    return 0;
}

static int cskip_raw(CLex *L)
{
    for (;;) {
        while (L->s[L->i] && cspace(L->s[L->i])) L->i++;
        if (L->s[L->i] == '/' && L->s[L->i + 1] == '/') {
            L->i += 2;
            while (L->s[L->i] && L->s[L->i] != '\n') L->i++;
            continue;
        }
        if (L->s[L->i] == '/' && L->s[L->i + 1] == '*') {
            L->i += 2;
            while (L->s[L->i] && !(L->s[L->i] == '*' && L->s[L->i + 1] == '/')) L->i++;
            if (!L->s[L->i]) { cfail(GV3_CPP_PARSE); return 0; }
            L->i += 2;
            continue;
        }
        break;
    }
    return 1;
}

static int clex(const char *src)
{
    CLex *L = &s_lex;
    cz(L, sizeof *L);
    L->s = src;
    if (!src) { cfail(GV3_CPP_ARGS); return 0; }
    if (clen(src) >= GV3_CPP_SRC_MAX) { cfail(GV3_CPP_CAPACITY); return 0; }
    while (L->s[L->i]) {
        CTok *t;
        if (!cskip_raw(L)) return 0;
        if (!L->s[L->i]) break;
        if (L->ntok + 1 >= CTOK_MAX) { cfail(GV3_CPP_CAPACITY); return 0; }
        t = &L->tok[L->ntok];
        cz(t, sizeof *t);
        if (L->s[L->i] == '#') { cfail(GV3_CPP_UNSUPPORTED); return 0; }
        if (L->s[L->i] == '"') {
            u32 n = 0;
            L->i++;
            while (L->s[L->i] && L->s[L->i] != '"') {
                if (n + 1 >= GV3_CPP_NAME) { cfail(GV3_CPP_CAPACITY); return 0; }
                t->text[n++] = L->s[L->i++];
            }
            if (L->s[L->i] != '"') { cfail(GV3_CPP_PARSE); return 0; }
            L->i++;
            t->text[n] = 0;
            t->kind = CK_STR;
            L->ntok++;
            continue;
        }
        if (L->s[L->i] == '\'') { cfail(GV3_CPP_UNSUPPORTED); return 0; }
        if (cid0(L->s[L->i])) {
            u32 n = 0;
            while (cid(L->s[L->i]) && n + 1 < GV3_CPP_NAME) t->text[n++] = L->s[L->i++];
            t->text[n] = 0;
            if (cid(L->s[L->i])) { cfail(GV3_CPP_CAPACITY); return 0; }
            t->kind = CK_ID;
            L->ntok++;
            continue;
        }
        if (cdigit(L->s[L->i])) {
            u64 v = 0;
            if (L->s[L->i] == '0' && (L->s[L->i + 1] == 'x' || L->s[L->i + 1] == 'X')) {
                cfail(GV3_CPP_UNSUPPORTED); return 0;
            }
            while (cdigit(L->s[L->i])) {
                if (v > 922337203685477580ULL) { cfail(GV3_CPP_UNSUPPORTED); return 0; }
                v = v * 10 + (u64)(L->s[L->i] - '0');
                L->i++;
            }
            if (v > 9223372036854775807ULL) { cfail(GV3_CPP_UNSUPPORTED); return 0; }
            if (L->s[L->i] == '.' || L->s[L->i] == 'f' || L->s[L->i] == 'F') {
                cfail(GV3_CPP_UNSUPPORTED); return 0;
            }
            t->kind = CK_NUM;
            t->num = (i64)v;
            L->ntok++;
            continue;
        }
        if (L->s[L->i] == ':' && L->s[L->i + 1] == ':') { t->kind = CK_COLONCOLON; L->i += 2; L->ntok++; continue; }
        if (L->s[L->i] == '=' && L->s[L->i + 1] == '=') { t->kind = CK_EQ; L->i += 2; L->ntok++; continue; }
        if (L->s[L->i] == '!' && L->s[L->i + 1] == '=') { t->kind = CK_NE; L->i += 2; L->ntok++; continue; }
        if (L->s[L->i] == '<' && L->s[L->i + 1] == '=') { t->kind = CK_LE; L->i += 2; L->ntok++; continue; }
        if (L->s[L->i] == '>' && L->s[L->i + 1] == '=') { t->kind = CK_GE; L->i += 2; L->ntok++; continue; }
        if (L->s[L->i] == '&' && L->s[L->i + 1] == '&') { t->kind = CK_AND; L->i += 2; L->ntok++; continue; }
        if (L->s[L->i] == '|' && L->s[L->i + 1] == '|') { t->kind = CK_OR; L->i += 2; L->ntok++; continue; }
        if (L->s[L->i] == '+' && L->s[L->i + 1] == '+') { t->kind = CK_PLUSPLUS; L->i += 2; L->ntok++; continue; }
        if (L->s[L->i] == '-' && L->s[L->i + 1] == '-') { t->kind = CK_MINUSMINUS; L->i += 2; L->ntok++; continue; }
        if (L->s[L->i] == '+' && L->s[L->i + 1] == '=') { t->kind = CK_PLUSEQ; L->i += 2; L->ntok++; continue; }
        if (L->s[L->i] == '-' && L->s[L->i + 1] == '=') { t->kind = CK_MINUSEQ; L->i += 2; L->ntok++; continue; }
        if (L->s[L->i] == '-' && L->s[L->i + 1] == '>') { t->kind = CK_ARROW; L->i += 2; L->ntok++; continue; }
        switch (L->s[L->i]) {
        case '(': t->kind = CK_LP; break;
        case ')': t->kind = CK_RP; break;
        case '{': t->kind = CK_LB; break;
        case '}': t->kind = CK_RB; break;
        case ',': t->kind = CK_COMMA; break;
        case ';': t->kind = CK_SEMI; break;
        case ':': t->kind = CK_COLON; break;
        case '=': t->kind = CK_ASSIGN; break;
        case '+': t->kind = CK_PLUS; break;
        case '-': t->kind = CK_MINUS; break;
        case '*': t->kind = CK_STAR; break;
        case '/': t->kind = CK_SLASH; break;
        case '%': t->kind = CK_PCT; break;
        case '!': t->kind = CK_BANG; break;
        case '<': t->kind = CK_LT; break;
        case '>': t->kind = CK_GT; break;
        case '.': t->kind = CK_DOT; break;
        case '&':
        case '|':
        case '^':
        case '~':
        case '?':
        case '[':
        case ']':
        case '\\':
            cfail(GV3_CPP_UNSUPPORTED);
            return 0;
        default:
            cfail(GV3_CPP_PARSE);
            return 0;
        }
        L->i++;
        L->ntok++;
    }
    L->tok[L->ntok].kind = CK_EOF;
    L->ntok++;
    return 1;
}

static CTok *cpeek(void)
{
    u32 i = s_lex.ti < s_lex.ntok ? s_lex.ti : (s_lex.ntok ? s_lex.ntok - 1 : 0);
    return &s_lex.tok[i];
}
static CTok *cpeekn(u32 n)
{
    u32 i = s_lex.ti + n;
    if (i >= s_lex.ntok) i = s_lex.ntok ? s_lex.ntok - 1 : 0;
    return &s_lex.tok[i];
}
static int caccept(u32 k)
{
    if (cpeek()->kind != k) return 0;
    if (s_lex.ti + 1 < s_lex.ntok) s_lex.ti++;
    return 1;
}
static int ceat(u32 k)
{
    if (!caccept(k)) { cfail(GV3_CPP_PARSE); return 0; }
    return 1;
}
static int cid_is(const char *w)
{
    return cpeek()->kind == CK_ID && ceq(cpeek()->text, w);
}
static int ceat_id(const char *w)
{
    if (!cid_is(w)) { cfail(GV3_CPP_PARSE); return 0; }
    s_lex.ti++;
    return 1;
}

static int cput(char *out, u32 cap, u32 *n, const char *s)
{
    if (!s) return 1;
    while (*s) {
        if (*n + 1 >= cap) return 0;
        out[(*n)++] = *s++;
    }
    out[*n] = 0;
    return 1;
}
static int cput_i64(char *out, u32 cap, u32 *n, i64 v)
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
    return cput(out, cap, n, u);
}

static int cparse_ty(u32 *ty)
{
    if (cpeek()->kind != CK_ID) { cfail(GV3_CPP_PARSE); return 0; }
    if (ceq(cpeek()->text, "long")) {
        s_lex.ti++;
        if (cid_is("long")) { s_lex.ti++; *ty = 1; return 1; }
        *ty = 3;
        return 1;
    }
    if (!cty_word(cpeek()->text, ty)) {
        if (cunsup_id(cpeek()->text) || ceq(cpeek()->text, "unsigned"))
            cfail(GV3_CPP_UNSUPPORTED);
        else
            cfail(GV3_CPP_PARSE);
        return 0;
    }
    s_lex.ti++;
    return 1;
}

static const char *cty_c(u32 ty)
{
    if (ty == 1) return "long long";
    if (ty == 3) return "long";
    return "int";
}
static const char *cty_spec(u32 ty)
{
    if (ty == 1) return "i64";
    if (ty == 3) return "long";
    return "int";
}

static int cfield_index(const char *name)
{
    u32 i;
    for (i = 0; i < s_unit.nfield; i++) if (ceq(s_unit.field[i].name, name)) return (int)i;
    return -1;
}
static int cmethod_index(const char *name)
{
    u32 i;
    for (i = 0; i < s_unit.nmethod; i++) if (ceq(s_unit.method[i].name, name)) return (int)i;
    return -1;
}
static int cparam_index(const CMethod *m, const char *name)
{
    u32 i;
    for (i = 0; i < m->nparam; i++) if (ceq(m->pname[i], name)) return (int)i;
    return -1;
}

static int cadd_expr(CMethod *m, u32 kind, i64 num, const char *name, int a, int b)
{
    CExpr *e;
    if (m->nexpr >= CEXPR_MAX) { cfail(GV3_CPP_CAPACITY); return -1; }
    e = &m->expr[m->nexpr];
    cz(e, sizeof *e);
    e->kind = kind;
    e->num = num;
    e->a = a;
    e->b = b;
    if (name) ccopy(e->name, GV3_CPP_NAME, name);
    return (int)m->nexpr++;
}

static int cadd_stmt(CMethod *m, u32 kind, const char *field, int e0, int e1, u32 cmp, int then_s, int else_s)
{
    CStmt *s;
    if (m->nstmt >= CSTMT_MAX) { cfail(GV3_CPP_CAPACITY); return -1; }
    s = &m->stmt[m->nstmt];
    cz(s, sizeof *s);
    s->kind = kind;
    s->cmp = cmp;
    s->e0 = e0;
    s->e1 = e1;
    s->then_s = then_s;
    s->else_s = else_s;
    if (field) ccopy(s->field, GV3_CPP_NAME, field);
    if (kind == CS_SET || kind == CS_ADD || kind == CS_SUB || kind == CS_MUL ||
        kind == CS_INC || kind == CS_DEC)
        m->mutates = 1;
    return (int)m->nstmt++;
}

static int cparse_member_name(char *out)
{
    if (cid_is("this")) {
        s_lex.ti++;
        if (cpeek()->kind != CK_ARROW && cpeek()->kind != CK_DOT) {
            cfail(GV3_CPP_PARSE); return 0;
        }
        s_lex.ti++;
    }
    if (cpeek()->kind != CK_ID) { cfail(GV3_CPP_PARSE); return 0; }
    ccopy(out, GV3_CPP_NAME, cpeek()->text);
    s_lex.ti++;
    return 1;
}

static int cparse_mexpr(CMethod *m);

static int cparse_atom(CMethod *m)
{
    char name[GV3_CPP_NAME];
    if (cpeek()->kind == CK_NUM) {
        i64 v = cpeek()->num;
        s_lex.ti++;
        return cadd_expr(m, CE_NUM, v, 0, -1, -1);
    }
    if (cpeek()->kind == CK_MINUS && cpeekn(1)->kind == CK_NUM) {
        i64 v = cpeekn(1)->num;
        s_lex.ti += 2;
        return cadd_expr(m, CE_NUM, -v, 0, -1, -1);
    }
    if (cpeek()->kind == CK_LP) {
        int e;
        s_lex.ti++;
        e = cparse_mexpr(m);
        if (e < 0 || !ceat(CK_RP)) return -1;
        return e;
    }
    if (!cparse_member_name(name)) return -1;
    if (cfield_index(name) < 0 && cparam_index(m, name) < 0) {
        cfail(GV3_CPP_PARSE); return -1;
    }
    return cadd_expr(m, CE_NAME, 0, name, -1, -1);
}

static int cparse_mexpr(CMethod *m)
{
    int a, b;
    u32 op;
    a = cparse_atom(m);
    if (a < 0) return -1;
    if (cpeek()->kind == CK_PLUS) op = CE_ADD;
    else if (cpeek()->kind == CK_MINUS) op = CE_SUB;
    else if (cpeek()->kind == CK_STAR) op = CE_MUL;
    else return a;
    s_lex.ti++;
    b = cparse_atom(m);
    if (b < 0) return -1;
    if (cpeek()->kind == CK_PLUS || cpeek()->kind == CK_MINUS || cpeek()->kind == CK_STAR ||
        cpeek()->kind == CK_SLASH || cpeek()->kind == CK_PCT) {
        cfail(GV3_CPP_UNSUPPORTED);
        return -1;
    }
    return cadd_expr(m, op, 0, 0, a, b);
}

static u32 ccmp_tok(u32 k)
{
    if (k == CK_EQ) return CCMP_EQ;
    if (k == CK_NE) return CCMP_NE;
    if (k == CK_LT) return CCMP_LT;
    if (k == CK_GT) return CCMP_GT;
    if (k == CK_LE) return CCMP_LE;
    if (k == CK_GE) return CCMP_GE;
    return 0;
}

static int cparse_mstmt(CMethod *m, int nested);

static int cparse_mblock(CMethod *m, int nested, u32 *nstmt)
{
    u32 n = 0;
    if (!ceat(CK_LB)) return 0;
    while (cpeek()->kind != CK_RB && cpeek()->kind != CK_EOF) {
        if (cparse_mstmt(m, nested) < 0) return 0;
        n++;
        if (n > CSTMT_MAX) { cfail(GV3_CPP_CAPACITY); return 0; }
    }
    if (!ceat(CK_RB)) return 0;
    if (nstmt) *nstmt = n;
    return n > 0;
}

static int cparse_mstmt(CMethod *m, int nested)
{
    char name[GV3_CPP_NAME];
    int e0, e1, then_s, else_s = -1, if_id;
    u32 cmp, then_n = 0, else_n = 0;
    if (cid_is("return")) {
        s_lex.ti++;
        e0 = cparse_mexpr(m);
        if (e0 < 0 || !ceat(CK_SEMI)) return -1;
        return cadd_stmt(m, CS_RET, 0, e0, -1, 0, -1, -1);
    }
    if (cid_is("if")) {
        if (nested) { cfail(GV3_CPP_UNSUPPORTED); return -1; }
        s_lex.ti++;
        if (!ceat(CK_LP)) return -1;
        e0 = cparse_atom(m);
        if (e0 < 0) return -1;
        cmp = ccmp_tok(cpeek()->kind);
        if (!cmp) { cfail(GV3_CPP_UNSUPPORTED); return -1; }
        s_lex.ti++;
        e1 = cparse_atom(m);
        if (e1 < 0 || !ceat(CK_RP)) return -1;
        then_s = (int)m->nstmt;
        if (cpeek()->kind == CK_LB) {
            if (!cparse_mblock(m, 1, &then_n)) return -1;
        } else {
            if (cparse_mstmt(m, 1) < 0) return -1;
            then_n = 1;
        }
        if (cid_is("else")) {
            s_lex.ti++;
            else_s = (int)m->nstmt;
            if (cpeek()->kind == CK_LB) {
                if (!cparse_mblock(m, 1, &else_n)) return -1;
            } else {
                if (cparse_mstmt(m, 1) < 0) return -1;
                else_n = 1;
            }
        }
        if_id = cadd_stmt(m, CS_IF, 0, e0, e1, cmp, then_s, else_s);
        if (if_id < 0) return -1;
        m->stmt[if_id].then_n = then_n;
        m->stmt[if_id].else_n = else_n;
        return if_id;
    }
    if (cpeek()->kind == CK_PLUSPLUS) {
        s_lex.ti++;
        if (!cparse_member_name(name) || cfield_index(name) < 0 || !ceat(CK_SEMI)) {
            cfail(GV3_CPP_UNSUPPORTED); return -1;
        }
        return cadd_stmt(m, CS_INC, name, -1, -1, 0, -1, -1);
    }
    if (cpeek()->kind == CK_MINUSMINUS) {
        s_lex.ti++;
        if (!cparse_member_name(name) || cfield_index(name) < 0 || !ceat(CK_SEMI)) {
            cfail(GV3_CPP_UNSUPPORTED); return -1;
        }
        return cadd_stmt(m, CS_DEC, name, -1, -1, 0, -1, -1);
    }
    if (!cparse_member_name(name)) return -1;
    if (cfield_index(name) < 0) { cfail(GV3_CPP_PARSE); return -1; }
    if (cpeek()->kind == CK_PLUSPLUS) {
        s_lex.ti++;
        if (!ceat(CK_SEMI)) return -1;
        return cadd_stmt(m, CS_INC, name, -1, -1, 0, -1, -1);
    }
    if (cpeek()->kind == CK_MINUSMINUS) {
        s_lex.ti++;
        if (!ceat(CK_SEMI)) return -1;
        return cadd_stmt(m, CS_DEC, name, -1, -1, 0, -1, -1);
    }
    if (cpeek()->kind == CK_PLUSEQ) {
        s_lex.ti++;
        e0 = cparse_mexpr(m);
        if (e0 < 0 || !ceat(CK_SEMI)) return -1;
        return cadd_stmt(m, CS_ADD, name, e0, -1, 0, -1, -1);
    }
    if (cpeek()->kind == CK_MINUSEQ) {
        s_lex.ti++;
        e0 = cparse_mexpr(m);
        if (e0 < 0 || !ceat(CK_SEMI)) return -1;
        return cadd_stmt(m, CS_SUB, name, e0, -1, 0, -1, -1);
    }
    if (cpeek()->kind == CK_ASSIGN) {
        int lhs_is_field = 0;
        s_lex.ti++;
        if (cpeek()->kind == CK_ID || cid_is("this")) {
            u32 save = s_lex.ti;
            char rhs[GV3_CPP_NAME];
            if (cparse_member_name(rhs) && ceq(rhs, name) &&
                (cpeek()->kind == CK_PLUS || cpeek()->kind == CK_MINUS || cpeek()->kind == CK_STAR)) {
                u32 op = cpeek()->kind;
                s_lex.ti++;
                e0 = cparse_mexpr(m);
                if (e0 < 0 || !ceat(CK_SEMI)) return -1;
                if (op == CK_PLUS) return cadd_stmt(m, CS_ADD, name, e0, -1, 0, -1, -1);
                if (op == CK_MINUS) return cadd_stmt(m, CS_SUB, name, e0, -1, 0, -1, -1);
                return cadd_stmt(m, CS_MUL, name, e0, -1, 0, -1, -1);
            }
            s_lex.ti = save;
            lhs_is_field = 1;
        }
        (void)lhs_is_field;
        e0 = cparse_mexpr(m);
        if (e0 < 0 || !ceat(CK_SEMI)) return -1;
        return cadd_stmt(m, CS_SET, name, e0, -1, 0, -1, -1);
    }
    if (cid_is("while") || cid_is("for") || cid_is("switch")) {
        cfail(GV3_CPP_UNSUPPORTED); return -1;
    }
    cfail(GV3_CPP_UNSUPPORTED);
    return -1;
}

static int cmethod_has_ret(const CMethod *m)
{
    u32 i;
    for (i = 0; i < m->nstmt; i++) {
        if (m->stmt[i].kind == CS_RET) return 1;
        if (m->stmt[i].kind == CS_IF) {
            u32 k;
            for (k = 0; k < m->stmt[i].then_n; k++) {
                int t = m->stmt[i].then_s + (int)k;
                if (t >= 0 && (u32)t < m->nstmt && m->stmt[t].kind == CS_RET) return 1;
            }
            for (k = 0; k < m->stmt[i].else_n; k++) {
                int e = m->stmt[i].else_s + (int)k;
                if (e >= 0 && (u32)e < m->nstmt && m->stmt[e].kind == CS_RET) return 1;
            }
        }
    }
    return 0;
}

static int cstmt_nested(const CMethod *m, int s)
{
    u32 t;
    for (t = 0; t < m->nstmt; t++) {
        if (m->stmt[t].kind != CS_IF) continue;
        if (m->stmt[t].then_s >= 0 && s >= m->stmt[t].then_s &&
            (u32)(s - m->stmt[t].then_s) < m->stmt[t].then_n)
            return 1;
        if (m->stmt[t].else_s >= 0 && s >= m->stmt[t].else_s &&
            (u32)(s - m->stmt[t].else_s) < m->stmt[t].else_n)
            return 1;
    }
    return 0;
}

static int cparse_method(void)
{
    CMethod *m;
    u32 ty = 0;
    if (s_unit.nmethod >= GV3_CPP_METHOD_MAX) { cfail(GV3_CPP_CAPACITY); return 0; }
    m = &s_unit.method[s_unit.nmethod];
    cz(m, sizeof *m);
    if (!cparse_ty(&ty)) return 0;
    m->ty = ty;
    if (cpeek()->kind != CK_ID) { cfail(GV3_CPP_PARSE); return 0; }
    ccopy(m->name, GV3_CPP_NAME, cpeek()->text);
    s_lex.ti++;
    if (cmethod_index(m->name) >= 0 || cfield_index(m->name) >= 0 || ceq(m->name, s_unit.cname)) {
        cfail(GV3_CPP_PARSE); return 0;
    }
    if (!ceat(CK_LP)) return 0;
    if (cid_is("void") && cpeekn(1)->kind == CK_RP) {
        s_lex.ti += 2;
    } else if (cpeek()->kind != CK_RP) {
        for (;;) {
            u32 pty = 0;
            if (m->nparam >= GV3_CPP_PARAM_MAX) { cfail(GV3_CPP_UNSUPPORTED); return 0; }
            if (!cparse_ty(&pty)) return 0;
            m->ptype[m->nparam] = pty;
            if (cpeek()->kind != CK_ID) { cfail(GV3_CPP_PARSE); return 0; }
            ccopy(m->pname[m->nparam], GV3_CPP_NAME, cpeek()->text);
            s_lex.ti++;
            if (cparam_index(m, m->pname[m->nparam]) >= 0 ||
                cfield_index(m->pname[m->nparam]) >= 0) {
                cfail(GV3_CPP_PARSE); return 0;
            }
            m->nparam++;
            if (!caccept(CK_COMMA)) break;
        }
        if (!ceat(CK_RP)) return 0;
    } else if (!ceat(CK_RP)) return 0;
    if (cid_is("const")) { m->is_const = 1; s_lex.ti++; }
    if (!ceat(CK_LB)) return 0;
    while (cpeek()->kind != CK_RB && cpeek()->kind != CK_EOF) {
        if (cparse_mstmt(m, 0) < 0) return 0;
    }
    if (!ceat(CK_RB)) return 0;
    if (!m->nstmt || !cmethod_has_ret(m)) { cfail(GV3_CPP_PARSE); return 0; }
    if (m->is_const && m->mutates) { cfail(GV3_CPP_PARSE); return 0; }
    s_unit.nmethod++;
    return 1;
}

static int cparse_field_or_ctor_or_method(void)
{
    u32 ty = 0;
    CField *f;
    if (cpeek()->kind == CK_ID && ceq(cpeek()->text, s_unit.cname) && cpeekn(1)->kind == CK_LP) {
        u32 seen = 0;
        s_lex.ti += 2;
        if (!ceat(CK_RP)) return 0;
        if (caccept(CK_COLON)) {
            for (;;) {
                int fi;
                i64 init = 0;
                int neg = 0;
                if (cpeek()->kind != CK_ID) { cfail(GV3_CPP_PARSE); return 0; }
                fi = cfield_index(cpeek()->text);
                if (fi < 0) { cfail(GV3_CPP_PARSE); return 0; }
                s_lex.ti++;
                if (!ceat(CK_LP)) return 0;
                if (caccept(CK_MINUS)) neg = 1;
                if (cpeek()->kind != CK_NUM) { cfail(GV3_CPP_PARSE); return 0; }
                init = cpeek()->num;
                s_lex.ti++;
                if (neg) init = -init;
                if (!ceat(CK_RP)) return 0;
                s_unit.field[fi].init = init;
                s_unit.field[fi].init_set = 1;
                seen++;
                if (!caccept(CK_COMMA)) break;
            }
        }
        if (!ceat(CK_LB) || !ceat(CK_RB)) { cfail(GV3_CPP_UNSUPPORTED); return 0; }
        (void)seen;
        return 1;
    }
    if (cpeek()->kind != CK_ID) { cfail(GV3_CPP_PARSE); return 0; }
    {
        u32 save = s_lex.ti;
        int is_method = 0;
        int err_save = s_lex.err;
        if (cparse_ty(&ty) && cpeek()->kind == CK_ID && cpeekn(1)->kind == CK_LP)
            is_method = 1;
        s_lex.ti = save;
        s_lex.err = err_save;
        if (is_method)
            return cparse_method();
    }
    if (cpeekn(1)->kind == CK_ID || (ceq(cpeek()->text, "long") && cpeekn(1)->kind == CK_ID &&
                                    ceq(cpeekn(1)->text, "long"))) {
        if (s_unit.nmethod) { cfail(GV3_CPP_PARSE); return 0; }
        if (s_unit.nfield >= GV3_CPP_FIELD_MAX) { cfail(GV3_CPP_CAPACITY); return 0; }
        if (!cparse_ty(&ty)) return 0;
        f = &s_unit.field[s_unit.nfield];
        cz(f, sizeof *f);
        f->ty = ty;
        if (cpeek()->kind != CK_ID) { cfail(GV3_CPP_PARSE); return 0; }
        ccopy(f->name, GV3_CPP_NAME, cpeek()->text);
        s_lex.ti++;
        if (cfield_index(f->name) >= 0) { cfail(GV3_CPP_PARSE); return 0; }
        if (caccept(CK_ASSIGN)) {
            int neg = 0;
            if (caccept(CK_MINUS)) neg = 1;
            if (cpeek()->kind != CK_NUM) { cfail(GV3_CPP_PARSE); return 0; }
            f->init = neg ? -cpeek()->num : cpeek()->num;
            f->init_set = 1;
            s_lex.ti++;
        }
        if (!ceat(CK_SEMI)) return 0;
        s_unit.nfield++;
        return 1;
    }
    return cparse_method();
}

static int cparse_class(void)
{
    if (!ceat_id("class")) return 0;
    if (cpeek()->kind != CK_ID) { cfail(GV3_CPP_PARSE); return 0; }
    ccopy(s_unit.cname, GV3_CPP_NAME, cpeek()->text);
    s_lex.ti++;
    if (cpeek()->kind == CK_COLON || cpeek()->kind == CK_LT) {
        cfail(GV3_CPP_UNSUPPORTED); return 0;
    }
    if (!ceat(CK_LB)) return 0;
    if (cid_is("public") && cpeekn(1)->kind == CK_COLON) s_lex.ti += 2;
    else if (cid_is("private") || cid_is("protected")) { cfail(GV3_CPP_UNSUPPORTED); return 0; }
    while (cpeek()->kind != CK_RB && cpeek()->kind != CK_EOF) {
        if (cid_is("public") || cid_is("private") || cid_is("protected")) {
            if (!cid_is("public") || cpeekn(1)->kind != CK_COLON) {
                cfail(GV3_CPP_UNSUPPORTED); return 0;
            }
            s_lex.ti += 2;
            continue;
        }
        if (cid_is("virtual") || cid_is("template") || cid_is("friend") ||
            cid_is("static") || cid_is("using") || cid_is("typedef") ||
            cid_is("operator") || cid_is("struct") || cid_is("class") ||
            cid_is("enum") || cid_is("union")) {
            cfail(GV3_CPP_UNSUPPORTED); return 0;
        }
        if (cpeek()->kind == CK_ID && cpeek()->text[0] == '~') {
            cfail(GV3_CPP_UNSUPPORTED); return 0;
        }
        if (!cparse_field_or_ctor_or_method()) return 0;
    }
    if (!ceat(CK_RB)) return 0;
    caccept(CK_SEMI);
    if (cpeek()->kind != CK_EOF) { cfail(GV3_CPP_PARSE); return 0; }
    if (!s_unit.nfield || !s_unit.nmethod) { cfail(GV3_CPP_PARSE); return 0; }
    s_unit.kind = GV3_CPP_KIND_CLASS;
    return 1;
}

static int clower_functions(const char *src)
{
    u32 i = 0, n = 0, depth = 0;
    int in_ext = 0, braced = 0;
    cz(s_c, sizeof s_c);
    while (src[i] && cspace(src[i])) i++;
    while (src[i] == '/' && (src[i + 1] == '/' || src[i + 1] == '*')) {
        if (src[i + 1] == '/') {
            i += 2;
            while (src[i] && src[i] != '\n') i++;
        } else {
            i += 2;
            while (src[i] && !(src[i] == '*' && src[i + 1] == '/')) i++;
            if (src[i]) i += 2;
        }
        while (src[i] && cspace(src[i])) i++;
    }
    if (src[i] == 'e' && src[i + 1] == 'x' && src[i + 2] == 't' && src[i + 3] == 'e' &&
        src[i + 4] == 'r' && src[i + 5] == 'n' && !cid(src[i + 6])) {
        i += 6;
        while (src[i] && cspace(src[i])) i++;
        if (!(src[i] == '"' && src[i + 1] == 'C' && src[i + 2] == '"')) {
            return GV3_CPP_UNSUPPORTED;
        }
        i += 3;
        in_ext = 1;
        while (src[i] && cspace(src[i])) i++;
        if (src[i] == '{') { braced = 1; i++; }
    }
    while (src[i]) {
        char c = src[i];
        if (c == '/' && src[i + 1] == '/') {
            if (n + 1 >= GV3_CPP_SRC_MAX) return GV3_CPP_CAPACITY;
            s_c[n++] = '\n';
            i += 2;
            while (src[i] && src[i] != '\n') i++;
            continue;
        }
        if (c == '/' && src[i + 1] == '*') {
            i += 2;
            while (src[i] && !(src[i] == '*' && src[i + 1] == '/')) i++;
            if (!src[i]) return GV3_CPP_PARSE;
            i += 2;
            if (n + 1 >= GV3_CPP_SRC_MAX) return GV3_CPP_CAPACITY;
            s_c[n++] = ' ';
            continue;
        }
        if (braced) {
            if (c == '{') depth++;
            if (c == '}') {
                if (depth == 0) { i++; break; }
                depth--;
            }
        }
        if (n + 1 >= GV3_CPP_SRC_MAX) return GV3_CPP_CAPACITY;
        s_c[n++] = c;
        i++;
    }
    s_c[n] = 0;
    if (braced) {
        while (src[i] && cspace(src[i])) i++;
        while (src[i] == '/' && (src[i + 1] == '/' || src[i + 1] == '*')) {
            if (src[i + 1] == '/') {
                i += 2;
                while (src[i] && src[i] != '\n') i++;
            } else {
                i += 2;
                while (src[i] && !(src[i] == '*' && src[i + 1] == '/')) i++;
                if (src[i]) i += 2;
            }
            while (src[i] && cspace(src[i])) i++;
        }
        if (src[i]) return GV3_CPP_PARSE;
    }
    (void)in_ext;
    if (!s_c[0]) return GV3_CPP_PARSE;
    return GV3_CPP_OK;
}

static int cscan_fn_forbidden(void)
{
    u32 i;
    for (i = 0; i + 1 < s_lex.ntok; i++) {
        CTok *t = &s_lex.tok[i];
        if (t->kind == CK_COLONCOLON || t->kind == CK_ARROW || t->kind == CK_DOT ||
            t->kind == CK_PLUSPLUS || t->kind == CK_MINUSMINUS ||
            t->kind == CK_PLUSEQ || t->kind == CK_MINUSEQ || t->kind == CK_STR)
            return GV3_CPP_UNSUPPORTED;
        if (t->kind == CK_STAR) {
            /* multiplication only; pointer stars are rejected by xlate/type parse */
        }
        if (t->kind == CK_ID) {
            if (ceq(t->text, "class") || ceq(t->text, "template") ||
                ceq(t->text, "namespace") || ceq(t->text, "this") ||
                cunsup_id(t->text))
                return GV3_CPP_UNSUPPORTED;
        }
    }
    return GV3_CPP_OK;
}

static int ccollect_fns(void)
{
    u32 i = 0, depth = 0;
    s_unit.nfn = 0;
    while (s_lex.tok[i].kind != CK_EOF) {
        u32 ty = 0;
        if (s_lex.tok[i].kind == CK_ID &&
            (cty_word(s_lex.tok[i].text, &ty) || ceq(s_lex.tok[i].text, "long"))) {
            u32 j = i + 1;
            if (i > 0 && s_lex.tok[i - 1].kind == CK_ID && ceq(s_lex.tok[i - 1].text, "long") &&
                ceq(s_lex.tok[i].text, "long")) {
                i++;
                continue;
            }
            if (ceq(s_lex.tok[i].text, "long") && s_lex.tok[j].kind == CK_ID &&
                ceq(s_lex.tok[j].text, "long"))
                j++;
            if (depth == 0 && s_lex.tok[j].kind == CK_ID && s_lex.tok[j + 1].kind == CK_LP) {
                u32 nparam = 0, k = j + 2;
                if (s_unit.nfn >= GV3_CPP_FN_MAX) return GV3_CPP_CAPACITY;
                ccopy(s_unit.fname[s_unit.nfn], GV3_CPP_NAME, s_lex.tok[j].text);
                if (!(s_lex.tok[k].kind == CK_ID && ceq(s_lex.tok[k].text, "void") &&
                      s_lex.tok[k + 1].kind == CK_RP) &&
                    s_lex.tok[k].kind != CK_RP) {
                    for (;;) {
                        if (s_lex.tok[k].kind != CK_ID) return GV3_CPP_PARSE;
                        if (ceq(s_lex.tok[k].text, "long") && s_lex.tok[k + 1].kind == CK_ID &&
                            ceq(s_lex.tok[k + 1].text, "long"))
                            k++;
                        k++;
                        if (s_lex.tok[k].kind != CK_ID) return GV3_CPP_PARSE;
                        k++;
                        nparam++;
                        if (s_lex.tok[k].kind != CK_COMMA) break;
                        k++;
                    }
                }
                if (nparam > GV3_CPP_PARAM_MAX) return GV3_CPP_UNSUPPORTED;
                s_unit.nparam[s_unit.nfn] = nparam;
                s_unit.nfn++;
            }
        }
        if (s_lex.tok[i].kind == CK_LB) depth++;
        if (s_lex.tok[i].kind == CK_RB && depth) depth--;
        i++;
    }
    if (!s_unit.nfn) return GV3_CPP_PARSE;
    return GV3_CPP_OK;
}

static int cemit_spec_plain(const CMethod *m, const CStmt *st, u32 *n)
{
    const CExpr *te;
    if (st->kind == CS_RET) {
        te = &m->expr[st->e0];
        if (!cput(s_spec, sizeof s_spec, n, "return ")) return GV3_CPP_CAPACITY;
        if (te->kind == CE_NUM) {
            if (!cput_i64(s_spec, sizeof s_spec, n, te->num)) return GV3_CPP_CAPACITY;
        } else if (te->kind == CE_NAME) {
            if (!cput(s_spec, sizeof s_spec, n, te->name)) return GV3_CPP_CAPACITY;
        } else {
            const CExpr *a = &m->expr[te->a];
            const CExpr *b = &m->expr[te->b];
            if (te->kind == CE_ADD && !cput(s_spec, sizeof s_spec, n, "add ")) return GV3_CPP_CAPACITY;
            if (te->kind == CE_SUB && !cput(s_spec, sizeof s_spec, n, "sub ")) return GV3_CPP_CAPACITY;
            if (te->kind == CE_MUL && !cput(s_spec, sizeof s_spec, n, "mul ")) return GV3_CPP_CAPACITY;
            if (a->kind == CE_NUM) {
                if (!cput_i64(s_spec, sizeof s_spec, n, a->num)) return GV3_CPP_CAPACITY;
            } else if (!cput(s_spec, sizeof s_spec, n, a->name)) return GV3_CPP_CAPACITY;
            if (!cput(s_spec, sizeof s_spec, n, " ")) return GV3_CPP_CAPACITY;
            if (b->kind == CE_NUM) {
                if (!cput_i64(s_spec, sizeof s_spec, n, b->num)) return GV3_CPP_CAPACITY;
            } else if (!cput(s_spec, sizeof s_spec, n, b->name)) return GV3_CPP_CAPACITY;
        }
        return cput(s_spec, sizeof s_spec, n, " ") ? GV3_CPP_OK : GV3_CPP_CAPACITY;
    }
    if (st->kind == CS_SET || st->kind == CS_ADD || st->kind == CS_SUB || st->kind == CS_MUL) {
        te = &m->expr[st->e0];
        if (st->kind == CS_SET && !cput(s_spec, sizeof s_spec, n, "set ")) return GV3_CPP_CAPACITY;
        if (st->kind == CS_ADD && !cput(s_spec, sizeof s_spec, n, "add ")) return GV3_CPP_CAPACITY;
        if (st->kind == CS_SUB && !cput(s_spec, sizeof s_spec, n, "sub ")) return GV3_CPP_CAPACITY;
        if (st->kind == CS_MUL && !cput(s_spec, sizeof s_spec, n, "mul ")) return GV3_CPP_CAPACITY;
        if (!cput(s_spec, sizeof s_spec, n, st->field) || !cput(s_spec, sizeof s_spec, n, " "))
            return GV3_CPP_CAPACITY;
        if (te->kind == CE_NUM) {
            if (!cput_i64(s_spec, sizeof s_spec, n, te->num)) return GV3_CPP_CAPACITY;
        } else if (te->kind == CE_NAME) {
            if (!cput(s_spec, sizeof s_spec, n, te->name)) return GV3_CPP_CAPACITY;
        } else {
            const CExpr *a = &m->expr[te->a];
            const CExpr *b = &m->expr[te->b];
            if (te->kind == CE_ADD && !cput(s_spec, sizeof s_spec, n, "add ")) return GV3_CPP_CAPACITY;
            if (te->kind == CE_SUB && !cput(s_spec, sizeof s_spec, n, "sub ")) return GV3_CPP_CAPACITY;
            if (te->kind == CE_MUL && !cput(s_spec, sizeof s_spec, n, "mul ")) return GV3_CPP_CAPACITY;
            if (a->kind == CE_NUM) {
                if (!cput_i64(s_spec, sizeof s_spec, n, a->num)) return GV3_CPP_CAPACITY;
            } else if (!cput(s_spec, sizeof s_spec, n, a->name)) return GV3_CPP_CAPACITY;
            if (!cput(s_spec, sizeof s_spec, n, " ")) return GV3_CPP_CAPACITY;
            if (b->kind == CE_NUM) {
                if (!cput_i64(s_spec, sizeof s_spec, n, b->num)) return GV3_CPP_CAPACITY;
            } else if (!cput(s_spec, sizeof s_spec, n, b->name)) return GV3_CPP_CAPACITY;
        }
        return cput(s_spec, sizeof s_spec, n, " ") ? GV3_CPP_OK : GV3_CPP_CAPACITY;
    }
    if (st->kind == CS_INC) {
        if (!cput(s_spec, sizeof s_spec, n, "inc ") ||
            !cput(s_spec, sizeof s_spec, n, st->field) ||
            !cput(s_spec, sizeof s_spec, n, " "))
            return GV3_CPP_CAPACITY;
        return GV3_CPP_OK;
    }
    if (st->kind == CS_DEC) {
        if (!cput(s_spec, sizeof s_spec, n, "dec ") ||
            !cput(s_spec, sizeof s_spec, n, st->field) ||
            !cput(s_spec, sizeof s_spec, n, " "))
            return GV3_CPP_CAPACITY;
        return GV3_CPP_OK;
    }
    return GV3_CPP_UNSUPPORTED;
}

static int cbuild_spec(void)
{
    u32 n = 0, i, k, s;
    cz(s_spec, sizeof s_spec);
    if (!cput(s_spec, sizeof s_spec, &n, "cpp class ") ||
        !cput(s_spec, sizeof s_spec, &n, s_unit.cname) ||
        !cput(s_spec, sizeof s_spec, &n, " "))
        return GV3_CPP_CAPACITY;
    for (i = 0; i < s_unit.nfield; i++) {
        if (!cput(s_spec, sizeof s_spec, &n, "field ") ||
            !cput(s_spec, sizeof s_spec, &n, cty_spec(s_unit.field[i].ty)) ||
            !cput(s_spec, sizeof s_spec, &n, " ") ||
            !cput(s_spec, sizeof s_spec, &n, s_unit.field[i].name) ||
            !cput(s_spec, sizeof s_spec, &n, " init ") ||
            !cput_i64(s_spec, sizeof s_spec, &n, s_unit.field[i].init) ||
            !cput(s_spec, sizeof s_spec, &n, " "))
            return GV3_CPP_CAPACITY;
    }
    for (i = 0; i < s_unit.nmethod; i++) {
        const CMethod *m = &s_unit.method[i];
        if (!cput(s_spec, sizeof s_spec, &n, "method ") ||
            !cput(s_spec, sizeof s_spec, &n, m->name) ||
            !cput(s_spec, sizeof s_spec, &n, " "))
            return GV3_CPP_CAPACITY;
        for (k = 0; k < m->nparam; k++) {
            if (!cput(s_spec, sizeof s_spec, &n, "takes ") ||
                !cput(s_spec, sizeof s_spec, &n, cty_spec(m->ptype[k])) ||
                !cput(s_spec, sizeof s_spec, &n, " ") ||
                !cput(s_spec, sizeof s_spec, &n, m->pname[k]) ||
                !cput(s_spec, sizeof s_spec, &n, " "))
                return GV3_CPP_CAPACITY;
        }
        if (!cput(s_spec, sizeof s_spec, &n, "returns ") ||
            !cput(s_spec, sizeof s_spec, &n, cty_spec(m->ty)) ||
            !cput(s_spec, sizeof s_spec, &n, " do "))
            return GV3_CPP_CAPACITY;
        for (s = 0; s < m->nstmt; s++) {
            const CStmt *st = &m->stmt[s];
            const CExpr *e0, *e1;
            if (cstmt_nested(m, (int)s)) continue;
            if (st->kind == CS_IF) {
                u32 t;
                e0 = &m->expr[st->e0];
                e1 = &m->expr[st->e1];
                if (e0->kind != CE_NUM && e0->kind != CE_NAME) return GV3_CPP_UNSUPPORTED;
                if (e1->kind != CE_NUM && e1->kind != CE_NAME) return GV3_CPP_UNSUPPORTED;
                if (!cput(s_spec, sizeof s_spec, &n, "if ")) return GV3_CPP_CAPACITY;
                if (e0->kind == CE_NUM) {
                    if (!cput_i64(s_spec, sizeof s_spec, &n, e0->num)) return GV3_CPP_CAPACITY;
                } else if (!cput(s_spec, sizeof s_spec, &n, e0->name)) return GV3_CPP_CAPACITY;
                if (st->cmp == CCMP_EQ && !cput(s_spec, sizeof s_spec, &n, " == ")) return GV3_CPP_CAPACITY;
                if (st->cmp == CCMP_NE && !cput(s_spec, sizeof s_spec, &n, " != ")) return GV3_CPP_CAPACITY;
                if (st->cmp == CCMP_LT && !cput(s_spec, sizeof s_spec, &n, " < ")) return GV3_CPP_CAPACITY;
                if (st->cmp == CCMP_GT && !cput(s_spec, sizeof s_spec, &n, " > ")) return GV3_CPP_CAPACITY;
                if (st->cmp == CCMP_LE && !cput(s_spec, sizeof s_spec, &n, " <= ")) return GV3_CPP_CAPACITY;
                if (st->cmp == CCMP_GE && !cput(s_spec, sizeof s_spec, &n, " >= ")) return GV3_CPP_CAPACITY;
                if (e1->kind == CE_NUM) {
                    if (!cput_i64(s_spec, sizeof s_spec, &n, e1->num)) return GV3_CPP_CAPACITY;
                } else if (!cput(s_spec, sizeof s_spec, &n, e1->name)) return GV3_CPP_CAPACITY;
                if (!cput(s_spec, sizeof s_spec, &n, " ")) return GV3_CPP_CAPACITY;
                for (t = 0; t < st->then_n; t++) {
                    /* nested statements emitted below by expanding linearly after this block */
                }
                /* Emit then/else using a second pass marker: write then stmts inline. */
                for (t = 0; t < st->then_n; t++) {
                    const CStmt *ts = &m->stmt[st->then_s + (int)t];
                    const CExpr *te;
                    if (ts->kind == CS_IF) return GV3_CPP_UNSUPPORTED;
                    if (ts->kind == CS_RET) {
                        te = &m->expr[ts->e0];
                        if (!cput(s_spec, sizeof s_spec, &n, "return ")) return GV3_CPP_CAPACITY;
                        if (te->kind == CE_NUM) {
                            if (!cput_i64(s_spec, sizeof s_spec, &n, te->num)) return GV3_CPP_CAPACITY;
                        } else if (te->kind == CE_NAME) {
                            if (!cput(s_spec, sizeof s_spec, &n, te->name)) return GV3_CPP_CAPACITY;
                        } else {
                            const CExpr *a = &m->expr[te->a];
                            const CExpr *b = &m->expr[te->b];
                            if (te->kind == CE_ADD && !cput(s_spec, sizeof s_spec, &n, "add ")) return GV3_CPP_CAPACITY;
                            if (te->kind == CE_SUB && !cput(s_spec, sizeof s_spec, &n, "sub ")) return GV3_CPP_CAPACITY;
                            if (te->kind == CE_MUL && !cput(s_spec, sizeof s_spec, &n, "mul ")) return GV3_CPP_CAPACITY;
                            if (a->kind == CE_NUM) {
                                if (!cput_i64(s_spec, sizeof s_spec, &n, a->num)) return GV3_CPP_CAPACITY;
                            } else if (!cput(s_spec, sizeof s_spec, &n, a->name)) return GV3_CPP_CAPACITY;
                            if (!cput(s_spec, sizeof s_spec, &n, " ")) return GV3_CPP_CAPACITY;
                            if (b->kind == CE_NUM) {
                                if (!cput_i64(s_spec, sizeof s_spec, &n, b->num)) return GV3_CPP_CAPACITY;
                            } else if (!cput(s_spec, sizeof s_spec, &n, b->name)) return GV3_CPP_CAPACITY;
                        }
                        if (!cput(s_spec, sizeof s_spec, &n, " ")) return GV3_CPP_CAPACITY;
                    } else if (ts->kind == CS_SET || ts->kind == CS_ADD || ts->kind == CS_SUB || ts->kind == CS_MUL) {
                        te = &m->expr[ts->e0];
                        if (ts->kind == CS_SET && !cput(s_spec, sizeof s_spec, &n, "set ")) return GV3_CPP_CAPACITY;
                        if (ts->kind == CS_ADD && !cput(s_spec, sizeof s_spec, &n, "add ")) return GV3_CPP_CAPACITY;
                        if (ts->kind == CS_SUB && !cput(s_spec, sizeof s_spec, &n, "sub ")) return GV3_CPP_CAPACITY;
                        if (ts->kind == CS_MUL && !cput(s_spec, sizeof s_spec, &n, "mul ")) return GV3_CPP_CAPACITY;
                        if (!cput(s_spec, sizeof s_spec, &n, ts->field) ||
                            !cput(s_spec, sizeof s_spec, &n, " "))
                            return GV3_CPP_CAPACITY;
                        if (te->kind == CE_NUM) {
                            if (!cput_i64(s_spec, sizeof s_spec, &n, te->num)) return GV3_CPP_CAPACITY;
                        } else if (te->kind == CE_NAME) {
                            if (!cput(s_spec, sizeof s_spec, &n, te->name)) return GV3_CPP_CAPACITY;
                        } else {
                            const CExpr *a = &m->expr[te->a];
                            const CExpr *b = &m->expr[te->b];
                            if (te->kind == CE_ADD && !cput(s_spec, sizeof s_spec, &n, "add ")) return GV3_CPP_CAPACITY;
                            if (te->kind == CE_SUB && !cput(s_spec, sizeof s_spec, &n, "sub ")) return GV3_CPP_CAPACITY;
                            if (te->kind == CE_MUL && !cput(s_spec, sizeof s_spec, &n, "mul ")) return GV3_CPP_CAPACITY;
                            if (a->kind == CE_NUM) {
                                if (!cput_i64(s_spec, sizeof s_spec, &n, a->num)) return GV3_CPP_CAPACITY;
                            } else if (!cput(s_spec, sizeof s_spec, &n, a->name)) return GV3_CPP_CAPACITY;
                            if (!cput(s_spec, sizeof s_spec, &n, " ")) return GV3_CPP_CAPACITY;
                            if (b->kind == CE_NUM) {
                                if (!cput_i64(s_spec, sizeof s_spec, &n, b->num)) return GV3_CPP_CAPACITY;
                            } else if (!cput(s_spec, sizeof s_spec, &n, b->name)) return GV3_CPP_CAPACITY;
                        }
                        if (!cput(s_spec, sizeof s_spec, &n, " ")) return GV3_CPP_CAPACITY;
                    } else if (ts->kind == CS_INC) {
                        if (!cput(s_spec, sizeof s_spec, &n, "inc ") ||
                            !cput(s_spec, sizeof s_spec, &n, ts->field) ||
                            !cput(s_spec, sizeof s_spec, &n, " "))
                            return GV3_CPP_CAPACITY;
                    } else if (ts->kind == CS_DEC) {
                        if (!cput(s_spec, sizeof s_spec, &n, "dec ") ||
                            !cput(s_spec, sizeof s_spec, &n, ts->field) ||
                            !cput(s_spec, sizeof s_spec, &n, " "))
                            return GV3_CPP_CAPACITY;
                    } else return GV3_CPP_UNSUPPORTED;
                }
                if (st->else_s >= 0) {
                    if (!cput(s_spec, sizeof s_spec, &n, "else ")) return GV3_CPP_CAPACITY;
                    for (t = 0; t < st->else_n; t++) {
                        const CStmt *ts = &m->stmt[st->else_s + (int)t];
                        const CExpr *te;
                        if (ts->kind == CS_IF) return GV3_CPP_UNSUPPORTED;
                        if (ts->kind == CS_RET) {
                            te = &m->expr[ts->e0];
                            if (!cput(s_spec, sizeof s_spec, &n, "return ")) return GV3_CPP_CAPACITY;
                            if (te->kind == CE_NUM) {
                                if (!cput_i64(s_spec, sizeof s_spec, &n, te->num)) return GV3_CPP_CAPACITY;
                            } else if (te->kind == CE_NAME) {
                                if (!cput(s_spec, sizeof s_spec, &n, te->name)) return GV3_CPP_CAPACITY;
                            } else {
                                const CExpr *a = &m->expr[te->a];
                                const CExpr *b = &m->expr[te->b];
                                if (te->kind == CE_ADD && !cput(s_spec, sizeof s_spec, &n, "add ")) return GV3_CPP_CAPACITY;
                                if (te->kind == CE_SUB && !cput(s_spec, sizeof s_spec, &n, "sub ")) return GV3_CPP_CAPACITY;
                                if (te->kind == CE_MUL && !cput(s_spec, sizeof s_spec, &n, "mul ")) return GV3_CPP_CAPACITY;
                                if (a->kind == CE_NUM) {
                                    if (!cput_i64(s_spec, sizeof s_spec, &n, a->num)) return GV3_CPP_CAPACITY;
                                } else if (!cput(s_spec, sizeof s_spec, &n, a->name)) return GV3_CPP_CAPACITY;
                                if (!cput(s_spec, sizeof s_spec, &n, " ")) return GV3_CPP_CAPACITY;
                                if (b->kind == CE_NUM) {
                                    if (!cput_i64(s_spec, sizeof s_spec, &n, b->num)) return GV3_CPP_CAPACITY;
                                } else if (!cput(s_spec, sizeof s_spec, &n, b->name)) return GV3_CPP_CAPACITY;
                            }
                            if (!cput(s_spec, sizeof s_spec, &n, " ")) return GV3_CPP_CAPACITY;
                        } else if (ts->kind == CS_SET || ts->kind == CS_ADD || ts->kind == CS_SUB || ts->kind == CS_MUL) {
                            te = &m->expr[ts->e0];
                            if (ts->kind == CS_SET && !cput(s_spec, sizeof s_spec, &n, "set ")) return GV3_CPP_CAPACITY;
                            if (ts->kind == CS_ADD && !cput(s_spec, sizeof s_spec, &n, "add ")) return GV3_CPP_CAPACITY;
                            if (ts->kind == CS_SUB && !cput(s_spec, sizeof s_spec, &n, "sub ")) return GV3_CPP_CAPACITY;
                            if (ts->kind == CS_MUL && !cput(s_spec, sizeof s_spec, &n, "mul ")) return GV3_CPP_CAPACITY;
                            if (!cput(s_spec, sizeof s_spec, &n, ts->field) ||
                                !cput(s_spec, sizeof s_spec, &n, " "))
                                return GV3_CPP_CAPACITY;
                            if (te->kind == CE_NUM) {
                                if (!cput_i64(s_spec, sizeof s_spec, &n, te->num)) return GV3_CPP_CAPACITY;
                            } else if (te->kind == CE_NAME) {
                                if (!cput(s_spec, sizeof s_spec, &n, te->name)) return GV3_CPP_CAPACITY;
                            } else {
                                const CExpr *a = &m->expr[te->a];
                                const CExpr *b = &m->expr[te->b];
                                if (te->kind == CE_ADD && !cput(s_spec, sizeof s_spec, &n, "add ")) return GV3_CPP_CAPACITY;
                                if (te->kind == CE_SUB && !cput(s_spec, sizeof s_spec, &n, "sub ")) return GV3_CPP_CAPACITY;
                                if (te->kind == CE_MUL && !cput(s_spec, sizeof s_spec, &n, "mul ")) return GV3_CPP_CAPACITY;
                                if (a->kind == CE_NUM) {
                                    if (!cput_i64(s_spec, sizeof s_spec, &n, a->num)) return GV3_CPP_CAPACITY;
                                } else if (!cput(s_spec, sizeof s_spec, &n, a->name)) return GV3_CPP_CAPACITY;
                                if (!cput(s_spec, sizeof s_spec, &n, " ")) return GV3_CPP_CAPACITY;
                                if (b->kind == CE_NUM) {
                                    if (!cput_i64(s_spec, sizeof s_spec, &n, b->num)) return GV3_CPP_CAPACITY;
                                } else if (!cput(s_spec, sizeof s_spec, &n, b->name)) return GV3_CPP_CAPACITY;
                            }
                            if (!cput(s_spec, sizeof s_spec, &n, " ")) return GV3_CPP_CAPACITY;
                        } else if (ts->kind == CS_INC) {
                            if (!cput(s_spec, sizeof s_spec, &n, "inc ") ||
                                !cput(s_spec, sizeof s_spec, &n, ts->field) ||
                                !cput(s_spec, sizeof s_spec, &n, " "))
                                return GV3_CPP_CAPACITY;
                        } else if (ts->kind == CS_DEC) {
                            if (!cput(s_spec, sizeof s_spec, &n, "dec ") ||
                                !cput(s_spec, sizeof s_spec, &n, ts->field) ||
                                !cput(s_spec, sizeof s_spec, &n, " "))
                                return GV3_CPP_CAPACITY;
                        } else return GV3_CPP_UNSUPPORTED;
                    }
                } else {
                    u32 u, later = 0;
                    int then_ret = 0;
                    if (st->then_n) {
                        int last = st->then_s + (int)st->then_n - 1;
                        then_ret = last >= 0 && (u32)last < m->nstmt && m->stmt[last].kind == CS_RET;
                    }
                    for (u = s + 1; u < m->nstmt; u++) {
                        if (cstmt_nested(m, (int)u)) continue;
                        later++;
                        if (m->stmt[u].kind == CS_IF) return GV3_CPP_UNSUPPORTED;
                    }
                    if (later) {
                        int prc;
                        if (!then_ret) return GV3_CPP_UNSUPPORTED;
                        if (!cput(s_spec, sizeof s_spec, &n, "else ")) return GV3_CPP_CAPACITY;
                        for (u = s + 1; u < m->nstmt; u++) {
                            if (cstmt_nested(m, (int)u)) continue;
                            prc = cemit_spec_plain(m, &m->stmt[u], &n);
                            if (prc != GV3_CPP_OK) return prc;
                        }
                        break;
                    }
                }
                continue;
            }
            if (st->kind == CS_RET) {
                const CExpr *te = &m->expr[st->e0];
                if (!cput(s_spec, sizeof s_spec, &n, "return ")) return GV3_CPP_CAPACITY;
                if (te->kind == CE_NUM) {
                    if (!cput_i64(s_spec, sizeof s_spec, &n, te->num)) return GV3_CPP_CAPACITY;
                } else if (te->kind == CE_NAME) {
                    if (!cput(s_spec, sizeof s_spec, &n, te->name)) return GV3_CPP_CAPACITY;
                } else {
                    const CExpr *a = &m->expr[te->a];
                    const CExpr *b = &m->expr[te->b];
                    if (te->kind == CE_ADD && !cput(s_spec, sizeof s_spec, &n, "add ")) return GV3_CPP_CAPACITY;
                    if (te->kind == CE_SUB && !cput(s_spec, sizeof s_spec, &n, "sub ")) return GV3_CPP_CAPACITY;
                    if (te->kind == CE_MUL && !cput(s_spec, sizeof s_spec, &n, "mul ")) return GV3_CPP_CAPACITY;
                    if (a->kind == CE_NUM) {
                        if (!cput_i64(s_spec, sizeof s_spec, &n, a->num)) return GV3_CPP_CAPACITY;
                    } else if (!cput(s_spec, sizeof s_spec, &n, a->name)) return GV3_CPP_CAPACITY;
                    if (!cput(s_spec, sizeof s_spec, &n, " ")) return GV3_CPP_CAPACITY;
                    if (b->kind == CE_NUM) {
                        if (!cput_i64(s_spec, sizeof s_spec, &n, b->num)) return GV3_CPP_CAPACITY;
                    } else if (!cput(s_spec, sizeof s_spec, &n, b->name)) return GV3_CPP_CAPACITY;
                }
                if (!cput(s_spec, sizeof s_spec, &n, " ")) return GV3_CPP_CAPACITY;
            } else if (st->kind == CS_SET || st->kind == CS_ADD || st->kind == CS_SUB || st->kind == CS_MUL) {
                const CExpr *te = &m->expr[st->e0];
                if (st->kind == CS_SET && !cput(s_spec, sizeof s_spec, &n, "set ")) return GV3_CPP_CAPACITY;
                if (st->kind == CS_ADD && !cput(s_spec, sizeof s_spec, &n, "add ")) return GV3_CPP_CAPACITY;
                if (st->kind == CS_SUB && !cput(s_spec, sizeof s_spec, &n, "sub ")) return GV3_CPP_CAPACITY;
                if (st->kind == CS_MUL && !cput(s_spec, sizeof s_spec, &n, "mul ")) return GV3_CPP_CAPACITY;
                if (!cput(s_spec, sizeof s_spec, &n, st->field) ||
                    !cput(s_spec, sizeof s_spec, &n, " "))
                    return GV3_CPP_CAPACITY;
                if (te->kind == CE_NUM) {
                    if (!cput_i64(s_spec, sizeof s_spec, &n, te->num)) return GV3_CPP_CAPACITY;
                } else if (te->kind == CE_NAME) {
                    if (!cput(s_spec, sizeof s_spec, &n, te->name)) return GV3_CPP_CAPACITY;
                } else {
                    const CExpr *a = &m->expr[te->a];
                    const CExpr *b = &m->expr[te->b];
                    if (te->kind == CE_ADD && !cput(s_spec, sizeof s_spec, &n, "add ")) return GV3_CPP_CAPACITY;
                    if (te->kind == CE_SUB && !cput(s_spec, sizeof s_spec, &n, "sub ")) return GV3_CPP_CAPACITY;
                    if (te->kind == CE_MUL && !cput(s_spec, sizeof s_spec, &n, "mul ")) return GV3_CPP_CAPACITY;
                    if (a->kind == CE_NUM) {
                        if (!cput_i64(s_spec, sizeof s_spec, &n, a->num)) return GV3_CPP_CAPACITY;
                    } else if (!cput(s_spec, sizeof s_spec, &n, a->name)) return GV3_CPP_CAPACITY;
                    if (!cput(s_spec, sizeof s_spec, &n, " ")) return GV3_CPP_CAPACITY;
                    if (b->kind == CE_NUM) {
                        if (!cput_i64(s_spec, sizeof s_spec, &n, b->num)) return GV3_CPP_CAPACITY;
                    } else if (!cput(s_spec, sizeof s_spec, &n, b->name)) return GV3_CPP_CAPACITY;
                }
                if (!cput(s_spec, sizeof s_spec, &n, " ")) return GV3_CPP_CAPACITY;
            } else if (st->kind == CS_INC) {
                if (!cput(s_spec, sizeof s_spec, &n, "inc ") ||
                    !cput(s_spec, sizeof s_spec, &n, st->field) ||
                    !cput(s_spec, sizeof s_spec, &n, " "))
                    return GV3_CPP_CAPACITY;
            } else if (st->kind == CS_DEC) {
                if (!cput(s_spec, sizeof s_spec, &n, "dec ") ||
                    !cput(s_spec, sizeof s_spec, &n, st->field) ||
                    !cput(s_spec, sizeof s_spec, &n, " "))
                    return GV3_CPP_CAPACITY;
            } else return GV3_CPP_UNSUPPORTED;
        }
    }
    return GV3_CPP_OK;
}

static int cparse_unit(const char *src)
{
    u32 i;
    int has_class = 0;
    cz(&s_unit, sizeof s_unit);
    if (!src) return GV3_CPP_ARGS;
    if (!clex(src)) return s_lex.err ? s_lex.err : GV3_CPP_PARSE;
    for (i = 0; i + 1 < s_lex.ntok; i++) {
        if (s_lex.tok[i].kind == CK_ID && ceq(s_lex.tok[i].text, "class")) has_class = 1;
        if (s_lex.tok[i].kind == CK_ID &&
            (ceq(s_lex.tok[i].text, "template") || ceq(s_lex.tok[i].text, "namespace") ||
             ceq(s_lex.tok[i].text, "float") || ceq(s_lex.tok[i].text, "double")))
            return GV3_CPP_UNSUPPORTED;
    }
    if (has_class) {
        s_lex.ti = 0;
        if (!cparse_class()) return s_lex.err ? s_lex.err : GV3_CPP_PARSE;
        return cbuild_spec();
    }
    {
        int rc = clower_functions(src);
        if (rc != GV3_CPP_OK) return rc;
        if (!clex(s_c)) return s_lex.err ? s_lex.err : GV3_CPP_PARSE;
        rc = cscan_fn_forbidden();
        if (rc != GV3_CPP_OK) return rc;
        rc = ccollect_fns();
        if (rc != GV3_CPP_OK) return rc;
        rc = cmap_xl(gv3_xlate_lang(s_c, GV3_XL_C, s_xl, sizeof s_xl));
        if (rc != GV3_CPP_OK) return rc;
        {
            int arc = gv3_ast_parse(s_c, &s_graph);
            if (arc != SEM_OK) return cmap_sem(arc);
        }
        s_unit.kind = GV3_CPP_KIND_FN;
        return GV3_CPP_OK;
    }
}

static i64 ceval_expr(const CMethod *m, int id, const i64 *field, const i64 *args)
{
    const CExpr *e;
    if (id < 0 || (u32)id >= m->nexpr) return 0;
    e = &m->expr[id];
    if (e->kind == CE_NUM) return e->num;
    if (e->kind == CE_NAME) {
        int fi = cfield_index(e->name);
        int pi;
        if (fi >= 0) return field[fi];
        pi = cparam_index(m, e->name);
        if (pi >= 0) return args[pi];
        return 0;
    }
    if (e->kind == CE_ADD) return ceval_expr(m, e->a, field, args) + ceval_expr(m, e->b, field, args);
    if (e->kind == CE_SUB) return ceval_expr(m, e->a, field, args) - ceval_expr(m, e->b, field, args);
    if (e->kind == CE_MUL) return ceval_expr(m, e->a, field, args) * ceval_expr(m, e->b, field, args);
    return 0;
}

static int ccmp_eval(u32 cmp, i64 a, i64 b)
{
    if (cmp == CCMP_EQ) return a == b;
    if (cmp == CCMP_NE) return a != b;
    if (cmp == CCMP_LT) return a < b;
    if (cmp == CCMP_GT) return a > b;
    if (cmp == CCMP_LE) return a <= b;
    if (cmp == CCMP_GE) return a >= b;
    return 0;
}

int gv3_lang_cpp_kind(const char *src, u32 *kind)
{
    int rc;
    if (!kind) return GV3_CPP_ARGS;
    *kind = GV3_CPP_KIND_NONE;
    rc = cparse_unit(src);
    if (rc != GV3_CPP_OK) return rc;
    *kind = s_unit.kind;
    return GV3_CPP_OK;
}

int gv3_lang_cpp_parse(const char *src)
{
    return cparse_unit(src);
}

int gv3_lang_cpp_emit(const char *src, char *out, u32 cap)
{
    int rc;
    if (!out) return GV3_CPP_ARGS;
    if (cap) out[0] = 0;
    rc = cparse_unit(src);
    if (rc != GV3_CPP_OK) return rc;
    if (s_unit.kind == GV3_CPP_KIND_CLASS) {
        rc = gv3_synth_oo(s_spec, out, cap);
        if (rc != SEM_OK) {
            if (cap) out[0] = 0;
            return cmap_sem(rc);
        }
        return GV3_CPP_OK;
    }
    rc = cmap_xl(gv3_xlate_lang(s_c, GV3_XL_CPP, out, cap));
    if (rc != GV3_CPP_OK && cap) out[0] = 0;
    return rc;
}

int gv3_lang_cpp_emit_prog(const SynProg *p, char *out, u32 cap)
{
    int rc;
    if (!out) return GV3_CPP_ARGS;
    if (cap) out[0] = 0;
    rc = gv3_emit_lang(p, GV3_ELANG_CPP, out, cap);
    return cmap_sem(rc);
}

int gv3_lang_cpp_emit_prog_many(const SynProg *fns, u32 nfn, char *out, u32 cap)
{
    int rc;
    if (!out) return GV3_CPP_ARGS;
    if (cap) out[0] = 0;
    rc = gv3_emit_lang_many(fns, nfn, GV3_ELANG_CPP, out, cap);
    return cmap_sem(rc);
}

int gv3_lang_cpp_nfn(const char *src, u32 *nfn)
{
    int rc;
    if (!nfn) return GV3_CPP_ARGS;
    *nfn = 0;
    rc = cparse_unit(src);
    if (rc != GV3_CPP_OK) return rc;
    if (s_unit.kind != GV3_CPP_KIND_FN) return GV3_CPP_UNSUPPORTED;
    *nfn = s_unit.nfn;
    return GV3_CPP_OK;
}

int gv3_lang_cpp_fname(const char *src, u32 index, char *name, u32 cap)
{
    int rc;
    if (!name || !cap) return GV3_CPP_ARGS;
    name[0] = 0;
    rc = cparse_unit(src);
    if (rc != GV3_CPP_OK) return rc;
    if (s_unit.kind != GV3_CPP_KIND_FN || index >= s_unit.nfn) return GV3_CPP_ARGS;
    ccopy(name, cap, s_unit.fname[index]);
    return GV3_CPP_OK;
}

int gv3_lang_cpp_nparam(const char *src, u32 index, u32 *nparam)
{
    int rc;
    if (!nparam) return GV3_CPP_ARGS;
    *nparam = 0;
    rc = cparse_unit(src);
    if (rc != GV3_CPP_OK) return rc;
    if (s_unit.kind != GV3_CPP_KIND_FN || index >= s_unit.nfn) return GV3_CPP_ARGS;
    *nparam = s_unit.nparam[index];
    return GV3_CPP_OK;
}

int gv3_lang_cpp_eval(const char *src, const i64 *args, u32 nargs, i64 *out)
{
    int rc;
    if (!out) return GV3_CPP_ARGS;
    *out = 0;
    rc = cparse_unit(src);
    if (rc != GV3_CPP_OK) return rc;
    if (s_unit.kind != GV3_CPP_KIND_FN || s_unit.nfn != 1) return GV3_CPP_UNSUPPORTED;
    return cmap_xl(gv3_xlate_eval(s_c, args, nargs, out));
}

int gv3_lang_cpp_eval_ast(const char *src, const i64 *args, u32 nargs, i64 *out)
{
    int rc;
    if (!out) return GV3_CPP_ARGS;
    *out = 0;
    rc = cparse_unit(src);
    if (rc != GV3_CPP_OK) return rc;
    if (s_unit.kind != GV3_CPP_KIND_FN || s_unit.nfn != 1) return GV3_CPP_UNSUPPORTED;
    rc = gv3_ast_parse(s_c, &s_graph);
    if (rc != SEM_OK) return cmap_sem(rc);
    rc = gv3_program_eval_n(&s_graph, args, nargs, out);
    return cmap_sem(rc);
}

int gv3_lang_cpp_class_name(const char *src, char *name, u32 cap)
{
    int rc;
    if (!name || !cap) return GV3_CPP_ARGS;
    name[0] = 0;
    rc = cparse_unit(src);
    if (rc != GV3_CPP_OK) return rc;
    if (s_unit.kind != GV3_CPP_KIND_CLASS) return GV3_CPP_UNSUPPORTED;
    ccopy(name, cap, s_unit.cname);
    return GV3_CPP_OK;
}

int gv3_lang_cpp_class_nfield(const char *src, u32 *nfield)
{
    int rc;
    if (!nfield) return GV3_CPP_ARGS;
    *nfield = 0;
    rc = cparse_unit(src);
    if (rc != GV3_CPP_OK) return rc;
    if (s_unit.kind != GV3_CPP_KIND_CLASS) return GV3_CPP_UNSUPPORTED;
    *nfield = s_unit.nfield;
    return GV3_CPP_OK;
}

int gv3_lang_cpp_class_field(const char *src, u32 index, char *name, u32 cap, i64 *init)
{
    int rc;
    if (!name || !cap || !init) return GV3_CPP_ARGS;
    name[0] = 0;
    *init = 0;
    rc = cparse_unit(src);
    if (rc != GV3_CPP_OK) return rc;
    if (s_unit.kind != GV3_CPP_KIND_CLASS || index >= s_unit.nfield) return GV3_CPP_ARGS;
    ccopy(name, cap, s_unit.field[index].name);
    *init = s_unit.field[index].init;
    return GV3_CPP_OK;
}

int gv3_lang_cpp_class_nmethod(const char *src, u32 *nmethod)
{
    int rc;
    if (!nmethod) return GV3_CPP_ARGS;
    *nmethod = 0;
    rc = cparse_unit(src);
    if (rc != GV3_CPP_OK) return rc;
    if (s_unit.kind != GV3_CPP_KIND_CLASS) return GV3_CPP_UNSUPPORTED;
    *nmethod = s_unit.nmethod;
    return GV3_CPP_OK;
}

int gv3_lang_cpp_class_method(const char *src, u32 index, char *name, u32 cap, u32 *nparam)
{
    int rc;
    if (!name || !cap || !nparam) return GV3_CPP_ARGS;
    name[0] = 0;
    *nparam = 0;
    rc = cparse_unit(src);
    if (rc != GV3_CPP_OK) return rc;
    if (s_unit.kind != GV3_CPP_KIND_CLASS || index >= s_unit.nmethod) return GV3_CPP_ARGS;
    ccopy(name, cap, s_unit.method[index].name);
    *nparam = s_unit.method[index].nparam;
    return GV3_CPP_OK;
}

int gv3_lang_cpp_eval_method(const char *src, const char *method,
                             const i64 *fields, u32 nfield,
                             const i64 *args, u32 nargs,
                             i64 *out, i64 *fields_out)
{
    int rc, mi;
    i64 local[GV3_CPP_FIELD_MAX];
    CMethod *m;
    u32 i, pc;
    int did = 0;
    i64 ret = 0;
    if (!out || !method) return GV3_CPP_ARGS;
    *out = 0;
    rc = cparse_unit(src);
    if (rc != GV3_CPP_OK) return rc;
    if (s_unit.kind != GV3_CPP_KIND_CLASS) return GV3_CPP_UNSUPPORTED;
    if (nfield != s_unit.nfield) return GV3_CPP_ARGS;
    mi = cmethod_index(method);
    if (mi < 0) return GV3_CPP_ARGS;
    m = &s_unit.method[mi];
    if (nargs != m->nparam) return GV3_CPP_ARGS;
    if (nargs && !args) return GV3_CPP_ARGS;
    for (i = 0; i < s_unit.nfield; i++)
        local[i] = fields ? fields[i] : s_unit.field[i].init;
    pc = 0;
    while (pc < m->nstmt) {
        CStmt *st = &m->stmt[pc];
        if (cstmt_nested(m, (int)pc)) { pc++; continue; }
        if (st->kind == CS_IF) {
            i64 a = ceval_expr(m, st->e0, local, args);
            i64 b = ceval_expr(m, st->e1, local, args);
            u32 k, nrun, start;
            if (ccmp_eval(st->cmp, a, b)) { start = (u32)st->then_s; nrun = st->then_n; }
            else if (st->else_s >= 0) { start = (u32)st->else_s; nrun = st->else_n; }
            else { pc++; continue; }
            for (k = 0; k < nrun; k++) {
                CStmt *ts = &m->stmt[start + k];
                int fi;
                if (ts->kind == CS_RET) {
                    ret = ceval_expr(m, ts->e0, local, args);
                    did = 1;
                    break;
                }
                fi = cfield_index(ts->field);
                if (ts->kind == CS_SET && fi >= 0) local[fi] = ceval_expr(m, ts->e0, local, args);
                else if (ts->kind == CS_ADD && fi >= 0) local[fi] = local[fi] + ceval_expr(m, ts->e0, local, args);
                else if (ts->kind == CS_SUB && fi >= 0) local[fi] = local[fi] - ceval_expr(m, ts->e0, local, args);
                else if (ts->kind == CS_MUL && fi >= 0) local[fi] = local[fi] * ceval_expr(m, ts->e0, local, args);
                else if (ts->kind == CS_INC && fi >= 0) local[fi] = local[fi] + 1;
                else if (ts->kind == CS_DEC && fi >= 0) local[fi] = local[fi] - 1;
            }
            if (did) break;
            pc++;
            continue;
        }
        if (st->kind == CS_RET) {
            ret = ceval_expr(m, st->e0, local, args);
            did = 1;
            break;
        }
        {
            int fi = cfield_index(st->field);
            if (st->kind == CS_SET && fi >= 0) local[fi] = ceval_expr(m, st->e0, local, args);
            else if (st->kind == CS_ADD && fi >= 0) local[fi] = local[fi] + ceval_expr(m, st->e0, local, args);
            else if (st->kind == CS_SUB && fi >= 0) local[fi] = local[fi] - ceval_expr(m, st->e0, local, args);
            else if (st->kind == CS_MUL && fi >= 0) local[fi] = local[fi] * ceval_expr(m, st->e0, local, args);
            else if (st->kind == CS_INC && fi >= 0) local[fi] = local[fi] + 1;
            else if (st->kind == CS_DEC && fi >= 0) local[fi] = local[fi] - 1;
        }
        pc++;
    }
    if (!did) return GV3_CPP_VERIFY;
    *out = ret;
    if (fields_out) {
        for (i = 0; i < s_unit.nfield; i++) fields_out[i] = local[i];
    }
    return GV3_CPP_OK;
}
