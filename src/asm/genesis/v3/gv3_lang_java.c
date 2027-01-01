/* Bounded Java frontend and emitter. Kernel32 only, no CRT. */
#include "gv3_lang_java.h"

#ifdef GV3_RT_HAS_MEM
void *memcpy(void *d, const void *s, unsigned long long n);
void *memset(void *d, int c, unsigned long long n);
#else
#pragma function(memset, memcpy)

void *memset(void *dst, int val, unsigned __int64 n)
{
    unsigned char *p = (unsigned char *)dst;
    while (n--)
        *p++ = (unsigned char)val;
    return dst;
}

void *memcpy(void *dst, const void *src, unsigned __int64 n)
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (n--)
        *d++ = *s++;
    return dst;
}
#endif

enum {
    JK_EOF = 0, JK_ID, JK_NUM,
    JK_LP, JK_RP, JK_LB, JK_RB, JK_LSB, JK_RSB,
    JK_COMMA, JK_SEMI, JK_ASSIGN, JK_DOT,
    JK_PLUS, JK_MINUS, JK_STAR, JK_SLASH, JK_PCT, JK_BANG,
    JK_EQ, JK_NE, JK_LT, JK_LE, JK_GT, JK_GE, JK_AND, JK_OR,
    JK_INT, JK_LONG, JK_RETURN, JK_IF, JK_ELSE, JK_WHILE,
    JK_PUBLIC, JK_STATIC, JK_CLASS, JK_PRIVATE, JK_PROTECTED,
    JK_BAD
};

enum {
    JN_NUM = 1, JN_VAR, JN_BIN, JN_UN, JN_CMP, JN_LOGIC,
    JN_RET, JN_DECL, JN_ASSIGN, JN_IF, JN_WHILE, JN_SEQ,
    JN_IDX, JN_LEN, JN_ASTORE
};

enum {
    JO_ADD = 1, JO_SUB, JO_MUL, JO_DIV, JO_MOD,
    JO_EQ, JO_NE, JO_LT, JO_LE, JO_GT, JO_GE,
    JO_AND, JO_OR, JO_NOT, JO_NEG
};

enum { JTOK_MAX = 2048, JNODE_MAX = 160, JDEPTH = 32, JLOG_MAX = 65536, JDRV_MAX = 8192 };

typedef struct { u32 kind; i64 num; char text[GV3_LJ_NAME]; } JTok;
typedef struct {
    u32 kind, op;
    i64 num;
    int a, b, c;
    char name[GV3_LJ_NAME];
} JNode;
typedef struct {
    char fname[GV3_LJ_NAME];
    u32 bits, nparam, nlocal, count, has_arr, arr_ix;
    u32 pbits[GV3_LJ_PARAM_MAX];
    u32 parr[GV3_LJ_PARAM_MAX];
    char pname[GV3_LJ_PARAM_MAX][GV3_LJ_NAME];
    char lname[GV3_LJ_LOCAL_MAX][GV3_LJ_NAME];
    JNode node[JNODE_MAX];
    int body;
} JFn;
typedef struct {
    char cname[GV3_LJ_NAME];
    JFn fn[GV3_LJ_FN_MAX];
    u32 nfn;
} JMod;
typedef struct {
    char *out;
    u32 cap, n;
} JEmit;

typedef struct {
    i64 slot[GV3_LJ_PARAM_MAX + GV3_LJ_LOCAL_MAX];
    i64 arr[GV3_LJ_ARR_MAX];
    u32 nslot, arrn;
    int arr_param;
} JMem;

static JTok s_tok[JTOK_MAX];
static u32 s_ntok, s_ti;
static int s_err;
static JMod s_mod;
static char s_log[JLOG_MAX];
static char s_javac[GV3_LJ_PATH];
static char s_java[GV3_LJ_PATH];
static wchar_t s_cmd[4096];
static char s_drv[JDRV_MAX];
static char s_obs_a[1024];
static char s_obs_b[1024];

static void jz(void *d, u32 n) { u8 *p = (u8 *)d; while (n--) *p++ = 0; }
static u32 jlen(const char *s) { u32 n = 0; if (!s) return 0; while (s[n]) n++; return n; }
static void jcopy(char *d, u32 cap, const char *s)
{
    u32 i = 0;
    if (!d || !cap) return;
    if (s) while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}
static int jeq(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}
static char jlow(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
static int jieq(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && jlow(*a) == jlow(*b)) { a++; b++; }
    return *a == 0 && *b == 0;
}
static int jid0(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
static int jid(char c) { return jid0(c) || (c >= '0' && c <= '9'); }
static int jdigit(char c) { return c >= '0' && c <= '9'; }
static int jspace(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v'; }
static int jidok(const char *s)
{
    u32 i;
    if (!s || !s[0] || !jid0(s[0])) return 0;
    for (i = 1; s[i]; i++) {
        if (i + 1 >= GV3_LJ_NAME) return 0;
        if (!jid(s[i])) return 0;
    }
    return i < GV3_LJ_NAME;
}
static void jfail(int c) { if (!s_err) s_err = c; }
static void jempty(char *out, u32 cap) { if (out && cap) out[0] = 0; }

static int junsup_word(const char *s)
{
    static const char *const w[] = {
        "float","double","char","short","byte","boolean","void","const",
        "final","abstract","native","synchronized","volatile","transient",
        "strictfp","interface","enum","extends","implements","package","import",
        "new","this","super","null","true","false","for","do","switch","case",
        "default","goto","break","continue","try","catch","finally","throw",
        "throws","instanceof","assert",
        0
    };
    u32 i;
    if (!s) return 0;
    for (i = 0; w[i]; i++) if (jeq(s, w[i])) return 1;
    return 0;
}

static i64 jwrap(u32 bits, i64 v)
{
    if (bits == 32) return (i64)(int)v;
    return v;
}

int gv3_lang_java_id(const char *name)
{
    if (!name) return GV3_LJ_ARGS;
    if (jieq(name, "java")) return GV3_LJ_OK;
    return GV3_LJ_UNKNOWN_LANG;
}

static int jlex(const char *src)
{
    const char *s = src;
    s_ntok = 0;
    s_ti = 0;
    s_err = 0;
    jz(s_tok, sizeof s_tok);
    if (!src) { jfail(GV3_LJ_ARGS); return 0; }
    if (jlen(src) >= GV3_LJ_SRC_MAX) { jfail(GV3_LJ_CAPACITY); return 0; }
    while (*s) {
        JTok *t;
        if (s_ntok + 1 >= JTOK_MAX) { jfail(GV3_LJ_CAPACITY); return 0; }
        if (jspace(*s)) { s++; continue; }
        if (s[0] == '/' && s[1] == '/') {
            s += 2;
            while (*s && *s != '\n') s++;
            continue;
        }
        if (s[0] == '/' && s[1] == '*') {
            s += 2;
            while (*s && !(s[0] == '*' && s[1] == '/')) s++;
            if (!*s) { jfail(GV3_LJ_PARSE); return 0; }
            s += 2;
            continue;
        }
        t = &s_tok[s_ntok];
        jz(t, sizeof *t);
        if (*s == '"' || *s == '\'' || *s == '@' || *s == '?' || *s == ':' ||
            *s == '\\' || *s == '^' || *s == '~' || *s == '#') {
            jfail(GV3_LJ_UNSUPPORTED); return 0;
        }
        if (jid0(*s)) {
            u32 n = 0;
            while (jid(*s) && n + 1 < GV3_LJ_NAME) t->text[n++] = *s++;
            t->text[n] = 0;
            if (jid(*s)) { jfail(GV3_LJ_CAPACITY); return 0; }
            if (junsup_word(t->text)) { jfail(GV3_LJ_UNSUPPORTED); return 0; }
            if (jeq(t->text, "int")) t->kind = JK_INT;
            else if (jeq(t->text, "long")) t->kind = JK_LONG;
            else if (jeq(t->text, "return")) t->kind = JK_RETURN;
            else if (jeq(t->text, "if")) t->kind = JK_IF;
            else if (jeq(t->text, "else")) t->kind = JK_ELSE;
            else if (jeq(t->text, "while")) t->kind = JK_WHILE;
            else if (jeq(t->text, "public")) t->kind = JK_PUBLIC;
            else if (jeq(t->text, "static")) t->kind = JK_STATIC;
            else if (jeq(t->text, "class")) t->kind = JK_CLASS;
            else if (jeq(t->text, "private")) t->kind = JK_PRIVATE;
            else if (jeq(t->text, "protected")) t->kind = JK_PROTECTED;
            else t->kind = JK_ID;
            s_ntok++;
            continue;
        }
        if (jdigit(*s)) {
            u64 v = 0;
            if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { jfail(GV3_LJ_UNSUPPORTED); return 0; }
            while (jdigit(*s)) {
                if (v > 922337203685477580ULL) { jfail(GV3_LJ_UNSUPPORTED); return 0; }
                v = v * 10 + (u64)(*s - '0');
                s++;
            }
            if (*s == 'l' || *s == 'L') s++;
            if (v > 9223372036854775807ULL) { jfail(GV3_LJ_UNSUPPORTED); return 0; }
            t->kind = JK_NUM;
            t->num = (i64)v;
            s_ntok++;
            continue;
        }
        if (s[0] == '=' && s[1] == '=') { t->kind = JK_EQ; s += 2; s_ntok++; continue; }
        if (s[0] == '!' && s[1] == '=') { t->kind = JK_NE; s += 2; s_ntok++; continue; }
        if (s[0] == '<' && s[1] == '=') { t->kind = JK_LE; s += 2; s_ntok++; continue; }
        if (s[0] == '>' && s[1] == '=') { t->kind = JK_GE; s += 2; s_ntok++; continue; }
        if (s[0] == '&' && s[1] == '&') { t->kind = JK_AND; s += 2; s_ntok++; continue; }
        if (s[0] == '|' && s[1] == '|') { t->kind = JK_OR; s += 2; s_ntok++; continue; }
        if (s[0] == '+' && s[1] == '+') { jfail(GV3_LJ_UNSUPPORTED); return 0; }
        if (s[0] == '-' && s[1] == '-') { jfail(GV3_LJ_UNSUPPORTED); return 0; }
        if (s[0] == '+' && s[1] == '=') { jfail(GV3_LJ_UNSUPPORTED); return 0; }
        if (s[0] == '-' && s[1] == '=') { jfail(GV3_LJ_UNSUPPORTED); return 0; }
        if (s[0] == '&' || s[0] == '|') { jfail(GV3_LJ_UNSUPPORTED); return 0; }
        switch (*s) {
        case '(': t->kind = JK_LP; break;
        case ')': t->kind = JK_RP; break;
        case '{': t->kind = JK_LB; break;
        case '}': t->kind = JK_RB; break;
        case '[': t->kind = JK_LSB; break;
        case ']': t->kind = JK_RSB; break;
        case ',': t->kind = JK_COMMA; break;
        case ';': t->kind = JK_SEMI; break;
        case '=': t->kind = JK_ASSIGN; break;
        case '.': t->kind = JK_DOT; break;
        case '+': t->kind = JK_PLUS; break;
        case '-': t->kind = JK_MINUS; break;
        case '*': t->kind = JK_STAR; break;
        case '/': t->kind = JK_SLASH; break;
        case '%': t->kind = JK_PCT; break;
        case '!': t->kind = JK_BANG; break;
        case '<': t->kind = JK_LT; break;
        case '>': t->kind = JK_GT; break;
        default: jfail(GV3_LJ_PARSE); return 0;
        }
        s++;
        s_ntok++;
    }
    s_tok[s_ntok].kind = JK_EOF;
    s_ntok++;
    return 1;
}

static JTok *jpeek(void) { return &s_tok[s_ti < s_ntok ? s_ti : (s_ntok ? s_ntok - 1 : 0)]; }
static JTok *jeat(u32 k)
{
    JTok *t = jpeek();
    if (t->kind != k) { jfail(GV3_LJ_PARSE); return 0; }
    if (s_ti + 1 < s_ntok) s_ti++;
    return t;
}
static int jaccept(u32 k)
{
    if (jpeek()->kind != k) return 0;
    if (s_ti + 1 < s_ntok) s_ti++;
    return 1;
}

static int jnode(JFn *fn, u32 kind, u32 op, i64 num, int a, int b, const char *name)
{
    JNode *n;
    if (fn->count >= JNODE_MAX) { jfail(GV3_LJ_CAPACITY); return -1; }
    n = &fn->node[fn->count];
    jz(n, sizeof *n);
    n->kind = kind; n->op = op; n->num = num; n->a = a; n->b = b; n->c = -1;
    if (name) jcopy(n->name, GV3_LJ_NAME, name);
    return (int)fn->count++;
}
static int jseq(JFn *fn, int a, int b)
{
    int id;
    if (a < 0) return b;
    if (b < 0) return a;
    id = jnode(fn, JN_SEQ, 0, 0, a, -1, 0);
    if (id >= 0) fn->node[id].c = b;
    return id;
}

static int jfind_param(const JFn *fn, const char *name)
{
    u32 i;
    for (i = 0; i < fn->nparam; i++) if (jeq(fn->pname[i], name)) return (int)i;
    return -1;
}
static int jfind_bind(const JFn *fn, const char *name)
{
    u32 i;
    if (jfind_param(fn, name) >= 0) return 1;
    for (i = 0; i < fn->nlocal; i++) if (jeq(fn->lname[i], name)) return 1;
    return 0;
}
static int jis_arr(const JFn *fn, const char *name)
{
    int p = jfind_param(fn, name);
    return p >= 0 && fn->parr[p];
}
static int jadd_local(JFn *fn, const char *name)
{
    if (!jidok(name) || fn->nlocal >= GV3_LJ_LOCAL_MAX) { jfail(GV3_LJ_CAPACITY); return 0; }
    if (jfind_bind(fn, name)) { jfail(GV3_LJ_PARSE); return 0; }
    jcopy(fn->lname[fn->nlocal], GV3_LJ_NAME, name);
    fn->nlocal++;
    return 1;
}

static int jparse_type(u32 *bits, u32 *is_arr)
{
    JTok *t = jpeek();
    *is_arr = 0;
    if (t->kind == JK_INT) { jeat(JK_INT); *bits = 32; }
    else if (t->kind == JK_LONG) { jeat(JK_LONG); *bits = 64; }
    else {
        jfail(GV3_LJ_PARSE);
        return 0;
    }
    if (jaccept(JK_LSB)) {
        if (*bits != 32) { jfail(GV3_LJ_UNSUPPORTED); return 0; }
        if (!jeat(JK_RSB)) return 0;
        *is_arr = 1;
    }
    return 1;
}

static int jparse_expr(JFn *fn, u32 depth);
static int jparse_stmt(JFn *fn, u32 depth);

static int jparse_primary(JFn *fn, u32 depth)
{
    JTok *t;
    int id;
    if (depth > JDEPTH) { jfail(GV3_LJ_CAPACITY); return -1; }
    t = jpeek();
    if (t->kind == JK_NUM) {
        i64 v = t->num;
        jeat(JK_NUM);
        return jnode(fn, JN_NUM, 0, v, -1, -1, 0);
    }
    if (t->kind == JK_ID) {
        char name[GV3_LJ_NAME];
        jcopy(name, GV3_LJ_NAME, t->text);
        jeat(JK_ID);
        if (jpeek()->kind == JK_LP) { jfail(GV3_LJ_UNSUPPORTED); return -1; }
        if (jaccept(JK_DOT)) {
            if (jpeek()->kind != JK_ID || !jeq(jpeek()->text, "length")) {
                jfail(GV3_LJ_UNSUPPORTED); return -1;
            }
            jeat(JK_ID);
            if (!jis_arr(fn, name)) { jfail(GV3_LJ_PARSE); return -1; }
            return jnode(fn, JN_LEN, 0, 0, -1, -1, name);
        }
        if (jaccept(JK_LSB)) {
            int ix;
            if (!jis_arr(fn, name)) { jfail(GV3_LJ_PARSE); return -1; }
            ix = jparse_expr(fn, depth + 1);
            if (ix < 0 || !jeat(JK_RSB)) return -1;
            return jnode(fn, JN_IDX, 0, 0, ix, -1, name);
        }
        if (!jfind_bind(fn, name) || jis_arr(fn, name)) { jfail(GV3_LJ_PARSE); return -1; }
        return jnode(fn, JN_VAR, 0, 0, -1, -1, name);
    }
    if (jaccept(JK_LP)) {
        id = jparse_expr(fn, depth + 1);
        if (id < 0 || !jeat(JK_RP)) return -1;
        return id;
    }
    jfail(GV3_LJ_PARSE);
    return -1;
}

static int jparse_unary(JFn *fn, u32 depth)
{
    int a;
    if (depth > JDEPTH) { jfail(GV3_LJ_CAPACITY); return -1; }
    if (jaccept(JK_MINUS)) {
        a = jparse_unary(fn, depth + 1);
        if (a < 0) return -1;
        return jnode(fn, JN_UN, JO_NEG, 0, a, -1, 0);
    }
    if (jaccept(JK_BANG)) {
        a = jparse_unary(fn, depth + 1);
        if (a < 0) return -1;
        return jnode(fn, JN_UN, JO_NOT, 0, a, -1, 0);
    }
    if (jaccept(JK_PLUS)) return jparse_unary(fn, depth + 1);
    return jparse_primary(fn, depth);
}

static int jparse_mul(JFn *fn, u32 depth)
{
    int a = jparse_unary(fn, depth), b;
    while (a >= 0 && (jpeek()->kind == JK_STAR || jpeek()->kind == JK_SLASH || jpeek()->kind == JK_PCT)) {
        u32 op = jpeek()->kind == JK_STAR ? JO_MUL : (jpeek()->kind == JK_SLASH ? JO_DIV : JO_MOD);
        jeat(jpeek()->kind);
        b = jparse_unary(fn, depth);
        if (b < 0) return -1;
        a = jnode(fn, JN_BIN, op, 0, a, b, 0);
    }
    return a;
}

static int jparse_add(JFn *fn, u32 depth)
{
    int a = jparse_mul(fn, depth), b;
    while (a >= 0 && (jpeek()->kind == JK_PLUS || jpeek()->kind == JK_MINUS)) {
        u32 op = jpeek()->kind == JK_PLUS ? JO_ADD : JO_SUB;
        jeat(jpeek()->kind);
        b = jparse_mul(fn, depth);
        if (b < 0) return -1;
        a = jnode(fn, JN_BIN, op, 0, a, b, 0);
    }
    return a;
}

static int jparse_rel(JFn *fn, u32 depth)
{
    int a = jparse_add(fn, depth), b;
    while (a >= 0 && (jpeek()->kind == JK_LT || jpeek()->kind == JK_LE ||
                      jpeek()->kind == JK_GT || jpeek()->kind == JK_GE)) {
        u32 k = jpeek()->kind;
        u32 op = k == JK_LT ? JO_LT : (k == JK_LE ? JO_LE : (k == JK_GT ? JO_GT : JO_GE));
        jeat(k);
        b = jparse_add(fn, depth);
        if (b < 0) return -1;
        a = jnode(fn, JN_CMP, op, 0, a, b, 0);
    }
    return a;
}

static int jparse_eq(JFn *fn, u32 depth)
{
    int a = jparse_rel(fn, depth), b;
    while (a >= 0 && (jpeek()->kind == JK_EQ || jpeek()->kind == JK_NE)) {
        u32 op = jpeek()->kind == JK_EQ ? JO_EQ : JO_NE;
        jeat(jpeek()->kind);
        b = jparse_rel(fn, depth);
        if (b < 0) return -1;
        a = jnode(fn, JN_CMP, op, 0, a, b, 0);
    }
    return a;
}

static int jparse_and(JFn *fn, u32 depth)
{
    int a = jparse_eq(fn, depth), b;
    while (a >= 0 && jpeek()->kind == JK_AND) {
        jeat(JK_AND);
        b = jparse_eq(fn, depth);
        if (b < 0) return -1;
        a = jnode(fn, JN_LOGIC, JO_AND, 0, a, b, 0);
    }
    return a;
}

static int jparse_or(JFn *fn, u32 depth)
{
    int a = jparse_and(fn, depth), b;
    while (a >= 0 && jpeek()->kind == JK_OR) {
        jeat(JK_OR);
        b = jparse_and(fn, depth);
        if (b < 0) return -1;
        a = jnode(fn, JN_LOGIC, JO_OR, 0, a, b, 0);
    }
    return a;
}

static int jparse_expr(JFn *fn, u32 depth)
{
    if (depth > JDEPTH) { jfail(GV3_LJ_CAPACITY); return -1; }
    return jparse_or(fn, depth);
}

static int jis_type_tok(void)
{
    u32 k = jpeek()->kind;
    return k == JK_INT || k == JK_LONG;
}

static int jparse_block(JFn *fn, u32 depth)
{
    int seq = -1, st;
    if (!jeat(JK_LB)) return -1;
    while (jpeek()->kind != JK_RB && jpeek()->kind != JK_EOF) {
        st = jparse_stmt(fn, depth + 1);
        if (st < 0) return -1;
        seq = jseq(fn, seq, st);
        if (seq < 0) return -1;
    }
    if (!jeat(JK_RB)) return -1;
    if (seq < 0) seq = jnode(fn, JN_SEQ, 0, 0, -1, -1, 0);
    return seq;
}

static int jparse_stmt(JFn *fn, u32 depth)
{
    int cond, thenb, elseb, init, body, ix;
    u32 bits = 0, is_arr = 0;
    char name[GV3_LJ_NAME];
    if (depth > JDEPTH) { jfail(GV3_LJ_CAPACITY); return -1; }
    if (jpeek()->kind == JK_LB) return jparse_block(fn, depth + 1);
    if (jaccept(JK_SEMI)) return jnode(fn, JN_SEQ, 0, 0, -1, -1, 0);
    if (jis_type_tok()) {
        if (!jparse_type(&bits, &is_arr)) return -1;
        if (is_arr) { jfail(GV3_LJ_UNSUPPORTED); return -1; }
        if (bits != fn->bits) { jfail(GV3_LJ_UNSUPPORTED); return -1; }
        if (jpeek()->kind != JK_ID) { jfail(GV3_LJ_PARSE); return -1; }
        jcopy(name, GV3_LJ_NAME, jpeek()->text);
        jeat(JK_ID);
        if (jpeek()->kind == JK_LSB) { jfail(GV3_LJ_UNSUPPORTED); return -1; }
        if (!jadd_local(fn, name)) return -1;
        init = -1;
        if (jaccept(JK_ASSIGN)) {
            init = jparse_expr(fn, depth + 1);
            if (init < 0) return -1;
        }
        if (!jeat(JK_SEMI)) return -1;
        return jnode(fn, JN_DECL, 0, 0, init, -1, name);
    }
    if (jpeek()->kind == JK_ID) {
        jcopy(name, GV3_LJ_NAME, jpeek()->text);
        jeat(JK_ID);
        if (jpeek()->kind == JK_LP) { jfail(GV3_LJ_UNSUPPORTED); return -1; }
        if (jaccept(JK_LSB)) {
            if (!jis_arr(fn, name)) { jfail(GV3_LJ_PARSE); return -1; }
            ix = jparse_expr(fn, depth + 1);
            if (ix < 0 || !jeat(JK_RSB) || !jeat(JK_ASSIGN)) return -1;
            init = jparse_expr(fn, depth + 1);
            if (init < 0 || !jeat(JK_SEMI)) return -1;
            return jnode(fn, JN_ASTORE, 0, 0, ix, init, name);
        }
        if (!jeat(JK_ASSIGN)) return -1;
        if (!jfind_bind(fn, name) || jis_arr(fn, name)) { jfail(GV3_LJ_PARSE); return -1; }
        init = jparse_expr(fn, depth + 1);
        if (init < 0) return -1;
        if (!jeat(JK_SEMI)) return -1;
        return jnode(fn, JN_ASSIGN, 0, 0, init, -1, name);
    }
    if (jaccept(JK_RETURN)) {
        init = jparse_expr(fn, depth + 1);
        if (init < 0) return -1;
        if (!jeat(JK_SEMI)) return -1;
        return jnode(fn, JN_RET, 0, 0, init, -1, 0);
    }
    if (jaccept(JK_IF)) {
        int id;
        if (!jeat(JK_LP)) return -1;
        cond = jparse_expr(fn, depth + 1);
        if (cond < 0 || !jeat(JK_RP)) return -1;
        thenb = jparse_stmt(fn, depth + 1);
        if (thenb < 0) return -1;
        elseb = -1;
        if (jaccept(JK_ELSE)) {
            elseb = jparse_stmt(fn, depth + 1);
            if (elseb < 0) return -1;
        }
        id = jnode(fn, JN_IF, 0, elseb, cond, thenb, 0);
        return id;
    }
    if (jaccept(JK_WHILE)) {
        if (!jeat(JK_LP)) return -1;
        cond = jparse_expr(fn, depth + 1);
        if (cond < 0 || !jeat(JK_RP)) return -1;
        body = jparse_stmt(fn, depth + 1);
        if (body < 0) return -1;
        return jnode(fn, JN_WHILE, 0, 0, cond, body, 0);
    }
    jfail(GV3_LJ_UNSUPPORTED);
    return -1;
}

static void jskip_mods(int *saw_static)
{
    for (;;) {
        if (jaccept(JK_PUBLIC) || jaccept(JK_PRIVATE) || jaccept(JK_PROTECTED)) continue;
        if (jaccept(JK_STATIC)) { if (saw_static) *saw_static = 1; continue; }
        break;
    }
}

static int jparse_fn(JFn *fn)
{
    int saw_static = 0;
    u32 bits = 0, is_arr = 0, narr = 0;
    jz(fn, sizeof *fn);
    fn->body = -1;
    jskip_mods(&saw_static);
    if (!saw_static) { jfail(GV3_LJ_UNSUPPORTED); return 0; }
    if (!jparse_type(&bits, &is_arr)) return 0;
    if (is_arr) { jfail(GV3_LJ_UNSUPPORTED); return 0; }
    fn->bits = bits;
    if (jpeek()->kind != JK_ID) { jfail(GV3_LJ_PARSE); return 0; }
    jcopy(fn->fname, GV3_LJ_NAME, jpeek()->text);
    if (!jidok(fn->fname)) { jfail(GV3_LJ_PARSE); return 0; }
    jeat(JK_ID);
    if (!jeat(JK_LP)) return 0;
    if (jpeek()->kind != JK_RP) {
        for (;;) {
            u32 pbits = 0, parr = 0;
            if (fn->nparam >= GV3_LJ_PARAM_MAX) { jfail(GV3_LJ_CAPACITY); return 0; }
            if (!jparse_type(&pbits, &parr)) return 0;
            if (!parr && pbits != fn->bits) { jfail(GV3_LJ_UNSUPPORTED); return 0; }
            if (parr && fn->bits != 32) { jfail(GV3_LJ_UNSUPPORTED); return 0; }
            if (jpeek()->kind != JK_ID) { jfail(GV3_LJ_PARSE); return 0; }
            if (jfind_bind(fn, jpeek()->text)) { jfail(GV3_LJ_PARSE); return 0; }
            jcopy(fn->pname[fn->nparam], GV3_LJ_NAME, jpeek()->text);
            fn->pbits[fn->nparam] = pbits;
            fn->parr[fn->nparam] = parr;
            if (parr) {
                narr++;
                fn->has_arr = 1;
                fn->arr_ix = fn->nparam;
            }
            fn->nparam++;
            jeat(JK_ID);
            if (jpeek()->kind == JK_LSB) { jfail(GV3_LJ_UNSUPPORTED); return 0; }
            if (!jaccept(JK_COMMA)) break;
        }
    }
    if (narr > 1) { jfail(GV3_LJ_UNSUPPORTED); return 0; }
    if (!jeat(JK_RP)) return 0;
    fn->body = jparse_block(fn, 0);
    return fn->body >= 0 && !s_err;
}

static int jparse_mod(const char *src)
{
    jz(&s_mod, sizeof s_mod);
    jcopy(s_mod.cname, GV3_LJ_NAME, "Gv3Java");
    if (!jlex(src)) return 0;
    jaccept(JK_PUBLIC);
    if (jaccept(JK_CLASS)) {
        if (jpeek()->kind != JK_ID) { jfail(GV3_LJ_PARSE); return 0; }
        jcopy(s_mod.cname, GV3_LJ_NAME, jpeek()->text);
        if (!jidok(s_mod.cname)) { jfail(GV3_LJ_PARSE); return 0; }
        jeat(JK_ID);
        if (!jeat(JK_LB)) return 0;
        while (jpeek()->kind != JK_RB && jpeek()->kind != JK_EOF) {
            if (s_mod.nfn >= GV3_LJ_FN_MAX) { jfail(GV3_LJ_CAPACITY); return 0; }
            if (!jparse_fn(&s_mod.fn[s_mod.nfn])) return 0;
            s_mod.nfn++;
        }
        if (!jeat(JK_RB)) return 0;
        if (jpeek()->kind != JK_EOF) { jfail(GV3_LJ_PARSE); return 0; }
    } else {
        while (jpeek()->kind != JK_EOF) {
            if (s_mod.nfn >= GV3_LJ_FN_MAX) { jfail(GV3_LJ_CAPACITY); return 0; }
            if (!jparse_fn(&s_mod.fn[s_mod.nfn])) return 0;
            s_mod.nfn++;
        }
    }
    if (!s_mod.nfn) { jfail(GV3_LJ_PARSE); return 0; }
    return !s_err;
}

int gv3_lang_java_parse(const char *src)
{
    if (!src) return GV3_LJ_ARGS;
    if (!jparse_mod(src)) return s_err ? s_err : GV3_LJ_PARSE;
    return GV3_LJ_OK;
}

static int jput(JEmit *e, const char *s)
{
    if (!e || !e->out || !s) return 0;
    while (*s) {
        if (e->n + 1 >= e->cap) return 0;
        e->out[e->n++] = *s++;
    }
    e->out[e->n] = 0;
    return 1;
}
static int ji64(JEmit *e, i64 v, u32 bits)
{
    char t[24], u[24];
    u32 i = 24, k = 0;
    u64 x;
    int neg = 0;
    v = jwrap(bits, v);
    if (v < 0) {
        neg = 1;
        x = (v == (-9223372036854775807LL - 1)) ? 9223372036854775808ull : (u64)(-v);
        if (!jput(e, "(") || !jput(e, "-")) return 0;
    } else x = (u64)v;
    if (!x) t[--i] = '0';
    else while (x) { t[--i] = (char)('0' + (x % 10)); x /= 10; }
    while (i < 24) u[k++] = t[i++];
    u[k] = 0;
    if (!jput(e, u)) return 0;
    if (bits == 64 && !jput(e, "L")) return 0;
    if (neg && !jput(e, ")")) return 0;
    return 1;
}

static int jemit_expr(JEmit *e, const JFn *fn, int id, u32 depth);
static int jemit_stmt(JEmit *e, const JFn *fn, int id, u32 depth, u32 indent);

static int jemit_pad(JEmit *e, u32 indent)
{
    u32 i;
    for (i = 0; i < indent; i++) if (!jput(e, "    ")) return 0;
    return 1;
}

static int jboolish(const JFn *fn, int id)
{
    if (id < 0 || (u32)id >= fn->count) return 0;
    return fn->node[id].kind == JN_CMP || fn->node[id].kind == JN_LOGIC ||
           (fn->node[id].kind == JN_UN && fn->node[id].op == JO_NOT);
}

static int jemit_expr(JEmit *e, const JFn *fn, int id, u32 depth)
{
    const JNode *n;
    const char *op = 0;
    if (!fn || id < 0 || (u32)id >= fn->count || depth > JDEPTH) return 0;
    n = &fn->node[id];
    if (n->kind == JN_NUM) return ji64(e, n->num, fn->bits);
    if (n->kind == JN_VAR) return jput(e, n->name);
    if (n->kind == JN_LEN) {
        return jput(e, n->name) && jput(e, ".length");
    }
    if (n->kind == JN_IDX) {
        return jput(e, n->name) && jput(e, "[") && jemit_expr(e, fn, n->a, depth + 1) && jput(e, "]");
    }
    if (n->kind == JN_UN) {
        if (n->op == JO_NEG) return jput(e, "(-") && jemit_expr(e, fn, n->a, depth + 1) && jput(e, ")");
        if (n->op == JO_NOT) return jput(e, "(!") && jemit_expr(e, fn, n->a, depth + 1) && jput(e, ")");
        return 0;
    }
    if (n->kind == JN_BIN || n->kind == JN_CMP || n->kind == JN_LOGIC) {
        if (n->op == JO_ADD) op = " + ";
        else if (n->op == JO_SUB) op = " - ";
        else if (n->op == JO_MUL) op = " * ";
        else if (n->op == JO_DIV) op = " / ";
        else if (n->op == JO_MOD) op = " % ";
        else if (n->op == JO_EQ) op = " == ";
        else if (n->op == JO_NE) op = " != ";
        else if (n->op == JO_LT) op = " < ";
        else if (n->op == JO_LE) op = " <= ";
        else if (n->op == JO_GT) op = " > ";
        else if (n->op == JO_GE) op = " >= ";
        else if (n->op == JO_AND) op = " && ";
        else if (n->op == JO_OR) op = " || ";
        else return 0;
        return jput(e, "(") && jemit_expr(e, fn, n->a, depth + 1) && jput(e, op) &&
               jemit_expr(e, fn, n->b, depth + 1) && jput(e, ")");
    }
    return 0;
}

static int jemit_cond(JEmit *e, const JFn *fn, int id)
{
    if (jboolish(fn, id)) return jemit_expr(e, fn, id, 0);
    return jput(e, "((") && jemit_expr(e, fn, id, 0) && jput(e, ") != 0)");
}

static int jemit_stmt(JEmit *e, const JFn *fn, int id, u32 depth, u32 indent)
{
    const JNode *n;
    if (!fn || id < 0 || (u32)id >= fn->count || depth > JDEPTH) return 0;
    n = &fn->node[id];
    if (n->kind == JN_SEQ) {
        if (n->a >= 0 && !jemit_stmt(e, fn, n->a, depth + 1, indent)) return 0;
        if (n->c >= 0 && !jemit_stmt(e, fn, n->c, depth + 1, indent)) return 0;
        return 1;
    }
    if (!jemit_pad(e, indent)) return 0;
    if (n->kind == JN_RET) {
        return jput(e, "return ") && jemit_expr(e, fn, n->a, 0) && jput(e, ";\r\n");
    }
    if (n->kind == JN_DECL) {
        if (!jput(e, fn->bits == 64 ? "long " : "int ") || !jput(e, n->name)) return 0;
        if (n->a >= 0) {
            if (!jput(e, " = ") || !jemit_expr(e, fn, n->a, 0)) return 0;
        }
        return jput(e, ";\r\n");
    }
    if (n->kind == JN_ASSIGN) {
        return jput(e, n->name) && jput(e, " = ") && jemit_expr(e, fn, n->a, 0) && jput(e, ";\r\n");
    }
    if (n->kind == JN_ASTORE) {
        return jput(e, n->name) && jput(e, "[") && jemit_expr(e, fn, n->a, 0) &&
               jput(e, "] = ") && jemit_expr(e, fn, n->b, 0) && jput(e, ";\r\n");
    }
    if (n->kind == JN_IF) {
        if (!jput(e, "if (") || !jemit_cond(e, fn, n->a) || !jput(e, ") {\r\n")) return 0;
        if (!jemit_stmt(e, fn, n->b, depth + 1, indent + 1)) return 0;
        if (!jemit_pad(e, indent) || !jput(e, "}")) return 0;
        if (n->num >= 0) {
            if (!jput(e, " else {\r\n")) return 0;
            if (!jemit_stmt(e, fn, (int)n->num, depth + 1, indent + 1)) return 0;
            if (!jemit_pad(e, indent) || !jput(e, "}")) return 0;
        }
        return jput(e, "\r\n");
    }
    if (n->kind == JN_WHILE) {
        if (!jput(e, "while (") || !jemit_cond(e, fn, n->a) || !jput(e, ") {\r\n")) return 0;
        if (!jemit_stmt(e, fn, n->b, depth + 1, indent + 1)) return 0;
        if (!jemit_pad(e, indent) || !jput(e, "}\r\n")) return 0;
        return 1;
    }
    return 0;
}

static int jemit_fn(JEmit *e, const JFn *fn)
{
    u32 i;
    if (!jput(e, "    public static ") || !jput(e, fn->bits == 64 ? "long " : "int ") ||
        !jput(e, fn->fname) || !jput(e, "("))
        return 0;
    for (i = 0; i < fn->nparam; i++) {
        if (i && !jput(e, ", ")) return 0;
        if (fn->parr[i]) {
            if (!jput(e, "int[] ") || !jput(e, fn->pname[i])) return 0;
        } else {
            if (!jput(e, fn->pbits[i] == 64 ? "long " : "int ") || !jput(e, fn->pname[i])) return 0;
        }
    }
    if (!jput(e, ") {\r\n")) return 0;
    if (!jemit_stmt(e, fn, fn->body, 0, 2)) return 0;
    return jput(e, "    }\r\n");
}

static int jemit_mod(char *out, u32 cap)
{
    JEmit e;
    u32 i;
    e.out = out; e.cap = cap; e.n = 0;
    if (!out || cap < 2) return 0;
    out[0] = 0;
    if (!jput(&e, "public class ") || !jput(&e, s_mod.cname) || !jput(&e, " {\r\n")) return 0;
    for (i = 0; i < s_mod.nfn; i++) {
        if (i && !jput(&e, "\r\n")) return 0;
        if (!jemit_fn(&e, &s_mod.fn[i])) return 0;
    }
    return jput(&e, "}\r\n");
}

int gv3_lang_java_emit(const char *src, char *out, u32 cap)
{
    jempty(out, cap);
    if (!src || !out || cap < 2) return GV3_LJ_ARGS;
    if (!jparse_mod(src)) return s_err ? s_err : GV3_LJ_PARSE;
    if (!jemit_mod(out, cap)) {
        jempty(out, cap);
        return GV3_LJ_CAPACITY;
    }
    return GV3_LJ_OK;
}

static int jfind_eval_slot(const JFn *fn, const char *name)
{
    u32 i;
    for (i = 0; i < fn->nparam; i++) if (jeq(fn->pname[i], name)) return (int)i;
    for (i = 0; i < fn->nlocal; i++) if (jeq(fn->lname[i], name)) return (int)(fn->nparam + i);
    return -1;
}

static int jeval_expr(const JFn *fn, int id, JMem *m, i64 *out, u32 depth);

static int jeval_expr(const JFn *fn, int id, JMem *m, i64 *out, u32 depth)
{
    i64 a = 0, b = 0;
    int si;
    const JNode *n;
    if (!fn || id < 0 || (u32)id >= fn->count || !m || !out || depth > JDEPTH) return GV3_LJ_PARSE;
    n = &fn->node[id];
    if (n->kind == JN_NUM) { *out = jwrap(fn->bits, n->num); return GV3_LJ_OK; }
    if (n->kind == JN_VAR) {
        si = jfind_eval_slot(fn, n->name);
        if (si < 0 || (u32)si >= m->nslot) return GV3_LJ_PARSE;
        *out = m->slot[si];
        return GV3_LJ_OK;
    }
    if (n->kind == JN_LEN) {
        if (!jis_arr(fn, n->name) || m->arr_param < 0) return GV3_LJ_PARSE;
        *out = (i64)m->arrn;
        return GV3_LJ_OK;
    }
    if (n->kind == JN_IDX) {
        if (jeval_expr(fn, n->a, m, &a, depth + 1) != GV3_LJ_OK) return GV3_LJ_PARSE;
        if (a < 0 || (u32)a >= m->arrn) return GV3_LJ_VERIFY;
        *out = jwrap(fn->bits, m->arr[a]);
        return GV3_LJ_OK;
    }
    if (n->kind == JN_UN) {
        if (jeval_expr(fn, n->a, m, &a, depth + 1) != GV3_LJ_OK) return GV3_LJ_PARSE;
        if (n->op == JO_NEG) { *out = jwrap(fn->bits, -a); return GV3_LJ_OK; }
        if (n->op == JO_NOT) { *out = a ? 0 : 1; return GV3_LJ_OK; }
        return GV3_LJ_PARSE;
    }
    if (n->kind == JN_LOGIC) {
        if (jeval_expr(fn, n->a, m, &a, depth + 1) != GV3_LJ_OK) return GV3_LJ_PARSE;
        if (n->op == JO_AND) {
            if (!a) { *out = 0; return GV3_LJ_OK; }
            if (jeval_expr(fn, n->b, m, &b, depth + 1) != GV3_LJ_OK) return GV3_LJ_PARSE;
            *out = b ? 1 : 0;
            return GV3_LJ_OK;
        }
        if (n->op == JO_OR) {
            if (a) { *out = 1; return GV3_LJ_OK; }
            if (jeval_expr(fn, n->b, m, &b, depth + 1) != GV3_LJ_OK) return GV3_LJ_PARSE;
            *out = b ? 1 : 0;
            return GV3_LJ_OK;
        }
        return GV3_LJ_PARSE;
    }
    if (n->kind == JN_BIN || n->kind == JN_CMP) {
        if (jeval_expr(fn, n->a, m, &a, depth + 1) != GV3_LJ_OK) return GV3_LJ_PARSE;
        if (jeval_expr(fn, n->b, m, &b, depth + 1) != GV3_LJ_OK) return GV3_LJ_PARSE;
        if (n->op == JO_ADD) { *out = jwrap(fn->bits, a + b); return GV3_LJ_OK; }
        if (n->op == JO_SUB) { *out = jwrap(fn->bits, a - b); return GV3_LJ_OK; }
        if (n->op == JO_MUL) { *out = jwrap(fn->bits, a * b); return GV3_LJ_OK; }
        if (n->op == JO_DIV || n->op == JO_MOD) {
            if (!b) return GV3_LJ_VERIFY;
            if (n->op == JO_DIV) *out = jwrap(fn->bits, a / b);
            else *out = jwrap(fn->bits, a % b);
            return GV3_LJ_OK;
        }
        if (n->op == JO_EQ) { *out = (a == b) ? 1 : 0; return GV3_LJ_OK; }
        if (n->op == JO_NE) { *out = (a != b) ? 1 : 0; return GV3_LJ_OK; }
        if (n->op == JO_LT) { *out = (a < b) ? 1 : 0; return GV3_LJ_OK; }
        if (n->op == JO_LE) { *out = (a <= b) ? 1 : 0; return GV3_LJ_OK; }
        if (n->op == JO_GT) { *out = (a > b) ? 1 : 0; return GV3_LJ_OK; }
        if (n->op == JO_GE) { *out = (a >= b) ? 1 : 0; return GV3_LJ_OK; }
        return GV3_LJ_PARSE;
    }
    return GV3_LJ_PARSE;
}

static int jeval_stmt(const JFn *fn, int id, JMem *m, i64 *ret, int *did, u32 depth)
{
    int si, rc;
    i64 v = 0, ix = 0;
    if (*did) return GV3_LJ_OK;
    if (!fn || id < 0 || (u32)id >= fn->count || depth > JDEPTH) return GV3_LJ_PARSE;
    if (fn->node[id].kind == JN_SEQ) {
        if (fn->node[id].a >= 0) {
            rc = jeval_stmt(fn, fn->node[id].a, m, ret, did, depth + 1);
            if (rc != GV3_LJ_OK) return rc;
        }
        if (!*did && fn->node[id].c >= 0)
            return jeval_stmt(fn, fn->node[id].c, m, ret, did, depth + 1);
        return GV3_LJ_OK;
    }
    if (fn->node[id].kind == JN_RET) {
        rc = jeval_expr(fn, fn->node[id].a, m, &v, 0);
        if (rc != GV3_LJ_OK) return rc;
        *ret = jwrap(fn->bits, v);
        *did = 1;
        return GV3_LJ_OK;
    }
    if (fn->node[id].kind == JN_DECL || fn->node[id].kind == JN_ASSIGN) {
        si = jfind_eval_slot(fn, fn->node[id].name);
        if (si < 0 || (u32)si >= m->nslot) return GV3_LJ_PARSE;
        if (fn->node[id].a >= 0) {
            rc = jeval_expr(fn, fn->node[id].a, m, &v, 0);
            if (rc != GV3_LJ_OK) return rc;
            m->slot[si] = jwrap(fn->bits, v);
        } else m->slot[si] = 0;
        return GV3_LJ_OK;
    }
    if (fn->node[id].kind == JN_ASTORE) {
        rc = jeval_expr(fn, fn->node[id].a, m, &ix, 0);
        if (rc != GV3_LJ_OK) return rc;
        rc = jeval_expr(fn, fn->node[id].b, m, &v, 0);
        if (rc != GV3_LJ_OK) return rc;
        if (ix < 0 || (u32)ix >= m->arrn) return GV3_LJ_VERIFY;
        m->arr[ix] = jwrap(32, v);
        return GV3_LJ_OK;
    }
    if (fn->node[id].kind == JN_IF) {
        rc = jeval_expr(fn, fn->node[id].a, m, &v, 0);
        if (rc != GV3_LJ_OK) return rc;
        if (v) return jeval_stmt(fn, fn->node[id].b, m, ret, did, depth + 1);
        if (fn->node[id].num >= 0)
            return jeval_stmt(fn, (int)fn->node[id].num, m, ret, did, depth + 1);
        return GV3_LJ_OK;
    }
    if (fn->node[id].kind == JN_WHILE) {
        u32 guard = 0;
        for (;;) {
            if (++guard > 100000u) return GV3_LJ_VERIFY;
            rc = jeval_expr(fn, fn->node[id].a, m, &v, 0);
            if (rc != GV3_LJ_OK) return rc;
            if (!v) break;
            rc = jeval_stmt(fn, fn->node[id].b, m, ret, did, depth + 1);
            if (rc != GV3_LJ_OK) return rc;
            if (*did) break;
        }
        return GV3_LJ_OK;
    }
    return GV3_LJ_PARSE;
}

int gv3_lang_java_eval(const char *src, const i64 *args, u32 nargs, i64 *out)
{
    const JFn *fn;
    JMem m;
    u32 i;
    i64 ret = 0;
    int did = 0, rc;
    if (!src || !out) return GV3_LJ_ARGS;
    *out = 0;
    if (!jparse_mod(src)) return s_err ? s_err : GV3_LJ_PARSE;
    if (s_mod.nfn != 1) return GV3_LJ_UNSUPPORTED;
    fn = &s_mod.fn[0];
    if (fn->has_arr) return GV3_LJ_UNSUPPORTED;
    if (nargs != fn->nparam) return GV3_LJ_ARGS;
    if (nargs && !args) return GV3_LJ_ARGS;
    jz(&m, sizeof m);
    m.nslot = fn->nparam + fn->nlocal;
    m.arr_param = -1;
    for (i = 0; i < fn->nparam; i++) m.slot[i] = jwrap(fn->bits, args[i]);
    rc = jeval_stmt(fn, fn->body, &m, &ret, &did, 0);
    if (rc != GV3_LJ_OK) return rc;
    if (!did) return GV3_LJ_VERIFY;
    *out = ret;
    return GV3_LJ_OK;
}

int gv3_lang_java_eval_arr(const char *src, const i64 *vals, u32 n, i64 *out)
{
    const JFn *fn;
    JMem m;
    u32 i;
    i64 ret = 0;
    int did = 0, rc;
    if (!src || !out) return GV3_LJ_ARGS;
    *out = 0;
    if (n && !vals) return GV3_LJ_ARGS;
    if (n > GV3_LJ_ARR_MAX) return GV3_LJ_CAPACITY;
    if (!jparse_mod(src)) return s_err ? s_err : GV3_LJ_PARSE;
    if (s_mod.nfn != 1) return GV3_LJ_UNSUPPORTED;
    fn = &s_mod.fn[0];
    if (!fn->has_arr || fn->nparam != 1) return GV3_LJ_UNSUPPORTED;
    jz(&m, sizeof m);
    m.nslot = fn->nparam + fn->nlocal;
    m.arr_param = 0;
    m.arrn = n;
    for (i = 0; i < n; i++) m.arr[i] = jwrap(32, vals[i]);
    rc = jeval_stmt(fn, fn->body, &m, &ret, &did, 0);
    if (rc != GV3_LJ_OK) return rc;
    if (!did) return GV3_LJ_VERIFY;
    *out = ret;
    return GV3_LJ_OK;
}

static void jwiden(const char *s, wchar_t *w, u32 cap)
{
    u32 i = 0;
    if (!cap) return;
    if (s) while (s[i] && i + 1 < cap) { w[i] = (wchar_t)(u8)s[i]; i++; }
    w[i] = 0;
}
static void jnarrow(const wchar_t *w, char *s, u32 cap)
{
    u32 i = 0;
    if (!cap) return;
    if (w) while (w[i] && i + 1 < cap) { s[i] = (char)w[i]; i++; }
    s[i] = 0;
}

static int jfile(const char *path)
{
    wchar_t w[GV3_LJ_PATH];
    DWORD a;
    jwiden(path, w, GV3_LJ_PATH);
    a = GetFileAttributesW(w);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}
static int jdir(const char *path)
{
    wchar_t w[GV3_LJ_PATH];
    DWORD a;
    jwiden(path, w, GV3_LJ_PATH);
    a = GetFileAttributesW(w);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

static int jjoin(char *out, u32 cap, const char *a, const char *b)
{
    u32 n = 0, i;
    if (!out || !cap || !a || !b) return 0;
    for (i = 0; a[i] && n + 1 < cap; i++) out[n++] = a[i];
    if (n && out[n - 1] != '\\' && n + 1 < cap) out[n++] = '\\';
    for (i = 0; b[i] && n + 1 < cap; i++) out[n++] = b[i];
    out[n] = 0;
    return a[0] && b[0] && n + 1 <= cap;
}

static int jwrite(const char *path, const char *data, u32 len)
{
    HANDLE h;
    DWORD wr = 0;
    wchar_t w[GV3_LJ_PATH];
    jwiden(path, w, GV3_LJ_PATH);
    h = CreateFileW(w, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (len && (!WriteFile(h, data, len, &wr, 0) || wr != len)) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

static int jread(const char *path, char *out, u32 cap, u32 *got)
{
    HANDLE h;
    DWORD n = 0;
    wchar_t w[GV3_LJ_PATH];
    if (got) *got = 0;
    if (!out || cap < 2) return 0;
    out[0] = 0;
    jwiden(path, w, GV3_LJ_PATH);
    h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!ReadFile(h, out, cap - 1, &n, 0)) { CloseHandle(h); return 0; }
    CloseHandle(h);
    out[n] = 0;
    if (got) *got = n;
    return 1;
}

static int jmkdir(const char *path)
{
    wchar_t w[GV3_LJ_PATH];
    jwiden(path, w, GV3_LJ_PATH);
    if (GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES) return 1;
    return CreateDirectoryW(w, 0) || GetLastError() == ERROR_ALREADY_EXISTS;
}

static int jcat(char *d, u32 cap, u32 *n, const char *s)
{
    if (!d || !n || !s) return 0;
    while (*s) {
        if (*n + 1 >= cap) return 0;
        d[(*n)++] = *s++;
    }
    d[*n] = 0;
    return 1;
}
static int jcat_i64(char *d, u32 cap, u32 *n, i64 v)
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
    return jcat(d, cap, n, u);
}

static int jrun(wchar_t *cmd, const char *cwd, int *exit_code)
{
    SECURITY_ATTRIBUTES sa;
    HANDLE rd = 0, wr = 0;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD n = 0, total = 0, code = 1, wait;
    wchar_t wcwd[GV3_LJ_PATH];
    sa.nLength = sizeof sa;
    sa.lpSecurityDescriptor = 0;
    sa.bInheritHandle = 1;
    s_log[0] = 0;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return 0;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    jz(&si, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    jz(&pi, sizeof pi);
    jwiden(cwd, wcwd, GV3_LJ_PATH);
    if (!CreateProcessW(0, cmd, 0, 0, 1, CREATE_NO_WINDOW, 0, cwd ? wcwd : 0, &si, &pi)) {
        CloseHandle(rd);
        CloseHandle(wr);
        return 0;
    }
    CloseHandle(wr);
    while (ReadFile(rd, s_log + total, (DWORD)((JLOG_MAX - 1) - total), &n, 0) && n) {
        total += n;
        if (total >= JLOG_MAX - 1) break;
    }
    s_log[total] = 0;
    wait = WaitForSingleObject(pi.hProcess, 180000);
    if (wait != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 99);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    if (exit_code) *exit_code = (int)code;
    return 1;
}

static int jtry_pair(const char *home)
{
    char jc[GV3_LJ_PATH], jv[GV3_LJ_PATH];
    if (!home || !home[0]) return 0;
    if (!jjoin(jc, sizeof jc, home, "bin\\javac.exe")) return 0;
    if (!jjoin(jv, sizeof jv, home, "bin\\java.exe")) return 0;
    if (jfile(jc)) {
        jcopy(s_javac, GV3_LJ_PATH, jc);
        if (jfile(jv)) jcopy(s_java, GV3_LJ_PATH, jv);
        return 1;
    }
    if (!s_java[0] && jfile(jv)) jcopy(s_java, GV3_LJ_PATH, jv);
    return 0;
}

static int jscan_root(const char *root)
{
    WIN32_FIND_DATAW fd;
    HANDLE h;
    wchar_t pat[GV3_LJ_PATH];
    char child[GV3_LJ_PATH], name[GV3_LJ_PATH];
    int found = 0;
    if (!root || !jdir(root)) return 0;
    if (jtry_pair(root)) return 1;
    if (!jjoin(name, sizeof name, root, "*")) return 0;
    jwiden(name, pat, GV3_LJ_PATH);
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.cFileName[0] == L'.' &&
            (fd.cFileName[1] == 0 || (fd.cFileName[1] == L'.' && fd.cFileName[2] == 0)))
            continue;
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        jnarrow(fd.cFileName, name, GV3_LJ_PATH);
        if (!jjoin(child, sizeof child, root, name)) continue;
        if (jtry_pair(child)) found = 1;
        if (found && s_javac[0]) break;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return found && s_javac[0];
}

int gv3_lang_java_find(char *javac, u32 jcap, char *java, u32 acap)
{
    wchar_t whome[GV3_LJ_PATH];
    char home[GV3_LJ_PATH];
    DWORD n;
    jz(s_javac, sizeof s_javac);
    jz(s_java, sizeof s_java);
    if (javac && jcap) javac[0] = 0;
    if (java && acap) java[0] = 0;
    n = GetEnvironmentVariableW(L"JAVA_HOME", whome, GV3_LJ_PATH);
    if (n && n < GV3_LJ_PATH) {
        jnarrow(whome, home, GV3_LJ_PATH);
        jtry_pair(home);
    }
    if (!s_javac[0]) jscan_root("C:\\Program Files\\Java");
    if (!s_javac[0]) jscan_root("C:\\Program Files\\Eclipse Adoptium");
    if (!s_javac[0]) jscan_root("C:\\Program Files\\Microsoft");
    if (!s_java[0]) jscan_root("C:\\Program Files\\Java");
    if (!s_java[0]) jscan_root("C:\\Program Files\\Eclipse Adoptium");
    if (!s_java[0]) jscan_root("C:\\Program Files\\Microsoft");
    if (javac && jcap) jcopy(javac, jcap, s_javac);
    if (java && acap) jcopy(java, acap, s_java);
    return s_javac[0] ? GV3_LJ_OK : GV3_LJ_JAVAC_MISSING;
}

const char *gv3_lang_java_javac_path(void) { return s_javac; }
const char *gv3_lang_java_java_path(void) { return s_java; }
const char *gv3_lang_java_last_log(void) { return s_log; }

static int jsame_obs(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && *a == *b) { a++; b++; }
    return *a == 0 && *b == 0;
}

static int jmake_driver_scalar(char *out, u32 cap, const JFn *fn, const i64 *holds, u32 nhold, u32 nargs)
{
    u32 n = 0, h, a;
    out[0] = 0;
    if (!jcat(out, cap, &n, "public class Lang09Drv {\r\n    public static void main(String[] args) {\r\n"))
        return 0;
    for (h = 0; h < nhold; h++) {
        if (!jcat(out, cap, &n, "        System.out.println(") ||
            !jcat(out, cap, &n, s_mod.cname) || !jcat(out, cap, &n, ".") ||
            !jcat(out, cap, &n, fn->fname) || !jcat(out, cap, &n, "("))
            return 0;
        for (a = 0; a < nargs; a++) {
            if (a && !jcat(out, cap, &n, ", ")) return 0;
            if (!jcat_i64(out, cap, &n, holds[h * nargs + a])) return 0;
            if (fn->bits == 64 && !jcat(out, cap, &n, "L")) return 0;
        }
        if (!jcat(out, cap, &n, "));\r\n")) return 0;
    }
    return jcat(out, cap, &n, "    }\r\n}\r\n");
}

static int jmake_driver_arr(char *out, u32 cap, const JFn *fn, const i64 *holds, u32 nhold, u32 arr_len)
{
    u32 n = 0, h, a;
    out[0] = 0;
    if (!jcat(out, cap, &n, "public class Lang09Drv {\r\n    public static void main(String[] args) {\r\n"))
        return 0;
    for (h = 0; h < nhold; h++) {
        if (!jcat(out, cap, &n, "        System.out.println(") ||
            !jcat(out, cap, &n, s_mod.cname) || !jcat(out, cap, &n, ".") ||
            !jcat(out, cap, &n, fn->fname) || !jcat(out, cap, &n, "(new int[] {"))
            return 0;
        for (a = 0; a < arr_len; a++) {
            if (a && !jcat(out, cap, &n, ",")) return 0;
            if (!jcat_i64(out, cap, &n, holds[h * arr_len + a])) return 0;
        }
        if (!jcat(out, cap, &n, "}));\r\n")) return 0;
    }
    return jcat(out, cap, &n, "    }\r\n}\r\n");
}

static int jcompile_run(const char *workdir, const char *src_name, const char *src,
                        const char *drv, char *obs, u32 obscap)
{
    char path[GV3_LJ_PATH];
    char cmd[1024];
    u32 n = 0, tn;
    int exitc = 1;
    if (!s_javac[0] || !s_java[0]) return GV3_LJ_JAVAC_MISSING;
    if (!jmkdir(workdir)) return GV3_LJ_IO;
    if (!jjoin(path, sizeof path, workdir, src_name) || !jwrite(path, src, jlen(src))) return GV3_LJ_IO;
    if (!jjoin(path, sizeof path, workdir, "Lang09Drv.java") || !jwrite(path, drv, jlen(drv))) return GV3_LJ_IO;
    cmd[0] = 0;
    if (!jcat(cmd, sizeof cmd, &n, "\"") || !jcat(cmd, sizeof cmd, &n, s_javac) ||
        !jcat(cmd, sizeof cmd, &n, "\" ") || !jcat(cmd, sizeof cmd, &n, src_name) ||
        !jcat(cmd, sizeof cmd, &n, " Lang09Drv.java"))
        return GV3_LJ_CAPACITY;
    jwiden(cmd, s_cmd, 4096);
    if (!jrun(s_cmd, workdir, &exitc) || exitc != 0) return GV3_LJ_COMPILE;
    n = 0; cmd[0] = 0;
    if (!jcat(cmd, sizeof cmd, &n, "\"") || !jcat(cmd, sizeof cmd, &n, s_java) ||
        !jcat(cmd, sizeof cmd, &n, "\" -cp . Lang09Drv"))
        return GV3_LJ_CAPACITY;
    jwiden(cmd, s_cmd, 4096);
    if (!jrun(s_cmd, workdir, &exitc) || exitc != 0) return GV3_LJ_VERIFY;
    tn = jlen(s_log);
    if (tn + 1 > obscap) return GV3_LJ_CAPACITY;
    jcopy(obs, obscap, s_log);
    return GV3_LJ_OK;
}

static int jnorm_obs(char *s)
{
    u32 i, o = 0;
    if (!s) return 0;
    for (i = 0; s[i]; i++) {
        if (s[i] == '\r') continue;
        s[o++] = s[i];
    }
    s[o] = 0;
    while (o && (s[o - 1] == '\n' || s[o - 1] == ' ' || s[o - 1] == '\t')) s[--o] = 0;
    return 1;
}

static int jsrcfile(char *out, u32 cap, const char *cname)
{
    u32 n = 0;
    out[0] = 0;
    if (!jcat(out, cap, &n, cname) || !jcat(out, cap, &n, ".java")) return 0;
    return 1;
}

static int jappend_line(char *obs, u32 cap, u32 *n, i64 v)
{
    if (*n && !jcat(obs, cap, n, "\n")) return 0;
    return jcat_i64(obs, cap, n, v);
}

int gv3_lang_java_verify(const char *src, const i64 *holds, u32 nhold, u32 nargs,
                         const char *workdir)
{
    static char emitted[GV3_LJ_OUT_MAX];
    char srcfile[GV3_LJ_NAME + 8];
    char origdir[GV3_LJ_PATH], emitdir[GV3_LJ_PATH], path[GV3_LJ_PATH];
    char javac[GV3_LJ_PATH], java[GV3_LJ_PATH];
    char interp[1024];
    const JFn *fn;
    int rc, fr;
    u32 i, in = 0;
    i64 got = 0;
    if (!src || !workdir || !holds || !nhold || nhold > GV3_LJ_HOLD_MAX ||
        !nargs || nargs > GV3_LJ_PARAM_MAX)
        return GV3_LJ_ARGS;
    if (!jparse_mod(src)) return s_err ? s_err : GV3_LJ_PARSE;
    if (s_mod.nfn != 1) return GV3_LJ_UNSUPPORTED;
    fn = &s_mod.fn[0];
    if (fn->has_arr || fn->nparam != nargs) return GV3_LJ_ARGS;
    if (!jemit_mod(emitted, sizeof emitted)) return GV3_LJ_CAPACITY;
    interp[0] = 0;
    for (i = 0; i < nhold; i++) {
        rc = gv3_lang_java_eval(src, holds + i * nargs, nargs, &got);
        if (rc != GV3_LJ_OK) return rc;
        if (!jappend_line(interp, sizeof interp, &in, got)) return GV3_LJ_CAPACITY;
    }
    if (!jmkdir(workdir)) return GV3_LJ_IO;
    if (!jsrcfile(srcfile, sizeof srcfile, s_mod.cname)) return GV3_LJ_CAPACITY;
    if (!jjoin(path, sizeof path, workdir, "emitted.java") ||
        !jwrite(path, emitted, jlen(emitted)))
        return GV3_LJ_IO;
    if (!jjoin(path, sizeof path, workdir, "interp.txt") ||
        !jwrite(path, interp, jlen(interp)))
        return GV3_LJ_IO;
    fr = gv3_lang_java_find(javac, sizeof javac, java, sizeof java);
    if (fr != GV3_LJ_OK || !s_java[0]) return GV3_LJ_JAVAC_MISSING;
    if (!jjoin(origdir, sizeof origdir, workdir, "orig") ||
        !jjoin(emitdir, sizeof emitdir, workdir, "emit"))
        return GV3_LJ_CAPACITY;
    if (!jmake_driver_scalar(s_drv, sizeof s_drv, fn, holds, nhold, nargs))
        return GV3_LJ_CAPACITY;
    rc = jcompile_run(origdir, srcfile, src, s_drv, s_obs_a, sizeof s_obs_a);
    if (rc != GV3_LJ_OK) return rc;
    /* Re-parse after compile so driver class name is restored if needed. */
    if (!jparse_mod(emitted) || !jemit_mod(emitted, sizeof emitted))
        return GV3_LJ_PARSE;
    fn = &s_mod.fn[0];
    if (!jmake_driver_scalar(s_drv, sizeof s_drv, fn, holds, nhold, nargs))
        return GV3_LJ_CAPACITY;
    if (!jsrcfile(srcfile, sizeof srcfile, s_mod.cname)) return GV3_LJ_CAPACITY;
    rc = jcompile_run(emitdir, srcfile, emitted, s_drv, s_obs_b, sizeof s_obs_b);
    if (rc != GV3_LJ_OK) return rc;
    jnorm_obs(s_obs_a);
    jnorm_obs(s_obs_b);
    jnorm_obs(interp);
    if (!jsame_obs(s_obs_a, s_obs_b) || !jsame_obs(s_obs_a, interp)) return GV3_LJ_VERIFY;
    if (!jjoin(path, sizeof path, workdir, "orig_obs.txt") ||
        !jwrite(path, s_obs_a, jlen(s_obs_a)))
        return GV3_LJ_IO;
    if (!jjoin(path, sizeof path, workdir, "emit_obs.txt") ||
        !jwrite(path, s_obs_b, jlen(s_obs_b)))
        return GV3_LJ_IO;
    return GV3_LJ_OK;
}

int gv3_lang_java_verify_arr(const char *src, const i64 *holds, u32 nhold, u32 arr_len,
                             const char *workdir)
{
    static char emitted[GV3_LJ_OUT_MAX];
    char srcfile[GV3_LJ_NAME + 8];
    char origdir[GV3_LJ_PATH], emitdir[GV3_LJ_PATH], path[GV3_LJ_PATH];
    char javac[GV3_LJ_PATH], java[GV3_LJ_PATH];
    char interp[1024];
    const JFn *fn;
    int rc, fr;
    u32 i, in = 0;
    i64 got = 0;
    if (!src || !workdir || !holds || !nhold || nhold > GV3_LJ_HOLD_MAX ||
        arr_len > GV3_LJ_ARR_MAX)
        return GV3_LJ_ARGS;
    if (!jparse_mod(src)) return s_err ? s_err : GV3_LJ_PARSE;
    if (s_mod.nfn != 1) return GV3_LJ_UNSUPPORTED;
    fn = &s_mod.fn[0];
    if (!fn->has_arr || fn->nparam != 1) return GV3_LJ_ARGS;
    if (!jemit_mod(emitted, sizeof emitted)) return GV3_LJ_CAPACITY;
    interp[0] = 0;
    for (i = 0; i < nhold; i++) {
        rc = gv3_lang_java_eval_arr(src, holds + i * arr_len, arr_len, &got);
        if (rc != GV3_LJ_OK) return rc;
        if (!jappend_line(interp, sizeof interp, &in, got)) return GV3_LJ_CAPACITY;
    }
    if (!jmkdir(workdir)) return GV3_LJ_IO;
    if (!jsrcfile(srcfile, sizeof srcfile, s_mod.cname)) return GV3_LJ_CAPACITY;
    if (!jjoin(path, sizeof path, workdir, "emitted.java") ||
        !jwrite(path, emitted, jlen(emitted)))
        return GV3_LJ_IO;
    if (!jjoin(path, sizeof path, workdir, "interp.txt") ||
        !jwrite(path, interp, jlen(interp)))
        return GV3_LJ_IO;
    fr = gv3_lang_java_find(javac, sizeof javac, java, sizeof java);
    if (fr != GV3_LJ_OK || !s_java[0]) return GV3_LJ_JAVAC_MISSING;
    if (!jjoin(origdir, sizeof origdir, workdir, "orig") ||
        !jjoin(emitdir, sizeof emitdir, workdir, "emit"))
        return GV3_LJ_CAPACITY;
    if (!jmake_driver_arr(s_drv, sizeof s_drv, fn, holds, nhold, arr_len))
        return GV3_LJ_CAPACITY;
    rc = jcompile_run(origdir, srcfile, src, s_drv, s_obs_a, sizeof s_obs_a);
    if (rc != GV3_LJ_OK) return rc;
    if (!jparse_mod(emitted) || !jemit_mod(emitted, sizeof emitted))
        return GV3_LJ_PARSE;
    fn = &s_mod.fn[0];
    if (!jmake_driver_arr(s_drv, sizeof s_drv, fn, holds, nhold, arr_len))
        return GV3_LJ_CAPACITY;
    if (!jsrcfile(srcfile, sizeof srcfile, s_mod.cname)) return GV3_LJ_CAPACITY;
    rc = jcompile_run(emitdir, srcfile, emitted, s_drv, s_obs_b, sizeof s_obs_b);
    if (rc != GV3_LJ_OK) return rc;
    jnorm_obs(s_obs_a);
    jnorm_obs(s_obs_b);
    jnorm_obs(interp);
    if (!jsame_obs(s_obs_a, s_obs_b) || !jsame_obs(s_obs_a, interp)) return GV3_LJ_VERIFY;
    if (!jjoin(path, sizeof path, workdir, "orig_obs.txt") ||
        !jwrite(path, s_obs_a, jlen(s_obs_a)))
        return GV3_LJ_IO;
    if (!jjoin(path, sizeof path, workdir, "emit_obs.txt") ||
        !jwrite(path, s_obs_b, jlen(s_obs_b)))
        return GV3_LJ_IO;
    return GV3_LJ_OK;
}

